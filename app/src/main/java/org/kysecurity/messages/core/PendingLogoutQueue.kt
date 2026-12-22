package org.kysecurity.messages.core

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.storage.PendingLogoutEntry
import org.kysecurity.messages.storage.PendingLogoutLoadResult
import org.kysecurity.messages.storage.PendingLogoutStorage
import java.util.concurrent.ThreadLocalRandom

/**
 * Retries server-side `POST /api/auth/logout` after local sign-out has already wiped local
 * credentials, keeping only the sealed logout token until the server confirms (`2xx` valid JSON /
 * `204`), reports an explicit terminal code (`session_revoked`/`device_revoked`/`session_expired`/
 * `device_expired`), or the token exceeds [maxAgeMs] (366 days, exceeding `KyMessages-Native`'s
 * 365-day `MaxSingleTenantSessionTTL`).
 *
 * Repeated plain `401`/`403` answers never drop an entry early; instead each entry maintains its
 * own independent backoff schedule:
 * - Network/5xx retries cap at 1 hour ([backoffMs]).
 * - Plain `401`/`403` retries cap at 6 hours ([plainAuthBackoffMs]).
 *
 * Because backoff is tracked per entry (never queue-wide), old entries waiting up to 6 hours never
 * delay a new sign-out, which is attempted immediately starting at 1 s and delivered first when
 * the server recovers. Calling [flush] with `resetBackoff = true` (app start, foreground resume,
 * regained network, or device unlock) tries every entry once right away.
 *
 * Legacy entries persisted with `firstPlainAuthErrorAtMs` still load cleanly; the field is ignored.
 */
class PendingLogoutQueue(
    private val storage: PendingLogoutStorage,
    private val sendLogout: suspend (PendingLogoutEntry) -> LogoutAttemptOutcome,
    private val scope: CoroutineScope,
    private val dispatcher: CoroutineDispatcher,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val backoffMs: List<Long> = DEFAULT_BACKOFF_MS,
    private val plainAuthBackoffMs: List<Long> = DEFAULT_PLAIN_AUTH_BACKOFF_MS,
    private val maxAgeMs: Long = MAX_TOKEN_AGE_MS,
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
    private val jitterFactor: () -> Double = { ThreadLocalRandom.current().nextDouble(0.75, 1.25) },
    private val onLimitReached: (Int) -> Unit = {},
) {
    private data class EntryKey(val normOrigin: String, val token: String)

    private data class EntryRetryState(
        val attempt: Int = 0,
        val nextAttemptAtMs: Long = 0L,
        val lastWasPlainAuth: Boolean = false,
    )

    private val lock = Any()
    private var flushJob: Job? = null
    private val retryStateByKey = HashMap<EntryKey, EntryRetryState>()
    private var unreadableAttempt = 0

    /**
     * Durably queues a server logout for `(origin, token)`.
     *
     * Returns `true` iff the token was merged or persisted into the queue (or was blank). Returns
     * `false` without deleting or silently evicting any existing unconfirmed entry when the queue
     * is full at [maxEntries], when the sealed queue file is unreadable, or if durable storage
     * fails, so callers keep sign-out pending in `SIGNING_OUT`.
     */
    fun enqueue(origin: String, pin: String?, token: String): Boolean {
        val normOrigin = KeyringOriginPolicy.normalizeOrigin(origin)
        if (normOrigin.isBlank() || token.isBlank()) return true
        val now = clockMs()
        var hitLimitSize: Int? = null
        val accepted: Boolean = synchronized(lock) {
            val rawLoaded = loadOrRecoverPermanentLocked(now) ?: return@synchronized false
            val existing = rawLoaded.filter { now - it.queuedAtMs < maxAgeMs }
            val prior = existing.firstOrNull { sameSession(it, normOrigin, token) }
            val merged = PendingLogoutEntry(
                origin = normOrigin,
                pin = pin ?: prior?.pin,
                token = token,
                queuedAtMs = prior?.queuedAtMs ?: now,
                firstPlainAuthErrorAtMs = null,
            )
            val withoutSame = existing.filterNot { sameSession(it, normOrigin, token) }
            if (prior == null && withoutSame.size >= maxEntries) {
                hitLimitSize = withoutSame.size + 1
                // Keep all currently queued tokens rather than silently evicting an unconfirmed logout.
                if (existing.size != rawLoaded.size) {
                    val prunedSaved = runCatching { storage.saveAllChecked(existing) }.getOrDefault(false)
                    if (!prunedSaved) {
                        // Failed to prune expired entries; keep existing file untouched.
                    }
                }
                false
            } else {
                val next = withoutSame + merged
                val saved = runCatching { storage.saveAllChecked(next) }.getOrDefault(false)
                if (saved) {
                    // New sign-out is eligible immediately at 1s backoff without disturbing old entries.
                    retryStateByKey[EntryKey(normOrigin, token)] = EntryRetryState(
                        attempt = 0,
                        nextAttemptAtMs = 0L,
                        lastWasPlainAuth = false,
                    )
                }
                saved
            }
        }
        hitLimitSize?.let(onLimitReached)
        // Wake the flush loop immediately so the new entry runs right away without resetting old entries.
        wakeFlush(resetAllBackoff = false)
        return accepted
    }

    fun flush(resetBackoff: Boolean = false) {
        if (resetBackoff) {
            wakeFlush(resetAllBackoff = true)
        } else {
            synchronized(lock) {
                if (flushJob?.isActive == true) return
                flushJob = scope.launch(dispatcher) { runFlushLoop() }
            }
        }
    }

    private fun wakeFlush(resetAllBackoff: Boolean) {
        synchronized(lock) {
            if (resetAllBackoff) {
                unreadableAttempt = 0
                for (key in retryStateByKey.keys.toList()) {
                    val existing = retryStateByKey[key]
                    retryStateByKey[key] = EntryRetryState(
                        attempt = 0,
                        nextAttemptAtMs = 0L,
                        lastWasPlainAuth = existing?.lastWasPlainAuth == true,
                    )
                }
            }
            flushJob?.cancel()
            flushJob = scope.launch(dispatcher) { runFlushLoop() }
        }
    }

    private sealed interface FlushRead {
        data object Empty : FlushRead
        data class Entries(val entries: List<PendingLogoutEntry>) : FlushRead
        data object TransientUnreadable : FlushRead
    }

    /**
     * Loads the queue under [lock]; returns `null` if temporarily unreadable (or if permanent
     * set-aside failed), leaving the sealed file completely untouched.
     */
    private fun loadOrRecoverPermanentLocked(now: Long): List<PendingLogoutEntry>? =
        when (val res = storage.loadResult()) {
            PendingLogoutLoadResult.Empty -> emptyList()
            is PendingLogoutLoadResult.Entries -> res.entries
            is PendingLogoutLoadResult.Unreadable -> {
                if (res.permanentKeyLoss && storage.setAsideUnreadable(now)) {
                    emptyList()
                } else {
                    null
                }
            }
        }

    private suspend fun runFlushLoop() {
        while (true) {
            val read = synchronized(lock) {
                val now = clockMs()
                when (val res = storage.loadResult()) {
                    PendingLogoutLoadResult.Empty -> {
                        retryStateByKey.clear()
                        FlushRead.Empty
                    }
                    is PendingLogoutLoadResult.Unreadable -> {
                        if (res.permanentKeyLoss && storage.setAsideUnreadable(now)) {
                            retryStateByKey.clear()
                            FlushRead.Empty
                        } else {
                            FlushRead.TransientUnreadable
                        }
                    }
                    is PendingLogoutLoadResult.Entries -> {
                        unreadableAttempt = 0
                        val live = res.entries.filter { now - it.queuedAtMs < maxAgeMs }
                        val effectiveEntries = if (live.size != res.entries.size) {
                            val prunedSaved = runCatching { storage.saveAllChecked(live) }.getOrDefault(false)
                            if (prunedSaved) live else res.entries
                        } else {
                            live
                        }
                        val liveKeys = effectiveEntries.mapTo(HashSet()) { keyOf(it) }
                        retryStateByKey.keys.retainAll(liveKeys)
                        if (effectiveEntries.isEmpty()) FlushRead.Empty else FlushRead.Entries(effectiveEntries)
                    }
                }
            }
            when (read) {
                FlushRead.Empty -> return
                FlushRead.TransientUnreadable -> {
                    val baseDelayMs = synchronized(lock) {
                        val d = backoffMs.getOrElse(unreadableAttempt) { backoffMs.lastOrNull() ?: 60_000L }
                        unreadableAttempt++
                        d
                    }
                    delay(jitteredDelay(baseDelayMs))
                    continue
                }
                is FlushRead.Entries -> {
                    val loopNow = clockMs()
                    // Prioritize non-plain-401 entries and newest sign-outs first so fresh logouts
                    // are delivered ahead of long-lived plain-401 entries once the server recovers.
                    val ordered = synchronized(lock) {
                        read.entries.sortedWith(
                            compareBy<PendingLogoutEntry> { retryStateByKey[keyOf(it)]?.lastWasPlainAuth == true }
                                .thenBy { retryStateByKey[keyOf(it)]?.attempt ?: 0 }
                                .thenByDescending { it.queuedAtMs },
                        )
                    }
                    var processedAny = false
                    for (entry in ordered) {
                        val now = clockMs()
                        val key = keyOf(entry)
                        if (now - entry.queuedAtMs >= maxAgeMs) {
                            if (removeEntry(entry)) {
                                synchronized(lock) { retryStateByKey.remove(key) }
                            } else {
                                scheduleNextRetry(key, now, plainAuth = false)
                            }
                            processedAny = true
                            continue
                        }
                        val state = synchronized(lock) { retryStateByKey[key] ?: EntryRetryState() }
                        if (state.nextAttemptAtMs > now) continue
                        processedAny = true
                        val outcome = try {
                            sendLogout(entry)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (_: Exception) {
                            LogoutAttemptOutcome.RETRY
                        }
                        val afterMs = clockMs()
                        when (outcome) {
                            LogoutAttemptOutcome.CONFIRMED,
                            LogoutAttemptOutcome.EXPLICITLY_ENDED,
                            -> {
                                if (removeEntry(entry)) {
                                    synchronized(lock) { retryStateByKey.remove(key) }
                                } else {
                                    scheduleNextRetry(key, afterMs, plainAuth = false)
                                }
                            }
                            LogoutAttemptOutcome.PLAIN_AUTH_REJECTED -> {
                                // Never drop on plain 401/403; back off this entry alone up to 6 hours.
                                scheduleNextRetry(key, afterMs, plainAuth = true)
                            }
                            LogoutAttemptOutcome.RETRY -> {
                                // Network/5xx outage: keep shorter per-entry cap (up to 1 hour).
                                scheduleNextRetry(key, afterMs, plainAuth = false)
                            }
                        }
                    }

                    val nextDelayMs: Long? = synchronized(lock) {
                        val currentEntries = when (val remaining = storage.loadResult()) {
                            PendingLogoutLoadResult.Empty -> return@synchronized null
                            is PendingLogoutLoadResult.Unreadable -> {
                                val d = backoffMs.getOrElse(unreadableAttempt) { backoffMs.lastOrNull() ?: 60_000L }
                                unreadableAttempt++
                                return@synchronized jitteredDelay(d)
                            }
                            is PendingLogoutLoadResult.Entries -> remaining.entries
                        }
                        if (currentEntries.isEmpty()) return@synchronized null
                        val now = clockMs()
                        var earliest = Long.MAX_VALUE
                        for (e in currentEntries) {
                            val st = retryStateByKey[keyOf(e)] ?: EntryRetryState()
                            if (st.nextAttemptAtMs < earliest) earliest = st.nextAttemptAtMs
                        }
                        val wait = earliest - now
                        if (wait <= 0L) {
                            if (processedAny) 0L else 1L
                        } else {
                            wait
                        }
                    }
                    if (nextDelayMs == null) return
                    if (nextDelayMs > 0L) {
                        delay(nextDelayMs)
                    }
                }
            }
        }
    }

    private fun scheduleNextRetry(key: EntryKey, nowMs: Long, plainAuth: Boolean) {
        synchronized(lock) {
            val prev = retryStateByKey[key] ?: EntryRetryState()
            val schedule = if (plainAuth) plainAuthBackoffMs else backoffMs
            val nextAttempt = if (prev.lastWasPlainAuth == plainAuth) prev.attempt else 0
            val baseDelayMs = schedule.getOrElse(nextAttempt) { schedule.lastOrNull() ?: 60_000L }
            val delayMs = jitteredDelay(baseDelayMs)
            retryStateByKey[key] = EntryRetryState(
                attempt = nextAttempt + 1,
                nextAttemptAtMs = nowMs + delayMs,
                lastWasPlainAuth = plainAuth,
            )
        }
    }

    private fun keyOf(entry: PendingLogoutEntry): EntryKey =
        EntryKey(KeyringOriginPolicy.normalizeOrigin(entry.origin), entry.token)

    private fun jitteredDelay(baseDelayMs: Long): Long {
        if (baseDelayMs <= 0L) return 0L
        val factor = jitterFactor().coerceIn(0.5, 1.5)
        return (baseDelayMs * factor).toLong().coerceAtLeast(1L)
    }

    private fun sameSession(entry: PendingLogoutEntry, normOrigin: String, token: String): Boolean =
        KeyringOriginPolicy.normalizeOrigin(entry.origin) == normOrigin && entry.token == token

    private fun removeEntry(entry: PendingLogoutEntry): Boolean {
        val normOrigin = KeyringOriginPolicy.normalizeOrigin(entry.origin)
        return synchronized(lock) {
            val loaded = storage.loadResult() as? PendingLogoutLoadResult.Entries ?: return@synchronized false
            val remaining = loaded.entries.filterNot { sameSession(it, normOrigin, entry.token) }
            runCatching { storage.saveAllChecked(remaining) }.getOrDefault(false)
        }
    }

    companion object {
        const val DEFAULT_MAX_ENTRIES = 512

        /**
         * Server hard session lifetime ceilings in KyMessages-Native:
         * - Hosted multi-tenant native session max: `HostedNativeSessionMaxTTL = 30 * 24h`
         *   (`internal/config/config.go`).
         * - Single-tenant (self-hosted) session max: `MaxSingleTenantSessionTTL = 365 * 24h`
         *   (`internal/config/session_ttl.go`, enforced on `KY_SESSION_TTL`).
         * Keep pending logout tokens for 366 days (365 d ceiling + 1 d clock-skew margin) so no
         * live server session can ever outlive a queued logout entry.
         */
        const val MAX_TOKEN_AGE_MS: Long = 366L * 24 * 60 * 60 * 1000

        /** Per-entry backoff for network/5xx outages (capped at 1 hour). */
        val DEFAULT_BACKOFF_MS: List<Long> = listOf(
            1_000L,
            2_000L,
            4_000L,
            8_000L,
            16_000L,
            30_000L,
            60_000L,
            5L * 60 * 1000,
            15L * 60 * 1000,
            60L * 60 * 1000,
        )

        /** Per-entry backoff for repeated plain 401/403 answers (capped at 6 hours). */
        val DEFAULT_PLAIN_AUTH_BACKOFF_MS: List<Long> = listOf(
            1_000L,
            2_000L,
            4_000L,
            8_000L,
            16_000L,
            30_000L,
            60_000L,
            5L * 60 * 1000,
            15L * 60 * 1000,
            60L * 60 * 1000,
            6L * 60 * 60 * 1000,
        )
    }
}

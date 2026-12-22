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
 * `204`), reports an explicit terminal code (`session_revoked`/`session_expired`), confirms a
 * plain `401`/`403` across [plainAuthConfirmWindowMs], or the token exceeds [maxAgeMs].
 *
 * When the sealed queue file is temporarily unreadable (e.g., Keystore locked), the file is kept
 * untouched on disk, new [enqueue] calls return `false` (keeping sign-out in `SIGNING_OUT`), and
 * the flush loop retries with jittered backoff until the file becomes readable again. For permanent
 * key loss (`KeyPermanentlyInvalidatedException` etc.), the file is atomically renamed aside rather
 * than deleted.
 */
class PendingLogoutQueue(
    private val storage: PendingLogoutStorage,
    private val sendLogout: suspend (PendingLogoutEntry) -> LogoutAttemptOutcome,
    private val scope: CoroutineScope,
    private val dispatcher: CoroutineDispatcher,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val backoffMs: List<Long> = DEFAULT_BACKOFF_MS,
    private val maxAgeMs: Long = MAX_TOKEN_AGE_MS,
    private val plainAuthConfirmWindowMs: Long = PLAIN_AUTH_CONFIRM_WINDOW_MS,
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
    private val jitterFactor: () -> Double = { ThreadLocalRandom.current().nextDouble(0.75, 1.25) },
    private val onLimitReached: (Int) -> Unit = {},
) {
    private val lock = Any()
    private var flushJob: Job? = null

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
                firstPlainAuthErrorAtMs = prior?.firstPlainAuthErrorAtMs,
            )
            val withoutSame = existing.filterNot { sameSession(it, normOrigin, token) }
            if (prior == null && withoutSame.size >= maxEntries) {
                hitLimitSize = withoutSame.size + 1
                // Keep all currently queued tokens rather than silently evicting an unconfirmed logout.
                if (existing.size != rawLoaded.size) {
                    runCatching { storage.saveAllChecked(existing) }
                }
                false
            } else {
                val next = withoutSame + merged
                runCatching { storage.saveAllChecked(next) }.getOrDefault(false)
            }
        }
        hitLimitSize?.let(onLimitReached)
        flush(resetBackoff = true)
        return accepted
    }

    fun flush(resetBackoff: Boolean = false) {
        synchronized(lock) {
            if (!resetBackoff && flushJob?.isActive == true) return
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
        var attempt = 0
        while (true) {
            val read = synchronized(lock) {
                val now = clockMs()
                when (val res = storage.loadResult()) {
                    PendingLogoutLoadResult.Empty -> FlushRead.Empty
                    is PendingLogoutLoadResult.Unreadable -> {
                        if (res.permanentKeyLoss && storage.setAsideUnreadable(now)) {
                            FlushRead.Empty
                        } else {
                            FlushRead.TransientUnreadable
                        }
                    }
                    is PendingLogoutLoadResult.Entries -> {
                        val live = res.entries.filter { now - it.queuedAtMs < maxAgeMs }
                        if (live.size != res.entries.size) {
                            runCatching { storage.saveAllChecked(live) }
                        }
                        if (live.isEmpty()) FlushRead.Empty else FlushRead.Entries(live)
                    }
                }
            }
            when (read) {
                FlushRead.Empty -> return
                FlushRead.TransientUnreadable -> {
                    val baseDelayMs = backoffMs.getOrElse(attempt) { backoffMs.lastOrNull() ?: 60_000L }
                    attempt++
                    delay(jitteredDelay(baseDelayMs))
                    continue
                }
                is FlushRead.Entries -> {
                    var anyRetry = false
                    for (entry in read.entries) {
                        val now = clockMs()
                        if (now - entry.queuedAtMs >= maxAgeMs) {
                            removeEntry(entry)
                            continue
                        }
                        val outcome = try {
                            sendLogout(entry)
                        } catch (e: CancellationException) {
                            throw e
                        } catch (_: Exception) {
                            LogoutAttemptOutcome.RETRY
                        }
                        when (outcome) {
                            LogoutAttemptOutcome.CONFIRMED,
                            LogoutAttemptOutcome.EXPLICITLY_ENDED,
                            -> removeEntry(entry)

                            LogoutAttemptOutcome.PLAIN_AUTH_REJECTED -> {
                                val firstAt = entry.firstPlainAuthErrorAtMs
                                if (firstAt != null && now - firstAt >= plainAuthConfirmWindowMs) {
                                    removeEntry(entry)
                                } else {
                                    if (firstAt == null) {
                                        updateEntry(entry.copy(firstPlainAuthErrorAtMs = now))
                                    }
                                    anyRetry = true
                                }
                            }

                            LogoutAttemptOutcome.RETRY -> {
                                if (entry.firstPlainAuthErrorAtMs != null) {
                                    updateEntry(entry.copy(firstPlainAuthErrorAtMs = null))
                                }
                                anyRetry = true
                            }
                        }
                    }
                    if (!anyRetry) {
                        val done = synchronized(lock) {
                            when (val remaining = storage.loadResult()) {
                                PendingLogoutLoadResult.Empty -> true
                                is PendingLogoutLoadResult.Entries -> remaining.entries.isEmpty()
                                is PendingLogoutLoadResult.Unreadable -> false
                            }
                        }
                        if (done) return
                        attempt = 0
                        continue
                    }
                    val baseDelayMs = backoffMs.getOrElse(attempt) { backoffMs.lastOrNull() ?: 60_000L }
                    attempt++
                    delay(jitteredDelay(baseDelayMs))
                }
            }
        }
    }

    private fun jitteredDelay(baseDelayMs: Long): Long {
        if (baseDelayMs <= 0L) return 0L
        val factor = jitterFactor().coerceIn(0.5, 1.5)
        return (baseDelayMs * factor).toLong().coerceAtLeast(1L)
    }

    private fun sameSession(entry: PendingLogoutEntry, normOrigin: String, token: String): Boolean =
        KeyringOriginPolicy.normalizeOrigin(entry.origin) == normOrigin && entry.token == token

    private fun updateEntry(updated: PendingLogoutEntry) {
        val normOrigin = KeyringOriginPolicy.normalizeOrigin(updated.origin)
        synchronized(lock) {
            val loaded = storage.loadResult() as? PendingLogoutLoadResult.Entries ?: return
            val next = loaded.entries.map { if (sameSession(it, normOrigin, updated.token)) updated else it }
            runCatching { storage.saveAllChecked(next) }
        }
    }

    private fun removeEntry(entry: PendingLogoutEntry) {
        val normOrigin = KeyringOriginPolicy.normalizeOrigin(entry.origin)
        synchronized(lock) {
            val loaded = storage.loadResult() as? PendingLogoutLoadResult.Entries ?: return
            val remaining = loaded.entries.filterNot { sameSession(it, normOrigin, entry.token) }
            runCatching { storage.saveAllChecked(remaining) }
        }
    }

    companion object {
        const val DEFAULT_MAX_ENTRIES = 64
        const val MAX_TOKEN_AGE_MS: Long = 90L * 24 * 60 * 60 * 1000
        const val PLAIN_AUTH_CONFIRM_WINDOW_MS: Long = 60L * 60 * 1000
        val DEFAULT_BACKOFF_MS: List<Long> = listOf(1_000L, 2_000L, 4_000L, 8_000L, 16_000L, 30_000L, 60_000L)
    }
}

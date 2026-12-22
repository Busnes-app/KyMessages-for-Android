package org.kysecurity.messages.core

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.kysecurity.messages.storage.PendingLogoutEntry
import org.kysecurity.messages.storage.PendingLogoutStorage

/**
 * Retries server-side `POST /api/auth/logout` after local sign-out has already wiped all local
 * data, keeping only the sealed logout token until the server confirms (`2xx`), reports the
 * session is already ended (`401`/`403`), or the token exceeds [maxAgeMs].
 */
class PendingLogoutQueue(
    private val storage: PendingLogoutStorage,
    private val sendLogout: suspend (PendingLogoutEntry) -> Boolean,
    private val scope: CoroutineScope,
    private val dispatcher: CoroutineDispatcher,
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val backoffMs: List<Long> = DEFAULT_BACKOFF_MS,
    private val maxAgeMs: Long = MAX_TOKEN_AGE_MS,
) {
    private val lock = Any()
    private var flushJob: Job? = null

    fun enqueue(origin: String, pin: String?, token: String) {
        if (origin.isBlank() || token.isBlank()) return
        val now = clockMs()
        synchronized(lock) {
            val existing = storage.loadAll()
                .filter { now - it.queuedAtMs < maxAgeMs }
                .filterNot { it.origin == origin && it.token == token }
            val next = (existing + PendingLogoutEntry(origin, pin, token, now)).takeLast(MAX_ENTRIES)
            storage.saveAll(next)
        }
        flush(resetBackoff = true)
    }

    fun flush(resetBackoff: Boolean = false) {
        synchronized(lock) {
            if (!resetBackoff && flushJob?.isActive == true) return
            flushJob?.cancel()
            flushJob = scope.launch(dispatcher) { runFlushLoop() }
        }
    }

    private suspend fun runFlushLoop() {
        var attempt = 0
        while (true) {
            val snapshot = synchronized(lock) {
                val now = clockMs()
                val loaded = storage.loadAll()
                val live = loaded.filter { now - it.queuedAtMs < maxAgeMs }
                if (live.size != loaded.size) {
                    storage.saveAll(live)
                }
                live
            }
            if (snapshot.isEmpty()) return

            var anyRetry = false
            for (entry in snapshot) {
                val now = clockMs()
                val done = if (now - entry.queuedAtMs >= maxAgeMs) {
                    true
                } else {
                    try {
                        sendLogout(entry)
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                        false
                    }
                }
                if (done) {
                    removeEntry(entry)
                } else {
                    anyRetry = true
                }
            }
            if (!anyRetry) {
                // Re-check once in case a new entry was enqueued during the loop.
                val remaining = synchronized(lock) { storage.loadAll() }
                if (remaining.isEmpty()) return
                attempt = 0
                continue
            }
            val delayMs = backoffMs.getOrElse(attempt) { backoffMs.lastOrNull() ?: 60_000L }
            attempt++
            delay(delayMs)
        }
    }

    private fun removeEntry(entry: PendingLogoutEntry) {
        synchronized(lock) {
            val remaining = storage.loadAll().filterNot {
                it.origin == entry.origin && it.token == entry.token
            }
            storage.saveAll(remaining)
        }
    }

    companion object {
        private const val MAX_ENTRIES = 16
        const val MAX_TOKEN_AGE_MS: Long = 90L * 24 * 60 * 60 * 1000
        val DEFAULT_BACKOFF_MS: List<Long> = listOf(1_000L, 2_000L, 4_000L, 8_000L, 16_000L, 30_000L, 60_000L)
    }
}

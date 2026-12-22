package org.kysecurity.messages.core.session

import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Enforces one strict acyclic lock order between an account's E2EE crypto store lock
 * ([cryptoLock]) and its chat cache lock ([cacheLock]):
 *
 * ### Canonical Account-Store Lock Order
 * `cryptoLock` (Level 4a) -> `cacheLock` (Level 4b)
 *
 * - `ChatEngine` never acquires [cryptoLock] while holding [cacheLock]; all `CryptoEngine`
 *   calls run outside [cacheLock].
 * - `wipeAccountStoresVerified` acquires [cryptoLock] first, then [cacheLock], via
 *   [withCryptoThenCache].
 * - Whenever [enforceDebugChecks] is `true` (debug builds and unit tests), attempting to acquire
 *   [cryptoLock] while the current thread already holds [cacheLock] throws [IllegalStateException]
 *   immediately rather than risking an AB-BA deadlock.
 */
class AccountStoreLocks(
    val cryptoLock: ReentrantLock = ReentrantLock(),
    val cacheLock: ReentrantLock = ReentrantLock(),
    private val enforceDebugChecks: Boolean = false,
) {
    /** Guard invoked immediately before acquiring [cryptoLock]. */
    fun assertCanAcquireCryptoLock() {
        if (enforceDebugChecks && cacheLock.isHeldByCurrentThread) {
            throw IllegalStateException(
                "Lock-order inversion: attempted to acquire cryptoLock while holding cacheLock " +
                    "(required order: cryptoLock -> cacheLock).",
            )
        }
    }

    /** Acquires [cryptoLock] then [cacheLock] in canonical order. */
    inline fun <T> withCryptoThenCache(block: () -> T): T {
        assertCanAcquireCryptoLock()
        return cryptoLock.withLock {
            cacheLock.withLock(block)
        }
    }
}

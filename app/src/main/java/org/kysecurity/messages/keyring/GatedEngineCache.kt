package org.kysecurity.messages.keyring

import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * The ordinary (non-keyring) engine cache. Every build and every attach checks [allowed] under
 * the cache's own lock, the same lock [clear] takes, so a session that flips to keyring while a
 * build is waiting can never end up with a freshly built ordinary engine.
 */
class GatedEngineCache<E : Any>(private val close: (E) -> Unit) {
    private val lock = ReentrantLock()

    @Volatile
    private var entry: Pair<String, E>? = null

    fun current(): E? = entry?.second

    fun peek(key: String): E? = entry?.takeIf { it.first == key }?.second

    /** The engine for [key], building it if needed. Throws if [allowed] is false at that moment. */
    fun getOrBuild(key: String, allowed: () -> Boolean, build: () -> E): E = lock.withLock {
        check(allowed()) { "This session may not open an ordinary engine." }
        entry?.let { (k, e) ->
            if (k == key) return e
            // Unpublish before closing, so a failed replacement build leaves an empty cache.
            entry = null
            close(e)
        }
        build().also { entry = key to it }
    }

    /** Runs [block] on [key]'s engine under the lock if still [allowed], else returns null. */
    fun <R> withLive(key: String, allowed: () -> Boolean, block: (E) -> R): R? = lock.withLock {
        if (!allowed()) return null
        entry?.takeIf { it.first == key }?.second?.let(block)
    }

    fun clear() = lock.withLock {
        entry?.second?.let(close)
        entry = null
    }

    /**
     * The flip to keyring as one step under the build lock: a build in progress finishes first,
     * then its engine is closed and [atomically] runs (remember the origin as keyring, wipe the
     * ordinary state the build persisted) before anything else can build or start.
     */
    fun closeForKeyring(atomically: () -> Unit) = lock.withLock {
        entry?.second?.let(close)
        entry = null
        atomically()
    }
}

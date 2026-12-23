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

    // Unpublish first: lock-free readers never see an engine that is closing.
    fun clear() = lock.withLock {
        val old = entry?.second
        entry = null
        old?.let(close)
    }

    /**
     * The flip to keyring as one step under the build lock: a build in progress finishes first;
     * then the engine is unpublished and the origin marked keyring before the engine closes, all
     * before anything else can build or start. What the engine persisted stays, sealed: it goes
     * with the hosted account's stores (`WipeJournalExecutor.namespacesToWipeFor`).
     */
    fun closeForKeyring(markKeyring: () -> Unit) = lock.withLock {
        val old = entry?.second
        entry = null
        markKeyring()
        old?.let(close)
    }
}

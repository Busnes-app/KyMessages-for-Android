package org.kysecurity.messages.core.keyring.lifecycle

import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * Holds the app's engine for a hosted session in one published reference, so "is it Ready?" and
 * "which engine?" are a single read. [prepare] builds it out of sight, [publish] (after Ready)
 * makes it visible, and [unpublish] hides it before closing it. [withLive] runs under the same
 * lock as [unpublish], so anything attached to the engine there is closed with it.
 */
class PublishedEngine<E : Any>(private val close: (E) -> Unit) {
    private val lock = ReentrantLock()
    private var prepared: E? = null

    @Volatile
    private var live: E? = null

    /** The published engine, or null when not Ready. */
    fun current(): E? = live

    fun prepare(engine: E) {
        val old = lock.withLock {
            val previous = live ?: prepared
            live = null
            prepared = engine
            previous
        }
        old?.let(close)
    }

    fun publish() = lock.withLock { live = prepared }

    fun unpublish() {
        val old = lock.withLock {
            val previous = live ?: prepared
            live = null
            prepared = null
            previous
        }
        old?.let(close)
    }

    /** Runs [block] on the published engine, or returns null; an unpublish waits for it. */
    fun <R> withLive(block: (E) -> R): R? = lock.withLock { live?.let(block) }
}

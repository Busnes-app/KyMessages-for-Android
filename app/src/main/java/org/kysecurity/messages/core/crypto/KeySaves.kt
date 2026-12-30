package org.kysecurity.messages.core.crypto

import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

/**
 * The room keys that are new on this device and whose first upload to the key backup hasn't ended yet, and those who
 * wait for that. A failed upload ends it too: the key stays queued, but nobody waits for it any longer.
 */
internal class KeySaves {
    private val lock = ReentrantLock()
    private val changed = lock.newCondition()

    /** Each key with the [count] at which it last came in. */
    private val open = HashMap<String, Long>()
    private var count = 0L

    /** When all waiting ends, in [System.nanoTime]. Set by the first who waits, until an upload has ended. */
    private var until: Long? = null
    private var closed = false

    val isEmpty: Boolean get() = lock.withLock { open.isEmpty() }

    fun begin(key: String): Unit = lock.withLock {
        if (!closed) open[key] = ++count
    }

    /** Where the count is now: what an upload that is put together after this has in it. */
    fun mark(): Long = lock.withLock { count }

    /**
     * The server has answered for [keys] as they were at [mark]. One that came in again since then still waits. The
     * limit goes on for the others of the same upload.
     */
    fun end(keys: Collection<String>, mark: Long): Unit = lock.withLock {
        for (key in keys) if ((open[key] ?: continue) <= mark) open -= key
        if (open.isEmpty()) until = null
        changed.signalAll()
    }

    /**
     * Runs one [upload] of everything queued. Afterwards, also when it failed, nobody waits for a key that was there
     * when it began: what is still queued can't go up now. One that came in meanwhile has its own turn next.
     */
    fun <T> attempt(upload: () -> T): T {
        val begun = mark()
        try {
            return upload()
        } finally {
            lock.withLock {
                open.values.removeAll { it <= begun }
                until = null
                changed.signalAll()
            }
        }
    }

    /**
     * Waits until [key] is not open any more, at most [limitMs] from the first wait on: many messages share one
     * limit, and once it is over nobody waits until an upload has ended.
     */
    fun await(key: String, limitMs: Long): Unit = lock.withLock {
        while (key in open) {
            val end = until ?: (System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(limitMs)).also { until = it }
            val left = end - System.nanoTime()
            if (left <= 0) return
            try {
                if (changed.awaitNanos(left) <= 0) return
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            }
        }
    }

    fun close(): Unit = lock.withLock {
        closed = true
        open.clear()
        changed.signalAll()
    }
}

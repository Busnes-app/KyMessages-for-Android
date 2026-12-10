package org.kysecurity.messages.core.keyring.lifecycle

import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

class FencedException : IllegalStateException("Keyring write fence is closed.")

/**
 * One-way gate for writes made by work running outside [KeyringLifecycle] (the verification
 * context). Every write runs inside [write]; [close] waits for a write in progress, then
 * refuses all later ones. The lifecycle closes the fence before it wipes anything, so a write
 * can never land after a wipe.
 */
class WriteFence {
    private val lock = ReentrantLock()
    private var closed = false
    private val onClose = ArrayList<() -> Unit>()

    val isOpen: Boolean get() = lock.withLock { !closed }

    fun <T> write(block: () -> T): T = lock.withLock {
        if (closed) throw FencedException()
        block()
    }

    /** Runs [hook] on [close], or now if already closed. Hooks run outside the fence lock. */
    fun onClose(hook: () -> Unit) {
        val runNow = lock.withLock {
            if (!closed) onClose += hook
            closed
        }
        if (runNow) runCatching(hook)
    }

    fun close() {
        val hooks = lock.withLock {
            if (closed) return
            closed = true
            onClose.toList().also { onClose.clear() }
        }
        hooks.forEach { runCatching(it) }
    }
}

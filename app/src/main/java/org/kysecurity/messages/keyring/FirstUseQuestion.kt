package org.kysecurity.messages.keyring

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.kysecurity.messages.core.keyring.lifecycle.FencedException
import org.kysecurity.messages.core.keyring.lifecycle.WriteFence
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException

/**
 * Asks the person whether they have used Chat before, when the server lists no identity and this
 * device remembers none. Only they can tell a new account from one whose identity isn't shown.
 */
class FirstUseQuestion {
    /** One question; the first answer counts. */
    class Pending internal constructor(internal val answer: CompletableFuture<Boolean>) {
        fun answer(usedBefore: Boolean) {
            answer.complete(usedBefore)
        }
    }

    private val _pending = MutableStateFlow<Pending?>(null)
    val pending: StateFlow<Pending?> = _pending.asStateFlow()

    /** Waits for the answer. Throws [FencedException] once [fence] closes: a sign-out never waits for a person. */
    fun ask(fence: WriteFence): Boolean {
        val question = Pending(CompletableFuture())
        fence.onClose { question.answer.completeExceptionally(FencedException()) }
        _pending.value = question
        try {
            return question.answer.get()
        } catch (e: ExecutionException) {
            throw e.cause ?: e
        } finally {
            _pending.compareAndSet(question, null)
        }
    }
}

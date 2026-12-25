package org.kysecurity.messages.keyring

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.getAndUpdate
import org.kysecurity.messages.core.keyring.lifecycle.FencedException
import org.kysecurity.messages.core.keyring.lifecycle.WriteFence
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException

/** Another sign-in asks now; the earlier question gets no answer any more. */
class QuestionReplacedException : IllegalStateException("Another sign-in started. Nothing was changed.")

/**
 * Asks the person whether they have used Chat before, when the server lists no identity and this
 * device remembers none. Only they can tell a new account from one whose identity isn't shown.
 */
class FirstUseQuestion {
    /** One question about [account], as its owner knows it; the first answer counts. */
    class Pending internal constructor(val account: String, internal val answer: CompletableFuture<Boolean>) {
        fun answer(usedBefore: Boolean) {
            answer.complete(usedBefore)
        }
    }

    private val _pending = MutableStateFlow<Pending?>(null)
    val pending: StateFlow<Pending?> = _pending.asStateFlow()

    /**
     * Waits for the answer. Throws [FencedException] once [fence] closes: a sign-out never waits for a
     * person. With a closed fence nothing is asked, and the question of another sign-in stays as it is.
     */
    fun ask(fence: WriteFence, account: String): Boolean {
        val question = Pending(account, CompletableFuture())
        // Inside the fence, so that it can't close between the look at it and the question.
        fence.write { _pending.getAndUpdate { question } }?.answer?.completeExceptionally(QuestionReplacedException())
        fence.onClose { question.answer.completeExceptionally(FencedException()) }
        try {
            return question.answer.get()
        } catch (e: ExecutionException) {
            throw e.cause ?: e
        } finally {
            _pending.compareAndSet(question, null)
        }
    }
}

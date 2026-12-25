package org.kysecurity.messages.keyring

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.CryptoEngineInteropTest
import org.kysecurity.messages.core.crypto.CryptoSnapshot
import org.kysecurity.messages.core.crypto.GetMasterResponse
import org.kysecurity.messages.core.crypto.InMemoryCryptoStorage
import org.kysecurity.messages.core.crypto.KeyServerClient
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.core.keyring.lifecycle.FencedException
import org.kysecurity.messages.core.keyring.lifecycle.VerifyOutcome
import org.kysecurity.messages.core.keyring.lifecycle.WriteFence
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Invariants 1 and 2 on a real [CryptoEngine]: the verification context is fenced, closed and zeroed. */
class ChatKeyringCryptoTest {
    private val scope = KeyringSubkeyScope("https://id.example.test", "kyid-org-9", "kyid-sub-42", "kymessages", "rv", 1)
    private val subkey = ByteArray(32) { (0x40 + it).toByte() }
    private val server = CryptoEngineInteropTest.FakeKeyServer(tenantId = "chat-tenant-9")

    @Test
    fun verificationContextIsClosedAndItsPickleKeyZeroedWhenVerifyReturns() {
        val fence = WriteFence()
        val storage = InMemoryCryptoStorage()
        var engine: CryptoEngine? = null
        val outcome = ChatKeyringCrypto.verify(
            fence = fence,
            open = {
                // publish = false as in the app: verification itself must register the device before
                // cross-signing, or the real key server answers "not found".
                CryptoEngine.open("chat-u1", server.clientFor("chat-u1"), FencedCryptoStorage(storage, fence), publish = false)
                    .also { engine = it }
            },
            scope = scope,
            subkey = subkey,
            usedBefore = { false },
        )
        assertTrue("first device provisions an identity: $outcome", outcome is VerifyOutcome.Verified)
        assertNotNull(server.masterFor("chat-u1"))
        assertTrue(engine!!.pickleKeyIsZeroedForTest())
        assertThrows(IllegalStateException::class.java) { engine!!.identityStatus() }
    }

    @Test
    fun closingTheFenceMidVerificationRefusesEveryLaterLocalWrite() {
        val fence = WriteFence()
        val storage = InMemoryCryptoStorage()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val inner = server.clientFor("chat-u1")
        val blocking = object : KeyServerClient by inner {
            override fun getMaster(): GetMasterResponse {
                entered.countDown()
                release.await(5, TimeUnit.SECONDS)
                return inner.getMaster()
            }
        }
        var engine: CryptoEngine? = null
        var outcome: VerifyOutcome? = null
        val worker = thread {
            outcome = ChatKeyringCrypto.verify(
                fence = fence,
                open = {
                    CryptoEngine.open("chat-u1", blocking, FencedCryptoStorage(storage, fence), publish = false)
                        .also { engine = it }
                },
                scope = scope,
                subkey = subkey,
                usedBefore = { false },
            )
        }
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        val savesBeforeWipe = storage.saveCount

        fence.close() // what the lifecycle does before it wipes
        assertTrue("closing the fence closes the context and zeroes its key", engine!!.pickleKeyIsZeroedForTest())

        release.countDown()
        worker.join(5_000)
        assertFalse(worker.isAlive)
        assertTrue("verification fails once fenced: $outcome", outcome is VerifyOutcome.Failed)
        assertEquals("no local write lands after the fence closed", savesBeforeWipe, storage.saveCount)
        assertThrows(FencedException::class.java) { FencedCryptoStorage(storage, fence).save(CryptoSnapshot()) }
    }

    private fun verifyAsking(storage: InMemoryCryptoStorage, fence: WriteFence, usedBefore: () -> Boolean) = ChatKeyringCrypto.verify(
        fence = fence,
        open = { CryptoEngine.open("chat-u1", server.clientFor("chat-u1"), FencedCryptoStorage(storage, fence), publish = false) },
        scope = scope,
        subkey = subkey,
        usedBefore = usedBefore,
    )

    @Test
    fun aFirstIdentityIsMadeOnlyAfterThePersonSaysTheyAreNew() {
        val storage = InMemoryCryptoStorage()
        var asked = 0
        val refused = verifyAsking(storage, WriteFence()) { asked++; true } as VerifyOutcome.Failed
        assertTrue(refused.message, refused.message!!.startsWith("Nothing was changed."))
        assertNull(server.masterFor("chat-u1"))
        assertEquals("no device is announced either", emptyList<Any>(), server.clientFor("chat-u1").queryKeys(listOf("chat-u1")).devices.values.flatten())

        assertTrue(verifyAsking(storage, WriteFence()) { asked++; false } is VerifyOutcome.Verified)
        assertNotNull(server.masterFor("chat-u1"))
        assertEquals(2, asked)
        // An account with an identity is never asked, on this device or on a new one.
        for (known in listOf(storage, InMemoryCryptoStorage())) {
            assertTrue(verifyAsking(known, WriteFence()) { error("asked") } is VerifyOutcome.Verified)
        }
    }

    @Test
    fun aSignOutEndsTheQuestionAndNothingIsMade() {
        val question = FirstUseQuestion()
        val fence = WriteFence()
        var outcome: VerifyOutcome? = null
        val worker = thread { outcome = verifyAsking(InMemoryCryptoStorage(), fence) { question.ask(fence, "alice") } }
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (question.pending.value == null && System.nanoTime() < end) Thread.sleep(5)
        val open = question.pending.value!!
        fence.close()
        worker.join(5_000)
        assertFalse(worker.isAlive)
        assertTrue("$outcome", outcome is VerifyOutcome.Failed)
        assertNull(question.pending.value)
        open.answer(false) // too late
        assertNull(server.masterFor("chat-u1"))
    }

    private fun waitForQuestion(question: FirstUseQuestion, account: String): FirstUseQuestion.Pending {
        val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (question.pending.value?.account != account && System.nanoTime() < end) Thread.sleep(5)
        return question.pending.value!!.also { assertEquals(account, it.account) }
    }

    @Test
    fun aLateCallOfAnEndedSignInLeavesThePresentQuestionAlone() {
        val question = FirstUseQuestion()
        var answer: Boolean? = null
        val worker = thread { answer = question.ask(WriteFence(), "present") }
        val present = waitForQuestion(question, "present")
        val ended = WriteFence().apply { close() }
        assertThrows(FencedException::class.java) { question.ask(ended, "late") }
        assertTrue(question.pending.value === present)
        present.answer(false)
        worker.join(5_000)
        assertEquals(false, answer)
    }

    @Test
    fun aQuestionThatIsReplacedEndsWithoutAnAnswer() {
        val question = FirstUseQuestion()
        var first: Result<Boolean>? = null
        val worker = thread { first = runCatching { question.ask(WriteFence(), "first") } }
        waitForQuestion(question, "first")
        var second: Boolean? = null
        val other = thread { second = question.ask(WriteFence(), "second") }
        worker.join(5_000)
        assertTrue("$first", first!!.exceptionOrNull() is QuestionReplacedException)
        waitForQuestion(question, "second").answer(true)
        other.join(5_000)
        assertEquals(true, second)
        assertNull(question.pending.value)
    }

    @Test
    fun theFirstAnswerCountsAndClosesTheQuestion() {
        for (usedBefore in listOf(true, false)) {
            val question = FirstUseQuestion()
            var answer: Boolean? = null
            val worker = thread { answer = question.ask(WriteFence(), "alice") }
            val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
            while (question.pending.value == null && System.nanoTime() < end) Thread.sleep(5)
            question.pending.value!!.run { answer(usedBefore); answer(!usedBefore) }
            worker.join(5_000)
            assertEquals(usedBefore, answer)
            assertNull(question.pending.value)
        }
    }

    @Test
    fun fenceWaitsForAWriteInProgressThenRefusesTheNext() {
        val fence = WriteFence()
        val inWrite = CountDownLatch(1)
        val finish = CountDownLatch(1)
        val writes = mutableListOf<String>()
        val writer = thread {
            fence.write {
                inWrite.countDown()
                finish.await(5, TimeUnit.SECONDS)
                writes += "first"
            }
        }
        assertTrue(inWrite.await(5, TimeUnit.SECONDS))
        val closer = thread { fence.close() }
        Thread.sleep(50)
        assertTrue("close waits for the write in progress", closer.isAlive)
        finish.countDown()
        writer.join(5_000)
        closer.join(5_000)
        assertEquals(listOf("first"), writes)
        assertThrows(FencedException::class.java) { fence.write { writes += "second" } }
    }
}

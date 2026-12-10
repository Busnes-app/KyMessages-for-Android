package org.kysecurity.messages.keyring

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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

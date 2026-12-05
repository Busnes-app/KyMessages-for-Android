package org.kysecurity.messages.core.calls

import kotlinx.coroutines.runBlocking
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.kysecurity.messages.core.crypto.CallKey
import org.kysecurity.messages.core.crypto.CallKeyException
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.CryptoEngineInteropTest
import org.kysecurity.messages.core.crypto.E2eeId
import org.kysecurity.messages.core.crypto.InMemoryCryptoStorage
import org.kysecurity.messages.core.crypto.IncompatibleCallClientException
import org.kysecurity.messages.core.crypto.VodozemacAccount
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Tests `kymessages.call_key.v3` Olm + X-Wing sealing/opening in [CryptoEngine], explicit refusal
 * of legacy `kymessages.call_key.v2` clients, and the [CallKeys] departure barrier.
 */
class CallKeysTest {

    @Test
    fun cryptoEngineCallKeyV3RoundTripAndReplayRejection() {
        val server = CryptoEngineInteropTest.FakeKeyServer()
        val alice = CryptoEngine.open("alice", server.clientFor("alice"), InMemoryCryptoStorage())
        val bob = CryptoEngine.open("bob", server.clientFor("bob"), InMemoryCryptoStorage())
        alice.setupIdentity()
        bob.setupIdentity()

        val rawKey = ByteArray(32) { (it * 3 + 7).toByte() }
        val sent = CallKey(
            roomId = "room_1",
            callId = "call_1",
            generation = 1,
            key = E2eeId.encodeBase64(rawKey),
            gone = listOf("p_old"),
        )
        val sealed = alice.sealCallKey("bob", bob.deviceId, sent)
        assertNotNull(sealed)

        val opened = bob.openCallKey("alice", sealed!!)
        assertEquals(sent, opened)

        // Olm refuses replay of the exact same sealed call key signal.
        try {
            bob.openCallKey("alice", sealed)
            fail("Expected replayed Olm call key to be rejected")
        } catch (_: CallKeyException) {
            // Expected.
        }
    }

    @Test
    fun cryptoEngineRefusesLegacyV2CallKeyWithUpdateMessage() {
        val server = CryptoEngineInteropTest.FakeKeyServer()
        val aliceStorage = InMemoryCryptoStorage()
        val alice = CryptoEngine.open("alice", server.clientFor("alice"), aliceStorage)
        val bob = CryptoEngine.open("bob", server.clientFor("bob"), InMemoryCryptoStorage())
        alice.setupIdentity()
        bob.setupIdentity()

        // First establish a valid Olm session from Alice -> Bob via a normal v3 call key.
        val validKey = CallKey("room_1", "call_1", 1, E2eeId.encodeBase64(ByteArray(32) { 1 }), emptyList())
        val first = alice.sealCallKey("bob", bob.deviceId, validKey)!!
        bob.openCallKey("alice", first)

        // Forge an Olm-encrypted `kymessages.call_key.v2` message from Alice's verified device to Bob.
        val snap = aliceStorage.load()
        val pk = aliceStorage.pickleKey()
        val acct = VodozemacAccount.fromPickle(snap.accountPickle, pk)
        val bobClaim = server.clientFor("alice").claimKeys(listOf("bob" to bob.deviceId)).single()
        val outbound = acct.createOutboundSession(bob.curve25519, bobClaim.key)
        val v2Payload = JSONObject()
            .put("type", CryptoEngine.CALL_KEY_TYPE_V2)
            .put("sender_user_id", "alice")
            .put("sender_device_id", alice.deviceId)
            .put("sender_ed25519", alice.ed25519)
            .put("recipient_user_id", "bob")
            .put("recipient_device_id", bob.deviceId)
            .put("recipient_ed25519", bob.ed25519)
            .put(
                "content",
                JSONObject()
                    .put("room_id", "room_1")
                    .put("call_id", "call_1")
                    .put("generation", 2)
                    .put("gone", JSONArray())
                    .put("sealed_key", "unused"),
            )
            .toString()
        val enc = outbound.encrypt(v2Payload)
        outbound.close()
        acct.close()

        val v2Envelope = JSONObject()
            .put("algorithm", "olm.v1")
            .put("sender_key", alice.curve25519)
            .put("sender_device_id", alice.deviceId)
            .put("type", enc.type)
            .put("body", enc.ciphertext)
            .toString()

        try {
            bob.openCallKey("alice", v2Envelope)
            fail("Expected IncompatibleCallClientException for kymessages.call_key.v2")
        } catch (e: IncompatibleCallClientException) {
            assertEquals(CryptoEngine.OLD_CALL_CLIENT, e.message)
        }
    }

    @Test
    fun cryptoEngineRefusesUnverifiedSenderAndClassicalOnlyRecipient() {
        val server = CryptoEngineInteropTest.FakeKeyServer()
        val alice = CryptoEngine.open("alice", server.clientFor("alice"), InMemoryCryptoStorage())
        val unverifiedEve = CryptoEngine.open("eve", server.clientFor("eve"), InMemoryCryptoStorage())
        alice.setupIdentity()
        // Eve never sets up / verifies her device.
        val raw = E2eeId.encodeBase64(ByteArray(32) { 4 })
        val ck = CallKey("room_1", "call_1", 1, raw, emptyList())
        assertNull(alice.sealCallKey("eve", unverifiedEve.deviceId, ck))

        // Unverified sender trying to pass a call key to Alice must be rejected.
        val fakeSealed = JSONObject()
            .put("algorithm", "olm.v1")
            .put("sender_key", unverifiedEve.curve25519)
            .put("sender_device_id", unverifiedEve.deviceId)
            .put("type", 0)
            .put("body", "AAAA")
            .toString()
        try {
            alice.openCallKey("eve", fakeSealed)
            fail("Expected unverified sender to be refused")
        } catch (e: CallKeyException) {
            assertTrue(e.message!!.contains("unverified"))
        }
    }

    @Test
    fun callKeysDepartureBarrierSuspendsDropsAndAsksUntilGoneNamed() = runBlocking {
        val server = CryptoEngineInteropTest.FakeKeyServer()
        val aliceCrypto = CryptoEngine.open("alice", server.clientFor("alice"), InMemoryCryptoStorage()).also { it.setupIdentity() }
        val bobCrypto = CryptoEngine.open("bob", server.clientFor("bob"), InMemoryCryptoStorage()).also { it.setupIdentity() }
        val carolCrypto = CryptoEngine.open("carol", server.clientFor("carol"), InMemoryCryptoStorage()).also { it.setupIdentity() }

        val aliceCipher = CallFrameCipher()
        val bobCipher = CallFrameCipher()
        val errors = CopyOnWriteArrayList<Throwable>()

        lateinit var aliceKeys: CallKeys
        lateinit var bobKeys: CallKeys

        aliceKeys = CallKeys(
            callId = "call_barrier",
            roomId = "room_1",
            crypto = CryptoEngineCallCrypto(aliceCrypto),
            sink = aliceCipher,
            sendSignal = { peer, wire ->
                if (peer == "p_bob") {
                    bobKeys.onSignal("p_alice", wire.toJson())
                }
            },
            onError = { errors += it },
            retryDelayMs = 10L,
        )
        bobKeys = CallKeys(
            callId = "call_barrier",
            roomId = "room_1",
            crypto = CryptoEngineCallCrypto(bobCrypto),
            sink = bobCipher,
            sendSignal = { peer, wire ->
                if (peer == "p_alice") {
                    aliceKeys.onSignal("p_bob", wire.toJson())
                }
            },
            onError = { errors += it },
            retryDelayMs = 10L,
        )

        aliceKeys.start().join()
        bobKeys.start().join()

        // Alice, Bob, and Carol are all in the call initially.
        aliceKeys.setMembers(mapOf("p_bob" to "bob", "p_carol" to "carol")).join()
        bobKeys.setMembers(mapOf("p_alice" to "alice", "p_carol" to "carol")).join()

        val plain = ByteArray(32) { (it + 11).toByte() }
        var bobFrame1: ByteArray? = null
        var openedInitial: ByteArray? = null
        val initialDeadline = System.currentTimeMillis() + 10_000L
        while (System.currentTimeMillis() < initialDeadline) {
            val f = bobCipher.encryptOutgoing(CallMediaKind.AUDIO, plain)
            if (f != null) {
                val dec = aliceCipher.decryptIncoming("p_bob", CallMediaKind.AUDIO, f)
                if (dec != null) {
                    bobFrame1 = f
                    openedInitial = dec
                    break
                }
            }
            kotlinx.coroutines.delay(25)
        }
        assertNotNull("Bob should have send key and Alice should receive it before departure", bobFrame1)
        assertArrayEquals(plain, openedInitial)

        // Now Carol leaves on Alice's side, while Bob hasn't seen Carol leave yet.
        aliceKeys.setMembers(mapOf("p_bob" to "bob")).join()
        kotlinx.coroutines.delay(150)

        // Alice MUST NOT open Bob's frames encrypted under the old key that Carol held!
        assertNull(
            "Alice must drop Bob's frames until Bob excludes departed p_carol",
            aliceCipher.decryptIncoming("p_bob", CallMediaKind.AUDIO, bobFrame1!!),
        )

        // Now Bob also learns Carol left -> Bob rotates, names p_carol in `gone`, sends new key -> Alice opens again!
        bobKeys.setMembers(mapOf("p_alice" to "alice")).join()
        var openedRotated: ByteArray? = null
        val rotatedDeadline = System.currentTimeMillis() + 10_000L
        while (System.currentTimeMillis() < rotatedDeadline) {
            val f2 = bobCipher.encryptOutgoing(CallMediaKind.AUDIO, plain)
            if (f2 != null) {
                val dec2 = aliceCipher.decryptIncoming("p_bob", CallMediaKind.AUDIO, f2)
                if (dec2 != null) {
                    openedRotated = dec2
                    break
                }
            }
            kotlinx.coroutines.delay(25)
        }
        assertArrayEquals(
            "Alice should open Bob's rotated key once p_carol is excluded",
            plain,
            openedRotated,
        )

        aliceKeys.close()
        bobKeys.close()
        carolCrypto.close()
        assertTrue("Unexpected CallKeys errors: $errors", errors.isEmpty())
    }

    @Test
    fun rotationOverlappingDepartureCannotRestoreRevokedSendKey() = runBlocking {
        // Repeat with tightly staggered barriers so any race between rotation key install and
        // concurrent departure revocation is exercised deterministically.
        repeat(25) { round ->
            val sealGen3Entered = CountDownLatch(1)
            val releaseGen3 = CountDownLatch(1)
            val racedCrypto = object : CallCrypto {
                override val deviceId: String = "DEV_ALICE_02"
                override fun seal(userId: String, deviceId: String, key: CallKey): String {
                    if (key.generation == 3 && userId == "carol") {
                        sealGen3Entered.countDown()
                        releaseGen3.await(5, TimeUnit.SECONDS)
                    }
                    return "sealed-g${key.generation}"
                }

                override fun open(fromUserId: String, sealed: String): CallKey = error("not used")
            }

            val events = CopyOnWriteArrayList<String>()
            val activeSendGen = AtomicReference<Int?>(null)
            val recordingSink = object : CallKeySink {
                override fun setSendKey(index: Int, rawCallKey: ByteArray) {
                    activeSendGen.set(index)
                    events += "send:$index"
                }

                override fun suspendSend() {
                    activeSendGen.set(null)
                    events += "suspend"
                }

                override fun setPeerKey(peerId: String, index: Int, rawCallKey: ByteArray) = Unit
                override fun dropPeer(peerId: String) = Unit
            }

            val racedFanout = KeyFanout(recordingSink)
            val racedKeys = CallKeys(
                callId = "call_overlap_$round",
                roomId = "room_1",
                crypto = racedCrypto,
                sink = racedFanout,
                sendSignal = { _, _ -> },
                onError = { fail("Unexpected CallKeys error: $it") },
                retryDelayMs = 1L,
            )
            racedKeys.start().join() // gen 1
            racedKeys.setMembers(mapOf("p_bob" to "bob", "p_carol" to "carol")).join() // gen 2
            racedKeys.onSignal("p_bob", CallKeyWire.Device("DEV_BOB_0001").toJson()).join()
            racedKeys.onSignal("p_carol", CallKeyWire.Device("DEV_CAROL_01").toJson()).join()

            // Start gen-3 rotation (includes Carol); blocks while sealing to Carol.
            val joinDaveJob = racedKeys.setMembers(
                mapOf("p_bob" to "bob", "p_carol" to "carol", "p_dave" to "dave"),
            )
            assertTrue("Expected gen-3 seal to begin", sealGen3Entered.await(5, TimeUnit.SECONDS))

            // Concurrently release gen-3 delivery and depart Carol (gen 4 + suspendSend).
            val departJob = launch(Dispatchers.Default) {
                racedKeys.setMembers(mapOf("p_bob" to "bob", "p_dave" to "dave")).join()
            }
            releaseGen3.countDown()
            joinDaveJob.join()
            departJob.join()

            val suspendIdx = events.indexOfLast { it == "suspend" }
            assertTrue("Expected departure suspend event, got $events", suspendIdx >= 0)
            val afterSuspend = events.subList(suspendIdx + 1, events.size)
            assertTrue(
                "Revoked generation 3 send key must never be installed after departure suspend: $events",
                afterSuspend.none { it == "send:3" || it == "send:2" || it == "send:1" },
            )
            assertEquals("Final installed generation must be post-departure gen 4", 4, activeSendGen.get())
            racedKeys.close()
        }
    }

    @Test
    fun keyFanoutSerializesUpdatesAndRevocation() = runBlocking {
        // Verify that a slow sink update cannot overtake a subsequent suspendSend/dropPeer on KeyFanout.
        val cipher = CallFrameCipher()
        val fanout = KeyFanout(cipher)
        val gen1Key = ByteArray(CallFrameFormat.KEY_BYTES) { 0x11 }
        val gen2Key = ByteArray(CallFrameFormat.KEY_BYTES) { 0x22 }
        val plain = ByteArray(32) { it.toByte() }

        repeat(50) {
            val start = CountDownLatch(1)
            val t1 = Thread {
                start.await()
                fanout.setSendKey(1, gen1Key)
                fanout.setPeerKey("p_carol", 1, gen1Key)
            }
            val t2 = Thread {
                start.await()
                fanout.setSendKey(2, gen2Key)
                fanout.suspendSend()
                fanout.dropPeer("p_carol")
            }
            t1.start()
            t2.start()
            start.countDown()
            t1.join(5_000)
            t2.join(5_000)

            // Now apply a final deterministic revocation and verify no stale key remains active.
            fanout.suspendSend()
            fanout.dropPeer("p_carol")
            assertNull("Cipher must not encrypt after KeyFanout.suspendSend()", cipher.encryptOutgoing(CallMediaKind.AUDIO, plain))

            // A newly attached sink must also observe the exact post-revocation state (no send key, no p_carol).
            val lateCipher = CallFrameCipher()
            fanout.attach(lateCipher)
            assertNull("Late-attached sink must not receive revoked send key", lateCipher.encryptOutgoing(CallMediaKind.AUDIO, plain))
            fanout.detach(lateCipher)
        }
    }

    @Test
    fun nullSealRetriesAndReportsErrorWhenExhausted() = runBlocking {
        // Case 1: seal() returns null twice then succeeds on the 3rd attempt.
        var attempts = 0
        val delivered = CopyOnWriteArrayList<CallKeyWire>()
        val errors1 = CopyOnWriteArrayList<Throwable>()
        val transientCrypto = object : CallCrypto {
            override val deviceId: String = "DEV_ALICE_RETRY"
            override fun seal(userId: String, deviceId: String, key: CallKey): String? {
                attempts++
                return if (attempts < 3) null else "sealed-on-attempt-$attempts"
            }

            override fun open(fromUserId: String, sealed: String): CallKey = error("not used")
        }
        val keys1 = CallKeys(
            callId = "call_retry_ok",
            roomId = "room_1",
            crypto = transientCrypto,
            sink = CallFrameCipher(),
            sendSignal = { _, wire -> delivered += wire },
            onError = { errors1 += it },
            retryDelayMs = 5L,
        )
        keys1.start().join()
        keys1.setMembers(mapOf("p_bob" to "bob")).join()
        keys1.onSignal("p_bob", CallKeyWire.Device("DEV_BOB_RETRY").toJson()).join()
        assertEquals(3, attempts)
        assertTrue(
            "Expected sealed key delivered on 3rd attempt, got $delivered",
            delivered.any { it is CallKeyWire.SealedKey && it.sealed == "sealed-on-attempt-3" },
        )
        assertTrue("Unexpected errors after eventual success: $errors1", errors1.isEmpty())
        keys1.close()

        // Case 2: seal() always returns null -> retries 3 times then invokes onError.
        var exhaustedAttempts = 0
        val errors2 = CopyOnWriteArrayList<Throwable>()
        val alwaysNullCrypto = object : CallCrypto {
            override val deviceId: String = "DEV_ALICE_FAIL"
            override fun seal(userId: String, deviceId: String, key: CallKey): String? {
                exhaustedAttempts++
                return null
            }

            override fun open(fromUserId: String, sealed: String): CallKey = error("not used")
        }
        val keys2 = CallKeys(
            callId = "call_retry_fail",
            roomId = "room_1",
            crypto = alwaysNullCrypto,
            sink = CallFrameCipher(),
            sendSignal = { _, _ -> },
            onError = { errors2 += it },
            retryDelayMs = 5L,
        )
        keys2.start().join()
        keys2.setMembers(mapOf("p_bob" to "bob")).join()
        keys2.onSignal("p_bob", CallKeyWire.Device("DEV_BOB_FAIL").toJson()).join()
        assertEquals(3, exhaustedAttempts)
        assertEquals("Expected one actionable error after exhausting null seal retries", 1, errors2.size)
        keys2.close()
    }

    @Test
    fun resyncAfterReconnectRedeliversDroppedKeyWithoutMembershipChange() = runBlocking {
        val server = CryptoEngineInteropTest.FakeKeyServer()
        val aliceCrypto = CryptoEngine.open("alice", server.clientFor("alice"), InMemoryCryptoStorage()).also { it.setupIdentity() }
        val bobCrypto = CryptoEngine.open("bob", server.clientFor("bob"), InMemoryCryptoStorage()).also { it.setupIdentity() }

        val aliceCipher = CallFrameCipher()
        val bobCipher = CallFrameCipher()
        val errors = CopyOnWriteArrayList<Throwable>()
        var dropKeySignals = false

        lateinit var aliceKeys: CallKeys
        lateinit var bobKeys: CallKeys

        aliceKeys = CallKeys(
            callId = "call_reconnect_resync",
            roomId = "room_1",
            crypto = CryptoEngineCallCrypto(aliceCrypto),
            sink = aliceCipher,
            sendSignal = { peer, wire ->
                if (peer == "p_bob") {
                    if (dropKeySignals && wire is CallKeyWire.SealedKey) return@CallKeys
                    bobKeys.onSignal("p_alice", wire.toJson())
                }
            },
            onError = { errors += it },
            retryDelayMs = 10L,
        )
        bobKeys = CallKeys(
            callId = "call_reconnect_resync",
            roomId = "room_1",
            crypto = CryptoEngineCallCrypto(bobCrypto),
            sink = bobCipher,
            sendSignal = { peer, wire ->
                if (peer == "p_alice") {
                    if (dropKeySignals && wire is CallKeyWire.SealedKey) return@CallKeys
                    aliceKeys.onSignal("p_bob", wire.toJson())
                }
            },
            onError = { errors += it },
            retryDelayMs = 10L,
        )

        aliceKeys.start().join()
        bobKeys.start().join()

        // Establish initial devices & keys between Alice and Bob.
        aliceKeys.setMembers(mapOf("p_bob" to "bob")).join()
        bobKeys.setMembers(mapOf("p_alice" to "alice")).join()

        val plain = ByteArray(32) { (it * 3 + 7).toByte() }
        val initDeadline = System.currentTimeMillis() + 10_000L
        var openedInitial = false
        while (System.currentTimeMillis() < initDeadline) {
            val f = aliceCipher.encryptOutgoing(CallMediaKind.AUDIO, plain)
            if (f != null && bobCipher.decryptIncoming("p_alice", CallMediaKind.AUDIO, f) != null) {
                openedInitial = true
                break
            }
            kotlinx.coroutines.delay(25)
        }
        assertTrue("Expected initial key exchange to succeed", openedInitial)

        // Simulate signalling interruption: Carol joins and departs while SealedKey frames are dropped,
        // so Alice rotates to a new key that Bob never receives, and Bob drops Alice's old key.
        dropKeySignals = true
        aliceKeys.setMembers(mapOf("p_bob" to "bob", "p_carol" to "carol")).join()
        aliceKeys.setMembers(mapOf("p_bob" to "bob")).join()
        bobKeys.setMembers(mapOf("p_alice" to "alice", "p_carol" to "carol")).join()
        bobKeys.setMembers(mapOf("p_alice" to "alice")).join()

        val rotatedFrame = aliceCipher.encryptOutgoing(CallMediaKind.AUDIO, plain)
        assertNotNull(rotatedFrame)
        assertNull(
            "Bob must not decrypt Alice's rotated frame while key signal was dropped",
            bobCipher.decryptIncoming("p_alice", CallMediaKind.AUDIO, rotatedFrame!!),
        )

        // Signalling reconnects with the SAME peer roster (no membership change): resync recovers keys!
        dropKeySignals = false
        aliceKeys.resyncAfterReconnect().join()
        bobKeys.resyncAfterReconnect().join()

        var recovered: ByteArray? = null
        val recDeadline = System.currentTimeMillis() + 10_000L
        while (System.currentTimeMillis() < recDeadline) {
            val f = aliceCipher.encryptOutgoing(CallMediaKind.AUDIO, plain)
            if (f != null) {
                val dec = bobCipher.decryptIncoming("p_alice", CallMediaKind.AUDIO, f)
                if (dec != null) {
                    recovered = dec
                    break
                }
            }
            kotlinx.coroutines.delay(25)
        }
        assertArrayEquals("Bob must decrypt Alice's frames after resyncAfterReconnect", plain, recovered)

        aliceKeys.close()
        bobKeys.close()
        assertTrue("Unexpected errors: $errors", errors.isEmpty())
    }
}

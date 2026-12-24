package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * KM-2 H3: a verified mark lives in the synced pin set, so every one of the user's devices (web
 * too) shows it; the newest mark wins and a changed key reads as not verified again.
 */
class VerifiedMarkSyncTest {
    private val server = CryptoEngineInteropTest.FakeKeyServer()
    private val phoneStorage = InMemoryCryptoStorage()
    private val phone = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), phoneStorage)
    private val tablet = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
    private val bob = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage())
    private val bobFp: String
    private val aliceFp: String

    init {
        val alice = phone.setupIdentity()
        aliceFp = alice.fingerprintHex
        bobFp = bob.setupIdentity().fingerprintHex
        phone.encryptRoomMessage("rm_v", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_v", "text", "pins bob"))
        tablet.restoreWithRecoveryKey(alice.recoveryKey)
    }

    private fun CryptoEngine.bobKey() = contactKeys().single { it.userId == "usr_bob" }

    @Test
    fun markAndUnmarkSyncBetweenDevicesAndAKeyChangeClearsIt() {
        assertEquals(ContactKey("usr_bob", aliceFp, bobFp, false), tablet.bobKey())

        phone.markContactVerified("usr_bob", bobFp, true)
        assertTrue(phone.bobKey().verified)
        assertTrue(tablet.bobKey().verified)
        assertFalse("the mark is sealed, never in the clear", server.masterFor("usr_alice")!!.pinsSealed.contains("verified"))

        tablet.markContactVerified("usr_bob", bobFp, false)
        assertFalse(phone.bobKey().verified)

        phone.markContactVerified("usr_bob", bobFp, true)
        try {
            phone.markContactVerified("usr_bob", "ab".repeat(32), true)
            fail("a mark on another key must be refused")
        } catch (_: IdentityMismatchException) {
        }

        // Bob's key changes: no number to compare while it is pending; once accepted, the new key
        // reads as not verified on both devices.
        val bobV2 = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage()).setupIdentity(reset = true)
        assertRefusedForAChangedIdentity { tablet.encryptRoomMessage("rm_v", listOf("usr_alice", "usr_bob"), RoomMessageInner("rm_v", "text", "sees v2")) }
        assertTrue(tablet.contactKeys().none { it.userId == "usr_bob" })
        tablet.acceptIdentityChange("usr_bob", bobFp, bobV2.fingerprintHex)
        assertEquals(ContactKey("usr_bob", aliceFp, bobV2.fingerprintHex, false), tablet.bobKey())
        assertEquals(ContactKey("usr_bob", aliceFp, bobV2.fingerprintHex, false), phone.bobKey())
    }

    @Test
    fun readsAMarkChatWebWroteAndKeepsItWhenWriting() {
        // The set exactly as web/src/crypto/identity.ts writes it (JSON.stringify of its records).
        val seed = E2eeId.decodeBase64(phoneStorage.load().localIdentity!!.masterSeedBase64)
        val m = server.masterFor("usr_alice")!!
        val web = """{"usr_bob":{"fingerprint":"$bobFp","n":1,"accepted":false,"verified":true,"vn":3}}"""
        val next = m.pinsCounter + 1
        server.setMasterFor(
            "usr_alice",
            m.copy(pinsCounter = next, pinsSealed = E2eeId.encodeBase64(E2eeId.sealPins(seed, "tenant_interop", "usr_alice", next, web.toByteArray()))),
        )
        assertTrue(tablet.bobKey().verified)

        // An Android write keeps the mark and its count in the shape web reads.
        tablet.markContactVerified("usr_bob", bobFp, false)
        val after = server.masterFor("usr_alice")!!
        val set = JSONObject(String(E2eeId.openPins(seed, "tenant_interop", "usr_alice", after.pinsCounter, E2eeId.decodeBase64(after.pinsSealed))))
        val rec = set.getJSONObject("usr_bob")
        assertEquals(false, rec.get("verified"))
        assertEquals(4, rec.getInt("vn"))
        assertFalse(phone.bobKey().verified)
    }

    @Test
    fun aTieThatDisagreesReadsAsNotVerified() {
        val seed = E2eeId.decodeBase64(phoneStorage.load().localIdentity!!.masterSeedBase64)
        phone.markContactVerified("usr_bob", bobFp, true) // vn 1 here and on the server
        val m = server.masterFor("usr_alice")!!
        val other = """{"usr_bob":{"fingerprint":"$bobFp","n":1,"accepted":false,"verified":false,"vn":1}}"""
        val next = m.pinsCounter + 1
        server.setMasterFor(
            "usr_alice",
            m.copy(pinsCounter = next, pinsSealed = E2eeId.encodeBase64(E2eeId.sealPins(seed, "tenant_interop", "usr_alice", next, other.toByteArray()))),
        )
        assertFalse(phone.bobKey().verified)
    }
}

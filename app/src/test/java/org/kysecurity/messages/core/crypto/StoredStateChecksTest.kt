package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.AuthApiException
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.keyring.ChatKeyringCrypto

/** What this device stores for good, and what it says about itself, rests on its own checks. */
class StoredStateChecksTest {
    private val server = CryptoEngineInteropTest.FakeKeyServer()
    private val aliceStorage = InMemoryCryptoStorage()

    /** Alice's server, with answers a test can change. */
    private inner class AliceServer(inner: KeyServerClient = server.clientFor("usr_alice")) : KeyServerClient by inner {
        private val real = inner
        val extraMail = ArrayDeque<InboundToDeviceMessage>()
        var master: (GetMasterResponse) -> GetMasterResponse = { it }
        var query: (KeyQueryBatch) -> KeyQueryBatch = { it }
        var pinsAnswer: ((Long) -> Long)? = null
        var masterPuts = 0
        var deviceSignings = 0

        val sharing = mutableListOf<String>()
        var pairingRefusal: AuthApiException? = null

        override fun startPairing(deviceId: String): PairingStartResponse {
            pairingRefusal?.let { throw it }
            sharing += "start"
            return real.startPairing(deviceId)
        }
        override fun sealPairing(pairingId: String, deviceId: String, sealed: String) {
            pairingRefusal?.let { throw it }
            sharing += "seal"
            real.sealPairing(pairingId, deviceId, sealed)
        }

        override fun signDevice(deviceId: String, version: Long, signature: String, xwingKey: String?) {
            real.signDevice(deviceId, version, signature, xwingKey)
            deviceSignings++
        }

        override fun fetchToDevice(deviceId: String, after: Long) =
            if (extraMail.isNotEmpty()) listOf(extraMail.removeFirst()) + real.fetchToDevice(deviceId, after) else real.fetchToDevice(deviceId, after)
        override fun getMaster() = master(real.getMaster())
        override fun queryKeys(userIds: List<String>) = query(real.queryKeys(userIds))
        override fun putPins(version: Long, expectedCounter: Long, sealed: String, signature: String): Long {
            val counter = real.putPins(version, expectedCounter, sealed, signature)
            return pinsAnswer?.invoke(counter) ?: counter
        }
        override fun putMaster(
            expectedVersion: Long,
            masterKey: String,
            selfSignature: String,
            backupPublicKey: String,
            backupSignature: String,
            wrappedMasterKey: String,
            wrappedBackupKey: String,
        ): Long {
            masterPuts++
            return real.putMaster(expectedVersion, masterKey, selfSignature, backupPublicKey, backupSignature, wrappedMasterKey, wrappedBackupKey)
        }
    }

    private val aliceServer = AliceServer()
    private val alice = CryptoEngine.open("usr_alice", aliceServer, aliceStorage)
    private val bob = CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage())
    private val bobPin get() = "usr_bob\n${bob.deviceId}"
    private fun edit(change: (CryptoSnapshot) -> Unit) = aliceStorage.save(aliceStorage.load().also(change))
    private val members = listOf("usr_alice", "usr_bob")

    private fun CryptoEngine.send(text: String) = encryptRoomMessage("rm", members, RoomMessageInner("rm", "text", text))

    private fun assertAliceReads(text: String, env: String) {
        alice.receiveToDevice()
        val r = alice.decryptRoomMessage(SealedRoomMessage("msg_$text", "rm", "usr_bob", env))
        assertTrue("$r", r is DecryptedMessageResult.Decrypted)
        assertEquals(text, (r as DecryptedMessageResult.Decrypted).inner.body)
    }

    /** Mail in Bob's name from [account], which claims Bob's device ID; [body] makes the Olm message. */
    private fun mailAsBob(account: VodozemacAccount, body: (VodozemacAccount) -> OlmCiphertext): InboundToDeviceMessage {
        val keys = DeviceKeyRecord(
            bob.deviceId,
            account.curve25519,
            account.ed25519,
            account.sign(TrustEvaluator.deviceSelfSignedString("usr_bob", bob.deviceId, account.curve25519, account.ed25519)),
        )
        val olm = body(account)
        return InboundToDeviceMessage(
            id = 1_000_000L,
            senderUserId = "usr_bob",
            senderDeviceId = bob.deviceId,
            senderKeys = keys,
            type = CryptoEngine.ROOM_KEY_TYPE,
            content = JSONObject().put("algorithm", "olm.v1").put("sender_key", account.curve25519)
                .put("type", olm.type).put("body", olm.ciphertext).toString(),
            sentAt = 0L,
        )
    }

    /** An Olm message to Alice that opens and is addressed correctly, carrying a room key. */
    private fun completeRoomKey(account: VodozemacAccount): OlmCiphertext {
        val otk = server.clientFor("usr_bob").claimKeys(listOf("usr_alice" to alice.deviceId)).single()
        val group = VodozemacGroupSession.create()
        return account.createOutboundSession(alice.curve25519, otk.key).use { olm ->
            olm.encrypt(
                JSONObject().put("type", CryptoEngine.ROOM_KEY_TYPE)
                    .put("sender_user_id", "usr_bob").put("sender_device_id", bob.deviceId).put("sender_ed25519", account.ed25519)
                    .put("recipient_user_id", "usr_alice").put("recipient_device_id", alice.deviceId).put("recipient_ed25519", alice.ed25519)
                    .put(
                        "content",
                        JSONObject().put("room_id", "rm").put("session_id", group.sessionId)
                            .put("session_key", group.sessionKey).put("device_id", bob.deviceId),
                    ).toString(),
            )
        }.also { group.close() }
    }

    private fun setUpBoth() {
        alice.setupIdentity()
        bob.setupIdentity()
    }

    @Test
    fun mailThatDoesNotOpenStoresNoSenderKey() {
        setUpBoth()
        VodozemacAccount.create().use { other -> aliceServer.extraMail += mailAsBob(other) { OlmCiphertext(0, "AAAA") } }
        alice.receiveToDevice()
        assertTrue(aliceStorage.load().devicePins.isEmpty())
        assertAliceReads("hello", bob.send("hello"))
    }

    @Test
    fun aSenderKeyNoIdentitySignedIsNotStoredEvenWhenItsMailOpens() {
        setUpBoth()
        VodozemacAccount.create().use { other -> aliceServer.extraMail += mailAsBob(other, ::completeRoomKey) }
        alice.receiveToDevice()
        assertTrue(aliceStorage.load().devicePins.isEmpty())
        assertAliceReads("hello", bob.send("hello"))
        bob.receiveToDevice()
        alice.send("back")
        assertEquals(1, server.mailboxSize("usr_bob", bob.deviceId))
    }

    @Test
    fun aSignedKeyReplacesAStoredOneThatNothingVouchedFor() {
        setUpBoth()
        edit { it.devicePins[bobPin] = DevicePin("other", "other") }
        assertAliceReads("hello", bob.send("hello"))
        assertEquals(DevicePin(bob.curve25519, bob.ed25519, vouched = true), aliceStorage.load().devicePins[bobPin])
    }

    @Test
    fun aStoredKeyTheIdentitySignedIsNeverReplaced() {
        setUpBoth()
        val pin = DevicePin("other", "other", vouched = true)
        edit { it.devicePins[bobPin] = pin }
        val env = bob.send("hello")
        alice.receiveToDevice()
        assertTrue(alice.decryptRoomMessage(SealedRoomMessage("m", "rm", "usr_bob", env)) is DecryptedMessageResult.WaitingForKey)
        assertEquals(pin, aliceStorage.load().devicePins[bobPin])
    }

    private val scope = KeyringSubkeyScope("https://id.example", "org", "sub_alice", "client", "1", 1)
    private fun unlock(engine: CryptoEngine) = ChatKeyringCrypto.unlockOrProvision(engine, scope, ByteArray(32) { 7 }) { false }

    @Test
    fun aKnownIdentityMissingOnTheServerIsNeverReplacedByANewOne() {
        unlock(alice)
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
        val before = aliceStorage.load().localIdentity
        aliceServer.master = { it.copy(master = null) }

        assertEquals(IdentityState.IDENTITY_MISSING, alice.identityStatus().state)
        assertThrows(IdentityMissingException::class.java) { unlock(alice) }
        assertThrows(IdentityMissingException::class.java) { alice.setupIdentity() }
        // An organization the server names differently is no reason either.
        aliceServer.master = { GetMasterResponse("tenant_other", null) }
        assertThrows(IdentityMissingException::class.java) { unlock(alice) }
        assertEquals(1, aliceServer.masterPuts)
        assertEquals(before, aliceStorage.load().localIdentity)

        aliceServer.master = { it }
        assertEquals(0, unlock(alice))
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
    }

    @Test
    fun aWrongPinCountInOneAnswerStopsNothingLater() {
        setUpBoth()
        aliceServer.pinsAnswer = { Long.MAX_VALUE }
        runCatching { alice.send("one") }
        aliceServer.pinsAnswer = null
        alice.send("two")
        assertAliceReads("hello", bob.send("hello"))
    }

    @Test
    fun aWrongPinCountStoredByAnEarlierVersionIsForgottenOnce() {
        setUpBoth()
        alice.send("one")
        val snap = aliceStorage.load()
        val mark = snap.pinsMarks.keys.single()
        snap.pinsMarks[mark] = Long.MAX_VALUE
        val old = JSONObject(snap.toJsonString()).apply { remove("pins_marks_checked") }.toString()
        val read = CryptoSnapshot.fromJsonString(old)
        assertTrue(read.pinsMarks.isEmpty())
        aliceStorage.save(read)
        alice.send("two")

        val now = aliceStorage.load()
        assertEquals(server.masterFor("usr_alice")!!.pinsCounter, now.pinsMarks[mark])
    }

    @Test
    fun anAbsurdVersionOrListNumberIsRefusedAndTheNextTryWorks() {
        server.forceReserveEpoch = Long.MAX_VALUE
        assertThrows(IdentityMismatchException::class.java) { alice.setupIdentity() }
        assertEquals(null, server.masterFor("usr_alice")!!.deviceList)
        server.forceReserveEpoch = null
        alice.setupIdentity()
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
    }

    @Test
    fun verifiedIsShownOnlyAfterThisDevicesOwnCheck() {
        setUpBoth()
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
        val real = server.masterFor("usr_alice")!!

        // A list nobody signed for these IDs.
        fun list(change: (SignedDeviceList) -> SignedDeviceList?) {
            aliceServer.master = { r -> r.copy(master = r.master!!.let { it.copy(deviceList = change(it.deviceList!!)) }) }
            aliceServer.query = { b -> b.copy(masterKeys = b.masterKeys.mapValues { (_, m) -> m.copy(deviceList = m.deviceList?.let(change)) }) }
        }
        list { it.copy(deviceIds = (it.deviceIds + "zz_other").sorted()) }
        assertEquals(IdentityState.UNVERIFIED, alice.identityStatus().state)
        list { null }
        assertEquals(IdentityState.UNVERIFIED, alice.identityStatus().state)

        // This device's own signature is gone or its keys are others.
        list { it }
        aliceServer.query = { b -> b.copy(devices = b.devices.mapValues { (_, l) -> l.map { it.copy(masterSignature = "", xwingKey = "") } }) }
        assertEquals(IdentityState.UNVERIFIED, alice.identityStatus().state)
        aliceServer.query = { it }
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
        assertEquals(real, server.masterFor("usr_alice"))
    }

    @Test
    fun aDeviceIsCheckedAgainRightBeforeItSharesKeysOrSignsAMark() {
        setUpBoth()
        alice.send("pins bob")
        val bobFp = aliceStorage.load().pinRecords.getValue("usr_bob").fingerprint
        val tablet = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        val offer = alice.offerQrVerification()
        tablet.joinQrVerification(offer.qrText)
        val peer = alice.pollQrVerification(offer)!!
        val actions = mapOf(
            "offer" to { alice.offerQrVerification(); Unit },
            "approve" to { alice.approveQrVerification(offer, peer) },
            "accept" to { alice.acceptIdentityChange("usr_bob", bobFp, "ab".repeat(32)) },
            "mark" to { alice.markContactVerified("usr_bob", bobFp, true) },
        )
        aliceServer.sharing.clear()
        val before = server.masterFor("usr_alice")

        for ((name, action) in actions) {
            aliceServer.query = { b -> b.copy(devices = b.devices.mapValues { (_, l) -> l.map { it.copy(masterSignature = "", xwingKey = "") } }) }
            assertEquals(name, CryptoEngine.NO_LONGER_VERIFIED, assertThrows(name, NotVerifiedException::class.java) { action() }.message)
            aliceServer.query = { throw java.io.IOException("offline") }
            assertThrows(name, VerificationCheckFailedException::class.java) { action() }
            aliceServer.query = { it }
        }
        assertEquals("nothing was sent", emptyList<String>(), aliceServer.sharing)
        assertEquals("nothing was signed", before, server.masterFor("usr_alice"))

        actions.getValue("approve")()
        actions.getValue("mark")()
        assertEquals(listOf("seal"), aliceServer.sharing)
    }

    @Test
    fun aPairingTheServerRefusesSaysThatThisDeviceIsNotVerified() {
        setUpBoth()
        val offer = alice.offerQrVerification()
        CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage()).joinQrVerification(offer.qrText)
        val peer = alice.pollQrVerification(offer)!!
        val actions = listOf({ alice.offerQrVerification(); Unit }, { alice.approveQrVerification(offer, peer) })
        for (action in actions) {
            aliceServer.pairingRefusal = AuthApiException(403, "Only a verified device can verify another")
            assertEquals(CryptoEngine.NO_LONGER_VERIFIED, assertThrows(NotVerifiedException::class.java) { action() }.message)
            for (other in listOf(AuthApiException(403, "Suspended", "org_not_active"), AuthApiException(503, "Unavailable"))) {
                aliceServer.pairingRefusal = other
                assertEquals(other, assertThrows(AuthApiException::class.java) { action() })
            }
        }
    }

    /** What an app from before the X-Wing key left on the server: a valid signature over the two older keys only. */
    private fun oldRecord(d: DeviceKeyRecord): DeviceKeyRecord {
        val local = aliceStorage.load().localIdentity!!
        val sig = E2eeId.masterFromSeed(E2eeId.decodeBase64(local.masterSeedBase64)).sign(
            E2eeId.DOMAIN_DEVICE,
            E2eeId.deviceMessage(local.tenantId, "usr_alice", d.deviceId, d.curve25519, d.ed25519),
        )
        return d.copy(masterSignature = E2eeId.encodeBase64(sig), xwingKey = "")
    }

    private fun serveOldRecordUntilSignedAgain() {
        edit { it.trustState.pqKeys.clear() }
        val signedBefore = aliceServer.deviceSignings
        aliceServer.query = { b ->
            if (aliceServer.deviceSignings > signedBefore) b
            else b.copy(devices = b.devices.mapValues { (_, l) -> l.map { if (it.deviceId == alice.deviceId) oldRecord(it) else it } })
        }
    }

    @Test
    fun aDeviceSignedBeforeItHadAnXWingKeyIsSignedAgainAndThenVerified() {
        setUpBoth()
        serveOldRecordUntilSignedAgain()
        val before = aliceServer.deviceSignings
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
        assertEquals(before + 1, aliceServer.deviceSignings)
        alice.identityStatus()
        assertEquals("once is enough", before + 1, aliceServer.deviceSignings)

        serveOldRecordUntilSignedAgain()
        alice.send("a send does the same by itself")
        assertEquals(before + 2, aliceServer.deviceSignings)
    }

    @Test
    fun aRecordThatKeepsLeavingOutTheXWingKeyIsNotVerifiedAndNothingIsSent() {
        setUpBoth()
        edit { it.trustState.pqKeys.clear() }
        aliceServer.query = { b -> b.copy(devices = b.devices.mapValues { (_, l) -> l.map { if (it.deviceId == alice.deviceId) oldRecord(it) else it } }) }
        assertEquals(IdentityState.UNVERIFIED, alice.identityStatus().state)
        assertThrows(NotVerifiedException::class.java) { alice.send("refused") }
    }

    @Test
    fun aRolledBackDeviceListShowsNotVerifiedButStillOpensTheApp() {
        unlock(alice)
        val old = server.masterFor("usr_alice")!!
        val tablet = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        unlock(tablet)
        alice.receiveToDevice()
        bob.setupIdentity()
        alice.send("sees the newer list")
        server.setMasterFor("usr_alice", server.masterFor("usr_alice")!!.copy(deviceList = old.deviceList))

        assertEquals(IdentityState.UNVERIFIED, alice.identityStatus().state)
        assertEquals("what is stored here stays readable", 0, unlock(alice))
        assertThrows(Exception::class.java) { alice.send("refused") }
    }
}

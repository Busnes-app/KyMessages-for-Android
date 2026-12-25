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
    fun pinCountsWithoutTheCheckedMarkAreForgottenOnce() {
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
            val text = assertThrows(name, NotVerifiedException::class.java) { action() }.message!!
            assertTrue(text, text.startsWith(CryptoEngine.NO_LONGER_VERIFIED))
            // Only the mark is made outside Settings.
            assertEquals(name == "mark", "Settings" in text)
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

    private val aliceSeed get() = E2eeId.decodeBase64(aliceStorage.load().localIdentity!!.masterSeedBase64)

    /** A device list of Alice's current identity as her own key signs it. */
    private fun signedList(epoch: Long, ids: List<String>): SignedDeviceList {
        val local = aliceStorage.load().localIdentity!!
        val msg = E2eeId.deviceListMessage(local.tenantId, "usr_alice", local.version, epoch, ids)
        return SignedDeviceList(epoch, ids, E2eeId.encodeBase64(E2eeId.masterFromSeed(aliceSeed).sign(E2eeId.DOMAIN_DEVICE_LIST, msg)))
    }

    private fun serve(change: (ServerMasterIdentity) -> ServerMasterIdentity) =
        server.setMasterFor("usr_alice", change(server.masterFor("usr_alice")!!))

    private fun assertRefusedEverywhere(name: String) {
        assertEquals(name, IdentityState.UNVERIFIED, alice.identityStatus().state)
        assertThrows(name, NotVerifiedException::class.java) { alice.offerQrVerification() }
        assertThrows(name, Exception::class.java) { alice.send("refused") }
    }

    private fun assertWorksAgain(name: String) {
        assertEquals(name, IdentityState.VERIFIED, alice.identityStatus().state)
        alice.offerQrVerification()
        alice.send("works again")
    }

    @Test
    fun aPinSetThatIsOlderOrDoesNotOpenShowsNotVerifiedUntilTheRightOneIsBack() {
        setUpBoth()
        alice.send("pins bob")
        val good = server.masterFor("usr_alice")!!
        for ((name, bad) in listOf(
            "older" to good.copy(pinsCounter = 0L, pinsSealed = ""),
            "missing" to good.copy(pinsSealed = ""),
            "damaged" to good.copy(pinsSealed = E2eeId.encodeBase64(ByteArray(64))),
        )) {
            serve { bad }
            assertRefusedEverywhere(name)
            serve { good }
            assertWorksAgain(name)
        }
    }

    @Test
    fun twoListsAtOneNumberCountAsAForkUntilASignedListWithAHigherNumber() {
        setUpBoth()
        val real = server.masterFor("usr_alice")!!.deviceList!!
        val other = signedList(real.epoch, (real.deviceIds + "zz_other").sorted())
        val mark = { aliceStorage.load().trustState.listMarks.entries.single { "usr_alice" in it.key }.value }

        // Only the key query shows the other list: what the check finds there is kept too.
        aliceServer.query = { b -> b.copy(masterKeys = b.masterKeys.mapValues { (_, m) -> m.copy(deviceList = other) }) }
        assertEquals(IdentityState.UNVERIFIED, alice.identityStatus().state)
        assertTrue(mark().forked)
        aliceServer.query = { it }
        assertRefusedEverywhere("the first list again")

        serve { it.copy(deviceList = signedList(real.epoch + 1, real.deviceIds)) }
        assertWorksAgain("a higher number")
        assertEquals(ListHighWaterMark(real.epoch + 1, E2eeId.deviceListDigest(real.deviceIds)), mark())

        // Sending finds and keeps a fork just the same.
        serve { it.copy(deviceList = signedList(real.epoch + 1, other.deviceIds)) }
        assertThrows(Exception::class.java) { alice.send("refused") }
        assertTrue(mark().forked)
        assertRefusedEverywhere("found while sending")
        serve { it.copy(deviceList = signedList(real.epoch + 2, real.deviceIds)) }
        assertWorksAgain("a higher number again")
    }

    @Test
    fun unlockingAlreadyNotesWhatIsNewest() {
        unlock(alice)
        bob.setupIdentity()
        alice.send("pins bob")
        val good = server.masterFor("usr_alice")!!
        val marks = aliceStorage.load().let { it.trustState.listMarks.filterKeys { k -> "usr_alice" in k } to it.pinsMarks.toMap() }
        edit { it.trustState.listMarks.clear(); it.pinsMarks.clear() }
        val updated = CryptoEngine.open("usr_alice", aliceServer, aliceStorage)
        unlock(updated)
        assertEquals(marks, aliceStorage.load().let { it.trustState.listMarks.toMap() to it.pinsMarks.toMap() })
        serve { it.copy(pinsCounter = 0L, pinsSealed = "") }
        assertEquals(IdentityState.UNVERIFIED, updated.identityStatus().state)
        serve { good }
        assertEquals(IdentityState.VERIFIED, updated.identityStatus().state)
    }

    @Test
    fun anUnlockThatStillHasToListThisDeviceOpensTheAppDespiteAnUnusableList() {
        unlock(alice)
        val real = server.masterFor("usr_alice")!!.deviceList!!
        serve { it.copy(deviceList = signedList(real.epoch + 1, real.deviceIds)) }
        alice.identityStatus()
        serve { it.copy(deviceList = real) }
        edit { it.pendingEnlistment = true }
        assertEquals(0, unlock(CryptoEngine.open("usr_alice", aliceServer, aliceStorage, publish = false)))
    }

    @Test
    fun aStatusThatArrivesAfterTheEngineClosedSaysNothing() {
        setUpBoth()
        aliceServer.master = { r -> alice.close(); r }
        assertThrows(IllegalStateException::class.java) { alice.identityStatus() }
    }

    @Test
    fun aContactShowsAsVerifiedOnlyAfterEveryCheckIsFinished() {
        setUpBoth()
        alice.send("pins bob")
        val bobFp = aliceStorage.load().pinRecords.getValue("usr_bob").fingerprint
        alice.markContactVerified("usr_bob", bobFp, true)
        val good = server.masterFor("usr_alice")!!
        fun bobKey() = alice.contactKeys(members).single()
        assertTrue(bobKey().run { verified && checked })
        assertEquals(emptyList<ContactKey>(), alice.contactKeys(listOf("usr_alice", "usr_carol")))

        val offline = java.io.IOException("offline")
        fun assertNotChecked(name: String) = assertThrows(name, ContactKeysNotCheckedException::class.java) { alice.contactKeys(members) }.message
        val texts = mutableSetOf<String?>()
        aliceServer.master = { throw offline }
        texts += assertNotChecked("no answer about this device")
        aliceServer.master = { it }
        aliceServer.query = { b -> if ("usr_bob" in b.masterKeys) throw offline else b }
        texts += assertNotChecked("no answer about bob")
        aliceServer.query = { it }
        serve { it.copy(pinsCounter = it.pinsCounter - 1) }
        texts += assertNotChecked("an older pin set")
        serve { good }
        assertEquals("one neutral text", 1, texts.size)

        // Bob's key itself is not shown, or is not validly his.
        aliceServer.query = { b -> b.copy(masterKeys = b.masterKeys - "usr_bob") }
        assertTrue(bobKey().run { !verified && !checked })
        aliceServer.query = { b -> b.copy(masterKeys = b.masterKeys.mapValues { (u, m) -> if (u == "usr_bob") m.copy(selfSignature = good.selfSignature) else m }) }
        assertTrue(bobKey().run { !verified && !checked })
        aliceServer.query = { it }
        assertTrue("by itself once the server answers properly", bobKey().run { verified && checked })

        // A key that changed is found here already, not only by the next message.
        CryptoEngine.open("usr_bob", server.clientFor("usr_bob"), InMemoryCryptoStorage()).setupIdentity(reset = true)
        assertEquals(emptyList<ContactKey>(), alice.contactKeys(members))
        assertEquals(bobFp, alice.identityStatus().pendingChanges.single().pinnedFingerprint)
    }

    @Test
    fun aDeviceThatMayNotSendPutsNobodyIntoTheSharedPins() {
        setUpBoth()
        val before = server.masterFor("usr_alice")!!
        val key = CallKey("rm", "call", 1, E2eeId.encodeBase64(ByteArray(32)), emptyList())
        aliceServer.query = { b -> b.copy(devices = b.devices.mapValues { (u, l) -> if (u == "usr_alice") l.map { it.copy(masterSignature = "", xwingKey = "") } else l }) }
        assertThrows(NotVerifiedException::class.java) { alice.send("refused") }
        assertThrows(NotVerifiedException::class.java) { alice.sealCallKey("usr_bob", bob.deviceId, key) }
        assertEquals(before, server.masterFor("usr_alice"))
        assertEquals(null, aliceStorage.load().run { pinRecords["usr_bob"]?.fingerprint ?: trustState.pinnedMasters["usr_bob"] })

        aliceServer.query = { it }
        alice.send("allowed")
        assertEquals(before.pinsCounter + 1, server.masterFor("usr_alice")!!.pinsCounter)
        assertTrue("usr_bob" in aliceStorage.load().pinRecords)
    }

    @Test
    fun aDeviceWithoutAnIdentityVouchesForNothing() {
        val recovery = alice.setupIdentity().recoveryKey
        bob.setupIdentity()
        val env = bob.send("hello")
        val sealed = bob.sealCallKey("usr_alice", alice.deviceId, CallKey("rm", "call", 1, E2eeId.encodeBase64(ByteArray(32)), emptyList()))!!
        edit { it.localIdentity = null; it.trustState.pinnedMasters.clear(); it.trustState.listMarks.clear() }
        val phone = CryptoEngine.open("usr_alice", aliceServer, aliceStorage)

        phone.receiveToDevice()
        assertThrows(CallKeyException::class.java) { phone.openCallKey("usr_bob", sealed) }
        val snap = aliceStorage.load()
        assertEquals(listOf(false), snap.inboundSessions.values.map { it.verified })
        assertTrue(snap.trustState.pinnedMasters.isEmpty() && snap.devicePins.isEmpty() && snap.backupQueue.isEmpty() && snap.pinRecords.isEmpty())
        val read = phone.decryptRoomMessage(SealedRoomMessage("m", "rm", "usr_bob", env)) as DecryptedMessageResult.Decrypted
        assertEquals("hello" to false, read.inner.body to read.authenticated)

        // What an earlier version stored in that state: it doesn't reach the shared pins by itself.
        edit {
            it.trustState.pinnedMasters["usr_bob"] = "ab".repeat(32)
            it.trustState.pinnedMasters["usr_eve"] = "cd".repeat(32)
            it.trustState.pqKeys[bobPin] = "other"
            it.devicePins[bobPin] = DevicePin("other", "other", vouched = true)
            it.inboundSessions.replaceAll { _, r -> r.copy(verified = true) }
            it.backupQueue += it.inboundSessions.keys
        }
        phone.restoreWithRecoveryKey(recovery)
        assertEquals(0L, server.masterFor("usr_alice")!!.pinsCounter)
        val adopted = aliceStorage.load()
        assertEquals(setOf("usr_alice"), adopted.trustState.pinnedMasters.keys)
        assertEquals(listOf(false), adopted.inboundSessions.values.map { it.verified })
        assertTrue(adopted.backupQueue.isEmpty())
        phone.send("bob is learned anew")
        assertEquals(DevicePin(bob.curve25519, bob.ed25519, vouched = true), aliceStorage.load().devicePins[bobPin])
        assertEquals(server.masterFor("usr_bob")!!.masterKey.let { E2eeId.fingerprintHex(HybridSig.parsePublicKey(E2eeId.decodeBase64(it))) }, aliceStorage.load().pinRecords.getValue("usr_bob").fingerprint)
    }

    @Test
    fun aFirstIdentityMadeHereDropsWhatWasBelievedWithoutOne() {
        edit { it.trustState.pinnedMasters["usr_eve"] = "cd".repeat(32) }
        alice.setupIdentity()
        assertEquals(setOf("usr_alice"), aliceStorage.load().trustState.pinnedMasters.keys)
    }

    @Test
    fun anOlderIdentityIsNeverTakenOnOverANewerOne() {
        val firstKey = alice.setupIdentity().recoveryKey
        val first = server.masterFor("usr_alice")!!
        alice.setupIdentity(reset = true)
        val second = server.masterFor("usr_alice")!!
        val held = aliceStorage.load().localIdentity

        serve { first }
        assertEquals(IdentityState.IDENTITY_MOVED, alice.identityStatus().state)
        assertThrows(NewerIdentityException::class.java) { alice.restoreWithRecoveryKey(firstKey) }
        assertEquals(held, aliceStorage.load().localIdentity)
        serve { second }
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
    }

    @Test
    fun aVersionIsReplacedOnlyWithinReachOfTheNewestKnownOne() {
        alice.setupIdentity()
        for (version in listOf(1_000_002L, (1L shl 53) - 1, Long.MAX_VALUE, -1L)) {
            serve { it.copy(version = version) }
            val before = server.masterFor("usr_alice")
            assertThrows("$version", IdentityMismatchException::class.java) { alice.setupIdentity(reset = true) }
            assertEquals(before, server.masterFor("usr_alice"))
        }
        serve { it.copy(version = 1_000_001L) }
        assertEquals(1_000_002L, alice.setupIdentity(reset = true).version)
        // The newest one this device can check counts, not the first.
        serve { it.copy(version = 2_000_002L) }
        assertEquals(2_000_003L, alice.setupIdentity(reset = true).version)
        edit { it.localIdentity = it.localIdentity!!.copy(version = (1L shl 53) - 2) }
        serve { it.copy(version = (1L shl 53) - 1) }
        assertThrows(IdentityMismatchException::class.java) { alice.setupIdentity(reset = true) }
    }

    @Test
    fun aListNumberIsSignedOnlyWithinReachOfTheLastOne() {
        server.forceReserveEpoch = 1_000_001L
        assertThrows(IdentityMismatchException::class.java) { alice.setupIdentity() }
        server.forceReserveEpoch = 1_000_000L
        val recovery = alice.setupIdentity().recoveryKey
        assertEquals(1_000_000L, server.masterFor("usr_alice")!!.deviceList!!.epoch)

        val last = (1L shl 53) - 2
        fun tablet() = CryptoEngine.open("usr_alice", server.clientFor("usr_alice"), InMemoryCryptoStorage())
        serve { it.copy(deviceList = signedList(last, listOf(alice.deviceId))) }
        server.forceReserveEpoch = last + 1
        assertThrows(IdentityMismatchException::class.java) { tablet().restoreWithRecoveryKey(recovery) }
        serve { it.copy(deviceList = signedList(last - 1, listOf(alice.deviceId))) }
        server.forceReserveEpoch = last
        tablet().restoreWithRecoveryKey(recovery)
        assertEquals(last, server.masterFor("usr_alice")!!.deviceList!!.epoch)
    }

    @Test
    fun theTextForADeviceWithoutAnIdentityClaimsNothingAboutAList() {
        bob.setupIdentity()
        val text = assertThrows(NotVerifiedException::class.java) { alice.offerQrVerification() }.message
        assertEquals(CryptoEngine.NOT_VERIFIED, text)
        assertTrue("Settings" !in CryptoEngine.NO_LONGER_VERIFIED)
    }
}

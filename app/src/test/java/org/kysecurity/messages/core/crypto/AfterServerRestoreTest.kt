package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.keyring.ChatKeyringCrypto

/** What this device does once the server was restored from a backup (`docs/RESTORE.md` of the server). */
class AfterServerRestoreTest {
    private val server = CryptoEngineInteropTest.FakeKeyServer()
    private val aliceStorage = InMemoryCryptoStorage()
    private val bobStorage = InMemoryCryptoStorage()
    private var now = 1_900_000_000_000L
    private val alice = open("usr_alice", aliceStorage)
    private val bob = open("usr_bob", bobStorage)
    private var mails = 0

    private fun open(user: String, storage: CryptoStorage) =
        CryptoEngine.open(user, server.clientFor(user), storage, clockMs = { now })

    private fun master(user: String = "usr_alice") = server.masterFor(user)!!
    private fun stored() = aliceStorage.load()
    private fun serve(user: String = "usr_alice", change: (ServerMasterIdentity) -> ServerMasterIdentity) =
        server.setMasterFor(user, change(master(user)))

    private fun CryptoEngine.send(text: String, room: String = "rm") =
        encryptRoomMessage(room, listOf("usr_alice", "usr_bob"), RoomMessageInner(room, "text", text))

    private fun CryptoEngine.read(env: String, room: String = "rm") =
        decryptRoomMessage(SealedRoomMessage("m${mails++}", room, if (this === bob) "usr_alice" else "usr_bob", env))

    private fun assertReads(engine: CryptoEngine, text: String, env: String, authenticated: Boolean = true, room: String = "rm") {
        engine.receiveToDevice()
        val r = engine.read(env, room)
        assertTrue("$r", r is DecryptedMessageResult.Decrypted)
        r as DecryptedMessageResult.Decrypted
        assertEquals(text to authenticated, r.inner.body to r.authenticated)
    }

    /** A device list as the user's own key signs it. */
    private fun signedList(user: String, storage: CryptoStorage, epoch: Long, ids: List<String>): SignedDeviceList {
        val local = storage.load().localIdentity!!
        val key = E2eeId.masterFromSeed(E2eeId.decodeBase64(local.masterSeedBase64))
        val message = E2eeId.deviceListMessage(local.tenantId, user, local.version, epoch, ids)
        return SignedDeviceList(epoch, ids, E2eeId.encodeBase64(key.sign(E2eeId.DOMAIN_DEVICE_LIST, message)))
    }

    @Test
    fun theServerGetsBackTheDeviceListAndThePinsMadeSinceTheBackup() {
        val recovery = alice.setupIdentity().recoveryKey
        bob.setupIdentity()
        val restore = server.backUp()
        val tablet = open("usr_alice", InMemoryCryptoStorage())
        tablet.restoreWithRecoveryKey(recovery)
        alice.send("pins bob")
        val before = master()
        restore()
        assertNotEquals(before, master())

        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
        assertEquals(before.deviceList, master().deviceList)
        assertEquals(before.pinsCounter to before.pinsSealed, master().pinsCounter to master().pinsSealed)
        alice.identityStatus()
        assertEquals("nothing more to give back", 2, server.keptPuts)
        assertReads(bob, "after", alice.send("after"))
    }

    @Test
    fun sendingAloneGivesBackTheListToo() {
        alice.setupIdentity()
        bob.setupIdentity()
        alice.send("first")
        val list = master().deviceList
        serve { it.copy(deviceList = null) }
        assertReads(bob, "second", alice.send("second"))
        assertEquals(list, master().deviceList)
    }

    @Test
    fun aRefusedListIsOfferedOnceAndNothingIsSentOverIt() {
        alice.setupIdentity()
        bob.setupIdentity()
        alice.send("first")
        serve { it.copy(deviceList = null) }
        server.refuseKept = true
        assertEquals(IdentityState.UNVERIFIED, alice.identityStatus().state)
        assertThrows(Exception::class.java) { alice.send("refused") }
        server.refuseKept = false
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
    }

    @Test
    fun aServerThatKeepsShowingTheOldListIsAskedThreeTimes() {
        alice.setupIdentity()
        val real = server.clientFor("usr_alice")
        var puts = 0
        val stubborn = object : KeyServerClient by real {
            override fun getMaster() = real.getMaster().let { it.copy(master = it.master!!.copy(deviceList = null)) }
            override fun putKeptDeviceList(version: Long, epoch: Long, deviceIds: List<String>, signature: String): Long {
                puts++
                throw KeyServerConflictException("another one is there")
            }
        }
        val again = CryptoEngine.open("usr_alice", stubborn, aliceStorage, clockMs = { now })
        assertEquals(IdentityState.UNVERIFIED, again.identityStatus().state)
        assertEquals(3, puts)
    }

    @Test
    fun aListWithTwoVersionsAtOneNumberIsNotGivenBack() {
        alice.setupIdentity()
        val list = master().deviceList!!
        serve { it.copy(deviceList = signedList("usr_alice", aliceStorage, list.epoch, (list.deviceIds + "zz_other").sorted())) }
        assertEquals(IdentityState.UNVERIFIED, alice.identityStatus().state)
        serve { it.copy(deviceList = null) }
        assertEquals(IdentityState.UNVERIFIED, alice.identityStatus().state)
        assertEquals(0, server.keptPuts)
    }

    @Test
    fun anIdentityMadeSinceTheBackupIsPutBackWithItsListPinsAndRoomKeys() {
        bob.setupIdentity()
        val restore = server.backUp()
        alice.setupIdentity()
        alice.publishKeys()
        assertReads(alice, "early", bob.send("early"))
        alice.send("pins bob")
        alice.flushBackup()
        val before = master()
        val backedUp = server.backedUp("usr_alice")
        assertTrue(backedUp > 0)
        restore()
        assertNull(server.masterFor("usr_alice"))
        alice.publishKeys()

        // The next app start does it by itself with its first upload.
        open("usr_alice", aliceStorage).flushBackup()
        assertEquals(before, master())
        assertEquals(backedUp, server.backedUp("usr_alice"))
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
    }

    @Test
    fun aPhoneTheServerForgotTooIsListedAgainRightAfterItsIdentityIsBack() {
        bob.setupIdentity()
        alice.setupIdentity()
        assertReads(alice, "early", bob.send("early"))
        alice.flushBackup()
        val before = master()
        val backedUp = server.backedUp("usr_alice")
        val forgotten = alice.deviceId
        server.loseMaster("usr_alice")
        server.forgetDevice("usr_alice", forgotten)
        server.askForSignIn = true
        assertThrows(Exception::class.java) { alice.publishKeys() }
        assertTrue(stored().pendingEnlistment)

        server.askForSignIn = false
        alice.publishKeys()
        assertNotEquals(forgotten, alice.deviceId)
        assertEquals(before.masterKey to before.version, master().masterKey to master().version)
        assertEquals(listOf(forgotten, alice.deviceId).sorted(), master().deviceList!!.deviceIds)
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
        assertReads(bob, "after", alice.send("after"))
        server.dropBackedUp("usr_alice", "rm")
        assertTrue(alice.flushBackup() >= backedUp)
    }

    @Test
    fun aResetSinceTheBackupIsPutBackAndTheOlderIdentityIsNotTakenOn() {
        val old = alice.setupIdentity().recoveryKey
        val restore = server.backUp()
        alice.setupIdentity(reset = true)
        val reset = master()
        restore()
        server.askForSignIn = true

        val waiting = alice.identityStatus()
        assertEquals(IdentityState.IDENTITY_MOVED to true, waiting.state to waiting.putBack)
        assertThrows(NewerIdentityException::class.java) { alice.restoreWithRecoveryKey(old) }
        assertEquals(2L, stored().keptIdentity!!.version)

        server.askForSignIn = false
        val done = alice.identityStatus()
        assertEquals(IdentityState.VERIFIED to false, done.state to done.putBack)
        assertEquals(reset.masterKey to 2L, master().masterKey to master().version)
    }

    @Test
    fun unlockingAsksForAFreshSignInBeforeItTakesOnAnything() {
        val scope = KeyringSubkeyScope("https://id.example", "org", "sub_alice", "client", "1", 1)
        fun unlock() = ChatKeyringCrypto.unlockOrProvision(alice, scope, ByteArray(32) { 7 }) { false }
        val restore = server.backUp()
        unlock()
        val made = master()
        restore()
        alice.publishKeys()
        server.askForSignIn = true
        assertThrows(KeyServerStepUpException::class.java) { unlock() }
        assertNull(server.masterFor("usr_alice"))
        server.askForSignIn = false
        unlock()
        assertEquals(made.masterKey, master().masterKey)
    }

    @Test
    fun anIdentityTheUserMakesCountsOverANewerOneThatIsLost() {
        val first = alice.setupIdentity().recoveryKey
        val restore = server.backUp()
        alice.setupIdentity(reset = true)
        alice.setupIdentity(reset = true)
        assertEquals(3L, stored().keptIdentity!!.version)
        restore()
        // Two versions behind: it can't be put back from here, and isn't replaced by itself.
        assertEquals(IdentityState.IDENTITY_MOVED, alice.identityStatus().state)
        assertThrows(NewerIdentityException::class.java) { alice.restoreWithRecoveryKey(first) }

        val made = alice.setupIdentity(reset = true)
        assertEquals(made.version to master().masterKey, stored().keptIdentity!!.let { it.version to it.masterKey })
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
    }

    @Test
    fun anIdentityMadeElsewhereMeanwhileStays() {
        val restore = server.backUp()
        alice.setupIdentity()
        restore()
        val phone = open("usr_alice", InMemoryCryptoStorage())
        phone.setupIdentity()
        val theirs = master()
        val status = alice.identityStatus()
        assertEquals(IdentityState.IDENTITY_MOVED to false, status.state to status.putBack)
        assertEquals(theirs, master())
    }

    @Test
    fun aRestoreIsAnsweredWithNewSendingKeysAtMostOnceADay() {
        alice.setupIdentity()
        bob.setupIdentity()
        alice.send("first")
        fun sessions() = stored().outboundSessions.values.map { it.pickle }
        val restore = server.backUp()
        assertEquals(1, sessions().size)
        restore()
        alice.identityStatus()
        assertEquals(1L to 0, stored().restoreSeen to sessions().size)
        assertReads(bob, "second", alice.send("second"))

        now += 60_000L
        server.restore++
        alice.identityStatus()
        assertEquals(1L to 1, stored().restoreSeen to sessions().size)
        now += 25 * 3_600_000L
        alice.identityStatus()
        assertEquals(2L to 0, stored().restoreSeen to sessions().size)
    }

    @Test
    fun onlyRoomKeysTheBackupLostGoUpAgain() {
        alice.setupIdentity()
        bob.setupIdentity()
        for (room in listOf("r1", "r2", "r3")) assertReads(alice, room, bob.send(room, room), room = room)
        alice.flushBackup()
        val all = server.backedUp("usr_alice")
        server.dropBackedUp("usr_alice", "r2")
        server.restore++
        server.backupPageSize = 1
        alice.identityStatus()
        assertTrue(stored().hasKeysOnlyHere)
        val puts = server.backupPuts
        val rest = stored().backupRereading!!.notBeforeMs - now
        if (rest > 0) {
            alice.flushBackup()
            assertEquals("not yet", 0, server.backupReads.size)
        }

        now += 5 * 60_000L
        assertEquals(1, alice.flushBackup())
        assertEquals(puts + 1, server.backupPuts)
        assertEquals(all, server.backedUp("usr_alice"))
        assertEquals(listOf("", "r1"), server.backupReads)
        assertNull(stored().backupRereading)
        assertFalse(stored().hasKeysOnlyHere)
    }

    @Test
    fun readingTheBackupAgainGoesOnWhereItStopped() {
        alice.setupIdentity()
        bob.setupIdentity()
        for (room in listOf("r1", "r2", "r3")) assertReads(alice, room, bob.send(room, room), room = room)
        alice.flushBackup()
        server.restore++
        server.backupPageSize = 1
        alice.identityStatus()
        now += 5 * 60_000L

        val real = server.clientFor("usr_alice")
        var pages = 0
        val shaky = object : KeyServerClient by real {
            override fun getBackup(version: Long, afterRoom: String, afterSender: String, afterSession: String): BackupPageResponse {
                if (++pages == 2) throw java.io.IOException("offline")
                return real.getBackup(version, afterRoom, afterSender, afterSession)
            }
        }
        assertThrows(java.io.IOException::class.java) { CryptoEngine.open("usr_alice", shaky, aliceStorage, clockMs = { now }).flushBackup() }
        assertEquals("r1", stored().backupRereading!!.afterRoom)
        assertEquals("nothing is missing", 0, open("usr_alice", aliceStorage).flushBackup())
        assertEquals(listOf("", "r1", "r2"), server.backupReads)
        assertNull(stored().backupRereading)
    }

    @Test
    fun aPageThatDoesNotLeadForwardEndsTheRead() {
        alice.setupIdentity()
        bob.setupIdentity()
        assertReads(alice, "one", bob.send("one"))
        alice.flushBackup()
        server.restore++
        alice.identityStatus()
        now += 5 * 60_000L
        val real = server.clientFor("usr_alice")
        val looping = object : KeyServerClient by real {
            override fun getBackup(version: Long, afterRoom: String, afterSender: String, afterSession: String) =
                real.getBackup(version, "", "", "").copy(more = true)
        }
        assertThrows(java.io.IOException::class.java) { CryptoEngine.open("usr_alice", looping, aliceStorage, clockMs = { now }).flushBackup() }
        assertTrue(stored().backupRefill.isEmpty())
        assertTrue(stored().backupRereading != null)
    }

    @Test
    fun aLostSignatureOfThisDeviceIsMadeAgainOnce() {
        alice.setupIdentity()
        bob.setupIdentity()
        val real = server.clientFor("usr_alice")
        var signings = 0
        var hide = true
        val forgetful = object : KeyServerClient by real {
            override fun queryKeys(userIds: List<String>) = real.queryKeys(userIds).let { b ->
                if (!hide) b else b.copy(devices = b.devices.mapValues { (_, l) -> l.map { it.copy(masterSignature = "", xwingKey = "") } })
            }
            override fun signDevice(deviceId: String, version: Long, signature: String, xwingKey: String?) {
                signings++
                real.signDevice(deviceId, version, signature, xwingKey)
            }
        }
        val again = CryptoEngine.open("usr_alice", forgetful, aliceStorage, clockMs = { now })
        repeat(2) { assertEquals(IdentityState.UNVERIFIED, again.identityStatus().state) }
        assertEquals(1, signings)
        hide = false
        assertEquals(IdentityState.VERIFIED, again.identityStatus().state)
        hide = true
        again.identityStatus()
        assertEquals("the server had shown it meanwhile", 2, signings)
    }

    @Test
    fun aRemovedDeviceDoesNotComeBackWithAnOlderList() {
        val recovery = alice.setupIdentity().recoveryKey
        val old = master().deviceList!!
        val withTablet = signedList("usr_alice", aliceStorage, old.epoch + 1, (old.deviceIds + "zz_tablet").sorted())
        serve { it.copy(deviceList = withTablet) }
        alice.identityStatus()
        serve { it.copy(deviceList = signedList("usr_alice", aliceStorage, old.epoch + 2, old.deviceIds)) }
        alice.identityStatus()
        assertEquals(listOf("zz_tablet"), stored().trustState.listMarks.values.single().removed)

        // Another device that knew nothing of the removal signs a newer list with it.
        serve { it.copy(deviceList = signedList("usr_alice", aliceStorage, old.epoch + 3, withTablet.deviceIds)) }
        alice.restoreWithRecoveryKey(recovery)
        assertEquals(old.deviceIds, master().deviceList!!.deviceIds)
    }

    @Test
    fun anOlderListOfAContactDoesNotStopTheMessagesToThem() {
        alice.setupIdentity()
        bob.setupIdentity()
        val old = master("usr_bob").deviceList!!
        serve("usr_bob") { it.copy(deviceList = signedList("usr_bob", bobStorage, old.epoch + 5, old.deviceIds)) }
        alice.send("sees the newer list")
        for (shown in listOf(old, null)) {
            serve("usr_bob") { it.copy(deviceList = shown) }
            assertReads(bob, "hello", alice.send("hello"))
        }
    }

    @Test
    fun aRoomKeyOfADeviceThatIsNoLongerListedOpensAsUnverified() {
        alice.setupIdentity()
        bob.setupIdentity()
        val listed = bob.send("listed", "r1")
        assertReads(alice, "listed", listed, room = "r1")
        val late = bob.send("late", "r2")
        val epoch = master("usr_bob").deviceList!!.epoch
        serve("usr_bob") { it.copy(deviceList = signedList("usr_bob", bobStorage, epoch + 1, listOf("zz_other"))) }
        assertReads(alice, "late", late, authenticated = false, room = "r2")
        assertEquals(1, stored().inboundSessions.values.count { it.verified })
    }

    @Test
    fun aRoomKeyWithoutTheXWingWrapIsRefusedOnceThisDevicesKeyIsSigned() {
        alice.setupIdentity()
        bob.setupIdentity()
        val group = VodozemacGroupSession.create()
        val real = server.clientFor("usr_alice")
        var mail: InboundToDeviceMessage? = null
        val phone = CryptoEngine.open(
            "usr_alice",
            object : KeyServerClient by real {
                override fun fetchToDevice(deviceId: String, after: Long) = listOfNotNull(mail).also { mail = null }
            },
            aliceStorage,
            clockMs = { now },
        )
        fun plainWrap(id: Long) {
            val otk = server.clientFor("usr_bob").claimKeys(listOf("usr_alice" to alice.deviceId)).single()
            val content = JSONObject().put("room_id", "rm").put("session_id", group.sessionId)
                .put("session_key", group.sessionKey).put("device_id", bob.deviceId)
            val body = JSONObject().put("type", CryptoEngine.ROOM_KEY_TYPE).put("content", content)
                .put("sender_user_id", "usr_bob").put("sender_device_id", bob.deviceId).put("sender_ed25519", bob.ed25519)
                .put("recipient_user_id", "usr_alice").put("recipient_device_id", alice.deviceId).put("recipient_ed25519", alice.ed25519)
            VodozemacAccount.fromPickle(bobStorage.load().accountPickle, bobStorage.pickleKey()).use { account ->
                account.createOutboundSession(alice.curve25519, otk.key).use { olm ->
                    val sealed = olm.encrypt(body.toString())
                    mail = InboundToDeviceMessage(
                        id = id,
                        senderUserId = "usr_bob",
                        senderDeviceId = bob.deviceId,
                        senderKeys = real.queryKeys(listOf("usr_bob")).devices.getValue("usr_bob").single(),
                        type = CryptoEngine.ROOM_KEY_TYPE,
                        content = JSONObject().put("algorithm", "olm.v1").put("sender_key", bob.curve25519)
                            .put("type", sealed.type).put("body", sealed.ciphertext).toString(),
                        sentAt = 0L,
                    )
                }
            }
            phone.receiveToDevice()
        }
        plainWrap(1_000L)
        assertTrue(stored().inboundSessions.isEmpty())

        aliceStorage.save(stored().also { it.trustState.pqKeys.clear() })
        plainWrap(1_001L)
        assertEquals("a device without a signed X-Wing key still takes it", 1, stored().inboundSessions.size)
        group.close()
    }

    @Test
    fun whatIsKeptForTheServerSurvivesTheStore() {
        val snap = CryptoSnapshot()
        snap.keptPins["k"] = "sealed"
        snap.keptIdentity = KeptIdentity("t", 3, "mk", "ss", "bp", "bs", "wm", "wb")
        snap.restoreSeen = 7
        snap.restoreAtMs = 8
        snap.backupRereading = BackupRereading(3, 9, "r", "s", "i")
        snap.backupRefill += "x"
        snap.signedAgainFor = "keys"
        snap.trustState.listMarks["m"] = ListHighWaterMark(5, "d", false, listOf("a", "b"), "sig", listOf("c"))
        val read = CryptoSnapshot.fromJsonString(snap.toJsonString())
        assertEquals(snap.toJsonString(), read.toJsonString())
        assertEquals(snap.keptIdentity to snap.backupRereading, read.keptIdentity to read.backupRereading)
        assertEquals(snap.trustState.listMarks, read.trustState.listMarks)
        assertEquals(listOf("sealed", 7L, 8L, setOf("x"), "keys"), read.run { listOf(keptPins["k"], restoreSeen, restoreAtMs, backupRefill, signedAgainFor) })

        // A store from before has none of it.
        val old = CryptoSnapshot.fromJsonString("""{"trust":{"list_marks":{"m":{"epoch":5,"digest":"d"}}}}""")
        assertEquals(ListHighWaterMark(5, "d"), old.trustState.listMarks["m"])
        assertNull(old.keptIdentity)
    }
}

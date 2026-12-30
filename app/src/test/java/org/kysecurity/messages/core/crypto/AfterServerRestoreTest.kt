package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.keyring.ChatKeyringCrypto
import java.io.IOException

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
    fun aNewerIdentityDoesNotGoOverOneMadeElsewhereAfterTheRestore() {
        alice.setupIdentity()
        val restore = server.backUp()
        alice.setupIdentity(reset = true)
        alice.setupIdentity(reset = true)
        restore()
        val other = open("usr_alice", InMemoryCryptoStorage())
        other.setupIdentity(reset = true)
        val theirs = master()
        assertEquals(2L to 3L, theirs.version to stored().keptIdentity!!.version)

        val status = alice.identityStatus()
        assertEquals(IdentityState.IDENTITY_MOVED to false, status.state to status.putBack)
        alice.publishKeys()
        runCatching { open("usr_alice", aliceStorage).flushBackup() }
        assertEquals(theirs, master())
        assertEquals(IdentityState.VERIFIED, other.identityStatus().state)
    }

    @Test
    fun anIdentityTakenOverFromAnotherDeviceDoesNotGoOverAnOlderOne() {
        alice.setupIdentity()
        val restore = server.backUp()
        val recovery = open("usr_alice", InMemoryCryptoStorage()).setupIdentity(reset = true).recoveryKey
        alice.restoreWithRecoveryKey(recovery)
        assertEquals(2L to null, stored().keptIdentity!!.run { version to replaced })
        restore()
        val shown = master()
        assertEquals(IdentityState.IDENTITY_MOVED, alice.identityStatus().state)
        assertEquals(shown, master())
    }

    @Test
    fun aResetWhoseAnswerWasLostStillKnowsWhatItReplaced() {
        alice.setupIdentity()
        val first = master()
        val restore = server.backUp()
        val real = server.clientFor("usr_alice")
        var lose = true
        val phone = CryptoEngine.open("usr_alice", object : KeyServerClient by real {
            override fun putMaster(
                expectedVersion: Long, masterKey: String, selfSignature: String, backupPublicKey: String,
                backupSignature: String, wrappedMasterKey: String, wrappedBackupKey: String,
            ): Long {
                val v = real.putMaster(expectedVersion, masterKey, selfSignature, backupPublicKey, backupSignature, wrappedMasterKey, wrappedBackupKey)
                if (lose) throw IOException("no answer")
                return v
            }
        }, aliceStorage, clockMs = { now })
        assertThrows(IOException::class.java) { phone.setupIdentity(reset = true) }
        lose = false
        phone.setupIdentity(reset = true)
        val made = master()
        assertEquals(2L to first.masterKey, stored().keptIdentity!!.run { version to replaced })
        restore()
        assertEquals(IdentityState.VERIFIED, phone.identityStatus().state)
        assertEquals(made.masterKey, master().masterKey)
    }

    /** Alice's phone with new device keys, whose own list reached the server or didn't, but without an answer. */
    private fun listedWithoutAnAnswer(arrives: Boolean) {
        server.forgetDevice("usr_alice", stored().deviceId)
        val real = server.clientFor("usr_alice")
        val phone = CryptoEngine.open("usr_alice", object : KeyServerClient by real {
            override fun putDeviceList(version: Long, expectedEpoch: Long, epoch: Long, deviceIds: List<String>, signature: String): Long {
                if (arrives) real.putDeviceList(version, expectedEpoch, epoch, deviceIds, signature)
                throw IOException("no answer")
            }
        }, aliceStorage, publish = false, clockMs = { now })
        assertThrows(IOException::class.java) { phone.publishKeys() }
        assertTrue(stored().pendingEnlistment)
        assertEquals(arrives, phone.deviceId in master().deviceList!!.deviceIds)
    }

    private fun restart(beforeQuery: () -> Unit = {}, signed: () -> Unit = {}): CryptoEngine {
        val real = server.clientFor("usr_alice")
        return CryptoEngine.open("usr_alice", object : KeyServerClient by real {
            override fun queryKeys(userIds: List<String>): KeyQueryBatch {
                beforeQuery()
                return real.queryKeys(userIds)
            }

            override fun signDevice(deviceId: String, version: Long, signature: String, xwingKey: String?) {
                signed()
                real.signDevice(deviceId, version, signature, xwingKey)
            }
        }, aliceStorage, publish = false, clockMs = { now })
    }

    private fun assertStaysOff(recovery: String) {
        var signings = 0
        val phone = restart { signings++ }
        val shown = master()
        repeat(2) { phone.publishKeys() }
        assertEquals(shown, master())
        assertEquals(0, signings)
        assertFalse(stored().pendingEnlistment)
        assertEquals(IdentityState.UNVERIFIED, phone.identityStatus().state)
        restart { signings++ }.publishKeys()
        assertEquals(shown to 0, master() to signings)

        val off = phone.deviceId
        phone.restoreWithRecoveryKey(recovery)
        assertVerifiedWithANewId(phone, off, recovery)
        restart().publishKeys()
        assertEquals(IdentityState.VERIFIED, phone.identityStatus().state)
    }

    /** The phone counts for a contact and for another device, and stays on the list when that one changes it. */
    private fun assertVerifiedWithANewId(phone: CryptoEngine, off: String, recovery: String) {
        assertNotEquals(off, phone.deviceId)
        assertEquals(phone.deviceId, stored().deviceId)
        assertNull(stored().takenOff)
        assertEquals(IdentityState.VERIFIED, phone.identityStatus().state)
        master().deviceList!!.deviceIds.let { assertTrue("$it", phone.deviceId in it && off !in it) }
        if (server.masterFor("usr_bob") == null) bob.setupIdentity()
        bob.publishKeys()
        assertReads(bob, "from the new ID", phone.send("from the new ID"))
        assertReads(phone, "to the new ID", bob.send("to the new ID"))
        val tablet = open("usr_alice", InMemoryCryptoStorage())
        tablet.restoreWithRecoveryKey(recovery)
        master().deviceList!!.deviceIds.let { assertTrue("$it", it.containsAll(listOf(tablet.deviceId, phone.deviceId)) && off !in it) }
        assertReads(tablet, "to the new ID, again", bob.send("to the new ID, again"))
        assertReads(phone, "and more", bob.send("and more"))
    }

    private fun takeOffTheList(id: String, step: Long = 1) = master().deviceList!!.let { list ->
        serve { it.copy(deviceList = signedList("usr_alice", aliceStorage, list.epoch + step, list.deviceIds - id)) }
    }

    @Test
    fun aPhoneTakenOffTheListBeforeItKnewItWasOnItStaysOff() {
        val recovery = alice.setupIdentity().recoveryKey
        listedWithoutAnAnswer(arrives = true)
        takeOffTheList(stored().deviceId)
        assertStaysOff(recovery)
    }

    @Test
    fun aPhoneThatSawItselfOnTheListAndIsTakenOffStaysOff() {
        val recovery = alice.setupIdentity().recoveryKey
        listedWithoutAnAnswer(arrives = true)
        restart().identityStatus()
        assertTrue(stored().pendingEnlistment)
        takeOffTheList(stored().deviceId)
        aliceStorage.save(stored().also { it.enlisting = null })
        assertStaysOff(recovery)
    }

    @Test
    fun aPhoneThatIsOffDoesNothingInItsUsersName() {
        alice.setupIdentity()
        bob.setupIdentity()
        assertReads(alice, "early", bob.send("early"))
        val puts = server.backupPuts
        val bobsKey = alice.contactKeys(listOf("usr_bob")).single().theirFingerprint
        takeOffTheList(alice.deviceId)
        val shown = master()
        assertEquals(IdentityState.UNVERIFIED, alice.identityStatus().state)
        assertEquals(stored().deviceId, stored().takenOff)
        assertTrue("a sign-out has to warn", stored().hasKeysOnlyHere)
        runCatching { alice.flushBackup() }
        runCatching { alice.syncPins() }
        assertThrows(NotVerifiedException::class.java) {
            alice.markContactVerified("usr_bob", bobsKey, true)
        }
        runCatching { alice.send("not signed for") }
        assertEquals(shown to puts, master() to server.backupPuts)
        assertTrue(stored().hasKeysOnlyHere)
        assertNotNull("the identity is kept", stored().localIdentity)

        // Not even an identity the server lost is given back by it.
        server.loseMaster("usr_alice")
        alice.identityStatus()
        alice.publishKeys()
        assertNull(server.masterFor("usr_alice"))
    }

    @Test
    fun aPhoneThatIsOffBacksUpNothingForANewGenerationUntilItIsVerifiedAgain() {
        val recovery = alice.setupIdentity().recoveryKey
        bob.setupIdentity()
        alice.send("first")
        assertEquals(1, alice.flushBackup())
        server.clientFor("usr_alice").deleteBackup(1L)
        alice.send("second", "rm_2")
        takeOffTheList(alice.deviceId)
        assertEquals(0, alice.flushBackup())
        assertEquals(stored().deviceId, stored().takenOff)
        assertEquals(0L, stored().localIdentity!!.backupGeneration)
        assertEquals(0, server.backedUp("usr_alice"))
        assertTrue(stored().hasKeysOnlyHere)

        // Verified again, it has the whole history to back up, not only what was still waiting.
        alice.restoreWithRecoveryKey(recovery)
        assertEquals(1L, stored().localIdentity!!.backupGeneration)
        assertEquals(2, alice.flushBackup())
        assertEquals(2, server.backedUp("usr_alice"))
    }

    @Test
    fun aNewGenerationWaitsForTheNewestDeviceList() {
        alice.setupIdentity()
        bob.setupIdentity()
        alice.send("first")
        assertEquals(1, alice.flushBackup())
        val list = master().deviceList!!
        val next = signedList("usr_alice", aliceStorage, list.epoch + 1, list.deviceIds)
        serve { it.copy(deviceList = next) }
        alice.identityStatus()
        server.clientFor("usr_alice").deleteBackup(1L)
        alice.send("second", "rm_2")

        fun refused(name: String, shown: SignedDeviceList?) {
            serve { it.copy(deviceList = shown) }
            // Within one try: the identity check before it would give the kept list back.
            var first = true
            server.onBackupPut = { _, _ ->
                if (first) serve { it.copy(deviceList = shown) }
                first = false
                null
            }
            val before = stored()
            assertThrows(name, IdentityMismatchException::class.java) { alice.flushBackup() }
            server.onBackupPut = null
            assertEquals(name, 0L, stored().localIdentity!!.backupGeneration)
            assertEquals(name, before.backupQueue, stored().backupQueue)
            assertEquals(name, 0, server.backedUp("usr_alice"))
            assertNull(name, stored().takenOff)
        }
        refused("an older one", list)
        refused("none", null)
        refused("one that somebody else signed", signedList("usr_bob", bobStorage, next.epoch + 1, next.deviceIds))

        // The next try gives the newest one back first, and then uploads the whole history.
        serve { it.copy(deviceList = list) }
        assertEquals(2, alice.flushBackup())
        assertEquals(next, master().deviceList)

        server.clientFor("usr_alice").deleteBackup(1L)
        alice.send("third", "rm_3")
        val without = (next.deviceIds - alice.deviceId + "zz_other").sorted()
        serve { it.copy(deviceList = signedList("usr_alice", aliceStorage, next.epoch, without)) }
        repeat(2) {
            assertThrows("two with one number", IdentityMismatchException::class.java) { alice.flushBackup() }
            assertEquals(1L, stored().localIdentity!!.backupGeneration)
            assertEquals(0, server.backedUp("usr_alice"))
            assertNull(stored().takenOff)
        }
        serve { it.copy(deviceList = signedList("usr_alice", aliceStorage, next.epoch + 1, next.deviceIds)) }
        assertEquals(3, alice.flushBackup())
    }

    @Test
    fun anIdentityAskedForAgainWhileItIsTakenOverIsCheckedAgain() {
        val recovery = alice.setupIdentity().recoveryKey
        val restore = server.backUp()
        open("usr_alice", InMemoryCryptoStorage()).restoreWithRecoveryKey(recovery)
        alice.identityStatus()
        restore()
        val client = server.clientFor("usr_alice")
        var asked = 0
        val phone = CryptoEngine.open(
            "usr_alice",
            object : KeyServerClient by client {
                override fun getMaster() = client.getMaster().let { r ->
                    if (++asked == 1) r else r.copy(master = r.master!!.copy(backupSignature = r.master!!.selfSignature))
                }
            },
            aliceStorage,
            clockMs = { now },
        )
        val before = stored().toJsonString()
        assertThrows(IdentityMismatchException::class.java) { phone.restoreWithRecoveryKey(recovery) }
        assertTrue("it was asked for again", asked > 1)
        assertEquals(before, stored().toJsonString())
    }

    @Test
    fun onlyAListTheUserSignedTakesThisPhoneOff() {
        alice.setupIdentity()
        bob.setupIdentity()
        val list = master().deviceList!!
        val without = (list.deviceIds - alice.deviceId + "zz_other").sorted()
        serve { it.copy(deviceList = signedList("usr_bob", bobStorage, list.epoch + 1, without)) }
        runCatching { alice.identityStatus() }
        assertNull(stored().takenOff)
        serve { it.copy(deviceList = signedList("usr_alice", aliceStorage, list.epoch - 1, without)) }
        runCatching { alice.identityStatus() }
        assertNull("an older one", stored().takenOff)
        serve { it.copy(deviceList = list) }
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
        serve { it.copy(deviceList = signedList("usr_alice", aliceStorage, list.epoch, without)) }
        runCatching { alice.identityStatus() }
        assertNull("two lists with one number", stored().takenOff)
    }

    @Test
    fun aPhoneThatIsTakenOffWhileInUseIsNotListedByAnUnlock() {
        val scope = KeyringSubkeyScope("https://id.example", "org", "sub_alice", "client", "1", 1)
        fun unlock(engine: CryptoEngine) =
            ChatKeyringCrypto.unlockOrProvision(engine, scope, ByteArray(32) { 7 }, false) { false }
        unlock(alice)
        bob.setupIdentity()
        bob.publishKeys()
        assertReads(bob, "listed", alice.send("listed"))
        for ((step, sends) in listOf(1L to true, 50_000L to true, 1L to false, 50_000L to false)) {
            val before = aliceStorage.load()
            val listed = master()
            val off = before.deviceId
            if (sends) {
                takeOffTheList(off, step)
                runCatching { restart().send("off") }
            } else {
                // Between the two requests of one check: only the answer to the second shows it.
                var asked = false
                restart(beforeQuery = {
                    if (!asked) takeOffTheList(off, step)
                    asked = true
                }).identityStatus()
            }
            val shown = master()
            assertFalse(off in shown.deviceList!!.deviceIds)
            assertTrue("step $step, sends $sends", stored().trustState.listMarks.any { off in it.value.removed })
            unlock(restart())
            assertEquals(shown, master())
            assertEquals(off to off, stored().run { deviceId to takenOff })
            aliceStorage.replace(before)
            serve { listed }
        }
    }

    @Test
    fun aListFarAheadTellsNothingAboutAnotherPersonsDevices() {
        alice.setupIdentity()
        bob.setupIdentity()
        bob.publishKeys()
        alice.send("first")
        val old = master("usr_bob").deviceList!!
        val more = (old.deviceIds + "zz_a" + "zz_b").sorted()
        fun removed() = stored().trustState.listMarks.entries.single { "\nusr_bob\n" in it.key }.value.removed
        fun list(epoch: Long, ids: List<String>) {
            serve("usr_bob") { it.copy(deviceList = signedList("usr_bob", bobStorage, epoch, ids)) }
            alice.send("epoch $epoch")
        }
        list(old.epoch + 1, more)
        list(old.epoch + 1_001, more - "zz_a")
        assertEquals(emptyList<String>(), removed())
        list(old.epoch + 1_002, old.deviceIds)
        assertEquals(listOf("zz_b"), removed())
    }

    @Test
    fun aListFarAheadTakesThisPhoneOffButTellsNothingAboutOtherDevices() {
        alice.setupIdentity()
        val first = master().deviceList!!
        val start = aliceStorage.load()
        for (step in listOf(999L, 1_000L, 100_000L)) {
            aliceStorage.replace(start)
            serve { it.copy(deviceList = signedList("usr_alice", aliceStorage, first.epoch + 1, (first.deviceIds + "zz_tablet").sorted())) }
            val phone = restart()
            assertEquals(IdentityState.VERIFIED, phone.identityStatus().state)
            serve { it.copy(deviceList = signedList("usr_alice", aliceStorage, first.epoch + 1 + step, listOf("zz_laptop"))) }
            assertEquals(IdentityState.UNVERIFIED, phone.identityStatus().state)
            val removed = stored().trustState.listMarks.values.single().removed.toSet()
            assertEquals(setOfNotNull(phone.deviceId, "zz_tablet".takeIf { step < 1_000L }), removed)
        }
    }

    @Test
    fun aPhoneTakenOffWhoseRowIsGoneTooDoesNotListItsNewId() {
        val recovery = alice.setupIdentity().recoveryKey
        for ((knewIt, step) in listOf(true to 1L, false to 1L, true to 50_000L, false to 50_000L)) {
            val old = stored().deviceId
            takeOffTheList(old, step)
            if (knewIt) alice.identityStatus()
            server.forgetDevice("usr_alice", old)
            val shown = master()
            val phone = restart()
            repeat(2) { phone.publishKeys() }
            val newId = stored().deviceId
            assertNotEquals(old, newId)
            assertEquals(shown, master())
            assertEquals(IdentityState.UNVERIFIED, phone.identityStatus().state)
            restart().publishKeys()
            assertEquals(shown, master())

            phone.restoreWithRecoveryKey(recovery)
            assertVerifiedWithANewId(phone, old, recovery)
        }
    }

    @Test
    fun aPhoneThatStoppedBetweenItsNewIdAndTheListNeverListsTheOldOne() {
        val recovery = alice.setupIdentity().recoveryKey
        val off = alice.deviceId
        takeOffTheList(off)
        val shown = master()
        val real = server.clientFor("usr_alice")
        for (step in listOf("sign", "list")) {
            val phone = CryptoEngine.open("usr_alice", object : KeyServerClient by real {
                override fun signDevice(deviceId: String, version: Long, signature: String, xwingKey: String?) {
                    assertNotEquals(off, deviceId)
                    if (step == "sign") throw IOException("stopped")
                    real.signDevice(deviceId, version, signature, xwingKey)
                }

                override fun putDeviceList(version: Long, expectedEpoch: Long, epoch: Long, deviceIds: List<String>, signature: String): Long {
                    assertFalse("$deviceIds", off in deviceIds)
                    throw IOException("stopped")
                }
            }, aliceStorage, publish = false, clockMs = { now })
            assertThrows(IOException::class.java) { phone.restoreWithRecoveryKey(recovery) }
            assertNotEquals(off, stored().deviceId)
            assertNotNull(stored().takenOff)
            val again = restart()
            again.publishKeys()
            assertEquals(shown, master())
            assertEquals(IdentityState.UNVERIFIED, again.identityStatus().state)
        }
        val newId = stored().deviceId
        val phone = restart()
        phone.restoreWithRecoveryKey(recovery)
        assertEquals("one new ID is enough", newId, phone.deviceId)
        assertVerifiedWithANewId(phone, off, recovery)
    }

    @Test
    fun anotherDeviceVerifiesThePhoneAgainWithAQrCode() {
        val recovery = alice.setupIdentity().recoveryKey
        val tablet = open("usr_alice", InMemoryCryptoStorage())
        tablet.restoreWithRecoveryKey(recovery)
        val off = alice.deviceId
        takeOffTheList(off)
        assertEquals(IdentityState.UNVERIFIED, alice.identityStatus().state)
        val offer = tablet.offerQrVerification()
        val join = alice.joinQrVerification(offer.qrText)
        tablet.approveQrVerification(offer, tablet.pollQrVerification(offer)!!)
        assertNotNull(alice.pollAndFinishQrVerification(join))
        assertVerifiedWithANewId(alice, off, recovery)
    }

    @Test
    fun aNewIdentityEndsIt() {
        alice.setupIdentity()
        val off = alice.deviceId
        takeOffTheList(off)
        assertEquals(IdentityState.UNVERIFIED, alice.identityStatus().state)
        val recovery = alice.setupIdentity(reset = true).recoveryKey
        assertNull(stored().takenOff)
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
        val tablet = open("usr_alice", InMemoryCryptoStorage())
        tablet.restoreWithRecoveryKey(recovery)
        assertTrue(master().deviceList!!.deviceIds.containsAll(listOf(tablet.deviceId, alice.deviceId)))
    }

    @Test
    fun onlyASignInTheUserStartedAfterwardsVerifiesAHostedPhoneAgain() {
        val scope = KeyringSubkeyScope("https://id.example", "org", "sub_alice", "client", "1", 1)
        fun unlock(engine: CryptoEngine, again: Boolean) =
            ChatKeyringCrypto.unlockOrProvision(engine, scope, ByteArray(32) { 7 }, again) { false }
        unlock(alice, false)
        assertEquals(IdentityState.VERIFIED, alice.identityStatus().state)
        for (step in listOf(1L, 50_000L)) {
            val off = stored().deviceId
            takeOffTheList(off, step)
            val shown = master()
            repeat(2) {
                // First without knowing it yet, then with.
                unlock(restart(), again = false)
                assertEquals(shown, master())
                assertEquals(off to off, stored().run { deviceId to takenOff })
            }
            val phone = restart()
            unlock(phone, again = true)
            assertNotEquals(off, phone.deviceId)
            assertEquals(IdentityState.VERIFIED, phone.identityStatus().state)
            master().deviceList!!.deviceIds.let { assertTrue(phone.deviceId in it && off !in it) }
            unlock(restart(), again = false)
            assertEquals(IdentityState.VERIFIED, phone.identityStatus().state)
        }
    }

    @Test
    fun aPhoneWhoseListDidNotArriveIsListedAtTheNextStart() {
        alice.setupIdentity()
        for (arrives in listOf(false, true)) {
            listedWithoutAnAnswer(arrives)
            val phone = restart()
            phone.publishKeys()
            assertTrue(phone.deviceId in master().deviceList!!.deviceIds)
            assertEquals(IdentityState.VERIFIED, phone.identityStatus().state)
            assertEquals(false to null, stored().run { pendingEnlistment to enlisting })
        }
    }

    @Test
    fun anotherDeviceThatIsListedAtTheSameTimeDoesNotKeepThisOneOff() {
        alice.setupIdentity()
        server.forgetDevice("usr_alice", alice.deviceId)
        val real = server.clientFor("usr_alice")
        var first = true
        val phone = CryptoEngine.open("usr_alice", object : KeyServerClient by real {
            override fun putDeviceList(version: Long, expectedEpoch: Long, epoch: Long, deviceIds: List<String>, signature: String): Long {
                if (!first) return real.putDeviceList(version, expectedEpoch, epoch, deviceIds, signature)
                first = false
                val list = master().deviceList!!
                serve { it.copy(deviceList = signedList("usr_alice", aliceStorage, epoch + 1, (list.deviceIds + "zz_tablet").sorted())) }
                throw KeyServerConflictException("Epoch conflict")
            }
        }, aliceStorage, publish = false, clockMs = { now })
        phone.publishKeys()
        assertTrue(master().deviceList!!.deviceIds.containsAll(listOf("zz_tablet", phone.deviceId)))
        assertEquals(IdentityState.VERIFIED, phone.identityStatus().state)
    }

    @Test
    fun roomKeysThatCameFromTheBackupGoBackIntoIt() {
        for (withIdentity in listOf(true, false)) {
            val room = "r_$withIdentity"
            val user = "usr_carol_$withIdentity"
            val carol = open(user, InMemoryCryptoStorage())
            if (withIdentity) carol.setupIdentity()
            if (server.masterFor("usr_bob") == null) bob.setupIdentity()
            val restore = server.backUp()
            val recovery = if (withIdentity) carol.setupIdentity(reset = true).recoveryKey else carol.setupIdentity().recoveryKey
            val snapshot = server.backUp().takeIf { withIdentity } ?: restore
            val env = bob.encryptRoomMessage(room, listOf(user, "usr_bob"), RoomMessageInner(room, "text", "old"))
            carol.receiveToDevice()
            carol.flushBackup()
            assertEquals(1, server.backedUp(user))
            fun assertReadsUnverified(engine: CryptoEngine) {
                val r = engine.read(env, room) as DecryptedMessageResult.Decrypted
                assertEquals("old" to false, r.inner.body to r.authenticated)
            }

            val storage = InMemoryCryptoStorage()
            val tablet = open(user, storage)
            tablet.restoreWithRecoveryKey(recovery)
            assertFalse(storage.load().hasKeysOnlyHere)
            snapshot()
            assertEquals(0, server.backedUp(user))
            tablet.publishKeys()
            tablet.identityStatus()
            assertTrue("a sign-out has to warn", storage.load().hasKeysOnlyHere)
            now += 5 * 60_000L
            tablet.flushBackup()
            assertEquals(1, server.backedUp(user))
            assertFalse(storage.load().hasKeysOnlyHere)
            assertReadsUnverified(tablet)

            val fresh = open(user, InMemoryCryptoStorage())
            fresh.restoreWithRecoveryKey(recovery)
            assertReadsUnverified(fresh)
        }
    }

    @Test
    fun aRestoreIsNoticedWhileTheAppRuns() {
        alice.setupIdentity()
        alice.flushBackup()
        server.restore++
        now += 6 * 3_600_000L - 1
        alice.flushBackup()
        assertEquals(0L, stored().restoreSeen)
        now += 1
        alice.flushBackup()
        assertEquals(1L, stored().restoreSeen)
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
        snap.keptIdentity = KeptIdentity("t", 3, "mk", "ss", "bp", "bs", "wm", "wb", replaced = "")
        snap.enlisting = Enlisting("m", 6, "dev")
        snap.takenOff = "dev"
        snap.formerDevices += "older"
        snap.pendingIdentitySetup = PendingIdentitySetup("t", 3, "ms", "bs", "rs", replaced = "old")
        snap.restoreSeen = 7
        snap.restoreAtMs = 8
        snap.backupRereading = BackupRereading(3, 9, "r", "s", "i")
        snap.backupRefill += "x"
        snap.signedAgainFor = "keys"
        snap.trustState.listMarks["m"] = ListHighWaterMark(5, "d", false, listOf("a", "b"), "sig", listOf("c"))
        val read = CryptoSnapshot.fromJsonString(snap.toJsonString())
        assertEquals(snap.toJsonString(), read.toJsonString())
        assertEquals(snap.keptIdentity to snap.backupRereading, read.keptIdentity to read.backupRereading)
        assertEquals(snap.enlisting to snap.pendingIdentitySetup, read.enlisting to read.pendingIdentitySetup)
        assertEquals(snap.trustState.listMarks, read.trustState.listMarks)
        assertEquals("dev" to listOf("older"), read.takenOff to read.formerDevices.toList())
        assertEquals(listOf("sealed", 7L, 8L, setOf("x"), "keys"), read.run { listOf(keptPins["k"], restoreSeen, restoreAtMs, backupRefill, signedAgainFor) })

        // A store from before has none of it.
        val old = CryptoSnapshot.fromJsonString("""{"trust":{"list_marks":{"m":{"epoch":5,"digest":"d"}}}}""")
        assertEquals(ListHighWaterMark(5, "d"), old.trustState.listMarks["m"])
        assertNull(old.keptIdentity)
        val before = """{"kept_identity":{"version":2},"pending_setup":{"expected_version":1}}"""
        CryptoSnapshot.fromJsonString(before).run { assertEquals(null to null, keptIdentity!!.replaced to pendingIdentitySetup!!.replaced) }
    }
}

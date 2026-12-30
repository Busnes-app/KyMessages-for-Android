package org.kysecurity.messages.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A room key whose sender signed out before it was read ([InboundRoomSession.vouched]): it goes into the key backup,
 * and its messages open after a restore, but it never says which version of a message is the newest.
 */
class SignedOutSenderTest : TwoPeople() {
    private fun assertMarked(p: Person, m: SealedRoomMessage, restored: Boolean) = p.opened(m).let {
        assertEquals(listOf(false, restored, false), listOf(it.authenticated, it.restoredFromBackup, it.proven))
    }

    @Test
    fun itGoesToTheBackupMarkedAndStaysMarkedWhenARestoredDeviceSavesItAgain() {
        val m = alice.send("hello")
        signOut(alice)
        bob.engine.receiveToDevice()
        bob.key().let { assertEquals(false to true, it.verified to it.vouched) }
        assertMarked(bob, m, restored = false)
        bob.engine.flushBackup()
        assertFalse(bob.onlyHere())

        val second = bob.another()
        assertEquals("hello", second.read(m))
        assertMarked(second, m, restored = true)
        server.dropBackup(bob.id)
        second.edit { snap -> snap.backupQueue += snap.inboundSessions.keys }
        second.engine.flushBackup()
        val third = bob.another()
        assertEquals("hello", third.read(m))
        assertMarked(third, m, restored = true)
    }

    @Test
    fun aBetterCopyThatComesDuringTheUploadHasItsOwnTurn() {
        val m = alice.send("hello")
        bob.engine.receiveToDevice()
        bob.change { it.copy(verified = false, vouched = true) }
        val before = server.backupPuts
        server.onBackupPut = { n, _ ->
            if (n == before + 1) {
                val snap = bob.storage.load()
                val (k, r) = snap.inboundSessions.entries.single { it.value.senderUser == alice.id }
                snap.inboundSessions[k] = r.copy(verified = true, vouched = false)
                bob.storage.save(snap)
            }
            null
        }
        bob.engine.flushBackup()
        assertEquals("the better copy goes up too, and only once", before + 2, server.backupPuts)
        assertTrue(bob.storage.load().backupQueue.isEmpty())
        assertTrue(bob.opened(m).authenticated)
    }

    @Test
    fun anEarlierPartGoesThereTooBesideThePartFromAListedDevice() {
        val first = alice.send("hello")
        bob.engine.receiveToDevice()
        bob.engine.flushBackup()
        server.dropBackup(bob.id)
        bob.change { it.copy(verified = false, vouched = true) }
        val second = alice.sendAgain("second")
        bob.engine.receiveToDevice()
        assertEquals(true, bob.cover()?.vouched)
        bob.engine.flushBackup()
        assertFalse(bob.onlyHere())

        // The backup holds one entry a session, the earliest: the later part is unproven too then.
        assertTrue(bob.opened(second).authenticated)
        val next = bob.another()
        assertEquals("hello", next.read(first))
        assertMarked(next, second, restored = true)
    }

    private fun staysInCharge(unsignedFirst: Boolean) {
        val first = alice.send("hello")
        val second = alice.sendAgain("second")
        signOut(alice)
        unsigned(0)
        if (!unsignedFirst) mail().reverse()
        bob.engine.receiveToDevice()
        bob.key().let { assertEquals(1L to true, it.firstIndex to it.vouched) }
        bob.cover()!!.let { assertEquals(Triple(0L, false, false), Triple(it.firstIndex, it.verified, it.vouched)) }
        assertEquals("hello", bob.read(first))
        bob.engine.flushBackup()
        val next = bob.another()
        assertEquals("second", next.read(second))
        assertNull(next.read(first))
    }

    @Test
    fun itStaysInChargeBesideAnEarlierPartWithoutASignature() = staysInCharge(unsignedFirst = true)

    @Test
    fun alsoWhenThePartWithoutASignatureArrivesLast() = staysInCharge(unsignedFirst = false)

    @Test
    fun itTakesOverFromACopyWithoutASignatureThatReachesAsFar() {
        alice.send("hello")
        val second = alice.sendAgain("second")
        signOut(alice)
        unsigned(0)
        val late = mail().removeAt(1)
        bob.engine.receiveToDevice()
        bob.change { it.copy(firstIndex = 1) }
        mail() += late
        bob.engine.receiveToDevice()
        bob.key().let { assertEquals(1L to true, it.firstIndex to it.vouched) }
        bob.engine.flushBackup()
        assertEquals("second", bob.another().read(second))
    }

    private fun besideARestoredCopy(from: Long, covers: Long?) {
        alice.send("hello")
        alice.sendAgain("second")
        signOut(alice)
        val late = mail().removeAt(1)
        bob.engine.receiveToDevice()
        bob.change { it.copy(verified = true, vouched = false, fromBackup = true, firstIndex = from) }
        bob.edit { it.backupQueue.clear() }
        val restored = bob.key()
        mail() += late
        bob.engine.receiveToDevice()
        assertEquals(restored, bob.key())
        assertEquals(covers, bob.cover()?.firstIndex)
        if (covers != null) assertEquals(true, bob.cover()?.vouched)
    }

    @Test
    fun itNeverTakesOverFromARestoredCopyOfAListedDevice() = besideARestoredCopy(0, null)

    @Test
    fun whatReachesFurtherBackThanTheRestoredCopyGoesBesideIt() = besideARestoredCopy(9, 1)

    /** Another device of Bob's. A key opens only with the store key of the device it came to, so it has the same one. */
    private fun beside() = Person(bob.id, BreakableStorage(InMemoryCryptoStorage(bob.storage.pickleKey())))
        .also { it.engine.restoreWithRecoveryKey(bob.recovery) }

    /** Another device of Bob's that holds [held] of the session before it reads the backup, which has [saved]. */
    private fun restoredBeside(held: (InboundRoomSession) -> InboundRoomSession, saved: (InboundRoomSession) -> InboundRoomSession): Pair<Person, SealedRoomMessage> {
        val next = beside()
        val m = alice.send("hello")
        signOut(alice)
        bob.engine.receiveToDevice()
        val (k, r) = bob.storage.load().inboundSessions.entries.single { it.value.senderUser == "usr_alice" }
        bob.change(saved)
        bob.engine.flushBackup()
        next.edit { it.inboundSessions[k] = held(r) }
        next.rereads()
        return next to m
    }

    @Test
    fun aMarkedEntryOfTheBackupGoesBesideACopyWithoutTheMark() {
        val next = beside()
        val two = twoParts()
        bob.change { two.early }
        bob.engine.flushBackup()
        next.edit { it.inboundSessions[two.key] = two.late.copy(verified = true, vouched = false) }
        next.rereads()
        next.key().let { assertEquals(1L to true, it.firstIndex to it.verified) }
        next.cover()!!.let { assertEquals(Triple(0L, true, true), Triple(it.firstIndex, it.vouched, it.fromBackup)) }
        assertMarked(next, two.first, restored = true)
    }

    @Test
    fun anEntryWithoutTheMarkTakesOverFromAMarkedCopyThatReachesAsFar() {
        val (next, m) = restoredBeside({ it }, { it.copy(verified = true, vouched = false) })
        next.key().let { assertEquals(Triple(true, false, true), Triple(it.verified, it.vouched, it.fromBackup)) }
        assertNull(next.cover())
        assertTrue(next.opened(m).proven)
    }

    @Test
    fun anEntryWithoutTheMarkTakesOverAndTheEarlierMarkedCopyStillGoesToTheBackup() {
        val next = beside()
        val two = twoParts()
        bob.change { it.copy(verified = true, vouched = false) }
        bob.engine.flushBackup()
        assertEquals(listOf(1L), server.backupStartsAt(bob.id, ROOM))

        next.edit { it.inboundSessions[two.key] = two.early }
        next.rereads()
        next.key().let { assertEquals(Triple(1L, true, true), Triple(it.firstIndex, it.verified, it.fromBackup)) }
        next.cover()!!.let { assertEquals(0L to true, it.firstIndex to it.vouched) }
        next.engine.flushBackup()
        assertEquals(listOf(0L), server.backupStartsAt(bob.id, ROOM))
        assertEquals("hello", bob.another().read(two.first))
    }

    @Test
    fun itNeverDecidesWhichEditIsTheNewestHereOrAfterARestore() {
        val laptop = alice.another()
        val v1 = alice.send("v1", id = "msg_1", type = "edit", revision = 1)
        val v9 = laptop.send("v9", id = "msg_1", type = "edit", revision = 9)
        signOut(laptop)
        bob.engine.receiveToDevice()
        assertEquals(setOf(true to false, false to true), bob.keys().map { it.verified to it.vouched }.toSet())
        bob.engine.flushBackup()
        for (p in listOf(bob, bob.another())) {
            assertFalse(p.opened(v9).proven)
            assertTrue(p.opened(v1).proven)
            assertEquals("v9", p.read(v9))
            assertEquals("the older one is still the newest that counts", "v1", p.read(v1))
        }
    }

    private fun staysOut(change: (SignedDeviceList) -> Unit) {
        bob.send("so that Bob knows Alice")
        val first = server.masterFor(alice.id)!!.deviceList!!
        val m = alice.send("hello")
        signOut(alice)
        change(first)
        bob.engine.receiveToDevice()
        assertEquals("it still reads here", "hello", bob.read(m))
        assertFalse(bob.key().vouched)
        bob.engine.flushBackup()
        assertTrue(bob.onlyHere())
        assertTrue(bob.another().open(m) is DecryptedMessageResult.WaitingForKey)
    }

    private fun bobLooks() {
        bob.looks()
        val seen = bob.storage.load().trustState.listMarks.filterKeys { alice.id in it }.values.maxOf { it.epoch }
        assertEquals(server.masterFor(alice.id)!!.deviceList!!.epoch, seen)
    }

    @Test
    fun oneWithoutASignatureStaysOut() = staysOut { unsigned(0) }

    @Test
    fun oneSignedByAnotherIdentityStaysOut() = staysOut {
        changeKeys(0) { d ->
            val message = E2eeId.deviceMessageV3(TENANT, alice.id, d.deviceId, d.curve25519, d.ed25519, E2eeId.decodeBase64(d.xwingKey))
            d.copy(masterSignature = E2eeId.encodeBase64(seedOf(bob).sign(E2eeId.DOMAIN_DEVICE_V3, message)))
        }
    }

    @Test
    fun oneSignedForAnotherDeviceStaysOut() = staysOut {
        val laptop = alice.another()
        val other = server.clientFor(bob.id).queryKeys(listOf(alice.id)).devices.getValue(alice.id).single { it.deviceId == laptop.engine.deviceId }
        changeKeys(0) { it.copy(masterSignature = other.masterSignature, xwingKey = other.xwingKey) }
    }

    /** Alice starts over with a new identity on another device. */
    private fun aliceStartsOver() {
        Person(alice.id).engine.setupIdentity(reset = true)
        bob.looks()
    }

    @Test
    fun oneSignedByTheIdentityBeforeAResetStaysOut() = staysOut {
        aliceStartsOver()
        bob.accept()
        assertNull(bob.change())
    }

    @Test
    fun oneStaysOutWhileAChangedIdentityIsNotAccepted() = staysOut {
        aliceStartsOver()
        assertTrue(bob.change() != null)
    }

    @Test
    fun oneStaysOutWhenTheServerShowsAnOlderList() = staysOut { first ->
        bobLooks()
        server.setMasterFor(alice.id, server.masterFor(alice.id)!!.copy(deviceList = first))
    }

    @Test
    fun oneStaysOutWhenTheServerShowsTwoListsOfOneEpoch() = staysOut {
        bobLooks()
        putList(server.masterFor(alice.id)!!.deviceList!!.epoch, listOf("OTHER_DEVICE_01"))
    }

    @Test
    fun oneStaysOutWhenANewerListNamesTheDeviceAgain() = staysOut {
        bobLooks()
        putList(server.masterFor(alice.id)!!.deviceList!!.epoch + 1, listOf(alice.engine.deviceId))
    }

    @Test
    fun oneStaysOutWhenTheServerShowsNoList() = staysOut {
        server.setMasterFor(alice.id, server.masterFor(alice.id)!!.copy(deviceList = null))
    }

    // Which of two copies is in charge, and which stays beside it.
    private fun copy(standing: Int, from: Long) = InboundRoomSession(
        pickle = "p$standing/$from", roomId = ROOM, senderUser = "usr_alice", senderDevice = "D", senderKey = "K", firstIndex = from,
        verified = standing >= 2, fromBackup = standing == 2, vouched = standing == 1,
    )

    @Test
    fun aCoverIsNeverReplacedByOneThatCountsForLessOrReachesLessFar() {
        val inCharge = copy(3, 5)
        assertEquals("the first", PlacedKey(primary = copy(0, 9)), placeKey(null, null, copy(0, 9)))
        assertEquals("counts for less", PlacedKey(), placeKey(inCharge, copy(2, 3), copy(1, 0)))
        assertEquals("starts later", PlacedKey(), placeKey(inCharge, copy(1, 1), copy(2, 3)))
        assertEquals("counts for more", PlacedKey(cover = copy(2, 1)), placeKey(inCharge, copy(1, 1), copy(2, 1)))
        assertEquals("starts earlier", PlacedKey(cover = copy(1, 0)), placeKey(inCharge, copy(1, 1), copy(1, 0)))
        assertEquals("nothing new", PlacedKey(), placeKey(inCharge, null, copy(3, 5)))
        assertEquals("the same standing, earlier", PlacedKey(primary = copy(3, 1)), placeKey(inCharge, null, copy(3, 1)))
        assertEquals("moves the earlier one aside", PlacedKey(copy(3, 5), copy(0, 1)), placeKey(copy(0, 1), null, copy(3, 5)))
        assertEquals("nothing left for the other to open", PlacedKey(copy(3, 1)), placeKey(copy(1, 1), null, copy(3, 1)))
    }

    @Test
    fun theMarkIsStoredAndKeysWithoutItReadAsBefore() {
        val snap = CryptoSnapshot()
        snap.inboundSessions["marked"] = copy(1, 0)
        snap.inboundSessions["plain"] = copy(3, 0)
        val text = CryptoSnapshot.encodeRoomKeys(snap.inboundSessions)
        assertTrue(text.getJSONObject("marked").getBoolean("vouched"))
        assertFalse("an earlier version takes it for unverified", text.getJSONObject("marked").optBoolean("verified"))
        assertFalse(text.getJSONObject("plain").has("vouched"))
        assertEquals(snap.inboundSessions.toMap(), CryptoSnapshot.fromJsonString(snap.toJsonString()).inboundSessions.toMap())
    }
}

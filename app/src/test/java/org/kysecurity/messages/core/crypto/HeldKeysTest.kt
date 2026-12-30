package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Room keys that wait with their backup until more is known about their sender: one who had left the room
 * ([InboundRoomSession.outside]), and one whose changed identity the user accepts later ([InboundRoomSession.held]).
 */
class HeldKeysTest : TwoPeople() {
    private fun left() {
        server.rooms[ROOM] = setOf(bob.id)
    }

    private fun assertSaved(body: String, m: SealedRoomMessage) {
        bob.engine.flushBackup()
        assertFalse(bob.onlyHere())
        assertEquals(body, bob.another().read(m))
    }

    private fun assertOnlyHere(m: SealedRoomMessage) {
        bob.engine.flushBackup()
        assertTrue(bob.onlyHere())
        assertTrue(bob.another().open(m) is DecryptedMessageResult.WaitingForKey)
    }

    // The sender had left the room.

    @Test
    fun aMessageInTheRoomLetsTheKeyGo() {
        val m = alice.send("hello")
        left()
        bob.engine.receiveToDevice()
        assertOnlyHere(m)
        assertTrue(bob.opened(m).authenticated)
        assertEquals(false, bob.key().outside)
        assertTrue("whoever shows the message can wait for it", bob.engine.hasUnsavedKeys)
        assertSaved("hello", m)
    }

    @Test
    fun soItDoesForACopyBesideTheOneInCharge() {
        left()
        val two = twoParts()
        bob.edit { snap ->
            snap.inboundSessions[two.key] = two.late.copy(verified = true, vouched = false, outside = false)
            snap.backupCovers[two.key] = two.early
            snap.backupQueue.clear()
        }
        assertEquals(true, bob.cover()!!.outside)
        assertEquals("hello", bob.read(two.first))
        assertEquals(false, bob.cover()!!.outside)
        assertEquals(false, bob.key().outside)
        assertEquals(1, bob.storage.load().backupQueue.size)
    }

    private fun staysOutside(wrong: (SealedRoomMessage) -> SealedRoomMessage) {
        val m = alice.send("hello")
        left()
        bob.engine.receiveToDevice()
        assertTrue(bob.open(wrong(m)) is DecryptedMessageResult.Failed)
        assertEquals(true, bob.key().outside)
        assertOnlyHere(m)
    }

    @Test
    fun oneThatNamesAnotherRoomDoesNot() = staysOutside { it.copy(roomId = "rm_2") }

    @Test
    fun oneThatNamesAnotherSenderDoesNot() = staysOutside { it.copy(senderId = "usr_carol") }

    @Test
    fun aDamagedOneDoesNot() = staysOutside { m ->
        val body = JSONObject(m.body)
        m.copy(body = body.put("ciphertext", body.getString("ciphertext").reversed()).toString())
    }

    @Test
    fun aReplayDoesNot() = staysOutside { m ->
        val env = JSONObject(m.body)
        bob.edit { it.seenIndices["${env.getString("sender_key")}\n${env.getString("session_id")}\n0"] = "msg_other" }
        m
    }

    @Test
    fun aKeyOfAnUnknownDeviceStaysHereAlsoAfterItsMessageOpened() {
        val m = alice.send("hello")
        signOut(alice)
        unsigned(0)
        left()
        bob.engine.receiveToDevice()
        assertEquals("hello", bob.read(m))
        assertOnlyHere(m)
    }

    @Test
    fun aSignedOutSenderWhoLeftKeepsTheMark() {
        val m = alice.send("hello")
        signOut(alice)
        left()
        bob.engine.receiveToDevice()
        assertOnlyHere(m)
        assertEquals("hello", bob.read(m))
        assertEquals(false to true, bob.key().verified to bob.key().vouched)
        assertSaved("hello", m)
        assertFalse(bob.another().opened(m).proven)
    }

    @Test
    fun theMessageShowsWhenThatCannotBeStoredAndTheNextOpeningTriesAgain() {
        val m = alice.send("hello")
        left()
        bob.engine.receiveToDevice()
        bob.storage.refuses = { true }
        assertEquals("hello", bob.read(m))
        assertFalse(bob.engine.hasUnsavedKeys)
        bob.storage.refuses = { false }
        assertEquals(true, bob.key().outside)
        assertEquals("hello", bob.read(m))
        assertSaved("hello", m)
    }

    // The sender's changed identity is accepted later.

    /** Alice makes a new identity on the same device, whose keys it signs, and starts a new session. */
    private fun startOver() {
        alice.recovery = alice.engine.setupIdentity(reset = true).recoveryKey
        alice.edit { it.outboundSessions.clear() }
    }

    /** What Bob knows Alice by, and then her new identity and [body] under it. */
    private fun afterAChange(body: String = "after"): SealedRoomMessage {
        bob.send("before")
        startOver()
        return alice.send(body)
    }

    private fun kept() = bob.storage.load().heldDevices.values

    private fun goesOnceAccepted(signedOut: Boolean) {
        val m = afterAChange()
        if (signedOut) signOut(alice)
        bob.engine.receiveToDevice()
        assertNotNull(bob.change())
        assertEquals("after", bob.read(m))
        assertOnlyHere(m)
        assertEquals(1, kept().size)
        bob.accept()
        assertEquals(0, kept().size)
        bob.key().let { assertEquals(Triple(false, true, null), Triple(it.verified, it.vouched, it.held)) }
        assertTrue(bob.engine.hasUnsavedKeys)
        assertSaved("after", m)
        for (p in listOf(bob, bob.another())) p.opened(m).let { assertEquals(false to false, it.authenticated to it.proven) }
    }

    @Test
    fun theKeyGoesWhenTheSenderIsStillSignedIn() = goesOnceAccepted(signedOut = false)

    @Test
    fun theKeyGoesWhenTheSenderHasSignedOut() = goesOnceAccepted(signedOut = true)

    private fun takesBothParts(earlierFirst: Boolean) {
        val first = afterAChange()
        val second = alice.sendAgain("second")
        val other = mail().removeAt(if (earlierFirst) 1 else 0)
        bob.engine.receiveToDevice()
        mail() += other
        bob.engine.receiveToDevice()
        bob.accept()
        assertSaved("after", first)
        assertEquals("second", bob.another().read(second))
    }

    @Test
    fun theLaterPartOfASessionThenTheEarlierOne() = takesBothParts(earlierFirst = false)

    @Test
    fun theEarlierPartOfASessionThenTheLaterOne() = takesBothParts(earlierFirst = true)

    /** The same device keys, signed by two new identities one after the other: only the second is accepted. */
    private fun onlyUnderTheAcceptedOne(signedOut: Boolean) {
        val between = afterAChange("between")
        bob.engine.receiveToDevice()
        startOver()
        val m = alice.send("after")
        if (signedOut) signOut(alice)
        bob.engine.receiveToDevice()
        assertEquals(2, kept().size)
        bob.looks()
        bob.accept()
        assertEquals("one of the two", listOf(false, true), bob.keys().map { it.vouched }.sorted())
        bob.engine.flushBackup()
        assertTrue(bob.onlyHere())
        val next = bob.another()
        assertEquals("after", next.read(m))
        assertNull(next.read(between))
    }

    @Test
    fun onlyTheKeyUnderTheAcceptedIdentityWhileTheDeviceIsListed() = onlyUnderTheAcceptedOne(signedOut = false)

    @Test
    fun onlyTheKeyUnderTheAcceptedIdentityAfterTheDeviceSignedOut() = onlyUnderTheAcceptedOne(signedOut = true)

    @Test
    fun aKeyWithoutAKeptSignatureStaysHereAlsoWhileItsDeviceIsListed() {
        val m = afterAChange()
        unsigned(0)
        bob.engine.receiveToDevice()
        assertEquals(0, kept().size)
        bob.accept()
        assertOnlyHere(m)
    }

    @Test
    fun itIsAcceptedAndCheckedLaterWhenThisDeviceCanStoreNothingMore() {
        val m = afterAChange()
        bob.engine.receiveToDevice()
        bob.storage.refuses = { it.heldDevices.isEmpty() }
        bob.accept()
        assertNull(bob.change())
        assertFalse(bob.key().vouched)
        bob.storage.refuses = { false }
        bob.engine.receiveToDevice()
        assertSaved("after", m)
    }

    private fun alsoWhenTheSenderHadLeft(readFirst: Boolean) {
        val m = afterAChange()
        left()
        bob.engine.receiveToDevice()
        if (readFirst) assertEquals("after", bob.read(m))
        bob.accept()
        if (!readFirst) {
            assertOnlyHere(m)
            assertEquals("after", bob.read(m))
        }
        assertSaved("after", m)
    }

    @Test
    fun alsoWhenTheSenderHadLeftAndTheirMessageOpenedBefore() = alsoWhenTheSenderHadLeft(readFirst = true)

    @Test
    fun alsoWhenTheSenderHadLeftAndTheirMessageOpensAfterwards() = alsoWhenTheSenderHadLeft(readFirst = false)

    @Test
    fun itFollowsWhatWasAcceptedOnAnotherDeviceAlsoForALaterChange() {
        val laptop = bob.another()
        val first = afterAChange("first")
        bob.engine.receiveToDevice()
        bob.accept()
        assertSaved("first", first)

        startOver()
        val m = alice.send("second")
        signOut(alice)
        bob.engine.receiveToDevice()
        laptop.looks()
        laptop.accept()
        bob.looks()
        assertNull(bob.change())
        bob.engine.receiveToDevice()
        assertSaved("second", m)
    }

    @Test
    fun aCheckThatGotNoAnswerIsMadeUpForByTheNextMail() {
        val m = afterAChange()
        bob.engine.receiveToDevice()
        bob.offline = true
        bob.accept()
        assertNull("the acceptance itself holds", bob.change())
        assertOnlyHereBeforeTheCheck()
        bob.offline = false
        bob.engine.receiveToDevice()
        assertSaved("after", m)
    }

    private fun assertOnlyHereBeforeTheCheck() {
        assertFalse(bob.key().vouched)
        assertEquals(1, kept().size)
    }

    @Test
    fun anOlderListOfDevicesLeavesTheCheckToTheNextStart() {
        val m = afterAChange()
        val older = server.masterFor(alice.id)!!
        signOut(alice)
        val newest = server.masterFor(alice.id)!!
        bob.engine.receiveToDevice()
        bob.offline = true
        bob.accept()
        bob.offline = false
        bob.looks()
        server.setMasterFor(alice.id, older)
        bob.engine.receiveToDevice()
        assertOnlyHereBeforeTheCheck()
        server.setMasterFor(alice.id, newest)
        bob.engine.receiveToDevice()
        assertOnlyHereBeforeTheCheck()
        bob.engine = bob.open()
        bob.engine.receiveToDevice()
        assertEquals(0, kept().size)
        assertSaved("after", m)
    }

    @Test
    fun itStaysHereWhileTheChangeIsNotAccepted() {
        val m = afterAChange()
        bob.engine.receiveToDevice()
        bob.engine = bob.open()
        bob.engine.receiveToDevice()
        assertOnlyHereBeforeTheCheck()
        assertOnlyHere(m)
    }

    @Test
    fun aKeyFromBeforeTheChangeStaysAsItWas() {
        bob.send("before")
        val early = alice.send("early")
        bob.engine.receiveToDevice()
        bob.change { it.copy(verified = false) }
        bob.edit { it.backupQueue.clear() }
        val stays = bob.key()
        startOver()
        val m = alice.send("after")
        bob.engine.receiveToDevice()
        bob.accept()
        assertTrue(stays in bob.keys())
        bob.engine.flushBackup()
        val next = bob.another()
        assertEquals("after", next.read(m))
        assertNull(next.read(early))
    }

    @Test
    fun noSignatureIsKeptForAKeyThatGoesAtOnce() {
        val m = alice.send("hello")
        bob.engine.receiveToDevice()
        assertEquals(0, kept().size)
        assertNull(bob.key().held)
        assertSaved("hello", m)
    }

    @Test
    fun onlySoManySignaturesAreKeptOfOnePerson() {
        val m = afterAChange()
        val real = mail()[0]
        bob.edit { snap ->
            repeat(32) { i -> HeldDevice(alice.id, real.senderKeys.copy(deviceId = "D$i")).let { snap.heldDevices[it.id] = it } }
        }
        bob.engine.receiveToDevice()
        assertEquals(32, kept().size)
        assertNull(bob.key().held)
        assertEquals("after", bob.read(m))
    }

    @Test
    fun whatWasKeptBeforeThisDeviceHadAnIdentityIsDroppedWithTheRestItBelieved() {
        val carol = Person("usr_carol")
        carol.edit { snap -> HeldDevice(alice.id, DeviceKeyRecord("D", "c", "e", "s", "m", "x")).let { snap.heldDevices[it.id] = it } }
        carol.setUp()
        assertEquals(0, carol.storage.load().heldDevices.size)
    }

    @Test
    fun whatIsKeptIsStoredAndReadBack() {
        val snap = CryptoSnapshot()
        assertFalse(JSONObject(snap.toJsonString()).has("held_devices"))
        val held = HeldDevice(alice.id, DeviceKeyRecord("D", "c", "e", "s", "m", "x"), setOf("one", "two"))
        snap.heldDevices[held.id] = held
        val key = InboundRoomSession("p", ROOM, alice.id, "D", "c", 0L, verified = false, held = held.id)
        snap.inboundSessions["one"] = key
        val back = CryptoSnapshot.fromJsonString(snap.toJsonString())
        assertEquals(snap.heldDevices.toMap(), back.heldDevices.toMap())
        assertEquals(key, back.inboundSessions["one"])
        assertTrue(held.cameWith(key))
        assertFalse(held.copy(keys = held.keys.copy(masterSignature = "n")).cameWith(key))
    }
}

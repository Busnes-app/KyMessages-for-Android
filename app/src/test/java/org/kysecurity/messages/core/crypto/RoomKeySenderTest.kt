package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** A room key is checked against the members of its room before it is kept or backed up. */
class RoomKeySenderTest {
    private val server = CryptoEngineInteropTest.FakeKeyServer()
    private var now = System.currentTimeMillis()

    private inner class Person(val id: String, val storage: InMemoryCryptoStorage = InMemoryCryptoStorage()) {
        var engine = open()
        fun open() = CryptoEngine.open(id, server.clientFor(id), storage, clockMs = { now })
        fun held() = storage.load().inboundSessions.values.toList()
        fun edit(change: (CryptoSnapshot) -> Unit) {
            val snap = storage.load()
            change(snap)
            storage.save(snap)
            engine = open()
        }
        fun editKeys(change: (InboundRoomSession) -> InboundRoomSession) = edit { snap ->
            for ((k, v) in snap.inboundSessions.toList()) snap.inboundSessions[k] = change(v)
        }
    }

    private val alice = Person("usr_alice").apply { engine.setupIdentity() }
    private val bob = Person("usr_bob").apply { engine.setupIdentity() }
    private val carol = Person("usr_carol").apply { engine.setupIdentity() }

    private fun Person.send(body: String, room: String = ROOM) = SealedRoomMessage(
        "msg_$body", room, id, engine.encryptRoomMessage(room, listOf("usr_alice", "usr_bob", "usr_carol"), RoomMessageInner(room, "text", body)),
    )

    /** Shares the running session with everybody once more, from its current index. */
    private fun Person.sendAgain(body: String): SealedRoomMessage {
        edit { snap -> snap.outboundSessions[ROOM]!!.shared.clear() }
        return send(body)
    }

    private fun Person.read(m: SealedRoomMessage): String? =
        (engine.decryptRoomMessage(m) as? DecryptedMessageResult.Decrypted)?.inner?.body

    private fun Person.receiveAndRead(m: SealedRoomMessage): String? {
        engine.receiveToDevice()
        return read(m)
    }

    private fun waiting(p: Person) = server.mailboxSize(p.id, p.engine.deviceId)
    private fun members(vararg ids: String, room: String = ROOM) = run { server.rooms[room] = ids.toSet() }
    private fun Person.isQueueEmpty() = !storage.load().hasBackupWork
    private fun backedUp() = server.backedUp("usr_bob")

    @Test
    fun aKeyWhoseSenderLeftTheRoomBeforeItArrivedStillOpensTheirMessages() {
        members("usr_alice", "usr_bob")
        val m = alice.send("before leaving")
        members("usr_bob")
        assertEquals("before leaving", bob.receiveAndRead(m))
    }

    @Test
    fun aKeyFromOutsideTheRoomStaysOutOfTheBackupUntilItsSenderIsAMember() {
        members("usr_alice", "usr_bob")
        alice.send("before leaving")
        members("usr_bob")
        // Not opened: a message that opens is another way in (HeldKeysTest).
        bob.engine.receiveToDevice()
        bob.held().single().let { assertEquals(Triple(true, true, 0L), Triple(it.verified, it.outside, it.firstIndex)) }
        assertTrue(bob.isQueueEmpty())

        assertTrue("a sign-out has to warn", bob.storage.load().hasKeysOnlyHere)

        // Nor does anything that is queued some other way.
        bob.edit { snap -> snap.backupQueue += snap.inboundSessions.keys }
        assertEquals(0, bob.engine.flushBackup())
        assertTrue(bob.isQueueEmpty())
        assertEquals(0, backedUp())

        // Back in the room: the same session counts, as far back as this device holds it.
        members("usr_alice", "usr_bob")
        assertEquals("back again", bob.receiveAndRead(alice.sendAgain("back again")))
        bob.held().single().let { assertEquals(Triple(true, false, 0L), Triple(it.verified, it.outside, it.firstIndex)) }
        assertEquals(1, bob.engine.flushBackup())
        assertEquals(listOf(0L), server.backupStartsAt("usr_bob", ROOM))

        // A session taken from a member stays one when they leave and share it once more.
        val late = alice.sendAgain("and gone")
        members("usr_bob")
        assertEquals("and gone", bob.receiveAndRead(late))
        assertEquals(false, bob.held().single().outside)

        // Also when that later copy reaches further back and takes the place of the one held.
        members("usr_alice", "usr_bob")
        val further = alice.sendAgain("further back")
        members("usr_bob")
        bob.editKeys { rec -> rec.copy(firstIndex = 99) }
        assertEquals("further back", bob.receiveAndRead(further))
        bob.held().single().let {
            assertTrue(it.firstIndex < 99)
            assertEquals(false, it.outside)
        }
    }

    @Test
    fun theSameHoldsForAKeyFromADeviceNobodyVouchesFor() {
        val dave = Person("usr_dave").apply { engine.setupIdentity() }
        val identity = server.masterFor(dave.id)!!
        fun Person.toBob(body: String) = SealedRoomMessage("msg_$body", ROOM, id, engine.encryptRoomMessage(ROOM, listOf("usr_bob"), RoomMessageInner(ROOM, "text", body)))
        members("usr_dave", "usr_bob")
        dave.toBob("before leaving")
        server.loseMaster(dave.id)
        members("usr_bob")
        bob.engine.receiveToDevice()
        bob.held().single().let { assertEquals(false to true, it.verified to it.outside) }
        assertTrue(bob.isQueueEmpty())
        assertTrue("a sign-out has to warn", bob.storage.load().hasKeysOnlyHere)

        members("usr_dave", "usr_bob")
        server.setMasterFor(dave.id, identity)
        dave.edit { snap -> snap.outboundSessions[ROOM]!!.shared.clear() }
        val again = dave.toBob("back again")
        server.loseMaster(dave.id)
        assertEquals("back again", bob.receiveAndRead(again))
        bob.held().single().let { assertEquals(Triple(false, false, 0L), Triple(it.verified, it.outside, it.firstIndex)) }
        assertTrue("still not for the backup", bob.isQueueEmpty())
        assertTrue(bob.storage.load().hasKeysOnlyHere)
    }

    @Test
    fun anEarlierKeyKeptBesideABackedUpOneIsStillOnlyHere() {
        val dave = Person("usr_dave").apply { engine.setupIdentity() }
        val identity = server.masterFor(dave.id)!!
        fun Person.toBob(body: String) = SealedRoomMessage("msg_$body", ROOM, id, engine.encryptRoomMessage(ROOM, listOf("usr_bob"), RoomMessageInner(ROOM, "text", body)))
        members("usr_dave", "usr_bob")
        val first = dave.toBob("first")
        server.loseMaster(dave.id)
        assertEquals("first", bob.receiveAndRead(first))

        server.setMasterFor(dave.id, identity)
        dave.edit { snap -> snap.outboundSessions[ROOM]!!.shared.clear() }
        val second = dave.toBob("second")
        bob.engine = bob.open()
        assertEquals("second", bob.receiveAndRead(second))
        bob.engine.flushBackup()

        assertTrue("the later key is in the backup", bob.isQueueEmpty())
        assertEquals(listOf(1L), server.backupStartsAt("usr_bob", ROOM))
        bob.held().single().let { assertEquals(true to 1L, it.verified to it.firstIndex) }
        assertEquals("only the earlier key opens it", "first", bob.read(first))
        assertTrue("a sign-out has to warn", bob.storage.load().hasKeysOnlyHere)
    }

    @Test
    fun aKeyForARoomThisPersonIsNotInIsNeitherKeptNorBackedUp() {
        members("usr_alice", "usr_bob")
        val m = alice.send("not your room")
        assertEquals(1, waiting(bob))
        members("usr_alice")
        assertNull(bob.receiveAndRead(m))
        assertEquals(emptyList<InboundRoomSession>(), bob.held())
        assertTrue(bob.isQueueEmpty())
        assertEquals("used up", 0, waiting(bob))
        // The Olm session it came through still works.
        assertEquals("another room", bob.receiveAndRead(alice.send("another room", "rm_2")))
    }

    @Test
    fun aRoomThatCannotBeLookedUpKeepsItsKeyOnTheServerWhileOthersGoOn() {
        server.brokenRooms += ROOM
        val m = alice.send("later")
        val after = alice.send("same sender, later", "rm_2")
        val other = carol.send("another sender", "rm_2")
        assertThrows(RoomMembersUnknownException::class.java) { bob.engine.receiveToDevice() }
        assertEquals("another sender", bob.read(other))
        assertNull(bob.read(m))
        assertNull("in the order they were sent", bob.read(after))
        assertEquals(2, waiting(bob))
        assertEquals(1, bob.held().size)

        // Within the pause the server isn't asked about the room again.
        val lookups = server.roomLookups.count { it == ROOM }
        assertThrows(RoomMembersUnknownException::class.java) { bob.engine.receiveToDevice() }
        assertEquals(lookups, server.roomLookups.count { it == ROOM })

        server.brokenRooms.clear()
        now += 5_000
        assertEquals("later", bob.receiveAndRead(m))
        assertEquals("same sender, later", bob.read(after))
        assertEquals(0, waiting(bob))
    }

    @Test
    fun moreThanAPageOfWaitingKeysDoesNotHideTheMailBehindIt() {
        server.brokenRooms += ROOM
        val first = alice.send("first")
        repeat(100) { alice.sendAgain("again $it") }
        val other = carol.send("behind them", "rm_2")
        assertThrows(RoomMembersUnknownException::class.java) { bob.engine.receiveToDevice() }
        assertEquals("behind them", bob.read(other))
        assertEquals(101, waiting(bob))

        server.brokenRooms.clear()
        now += 5_000
        assertEquals("first", bob.receiveAndRead(first))
        assertEquals(0, waiting(bob))
    }

    @Test
    fun aPageThatComesAgainEndsTheRun() {
        server.brokenRooms += ROOM
        alice.send("first")
        repeat(101) { alice.sendAgain("again $it") }
        for (broken in listOf(true, false)) {
            if (!broken) {
                server.brokenRooms.clear()
                now += 5_000
            }
            var pages = 0
            val real = server.clientFor("usr_bob")
            val page = real.fetchToDevice(bob.engine.deviceId, 0)
            assertEquals(100, page.size)
            val same = object : KeyServerClient by real {
                override fun fetchToDevice(deviceId: String, after: Long) = page.also { check(++pages < 5) { "no end" } }
            }
            val engine = CryptoEngine.open("usr_bob", same, bob.storage, clockMs = { now })
            if (broken) assertThrows(RoomMembersUnknownException::class.java) { engine.receiveToDevice() } else engine.receiveToDevice()
            assertEquals(2, pages)
        }
    }

    @Test
    fun aKeyThatHadToWaitOpensInARunningSessionToo() {
        // Both sides have written, so what follows no longer starts a session but needs the one that is there.
        assertEquals("hello", bob.receiveAndRead(alice.send("hello", "rm_2")))
        assertEquals("hello back", alice.receiveAndRead(bob.send("hello back", "rm_2")))
        server.brokenRooms += ROOM
        val m = alice.send("later")
        assertThrows(RoomMembersUnknownException::class.java) { bob.engine.receiveToDevice() }
        server.brokenRooms.clear()
        now += 5_000
        assertEquals("later", bob.receiveAndRead(m))
    }

    @Test
    fun aKeyThatHadToWaitOpensAlsoAfterANewStart() {
        server.brokenRooms += ROOM
        val m = alice.send("later")
        assertThrows(RoomMembersUnknownException::class.java) { bob.engine.receiveToDevice() }
        bob.engine = bob.open()
        server.brokenRooms.clear()
        assertEquals("later", bob.receiveAndRead(m))
    }

    @Test
    fun aKeyFromAnEarlierVersionIsCheckedBeforeItsNextBackup() {
        val m = alice.send("old")
        assertEquals("old", bob.receiveAndRead(m))
        fun asBefore() = bob.editKeys { rec -> rec.copy(outside = null) }

        // Not while nobody can say.
        asBefore()
        server.brokenRooms += ROOM
        assertThrows(RoomMembersUnknownException::class.java) { bob.engine.flushBackup() }
        assertEquals(0, backedUp())
        assertFalse(bob.isQueueEmpty())
        assertNull(bob.held().single().outside)

        // Not from outside the room, but it goes on opening messages.
        server.brokenRooms.clear()
        now += 5_000
        members("usr_bob")
        assertEquals(0, bob.engine.flushBackup())
        assertEquals(true, bob.held().single().outside)
        assertEquals(0, backedUp())
        assertTrue(bob.isQueueEmpty())
        assertEquals("old", bob.read(m))

        // From a member it goes up.
        asBefore()
        bob.edit { snap -> snap.backupQueue += snap.inboundSessions.keys }
        members("usr_alice", "usr_bob")
        assertEquals(1, bob.engine.flushBackup())
        assertEquals(false, bob.held().single().outside)
    }

    @Test
    fun aRoomThatCannotBeLookedUpDoesNotHoldUpTheBackupOfOthers() {
        bob.receiveAndRead(alice.send("a"))
        bob.receiveAndRead(alice.send("b", "rm_2"))
        bob.editKeys { rec -> rec.copy(outside = null) }
        server.brokenRooms += ROOM
        assertThrows(RoomMembersUnknownException::class.java) { bob.engine.flushBackup() }
        assertEquals(listOf(0L), server.backupStartsAt("usr_bob", "rm_2"))
        assertEquals(1, backedUp())
        assertEquals(1, bob.storage.load().backupQueue.size)
    }

    @Test
    fun aKeyOfARoomThisPersonLeftKeepsWaitingUnchecked() {
        bob.receiveAndRead(alice.send("old"))
        bob.editKeys { rec -> rec.copy(outside = null) }
        members("usr_alice")
        assertEquals(0, bob.engine.flushBackup())
        assertNull(bob.held().single().outside)
        members("usr_alice", "usr_bob")
        assertEquals(1, bob.engine.flushBackup())
    }

    @Test
    fun aKeyMadeOnThisDeviceGoesIntoTheBackupWithoutAQuestion() {
        bob.send("mine")
        assertEquals(false, bob.held().single().outside)
        server.brokenRooms += ROOM
        server.roomLookups.clear()
        assertEquals(1, bob.engine.flushBackup())
        assertEquals(1, backedUp())
        assertTrue(server.roomLookups.isEmpty())
    }

    @Test
    fun aKeyOfThisPersonFromAnEarlierVersionIsCheckedToo() {
        val m = bob.send("mine")
        fun asBefore() = bob.edit { snap ->
            for ((k, v) in snap.inboundSessions.toList()) snap.inboundSessions[k] = v.copy(outside = null)
            snap.backupQueue += snap.inboundSessions.keys
        }
        asBefore()
        assertEquals("usr_bob", bob.held().single().senderUser)
        server.brokenRooms += ROOM
        assertThrows(RoomMembersUnknownException::class.java) { bob.engine.flushBackup() }
        server.brokenRooms.clear()
        now += 5_000
        members("usr_alice")
        assertEquals("not after leaving", 0, bob.engine.flushBackup())
        assertEquals(0, backedUp())
        assertNull(bob.held().single().outside)
        assertEquals("mine", bob.read(m))

        members("usr_alice", "usr_bob")
        assertEquals(1, bob.engine.flushBackup())
        assertEquals(false, bob.held().single().outside)
    }

    @Test
    fun aNewIdentityBacksUpNoKeyFromOutside() {
        members("usr_alice", "usr_bob")
        val m = alice.send("before leaving")
        members("usr_bob")
        bob.engine.receiveToDevice()
        bob.engine.setupIdentity(reset = true)
        bob.engine.flushBackup()
        assertEquals(0, backedUp())
        assertEquals("before leaving", bob.read(m))
    }

    @Test
    fun aRestoredBackupCountsAsChecked() {
        val key = Person("usr_dave").run {
            val setup = engine.setupIdentity()
            val m = SealedRoomMessage("m1", ROOM, id, engine.encryptRoomMessage(ROOM, listOf(id), RoomMessageInner(ROOM, "text", "mine")))
            engine.flushBackup()
            setup.recoveryKey to m
        }
        val again = Person("usr_dave")
        again.engine.restoreWithRecoveryKey(key.first)
        assertEquals("mine", again.read(key.second))
        assertTrue(again.held().single().run { fromBackup && senderChecked && worthBackup })
        server.brokenRooms += ROOM
        again.engine.flushBackup()
        assertFalse(ROOM in server.roomLookups.takeLast(1))
    }

    @Test
    fun theMarkIsStoredAndAnEarlierVersionKeepsSuchAKeyOutOfTheBackupToo() {
        val rec = InboundRoomSession("p", ROOM, "usr_alice", "dev", "sender", 3, verified = true)
        for (outside in listOf(null, false, true)) for (verified in listOf(true, false)) {
            val stored = CryptoSnapshot().apply { inboundSessions["k"] = rec.copy(outside = outside, verified = verified) }
            val text = JSONObject(stored.toJsonString())
            assertEquals(rec.copy(outside = outside, verified = verified), CryptoSnapshot.fromJsonString(text.toString()).inboundSessions["k"])
            // Earlier versions read only this and back up what is verified.
            val seen = text.getJSONObject("inbound_sessions").getJSONObject("k").getBoolean("verified")
            assertEquals(verified && outside != true, seen)
        }
        assertFalse(rec.copy(outside = true).worthBackup)
        assertTrue(rec.copy(outside = false).worthBackup)
    }

    private companion object {
        const val ROOM = "rm_1"
    }
}

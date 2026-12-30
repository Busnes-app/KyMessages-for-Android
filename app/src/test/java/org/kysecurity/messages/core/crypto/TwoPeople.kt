package org.kysecurity.messages.core.crypto

import java.io.IOException

/** Alice sends to Bob in one room, with the server and the devices both have. */
abstract class TwoPeople {
    /** Refuses to save what [refuses] says. */
    internal class BreakableStorage(private val inner: InMemoryCryptoStorage = InMemoryCryptoStorage()) : CryptoStorage by inner {
        var refuses: (CryptoSnapshot) -> Boolean = { false }
        override fun save(snapshot: CryptoSnapshot) {
            if (refuses(snapshot)) throw IOException("The disk is full.")
            inner.save(snapshot)
        }
    }

    internal val server = CryptoEngineInteropTest.FakeKeyServer(TENANT)

    internal inner class Person(val id: String, val storage: BreakableStorage = BreakableStorage()) {
        /** Whether this person's devices get no answer about Alice. */
        var offline = false
        private val client = server.clientFor(id).let { real ->
            object : KeyServerClient by real {
                override fun queryKeys(userIds: List<String>): KeyQueryBatch {
                    if (offline && "usr_alice" in userIds) throw IOException("No answer.")
                    return real.queryKeys(userIds)
                }
            }
        }
        var engine = open()
        var recovery = ""
        fun open() = CryptoEngine.open(id, client, storage)
        fun edit(change: (CryptoSnapshot) -> Unit) {
            val snap = storage.load()
            change(snap)
            storage.save(snap)
            engine = open()
        }
        fun keys() = storage.load().inboundSessions.values.filter { it.senderUser == "usr_alice" }
        fun key() = keys().single()
        fun cover() = storage.load().backupCovers.values.singleOrNull()
        fun change(how: (InboundRoomSession) -> InboundRoomSession) = edit { snap ->
            for ((k, r) in snap.inboundSessions.toList()) if (r.senderUser == "usr_alice") snap.inboundSessions[k] = how(r)
        }
        fun setUp() = apply { recovery = engine.setupIdentity().recoveryKey }
        fun open(m: SealedRoomMessage) = engine.decryptRoomMessage(m)
        fun opened(m: SealedRoomMessage) = open(m) as DecryptedMessageResult.Decrypted
        fun read(m: SealedRoomMessage) = (open(m) as? DecryptedMessageResult.Decrypted)?.inner?.body
        /** Reads the whole key backup again. */
        fun rereads() {
            edit { it.backupRereading = BackupRereading(it.localIdentity!!.version, notBeforeMs = 0L) }
            engine.flushBackup()
        }
        /** Compares what the server shows about Alice with what this device knows. */
        fun looks() {
            engine.contactKeys(listOf("usr_alice"))
        }
        fun change() = storage.load().trustState.pendingChanges["usr_alice"]
        fun accept() = change()!!.let { engine.acceptIdentityChange("usr_alice", it.pinnedFingerprint, it.candidateFingerprint) }
        fun onlyHere() = storage.load().hasKeysOnlyHere
    }

    internal val alice = Person("usr_alice").setUp()
    internal val bob = Person("usr_bob").setUp()

    init {
        server.rooms[ROOM] = setOf("usr_alice", "usr_bob")
    }

    internal fun Person.send(body: String, id: String = "msg_$body", type: String = "text", revision: Long = 0L) = SealedRoomMessage(
        id, ROOM, this.id,
        engine.encryptRoomMessage(
            ROOM, listOf("usr_alice", "usr_bob"),
            if (type == "edit") RoomMessageInner(ROOM, type, body, messageId = id, revision = revision) else RoomMessageInner(ROOM, type, body),
        ),
    )

    /** Hands out the running session once more, from its current message on. */
    internal fun Person.sendAgain(body: String): SealedRoomMessage {
        edit { snap -> snap.outboundSessions[ROOM]!!.shared.clear() }
        return send(body)
    }

    internal fun mail() = server.mailFor(bob.id, bob.engine.deviceId)
    internal fun changeKeys(at: Int, change: (DeviceKeyRecord) -> DeviceKeyRecord) {
        val m = mail()[at]
        mail()[at] = m.copy(senderKeys = change(m.senderKeys!!))
    }
    internal fun unsigned(at: Int) = changeKeys(at) { it.copy(masterSignature = "") }

    internal fun seedOf(p: Person) = E2eeId.masterFromSeed(E2eeId.decodeBase64(p.storage.load().localIdentity!!.masterSeedBase64))

    internal fun putList(epoch: Long, ids: List<String>) {
        val m = server.masterFor(alice.id)!!
        val signature = seedOf(alice).sign(E2eeId.DOMAIN_DEVICE_LIST, E2eeId.deviceListMessage(TENANT, alice.id, m.version, epoch, ids))
        server.setMasterFor(alice.id, m.copy(deviceList = SignedDeviceList(epoch, ids, E2eeId.encodeBase64(signature))))
    }

    /** Signs [p], a device of Alice's, out: her newest list no longer names it, and the server forgets it. */
    internal fun signOut(p: Person) {
        val list = server.masterFor(alice.id)!!.deviceList!!
        putList(list.epoch + 1, list.deviceIds - p.engine.deviceId)
        server.forgetDevice(alice.id, p.engine.deviceId)
    }

    /** A session Bob got twice, from its first message ([early]) and from its second ([late]), from a device that signed out. */
    internal class TwoParts(val key: String, val first: SealedRoomMessage, val early: InboundRoomSession, val late: InboundRoomSession)

    /** Leaves Bob with only the later part. */
    internal fun twoParts(): TwoParts {
        val m = alice.send("hello")
        alice.sendAgain("second")
        signOut(alice)
        val later = mail().removeAt(1)
        bob.engine.receiveToDevice()
        val (k, early) = bob.storage.load().inboundSessions.entries.single { it.value.senderUser == alice.id }
        bob.edit { it.inboundSessions -= k; it.backupQueue -= k }
        mail() += later
        bob.engine.receiveToDevice()
        return TwoParts(k, m, early, bob.key())
    }

    internal fun Person.another() = Person(id).also { it.engine.restoreWithRecoveryKey(recovery) }

    internal companion object {
        const val ROOM = "rm_1"
        const val TENANT = "tenant_interop"
    }
}

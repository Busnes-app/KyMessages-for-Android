package org.kysecurity.messages.core.crypto

import java.io.IOException
import java.lang.ref.WeakReference
import java.security.SecureRandom
import org.json.JSONArray
import org.json.JSONObject

/**
 * A device's keys as first seen. [vouched]: its user's identity signed them. A pin without it is from
 * an earlier version.
 */
data class DevicePin(
    val curve25519: String,
    val ed25519: String,
    val vouched: Boolean = false,
)

data class OlmSessionEntry(
    val pickle: String,
    val usedAtMs: Long,
)

data class OutboundRoomSession(
    val pickle: String,
    val createdAtMs: Long,
    /** `"userId\ndeviceId"` -> `"curve25519"` or `"curve25519+pq"`. */
    val shared: MutableMap<String, String> = LinkedHashMap(),
)

data class InboundRoomSession(
    val pickle: String,
    val roomId: String,
    val senderUser: String,
    val senderDevice: String,
    val senderKey: String,
    val firstIndex: Long,
    val verified: Boolean,
    val fromBackup: Boolean = false,
    /**
     * Whether the sender was not in the room when the key came. It still opens their messages, but stays
     * out of the key backup. Null if nobody checked yet, as for a key kept by an earlier version.
     */
    val outside: Boolean? = null,
    /**
     * Whether the sender's identity signed the device this came from, but its signed list no longer names it:
     * the device had signed out. Goes into the key backup and comes back out of it with this mark; its messages
     * open, but their sender doesn't count as checked. Never together with [verified].
     */
    val vouched: Boolean = false,
    /**
     * Set while a change of the sender's identity waited for the user as the key came: which [HeldDevice] came with
     * it. Only that one can make it [vouched] later.
     */
    val held: String? = null,
) {
    /** Whether the key backup may have this key. The only place that decides it; [senderChecked] comes first. */
    val worthBackup: Boolean get() = (verified || vouched) && outside != true

    /** How much is known about where the key came from: 3 a listed device, 2 the key backup, 1 [vouched], 0 nothing. */
    val standing: Int get() = when {
        vouched -> 1
        fromBackup -> 2
        verified -> 3
        else -> 0
    }

    /** Whether this key is on this device and never goes into the backup as it is. */
    val onlyHere: Boolean get() = !worthBackup && !fromBackup

    /** What this user's own backup gave back was in it already. */
    val senderChecked: Boolean get() = outside != null || fromBackup
}

/** What changes when a key arrives for a session: the one in charge, the one kept beside it, or nothing. */
internal data class PlacedKey(val primary: InboundRoomSession? = null, val cover: InboundRoomSession? = null)

/**
 * Where the arriving key [r] of a session goes, beside the [known] one and its [cover]. The one with the higher
 * [InboundRoomSession.standing] is in charge, and among equals the one that reaches further back. What only the
 * other opens stays readable through the cover, which no key of lower standing takes over.
 */
internal fun placeKey(known: InboundRoomSession?, cover: InboundRoomSession?, r: InboundRoomSession): PlacedKey {
    if (known == null) return PlacedKey(primary = r)
    fun asCover(c: InboundRoomSession): InboundRoomSession? = c.takeIf {
        cover == null || (
            (c.firstIndex < cover.firstIndex || c.standing > cover.standing) &&
                c.firstIndex <= cover.firstIndex && c.standing >= cover.standing
            )
    }
    return when {
        r.standing > known.standing -> PlacedKey(r, if (known.firstIndex < r.firstIndex) asCover(known) else null)
        r.firstIndex >= known.firstIndex -> PlacedKey()
        r.standing < known.standing -> PlacedKey(cover = asCover(r))
        else -> PlacedKey(primary = r)
    }
}

data class LocalMasterIdentity(
    val tenantId: String,
    val version: Long,
    val masterKeyBase64: String,
    val fingerprintHex: String,
    val masterSeedBase64: String,
    val backupPublicKeyBase64: String,
    val backupSeedBase64: String,
    val backupGeneration: Long,
    val pinsCounter: Long = 0L,
)

/**
 * Recoverable in-progress identity setup persisted before `putMaster` and cleared once
 * cross-signing and device-list enlistment succeed, preventing identity or recovery-key loss
 * if enlistment fails transiently.
 */
data class PendingIdentitySetup(
    val tenantId: String,
    val expectedVersion: Long,
    val masterSeedBase64: String,
    val backupSeedBase64: String,
    val recoverySecretBase64: String,
    /** See [KeptIdentity.replaced]. */
    val replaced: String? = null,
)

/**
 * Recoverable transferred QR verification seeds persisted immediately after consuming the
 * single-use server pairing, cleared once identity adoption and backup restore succeed.
 */
data class PendingQrAdoption(
    val pairingId: String,
    val expectedFingerprintHex: String,
    val masterSeedBase64: String,
    val backupSeedBase64: String,
)

/**
 * A pinned contact, as in the synced pin set Chat web writes. [verified] (KM-2 H3) says the user
 * compared exactly [fingerprint] out of band; [vn] counts its changes, so the newest mark wins
 * across the user's devices. A changed key starts a new record without it.
 */
data class ContactPinRecord(
    val fingerprint: String,
    val n: Long = 1L,
    val accepted: Boolean = false,
    val prev: String? = null,
    val verified: Boolean = false,
    val vn: Long = 0L,
)

/**
 * The newest identity this device has checked, as the server had it: public keys, their signatures and the
 * wrapped private keys. It is what the server gets back if it lost it. [replaced] is the master key it was
 * made to replace on this device, empty if there was none, and null if this device doesn't know.
 */
data class KeptIdentity(
    val tenantId: String,
    val version: Long,
    val masterKey: String,
    val selfSignature: String,
    val backupPublicKey: String,
    val backupSignature: String,
    val wrappedMasterKey: String,
    val wrappedBackupKey: String,
    val replaced: String? = null,
)

/** The number of the device list [device] was about to publish with itself in it, and whose list. */
data class Enlisting(val list: String, val epoch: Long, val device: String)

/**
 * Where reading the key backup of identity [version] goes on, and from when on it may start.
 *
 * [restoring] on a device that still takes the backup over for the first time. That goes on only in the same
 * backup, told by its [generation] and by the server's [restore] number, else it starts again.
 */
data class BackupRereading(
    val version: Long,
    val notBeforeMs: Long,
    val afterRoom: String = "",
    val afterSender: String = "",
    val afterSession: String = "",
    val restoring: Boolean = false,
    val generation: Long = 0L,
    val restore: Long = 0L,
)

/**
 * A device's keys with its owner's signature, as they came with mail while a change of the owner's identity waited
 * for the user. Mail is gone once it is read, and only this shows later which identity the device was signed by.
 * [sessions] are the inbound keys that came with it.
 */
data class HeldDevice(val userId: String, val keys: DeviceKeyRecord, val sessions: Set<String> = emptySet()) {
    /** What [InboundRoomSession.held] names it by. A device signed by two identities has two. */
    val id: String get() = keys.run {
        E2eeId.hash("kymessages.held.v1", userId, deviceId, curve25519, ed25519, xwingKey, signature, masterSignature)
    }

    fun cameWith(key: InboundRoomSession): Boolean =
        key.held == id && key.senderUser == userId && key.senderDevice == keys.deviceId && key.senderKey == keys.curve25519
}

/**
 * Atomic on-disk E2EE state for one `(origin, userId)` account.
 * Persisted encrypted at rest under Android Keystore AES-256-GCM; all vodozemac sessions
 * are additionally pickled with a random 32-byte [pickleKey].
 */
class CryptoSnapshot(
    var deviceId: String = "",
    var registered: Boolean = false,
    var fallbackGenerated: Boolean = false,
    var reregisteredNotice: Boolean = false,
    var pendingEnlistment: Boolean = false,
    /** Set until the answer is known: the list may have been published without this device hearing of it. */
    var enlisting: Enlisting? = null,
    /** The ID of this device that was taken off the user's list. Set until the user verifies this device again. */
    var takenOff: String? = null,
    /** Earlier IDs of this device that the server didn't know any more, until the present one is listed. */
    val formerDevices: MutableList<String> = ArrayList(),
    var accountPickle: String = "",
    var xwingSeedBase64: String = "",
    var xwingPublicBase64: String = "",
    var localIdentity: LocalMasterIdentity? = null,
    var pendingIdentitySetup: PendingIdentitySetup? = null,
    var pendingQrAdoption: PendingQrAdoption? = null,
    val olmSessions: MutableMap<String, OlmSessionEntry> = LinkedHashMap(),
    val outboundSessions: MutableMap<String, OutboundRoomSession> = LinkedHashMap(),
    val inboundSessions: MutableMap<String, InboundRoomSession> = LinkedHashMap(),
    val backupCovers: MutableMap<String, InboundRoomSession> = LinkedHashMap(),
    val backupQueue: MutableSet<String> = LinkedHashSet(),
    /** Room keys the key backup did not take because it is full; no longer in [backupQueue]. */
    val backupRefused: MutableSet<String> = LinkedHashSet(),
    val seenIndices: MutableMap<String, String> = LinkedHashMap(),
    val devicePins: MutableMap<String, DevicePin> = LinkedHashMap(),
    /** By [HeldDevice.id]. */
    val heldDevices: MutableMap<String, HeldDevice> = LinkedHashMap(),
    val pinRecords: MutableMap<String, ContactPinRecord> = LinkedHashMap(),
    val pinsMarks: MutableMap<String, Long> = LinkedHashMap(),
    /** The sealed pin set that belongs to the counter in [pinsMarks], under the same key. */
    val keptPins: MutableMap<String, String> = LinkedHashMap(),
    var keptIdentity: KeptIdentity? = null,
    /** The number of the server's last restore this device has answered (0 for none), and when. */
    var restoreSeen: Long = 0L,
    var restoreAtMs: Long = 0L,
    var backupRereading: BackupRereading? = null,
    /** Room keys to back up again if [backupRereading] doesn't find them in the backup. */
    val backupRefill: MutableSet<String> = LinkedHashSet(),
    /** The identity and device keys this device last signed itself for again, until the server shows it. */
    var signedAgainFor: String = "",
    val trustState: TrustState = TrustState(),
) {
    /** Whether room keys wait for the backup, or for a comparison with it. */
    internal val hasBackupWork: Boolean
        get() = backupQueue.isNotEmpty() || backupRefused.isNotEmpty() || backupRefill.isNotEmpty()

    /** Whether some room keys are stored nowhere but on this device: also those that never go into the backup. */
    val hasKeysOnlyHere: Boolean
        get() = hasBackupWork || anyOnlyHere(inboundSessions) || anyOnlyHere(backupCovers)

    private fun anyOnlyHere(keys: Map<String, InboundRoomSession>) =
        (keys as? RoomKeyMap)?.hasKeysOnlyHere ?: keys.values.any { it.onlyHere }

    /** All of it as one text, as earlier versions stored it. */
    fun toJsonString(): String = stateJson()
        .put("inbound_sessions", encodeRoomKeys(inboundSessions))
        .put("backup_covers", encodeRoomKeys(backupCovers))
        .apply { listsJson().let { lists -> for (name in lists.keys()) put(name, lists.get(name)) } }
        .toString()

    /** What grows with the number of room keys, but is no key itself. */
    internal fun listsJson(): JSONObject = JSONObject()
        .put("backup_queue", JSONArray(backupQueue.toList()))
        .put("backup_refused", JSONArray(backupRefused.toList()))
        .put("backup_refill", JSONArray(backupRefill.toList()))
        .put("seen_indices", JSONObject(seenIndices))

    internal val hasLists: Boolean
        get() = hasBackupWork || seenIndices.isNotEmpty()

    /** Everything but the room keys and [listsJson]. */
    internal fun stateJson(): JSONObject {
        val root = JSONObject()
            .put("v", 1)
            .put("device_id", deviceId)
            .put("registered", registered)
            .put("fallback_generated", fallbackGenerated)
            .put("reregistered_notice", reregisteredNotice)
            .put("pending_enlistment", pendingEnlistment)
            .put("account_pickle", accountPickle)
            .put("xwing_seed", xwingSeedBase64)
            .put("xwing_public", xwingPublicBase64)

        localIdentity?.let { id ->
            root.put(
                "local_identity",
                JSONObject()
                    .put("tenant_id", id.tenantId)
                    .put("version", id.version)
                    .put("master_key", id.masterKeyBase64)
                    .put("fingerprint", id.fingerprintHex)
                    .put("master_seed", id.masterSeedBase64)
                    .put("backup_pub", id.backupPublicKeyBase64)
                    .put("backup_seed", id.backupSeedBase64)
                    .put("backup_gen", id.backupGeneration)
                    .put("pins_counter", id.pinsCounter),
            )
        }
        pendingIdentitySetup?.let { p ->
            root.put(
                "pending_setup",
                JSONObject()
                    .put("tenant_id", p.tenantId)
                    .put("expected_version", p.expectedVersion)
                    .put("master_seed", p.masterSeedBase64)
                    .put("backup_seed", p.backupSeedBase64)
                    .put("recovery_secret", p.recoverySecretBase64)
                    .put("replaced", p.replaced),
            )
        }
        pendingQrAdoption?.let { q ->
            root.put(
                "pending_qr_adoption",
                JSONObject()
                    .put("pairing_id", q.pairingId)
                    .put("expected_fp", q.expectedFingerprintHex)
                    .put("master_seed", q.masterSeedBase64)
                    .put("backup_seed", q.backupSeedBase64),
            )
        }

        root.put(
            "olm_sessions",
            JSONObject().apply {
                for ((k, v) in olmSessions) {
                    put(k, JSONObject().put("pickle", v.pickle).put("used", v.usedAtMs))
                }
            },
        )
        root.put(
            "outbound_sessions",
            JSONObject().apply {
                for ((roomId, out) in outboundSessions) {
                    put(
                        roomId,
                        JSONObject()
                            .put("pickle", out.pickle)
                            .put("created_at", out.createdAtMs)
                            .put("shared", JSONObject(out.shared)),
                    )
                }
            },
        )
        root.put(
            "device_pins",
            JSONObject().apply {
                for ((k, p) in devicePins) {
                    put(k, JSONObject().put("c", p.curve25519).put("e", p.ed25519).put("v", p.vouched))
                }
            },
        )
        if (heldDevices.isNotEmpty()) root.put(
            "held_devices",
            JSONArray(
                heldDevices.values.map { h ->
                    JSONObject()
                        .put("user", h.userId)
                        .put("device", h.keys.deviceId)
                        .put("c", h.keys.curve25519)
                        .put("e", h.keys.ed25519)
                        .put("x", h.keys.xwingKey)
                        .put("s", h.keys.signature)
                        .put("m", h.keys.masterSignature)
                        .put("sessions", JSONArray(h.sessions))
                },
            ),
        )
        root.put(
            "pin_records",
            JSONObject().apply {
                for ((k, r) in pinRecords) {
                    val obj = JSONObject()
                        .put("fingerprint", r.fingerprint)
                        .put("n", r.n)
                        .put("accepted", r.accepted)
                    if (!r.prev.isNullOrEmpty()) obj.put("prev", r.prev)
                    if (r.vn > 0L) obj.put("verified", r.verified).put("vn", r.vn)
                    put(k, obj)
                }
            },
        )
        root.put(
            "pins_marks",
            JSONObject().apply {
                for ((k, v) in pinsMarks) put(k, v)
            },
        )
        root.put("pins_marks_checked", true)
        root.put("kept_pins", JSONObject(keptPins))
        keptIdentity?.let { k ->
            root.put(
                "kept_identity",
                JSONObject()
                    .put("tenant_id", k.tenantId)
                    .put("version", k.version)
                    .put("master_key", k.masterKey)
                    .put("self_signature", k.selfSignature)
                    .put("backup_pub", k.backupPublicKey)
                    .put("backup_signature", k.backupSignature)
                    .put("wrapped_master", k.wrappedMasterKey)
                    .put("wrapped_backup", k.wrappedBackupKey)
                    .put("replaced", k.replaced),
            )
        }
        enlisting?.let {
            root.put("enlisting", JSONObject().put("list", it.list).put("epoch", it.epoch).put("device", it.device))
        }
        root.put("taken_off", takenOff)
        if (formerDevices.isNotEmpty()) root.put("former_devices", JSONArray(formerDevices))
        root.put("restore_seen", restoreSeen).put("restore_at", restoreAtMs)
        backupRereading?.let { b ->
            root.put(
                "backup_rereading",
                JSONObject()
                    .put("version", b.version)
                    .put("not_before", b.notBeforeMs)
                    .put("after_room", b.afterRoom)
                    .put("after_sender", b.afterSender)
                    .put("after_session", b.afterSession)
                    .put("restoring", b.restoring)
                    .put("generation", b.generation)
                    .put("restore", b.restore),
            )
        }
        root.put("signed_again_for", signedAgainFor)
        root.put(
            "trust",
            JSONObject()
                .put("pinned_masters", JSONObject(trustState.pinnedMasters))
                .put(
                    "pending_changes",
                    JSONObject().apply {
                        for ((k, c) in trustState.pendingChanges) {
                            put(
                                k,
                                JSONObject()
                                    .put("user_id", c.userId)
                                    .put("pinned", c.pinnedFingerprint)
                                    .put("candidate", c.candidateFingerprint),
                            )
                        }
                    },
                )
                .put("list_marks", encodeMarks(trustState.listMarks))
                .put("bot_owners", JSONObject(trustState.botOwners))
                .put("bot_list_marks", encodeMarks(trustState.botListMarks))
                .put("pq_keys", JSONObject(trustState.pqKeys)),
        )
        return root
    }

    private fun encodeMarks(map: Map<String, ListHighWaterMark>): JSONObject =
        JSONObject().apply {
            for ((k, m) in map) {
                val obj = JSONObject().put("epoch", m.epoch).put("digest", m.digest).put("forked", m.forked)
                m.deviceIds?.let { obj.put("ids", JSONArray(it)).put("signature", m.signature) }
                if (m.removed.isNotEmpty()) obj.put("removed", JSONArray(m.removed))
                put(k, obj)
            }
        }

    companion object {
        fun fromJsonString(text: String): CryptoSnapshot = JSONObject(text).let { root ->
            read(root).also {
                decodeRoomKeys(root.optJSONObject("inbound_sessions"), it.inboundSessions)
                decodeRoomKeys(root.optJSONObject("backup_covers"), it.backupCovers)
                readLists(root, it)
            }
        }

        /** Reads [CryptoSnapshot.listsJson] into [snap]. */
        internal fun readLists(root: JSONObject, snap: CryptoSnapshot) {
            snap.backupQueue += strings(root.optJSONArray("backup_queue")).orEmpty()
            snap.backupRefused += strings(root.optJSONArray("backup_refused")).orEmpty()
            snap.backupRefill += strings(root.optJSONArray("backup_refill")).orEmpty()
            copyStringMap(root.optJSONObject("seen_indices"), snap.seenIndices)
        }

        /** Reads [CryptoSnapshot.stateJson]; the room keys are [inbound] and [covers]. */
        internal fun read(
            root: JSONObject,
            inbound: MutableMap<String, InboundRoomSession> = LinkedHashMap(),
            covers: MutableMap<String, InboundRoomSession> = LinkedHashMap(),
        ): CryptoSnapshot {
            val snap = CryptoSnapshot(
                inboundSessions = inbound,
                backupCovers = covers,
                deviceId = root.optString("device_id", ""),
                registered = root.optBoolean("registered", false),
                fallbackGenerated = root.optBoolean("fallback_generated", false),
                reregisteredNotice = root.optBoolean("reregistered_notice", false),
                pendingEnlistment = root.optBoolean("pending_enlistment", false),
                accountPickle = root.optString("account_pickle", ""),
                xwingSeedBase64 = root.optString("xwing_seed", ""),
                xwingPublicBase64 = root.optString("xwing_public", ""),
            )
            root.optJSONObject("local_identity")?.let { id ->
                snap.localIdentity = LocalMasterIdentity(
                    tenantId = id.optString("tenant_id", ""),
                    version = id.optLong("version", 0L),
                    masterKeyBase64 = id.optString("master_key", ""),
                    fingerprintHex = id.optString("fingerprint", ""),
                    masterSeedBase64 = id.optString("master_seed", ""),
                    backupPublicKeyBase64 = id.optString("backup_pub", ""),
                    backupSeedBase64 = id.optString("backup_seed", ""),
                    backupGeneration = id.optLong("backup_gen", 0L),
                    pinsCounter = id.optLong("pins_counter", 0L),
                )
            }
            root.optJSONObject("pending_setup")?.let { p ->
                snap.pendingIdentitySetup = PendingIdentitySetup(
                    tenantId = p.optString("tenant_id", ""),
                    expectedVersion = p.optLong("expected_version", 0L),
                    masterSeedBase64 = p.optString("master_seed", ""),
                    backupSeedBase64 = p.optString("backup_seed", ""),
                    recoverySecretBase64 = p.optString("recovery_secret", ""),
                    replaced = if (p.has("replaced")) p.getString("replaced") else null,
                )
            }
            root.optJSONObject("pending_qr_adoption")?.let { q ->
                snap.pendingQrAdoption = PendingQrAdoption(
                    pairingId = q.optString("pairing_id", ""),
                    expectedFingerprintHex = q.optString("expected_fp", ""),
                    masterSeedBase64 = q.optString("master_seed", ""),
                    backupSeedBase64 = q.optString("backup_seed", ""),
                )
            }
            root.optJSONObject("olm_sessions")?.let { obj ->
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val v = obj.optJSONObject(k) ?: continue
                    snap.olmSessions[k] = OlmSessionEntry(v.optString("pickle", ""), v.optLong("used", 0L))
                }
            }
            root.optJSONObject("outbound_sessions")?.let { obj ->
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val roomId = keys.next()
                    val v = obj.optJSONObject(roomId) ?: continue
                    val sharedMap = LinkedHashMap<String, String>()
                    v.optJSONObject("shared")?.let { s ->
                        val sk = s.keys()
                        while (sk.hasNext()) {
                            val key = sk.next()
                            sharedMap[key] = s.optString(key, "")
                        }
                    }
                    snap.outboundSessions[roomId] = OutboundRoomSession(
                        pickle = v.optString("pickle", ""),
                        createdAtMs = v.optLong("created_at", 0L),
                        shared = sharedMap,
                    )
                }
            }
            root.optJSONObject("device_pins")?.let { obj ->
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val p = obj.optJSONObject(k) ?: continue
                    snap.devicePins[k] = DevicePin(p.optString("c", ""), p.optString("e", ""), p.optBoolean("v", false))
                }
            }
            root.optJSONArray("held_devices")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val h = arr.optJSONObject(i) ?: continue
                    val held = HeldDevice(
                        userId = h.optString("user", ""),
                        keys = DeviceKeyRecord(
                            deviceId = h.optString("device", ""),
                            curve25519 = h.optString("c", ""),
                            ed25519 = h.optString("e", ""),
                            signature = h.optString("s", ""),
                            masterSignature = h.optString("m", ""),
                            xwingKey = h.optString("x", ""),
                        ),
                        sessions = strings(h.optJSONArray("sessions")).orEmpty().toSet(),
                    )
                    snap.heldDevices[held.id] = held
                }
            }
            root.optJSONObject("pin_records")?.let { obj ->
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val r = obj.optJSONObject(k) ?: continue
                    val fp = r.optString("fingerprint", "")
                    val n = r.optLong("n", 0L)
                    if (fp.isNotEmpty() && n >= 1L) {
                        snap.pinRecords[k] = ContactPinRecord(
                            fingerprint = fp,
                            n = n,
                            accepted = r.optBoolean("accepted", false),
                            prev = r.optString("prev", "").takeIf { it.isNotEmpty() },
                            verified = r.optBoolean("verified", false),
                            vn = r.optLong("vn", 0L).coerceAtLeast(0L),
                        )
                    }
                }
            }
            // Marks without the checked flag are dropped once; the next set that opens under this account's key
            // sets them again.
            root.optJSONObject("pins_marks")?.takeIf { root.optBoolean("pins_marks_checked", false) }?.let { obj ->
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    snap.pinsMarks[k] = obj.optLong(k, 0L)
                }
                copyStringMap(root.optJSONObject("kept_pins"), snap.keptPins)
            }
            root.optJSONObject("kept_identity")?.let { k ->
                snap.keptIdentity = KeptIdentity(
                    tenantId = k.optString("tenant_id", ""),
                    version = k.optLong("version", 0L),
                    masterKey = k.optString("master_key", ""),
                    selfSignature = k.optString("self_signature", ""),
                    backupPublicKey = k.optString("backup_pub", ""),
                    backupSignature = k.optString("backup_signature", ""),
                    wrappedMasterKey = k.optString("wrapped_master", ""),
                    wrappedBackupKey = k.optString("wrapped_backup", ""),
                    replaced = if (k.has("replaced")) k.getString("replaced") else null,
                )
            }
            root.optJSONObject("enlisting")?.let {
                snap.enlisting = Enlisting(it.optString("list", ""), it.optLong("epoch", 0L), it.optString("device", ""))
            }
            snap.takenOff = if (root.has("taken_off")) root.getString("taken_off") else null
            root.optJSONArray("former_devices")?.let { ids -> for (i in 0 until ids.length()) snap.formerDevices += ids.getString(i) }
            snap.restoreSeen = root.optLong("restore_seen", 0L)
            snap.restoreAtMs = root.optLong("restore_at", 0L)
            root.optJSONObject("backup_rereading")?.let { b ->
                snap.backupRereading = BackupRereading(
                    version = b.optLong("version", 0L),
                    notBeforeMs = b.optLong("not_before", 0L),
                    afterRoom = b.optString("after_room", ""),
                    afterSender = b.optString("after_sender", ""),
                    afterSession = b.optString("after_session", ""),
                    restoring = b.optBoolean("restoring", false),
                    generation = b.optLong("generation", 0L),
                    restore = b.optLong("restore", 0L),
                )
            }
            snap.signedAgainFor = root.optString("signed_again_for", "")
            root.optJSONObject("trust")?.let { t ->
                copyStringMap(t.optJSONObject("pinned_masters"), snap.trustState.pinnedMasters)
                t.optJSONObject("pending_changes")?.let { pc ->
                    val keys = pc.keys()
                    while (keys.hasNext()) {
                        val k = keys.next()
                        val item = pc.optJSONObject(k) ?: continue
                        snap.trustState.pendingChanges[k] = PendingIdentityChange(
                            userId = item.optString("user_id", k),
                            pinnedFingerprint = item.optString("pinned", ""),
                            candidateFingerprint = item.optString("candidate", ""),
                        )
                    }
                }
                decodeMarks(t.optJSONObject("list_marks"), snap.trustState.listMarks)
                copyStringMap(t.optJSONObject("bot_owners"), snap.trustState.botOwners)
                decodeMarks(t.optJSONObject("bot_list_marks"), snap.trustState.botListMarks)
                copyStringMap(t.optJSONObject("pq_keys"), snap.trustState.pqKeys)
            }
            return snap
        }

        internal fun encodeRoomKeys(map: Map<String, InboundRoomSession>): JSONObject =
            JSONObject().apply {
                for ((k, v) in map) {
                    put(
                        k,
                        JSONObject()
                            .put("pickle", v.pickle)
                            .put("room_id", v.roomId)
                            .put("sender_user", v.senderUser)
                            .put("sender_device", v.senderDevice)
                            .put("sender_key", v.senderKey)
                            .put("first_index", v.firstIndex)
                            // An earlier version of the app, which doesn't know "outside", keeps such a key
                            // out of the backup because it takes it for an unverified one.
                            .put("verified", v.verified && v.outside != true)
                            .put("from_backup", v.fromBackup)
                            .apply {
                                if (v.vouched) put("vouched", true)
                                v.held?.let { put("held", it) }
                                when (v.outside) {
                                    true -> put("outside", true).put("outside_verified", v.verified)
                                    false -> put("sender_in_room", true)
                                    null -> Unit
                                }
                            },
                    )
                }
            }

        internal fun decodeRoomKeys(obj: JSONObject?, dst: MutableMap<String, InboundRoomSession>) {
            if (obj == null) return
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                val v = obj.optJSONObject(k) ?: continue
                val outside = v.optBoolean("outside", false)
                dst[k] = InboundRoomSession(
                    pickle = v.optString("pickle", ""),
                    roomId = v.optString("room_id", ""),
                    senderUser = v.optString("sender_user", ""),
                    senderDevice = v.optString("sender_device", ""),
                    senderKey = v.optString("sender_key", ""),
                    firstIndex = v.optLong("first_index", 0L),
                    verified = v.optBoolean("verified", false) || (outside && v.optBoolean("outside_verified", false)),
                    fromBackup = v.optBoolean("from_backup", false),
                    outside = if (outside) true else false.takeIf { v.optBoolean("sender_in_room", false) },
                    vouched = v.optBoolean("vouched", false),
                    held = v.optString("held", "").takeIf { it.isNotEmpty() },
                )
            }
        }

        private fun decodeMarks(obj: JSONObject?, dst: MutableMap<String, ListHighWaterMark>) {
            if (obj == null) return
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                val v = obj.optJSONObject(k) ?: continue
                dst[k] = ListHighWaterMark(
                    epoch = v.optLong("epoch", 0L),
                    digest = v.optString("digest", ""),
                    forked = v.optBoolean("forked", false),
                    deviceIds = strings(v.optJSONArray("ids")),
                    signature = v.optString("signature", ""),
                    removed = strings(v.optJSONArray("removed")).orEmpty(),
                )
            }
        }

        private fun strings(arr: JSONArray?): List<String>? = arr?.let { (0 until it.length()).map { i -> it.optString(i, "") } }

        private fun copyStringMap(obj: JSONObject?, dst: MutableMap<String, String>) {
            if (obj == null) return
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                dst[k] = obj.optString(k, "")
            }
        }
    }
}

interface CryptoStorage {
    fun pickleKey(): ByteArray
    fun load(): CryptoSnapshot

    /** Throws, and stores nothing, if anything else was saved since [snapshot] was read. */
    fun save(snapshot: CryptoSnapshot)

    /**
     * Stores [change] on its own, without what else was changed in [snapshot] so far, and makes it in [snapshot]
     * too, which can still be saved afterwards. Throws, and changes nothing, where [save] would.
     */
    fun saveBeside(snapshot: CryptoSnapshot, change: (CryptoSnapshot) -> Unit)

    /** Whether nothing else was saved since [snapshot] was read or saved. */
    fun isCurrent(snapshot: CryptoSnapshot): Boolean
    fun seenOwner(slot: String): String?

    /** The newest version shown of a message ([MessageVersion.keyOf]), or null. */
    fun shownVersion(key: String): MessageVersion?

    /** Records who [slot] belongs to and, in the same step, the newest [version] shown under [key]. */
    fun recordShown(slot: String, messageId: String, key: String? = null, version: MessageVersion? = null)
    fun clear()
}

/** Pure JVM in-memory storage used by unit and interop tests. */
class InMemoryCryptoStorage(
    private val key: ByteArray = ByteArray(32).also { DEFAULT_RANDOM.nextBytes(it) },
) : CryptoStorage {
    private var serialized: String? = null

    /** The snapshots nothing was saved after. */
    private val current = mutableListOf<WeakReference<CryptoSnapshot>>()
    private val seen = LinkedHashMap<String, String>()
    private val versions = HashMap<String, MessageVersion>()
    var loadCount: Int = 0
        private set
    var saveCount: Int = 0
        private set

    override fun pickleKey(): ByteArray = key.clone()

    override fun load(): CryptoSnapshot {
        loadCount++
        return (serialized?.let(CryptoSnapshot::fromJsonString) ?: CryptoSnapshot()).also { current += WeakReference(it) }
    }

    override fun save(snapshot: CryptoSnapshot) {
        requireCurrent(snapshot)
        replace(snapshot)
    }

    override fun saveBeside(snapshot: CryptoSnapshot, change: (CryptoSnapshot) -> Unit) {
        requireCurrent(snapshot)
        replace(load().also(change))
        change(snapshot)
        current += WeakReference(snapshot)
    }

    private fun requireCurrent(snapshot: CryptoSnapshot) {
        if (serialized != null && !isCurrent(snapshot)) throw IOException("The key store has changed since it was read.")
    }

    /** Puts [snapshot] in place of whatever is stored, as a test does that goes back to an earlier state. */
    fun replace(snapshot: CryptoSnapshot) {
        serialized = snapshot.toJsonString()
        current.clear()
        current += WeakReference(snapshot)
        saveCount++
    }

    override fun isCurrent(snapshot: CryptoSnapshot) = current.any { it.get() === snapshot }

    override fun seenOwner(slot: String): String? = seen[slot]

    override fun shownVersion(key: String): MessageVersion? = versions[key]

    override fun recordShown(slot: String, messageId: String, key: String?, version: MessageVersion?) {
        seen.putIfAbsent(slot, messageId)
        if (key != null && version != null) versions[key] = version
    }

    override fun clear() {
        serialized = null
        current.clear()
        seen.clear()
        versions.clear()
    }

    companion object {
        private val DEFAULT_RANDOM = SecureRandom()
    }
}

package org.kysecurity.messages.core.crypto

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.messages.core.AuthApiException
import java.io.IOException
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

class NotVerifiedException(
    message: String = "Set up encryption or verify this device before sending encrypted messages.",
) : Exception(message)

/** Whether this device is verified could not be found out right before something that needs it. */
class VerificationCheckFailedException(cause: Exception) :
    Exception("Could not check whether this device is still verified, so nothing was changed. Try again.", cause)

/**
 * No device of anyone else in the room can be given the message's key, so nothing was sent.
 * [changedUserIds]: those of them with a changed identity that isn't accepted yet;
 * [identityChanged]: that is all of them, so waiting won't help.
 */
class NoReachableDeviceException(val changedUserIds: List<String>, val identityChanged: Boolean) :
    Exception("No other device in this room can receive encrypted messages right now.")

open class IdentityMismatchException(message: String) : Exception(message)

/** The server shows an older identity than this device holds; taking that one on would lose the newer. */
class NewerIdentityException :
    IdentityMismatchException("This device has newer encryption keys for your account than the server shows. Nothing was changed. Try again later, or ask your administrator.")

/** The keys to compare could not be checked to the end: none may show as verified. */
class ContactKeysNotCheckedException(cause: Exception? = null) :
    Exception("The keys could not be checked just now, so none is shown as verified. Try again.", cause)

/** The server lists no identity for an account this device knows one for. Making a new one is never the answer. */
class IdentityMissingException :
    Exception("The server no longer lists this account's encryption key. Nothing was changed on this device. Try again later, or ask your administrator.")

/** The server lists no identity, this device remembers none, and the person says that there was one. */
class IdentityNotFoundException :
    Exception("Nothing was changed. Chat couldn't find the key for your earlier messages. Open Chat in a browser or on a device where it still works, then try again here. If it doesn't work anywhere, ask your administrator or support.")

/**
 * Spec #422 D2: thrown when a hosted keyring-mode server holds a pre-keyring legacy
 * recovery-key identity (or remote master/backup wrappers that do not open with the
 * keyring-derived secrets or do not match the local identity). Callers MUST fail closed
 * (`Locked` with `errorCode = "legacy_key"`) and NEVER overwrite or reset the identity.
 */
class LegacyKeyIdentityException(
    message: String = "This account uses a legacy encryption identity that cannot be unlocked with the suite keyring.",
) : Exception(message)

open class CallKeyException(message: String) : Exception(message)

class IncompatibleCallClientException(
    message: String = CryptoEngine.OLD_CALL_CLIENT,
) : CallKeyException(message)

/**
 * Per-sender 256-bit call media key (`kymessages.call_key.v3`, unpadded standard base64)
 * distributed over Olm + X-Wing (`e2ee_key` signal, spec §7). `gone` names departed peers
 * guaranteed never to hold a copy of this key.
 */
data class CallKey(
    val roomId: String,
    val callId: String,
    val generation: Int,
    val key: String,
    val gone: List<String>,
)

enum class IdentityState {
    /** The server lists none although this device knows one. */
    IDENTITY_MISSING,
    NO_IDENTITY,
    UNVERIFIED,
    VERIFIED,
    IDENTITY_MOVED,
}

data class IdentityStatusSnapshot(
    val state: IdentityState,
    val deviceId: String,
    val fingerprintHex: String? = null,
    val formattedFingerprint: String? = null,
    val masterVersion: Long = 0L,
    val pendingChanges: List<PendingIdentityChange> = emptyList(),
    /** This device holds the secrets of exactly the identity the server lists. */
    val holdsIdentity: Boolean = false,
    /** This device has the newest identity and the server needs it back, but only takes it after a fresh sign-in. */
    val putBack: Boolean = false,
)

/** KM-2 H3: a pinned contact's key and this user's own, to compare by safety number. */
data class ContactKey(
    val userId: String,
    val ownFingerprint: String,
    val theirFingerprint: String,
    val verified: Boolean,
    /** False when the key the server lists now could not be checked: then nothing is known about it. */
    val checked: Boolean = true,
) {
    val safetyNumber: String get() = SafetyNumber.digits(ownFingerprint, theirFingerprint)
}

data class SetupIdentityResult(
    val recoveryKey: String,
    val fingerprintHex: String,
    val version: Long,
)

data class RestoreResult(
    val fingerprintHex: String,
    val version: Long,
    val restoredSessions: Int,
    /** False while older messages are still missing: the device is verified, and the key backup job goes on. */
    val finished: Boolean,
)

data class QrVerificationOffer(
    val pairingId: String,
    val secret: ByteArray,
    val qrText: String,
    val expiresInMs: Long,
)

data class QrVerificationPeer(
    val newDeviceId: String,
    val ephemeralKeyBase64: String,
    val comparisonCode: String,
)

data class QrVerificationJoin(
    val qr: E2eeId.QrCode,
    val ephemeralPrivateKey: XWing.PrivateKey,
    val comparisonCode: String,
)

data class RoomMessageInner(
    val roomId: String,
    val type: String = "text",
    val body: String,
    val replyToId: String? = null,
    val messageId: String? = null,
    val ref: String? = null,
    /** The files sent with a message, `[]` for none. Never on an edit, which has [originalJson]. */
    val filesJson: String? = null,
    /** On an edit: what the edited message was sent with (`core.chat.Provenance`). */
    val originalJson: String? = null,
    /** On an edit: its number ([MessageVersion]). To seal one, the number of the version it was made from. */
    val revision: Long = 0L,
)

data class SealedRoomMessage(
    val id: String,
    val roomId: String,
    val senderId: String,
    val body: String,
)

sealed interface DecryptedMessageResult {
    data class Decrypted(
        val inner: RoomMessageInner,
        val authenticated: Boolean,
        val restoredFromBackup: Boolean,
        val version: MessageVersion = MessageVersion.ORIGINAL,
        /** Whether the sender was checked, on this device or on the one whose backup the key came from. */
        val proven: Boolean = authenticated || restoredFromBackup,
    ) : DecryptedMessageResult

    data class WaitingForKey(val sessionId: String) : DecryptedMessageResult

    data class Failed(val reason: String) : DecryptedMessageResult
}

/**
 * Device-side E2EE engine implementing `KyMessages-Native` E3 (hybrid master identity,
 * X-Wing key backup, QR verification), E7 (post-quantum X-Wing room-key sealing),
 * and Olm/Megolm room messaging over `vodozemac = "=0.11.2"`.
 */
class CryptoEngine private constructor(
    val userId: String,
    deviceId: String,
    curve25519: String,
    ed25519: String,
    xwingPublicBase64: String,
    private val server: KeyServerClient,
    private val storage: CryptoStorage,
    private val pickleKey: ByteArray,
    private val clockMs: () -> Long,
    initialSnapshot: CryptoSnapshot,
    private val storageLock: ReentrantLock = ReentrantLock(),
    private val beforeAcquireStorageLock: (() -> Unit)? = null,
) {
    @Volatile
    var deviceId: String = deviceId
        private set

    @Volatile
    var curve25519: String = curve25519
        private set

    @Volatile
    var ed25519: String = ed25519
        private set

    @Volatile
    var xwingPublicBase64: String = xwingPublicBase64
        private set

    private val lock = ReentrantLock()
    private val closed = AtomicBoolean(false)
    private var cachedSnapshot: CryptoSnapshot? = initialSnapshot
    private val _backupFull = MutableStateFlow(initialSnapshot.backupRefused.isNotEmpty())

    /** True while the full key backup holds back room keys that only this device has. */
    val backupFull: StateFlow<Boolean> = _backupFull.asStateFlow()
    private val _restoreUnfinished = MutableStateFlow(initialSnapshot.backupRereading?.restoring == true)

    /** True while this device has not yet read all of the key backup it takes over. [flushBackup] goes on with it. */
    val restoreUnfinished: StateFlow<Boolean> = _restoreUnfinished.asStateFlow()
    private val _restoring = MutableStateFlow(false)

    /** True while a restore that the person waits for takes in keys, not while [flushBackup] goes on with one. */
    val restoring: StateFlow<Boolean> = _restoring.asStateFlow()

    /** One upload at a time. Taken before [lock], which is never held while the server is asked. */
    private val backupRun = ReentrantLock()

    /** Refused keys are offered again once per engine, and when [flushBackup] is asked to. Set once the server has
     *  answered. */
    private var refusedOffered = false

    /** Set under [lock] while the user verifies this device or makes a new identity. */
    private var verifying = false

    /** When [flushBackup] last compared what the server shows with what this device keeps. */
    private var identityCheckedAtMs: Long? = null

    private val roomMembers = RoomMembers(clockMs, server::roomMembers)

    /** The new keys whose first upload hasn't ended yet. */
    private val keySaves = KeySaves()

    /** The people whose held keys were checked since this engine opened. Used under [lock]. */
    private val rechecked = HashSet<String>()

    /** The rooms this person is in. Received keys of other rooms wait; null backs up all. */
    @Volatile
    var backupRooms: (() -> Set<String>)? = null

    private inline fun <T> withStorageLock(block: () -> T): T {
        beforeAcquireStorageLock?.invoke()
        return storageLock.withLock(block)
    }

    /**
     * Marks this engine closed under [storageLock] so any delayed or in-flight operation on a
     * retired instance cannot overwrite newer persisted crypto state (ratchets, pins, or
     * device-list high-water marks) created by a replacement engine for the same account.
     * Also zeroes the raw pickle key, so a closed engine holds no key material.
     */
    fun close() {
        keySaves.close()
        withStorageLock {
            closed.set(true)
            cachedSnapshot = null
            pickleKey.fill(0)
        }
    }

    internal fun pickleKeyIsZeroedForTest(): Boolean = pickleKey.all { it == 0.toByte() }

    private fun readSnapshotLocked(): CryptoSnapshot = withStorageLock {
        if (closed.get()) throw IllegalStateException("CryptoEngine is closed.")
        cachedSnapshot?.takeIf(storage::isCurrent) ?: storage.load().also {
            cachedSnapshot = it
            showBackupState(it)
        }
    }

    private fun showBackupState(snap: CryptoSnapshot?) {
        _backupFull.value = snap?.backupRefused?.isNotEmpty() == true
        _restoreUnfinished.value = snap?.backupRereading?.restoring == true
    }

    private fun loadMutableSnapshotLocked(): CryptoSnapshot = withStorageLock {
        if (closed.get()) throw IllegalStateException("CryptoEngine is closed.")
        cachedSnapshot = null
        storage.load()
    }

    private fun saveSnapshotLocked(snap: CryptoSnapshot) {
        withStorageLock {
            if (closed.get()) throw IllegalStateException("CryptoEngine is closed.")
            cachedSnapshot = null
            takenOffId(snap)?.let { snap.takenOff = it }
            storage.save(snap)
            cachedSnapshot = snap
            showBackupState(snap)
        }
    }

    /** Stores [change] on its own: what the caller has changed in [snap] so far isn't stored with it. */
    private fun saveBesideLocked(snap: CryptoSnapshot, change: (CryptoSnapshot) -> Unit) {
        withStorageLock {
            if (closed.get()) throw IllegalStateException("CryptoEngine is closed.")
            cachedSnapshot = null
            storage.saveBeside(snap) { s ->
                change(s)
                if (s !== snap) takenOffId(s)?.let { s.takenOff = it }
            }
        }
    }

    private fun clearSnapshotLocked() {
        withStorageLock {
            if (closed.get()) throw IllegalStateException("CryptoEngine is closed.")
            cachedSnapshot = null
            storage.clear()
            showBackupState(null)
        }
    }

    /** True when the server forgot the prior device (HTTP 404 on keys/upload) and this device re-registered fresh keys. */
    fun reregisteredNoticePending(): Boolean = lock.withLock {
        readSnapshotLocked().reregisteredNotice
    }

    /** Clears the persisted notice shown after automatic device re-registration. */
    fun dismissReregisteredNotice(): Unit = lock.withLock {
        val snap = loadMutableSnapshotLocked()
        if (snap.reregisteredNotice) {
            snap.reregisteredNotice = false
            saveSnapshotLocked(snap)
        }
    }

    fun publishKeys(): Int = lock.withLock {
        val snap = loadMutableSnapshotLocked()
        var acct = VodozemacAccount.fromPickle(snap.accountPickle, pickleKey)
        var reregistered = false
        try {
            fun uploadWithReregister(): KeyUploadResponse {
                if (!snap.fallbackGenerated) {
                    acct.generateFallbackKey()
                    snap.fallbackGenerated = true
                }
                return try {
                    uploadPending(snap, acct)
                } catch (err: AuthApiException) {
                    if (!reregistered && snap.registered && err.statusCode == 404) {
                        reregistered = true
                        acct.close()
                        acct = rotateToFreshDeviceLocked(snap, lost = true)
                        acct.generateFallbackKey()
                        snap.fallbackGenerated = true
                        uploadPending(snap, acct)
                    } else {
                        throw err
                    }
                }
            }

            var up = uploadWithReregister()
            if (!up.hasFallbackKey) {
                acct.generateFallbackKey()
                up = uploadWithReregister()
            }
            var count = up.oneTimeKeyCount
            val max = acct.maxOneTimeKeys
            if (count < max) {
                acct.generateOneTimeKeys(max - count)
                count = uploadWithReregister().oneTimeKeyCount
            }
            if (reregistered || snap.pendingEnlistment) enlistPending()
            count
        } finally {
            acct.close()
        }
    }

    /**
     * Signs and lists this device under its identity. A restored server gets that identity back first. If the
     * user has taken this device off the list since, it stays off until they verify it again.
     */
    private fun enlistPending() {
        if (readSnapshotLocked().localIdentity != null) putIdentityBack(askForIdentity())
        // Loaded after the identity went back, which stores its own changes.
        val snap = loadMutableSnapshotLocked()
        val local = snap.localIdentity
        if (local != null && !isOff(snap, local)) {
            val masterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
            try {
                crossSignAndEnlistSelf(snap, local, E2eeId.masterFromSeed(masterSeed))
            } finally {
                masterSeed.fill(0)
            }
        }
        snap.pendingEnlistment = false
        saveSnapshotLocked(snap)
    }

    /**
     * Replaces local device keys with a fresh device when the server answers 404 for a
     * previously registered device (issue #23, [lost]), matching web `e2ee.ts` recovery: generates a new
     * `deviceId`, Vodozemac account, and X-Wing keypair, clears device-bound Olm/outbound state,
     * marks `registered = false`, and sets `reregisteredNotice = true`. The old ID is kept: if it was taken
     * off the user's list, the new one doesn't list itself. Without [lost] the user is verifying this device,
     * which lists the new ID.
     */
    private fun rotateToFreshDeviceLocked(snap: CryptoSnapshot, lost: Boolean): VodozemacAccount {
        val idBytes = ByteArray(16).also { random.nextBytes(it) }
        val freshId = E2eeId.encodeBase64Url(idBytes)
        val freshAcct = VodozemacAccount.create()
        val xw = XWing.generate()
        if (lost) {
            if (snap.localIdentity != null || snap.enlisting != null) snap.formerDevices += snap.deviceId
        } else {
            snap.formerDevices.clear()
            snap.enlisting = null
        }
        snap.deviceId = freshId
        snap.registered = false
        snap.fallbackGenerated = false
        if (lost) snap.reregisteredNotice = true
        snap.pendingEnlistment = lost && snap.localIdentity != null
        snap.accountPickle = freshAcct.pickle(pickleKey)
        snap.xwingSeedBase64 = E2eeId.encodeBase64(xw.seed)
        snap.xwingPublicBase64 = E2eeId.encodeBase64(xw.publicKey.bytes)
        snap.olmSessions.clear()
        snap.outboundSessions.clear()
        snap.seenIndices.clear()
        deviceId = freshId
        curve25519 = freshAcct.curve25519
        ed25519 = freshAcct.ed25519
        xwingPublicBase64 = snap.xwingPublicBase64
        saveSnapshotLocked(snap)
        return freshAcct
    }

    private fun uploadPending(snap: CryptoSnapshot, acct: VodozemacAccount): KeyUploadResponse {
        val otks = acct.oneTimeKeys().map { (kid, key) ->
            SignedKeyPayload(
                keyId = kid,
                key = key,
                signature = acct.sign(TrustEvaluator.oneTimeKeySignedString(userId, deviceId, kid, key)),
            )
        }
        val fb = acct.fallbackKey().entries.firstOrNull()?.let { (kid, key) ->
            SignedKeyPayload(
                keyId = kid,
                key = key,
                signature = acct.sign(TrustEvaluator.oneTimeKeySignedString(userId, deviceId, kid, key)),
            )
        }
        val devKeys = if (snap.registered) {
            null
        } else {
            DeviceUploadKeys(
                curve25519 = curve25519,
                ed25519 = ed25519,
                signature = acct.sign(TrustEvaluator.deviceSelfSignedString(userId, deviceId, curve25519, ed25519)),
            )
        }
        // Save generated keys before sending so a failed upload retries the same keys.
        snap.accountPickle = acct.pickle(pickleKey)
        saveSnapshotLocked(snap)

        val resp = server.uploadKeys(
            KeyUploadRequest(
                deviceId = deviceId,
                deviceKeys = devKeys,
                oneTimeKeys = otks,
                fallbackKey = fb,
            ),
        )
        acct.markKeysAsPublished()
        snap.accountPickle = acct.pickle(pickleKey)
        snap.registered = true
        saveSnapshotLocked(snap)
        return resp
    }

    fun identityStatus(): IdentityStatusSnapshot = lock.withLock {
        var remote = askForIdentity()
        val answer = putIdentityBack(remote)
        if (answer == PutBack.DONE) remote = askForIdentity()
        val putBack = answer == PutBack.SIGN_IN
        // Read after the answer: an engine closed meanwhile says nothing any more.
        val snap = readSnapshotLocked()
        val m = remote.master
        val local = snap.localIdentity
        val pending = snap.trustState.pendingChanges.values.toList()
        if (m == null) {
            return IdentityStatusSnapshot(
                state = if (knowsOwnIdentity(snap)) IdentityState.IDENTITY_MISSING else IdentityState.NO_IDENTITY,
                deviceId = deviceId,
                pendingChanges = pending,
                putBack = putBack,
            )
        }
        val remotePub = HybridSig.parsePublicKey(E2eeId.decodeBase64(m.masterKey))
        val remoteFp = E2eeId.fingerprintHex(remotePub)
        if (local == null) {
            return IdentityStatusSnapshot(
                state = IdentityState.UNVERIFIED,
                deviceId = deviceId,
                fingerprintHex = remoteFp,
                formattedFingerprint = formatFingerprint(remoteFp),
                masterVersion = m.version,
                pendingChanges = pending,
                putBack = putBack,
            )
        }
        if (local.tenantId != remote.tenantId || local.version != m.version || local.fingerprintHex != remoteFp) {
            return IdentityStatusSnapshot(
                state = IdentityState.IDENTITY_MOVED,
                deviceId = deviceId,
                fingerprintHex = remoteFp,
                formattedFingerprint = formatFingerprint(remoteFp),
                masterVersion = m.version,
                pendingChanges = pending,
                putBack = putBack,
            )
        }
        takeNoteOfRestore(local, remote.restore, m)
        return IdentityStatusSnapshot(
            state = if (trustsItself(local, m)) IdentityState.VERIFIED else IdentityState.UNVERIFIED,
            deviceId = deviceId,
            fingerprintHex = remoteFp,
            formattedFingerprint = formatFingerprint(remoteFp),
            masterVersion = m.version,
            pendingChanges = pending,
            holdsIdentity = true,
        )
    }

    /**
     * The checks every send makes for this device: a pin set no older than seen that opens, and a valid,
     * newest device list that names it with its own signed keys. What they find is stored like a send stores it.
     */
    private fun trustsItself(local: LocalMasterIdentity, master: ServerMasterIdentity): Boolean {
        val masterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
        try {
            val masterPub = E2eeId.masterFromSeed(masterSeed).publicKey
            if (!isPublished(local, masterPub, master)) return false
            val stored = readSnapshotLocked()
            val list = master.deviceList
            if (list == null || verifyOwnDeviceList(local, masterPub, list)) {
                val (mark, refusal) = judgeOwnDeviceList(stored, local, list)
                if (mark != null) raiseMarks(listMarks = mapOf(listMarkKey(local) to mark))
                if (refusal != null) return false
            }
            if (isOff(readSnapshotLocked(), local)) return false
            val seen = stored.pinsMarks[pinsMarkKey(local)] ?: 0L
            try {
                openPinSet(local, masterSeed, master, seen)
            } catch (_: IdentityMismatchException) {
                return false
            }
            raiseMarks(
                pinsMarks = mapOf(pinsMarkKey(local) to master.pinsCounter),
                keptPins = if (master.pinsCounter > 0L) mapOf(pinsMarkKey(local) to master.pinsSealed) else emptyMap(),
            )
        } finally {
            masterSeed.fill(0)
        }
        val batches = queryWithOwnKeysSigned(loadMutableSnapshotLocked(), local, listOf(userId))
        val evaluation = evaluate(batches.first().tenantId, listOf(userId), batches, readSnapshotLocked())
        val trusted = isTrustedSelf(evaluation)
        raiseMarks(
            listMarks = evaluation.newListMarks,
            pqKeys = if (trusted) mapOf("$userId\n$deviceId" to xwingPublicBase64) else emptyMap(),
        )
        return trusted
    }

    /** Stores marks a check found, if they say anything new. */
    private fun raiseMarks(
        listMarks: Map<String, ListHighWaterMark> = emptyMap(),
        pinsMarks: Map<String, Long> = emptyMap(),
        keptPins: Map<String, String> = emptyMap(),
        pqKeys: Map<String, String> = emptyMap(),
    ) {
        val now = readSnapshotLocked()
        if (listMarks.all { (k, v) -> now.trustState.listMarks[k] == v } &&
            pinsMarks.all { (k, v) -> now.pinsMarks[k] == v } &&
            keptPins.all { (k, v) -> now.keptPins[k] == v } &&
            pqKeys.all { (k, v) -> now.trustState.pqKeys[k] == v }
        ) {
            return
        }
        val snap = loadMutableSnapshotLocked()
        snap.trustState.listMarks.putAll(listMarks)
        snap.pinsMarks.putAll(pinsMarks)
        snap.keptPins.putAll(keptPins)
        snap.trustState.pqKeys.putAll(pqKeys)
        saveSnapshotLocked(snap)
    }

    /**
     * [identityStatus] once more, right before this device signs a mark or shares its keys: the screen
     * that offers it may have been open for long. [hint] ends the text where it is shown outside Settings.
     */
    private fun requireStillVerified(hint: String = "") {
        val status = try {
            identityStatus()
        } catch (e: Exception) {
            throw VerificationCheckFailedException(e)
        }
        if (status.state != IdentityState.VERIFIED) {
            throw NotVerifiedException((if (status.holdsIdentity) NO_LONGER_VERIFIED else NOT_VERIFIED) + hint)
        }
    }

    /** For a pairing, a plain 403 is the server's word for "this device isn't verified". */
    private fun <T> unlessNotVerified(call: () -> T): T = try {
        call()
    } catch (e: AuthApiException) {
        if (e.statusCode == 403 && e.errorCode == null) throw NotVerifiedException(NO_LONGER_VERIFIED)
        throw e
    }

    /** All three keys must be this device's own; a record without the X-Wing key is not enough. */
    private fun isTrustedSelf(evaluation: TrustEvaluation): Boolean = signedAs(evaluation, xwingPublicBase64)

    private fun signedAs(evaluation: TrustEvaluation, xwingKey: String?): Boolean = evaluation.trustedTargets.any {
        it.userId == userId &&
            it.deviceId == deviceId &&
            it.curve25519 == curve25519 &&
            it.ed25519 == ed25519 &&
            it.xwingKey == xwingKey
    }

    /** [TrustEvaluator.evaluate] as this device. */
    private fun evaluate(tenantId: String, ids: List<String>, batches: List<KeyQueryBatch>, snap: CryptoSnapshot): TrustEvaluation =
        TrustEvaluator.evaluate(tenantId, ids, batches, snap.trustState, selfUserId = userId, selfDevices = ownIds(snap))

    /**
     * [queryInBatches], once more if the server showed an older list of this user's own devices than this
     * device keeps and has it back now.
     */
    private fun queryWithOwnList(snap: CryptoSnapshot, local: LocalMasterIdentity, ids: List<String>): List<KeyQueryBatch> {
        val batches = queryInBatches(ids)
        val mark = snap.trustState.listMarks[listMarkKey(local)]
        if (userId !in ids || mark?.deviceIds == null || mark.forked) return batches
        val shown = batches.minOf { batch -> batch.masterKeys[userId]?.deviceList?.epoch ?: 0L }
        if (shown >= mark.epoch) return batches
        ownMaster(snap, local)
        return queryInBatches(ids)
    }

    /**
     * [queryWithOwnList] for a check of this device. A device signed before it had an X-Wing key is first
     * signed again with it, because [isTrustedSelf] refuses the old record. So is a device on the current
     * list whose signature the server no longer shows, once for each set of keys.
     */
    private fun queryWithOwnKeysSigned(snap: CryptoSnapshot, local: LocalMasterIdentity, ids: List<String>): List<KeyQueryBatch> {
        val batches = queryWithOwnList(snap, local, ids)
        val evaluation = evaluate(batches.first().tenantId, ids, batches, snap)
        if (isTrustedSelf(evaluation)) {
            noteSignedAgain(snap, "")
            return batches
        }
        if (isOff(snap, local)) return batches
        val keys = listOf(local.fingerprintHex, local.version, deviceId, curve25519, ed25519, xwingPublicBase64).joinToString("\n")
        val withoutXWing = signedAs(evaluation, null)
        if (!withoutXWing) {
            val mark = evaluation.newListMarks[listMarkKey(local)] ?: snap.trustState.listMarks[listMarkKey(local)]
            val listed = mark != null && !mark.forked && deviceId in mark.deviceIds.orEmpty()
            if (!listed || snap.signedAgainFor == keys) return batches
        }
        val masterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
        try {
            signSelf(local, E2eeId.masterFromSeed(masterSeed))
        } catch (e: Exception) {
            if (withoutXWing || !isRefusal(e)) throw e
            return batches
        } finally {
            masterSeed.fill(0)
        }
        if (!withoutXWing) noteSignedAgain(snap, keys)
        return queryInBatches(ids)
    }

    private fun noteSignedAgain(snap: CryptoSnapshot, keys: String) {
        if (snap.signedAgainFor != keys) saveBesideLocked(snap) { it.signedAgainFor = keys }
    }

    private enum class PutBack { NOTHING, DONE, SIGN_IN }

    /** The server's word on a request as it is, not a failure that may be over at the next try. */
    private fun isRefusal(e: Exception): Boolean = when (e) {
        is AuthApiException -> e.statusCode < 500 && e.statusCode != 429 && e.statusCode != 408
        is KeyServerConflictException, is KeyServerStepUpException -> true
        else -> false
    }

    private fun askForIdentity(): GetMasterResponse {
        val snap = readSnapshotLocked()
        return snap.localIdentity?.let { ownMaster(snap, it) } ?: server.getMaster()
    }

    /**
     * The identity as the server shows it. Where that is [local] with an older device list or pin set than
     * this device keeps, the server gets the kept one back, and is asked again. Not from a device that
     * [isOff].
     */
    private fun ownMaster(snap: CryptoSnapshot, local: LocalMasterIdentity, first: GetMasterResponse? = null): GetMasterResponse {
        val mark = snap.trustState.listMarks[listMarkKey(local)]?.takeIf { !it.forked }
        val pinsCounter = snap.pinsMarks[pinsMarkKey(local)] ?: 0L
        val pins = snap.keptPins[pinsMarkKey(local)]
        var listRefused = false
        var pinsRefused = false
        var got = first ?: server.getMaster()
        repeat(PUT_BACK_TRIES) {
            val m = got.master ?: return got
            if (got.tenantId != local.tenantId || m.version != local.version || m.masterKey != local.masterKeyBase64) return got
            if (isOff(snap, local, m.deviceList)) return got
            var again = false
            val ids = mark?.deviceIds
            if (ids != null && !listRefused && mark.epoch > (m.deviceList?.epoch ?: 0L)) {
                if (gaveBack { server.putKeptDeviceList(local.version, mark.epoch, ids, mark.signature) }) again = true else listRefused = true
            }
            if (pins != null && !pinsRefused && pinsCounter > m.pinsCounter) {
                if (gaveBack { putPinsBack(local, m.pinsCounter, pinsCounter, pins) }) again = true else pinsRefused = true
            }
            if (!again) return got
            got = server.getMaster()
        }
        return got
    }

    /** False if the server refused. A conflict says that it has something else by now: worth asking again. */
    private fun gaveBack(put: () -> Unit): Boolean {
        try {
            put()
        } catch (e: Exception) {
            if (!isRefusal(e)) throw e
            return e is KeyServerConflictException
        }
        return true
    }

    private fun putPinsBack(local: LocalMasterIdentity, shown: Long, counter: Long, sealed: String) {
        val masterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
        try {
            val signature = E2eeId.masterFromSeed(masterSeed).sign(
                E2eeId.DOMAIN_PINS_WRITE,
                E2eeId.pinsWriteMessage(local.tenantId, userId, local.version, counter, E2eeId.decodeBase64(sealed)),
            )
            server.putKeptPins(local.version, shown, counter, sealed, E2eeId.encodeBase64(signature))
        } finally {
            masterSeed.fill(0)
        }
    }

    /**
     * Gives the server back this device's identity if [shown] has none, or exactly the one that the user
     * replaced with it on this device. Over any other identity only the user decides. This device's room
     * keys go into the key backup again with it: the server may have lost those too.
     */
    private fun putIdentityBack(shown: GetMasterResponse): PutBack {
        val version = shown.master?.version ?: 0L
        val now = readSnapshotLocked()
        val local = now.localIdentity ?: return PutBack.NOTHING
        val kept = now.keptIdentity ?: return PutBack.NOTHING
        if (isOff(now)) return PutBack.NOTHING
        if (kept.tenantId != shown.tenantId || kept.version != version + 1L) return PutBack.NOTHING
        if (shown.master != null && shown.master.masterKey != kept.replaced) return PutBack.NOTHING
        if (local.tenantId != kept.tenantId || local.version != kept.version || local.masterKeyBase64 != kept.masterKey) {
            return PutBack.NOTHING
        }
        val snap = loadMutableSnapshotLocked()
        snap.backupQueue += verifiedKeys(snap)
        snap.signedAgainFor = ""
        saveSnapshotLocked(snap)
        try {
            publish(kept)
        } catch (e: Exception) {
            return when {
                !isRefusal(e) -> throw e
                e is KeyServerConflictException -> PutBack.DONE
                e is KeyServerStepUpException || (e as? AuthApiException)?.statusCode == 403 -> PutBack.SIGN_IN
                else -> PutBack.NOTHING
            }
        }
        return PutBack.DONE
    }

    /** What belongs in the key backup. Keys that came out of it count too: a restored server may lack them. */
    private fun verifiedKeys(snap: CryptoSnapshot): List<String> =
        buildList {
            // One at a time: the store hands them out in parts, so that they are never all in memory.
            for (keys in listOf(snap.inboundSessions, snap.backupCovers)) for ((key, record) in keys) if (record.worthBackup) add(key)
        }

    /**
     * Keeps [m], which the caller has checked, as what the server gets back if it loses it. Only an identity
     * the user has [made] replaces a newer one.
     */
    private fun keepRecord(snap: CryptoSnapshot, tenantId: String, m: KeptIdentity, made: Boolean = false) {
        val kept = snap.keptIdentity?.takeIf { it.tenantId == tenantId }
        if (kept != null) {
            if (kept.version == m.version && kept.masterKey == m.masterKey) return
            if (kept.version > m.version && !made) return
        }
        snap.keptIdentity = m
    }

    private fun record(tenantId: String, m: ServerMasterIdentity) = KeptIdentity(
        tenantId = tenantId,
        version = m.version,
        masterKey = m.masterKey,
        selfSignature = m.selfSignature,
        backupPublicKey = m.backupPublicKey,
        backupSignature = m.backupSignature,
        wrappedMasterKey = m.wrappedMasterKey,
        wrappedBackupKey = m.wrappedBackupKey,
    )

    private fun publish(identity: KeptIdentity): Long = server.putMaster(
        expectedVersion = identity.version - 1L,
        masterKey = identity.masterKey,
        selfSignature = identity.selfSignature,
        backupPublicKey = identity.backupPublicKey,
        backupSignature = identity.backupSignature,
        wrappedMasterKey = identity.wrappedMasterKey,
        wrappedBackupKey = identity.wrappedBackupKey,
    ).also { requireVersion(it, identity.version) }

    /** An identity that is new on this device has nothing to repair from a restore before it. */
    private fun startAfterRestore(snap: CryptoSnapshot, restore: Long) {
        endRereading(snap)
        snap.restoreSeen = restore
        snap.restoreAtMs = 0L
    }

    /** The newest version of this user's identity that this device has held in the organization. */
    private fun newestHeld(snap: CryptoSnapshot, tenantId: String): Long = maxOf(
        snap.keptIdentity?.takeIf { it.tenantId == tenantId }?.version ?: 0L,
        snap.localIdentity?.takeIf { it.tenantId == tenantId }?.version ?: 0L,
    )

    private fun isBackupKeyOf(local: LocalMasterIdentity, masterPub: HybridSig.PublicKey, m: ServerMasterIdentity): Boolean =
        m.backupPublicKey == local.backupPublicKeyBase64 && masterPub.verify(
            E2eeId.DOMAIN_BACKUP_KEY,
            E2eeId.backupKeyMessage(local.tenantId, userId, local.version, E2eeId.decodeBase64(m.backupPublicKey)),
            E2eeId.decodeBase64(m.backupSignature),
        )

    /**
     * Keeps the identity the server shows, and answers a restore of the server from a backup, at most once
     * a day: new sending keys, and the key backup is read again to find what is missing in it.
     */
    private fun takeNoteOfRestore(local: LocalMasterIdentity, restore: Long, m: ServerMasterIdentity) {
        val masterPub = HybridSig.parsePublicKey(E2eeId.decodeBase64(local.masterKeyBase64))
        if (!isPublished(local, masterPub, m) || !isBackupKeyOf(local, masterPub, m)) return
        val snap = loadMutableSnapshotLocked()
        val before = snap.keptIdentity
        keepRecord(snap, local.tenantId, record(local.tenantId, m))
        val now = clockMs()
        val answered = snap.restoreAtMs != 0L && now - snap.restoreAtMs in -DAY_MS..DAY_MS
        val restored = restore != snap.restoreSeen && !answered
        val restoring = snap.backupRereading?.restoring == true
        val otherBackup = restoring && snap.backupRereading?.restore != restore
        if (restored) {
            snap.outboundSessions.clear()
            snap.backupRefill += verifiedKeys(snap)
            snap.backupRereading = BackupRereading(
                version = local.version,
                notBeforeMs = now + random.nextInt(RESTORE_SPREAD_MS),
                restoring = restoring,
                generation = m.backupGeneration,
                restore = restore,
            )
            snap.restoreSeen = restore
            snap.restoreAtMs = now
        } else if (otherBackup) {
            snap.backupRereading = startOfRestore(local.version, m.backupGeneration, restore)
        }
        if (restored || otherBackup || snap.keptIdentity != before) saveSnapshotLocked(snap)
    }

    private fun startOfRestore(version: Long, generation: Long, restore: Long) =
        BackupRereading(version, notBeforeMs = 0L, restoring = true, generation = generation, restore = restore)

    /** The identity is signed for exactly [expected]; another number is never stored. */
    private fun requireVersion(answered: Long, expected: Long) {
        if (answered != expected) throw IdentityMismatchException("The server answered with a wrong identity version ($answered, not $expected).")
    }

    /**
     * The version a reset replaces. Only the server names it, and the next one is signed for good, so it may
     * lie at most [MAX_COUNT_STEP] above the newest one this device can check.
     */
    private fun replacedVersion(snap: CryptoSnapshot, tenantId: String, current: ServerMasterIdentity?): Long {
        val version = current?.version ?: return 0L
        val known = snap.localIdentity?.takeIf { it.tenantId == tenantId && it.version <= version }?.version ?: 1L
        if (version < 0L || version > MAX_COUNT || version - known > MAX_COUNT_STEP) {
            throw IdentityMismatchException("The server named an unusable identity version ($version). Nothing was changed.")
        }
        return version
    }

    /**
     * What this device believed about others before it had an identity rested on the server's word alone. It
     * vouches for nothing once there is one: it doesn't enter the shared pin set and is learned again.
     */
    private fun forgetTrustWithoutIdentity(snap: CryptoSnapshot) {
        if (snap.localIdentity != null) return
        val trust = snap.trustState
        trust.pinnedMasters.keys.retainAll { it == userId || it in snap.pinRecords }
        trust.pendingChanges.keys.retainAll { it in snap.pinRecords }
        trust.botOwners.clear()
        trust.pqKeys.clear()
        // Whose change was pending is forgotten too, so nobody's acceptance can follow for these.
        snap.heldDevices.clear()
        for ((k, pin) in snap.devicePins.toList()) snap.devicePins[k] = pin.copy(vouched = false)
        for (keys in listOf(snap.inboundSessions, snap.backupCovers)) {
            for (entry in keys.entries) entry.value.let { if ((it.verified || it.vouched) && !it.fromBackup) entry.setValue(it.copy(verified = false, vouched = false)) }
        }
        snap.backupQueue.clear()
    }

    /** What was known about this device's place on the list belongs to the identity before the one just made. */
    private fun startOwnList(snap: CryptoSnapshot) {
        snap.takenOff = null
        snap.formerDevices.clear()
        snap.enlisting = null
    }

    /** Whether this account had an identity here before, under whatever organization the server names now. */
    private fun knowsOwnIdentity(snap: CryptoSnapshot): Boolean =
        snap.localIdentity != null || userId in snap.trustState.pinnedMasters

    fun setupIdentity(reset: Boolean = false): SetupIdentityResult = lock.withLock {
        val snap = loadMutableSnapshotLocked()
        val remote = server.getMaster()
        val tenantId = remote.tenantId
        val remoteMaster = remote.master

        // Check if we are resuming a pending setup whose master key already landed on the server
        // (or whose putMaster had not completed yet) so seeds and recovery key are never lost.
        val existingPending = snap.pendingIdentitySetup?.takeIf { it.tenantId == tenantId }
        val pendingMatchesRemote = existingPending != null && remoteMaster != null &&
            run {
                val pubB64 = E2eeId.encodeBase64(E2eeId.masterFromSeed(E2eeId.decodeBase64(existingPending.masterSeedBase64)).publicKey.bytes)
                pubB64 == remoteMaster.masterKey && remoteMaster.version == existingPending.expectedVersion + 1L
            }

        val (pending, alreadyPublishedVersion) = if (pendingMatchesRemote) {
            existingPending to remoteMaster.version
        } else {
            val expectedVersion = if (reset) {
                replacedVersion(snap, tenantId, remoteMaster)
            } else {
                if (remoteMaster != null) {
                    throw KeyServerConflictException("An encryption identity already exists; verify this device or pass reset=true.")
                }
                if (knowsOwnIdentity(snap)) throw IdentityMissingException()
                0L
            }
            val replaced = remoteMaster?.masterKey.orEmpty()
            val reused = existingPending?.takeIf { it.expectedVersion == expectedVersion && it.replaced == replaced }
            val chosen = reused ?: PendingIdentitySetup(
                tenantId = tenantId,
                expectedVersion = expectedVersion,
                masterSeedBase64 = E2eeId.encodeBase64(E2eeId.masterSeed(HybridSig.generate())),
                backupSeedBase64 = E2eeId.encodeBase64(XWing.generate().seed),
                recoverySecretBase64 = E2eeId.encodeBase64(E2eeId.newSecret()),
                replaced = replaced,
            ).also {
                // Persist before calling putMaster so a failure during publish or enlistment can resume cleanly.
                snap.pendingIdentitySetup = it
                saveSnapshotLocked(snap)
            }
            chosen to null
        }

        val masterSeed = E2eeId.decodeBase64(pending.masterSeedBase64)
        val masterPriv = E2eeId.masterFromSeed(masterSeed)
        val masterPub = masterPriv.publicKey
        val masterKeyB64 = E2eeId.encodeBase64(masterPub.bytes)
        val backupSeed = E2eeId.decodeBase64(pending.backupSeedBase64)
        val backupPriv = XWing.fromSeed(backupSeed)
        val backupPubBytes = backupPriv.publicKey.bytes
        val backupPubB64 = E2eeId.encodeBase64(backupPubBytes)
        val recoverySecret = E2eeId.decodeBase64(pending.recoverySecretBase64)

        val nextVersion = pending.expectedVersion + 1L
        val made = run {
            val selfSig = masterPriv.sign(E2eeId.DOMAIN_MASTER, E2eeId.masterSelfMessage(tenantId, userId, masterPub))
            val backupSig = masterPriv.sign(
                E2eeId.DOMAIN_BACKUP_KEY,
                E2eeId.backupKeyMessage(tenantId, userId, nextVersion, backupPubBytes),
            )
            val wrappedMaster = E2eeId.wrapRecovery(recoverySecret, "master-key", tenantId, userId, masterSeed)
            val wrappedBackup = E2eeId.wrapRecovery(recoverySecret, "backup-key", tenantId, userId, backupSeed)
            KeptIdentity(
                tenantId = tenantId,
                version = nextVersion,
                masterKey = masterKeyB64,
                selfSignature = E2eeId.encodeBase64(selfSig),
                backupPublicKey = backupPubB64,
                backupSignature = E2eeId.encodeBase64(backupSig),
                wrappedMasterKey = E2eeId.encodeBase64(wrappedMaster),
                wrappedBackupKey = E2eeId.encodeBase64(wrappedBackup),
                replaced = pending.replaced,
            )
        }
        val version = alreadyPublishedVersion ?: publish(made)

        val fp = E2eeId.fingerprintHex(masterPub)
        val local = LocalMasterIdentity(
            tenantId = tenantId,
            version = version,
            masterKeyBase64 = masterKeyB64,
            fingerprintHex = fp,
            masterSeedBase64 = pending.masterSeedBase64,
            backupPublicKeyBase64 = backupPubB64,
            backupSeedBase64 = pending.backupSeedBase64,
            backupGeneration = 0L,
            pinsCounter = 0L,
        )
        // Persist local identity immediately after putMaster so seeds survive any enlistment failure.
        val previousLocal = snap.localIdentity
        forgetTrustWithoutIdentity(snap)
        snap.localIdentity = local
        keepRecord(snap, tenantId, made, made = true)
        startAfterRestore(snap, remote.restore)
        snap.trustState.pinnedMasters[userId] = fp
        if (previousLocal == null || previousLocal.version != version || previousLocal.fingerprintHex != fp) {
            requeueVerifiedHistoryForBackup(snap)
            startOwnList(snap)
        }
        saveSnapshotLocked(snap)

        whileVerifying {
            val listing = withUsableId(snap, local)
            if (!crossSignAndEnlistSelf(listing, local, masterPriv)) throw NotVerifiedException()
            // Clear pending setup only after enlistment completes and recovery key is ready to return.
            listing.pendingIdentitySetup = null
            saveSnapshotLocked(listing)
        }

        SetupIdentityResult(
            recoveryKey = E2eeId.formatRecoveryKey(recoverySecret),
            fingerprintHex = fp,
            version = version,
        )
    }

    /**
     * Hosted keyring first-device setup (spec §6, owner option b): wraps the freshly generated
     * master and backup seeds under the two HKDF-derived keyring secrets (`master`, `backup`)
     * instead of a user-facing 56-char recovery key. Matches `KyMessages-Native`
     * `web/src/crypto/identity.ts:922-965` byte-for-byte.
     */
    fun setupIdentityWithKeyring(
        masterSecret: ByteArray,
        backupSecret: ByteArray,
        reset: Boolean = false,
    ): SetupIdentityResult = lock.withLock {
        require(masterSecret.size == E2eeId.SECRET_BYTES && backupSecret.size == E2eeId.SECRET_BYTES) {
            "Keyring wrap secrets must be ${E2eeId.SECRET_BYTES} bytes."
        }
        val snap = loadMutableSnapshotLocked()
        val remote = server.getMaster()
        val tenantId = remote.tenantId
        val remoteMaster = remote.master

        val expectedVersion = if (reset) {
            replacedVersion(snap, tenantId, remoteMaster)
        } else {
            if (remoteMaster != null) {
                throw KeyServerConflictException("An encryption identity already exists; restore with keyring instead.")
            }
            if (knowsOwnIdentity(snap)) throw IdentityMissingException()
            0L
        }
        val nextVersion = expectedVersion + 1L
        val masterSeed = E2eeId.masterSeed(HybridSig.generate())
        val backupSeed = XWing.generate().seed
        try {
            val masterPriv = E2eeId.masterFromSeed(masterSeed)
            val masterPub = masterPriv.publicKey
            val masterKeyB64 = E2eeId.encodeBase64(masterPub.bytes)
            val backupPriv = XWing.fromSeed(backupSeed)
            val backupPubBytes = backupPriv.publicKey.bytes
            val backupPubB64 = E2eeId.encodeBase64(backupPubBytes)

            val selfSig = masterPriv.sign(E2eeId.DOMAIN_MASTER, E2eeId.masterSelfMessage(tenantId, userId, masterPub))
            val backupSig = masterPriv.sign(
                E2eeId.DOMAIN_BACKUP_KEY,
                E2eeId.backupKeyMessage(tenantId, userId, nextVersion, backupPubBytes),
            )
            val wrappedMaster = E2eeId.wrapRecovery(masterSecret, "master-key", tenantId, userId, masterSeed)
            val wrappedBackup = E2eeId.wrapRecovery(backupSecret, "backup-key", tenantId, userId, backupSeed)

            // Self-verify unwrap before publishing, matching web `checkOwn`.
            val checkMaster = E2eeId.unwrapRecovery(masterSecret, "master-key", tenantId, userId, wrappedMaster)
            val checkBackup = E2eeId.unwrapRecovery(backupSecret, "backup-key", tenantId, userId, wrappedBackup)
            try {
                check(checkMaster.contentEquals(masterSeed) && checkBackup.contentEquals(backupSeed)) {
                    "Keyring wrap self-check failed."
                }
            } finally {
                checkMaster.fill(0)
                checkBackup.fill(0)
            }

            val made = KeptIdentity(
                tenantId = tenantId,
                version = nextVersion,
                masterKey = masterKeyB64,
                selfSignature = E2eeId.encodeBase64(selfSig),
                backupPublicKey = backupPubB64,
                backupSignature = E2eeId.encodeBase64(backupSig),
                wrappedMasterKey = E2eeId.encodeBase64(wrappedMaster),
                wrappedBackupKey = E2eeId.encodeBase64(wrappedBackup),
                replaced = remoteMaster?.masterKey.orEmpty(),
            )
            val version = publish(made)

            val fp = E2eeId.fingerprintHex(masterPub)
            val local = LocalMasterIdentity(
                tenantId = tenantId,
                version = version,
                masterKeyBase64 = masterKeyB64,
                fingerprintHex = fp,
                masterSeedBase64 = E2eeId.encodeBase64(masterSeed),
                backupPublicKeyBase64 = backupPubB64,
                backupSeedBase64 = E2eeId.encodeBase64(backupSeed),
                backupGeneration = 0L,
                pinsCounter = 0L,
            )
            val previousLocal = snap.localIdentity
            forgetTrustWithoutIdentity(snap)
            snap.localIdentity = local
            keepRecord(snap, tenantId, made, made = true)
            startAfterRestore(snap, remote.restore)
            snap.trustState.pinnedMasters[userId] = fp
            if (previousLocal == null || previousLocal.version != version || previousLocal.fingerprintHex != fp) {
                requeueVerifiedHistoryForBackup(snap)
                startOwnList(snap)
            }
            snap.pendingIdentitySetup = null
            saveSnapshotLocked(snap)
            whileVerifying {
                if (!crossSignAndEnlistSelf(snap, local, masterPriv)) throw NotVerifiedException()
            }
            saveSnapshotLocked(snap)

            SetupIdentityResult(
                recoveryKey = "",
                fingerprintHex = fp,
                version = version,
            )
        } finally {
            masterSeed.fill(0)
            backupSeed.fill(0)
        }
    }

    /**
     * Spec #422 D2: verifies that the server's wrapped master and backup keys open with the
     * keyring-derived [masterSecret] and [backupSecret] and match the locally stored identity.
     * Strictly read-only: never overwrites, resets, or wipes the local identity.
     *
     * Throws [LegacyKeyIdentityException] when the server holds a pre-keyring recovery-key
     * identity or any envelope mismatch.
     */
    fun verifyKeyringEnvelope(masterSecret: ByteArray, backupSecret: ByteArray) = lock.withLock {
        require(masterSecret.size == E2eeId.SECRET_BYTES && backupSecret.size == E2eeId.SECRET_BYTES) {
            "Keyring wrap secrets must be ${E2eeId.SECRET_BYTES} bytes."
        }
        val snap = readSnapshotLocked()
        val local = snap.localIdentity ?: throw LegacyKeyIdentityException()
        val remote = server.getMaster()
        val m = remote.master ?: throw LegacyKeyIdentityException()
        val tenantId = remote.tenantId
        if (local.tenantId != tenantId || local.version != m.version) {
            throw LegacyKeyIdentityException()
        }
        val unwrappedMaster = try {
            E2eeId.unwrapRecovery(
                masterSecret,
                "master-key",
                tenantId,
                userId,
                E2eeId.decodeBase64(m.wrappedMasterKey),
            )
        } catch (_: IllegalArgumentException) {
            throw LegacyKeyIdentityException()
        }
        val unwrappedBackup = try {
            E2eeId.unwrapRecovery(
                backupSecret,
                "backup-key",
                tenantId,
                userId,
                E2eeId.decodeBase64(m.wrappedBackupKey),
            )
        } catch (_: IllegalArgumentException) {
            unwrappedMaster.fill(0)
            throw LegacyKeyIdentityException()
        } catch (e: Exception) {
            unwrappedMaster.fill(0)
            throw e
        }
        val localMasterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
        val localBackupSeed = E2eeId.decodeBase64(local.backupSeedBase64)
        try {
            val masterSeedMatches = java.security.MessageDigest.isEqual(unwrappedMaster, localMasterSeed)
            val backupSeedMatches = java.security.MessageDigest.isEqual(unwrappedBackup, localBackupSeed)
            if (!masterSeedMatches || !backupSeedMatches) {
                throw LegacyKeyIdentityException()
            }
            val remoteMasterPubMatches =
                E2eeId.encodeBase64(E2eeId.masterFromSeed(unwrappedMaster).publicKey.bytes) == m.masterKey &&
                    m.masterKey == local.masterKeyBase64
            val remoteBackupPubMatches =
                E2eeId.encodeBase64(XWing.fromSeed(unwrappedBackup).publicKey.bytes) == m.backupPublicKey &&
                    m.backupPublicKey == local.backupPublicKeyBase64
            if (!remoteMasterPubMatches || !remoteBackupPubMatches) {
                throw LegacyKeyIdentityException()
            }
        } finally {
            unwrappedMaster.fill(0)
            unwrappedBackup.fill(0)
            localMasterSeed.fill(0)
            localBackupSeed.fill(0)
        }
    }

    /**
     * Hosted keyring restore (spec §6, owner option b): unwraps the server's master and backup
     * seeds using the two HKDF-derived keyring secrets (`master`, `backup`). Fails closed with
     * [LegacyKeyIdentityException] if the server holds a pre-keyring recovery-key-wrapped
     * identity (never silently resets). A device that was taken off the list is only verified [again], after
     * a sign-in that the user started since; without that it throws [NotVerifiedException].
     */
    fun restoreWithKeyring(masterSecret: ByteArray, backupSecret: ByteArray, again: Boolean = false): RestoreResult = lock.withLock {
        require(masterSecret.size == E2eeId.SECRET_BYTES && backupSecret.size == E2eeId.SECRET_BYTES) {
            "Keyring wrap secrets must be ${E2eeId.SECRET_BYTES} bytes."
        }
        val remote = server.getMaster()
        val m = remote.master ?: throw IllegalStateException("No encryption identity exists on the server yet.")
        val tenantId = remote.tenantId
        val masterSeed = try {
            E2eeId.unwrapRecovery(
                masterSecret,
                "master-key",
                tenantId,
                userId,
                E2eeId.decodeBase64(m.wrappedMasterKey),
            )
        } catch (_: IllegalArgumentException) {
            throw LegacyKeyIdentityException()
        }
        val backupSeed = try {
            E2eeId.unwrapRecovery(
                backupSecret,
                "backup-key",
                tenantId,
                userId,
                E2eeId.decodeBase64(m.wrappedBackupKey),
            )
        } catch (_: IllegalArgumentException) {
            masterSeed.fill(0)
            throw LegacyKeyIdentityException()
        } catch (e: Exception) {
            masterSeed.fill(0)
            throw e
        }
        try {
            adoptIdentityAndRestore(remote, m, masterSeed, backupSeed, expectedFingerprintHex = null, again = again)
        } finally {
            masterSeed.fill(0)
            backupSeed.fill(0)
        }
    }

    fun restoreWithRecoveryKey(recoveryKeyText: String): RestoreResult = lock.withLock {
        val secret = E2eeId.parseRecoveryKey(recoveryKeyText)
        val remote = server.getMaster()
        val m = remote.master ?: throw IllegalStateException("No encryption identity exists on the server yet.")
        val tenantId = remote.tenantId
        val masterSeed = E2eeId.unwrapRecovery(
            secret,
            "master-key",
            tenantId,
            userId,
            E2eeId.decodeBase64(m.wrappedMasterKey),
        )
        val backupSeed = E2eeId.unwrapRecovery(
            secret,
            "backup-key",
            tenantId,
            userId,
            E2eeId.decodeBase64(m.wrappedBackupKey),
        )
        adoptIdentityAndRestore(remote, m, masterSeed, backupSeed, expectedFingerprintHex = null, again = true)
    }

    fun offerQrVerification(): QrVerificationOffer = lock.withLock {
        requireStillVerified()
        val snap = readSnapshotLocked()
        val local = snap.localIdentity ?: throw NotVerifiedException()
        val started = unlessNotVerified { server.startPairing(deviceId) }
        val secret = E2eeId.newSecret()
        val qr = E2eeId.QrCode(
            pairingId = E2eeId.decodeBase64Url(started.pairingId),
            secret = secret,
            fingerprint = hexToBytes(local.fingerprintHex),
        )
        QrVerificationOffer(
            pairingId = started.pairingId,
            secret = secret,
            qrText = E2eeId.encodeBase64Url(qr.toBytes()),
            expiresInMs = started.expiresInMs,
        )
    }

    fun pollQrVerification(offer: QrVerificationOffer): QrVerificationPeer? {
        val st = server.getPairing(offer.pairingId)
        if (st.newDevice.isEmpty() || st.ephemeralKey.isEmpty()) return null
        val epBytes = E2eeId.decodeBase64(st.ephemeralKey)
        XWing.parsePublicKey(epBytes)
        val code = E2eeId.comparisonCode(offer.secret, offer.pairingId, st.newDevice, epBytes)
        return QrVerificationPeer(
            newDeviceId = st.newDevice,
            ephemeralKeyBase64 = st.ephemeralKey,
            comparisonCode = code,
        )
    }

    /**
     * Seals the account's master and backup seeds for a joining device under `kymessages.qr-transfer.v1`.
     *
     * Wire compatibility: `KyMessages-Native` (`internal/e2eeid/call.go` `splitTransfer` and
     * `web/src/crypto/identity.ts` `transferSeal`/`transferOpen`) requires the decrypted transfer
     * payload to contain strictly `Fields(master_seed, backup_seed)` — adding extra fields breaks
     * cross-client QR verification with the web PWA. Contact pins are restored from the master-sealed
     * `pins_sealed` record during adoption (`syncPinsLocked`), with monotonic counter high-water marks
     * enforced locally once observed.
     */
    fun approveQrVerification(offer: QrVerificationOffer, peer: QrVerificationPeer) = lock.withLock {
        requireStillVerified()
        val snap = readSnapshotLocked()
        val local = snap.localIdentity ?: throw NotVerifiedException()
        val epPub = XWing.parsePublicKey(E2eeId.decodeBase64(peer.ephemeralKeyBase64))
        val masterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
        val backupSeed = E2eeId.decodeBase64(local.backupSeedBase64)
        val sealed = E2eeId.sealTransfer(
            ephemeral = epPub,
            secret = offer.secret,
            pairingId = offer.pairingId,
            verifiedDevice = deviceId,
            newDevice = peer.newDeviceId,
            keys = E2eeId.encodeTransferKeys(masterSeed, backupSeed),
        )
        unlessNotVerified { server.sealPairing(offer.pairingId, deviceId, E2eeId.encodeBase64(sealed)) }
    }

    fun cancelQrVerification(pairingId: String, unsealedOnly: Boolean = true) {
        server.deletePairing(pairingId, unsealedOnly = unsealedOnly)
    }

    fun joinQrVerification(qrText: String): QrVerificationJoin = lock.withLock {
        val qr = E2eeId.QrCode.parse(E2eeId.decodeBase64Url(qrText.trim()))
        val pairingId = E2eeId.encodeBase64Url(qr.pairingId)
        val epPriv = XWing.generate()
        val epPubBytes = epPriv.publicKey.bytes
        server.joinPairing(pairingId, deviceId, E2eeId.encodeBase64(epPubBytes))
        val code = E2eeId.comparisonCode(qr.secret, pairingId, deviceId, epPubBytes)
        QrVerificationJoin(qr = qr, ephemeralPrivateKey = epPriv, comparisonCode = code)
    }

    fun pollAndFinishQrVerification(join: QrVerificationJoin): RestoreResult? = lock.withLock {
        val pairingId = E2eeId.encodeBase64Url(join.qr.pairingId)
        val expectedFp = E2eeId.toHex(join.qr.fingerprint)
        val snap = loadMutableSnapshotLocked()
        val pending = snap.pendingQrAdoption?.takeIf {
            it.pairingId == pairingId && it.expectedFingerprintHex == expectedFp
        } ?: run {
            val st = server.getPairing(pairingId)
            if (!st.sealed) return null
            val consumed = server.consumePairing(pairingId, deviceId)
            val rawKeys = E2eeId.openTransfer(
                ephemeral = join.ephemeralPrivateKey,
                secret = join.qr.secret,
                pairingId = pairingId,
                verifiedDevice = consumed.initiatorDevice,
                newDevice = deviceId,
                sealed = E2eeId.decodeBase64(consumed.sealed),
            )
            val (masterSeed, backupSeed) = E2eeId.decodeTransferKeys(rawKeys)
            // Persist the transferred seeds immediately after consuming the single-use pairing so
            // any transient failure in getMaster, enlistment, or backup restore can resume cleanly.
            PendingQrAdoption(
                pairingId = pairingId,
                expectedFingerprintHex = expectedFp,
                masterSeedBase64 = E2eeId.encodeBase64(masterSeed),
                backupSeedBase64 = E2eeId.encodeBase64(backupSeed),
            ).also {
                snap.pendingQrAdoption = it
                saveSnapshotLocked(snap)
            }
        }
        finishPendingQrAdoptionLocked(pending, again = true)
    }

    fun resumePendingQrAdoption(): RestoreResult? = lock.withLock {
        val snap = loadMutableSnapshotLocked()
        val pending = snap.pendingQrAdoption ?: return null
        if (isOff(snap)) {
            snap.pendingQrAdoption = null
            saveSnapshotLocked(snap)
            return null
        }
        finishPendingQrAdoptionLocked(pending, again = false)
    }

    private fun finishPendingQrAdoptionLocked(pending: PendingQrAdoption, again: Boolean): RestoreResult {
        val remote = server.getMaster()
        val m = remote.master ?: throw IdentityMismatchException("Server has no master identity for pairing.")
        val result = adoptIdentityAndRestore(
            remote = remote,
            shown = m,
            masterSeed = E2eeId.decodeBase64(pending.masterSeedBase64),
            backupSeed = E2eeId.decodeBase64(pending.backupSeedBase64),
            expectedFingerprintHex = pending.expectedFingerprintHex,
            again = again,
        )
        val updated = loadMutableSnapshotLocked()
        updated.pendingQrAdoption = null
        saveSnapshotLocked(updated)
        return result
    }

    /** Only a user who has asked for it verifies a device [again] that was taken off the list. */
    private fun adoptIdentityAndRestore(
        remote: GetMasterResponse,
        shown: ServerMasterIdentity,
        masterSeed: ByteArray,
        backupSeed: ByteArray,
        expectedFingerprintHex: String?,
        again: Boolean,
    ): RestoreResult {
        val tenantId = remote.tenantId
        val masterPriv = E2eeId.masterFromSeed(masterSeed)
        val masterPub = masterPriv.publicKey
        val fp = E2eeId.fingerprintHex(masterPub)
        if (expectedFingerprintHex != null && expectedFingerprintHex != fp) {
            throw IdentityMismatchException("Transferred master key does not match the QR fingerprint.")
        }
        val expectedKeyB64 = E2eeId.encodeBase64(masterPub.bytes)
        if (shown.masterKey != expectedKeyB64) {
            throw IdentityMismatchException("Recovered master key does not match server identity.")
        }
        val backupPriv = XWing.fromSeed(backupSeed)
        val identity = LocalMasterIdentity(
            tenantId = tenantId,
            version = shown.version,
            masterKeyBase64 = expectedKeyB64,
            fingerprintHex = fp,
            masterSeedBase64 = E2eeId.encodeBase64(masterSeed),
            backupPublicKeyBase64 = E2eeId.encodeBase64(backupPriv.publicKey.bytes),
            backupSeedBase64 = E2eeId.encodeBase64(backupSeed),
            backupGeneration = shown.backupGeneration,
            pinsCounter = shown.pinsCounter,
        )
        if (!isPublished(identity, masterPub, shown)) {
            throw IdentityMismatchException("Server master key self-signature is invalid.")
        }
        if (!isBackupKeyOf(identity, masterPub, shown)) {
            throw IdentityMismatchException("Recovered backup key does not match server identity.")
        }

        val held = loadMutableSnapshotLocked()
        if (shown.version < newestHeld(held, tenantId)) throw NewerIdentityException()
        if (!again) {
            takenOffId(held, identity, shown.deviceList)?.let { noteTakenOff(held, it) }
            if (isOff(held)) throw NotVerifiedException()
            return adoptAs(held, remote, shown, identity, masterSeed)
        }
        return whileVerifying { adoptAs(withUsableId(held, identity, shown.deviceList), remote, shown, identity, masterSeed) }
    }

    /**
     * The rest of [adoptIdentityAndRestore], once this device may be listed under its present ID. The identity is
     * stored before the key backup is read, and the backup page by page: if the server can't be reached meanwhile,
     * this device is verified and [flushBackup] reads the rest.
     */
    private fun adoptAs(
        snap: CryptoSnapshot,
        remote: GetMasterResponse,
        shown: ServerMasterIdentity,
        identity: LocalMasterIdentity,
        masterSeed: ByteArray,
    ): RestoreResult {
        val tenantId = identity.tenantId
        val masterPriv = E2eeId.masterFromSeed(masterSeed)
        val masterPub = masterPriv.publicKey
        val fp = identity.fingerprintHex
        val remoteMaster = ownMaster(snap, identity, remote).master
        if (remoteMaster == null || !isPublished(identity, masterPub, remoteMaster) || !isBackupKeyOf(identity, masterPub, remoteMaster)) {
            throw IdentityMismatchException("The server's identity changed meanwhile. Try again.")
        }
        forgetTrustWithoutIdentity(snap)
        val local = identity.copy(backupGeneration = remoteMaster.backupGeneration, pinsCounter = remoteMaster.pinsCounter)

        // Validate device list high-water mark and restore authenticated contact pins
        // BEFORE enlisting or enabling this recovered device.
        val initialList = remoteMaster.deviceList
        if (initialList != null && !verifyOwnDeviceList(local, masterPub, initialList)) {
            throw IdentityMismatchException("Server device list is not validly signed by the recovered identity.")
        }
        observeOwnDeviceList(snap, local, initialList)
        val syncedCounter = syncPinsLocked(
            snap = snap,
            local = local,
            masterSeed = masterSeed,
            masterPriv = masterPriv,
            initialRemote = remoteMaster,
        )

        if (!crossSignAndEnlistSelf(snap, local, masterPriv)) throw NotVerifiedException()
        val previousLocal = snap.localIdentity
        snap.localIdentity = local.copy(pinsCounter = syncedCounter)
        keepRecord(snap, tenantId, record(tenantId, shown))
        val start = startOfRestore(local.version, local.backupGeneration, remote.restore)
        val begun = snap.backupRereading?.takeIf {
            it.copy(afterRoom = "", afterSender = "", afterSession = "") == start &&
                previousLocal?.masterKeyBase64 == local.masterKeyBase64 &&
                previousLocal.backupPublicKeyBase64 == local.backupPublicKeyBase64
        }
        startAfterRestore(snap, remote.restore)
        snap.backupRereading = begun ?: start
        snap.trustState.pinnedMasters[userId] = fp
        if (previousLocal == null || previousLocal.version != local.version || previousLocal.fingerprintHex != fp ||
            previousLocal.backupGeneration != local.backupGeneration
        ) {
            requeueVerifiedHistoryForBackup(snap)
        }

        saveSnapshotLocked(snap)
        val restored = try {
            rereadBackup(onKeys = { _restoring.value = true }).restored
        } finally {
            _restoring.value = false
        }
        return RestoreResult(
            fingerprintHex = fp,
            version = local.version,
            restoredSessions = restored,
            finished = readSnapshotLocked().backupRereading?.restoring != true,
        )
    }

    /** Takes over what is new or better in a page of the key backup, and says how many keys that were. */
    private fun takeBackupPage(
        snap: CryptoSnapshot,
        backupPriv: XWing.PrivateKey,
        masterSeed: ByteArray,
        sessions: List<BackupEntryPayload>,
    ): Int {
        val found = sessions.mapNotNull { entry ->
            openBackupEntry(backupPriv, masterSeed, entry)?.let { inboundKey(it.senderKey, entry.sessionId) to it }
        }
        var restored = 0
        for ((key, opened) in (snap.inboundSessions as? RoomKeyMap)?.byBucket(found) { it.first } ?: found) {
            val existing = snap.inboundSessions[key]
            val best = backupRecord(snap, key)
            if (best != null && best.sameSource(opened) && opened.firstIndex <= best.firstIndex) snap.backupRefill -= key
            if (existing != null && !existing.sameSource(opened)) continue
            val placed = placeKey(existing, snap.backupCovers[key], opened)
            placed.primary?.let { snap.inboundSessions[key] = it }
            placed.cover?.let { snap.backupCovers[key] = it }
            if (placed.primary != null || placed.cover != null) restored++
            // The key that made way reaches further back than the backup does.
            if (placed.primary != null && placed.cover?.worthBackup == true) snap.backupQueue += key
        }
        return restored
    }

    private fun InboundRoomSession.sameSource(other: InboundRoomSession): Boolean =
        roomId == other.roomId && senderUser == other.senderUser && senderDevice == other.senderDevice

    private fun requeueVerifiedHistoryForBackup(snap: CryptoSnapshot) {
        snap.backupRefused.clear()
        snap.backupQueue += verifiedKeys(snap)
    }

    fun syncPins() = lock.withLock {
        val snap = loadMutableSnapshotLocked()
        val local = snap.localIdentity ?: return@withLock
        val masterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
        val masterPriv = E2eeId.masterFromSeed(masterSeed)
        val counter = syncPinsLocked(snap, local, masterSeed, masterPriv)
        snap.localIdentity = local.copy(pinsCounter = counter)
        saveSnapshotLocked(snap)
    }

    fun acceptIdentityChange(
        targetUserId: String,
        previousFingerprint: String,
        newFingerprint: String,
    ) = lock.withLock {
        requireStillVerified()
        val snap = loadMutableSnapshotLocked()
        val local = snap.localIdentity ?: throw NotVerifiedException()
        val masterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
        val masterPriv = E2eeId.masterFromSeed(masterSeed)
        val counter = syncPinsLocked(
            snap = snap,
            local = local,
            masterSeed = masterSeed,
            masterPriv = masterPriv,
            accept = PinAccept(targetUserId, previousFingerprint, newFingerprint),
        )
        snap.localIdentity = local.copy(pinsCounter = counter)
        saveSnapshotLocked(snap)
        rechecked -= targetUserId
        recheckHeld()
    }

    /**
     * KM-2 H3: the pinned contacts among [userIds] (all when null) to compare by safety number. First
     * come the checks every send makes: this device, the pin set, and the key the server lists for each
     * now. If one of them can't be finished, [ContactKeysNotCheckedException]; a contact whose own key
     * can't be checked is [ContactKey.checked] = false. A contact with a pending key change is left
     * out: the change prompt shows instead. Empty until this device has an identity.
     */
    fun contactKeys(userIds: Collection<String>? = null): List<ContactKey> = lock.withLock {
        if (readSnapshotLocked().localIdentity == null) return@withLock emptyList()
        try {
            if (identityStatus().state != IdentityState.VERIFIED) throw ContactKeysNotCheckedException()
            syncPins()
            val snap = loadMutableSnapshotLocked()
            val local = snap.localIdentity ?: throw ContactKeysNotCheckedException()
            val ids = snap.pinRecords.keys.filter { it != userId && (userIds == null || it in userIds) }.sorted()
            if (ids.isEmpty()) return@withLock emptyList()
            val batches = queryInBatches(ids)
            if (batches.first().tenantId != local.tenantId) throw ContactKeysNotCheckedException()
            val evaluation = evaluate(local.tenantId, ids, batches, snap)
            snap.trustState.listMarks.putAll(evaluation.newListMarks)
            snap.trustState.pendingChanges.putAll(evaluation.newPendingChanges)
            saveSnapshotLocked(snap)
            ids.filter { it !in snap.trustState.pendingChanges }.mapNotNull { uid ->
                val pin = snap.pinRecords.getValue(uid)
                if (!isValidFingerprintHex(pin.fingerprint)) return@mapNotNull null
                val listed = batches.mapNotNull { it.masterKeys[uid] }
                val checked = listed.isNotEmpty() && listed.all { TrustEvaluator.masterFingerprint(local.tenantId, uid, it) == pin.fingerprint }
                ContactKey(uid, local.fingerprintHex, pin.fingerprint, verified = checked && pin.verified, checked = checked)
            }
        } catch (e: ContactKeysNotCheckedException) {
            throw e
        } catch (e: Exception) {
            throw ContactKeysNotCheckedException(e)
        }
    }

    /**
     * Marks [contactUserId]'s pinned key verified (or not), only if it is still exactly
     * [fingerprint]. The mark is part of the synced pin set, so the user's other devices (web
     * too) see it; it is stored here only once the signed shared write took it.
     */
    fun markContactVerified(contactUserId: String, fingerprint: String, verified: Boolean) = lock.withLock {
        requireStillVerified(" Verify it in Settings.")
        val snap = loadMutableSnapshotLocked()
        val local = snap.localIdentity ?: throw NotVerifiedException()
        val masterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
        val counter = syncPinsLocked(
            snap = snap,
            local = local,
            masterSeed = masterSeed,
            masterPriv = E2eeId.masterFromSeed(masterSeed),
            verify = PinVerify(contactUserId, fingerprint, verified),
        )
        snap.localIdentity = local.copy(pinsCounter = counter)
        saveSnapshotLocked(snap)
    }

    private data class PinVerify(
        val userId: String,
        val fingerprint: String,
        val verified: Boolean,
    )

    private data class PinAccept(
        val userId: String,
        val previousFingerprint: String,
        val newFingerprint: String,
    )

    private fun verifyOwnDeviceList(
        local: LocalMasterIdentity,
        masterPub: HybridSig.PublicKey,
        list: SignedDeviceList,
    ): Boolean {
        if (list.epoch < 1L) return false
        for (i in list.deviceIds.indices) {
            if (list.deviceIds[i].isEmpty()) return false
            if (i > 0 && list.deviceIds[i - 1] >= list.deviceIds[i]) return false
        }
        return try {
            masterPub.verify(
                E2eeId.DOMAIN_DEVICE_LIST,
                E2eeId.deviceListMessage(local.tenantId, userId, local.version, list.epoch, list.deviceIds),
                E2eeId.decodeBase64(list.signature),
            )
        } catch (_: Exception) {
            false
        }
    }

    /** Whether [master], as the server lists it, is exactly the identity this device holds. */
    private fun isPublished(local: LocalMasterIdentity, masterPub: HybridSig.PublicKey, master: ServerMasterIdentity): Boolean =
        master.version == local.version &&
            master.masterKey == local.masterKeyBase64 &&
            masterPub.verify(
                E2eeId.DOMAIN_MASTER,
                E2eeId.masterSelfMessage(local.tenantId, userId, masterPub),
                E2eeId.decodeBase64(master.selfSignature),
            )

    /** The ID of this device and those it had before, while it doesn't know what became of them. */
    private fun ownIds(snap: CryptoSnapshot): Set<String> = snap.formerDevices.toSet() + snap.deviceId

    private fun listMarkKey(local: LocalMasterIdentity) = "${local.tenantId}\n$userId\n${local.fingerprintHex}\n${local.version}"

    private fun pinsMarkKey(local: LocalMasterIdentity) = "${local.tenantId}\n${local.fingerprintHex}\n${local.version}"

    /**
     * The mark to keep after seeing [list], and why the list can't be used, if so. Two lists at one
     * epoch stay a fork, whichever comes next, until a signed list at a higher epoch: the rule of
     * [TrustEvaluator] and of Chat web.
     */
    private fun judgeOwnDeviceList(
        snap: CryptoSnapshot,
        local: LocalMasterIdentity,
        list: SignedDeviceList?,
    ): Pair<ListHighWaterMark?, String?> {
        val existing = snap.trustState.listMarks[listMarkKey(local)]
        if (list == null) {
            return existing to if (existing == null) null else "The server omitted a previously observed signed device list."
        }
        val mark = ListHighWaterMark.after(existing, list, ownIds(snap))
        val refusal = when {
            list.epoch < mark.epoch -> "The server returned an older device list epoch (${list.epoch} < ${mark.epoch})."
            existing != null && existing.forked && mark.forked -> "A device list fork was previously detected for this identity."
            mark.forked -> "The server returned a conflicting device list at epoch ${list.epoch}."
            else -> null
        }
        return mark to refusal
    }

    private fun observeOwnDeviceList(
        snap: CryptoSnapshot,
        local: LocalMasterIdentity,
        list: SignedDeviceList?,
    ) {
        val existing = snap.trustState.listMarks[listMarkKey(local)]
        val (mark, refusal) = judgeOwnDeviceList(snap, local, list)
        if (mark != null) snap.trustState.listMarks[listMarkKey(local)] = mark
        if (refusal != null) {
            if (mark != existing) saveSnapshotLocked(snap)
            throw IdentityMismatchException(refusal)
        }
    }

    /** The pins the server holds for [local]; refused when older than [seen] or when the sealed set does not open. */
    private fun openPinSet(
        local: LocalMasterIdentity,
        masterSeed: ByteArray,
        master: ServerMasterIdentity,
        seen: Long,
    ): Map<String, ContactPinRecord> {
        if (master.pinsCounter < seen) {
            throw IdentityMismatchException("The server returned an older pin set counter (${master.pinsCounter} < $seen).")
        }
        if (master.pinsCounter == 0L) return emptyMap()
        if (master.pinsSealed.isBlank()) {
            throw IdentityMismatchException("Sealed contact pin set is missing for counter ${master.pinsCounter}.")
        }
        val plainBytes = try {
            E2eeId.openPins(
                masterSeed = masterSeed,
                tenantId = local.tenantId,
                userId = userId,
                counter = master.pinsCounter,
                sealed = E2eeId.decodeBase64(master.pinsSealed),
            )
        } catch (e: Exception) {
            throw IdentityMismatchException("Could not open sealed contact pin set: ${e.message}")
        }
        return parsePinSetJson(plainBytes)
    }

    /**
     * Merges local contact pins with the authenticated sealed pin set on the server and publishes
     * changes via `PUT /api/v1/keys/pins`, enforcing monotonic counter high-water marks.
     */
    private fun syncPinsLocked(
        snap: CryptoSnapshot,
        local: LocalMasterIdentity,
        masterSeed: ByteArray,
        masterPriv: HybridSig.PrivateKey,
        sights: Map<String, String> = emptyMap(),
        accept: PinAccept? = null,
        initialRemote: ServerMasterIdentity? = null,
        verify: PinVerify? = null,
    ): Long {
        val pinsMarkKey = pinsMarkKey(local)
        for (attempt in 0 until 3) {
            val remoteMaster = if (attempt == 0 && initialRemote != null) {
                initialRemote
            } else {
                val resp = ownMaster(snap, local)
                if (resp.tenantId != local.tenantId) {
                    throw IdentityMismatchException("Tenant mismatch while syncing contact pins.")
                }
                resp.master ?: throw IdentityMismatchException("Server master identity vanished while syncing pins.")
            }
            if (!isPublished(local, masterPriv.publicKey, remoteMaster)) {
                throw IdentityMismatchException("Master identity changed while syncing contact pins.")
            }

            val dl = remoteMaster.deviceList
            if (dl == null || verifyOwnDeviceList(local, masterPriv.publicKey, dl)) {
                observeOwnDeviceList(snap, local, dl)
            }

            val remotePins = openPinSet(local, masterSeed, remoteMaster, snap.pinsMarks[pinsMarkKey] ?: 0L)
            snap.pinsMarks[pinsMarkKey] = remoteMaster.pinsCounter
            if (remoteMaster.pinsCounter > 0L) snap.keptPins[pinsMarkKey] = remoteMaster.pinsSealed

            // Seed pinRecords from any legacy pinnedMasters entries (excluding self).
            for ((uid, fp) in snap.trustState.pinnedMasters) {
                if (uid != userId && uid !in snap.pinRecords && isValidFingerprintHex(fp)) {
                    snap.pinRecords[uid] = ContactPinRecord(fingerprint = fp, n = 1L, accepted = false)
                }
            }

            val merged = LinkedHashMap<String, ContactPinRecord>()
            val tentative = LinkedHashMap<String, ContactPinRecord>()

            for ((uid, fp) in sights) {
                if (uid == userId || uid in snap.pinRecords) continue
                val r = remotePins[uid]
                if (r == null) {
                    val pin = ContactPinRecord(fingerprint = fp, n = 1L, accepted = false)
                    merged[uid] = pin
                    tentative[uid] = pin
                } else if (r.fingerprint != fp) {
                    snap.trustState.pendingChanges[uid] = PendingIdentityChange(
                        userId = uid,
                        pinnedFingerprint = r.fingerprint,
                        candidateFingerprint = fp,
                    )
                }
            }

            val allUsers = (snap.pinRecords.keys + remotePins.keys).toSortedSet()
            for (uid in allUsers) {
                if (uid == userId) continue
                val a = snap.pinRecords[uid]
                val r = remotePins[uid]
                if (a == null && r != null) {
                    merged[uid] = r
                    snap.pinRecords[uid] = r
                    snap.trustState.pinnedMasters[uid] = r.fingerprint
                    continue
                }
                if (a != null && r == null) {
                    merged[uid] = a
                    continue
                }
                if (a != null && r != null) {
                    if (a.fingerprint == r.fingerprint) {
                        val newer = if (r.n > a.n) r else a
                        // The newer mark wins; two different marks at one count read as not verified.
                        val verified = when {
                            a.vn == r.vn -> a.verified && r.verified
                            a.vn > r.vn -> a.verified
                            else -> r.verified
                        }
                        val combined = ContactPinRecord(
                            fingerprint = a.fingerprint,
                            n = maxOf(a.n, r.n),
                            accepted = a.accepted || r.accepted,
                            prev = newer.prev,
                            verified = verified && maxOf(a.vn, r.vn) > 0L,
                            vn = maxOf(a.vn, r.vn),
                        )
                        merged[uid] = combined
                        snap.pinRecords[uid] = combined
                        snap.trustState.pinnedMasters[uid] = combined.fingerprint
                        if (snap.trustState.pendingChanges[uid]?.candidateFingerprint == a.fingerprint) {
                            snap.trustState.pendingChanges.remove(uid)
                        }
                    } else if (r.accepted && r.n > a.n && r.prev == a.fingerprint) {
                        merged[uid] = r
                        snap.pinRecords[uid] = r
                        snap.trustState.pinnedMasters[uid] = r.fingerprint
                        val pending = snap.trustState.pendingChanges[uid]
                        if (pending?.candidateFingerprint == r.fingerprint) {
                            snap.trustState.pendingChanges.remove(uid)
                        } else if (pending != null) {
                            snap.trustState.pendingChanges[uid] = pending.copy(pinnedFingerprint = r.fingerprint)
                        }
                    } else if (a.accepted && a.n > r.n && a.prev == r.fingerprint) {
                        merged[uid] = a
                    } else {
                        merged[uid] = r
                        if (uid !in snap.trustState.pendingChanges) {
                            snap.trustState.pendingChanges[uid] = PendingIdentityChange(
                                userId = uid,
                                pinnedFingerprint = a.fingerprint,
                                candidateFingerprint = r.fingerprint,
                            )
                        }
                    }
                }
            }

            var acceptedPin: ContactPinRecord? = null
            var adoptedPin: ContactPinRecord? = null
            var rebasedPending: PendingIdentityChange? = null
            var refused = false
            if (accept != null) {
                val localPin = snap.pinRecords[accept.userId]
                val pending = snap.trustState.pendingChanges[accept.userId]
                val shared = remotePins[accept.userId]
                if (shared?.fingerprint == accept.newFingerprint) {
                    adoptedPin = shared
                    if (pending != null && pending.candidateFingerprint != accept.newFingerprint) {
                        rebasedPending = pending.copy(pinnedFingerprint = shared.fingerprint)
                        refused = true
                    }
                } else if (shared == null ||
                    shared.fingerprint != accept.previousFingerprint ||
                    localPin?.fingerprint != accept.previousFingerprint ||
                    pending?.pinnedFingerprint != accept.previousFingerprint ||
                    pending.candidateFingerprint != accept.newFingerprint
                ) {
                    refused = true
                } else {
                    val nextRec = ContactPinRecord(
                        fingerprint = accept.newFingerprint,
                        n = maxOf(localPin.n, shared.n) + 1L,
                        accepted = true,
                        prev = accept.previousFingerprint,
                    )
                    acceptedPin = nextRec
                    merged[accept.userId] = nextRec
                }
            }

            // A mark applies only to exactly the shared pin it was made on, with no change pending.
            var marked: ContactPinRecord? = null
            if (verify != null) {
                val m = merged[verify.userId]
                if (m == null || m.fingerprint != verify.fingerprint || verify.userId in snap.trustState.pendingChanges) {
                    saveSnapshotLocked(snap)
                    throw IdentityMismatchException("This key changed; compare it again.")
                }
                marked = m.copy(verified = verify.verified, vn = m.vn + 1L)
                merged[verify.userId] = marked
            }

            var finalCounter = remoteMaster.pinsCounter
            val mergedCanon = canonicalPinSetJson(merged)
            val remoteCanon = canonicalPinSetJson(remotePins)
            val off = isOff(snap, local)
            if (off && (accept != null || verify != null)) throw NotVerifiedException(NO_LONGER_VERIFIED)
            if (mergedCanon != remoteCanon && !off) {
                val nextCounter = remoteMaster.pinsCounter + 1L
                val sealedBytes = E2eeId.sealPins(
                    masterSeed = masterSeed,
                    tenantId = local.tenantId,
                    userId = userId,
                    counter = nextCounter,
                    pins = mergedCanon.toByteArray(Charsets.UTF_8),
                )
                val sealed = E2eeId.encodeBase64(sealedBytes)
                val sig = masterPriv.sign(
                    E2eeId.DOMAIN_PINS_WRITE,
                    E2eeId.pinsWriteMessage(local.tenantId, userId, local.version, nextCounter, sealedBytes),
                )
                try {
                    finalCounter = server.putPins(
                        version = local.version,
                        expectedCounter = remoteMaster.pinsCounter,
                        sealed = sealed,
                        signature = E2eeId.encodeBase64(sig),
                    )
                } catch (_: KeyServerConflictException) {
                    continue
                }
                // The set is sealed for exactly this count. Nothing vouches for another one, so it is never kept.
                if (finalCounter != nextCounter) {
                    throw IdentityMismatchException("The server answered with a wrong pin set counter ($finalCounter, not $nextCounter).")
                }
                snap.pinsMarks[pinsMarkKey] = nextCounter
                snap.keptPins[pinsMarkKey] = sealed
            }

            for ((uid, pin) in tentative) {
                if (uid !in snap.pinRecords) {
                    snap.pinRecords[uid] = pin
                    snap.trustState.pinnedMasters[uid] = pin.fingerprint
                }
            }
            if (verify != null && marked != null) snap.pinRecords[verify.userId] = marked
            val took = acceptedPin ?: adoptedPin
            if (accept != null && took != null) {
                snap.pinRecords[accept.userId] = took
                snap.trustState.pinnedMasters[accept.userId] = took.fingerprint
                if (rebasedPending != null) {
                    snap.trustState.pendingChanges[accept.userId] = rebasedPending
                } else {
                    snap.trustState.pendingChanges.remove(accept.userId)
                }
            }
            if (refused) {
                snap.localIdentity = snap.localIdentity?.copy(pinsCounter = finalCounter)
                saveSnapshotLocked(snap)
                throw IdentityMismatchException("This identity changed again. Check the new fingerprint before accepting.")
            }
            return finalCounter
        }
        throw KeyServerConflictException("Could not sync contact pin set after retries.")
    }

    private fun signSelf(local: LocalMasterIdentity, masterPriv: HybridSig.PrivateKey) {
        val xwBytes = E2eeId.decodeBase64(xwingPublicBase64)
        val devSig = masterPriv.sign(
            E2eeId.DOMAIN_DEVICE_V3,
            E2eeId.deviceMessageV3(local.tenantId, userId, deviceId, curve25519, ed25519, xwBytes),
        )
        server.signDevice(deviceId, local.version, E2eeId.encodeBase64(devSig), xwingPublicBase64)
    }

    /** The list of this user's devices as the server shows it, checked and noted in [snap]. */
    private fun ownDeviceList(snap: CryptoSnapshot, local: LocalMasterIdentity, masterPub: HybridSig.PublicKey): SignedDeviceList? {
        val shown = ownMaster(snap, local)
        val latest = shown.master
            ?: throw IdentityMismatchException("Server master identity vanished while updating device list.")
        if (shown.tenantId != local.tenantId || !isPublished(local, masterPub, latest)) {
            throw IdentityMismatchException("Master identity changed while updating device list.")
        }
        val list = latest.deviceList
        if (list != null && !verifyOwnDeviceList(local, masterPub, list)) {
            throw IdentityMismatchException("Existing device list signature or encoding is invalid.")
        }
        observeOwnDeviceList(snap, local, list)
        return list
    }

    /**
     * The ID under which this device was on the list of [local] and was taken off it, or null. [shown] counts
     * too, if it is newer than the list this device keeps and validly signed. A fork says nothing. After a list
     * that this device published without hearing the answer, a newer one without it counts as taken off.
     */
    private fun takenOffId(
        snap: CryptoSnapshot,
        local: LocalMasterIdentity? = snap.localIdentity,
        shown: SignedDeviceList? = null,
    ): String? {
        if (local == null) return null
        val key = listMarkKey(local)
        var mark = snap.trustState.listMarks[key]
        if (shown != null && shown.epoch > (mark?.epoch ?: 0L) &&
            verifyOwnDeviceList(local, HybridSig.parsePublicKey(E2eeId.decodeBase64(local.masterKeyBase64)), shown)
        ) {
            mark = ListHighWaterMark.after(mark, shown, ownIds(snap))
        }
        if (mark == null || mark.forked) return null
        val unheard = snap.enlisting
            ?.takeIf { it.list == key && mark.epoch > it.epoch && mark.deviceIds?.contains(it.device) == false }?.device
        return when {
            snap.deviceId in mark.removed || unheard == snap.deviceId -> snap.deviceId
            else -> snap.formerDevices.firstOrNull { it in mark.removed || it == unheard }
        }
    }

    /**
     * Whether this device was taken off the list and the user hasn't verified it again since. It then does
     * nothing in the name of the identity: it signs nothing and gives the server nothing back.
     */
    private fun isOff(snap: CryptoSnapshot, local: LocalMasterIdentity? = snap.localIdentity, shown: SignedDeviceList? = null): Boolean =
        !verifying && (snap.takenOff != null || takenOffId(snap, local, shown) != null)

    /** Runs [work], which the user has asked for to verify this device or to make a new identity. */
    private fun <T> whileVerifying(work: () -> T): T {
        verifying = true
        try {
            return work()
        } finally {
            verifying = false
        }
    }

    private fun noteTakenOff(snap: CryptoSnapshot, id: String) {
        if (snap.takenOff != id) saveBesideLocked(snap) { it.takenOff = id }
    }

    /**
     * An ID that was taken off the list stays off for good, for everybody else too. So before the user's
     * verification lists this device again, it gets a new ID and new keys. Returns the snapshot to go on with.
     */
    private fun withUsableId(snap: CryptoSnapshot, local: LocalMasterIdentity, shown: SignedDeviceList? = null): CryptoSnapshot {
        val off = listOfNotNull(snap.takenOff, takenOffId(snap, local, shown), takenOffId(snap))
        if (off.isEmpty()) return snap
        if (deviceId in off) {
            snap.takenOff = deviceId
            rotateToFreshDeviceLocked(snap, lost = false).close()
        } else if (snap.registered) {
            return snap
        }
        publishKeys()
        return loadMutableSnapshotLocked()
    }

    private fun noteEnlisting(snap: CryptoSnapshot, enlisting: Enlisting?) {
        if (snap.enlisting != enlisting) saveBesideLocked(snap) { it.enlisting = enlisting }
    }

    /** This device is on the list as the server has it now. Stored at once, so that nothing asks for it again. */
    private fun noteListed(snap: CryptoSnapshot, local: LocalMasterIdentity) {
        val markKey = listMarkKey(local)
        saveBesideLocked(snap) { s ->
            snap.trustState.listMarks[markKey]?.let { s.trustState.listMarks[markKey] = it }
            s.trustState.pqKeys["$userId\n$deviceId"] = xwingPublicBase64
            s.takenOff = null
            s.enlisting = null
            s.formerDevices.clear()
            s.pendingEnlistment = false
        }
    }

    /** False if this device was taken off the list, which is noted then. It isn't signed or listed. */
    private fun crossSignAndEnlistSelf(
        snap: CryptoSnapshot,
        local: LocalMasterIdentity,
        masterPriv: HybridSig.PrivateKey,
    ): Boolean {
        fun staysOff(): Boolean {
            val off = takenOffId(snap, local)
            if (off != null) noteTakenOff(snap, off)
            return isOff(snap, local) || off == deviceId
        }
        ownDeviceList(snap, local, masterPriv.publicKey)
        if (staysOff()) return false
        signSelf(local, masterPriv)

        val markKey = listMarkKey(local)
        // Reserve & publish signed device list with retry on 409 conflict.
        repeat(5) {
            val currentList = ownDeviceList(snap, local, masterPriv.publicKey)
            if (staysOff()) return false

            val currentIds = currentList?.deviceIds.orEmpty().toSet()
            // A device that was removed once doesn't come back with an older list.
            val removed = snap.trustState.listMarks[markKey]?.removed.orEmpty()
            val nextIds = (currentIds - removed.toSet() + deviceId).sorted()
            if (nextIds.toSet() == currentIds) {
                noteListed(snap, local)
                return true
            }
            val expectedEpoch = currentList?.epoch ?: 0L
            val markBeforeReserve = snap.trustState.listMarks[markKey]
            val digest = E2eeId.deviceListDigest(nextIds)
            val reserveSig = masterPriv.sign(
                E2eeId.DOMAIN_DEVICE_LIST_RESERVE,
                E2eeId.deviceListReserveMessage(local.tenantId, userId, local.version, expectedEpoch, digest),
            )
            try {
                val askedAt = clockMs()
                val grant = server.reserveDeviceList(
                    version = local.version,
                    expectedEpoch = expectedEpoch,
                    digest = digest,
                    signature = E2eeId.encodeBase64(reserveSig),
                )
                // Signed epochs only ever go up, so an absurd one would leave no room for the next list.
                if (grant.epoch !in expectedEpoch + 1..minOf(expectedEpoch + MAX_COUNT_STEP, MAX_COUNT) || (markBeforeReserve != null && grant.epoch <= markBeforeReserve.epoch)) {
                    throw IdentityMismatchException(
                        "The server granted an unusable device list epoch (${grant.epoch}).",
                    )
                }
                if (grant.expiresInMs <= 0L || clockMs() >= askedAt + grant.expiresInMs) {
                    throw KeyServerConflictException("Device list reservation expired before signing.")
                }
                val listSig = masterPriv.sign(
                    E2eeId.DOMAIN_DEVICE_LIST,
                    E2eeId.deviceListMessage(local.tenantId, userId, local.version, grant.epoch, nextIds),
                )
                if (clockMs() >= askedAt + grant.expiresInMs) {
                    throw KeyServerConflictException("Device list reservation expired before publishing.")
                }
                val signature = E2eeId.encodeBase64(listSig)
                noteEnlisting(snap, Enlisting(markKey, grant.epoch, deviceId))
                val publishedEpoch = server.putDeviceList(
                    version = local.version,
                    expectedEpoch = expectedEpoch,
                    epoch = grant.epoch,
                    deviceIds = nextIds,
                    signature = signature,
                )
                if (publishedEpoch != grant.epoch) {
                    throw IdentityMismatchException(
                        "Server published unexpected device list epoch ($publishedEpoch != ${grant.epoch}).",
                    )
                }
                snap.trustState.listMarks[markKey] =
                    ListHighWaterMark.after(
                        snap.trustState.listMarks[markKey],
                        SignedDeviceList(grant.epoch, nextIds, signature),
                        ownIds(snap),
                    )
                noteListed(snap, local)
                return true
            } catch (_: KeyServerConflictException) {
                // Retry with updated epoch. The refused list was not published.
                noteEnlisting(snap, null)
            }
        }
        throw KeyServerConflictException("Could not update signed device list after retries.")
    }

    /** A key as it goes up. */
    private class BackupItem(val key: String, val rec: InboundRoomSession, val entry: E2eeId.BackupEntry, val payload: ByteArray)

    private class BackupBatch(val local: LocalMasterIdentity, val items: List<BackupItem>, val mark: Long)

    /**
     * Uploads the queued room keys, batch by batch, and saves what each batch did. A full backup
     * ends it: what it refused and what was still queued waits in [CryptoSnapshot.backupRefused],
     * and is offered again once per engine, or with [retryRefused]. Messages go on meanwhile.
     */
    fun flushBackup(retryRefused: Boolean = false): Int = backupRun.withLock {
        keySaves.attempt {
            val failure = repairBackup()
            val uploaded = uploadBackup(retryRefused)
            if (failure != null) throw failure
            uploaded
        }
    }

    /** Whether a new key waits for its first upload. */
    val hasUnsavedKeys: Boolean get() = !keySaves.isEmpty

    /**
     * Waits until the first upload of the new key that [envelope] was encrypted with has ended, well or not, and at
     * most [limitMs] for all such waits together ([KeySaves.await]). Returns at once for every other message. Never
     * called with a lock of this engine held.
     */
    fun awaitKeySaved(envelope: String, limitMs: Long) {
        check(!lock.isHeldByCurrentThread) { "Waiting for the key backup would hold up this engine." }
        if (keySaves.isEmpty) return
        val env = runCatching { JSONObject(envelope) }.getOrNull() ?: return
        keySaves.await(inboundKey(env.optString("sender_key", ""), env.optString("session_id", "")), limitMs)
    }

    /**
     * Once per engine and then every [IDENTITY_CHECK_MS], sees to it that the server has what this device
     * keeps for it, and goes on reading the backup again after a restore of the server. A failure doesn't
     * hold up the upload.
     */
    private fun repairBackup(): Exception? = try {
        val now = clockMs()
        val due = identityCheckedAtMs?.let { now - it !in 0 until IDENTITY_CHECK_MS } ?: true
        if (due && lock.withLock { readSnapshotLocked().localIdentity } != null) {
            identityStatus()
            identityCheckedAtMs = now
        }
        rereadBackup().failure
    } catch (e: Exception) {
        e
    }

    /** How many keys [rereadBackup] took over, and what stopped the server's answers, if anything did. */
    private class BackupReading(val restored: Int, val failure: Exception?)

    /** Some pages of the key backup, and where the next ones begin: null after the last page. */
    private class BackupPages(val sessions: List<BackupEntryPayload>, val next: BackupRereading?, val failure: Exception?)

    /**
     * Reads the key backup from where [CryptoSnapshot.backupRereading] says, and stores what it took over together
     * with the place to go on from. [onKeys] runs after each page that has keys.
     */
    private fun rereadBackup(onKeys: () -> Unit = {}): BackupReading {
        var restored = 0
        var startedAgain = false
        while (true) {
            val (at, local) = lock.withLock {
                val snap = readSnapshotLocked()
                val at = snap.backupRereading ?: return BackupReading(restored, null)
                val local = snap.localIdentity
                if (local == null || local.version != at.version) {
                    saveSnapshotLocked(loadMutableSnapshotLocked().also(::endRereading))
                    return BackupReading(restored, null)
                }
                if (at.notBeforeMs - clockMs() in 1L..RESTORE_SPREAD_MS) return BackupReading(restored, null)
                at to local
            }
            val pages = readBackupPages(at, onKeys)
            val again = pages.next != null && pages.next.generation != at.generation
            if (again || pages.next == null || pages.sessions.isNotEmpty()) {
                lock.withLock {
                    val snap = loadMutableSnapshotLocked()
                    // Something else may have ended it or begun it anew meanwhile.
                    if (snap.backupRereading != at || snap.localIdentity?.masterKeyBase64 != local.masterKeyBase64) return@withLock
                    val masterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
                    val backupSeed = E2eeId.decodeBase64(local.backupSeedBase64)
                    val taken = try {
                        takeBackupPage(snap, XWing.fromSeed(backupSeed), masterSeed, pages.sessions)
                    } finally {
                        masterSeed.fill(0)
                        backupSeed.fill(0)
                    }
                    if (pages.next != null) snap.backupRereading = pages.next else endRereading(snap)
                    saveSnapshotLocked(snap)
                    restored += taken
                }
            }
            if (pages.failure != null) return BackupReading(restored, pages.failure)
            if (again && startedAgain) return BackupReading(restored, IOException("The key backup changed again while it was read."))
            startedAgain = startedAgain || again
        }
    }

    /** At most [PAGES_PER_SAVE] pages. A failure keeps the ones before it. */
    private fun readBackupPages(at: BackupRereading, onKeys: () -> Unit): BackupPages {
        val sessions = ArrayList<BackupEntryPayload>()
        var next = at.copy(notBeforeMs = 0L)
        try {
            repeat(PAGES_PER_SAVE) {
                val page = server.getBackup(at.version, next.afterRoom, next.afterSender, next.afterSession)
                if (page.version != at.version) throw IOException("The server answered with the key backup of another identity.")
                if (at.restoring && page.generation != at.generation) {
                    return BackupPages(sessions, startOfRestore(at.version, page.generation, at.restore), null)
                }
                var end = next
                for (entry in page.sessions) {
                    val here = next.copy(afterRoom = entry.roomId, afterSender = entry.senderKey, afterSession = entry.sessionId)
                    if (compareValuesBy(here, end, { it.afterRoom }, { it.afterSender }, { it.afterSession }) <= 0) {
                        throw IOException("The key backup did not page forward.")
                    }
                    end = here
                }
                sessions += page.sessions
                if (page.sessions.isNotEmpty()) onKeys()
                next = end
                if (!page.more || page.sessions.isEmpty()) return BackupPages(sessions, null, null)
            }
        } catch (e: Exception) {
            return BackupPages(sessions, next, e)
        }
        return BackupPages(sessions, next, null)
    }

    /** What the backup didn't have goes up again. */
    private fun endRereading(snap: CryptoSnapshot) {
        snap.backupQueue += snap.backupRefill
        snap.backupRefill.clear()
        snap.backupRereading = null
    }

    private fun uploadBackup(retryRefused: Boolean): Int {
        val rooms = backupRooms?.invoke()
        val withRefused = retryRefused || !refusedOffered
        var uploaded = 0
        var generations = 0
        val members = roomMembers.Run()
        val unknown = HashSet<String>()
        var waits: RoomMembersUnknownException? = null
        while (true) {
            val unchecked = LinkedHashMap<String, String>()
            val batch = takeBackupBatch(rooms, withRefused, unknown, unchecked)
            if (unchecked.isNotEmpty()) {
                // Kept by an earlier version. Looked up without the lock; then the queue is read again.
                val found = HashMap<String, Set<String>>()
                for (room in unchecked.values.toSet()) {
                    try {
                        // Of a room this user isn't in the server says nothing, so its keys wait like those of a room left.
                        members.of(room).let { if (userId in it) found[room] = it else unknown += room }
                    } catch (e: RoomMembersUnknownException) {
                        unknown += room
                        waits = waits ?: e
                    }
                }
                storeSenderChecks(unchecked, found)
                continue
            }
            if (batch == null) break
            val answer = try {
                putBackup(batch)
            } catch (e: KeyServerConflictException) {
                if (++generations > MAX_BACKUP_GENERATIONS) throw e
                queueForNewGeneration(batch.local)
                continue
            }
            if (!answer.covers(batch.items.size)) throw IOException("The server's answer to the key backup is incomplete.")
            keySaves.end(batch.items.map { it.key }, batch.mark)
            storeBackupAnswer(batch, answer.refused.toSet(), rooms)
            uploaded += answer.stored
            if (answer.refused.isNotEmpty()) break
        }
        waits?.let { throw it }
        if (withRefused && lock.withLock { readSnapshotLocked().run { localIdentity != null && !isOff(this) } }) refusedOffered = true
        return uploaded
    }

    /** Records for [unchecked] keys (key to room) whether their sender is in the room, as far as that was [found]. */
    private fun storeSenderChecks(unchecked: Map<String, String>, found: Map<String, Set<String>>): Unit = lock.withLock {
        if (found.isEmpty()) return
        val snap = loadMutableSnapshotLocked()
        for ((key, room) in unchecked) {
            val inRoom = found[room] ?: continue
            for (keys in listOf(snap.inboundSessions, snap.backupCovers)) {
                val rec = keys[key]?.takeIf { it.roomId == room && !it.senderChecked } ?: continue
                keys[key] = rec.copy(outside = rec.senderUser !in inRoom)
            }
        }
        saveSnapshotLocked(snap)
    }

    private fun backupRecord(snap: CryptoSnapshot, key: String): InboundRoomSession? =
        listOfNotNull(snap.inboundSessions[key], snap.backupCovers[key]).filter { it.worthBackup }.minByOrNull { it.firstIndex }

    private fun belongsInBackup(rec: InboundRoomSession, rooms: Set<String>?): Boolean =
        rooms == null || rec.roomId in rooms || rec.senderUser == userId

    /**
     * The next keys to upload, or null. Drops what can't be uploaded at all. Keys whose sender nobody
     * checked yet go into [unchecked] with their room instead, except those of the [unknown] rooms.
     */
    private fun takeBackupBatch(
        rooms: Set<String>?,
        withRefused: Boolean,
        unknown: Set<String>,
        unchecked: MutableMap<String, String>,
    ): BackupBatch? = lock.withLock {
        val snap = readSnapshotLocked()
        val local = snap.localIdentity ?: return null
        if (isOff(snap)) return null
        val items = ArrayList<BackupItem>()
        val gone = ArrayList<String>()
        val otherRooms = ArrayList<String>()
        for (key in if (withRefused) snap.backupQueue + snap.backupRefused else snap.backupQueue) {
            if (items.size == BACKUP_BATCH || unchecked.size == BACKUP_BATCH) break
            val rec = backupRecord(snap, key)
            when {
                rec == null -> gone += key
                !belongsInBackup(rec, rooms) -> if (key in snap.backupRefused) otherRooms += key
                !rec.senderChecked -> if (rec.roomId !in unknown) unchecked[key] = rec.roomId
                unchecked.isNotEmpty() -> Unit
                else -> try {
                    items += backupItem(key, rec)
                } catch (e: Exception) {
                    // One that can't be read stays, and doesn't hold up the others.
                    if (closed.get()) throw e
                }
            }
        }
        if (gone.isNotEmpty() || otherRooms.isNotEmpty()) {
            val changed = loadMutableSnapshotLocked()
            changed.backupQueue -= gone.toSet()
            changed.backupRefused -= gone.toSet()
            // A room that was left doesn't keep the backup looking full.
            changed.backupRefused -= otherRooms.toSet()
            changed.backupQueue += otherRooms
            saveSnapshotLocked(changed)
        }
        if (items.isEmpty()) null else BackupBatch(local, items, keySaves.mark())
    }

    private fun backupItem(key: String, rec: InboundRoomSession): BackupItem {
        val session = withStorageLock {
            if (closed.get()) throw IllegalStateException("CryptoEngine is closed.")
            VodozemacInboundGroupSession.fromPickle(rec.pickle, pickleKey)
        }
        try {
            val entry = E2eeId.BackupEntry(rec.roomId, rec.senderKey, session.sessionId, session.firstKnownIndex)
            val payload = JSONObject()
                .put("v", 1)
                .put("room_id", rec.roomId)
                .put("sender_key", rec.senderKey)
                .put("session_id", entry.sessionId)
                .put("first_index", entry.firstIndex)
                .put("sender_user", rec.senderUser)
                .put("sender_device", rec.senderDevice)
                .put("session_key", session.exportAtFirstKnownIndex())
                .apply { if (rec.vouched) put("vouched", true) }
                .toString()
                .toByteArray(Charsets.UTF_8)
            return BackupItem(key, rec, entry, payload)
        } finally {
            session.close()
        }
    }

    private fun putBackup(batch: BackupBatch): BackupPutResponse {
        val local = batch.local
        val masterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
        val backupPub = XWing.parsePublicKey(E2eeId.decodeBase64(local.backupPublicKeyBase64))
        val sealed = batch.items.map { E2eeId.sealBackup(backupPub, masterSeed, it.entry, it.payload) }
        val signature = E2eeId.masterFromSeed(masterSeed).sign(
            E2eeId.DOMAIN_BACKUP_WRITE,
            E2eeId.backupWriteMessage(
                local.tenantId, userId, local.version, local.backupGeneration, batch.items.map { it.entry }, sealed,
            ),
        )
        val payloads = batch.items.zip(sealed) { item, blob ->
            item.entry.run { BackupEntryPayload(roomId, senderKey, sessionId, firstIndex, E2eeId.encodeBase64(blob)) }
        }
        return server.putBackup(local.version, local.backupGeneration, payloads, E2eeId.encodeBase64(signature))
    }

    private fun isStill(local: LocalMasterIdentity, now: LocalMasterIdentity?): Boolean =
        now?.copy(pinsCounter = local.pinsCounter) == local

    private fun storeBackupAnswer(batch: BackupBatch, refused: Set<Int>, rooms: Set<String>?): Unit = lock.withLock {
        val snap = loadMutableSnapshotLocked()
        if (!isStill(batch.local, snap.localIdentity)) throw IdentityMismatchException("The identity changed during the key backup.")
        batch.items.forEachIndexed { i, item ->
            // A better copy that came meanwhile still has to go up.
            val now = backupRecord(snap, item.key)
            if (now?.firstIndex != item.rec.firstIndex || now.vouched != item.rec.vouched) return@forEachIndexed
            snap.backupQueue -= item.key
            if (i in refused) snap.backupRefused += item.key else snap.backupRefused -= item.key
        }
        if (refused.isNotEmpty()) {
            // Full: the rest would only be refused too.
            val rest = snap.backupQueue.filter { key -> backupRecord(snap, key)?.let { belongsInBackup(it, rooms) } == true }
            snap.backupQueue -= rest.toSet()
            snap.backupRefused += rest
        }
        saveSnapshotLocked(snap)
    }

    /**
     * After a conflict: a deletion of the backup starts a new generation, and then everything has to go up
     * again. The generation counts only from an answer whose identity and backup key this user signed; until
     * then the present one and the queue stay. The device list in the same answer counts too: nothing goes
     * up from a device that was taken off it, nor while it isn't the newest one this device has seen.
     */
    private fun queueForNewGeneration(local: LocalMasterIdentity) {
        val remote = server.getMaster()
        val master = remote.master
        val masterPub = HybridSig.parsePublicKey(E2eeId.decodeBase64(local.masterKeyBase64))
        if (master == null || remote.tenantId != local.tenantId ||
            !isPublished(local, masterPub, master) || !isBackupKeyOf(local, masterPub, master)
        ) {
            throw IdentityMismatchException("The identity on the server is another one.")
        }
        if (master.backupGeneration == local.backupGeneration) throw KeyServerConflictException("The key backup did not change.")
        lock.withLock {
            val snap = loadMutableSnapshotLocked()
            if (!isStill(local, snap.localIdentity)) throw IdentityMismatchException("The identity changed during the key backup.")
            if (isOff(snap, local, master.deviceList)) {
                takenOffId(snap, local, master.deviceList)?.let { noteTakenOff(snap, it) }
                return
            }
            // Before the next try, the server gets back a newer list that this device keeps.
            identityCheckedAtMs = null
            val list = master.deviceList
            if (list != null && !verifyOwnDeviceList(local, masterPub, list)) {
                throw IdentityMismatchException("Existing device list signature or encoding is invalid.")
            }
            observeOwnDeviceList(snap, local, list)
            snap.localIdentity = snap.localIdentity?.copy(backupGeneration = master.backupGeneration)
            requeueVerifiedHistoryForBackup(snap)
            saveSnapshotLocked(snap)
        }
    }

    /**
     * Whom this device may send to, in this order: the shared pins as they are, then this very device in
     * the same query, and only then the contacts seen for the first time go into the shared pin set. A
     * device that may not send pins nobody; the warnings it found are kept.
     */
    private fun evaluateAsSender(
        snap: CryptoSnapshot,
        local: LocalMasterIdentity,
        ids: List<String>,
        batches: List<KeyQueryBatch>,
    ): TrustEvaluation {
        if (isOff(snap, local)) throw NotVerifiedException()
        val masterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
        val masterPriv = E2eeId.masterFromSeed(masterSeed)
        fun judge(sights: Map<String, String>): TrustEvaluation {
            snap.localIdentity = local.copy(pinsCounter = syncPinsLocked(snap, local, masterSeed, masterPriv, sights))
            val evaluation = evaluate(batches.first().tenantId, ids, batches, snap)
            if (!isTrustedSelf(evaluation)) {
                snap.trustState.listMarks.putAll(evaluation.newListMarks)
                snap.trustState.pendingChanges.putAll(evaluation.newPendingChanges)
                saveSnapshotLocked(snap)
                throw NotVerifiedException()
            }
            return evaluation
        }
        try {
            var evaluation = judge(emptyMap())
            val sights = evaluation.newMasterPins.filterKeys { it != userId }
            if (sights.isNotEmpty()) evaluation = judge(sights)
            evaluation.commitTo(snap.trustState)
            return evaluation
        } finally {
            masterSeed.fill(0)
        }
    }

    /**
     * Encrypts [inner] for [roomId] to all verified devices of [memberUserIds], rotating
     * the Megolm outbound session when required (100 messages, 7 days, or membership/device change)
     * and sharing the room key via Olm (`kymessages.room_key.v2` for PQ devices, `v1` for legacy).
     */
    fun encryptRoomMessage(
        roomId: String,
        memberUserIds: List<String>,
        inner: RoomMessageInner,
    ): String = lock.withLock {
        val snap = loadMutableSnapshotLocked()
        val local = snap.localIdentity ?: throw NotVerifiedException()
        val revision = if (inner.type == "edit") {
            MessageVersion.next(shownVersion(roomId, userId, inner.messageId.orEmpty()), inner.revision)
        } else {
            null
        }

        val allIds = (memberUserIds + userId).distinct()
        val batches = queryWithOwnKeysSigned(snap, local, allIds)
        val evaluation = evaluateAsSender(snap, local, allIds, batches)

        // Always include own other verified devices even if the caller omitted userId from memberUserIds.
        val memberSet = allIds.toSet()
        val targets = evaluation.trustedTargets.filter { t ->
            t.userId in memberSet &&
                !(t.userId == userId && t.deviceId == deviceId) &&
                t.userId !in snap.trustState.pendingChanges &&
                pinVouchedDevice(snap, t.userId, t.deviceId, t.curve25519, t.ed25519)
        }

        var out = snap.outboundSessions[roomId]
        var session = out?.let { VodozemacGroupSession.fromPickle(it.pickle, pickleKey) }
        var newOwnInbound: Pair<String, InboundRoomSession>? = null
        try {
            if (out == null || session == null || mustRotate(out, session, memberSet, targets)) {
                session?.close()
                session = VodozemacGroupSession.create()
                out = OutboundRoomSession(pickle = "", createdAtMs = clockMs(), shared = LinkedHashMap())
                val own = VodozemacInboundGroupSession.fromSessionKey(session.sessionKey)
                try {
                    val k = inboundKey(curve25519, session.sessionId)
                    newOwnInbound = k to InboundRoomSession(
                        pickle = own.pickle(pickleKey),
                        roomId = roomId,
                        senderUser = userId,
                        senderDevice = deviceId,
                        senderKey = curve25519,
                        firstIndex = own.firstKnownIndex,
                        verified = true,
                        fromBackup = false,
                        outside = false,
                    )
                } finally {
                    own.close()
                }
            }

            val need = targets.filter { t -> out.shared[devKey(t.userId, t.deviceId)] != sharedTag(t) }
            openOlmSessions(snap, need)
            // One device without a usable key is skipped, but a message nobody else could read is not
            // sent at all. Checked before anything is handed out; your own devices don't count.
            val others = memberSet - userId
            val reachesSomeone = targets.any { t ->
                t.userId != userId &&
                    (out.shared[devKey(t.userId, t.deviceId)] == sharedTag(t) || hasOlmSession(snap, t.curve25519))
            }
            if (others.isNotEmpty() && !reachesSomeone) {
                // Kept, so that Settings shows an identity change found just now.
                saveSnapshotLocked(snap)
                val changed = others.filter { it in snap.trustState.pendingChanges }
                throw NoReachableDeviceException(changed, identityChanged = changed.size == others.size)
            }
            if (need.isNotEmpty()) {
                val sent = shareRoomKey(snap, roomId, session, need)
                for (t in sent) {
                    out.shared[devKey(t.userId, t.deviceId)] = sharedTag(t)
                }
            }

            val innerJson = JSONObject()
                .put("room_id", roomId)
                .put("type", inner.type)
                .put("body", inner.body)
                .apply {
                    inner.replyToId?.let { put("reply_to_id", it) }
                    inner.messageId?.let { put("message_id", it) }
                    inner.ref?.let { put("ref", it) }
                    inner.filesJson?.let { put("files", JSONArray(it)) }
                    inner.originalJson?.let { put("original", JSONObject(it)) }
                    revision?.let { put("revision", it) }
                }
                .toString()

            val ciphertext = session.encrypt(innerJson)
            newOwnInbound?.let { (k, rec) ->
                snap.inboundSessions[k] = rec
                queueNewKey(snap, k)
            }
            out = out.copy(pickle = session.pickle(pickleKey))
            snap.outboundSessions[roomId] = out
            saveSnapshotLocked(snap)

            JSONObject()
                .put("alg", "megolm.v1")
                .put("sender_key", curve25519)
                .put("device_id", deviceId)
                .put("session_id", session.sessionId)
                .put("ciphertext", ciphertext)
                .toString()
        } finally {
            session?.close()
        }
    }

    /**
     * Drains this device's to-device mailbox, verifies senders and Olm/X-Wing payloads,
     * stores inbound Megolm room sessions, acknowledges processed mail, and replenishes OTKs.
     *
     * A key for a room whose members can't be loaded just now stays on the server, unused, and so does
     * what the same device sent after it. Everything else is taken in; then this throws
     * [RoomMembersUnknownException], so that the caller tries again later.
     */
    fun receiveToDevice(): List<String> {
        val arrived = ArrayList<String>()
        var spentPreKey = false
        var waits: RoomMembersUnknownException? = null
        val waitingSenders = HashSet<String>()
        lock.withLock {
            val snap = loadMutableSnapshotLocked()
            val members = roomMembers.Run()
            var after = 0L
            var newest = Long.MIN_VALUE
            while (true) {
                val mail = server.fetchToDevice(deviceId, after)
                // Mail comes in the order of its IDs: a page without a newer one is the page before.
                val last = mail.maxOfOrNull { it.id } ?: break
                if (last <= newest) break
                newest = last
                val senderUsers = mail.map { it.senderUserId }.filter { it.isNotBlank() }.distinct()
                // Without an identity this device can check nobody: it keeps the keys unverified and pins nothing.
                val local = snap.localIdentity
                val batches = if (local != null && senderUsers.isNotEmpty()) queryWithOwnList(snap, local, senderUsers) else emptyList()
                val tenantId = batches.firstOrNull()?.tenantId ?: local?.tenantId.orEmpty()
                val senders = if (local != null && batches.isNotEmpty()) {
                    checkSenders(snap, local, tenantId, senderUsers, batches)
                } else {
                    CheckedSenders(tenantId, snap.trustState)
                }
                val ackIds = ArrayList<Long>(mail.size)
                for (m in mail) {
                    val curve = m.senderKeys.curve25519
                    // Olm messages are read in the order they were sent.
                    if (curve in waitingSenders) continue
                    val olmBefore = snap.olmSessions.filterKeys { it.startsWith(olmPrefix(curve)) }
                    val accountBefore = snap.accountPickle
                    try {
                        val res = handleMail(snap, m, senders, members)
                        if (res != null) {
                            arrived += res.first
                            if (res.second) spentPreKey = true
                        }
                    } catch (e: CryptoStoreUnreadableException) {
                        // Nothing is wrong with the mail: the server keeps it until the store can be read.
                        throw e
                    } catch (e: RoomMembersUnknownException) {
                        // Nor here. The Olm state goes back, so that the mail opens again.
                        snap.olmSessions.keys.removeAll { it.startsWith(olmPrefix(curve)) }
                        snap.olmSessions += olmBefore
                        snap.accountPickle = accountBefore
                        waitingSenders += curve
                        waits = waits ?: e
                        continue
                    } catch (_: Exception) {
                        // Malformed or untrusted mail is dropped and acknowledged.
                    }
                    ackIds += m.id
                }
                saveSnapshotLocked(snap)
                if (ackIds.isNotEmpty()) {
                    server.ackToDevice(deviceId, ackIds)
                }
                if (mail.size < MAILBOX_PAGE) break
                if (waits != null) after = last
            }
            recheckHeld()
        }
        if (spentPreKey) {
            try {
                publishKeys()
            } catch (_: Exception) {
                // Next sync will replenish OTKs.
            }
        }
        waits?.let { throw it }
        return arrived
    }

    /** What the server's answer and the accepted identities say about the devices of some people. */
    private class CheckedSenders(
        private val tenantId: String,
        private val state: TrustState,
        private val listed: Set<String> = emptySet(),
        private val lists: Map<String, SignedList> = emptyMap(),
    ) {
        /** Whether the server showed the newest signed list of [userId], whose identity is accepted. */
        fun knows(userId: String): Boolean = userId in lists

        fun isListed(userId: String, d: DeviceKeyRecord): Boolean = nameOf(userId, d.deviceId, d.curve25519, d.ed25519) in listed

        fun isSigned(userId: String, d: DeviceKeyRecord): Boolean =
            lists[userId]?.let { TrustEvaluator.isSignedBy(it.master, tenantId, userId, d, state) } ?: false

        /** The identity signed this device, but its current list doesn't name it. */
        fun isSignedOut(userId: String, d: DeviceKeyRecord): Boolean =
            lists[userId]?.let { d.deviceId !in it.listed } == true && isSigned(userId, d)

        companion object {
            fun nameOf(userId: String, deviceId: String, curve25519: String, ed25519: String) = "$userId\n$deviceId\n$curve25519\n$ed25519"
        }
    }

    /** Checks [users] against the shared pin set and keeps in [snap] what that shows. The caller stores it. */
    private fun checkSenders(
        snap: CryptoSnapshot,
        local: LocalMasterIdentity,
        tenantId: String,
        users: List<String>,
        batches: List<KeyQueryBatch>,
    ): CheckedSenders {
        val staged = evaluate(tenantId, users, batches, snap)
        val masterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
        val counter = syncPinsLocked(
            snap = snap,
            local = local,
            masterSeed = masterSeed,
            masterPriv = E2eeId.masterFromSeed(masterSeed),
            sights = staged.newMasterPins.filterKeys { it != userId },
        )
        snap.localIdentity = local.copy(pinsCounter = counter)
        val eval = evaluate(tenantId, users, batches, snap)
        eval.commitTo(snap.trustState)
        val pending = snap.trustState.pendingChanges
        return CheckedSenders(
            tenantId = tenantId,
            state = snap.trustState,
            listed = eval.trustedTargets.filter { it.userId !in pending }
                .mapTo(HashSet()) { CheckedSenders.nameOf(it.userId, it.deviceId, it.curve25519, it.ed25519) },
            lists = eval.signedLists - pending.keys,
        )
    }

    /**
     * Checks the held keys of people whose identity change is settled by now, here or on another device of this
     * user, against the identity accepted. A key that came with that identity's signature, from a device on its list
     * or one that signed out, becomes [InboundRoomSession.vouched] and goes to the key backup; every other one stays
     * as it is. Once a person until the app starts again: whoever the server shows no newest list for has their turn
     * then. A failure is no failure of the caller's, and the next mail tries again.
     */
    private fun recheckHeld() {
        try {
            if (peopleToRecheck(readSnapshotLocked()).isEmpty()) return
            val snap = loadMutableSnapshotLocked()
            val local = snap.localIdentity ?: return
            val users = peopleToRecheck(snap)
            if (users.isEmpty()) return
            val batches = queryWithOwnList(snap, local, users)
            val senders = checkSenders(snap, local, batches.first().tenantId, users, batches)
            val queued = ArrayList<String>()
            val settled = snap.heldDevices.values.filter { it.userId in users && senders.knows(it.userId) }
            for (held in settled) {
                // Whose device it is now doesn't say which identity the key came under: the kept signature does.
                val counts = if (senders.isListed(held.userId, held.keys)) {
                    senders.isSigned(held.userId, held.keys)
                } else {
                    senders.isSignedOut(held.userId, held.keys)
                }
                if (counts) {
                    for (key in held.sessions) for (keys in listOf(snap.inboundSessions, snap.backupCovers)) {
                        val known = keys[key]?.takeIf { it.standing == 0 && held.cameWith(it) } ?: continue
                        val now = known.copy(vouched = true, held = null)
                        keys[key] = now
                        if (now.worthBackup) queued += key
                    }
                }
                snap.heldDevices -= held.id
            }
            snap.backupQueue += queued
            saveSnapshotLocked(snap)
            queued.forEach(keySaves::begin)
            rechecked += users.filter { it !in snap.trustState.pendingChanges }
        } catch (_: Exception) {
            // Nothing was stored: the keys stay held.
        }
    }

    private fun peopleToRecheck(snap: CryptoSnapshot): List<String> =
        if (snap.localIdentity == null) {
            emptyList()
        } else {
            snap.heldDevices.values.map { it.userId }.distinct().filter { it !in snap.trustState.pendingChanges && it !in rechecked }
        }

    /**
     * A message in the room opened with a key whose sender wasn't in the room when it came. The server takes messages
     * only from members, so they sent it as one, and the key may go into the key backup if its sender is known. The
     * message shows in any case; if this fails, the next time it opens tries again.
     */
    private fun sentByMember(key: String, isCover: Boolean) {
        try {
            val snap = loadMutableSnapshotLocked()
            val keys = if (isCover) snap.backupCovers else snap.inboundSessions
            val now = keys[key]?.takeIf { it.outside == true }?.copy(outside = false) ?: return
            keys[key] = now
            val goes = now.worthBackup && !now.fromBackup
            if (goes) snap.backupQueue += key
            saveSnapshotLocked(snap)
            if (goes) keySaves.begin(key)
        } catch (_: Exception) {
            // As said above.
        }
    }

    /** The newest version of a message shown on this device, or null. Never waits for the network. */
    fun shownVersion(roomId: String, senderId: String, messageId: String): MessageVersion? = withStorageLock {
        if (closed.get()) null else storage.shownVersion(MessageVersion.keyOf(roomId, senderId, messageId))
    }

    /**
     * Opens a stored `e2ee_room_v1` message. A version older than one shown before is refused
     * ([MessageVersion.OLDER]). [whole] checks the rest of what the message holds: one it refuses is
     * damaged. Only a version that passes everything takes its ratchet index and counts as shown, both
     * in one step.
     *
     * [refuse] is only for the first envelope kept with an edited message, which is no version to show:
     * it names why the content can't be that envelope, before the ratchet index is recorded.
     */
    fun decryptRoomMessage(
        message: SealedRoomMessage,
        refuse: ((RoomMessageInner) -> String?)? = null,
        whole: (RoomMessageInner) -> Boolean = { true },
    ): DecryptedMessageResult = lock.withLock {
        val snap = readSnapshotLocked()
        val env = try {
            JSONObject(message.body)
        } catch (_: Exception) {
            return DecryptedMessageResult.Failed("This message is damaged.")
        }
        if (env.optString("alg", "") != "megolm.v1") {
            return DecryptedMessageResult.Failed("This message is damaged.")
        }
        val senderKey = env.optString("sender_key", "")
        val envDeviceId = env.optString("device_id", "")
        val sessionId = env.optString("session_id", "")
        val ciphertext = env.optString("ciphertext", "")
        if (senderKey.isEmpty() || envDeviceId.isEmpty() || sessionId.isEmpty() || ciphertext.isEmpty()) {
            return DecryptedMessageResult.Failed("This message is damaged.")
        }

        val key = inboundKey(senderKey, sessionId)
        val primary = snap.inboundSessions[key] ?: return DecryptedMessageResult.WaitingForKey(sessionId)
        if (primary.senderKey != senderKey || primary.senderDevice != envDeviceId || primary.senderUser != message.senderId) {
            return DecryptedMessageResult.Failed("This message did not come from the device it names.")
        }
        if (primary.roomId != message.roomId) {
            return DecryptedMessageResult.Failed("This message was encrypted for another room.")
        }

        val cover = snap.backupCovers[key]?.takeIf {
            it.roomId == primary.roomId && it.senderUser == primary.senderUser && it.senderDevice == primary.senderDevice
        }
        var via = primary
        var decrypted = openMegolm(primary, ciphertext)
        if (decrypted == null && cover != null) {
            decrypted = openMegolm(cover, ciphertext)
            via = cover
        }
        if (decrypted == null) {
            return DecryptedMessageResult.Failed("This message was sent before this device could read the room.")
        }

        val innerObj = try {
            JSONObject(decrypted.plaintext)
        } catch (_: Exception) {
            return DecryptedMessageResult.Failed("This message is damaged.")
        }
        val innerRoomId = innerObj.optString("room_id", "")
        val innerType = innerObj.optString("type", "")
        if (innerRoomId != message.roomId) {
            return DecryptedMessageResult.Failed("This message was encrypted for another room.")
        }
        if (innerType !in ALLOWED_INNER_TYPES || !innerObj.has("body") ||
            (innerObj.has("files") && innerObj.optJSONArray("files") == null)
        ) {
            return DecryptedMessageResult.Failed("This message is damaged.")
        }
        val editTarget = innerObj.optString("message_id", "").takeIf { it.isNotEmpty() }
        if (innerType == "edit" && editTarget != message.id) {
            return DecryptedMessageResult.Failed("This edit belongs to another message.")
        }
        val revision = if (!innerObj.has("revision")) {
            0L
        } else {
            MessageVersion.revisionIn(innerObj.opt("revision")).takeIf { innerType == "edit" }
                ?: return DecryptedMessageResult.Failed("This message is damaged.")
        }
        val inner = RoomMessageInner(
            roomId = innerRoomId,
            type = innerType,
            body = innerObj.optString("body", ""),
            replyToId = innerObj.optString("reply_to_id", "").takeIf { it.isNotEmpty() },
            messageId = editTarget,
            ref = innerObj.optString("ref", "").takeIf { it.isNotEmpty() },
            filesJson = innerObj.optJSONArray("files")?.toString(),
            originalJson = innerObj.opt("original")?.toString(),
            revision = revision,
        )
        refuse?.invoke(inner)?.let { return DecryptedMessageResult.Failed(it) }

        val seenSlot = "$senderKey\n$sessionId\n${decrypted.messageIndex}"
        val version = try {
            MessageVersion.of(revision, ciphertext)
        } catch (_: IllegalArgumentException) {
            return DecryptedMessageResult.Failed("This message is damaged.")
        }
        val versionKey = MessageVersion.keyOf(message.roomId, message.senderId, message.id)
        // A checked sender, or this user's own backup.
        val proven = via.standing >= 2
        fun refusalLocked(): String? {
            if (closed.get()) throw IllegalStateException("CryptoEngine is closed.")
            val owner = storage.seenOwner(seenSlot) ?: snap.seenIndices[seenSlot]
            return when {
                owner != null && owner != message.id -> "This message is a replay of another message."
                refuse == null && !MessageVersion.mayShow(storage.shownVersion(versionKey), version) -> MessageVersion.OLDER
                else -> null
            }
        }
        withStorageLock { refusalLocked() }?.let { return DecryptedMessageResult.Failed(it) }
        // Not under the storage lock: it may open the message's first envelope.
        if (refuse == null && !whole(inner)) return DecryptedMessageResult.Failed("This message is damaged.")
        withStorageLock {
            refusalLocked() ?: run {
                if (refuse != null) {
                    storage.recordShown(seenSlot, message.id)
                } else {
                    val kept = MessageVersion.keptAfter(storage.shownVersion(versionKey), version, proven)
                    storage.recordShown(seenSlot, message.id, versionKey, kept)
                }
                null
            }
        }?.let { return DecryptedMessageResult.Failed(it) }
        if (via.outside == true) sentByMember(key, isCover = via !== primary)

        DecryptedMessageResult.Decrypted(
            inner = inner,
            authenticated = via.verified && !via.fromBackup,
            restoredFromBackup = via.fromBackup,
            version = version,
            proven = proven,
        )
    }

    fun memberLeft(roomId: String) = lock.withLock {
        val snap = loadMutableSnapshotLocked()
        if (snap.outboundSessions.remove(roomId) != null) {
            saveSnapshotLocked(snap)
        }
    }

    /**
     * Seals this participant's `kymessages.call_key.v3` call media key over Olm + X-Wing to a
     * single verified recipient device (spec §7). Returns `null` if the device is not on its
     * user's final signed list, lacks an X-Wing key, or has no claimable Olm key. Throws
     * [NotVerifiedException] unless this device is itself verified in the same query.
     */
    fun sealCallKey(
        targetUserId: String,
        targetDeviceId: String,
        callKey: CallKey,
    ): String? = lock.withLock {
        require(callKey.roomId.isNotEmpty() && callKey.roomId.length <= 128) { "Invalid call key roomId" }
        require(callKey.callId.isNotEmpty() && callKey.callId.length <= 128) { "Invalid call key callId" }
        require(callKey.generation >= 0) { "Invalid call key generation" }
        require(CALL_KEY_REGEX.matches(callKey.key)) { "Invalid call key encoding" }
        require(callKey.gone.size <= MAX_CALL_GONE && callKey.gone.all { it.isNotEmpty() && it.length <= 64 }) {
            "Invalid call key gone list"
        }

        val snap = loadMutableSnapshotLocked()
        val local = snap.localIdentity ?: throw NotVerifiedException()
        val ids = if (targetUserId == userId) listOf(userId) else listOf(targetUserId, userId)
        val batches = queryWithOwnKeysSigned(snap, local, ids)
        val evaluation = evaluateAsSender(snap, local, ids, batches)
        val target = evaluation.trustedTargets.firstOrNull { t ->
            t.userId == targetUserId &&
                t.deviceId == targetDeviceId &&
                t.userId !in snap.trustState.pendingChanges &&
                pinVouchedDevice(snap, t.userId, t.deviceId, t.curve25519, t.ed25519)
        }
        saveSnapshotLocked(snap)

        // No X-Wing key, no call key: a classical-only copy would be exposed to harvest-now-decrypt-later.
        val xwingB64 = target?.xwingKey ?: return null
        openOlmSessions(snap, listOf(target))
        val found = latestOlmSession(snap, target.curve25519) ?: return null
        val (storeKey, olm) = found
        try {
            val xwPub = XWing.parsePublicKey(E2eeId.decodeBase64(xwingB64))
            val ref = E2eeId.CallKeyRef(
                senderUser = userId,
                senderDevice = deviceId,
                senderKey = curve25519,
                recipientUser = target.userId,
                recipientDevice = target.deviceId,
                roomId = callKey.roomId,
                callId = callKey.callId,
                generation = callKey.generation.toString(),
            )
            val sealedKey = E2eeId.encodeBase64(
                E2eeId.sealCallKey(xwPub, ref, callKey.key.toByteArray(Charsets.UTF_8)),
            )
            val payload = JSONObject()
                .put("type", CALL_KEY_TYPE)
                .put("sender_user_id", userId)
                .put("sender_device_id", deviceId)
                .put("sender_ed25519", ed25519)
                .put("recipient_user_id", target.userId)
                .put("recipient_device_id", target.deviceId)
                .put("recipient_ed25519", target.ed25519)
                .put(
                    "content",
                    JSONObject()
                        .put("room_id", callKey.roomId)
                        .put("call_id", callKey.callId)
                        .put("generation", callKey.generation)
                        .put("gone", JSONArray(callKey.gone))
                        .put("sealed_key", sealedKey),
                )
            val enc = olm.encrypt(payload.toString())
            // Persist the Olm ratchet before the signal leaves so a message key is never reused.
            snap.olmSessions[storeKey] = OlmSessionEntry(olm.pickle(pickleKey), clockMs())
            saveSnapshotLocked(snap)
            JSONObject()
                .put("algorithm", "olm.v1")
                .put("sender_key", curve25519)
                .put("sender_device_id", deviceId)
                .put("type", enc.type)
                .put("body", enc.ciphertext)
                .toString()
        } finally {
            olm.close()
        }
    }

    /**
     * Opens a `kymessages.call_key.v3` signal sealed by [sealCallKey] (spec §7).
     * Verifies the sender live against its user's signed device list (no send-time fallback),
     * persists the Olm ratchet before parsing inner fields, refuses `kymessages.call_key.v2`
     * with [IncompatibleCallClientException], and opens the X-Wing-sealed key bound to both ends.
     */
    fun openCallKey(fromUserId: String, sealed: String): CallKey {
        val (preKey, callKey) = lock.withLock {
            val c = try {
                JSONObject(sealed)
            } catch (_: Exception) {
                throw CallKeyException("Malformed call key")
            }
            val alg = c.opt("algorithm") as? String
            val senderKey = c.opt("sender_key") as? String
            val senderDeviceId = c.opt("sender_device_id") as? String
            val rawMsgType = c.opt("type")
            val msgType = if (rawMsgType is Int || rawMsgType is Long) rawMsgType.toInt() else -1
            val body = c.opt("body") as? String
            if (alg != "olm.v1" ||
                senderKey.isNullOrEmpty() || senderKey.length > 64 ||
                senderDeviceId.isNullOrEmpty() || senderDeviceId.length > 64 ||
                (msgType != 0 && msgType != 1) ||
                body.isNullOrEmpty() || body.length > 8192
            ) {
                throw CallKeyException("Malformed call key")
            }

            val snap = loadMutableSnapshotLocked()
            val local = snap.localIdentity ?: throw CallKeyException("This device can't check who sent a call key")
            val ids = listOf(fromUserId)
            val batches = queryWithOwnList(snap, local, ids)
            val tenantId = batches.first().tenantId
            val staged = evaluate(tenantId, ids, batches, snap)
            val contactSights = staged.newMasterPins.filterKeys { it != userId }
            val masterSeed = E2eeId.decodeBase64(local.masterSeedBase64)
            val masterPriv = E2eeId.masterFromSeed(masterSeed)
            val syncedCounter = syncPinsLocked(
                snap = snap,
                local = local,
                masterSeed = masterSeed,
                masterPriv = masterPriv,
                sights = contactSights,
            )
            snap.localIdentity = local.copy(pinsCounter = syncedCounter)
            val evaluation = evaluate(tenantId, ids, batches, snap)
            evaluation.commitTo(snap.trustState)
            val sender = evaluation.trustedTargets.firstOrNull { t ->
                t.userId == fromUserId &&
                    t.deviceId == senderDeviceId &&
                    t.curve25519 == senderKey &&
                    t.userId !in snap.trustState.pendingChanges &&
                    pinVouchedDevice(snap, t.userId, t.deviceId, t.curve25519, t.ed25519)
            }
            if (sender == null) {
                saveSnapshotLocked(snap)
                throw CallKeyException("Call key from an unverified device")
            }

            val (plaintext, usedPreKey) = try {
                olmDecrypt(snap, sender.curve25519, msgType, body)
            } catch (_: Exception) {
                saveSnapshotLocked(snap)
                throw CallKeyException("Call key does not open")
            }
            saveSnapshotLocked(snap)

            val p = try {
                JSONObject(plaintext)
            } catch (_: Exception) {
                throw CallKeyException("Call key addressed elsewhere")
            }
            val pType = p.opt("type") as? String
            if (pType == CALL_KEY_TYPE_V2) {
                throw IncompatibleCallClientException(OLD_CALL_CLIENT)
            }
            val content = p.opt("content") as? JSONObject
            if (pType != CALL_KEY_TYPE ||
                p.opt("sender_user_id") != sender.userId ||
                p.opt("sender_device_id") != sender.deviceId ||
                p.opt("sender_ed25519") != sender.ed25519 ||
                p.opt("recipient_user_id") != userId ||
                p.opt("recipient_device_id") != deviceId ||
                p.opt("recipient_ed25519") != ed25519 ||
                content == null
            ) {
                throw CallKeyException("Call key addressed elsewhere")
            }

            val roomId = content.opt("room_id") as? String
            val callId = content.opt("call_id") as? String
            val rawGen = content.opt("generation")
            val generation = if (rawGen is Int) {
                rawGen
            } else if (rawGen is Long && rawGen in 0L..Int.MAX_VALUE.toLong()) {
                rawGen.toInt()
            } else {
                -1
            }
            val sealedKey = content.opt("sealed_key") as? String
            val goneArr = content.opt("gone") as? JSONArray
            if (roomId.isNullOrEmpty() || roomId.length > 128 ||
                callId.isNullOrEmpty() || callId.length > 128 ||
                generation < 0 ||
                sealedKey.isNullOrEmpty() || sealedKey.length > 8192 ||
                goneArr == null || goneArr.length() > MAX_CALL_GONE
            ) {
                throw CallKeyException("Malformed call key")
            }
            val gone = ArrayList<String>(goneArr.length())
            for (i in 0 until goneArr.length()) {
                val g = goneArr.opt(i) as? String
                if (g.isNullOrEmpty() || g.length > 64) {
                    throw CallKeyException("Malformed call key")
                }
                gone += g
            }

            val ref = E2eeId.CallKeyRef(
                senderUser = sender.userId,
                senderDevice = sender.deviceId,
                senderKey = sender.curve25519,
                recipientUser = userId,
                recipientDevice = deviceId,
                roomId = roomId,
                callId = callId,
                generation = generation.toString(),
            )
            val keyStr = try {
                val xwPriv = XWing.fromSeed(E2eeId.decodeBase64(snap.xwingSeedBase64))
                E2eeId.openCallKey(xwPriv, ref, E2eeId.decodeBase64(sealedKey)).toString(Charsets.UTF_8)
            } catch (_: Exception) {
                throw CallKeyException("Call key does not open")
            }
            if (!CALL_KEY_REGEX.matches(keyStr)) {
                throw CallKeyException("Malformed call key")
            }
            usedPreKey to CallKey(
                roomId = roomId,
                callId = callId,
                generation = generation,
                key = keyStr,
                gone = gone,
            )
        }
        if (preKey) {
            runCatching { publishKeys() }
        }
        return callKey
    }

    fun deleteDeviceAndClear() = lock.withLock {
        server.deleteDevice(deviceId)
        clearSnapshotLocked()
    }

    /** Explicitly wipes local crypto storage without contacting the server. */
    fun clearLocalState() = lock.withLock {
        clearSnapshotLocked()
    }

    private fun queryInBatches(userIds: List<String>): List<KeyQueryBatch> {
        val out = ArrayList<KeyQueryBatch>()
        for (chunk in userIds.chunked(KEY_QUERY_BATCH_SIZE)) {
            out += server.queryKeys(chunk)
        }
        return out
    }

    private fun mustRotate(
        out: OutboundRoomSession,
        session: VodozemacGroupSession,
        memberSet: Set<String>,
        targets: List<TrustedTarget>,
    ): Boolean {
        if (session.messageIndex >= ROTATE_AFTER_MESSAGES || clockMs() - out.createdAtMs >= ROTATE_AFTER_MS) {
            return true
        }
        val current = targets.associate { devKey(it.userId, it.deviceId) to sharedTag(it) }
        return out.shared.any { (k, tag) ->
            val uid = k.substringBefore('\n')
            uid !in memberSet || current[k] != tag
        }
    }

    /** Hands the room key to [targets] this device has an Olm session with ([openOlmSessions]), and returns those. */
    private fun shareRoomKey(
        snap: CryptoSnapshot,
        roomId: String,
        session: VodozemacGroupSession,
        targets: List<TrustedTarget>,
    ): List<TrustedTarget> {
        val sessionKey = session.sessionKey
        val messages = ArrayList<OutboundToDeviceMessage>()
        val sent = ArrayList<TrustedTarget>()
        for (t in targets) {
            // The server answered without a usable key for this device (none left, a bad signature, or
            // one the crypto library refuses): it is skipped, as on the web and in the bot, so it can't
            // block the message for everyone else. It is not in the result: every send tries it again.
            // A failed claim request throws instead, and the send can be repeated.
            val found = latestOlmSession(snap, t.curve25519) ?: continue
            val (storeKey, olm) = found
            try {
                val payload = JSONObject()
                    .put("sender_user_id", userId)
                    .put("sender_device_id", deviceId)
                    .put("sender_ed25519", ed25519)
                    .put("recipient_user_id", t.userId)
                    .put("recipient_device_id", t.deviceId)
                    .put("recipient_ed25519", t.ed25519)
                if (t.xwingKey != null) {
                    val xwPub = XWing.parsePublicKey(E2eeId.decodeBase64(t.xwingKey))
                    val ref = E2eeId.RoomKeyRef(
                        senderUser = userId,
                        senderDevice = deviceId,
                        senderKey = curve25519,
                        recipientUser = t.userId,
                        recipientDevice = t.deviceId,
                        roomId = roomId,
                        sessionId = session.sessionId,
                    )
                    val sealedKey = E2eeId.encodeBase64(
                        E2eeId.sealRoomKey(xwPub, ref, sessionKey.toByteArray(Charsets.UTF_8)),
                    )
                    payload.put("type", ROOM_KEY_TYPE_V2)
                    payload.put(
                        "content",
                        JSONObject()
                            .put("room_id", roomId)
                            .put("session_id", session.sessionId)
                            .put("device_id", deviceId)
                            .put("sealed_session_key", sealedKey),
                    )
                } else {
                    payload.put("type", ROOM_KEY_TYPE)
                    payload.put(
                        "content",
                        JSONObject()
                            .put("room_id", roomId)
                            .put("session_id", session.sessionId)
                            .put("session_key", sessionKey)
                            .put("device_id", deviceId),
                    )
                }
                val enc = olm.encrypt(payload.toString())
                snap.olmSessions[storeKey] = OlmSessionEntry(olm.pickle(pickleKey), clockMs())
                messages += OutboundToDeviceMessage(
                    userId = t.userId,
                    deviceId = t.deviceId,
                    type = ROOM_KEY_TYPE,
                    content = JSONObject()
                        .put("algorithm", "olm.v1")
                        .put("sender_key", curve25519)
                        .put("type", enc.type)
                        .put("body", enc.ciphertext)
                        .toString(),
                )
                sent += t
            } finally {
                olm.close()
            }
        }
        // Persist Olm ratchets before sending so a crash never reuses a message key.
        saveSnapshotLocked(snap)
        for (chunk in messages.chunked(BATCH_SIZE)) {
            server.sendToDevice(deviceId, chunk)
        }
        return sent
    }

    private fun openOlmSessions(snap: CryptoSnapshot, targets: List<TrustedTarget>) {
        val missing = targets.filterNot { hasOlmSession(snap, it.curve25519) }
        if (missing.isEmpty()) return
        val acct = VodozemacAccount.fromPickle(snap.accountPickle, pickleKey)
        try {
            for (chunk in missing.chunked(BATCH_SIZE)) {
                val byDev = chunk.associateBy { devKey(it.userId, it.deviceId) }.toMutableMap()
                val claimed = server.claimKeys(chunk.map { it.userId to it.deviceId })
                for (c in claimed) {
                    val dk = devKey(c.userId, c.deviceId)
                    val target = byDev[dk] ?: continue
                    val ok = Vodozemac.verifyEd25519(
                        target.ed25519,
                        TrustEvaluator.oneTimeKeySignedString(target.userId, target.deviceId, c.keyId, c.key),
                        c.signature,
                    )
                    if (!ok) continue
                    byDev.remove(dk)
                    val s = try {
                        acct.createOutboundSession(target.curve25519, c.key)
                    } catch (_: Exception) {
                        continue
                    }
                    try {
                        snap.olmSessions["olm:${target.curve25519}:${s.sessionId}"] =
                            OlmSessionEntry(s.pickle(pickleKey), clockMs())
                    } finally {
                        s.close()
                    }
                }
            }
            saveSnapshotLocked(snap)
        } finally {
            acct.close()
        }
    }

    private fun hasOlmSession(snap: CryptoSnapshot, curve: String): Boolean =
        snap.olmSessions.keys.any { it.startsWith("olm:$curve:") }

    private fun latestOlmSession(snap: CryptoSnapshot, curve: String): Pair<String, VodozemacSession>? {
        val prefix = "olm:$curve:"
        val best = snap.olmSessions.entries
            .filter { it.key.startsWith(prefix) }
            .maxByOrNull { it.value.usedAtMs }
            ?: return null
        return best.key to VodozemacSession.fromPickle(best.value.pickle, pickleKey)
    }

    private fun olmPrefix(curve: String) = "olm:$curve:"

    private fun olmDecrypt(snap: CryptoSnapshot, curve: String, type: Int, body: String): Pair<String, Boolean> {
        val prefix = olmPrefix(curve)
        for ((k, entry) in snap.olmSessions.entries.filter { it.key.startsWith(prefix) }) {
            val s = VodozemacSession.fromPickle(entry.pickle, pickleKey)
            try {
                val pt = s.decrypt(type, body)
                snap.olmSessions[k] = OlmSessionEntry(s.pickle(pickleKey), clockMs())
                return pt to false
            } catch (_: Exception) {
                // Try next session.
            } finally {
                s.close()
            }
        }
        if (type != 0) throw IllegalStateException("No Olm session for message")
        val acct = VodozemacAccount.fromPickle(snap.accountPickle, pickleKey)
        try {
            val inbound = acct.createInboundSession(curve, body)
            try {
                snap.accountPickle = acct.pickle(pickleKey)
                snap.olmSessions["olm:$curve:${inbound.session.sessionId}"] =
                    OlmSessionEntry(inbound.session.pickle(pickleKey), clockMs())
                return inbound.plaintext to true
            } finally {
                inbound.session.close()
            }
        } finally {
            acct.close()
        }
    }

    /** Queues a key that is new on this device, or reaches further back than before, for the key backup. */
    private fun queueNewKey(snap: CryptoSnapshot, key: String) {
        snap.backupQueue += key
        keySaves.begin(key)
    }

    private fun handleMail(
        snap: CryptoSnapshot,
        m: InboundToDeviceMessage,
        senders: CheckedSenders,
        members: RoomMembers.Run,
    ): Pair<String, Boolean>? {
        if (m.type != ROOM_KEY_TYPE) return null
        val c = JSONObject(m.content)
        if (c.optString("algorithm", "") != "olm.v1") return null
        val senderCurve = c.optString("sender_key", "")
        val msgType = c.optInt("type", -1)
        val body = c.optString("body", "")
        if (senderCurve.isEmpty() || (msgType != 0 && msgType != 1) || body.isEmpty()) return null

        val sk = m.senderKeys
        if (sk.deviceId != m.senderDeviceId || sk.curve25519 != senderCurve) return null
        if (!Vodozemac.verifyEd25519(
                sk.ed25519,
                TrustEvaluator.deviceSelfSignedString(m.senderUserId, sk.deviceId, sk.curve25519, sk.ed25519),
                sk.signature,
            )
        ) {
            return null
        }
        // Whether the sender's identity signed exactly these keys and has the device on its list.
        val verified = senders.isListed(m.senderUserId, sk)
        if (!fitsDevicePin(snap, m.senderUserId, sk.deviceId, sk.curve25519, sk.ed25519, verified)) return null

        val (plaintext, preKey) = olmDecrypt(snap, sk.curve25519, msgType, body)
        val p = JSONObject(plaintext)
        val pType = p.optString("type", "")
        if (pType != ROOM_KEY_TYPE && pType != ROOM_KEY_TYPE_V2) return null
        if (p.optString("sender_user_id") != m.senderUserId ||
            p.optString("sender_device_id") != sk.deviceId ||
            p.optString("sender_ed25519") != sk.ed25519 ||
            p.optString("recipient_user_id") != userId ||
            p.optString("recipient_device_id") != deviceId ||
            p.optString("recipient_ed25519") != ed25519
        ) {
            return null
        }
        val content = p.optJSONObject("content") ?: return null
        val roomId = content.optString("room_id", "")
        val sessionId = content.optString("session_id", "")
        if (roomId.isEmpty() || sessionId.isEmpty() || content.optString("device_id", "") != sk.deviceId) {
            return null
        }

        // A valid device is no reason to take a key for just any room: this user has to be in it. The sender
        // may have left since; then the key opens their messages but stays out of the key backup.
        val inRoom = members.of(roomId)
        if (userId !in inRoom) return null

        val sessionKey = if (pType == ROOM_KEY_TYPE_V2) {
            val sealed = content.optString("sealed_session_key", "")
            if (sealed.isEmpty()) return null
            val xwPriv = XWing.fromSeed(E2eeId.decodeBase64(snap.xwingSeedBase64))
            val ref = E2eeId.RoomKeyRef(
                senderUser = m.senderUserId,
                senderDevice = sk.deviceId,
                senderKey = sk.curve25519,
                recipientUser = userId,
                recipientDevice = deviceId,
                roomId = roomId,
                sessionId = sessionId,
            )
            E2eeId.openRoomKey(xwPriv, ref, E2eeId.decodeBase64(sealed)).toString(Charsets.UTF_8)
        } else {
            // Whoever sees this device's signed X-Wing key wraps for it.
            if (snap.trustState.pqKey(userId, deviceId) == xwingPublicBase64) return null
            val raw = content.optString("session_key", "")
            if (raw.isEmpty()) return null
            raw
        }

        val inbound = VodozemacInboundGroupSession.fromSessionKey(sessionKey)
        try {
            if (inbound.sessionId != sessionId) return null
            // Only now that everything opened, and only for keys the identity signed.
            if (verified) pinVouchedDevice(snap, m.senderUserId, sk.deviceId, sk.curve25519, sk.ed25519)
            val key = inboundKey(sk.curve25519, sessionId)
            val existing = snap.inboundSessions[key]
            val same = existing != null && existing.senderKey == sk.curve25519 &&
                existing.senderUser == m.senderUserId &&
                existing.senderDevice == sk.deviceId &&
                existing.roomId == roomId
            val outside = when {
                m.senderUserId in inRoom -> false
                // A key once taken from somebody in the room stays one, whoever sends it again later.
                same && existing!!.outside != true -> if (existing.fromBackup) false else existing.outside
                else -> true
            }
            val vouched = !verified && senders.isSignedOut(m.senderUserId, sk)
            // A change of the sender's identity waits for the user: what shows whose device it was stays until then.
            val held = if (!verified && !vouched && sk.masterSignature.isNotEmpty() && m.senderUserId in snap.trustState.pendingChanges) {
                HeldDevice(m.senderUserId, sk).takeIf { h ->
                    h.id in snap.heldDevices || snap.heldDevices.values.count { it.userId == h.userId } < MAX_HELD_PER_PERSON
                }
            } else {
                null
            }
            val candidate = InboundRoomSession(
                pickle = inbound.pickle(pickleKey),
                roomId = roomId,
                senderUser = m.senderUserId,
                senderDevice = sk.deviceId,
                senderKey = sk.curve25519,
                firstIndex = inbound.firstKnownIndex,
                verified = verified,
                fromBackup = false,
                outside = outside,
                vouched = vouched,
                held = held?.id,
            )
            if (existing != null && !same) return null

            val placed = placeKey(existing, snap.backupCovers[key], candidate).let {
                val nowInRoom = it == PlacedKey() && existing != null && existing.standing == candidate.standing &&
                    outside == false && (existing.outside == true || (existing.outside == null && existing.worthBackup))
                if (nowInRoom) PlacedKey(primary = existing!!.copy(outside = false)) else it
            }
            placed.primary?.let { snap.inboundSessions[key] = it }
            placed.cover?.let { snap.backupCovers[key] = it }
            if (listOfNotNull(placed.primary, placed.cover).any { it.worthBackup && !it.fromBackup }) queueNewKey(snap, key)
            if (held != null && listOfNotNull(placed.primary, placed.cover).any(held::cameWith)) {
                val sessions = snap.heldDevices[held.id]?.sessions.orEmpty()
                if (sessions.size < MAX_HELD_SESSIONS) snap.heldDevices[held.id] = held.copy(sessions = sessions + key)
                rechecked -= m.senderUserId
            }
            return sessionId to preKey
        } finally {
            inbound.close()
        }
    }

    private fun openBackupEntry(
        backupPriv: XWing.PrivateKey,
        masterSeed: ByteArray,
        entry: BackupEntryPayload,
    ): InboundRoomSession? = try {
        val ref = E2eeId.BackupEntry(entry.roomId, entry.senderKey, entry.sessionId, entry.firstIndex)
        val plain = E2eeId.openBackup(backupPriv, masterSeed, ref, E2eeId.decodeBase64(entry.sealed))
        val obj = JSONObject(plain.toString(Charsets.UTF_8))
        if (obj.optInt("v", 0) != 1 ||
            obj.optString("room_id") != entry.roomId ||
            obj.optString("session_id") != entry.sessionId ||
            obj.optString("sender_key") != entry.senderKey ||
            obj.optLong("first_index", -1L) != entry.firstIndex
        ) {
            null
        } else {
            val senderUser = obj.optString("sender_user", "")
            val senderDevice = obj.optString("sender_device", "")
            val exported = obj.optString("session_key", "")
            if (senderUser.isEmpty() || senderDevice.isEmpty() || exported.isEmpty()) {
                null
            } else {
                val sess = VodozemacInboundGroupSession.importExported(exported)
                try {
                    if (sess.sessionId != entry.sessionId || sess.firstKnownIndex != entry.firstIndex) {
                        null
                    } else {
                        InboundRoomSession(
                            pickle = sess.pickle(pickleKey),
                            roomId = entry.roomId,
                            senderUser = senderUser,
                            senderDevice = senderDevice,
                            senderKey = entry.senderKey,
                            firstIndex = sess.firstKnownIndex,
                            verified = !obj.has("vouched"),
                            fromBackup = true,
                            vouched = obj.has("vouched"),
                        )
                    }
                } finally {
                    sess.close()
                }
            }
        }
    } catch (_: Exception) {
        null
    }

    private fun openMegolm(rec: InboundRoomSession, ciphertext: String): DecryptedMegolm? {
        val sess = VodozemacInboundGroupSession.fromPickle(rec.pickle, pickleKey)
        return try {
            sess.decrypt(ciphertext)
        } catch (_: Exception) {
            null
        } finally {
            sess.close()
        }
    }

    /**
     * Whether these keys may be the device's. Keys its user's identity signed ([vouched]) also fit
     * where an earlier version stored others that nothing vouched for.
     */
    private fun fitsDevicePin(snap: CryptoSnapshot, uid: String, did: String, curve: String, ed: String, vouched: Boolean): Boolean {
        val pin = snap.devicePins[devKey(uid, did)] ?: return true
        return (pin.curve25519 == curve && pin.ed25519 == ed) || (vouched && !pin.vouched)
    }

    /** Stores the keys of a device its user's identity signed; false if it is known with others. */
    private fun pinVouchedDevice(snap: CryptoSnapshot, uid: String, did: String, curve: String, ed: String): Boolean {
        if (!fitsDevicePin(snap, uid, did, curve, ed, vouched = true)) return false
        snap.devicePins[devKey(uid, did)] = DevicePin(curve, ed, vouched = true)
        return true
    }

    companion object {
        const val ROOM_KEY_TYPE = "kymessages.room_key.v1"
        const val ROOM_KEY_TYPE_V2 = "kymessages.room_key.v2"
        const val CALL_KEY_TYPE = "kymessages.call_key.v3"
        const val CALL_KEY_TYPE_V2 = "kymessages.call_key.v2"
        const val OLD_CALL_CLIENT =
            "Someone in this call has an older version of the app, so you cannot hear or see each other. They need to update or reload it."
        internal const val NO_LONGER_VERIFIED =
            "This device is not on your list of verified devices any more, so nothing was changed."
        internal const val NOT_VERIFIED = "This device is not verified, so nothing was changed."
        private const val MAX_CALL_GONE = 64
        private val CALL_KEY_REGEX = Regex("^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]$")
        const val ROTATE_AFTER_MESSAGES = 100L
        const val ROTATE_AFTER_MS = 7L * 24L * 60L * 60L * 1000L
        private const val KEY_QUERY_BATCH_SIZE = 25
        private const val BATCH_SIZE = 100
        private const val MAILBOX_PAGE = 100
        private const val BACKUP_BATCH = 100

        /** How many [HeldDevice]s are kept of one person. A further one's keys only stay on this device. */
        private const val MAX_HELD_PER_PERSON = 32
        private const val MAX_HELD_SESSIONS = 1000

        /** How often one upload starts over because the backup was deleted meanwhile. */
        private const val MAX_BACKUP_GENERATIONS = 3

        /** Each save opens and seals up to all parts of the store again, so pages are stored a few at a time. */
        private const val PAGES_PER_SAVE = 25

        /** Numbers only the server names, and that were never used, leave gaps, but never one this wide. */
        private const val MAX_COUNT_STEP = 1_000_000L

        /** How often in a row the server gets a newer device list or pin set back. */
        private const val PUT_BACK_TRIES = 3
        private const val DAY_MS = 86_400_000L

        /** Over this time all devices spread reading the key backup again after a restore of the server. */
        private const val RESTORE_SPREAD_MS = 5 * 60_000
        private const val IDENTITY_CHECK_MS = 6 * 3_600_000L

        /** The largest number Chat web can count one up from. */
        private const val MAX_COUNT = (1L shl 53) - 2
        private val ALLOWED_INNER_TYPES = setOf("text", "reply", "attachment", "edit")
        private val random = SecureRandom()

        fun formatFingerprint(fpHex: String): String =
            fpHex.uppercase().chunked(4).joinToString(" ")

        private fun isValidFingerprintHex(s: String): Boolean =
            s.length == 64 && s.all { it in '0'..'9' || it in 'a'..'f' }

        private fun parsePinSetJson(bytes: ByteArray): Map<String, ContactPinRecord> {
            val root = try {
                JSONObject(bytes.toString(Charsets.UTF_8))
            } catch (e: Exception) {
                throw IdentityMismatchException("Sealed contact pin set is not valid JSON: ${e.message}")
            }
            val out = LinkedHashMap<String, ContactPinRecord>()
            val keys = root.keys()
            while (keys.hasNext()) {
                val uid = keys.next()
                val raw = root.opt(uid)
                if (raw is JSONObject) {
                    val fp = raw.optString("fingerprint", "")
                    val n = raw.optLong("n", 0L)
                    val accepted = raw.optBoolean("accepted", false)
                    val prev = raw.optString("prev", "").takeIf { it.isNotEmpty() }
                    // KM-2 H3 mark, as Chat web writes it: a boolean and a non-negative count.
                    val verified = raw.opt("verified")
                    val vn = raw.opt("vn")
                    val markOk = (verified == null || verified is Boolean) &&
                        (vn == null || (vn is Number && vn.toDouble() == vn.toLong().toDouble() && vn.toLong() >= 0L))
                    if (isValidFingerprintHex(fp) && n >= 1L && (prev == null || isValidFingerprintHex(prev)) && markOk) {
                        out[uid] = ContactPinRecord(
                            fingerprint = fp,
                            n = n,
                            accepted = accepted,
                            prev = prev,
                            verified = verified == true,
                            vn = (vn as? Number)?.toLong() ?: 0L,
                        )
                    }
                } else if (raw is String && isValidFingerprintHex(raw)) {
                    out[uid] = ContactPinRecord(fingerprint = raw, n = 1L, accepted = false)
                }
            }
            return out
        }

        private fun canonicalPinSetJson(pins: Map<String, ContactPinRecord>): String {
            val sb = StringBuilder()
            sb.append('{')
            val sorted = pins.keys.sorted()
            for ((idx, uid) in sorted.withIndex()) {
                if (idx > 0) sb.append(',')
                val r = pins.getValue(uid)
                sb.append(JSONObject.quote(uid)).append(":{")
                sb.append("\"accepted\":").append(r.accepted)
                sb.append(",\"fingerprint\":").append(JSONObject.quote(r.fingerprint))
                sb.append(",\"n\":").append(r.n)
                if (!r.prev.isNullOrEmpty()) {
                    sb.append(",\"prev\":").append(JSONObject.quote(r.prev))
                }
                if (r.vn > 0L) {
                    sb.append(",\"verified\":").append(r.verified)
                    sb.append(",\"vn\":").append(r.vn)
                }
                sb.append('}')
            }
            sb.append('}')
            return sb.toString()
        }

        private fun hexToBytes(hex: String): ByteArray {
            require(hex.length % 2 == 0) { "Invalid hex length" }
            return ByteArray(hex.length / 2) { i ->
                hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
        }

        private fun devKey(userId: String, deviceId: String): String = "$userId\n$deviceId"
        private fun sharedTag(t: TrustedTarget): String = if (t.xwingKey != null) "${t.curve25519}+pq" else t.curve25519
        private fun inboundKey(senderKey: String, sessionId: String): String = "$senderKey\n$sessionId"

        fun open(
            userId: String,
            server: KeyServerClient,
            storage: CryptoStorage,
            publish: Boolean = true,
            clockMs: () -> Long = { System.currentTimeMillis() },
            storageLock: ReentrantLock = ReentrantLock(),
            beforeAcquireStorageLock: (() -> Unit)? = null,
        ): CryptoEngine {
            beforeAcquireStorageLock?.invoke()
            val (pickleKey, snap) = storageLock.withLock {
                val pk = storage.pickleKey()
                val loaded = storage.load()
                var changed = false
                if (loaded.deviceId.isEmpty() || loaded.accountPickle.isEmpty()) {
                    val idBytes = ByteArray(16).also { random.nextBytes(it) }
                    loaded.deviceId = E2eeId.encodeBase64Url(idBytes)
                    loaded.registered = false
                    loaded.fallbackGenerated = false
                    val fresh = VodozemacAccount.create()
                    try {
                        loaded.accountPickle = fresh.pickle(pk)
                    } finally {
                        fresh.close()
                    }
                    changed = true
                }
                if (loaded.xwingSeedBase64.isEmpty() || loaded.xwingPublicBase64.isEmpty()) {
                    val xw = XWing.generate()
                    loaded.xwingSeedBase64 = E2eeId.encodeBase64(xw.seed)
                    loaded.xwingPublicBase64 = E2eeId.encodeBase64(xw.publicKey.bytes)
                    changed = true
                }
                if (changed) storage.save(loaded)
                pk to loaded
            }

            val acct = VodozemacAccount.fromPickle(snap.accountPickle, pickleKey)
            val (curve, ed) = try {
                acct.curve25519 to acct.ed25519
            } finally {
                acct.close()
            }
            val engine = CryptoEngine(
                userId = userId,
                deviceId = snap.deviceId,
                curve25519 = curve,
                ed25519 = ed,
                xwingPublicBase64 = snap.xwingPublicBase64,
                server = server,
                storage = storage,
                pickleKey = pickleKey,
                clockMs = clockMs,
                initialSnapshot = snap,
                storageLock = storageLock,
                beforeAcquireStorageLock = beforeAcquireStorageLock,
            )
            if (publish) {
                engine.publishKeys()
            }
            return engine
        }
    }
}

package org.kysecurity.messages.storage

import android.content.Context
import androidx.annotation.CheckResult
import org.kysecurity.messages.core.chat.ChatCacheUnreadableException
import org.kysecurity.messages.core.chat.ChatSnapshot
import org.kysecurity.messages.core.chat.ChatStorage
import org.kysecurity.messages.core.session.AtomicFileOps
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.security.MessageDigest

/**
 * Android Keystore AES-256-GCM sealed on-device cache of decrypted room messages, DM peer trust
 * pins (`dm_peers`), and metadata (also backing on-device search). Stored under `filesDir/chat/`,
 * excluded from backups.
 *
 * Durability invariants:
 * - Read errors are never conflated with an absent file: a transient Keystore/I/O error on
 *   `meta.sealed` throws [ChatCacheUnreadableException] without touching the file on disk.
 * - [save], [saveMetadata], and [saveRooms] refuse to write until [load] has succeeded, so a
 *   transient read failure or an uninitialized caller can never overwrite `meta.sealed` or lose
 *   DM peer pins.
 * - A transient read/decrypt error on one `room_<hash>.sealed` file marks only that room
 *   unreadable (`snapshot.unreadableRoomIds`), keeps its file and `message_rooms` entry intact,
 *   and refuses to overwrite that room until [retryUnreadableRoom] succeeds.
 * - Permanent key loss ([SealedStoreErrorClassifier.isPermanentKeyLoss]) atomically renames the
 *   unrecoverable file aside (`*.corrupt.<ts>`) instead of deleting it, and marks
 *   [ChatSnapshot.dmPinsResetByKeyLoss] so DM peers are shown as unverified until confirmed.
 *   The set-aside file is the durable proof of that reset until metadata carrying the flag is saved.
 */
class AndroidChatStorage internal constructor(
    private val rootDir: File,
    origin: String,
    userId: String,
    storageNamespace: String = "",
    private val sealBytes: (ByteArray, ByteArray) -> ByteArray,
    private val openBytes: (ByteArray, ByteArray) -> ByteArray,
    private val isPermanentFailure: (Throwable) -> Boolean = SealedStoreErrorClassifier::isPermanentKeyLoss,
    private val nowMs: () -> Long = { System.currentTimeMillis() },
    private val moveFile: (source: File, destination: File) -> Unit = AtomicFileOps::moveReplacing,
) : ChatStorage {
    constructor(
        context: Context,
        origin: String,
        userId: String,
        storageNamespace: String = "",
    ) : this(
        rootDir = File(context.applicationContext.filesDir, "chat"),
        origin = origin,
        userId = userId,
        storageNamespace = storageNamespace,
        cipher = KeystoreCipher(keyAlias(origin, userId, storageNamespace)),
    )

    private constructor(
        rootDir: File,
        origin: String,
        userId: String,
        storageNamespace: String,
        cipher: KeystoreCipher,
    ) : this(
        rootDir = rootDir,
        origin = origin,
        userId = userId,
        storageNamespace = storageNamespace,
        sealBytes = { plaintext, aad -> cipher.seal(plaintext, aad) },
        openBytes = { sealed, aad -> cipher.open(sealed, aad) },
    )

    private val accountHash = accountHash(origin, userId)
    private val dirName = dirName(origin, userId, storageNamespace)
    private val accountDir = File(rootDir, dirName).apply { mkdirs() }
    private val metaFile = File(accountDir, "meta.sealed")
    private val legacyFile = File(rootDir, "$dirName.chat.sealed")
    private val aadScope = if (storageNamespace.isBlank()) accountHash else "$storageNamespace/$accountHash"
    private val legacyAad = "org.kysecurity.messages/chat-cache/v1/$aadScope".toByteArray(StandardCharsets.UTF_8)
    private val metaAad = "org.kysecurity.messages/chat-meta/v2/$aadScope".toByteArray(StandardCharsets.UTF_8)

    private var loadSucceeded = false
    private var lastMetaDigest: String? = null
    private val lastRoomDigestById = HashMap<String, String>()
    private val unreadableRooms = LinkedHashSet<String>()
    private var needsFullRoomMigration = false

    private sealed interface SealedRead {
        data object Absent : SealedRead
        data class Present(val json: String) : SealedRead
        data class Unreadable(val cause: Throwable, val permanentKeyLoss: Boolean) : SealedRead
    }

    @Synchronized
    override fun load(): ChatSnapshot {
        loadSucceeded = false
        lastMetaDigest = null
        lastRoomDigestById.clear()
        unreadableRooms.clear()
        needsFullRoomMigration = false

        when (
            val metaRead = readSealedResult(metaFile, metaAad) {
                runCatching { ChatSnapshot.fromMetadataJsonString(it) }.isSuccess
            }
        ) {
            is SealedRead.Present -> {
                val (snap, roomIds) = try {
                    ChatSnapshot.fromMetadataJsonString(metaRead.json)
                } catch (e: Exception) {
                    // Metadata JSON is structurally corrupt: set aside instead of deleting and
                    // surface that DM pins were reset. If setting aside fails, stay unreadable.
                    setAsideMetadata(e)
                    loadSucceeded = true
                    return ChatSnapshot().apply { dmPinsResetByKeyLoss = true }
                }
                lastMetaDigest = sha256Hex(metaRead.json)
                var droppedRoom = false
                for (roomId in roomIds) {
                    val file = roomFile(roomId)
                    when (
                        val roomRead = readSealedResult(file, roomAad(roomId)) {
                            runCatching { ChatSnapshot.parseRoomMessages(roomId, it) }.isSuccess
                        }
                    ) {
                        is SealedRead.Present -> {
                            val parsed = runCatching { ChatSnapshot.parseRoomMessages(roomId, roomRead.json) }.getOrNull()
                            if (parsed != null) {
                                snap.messagesByRoom[roomId] = parsed
                                lastRoomDigestById[roomId] = sha256Hex(roomRead.json)
                            } else if (setAsideUnreadable(file) != null) {
                                clearRoomSyncState(snap, roomId)
                                droppedRoom = true
                            } else {
                                unreadableRooms += roomId
                                snap.unreadableRoomIds += roomId
                            }
                        }
                        SealedRead.Absent -> {
                            clearRoomSyncState(snap, roomId)
                            droppedRoom = true
                        }
                        is SealedRead.Unreadable -> {
                            if (roomRead.permanentKeyLoss && setAsideUnreadable(file) != null) {
                                clearRoomSyncState(snap, roomId)
                                droppedRoom = true
                            } else {
                                // Transient read/Keystore error (or failed set-aside) on a single
                                // room: keep its file and its entry in message_rooms, block writes
                                // to it, and keep all other rooms accessible.
                                unreadableRooms += roomId
                                snap.unreadableRoomIds += roomId
                            }
                        }
                    }
                }
                if (droppedRoom) {
                    lastMetaDigest = null
                }
                loadSucceeded = true
                return snap
            }
            is SealedRead.Unreadable -> {
                if (metaRead.permanentKeyLoss) {
                    setAsideMetadata(metaRead.cause)
                    loadSucceeded = true
                    return ChatSnapshot().apply { dmPinsResetByKeyLoss = true }
                }
                throw ChatCacheUnreadableException(
                    "Could not open local messages right now. Unlock your device and try again.",
                    metaRead.cause,
                )
            }
            SealedRead.Absent -> Unit
        }

        // The reset may not have reached a saved metadata file yet: the set-aside file proves it.
        val pinsWereReset = hasSetAsidePins()
        return when (
            val legacyRead = readSealedResult(legacyFile, legacyAad) {
                runCatching { ChatSnapshot.fromJsonString(it) }.isSuccess
            }
        ) {
            is SealedRead.Present -> {
                try {
                    ChatSnapshot.fromJsonString(legacyRead.json).also {
                        if (pinsWereReset) it.dmPinsResetByKeyLoss = true
                        needsFullRoomMigration = true
                        loadSucceeded = true
                    }
                } catch (e: Exception) {
                    if (setAsideUnreadable(legacyFile) == null) {
                        throw ChatCacheUnreadableException(
                            "Could not set aside unreadable local messages right now.",
                            e,
                        )
                    }
                    loadSucceeded = true
                    ChatSnapshot().apply { dmPinsResetByKeyLoss = true }
                }
            }
            is SealedRead.Unreadable -> {
                if (legacyRead.permanentKeyLoss) {
                    if (setAsideUnreadable(legacyFile) == null) {
                        throw ChatCacheUnreadableException(
                            "Could not set aside unreadable local messages right now.",
                            legacyRead.cause,
                        )
                    }
                    loadSucceeded = true
                    ChatSnapshot().apply { dmPinsResetByKeyLoss = true }
                } else {
                    throw ChatCacheUnreadableException(
                        "Could not open local messages right now. Unlock your device and try again.",
                        legacyRead.cause,
                    )
                }
            }
            SealedRead.Absent -> {
                loadSucceeded = true
                ChatSnapshot().apply { dmPinsResetByKeyLoss = pinsWereReset }
            }
        }
    }

    @Synchronized
    override fun retryUnreadableRoom(roomId: String, snapshot: ChatSnapshot): Boolean {
        if (roomId !in unreadableRooms) {
            snapshot.unreadableRoomIds.remove(roomId)
            return true
        }
        val file = roomFile(roomId)
        return when (
            val roomRead = readSealedResult(file, roomAad(roomId)) {
                runCatching { ChatSnapshot.parseRoomMessages(roomId, it) }.isSuccess
            }
        ) {
            is SealedRead.Present -> {
                val parsed = runCatching { ChatSnapshot.parseRoomMessages(roomId, roomRead.json) }.getOrNull()
                if (parsed != null) {
                    snapshot.messagesByRoom[roomId] = parsed
                    lastRoomDigestById[roomId] = sha256Hex(roomRead.json)
                } else {
                    if (setAsideUnreadable(file) == null) {
                        return false
                    }
                    clearRoomSyncState(snapshot, roomId)
                    lastMetaDigest = null
                }
                unreadableRooms.remove(roomId)
                snapshot.unreadableRoomIds.remove(roomId)
                true
            }
            SealedRead.Absent -> {
                unreadableRooms.remove(roomId)
                snapshot.unreadableRoomIds.remove(roomId)
                clearRoomSyncState(snapshot, roomId)
                lastMetaDigest = null
                true
            }
            is SealedRead.Unreadable -> {
                if (roomRead.permanentKeyLoss && setAsideUnreadable(file) != null) {
                    unreadableRooms.remove(roomId)
                    snapshot.unreadableRoomIds.remove(roomId)
                    clearRoomSyncState(snapshot, roomId)
                    lastMetaDigest = null
                    true
                } else {
                    false
                }
            }
        }
    }

    @Synchronized
    override fun save(snapshot: ChatSnapshot) {
        saveInternal(snapshot, dirtyRoomIds = null)
    }

    @Synchronized
    override fun saveMetadata(snapshot: ChatSnapshot) {
        saveInternal(snapshot, dirtyRoomIds = emptySet())
    }

    @Synchronized
    override fun saveRooms(snapshot: ChatSnapshot, dirtyRoomIds: Set<String>) {
        saveInternal(snapshot, dirtyRoomIds = dirtyRoomIds)
    }

    private fun saveInternal(snapshot: ChatSnapshot, dirtyRoomIds: Set<String>?) {
        if (!loadSucceeded) {
            throw ChatCacheUnreadableException(
                "Refusing to save chat cache before a successful load.",
            )
        }
        if (!accountDir.exists()) accountDir.mkdirs()

        val effectiveDirtyRooms: Set<String>? = if (needsFullRoomMigration) null else dirtyRoomIds
        val roomsToCheck: Collection<String> = effectiveDirtyRooms ?: snapshot.messagesByRoom.keys
        for (roomId in roomsToCheck) {
            // Never overwrite or delete a room file that could not be read due to a transient error.
            if (roomId in unreadableRooms) continue
            if (roomId !in snapshot.messagesByRoom) {
                deleteFile(roomFile(roomId))
                lastRoomDigestById.remove(roomId)
                continue
            }
            val roomJson = snapshot.roomMessagesToJsonString(roomId)
            val digest = sha256Hex(roomJson)
            if (lastRoomDigestById[roomId] != digest) {
                writeSealed(roomFile(roomId), roomAad(roomId), roomJson)
                lastRoomDigestById[roomId] = digest
            }
        }
        val currentRoomIds = snapshot.messagesByRoom.keys
        val removedRoomIds = lastRoomDigestById.keys.filter { it !in currentRoomIds && it !in unreadableRooms }
        for (roomId in removedRoomIds) {
            deleteFile(roomFile(roomId))
            lastRoomDigestById.remove(roomId)
        }

        // Preserve any transiently unreadable rooms in snapshot.unreadableRoomIds so meta.sealed
        // keeps their entry in message_rooms.
        if (unreadableRooms.isNotEmpty()) {
            snapshot.unreadableRoomIds.addAll(unreadableRooms)
        }

        // Write metadata only when rooms, cursors, pins, or room-file membership changed.
        val metaJson = snapshot.metadataToJsonString()
        val metaDigest = sha256Hex(metaJson)
        if (lastMetaDigest != metaDigest) {
            writeSealed(metaFile, metaAad, metaJson)
            lastMetaDigest = metaDigest
        }
        if (effectiveDirtyRooms == null) {
            needsFullRoomMigration = false
        }
        if (!needsFullRoomMigration && legacyFile.exists()) {
            deleteFile(legacyFile)
        }
    }

    @Synchronized
    override fun clear() {
        loadSucceeded = false
        lastMetaDigest = null
        lastRoomDigestById.clear()
        unreadableRooms.clear()
        needsFullRoomMigration = false
        accountDir.listFiles()?.forEach { deleteFile(it) }
        rootDir.listFiles { f -> f.name.startsWith(legacyFile.name) }?.forEach { deleteFile(it) }
    }

    private fun clearRoomSyncState(snap: ChatSnapshot, roomId: String) {
        snap.messagesByRoom.remove(roomId)
        snap.hasMoreByRoom.remove(roomId)
        snap.syncedSeqByRoom.remove(roomId)
        snap.oldestSyncedSeqByRoom.remove(roomId)
    }

    private fun roomFile(roomId: String): File = File(accountDir, "room_${sha256Hex(roomId)}.sealed")

    private fun roomAad(roomId: String): ByteArray =
        "org.kysecurity.messages/chat-room/v2/$aadScope/$roomId".toByteArray(StandardCharsets.UTF_8)

    /**
     * Reads an authenticated sealed file, recovering any legacy `AtomicFile` `.bak` safely.
     *
     * Order rationale: `androidx.core:core` (>= 1.5, shipped on all KyMessages releases) writes to
     * `<name>.new` and atomically renames `<name>.new` -> `<name>`, never creating `.bak` (it only
     * migrates a pre-1.5 `.bak`). Trying `<name>` first ensures a newer, authenticated base file
     * is never rolled back to an older `.bak`, while a missing or damaged/cut-off base file falls
     * back to a valid `.bak` and promotes it atomically. A base file that can't be read right now is
     * neither: it stays, with its `.bak`, and the read is reported as unreadable.
     */
    private fun readSealedResult(
        file: File,
        aad: ByteArray,
        validate: (String) -> Boolean = { true },
    ): SealedRead {
        val backupFile = File("${file.path}.bak")
        val primary = readSingleSealedFile(file, aad)
        if (primary is SealedRead.Present && validate(primary.json)) {
            if (backupFile.exists()) deleteFile(backupFile)
            return primary
        }
        if (primary is SealedRead.Unreadable && !primary.permanentKeyLoss) return primary
        if (backupFile.exists()) {
            val backup = readSingleSealedFile(backupFile, aad)
            if (backup is SealedRead.Present && validate(backup.json)) {
                val promoted = runCatching {
                    moveFile(backupFile, file)
                    file.exists()
                }.getOrDefault(false)
                if (!promoted) {
                    return SealedRead.Unreadable(
                        IOException("Could not recover legacy backup ${backupFile.name}."),
                        permanentKeyLoss = false,
                    )
                }
                return backup
            }
            if (primary is SealedRead.Absent) {
                if (backup is SealedRead.Unreadable && backup.permanentKeyLoss) {
                    // Promote backupFile to file so callers' setAsideUnreadable(file) operates on it.
                    if (runCatching { moveFile(backupFile, file); file.exists() }.getOrDefault(false)) {
                        return backup
                    }
                    return SealedRead.Unreadable(backup.cause, permanentKeyLoss = false)
                }
                return backup
            }
        }
        return primary
    }

    private fun readSingleSealedFile(file: File, aad: ByteArray): SealedRead {
        if (!file.exists()) return SealedRead.Absent
        val sealed = try {
            Files.readAllBytes(file.toPath())
        } catch (_: FileNotFoundException) {
            return SealedRead.Absent
        } catch (_: NoSuchFileException) {
            return SealedRead.Absent
        } catch (t: Throwable) {
            return SealedRead.Unreadable(t, permanentKeyLoss = false)
        }
        return try {
            val raw = openBytes(sealed, aad)
            val json = try {
                String(raw, StandardCharsets.UTF_8)
            } finally {
                raw.fill(0)
            }
            SealedRead.Present(json)
        } catch (t: Throwable) {
            SealedRead.Unreadable(t, permanentKeyLoss = isPermanentFailure(t))
        }
    }

    private fun writeSealed(file: File, aad: ByteArray, json: String) {
        val plaintext = json.toByteArray(StandardCharsets.UTF_8)
        try {
            val sealed = sealBytes(plaintext, aad)
            if (!AtomicFileOps.writeAtomically(file, sealed, moveFile = moveFile)) {
                throw IOException("Failed to atomically replace ${file.name}")
            }
        } finally {
            plaintext.fill(0)
        }
    }

    private fun setAsideUnreadable(file: File): File? =
        AtomicFileOps.setAsideUnreadable(file, nowMs(), moveFile = moveFile)

    /**
     * Sets the metadata, and with it the DM pins, aside. An older legacy file goes first: if the app
     * ends in between, its older pins must not be what the next [load] finds.
     */
    private fun setAsideMetadata(cause: Throwable) {
        val done = (!legacyFile.exists() || setAsideUnreadable(legacyFile) != null) &&
            setAsideUnreadable(metaFile) != null
        if (!done) {
            throw ChatCacheUnreadableException("Could not set aside unreadable local messages right now.", cause)
        }
    }

    /** True once this account's pins were set aside. The files go only with the account ([clear], [wipeVerified]). */
    private fun hasSetAsidePins(): Boolean {
        fun has(dir: File, name: String): Boolean {
            if (!dir.exists()) return false
            val names = dir.list() ?: throw ChatCacheUnreadableException("Could not open local messages right now.")
            return names.any { it.startsWith("$name.corrupt.") }
        }
        return has(accountDir, metaFile.name) || has(rootDir, legacyFile.name)
    }

    private fun deleteFile(file: File) {
        if (file.exists()) {
            file.delete()
            AtomicFileOps.syncParentDir(file)
        }
    }

    private fun sha256Hex(value: String): String = MessageDigest.getInstance("SHA-256")
        .digest(value.toByteArray(StandardCharsets.UTF_8))
        .joinToString("") { "%02x".format(it) }

    companion object {
        fun accountHash(origin: String, userId: String): String = MessageDigest.getInstance("SHA-256")
            .digest("$origin\n$userId".toByteArray(StandardCharsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

        fun dirName(origin: String, userId: String, storageNamespace: String = ""): String {
            val ns = storageNamespace.trim()
            val hash = accountHash(origin, userId)
            return if (ns.isEmpty()) hash else "${ns}_$hash"
        }

        fun keyAlias(origin: String, userId: String, storageNamespace: String = ""): String {
            val ns = storageNamespace.trim()
            val hash = accountHash(origin, userId)
            return if (ns.isEmpty()) {
                "org.kysecurity.messages.chat.v1.$hash"
            } else {
                "org.kysecurity.messages.chat.$ns.v1.$hash"
            }
        }

        fun hasStoredData(
            filesDir: File,
            origin: String,
            userId: String,
            storageNamespace: String = "",
        ): Boolean {
            val name = dirName(origin, userId, storageNamespace)
            val root = File(filesDir, "chat")
            return File(File(root, name), "meta.sealed").exists() ||
                File(root, "$name.chat.sealed").exists()
        }

        @CheckResult
        internal fun wipeVerifiedAt(
            filesDir: File,
            origin: String,
            userId: String,
            storageNamespace: String = "",
            deleteKeyAlias: (String) -> Unit,
            hasKeyAlias: (String) -> Boolean,
        ): Boolean {
            val name = dirName(origin, userId, storageNamespace)
            val root = File(filesDir, "chat")
            val accountDir = File(root, name)
            var ok = true
            if (accountDir.exists()) {
                val deleted = runCatching { accountDir.deleteRecursively() }.getOrDefault(false)
                if (!deleted || accountDir.exists()) ok = false
            }
            // The legacy cache with its `.new`, `.bak` and set-aside `.corrupt.<ts>` files.
            val legacyFiles = root.listFiles { f -> f.name.startsWith("$name.chat.sealed") }
            if (legacyFiles == null && root.exists()) ok = false
            for (f in legacyFiles.orEmpty()) {
                if (f.exists()) {
                    val deleted = runCatching { f.delete() }.getOrDefault(false)
                    if (!deleted || f.exists()) ok = false
                }
            }
            val alias = keyAlias(origin, userId, storageNamespace)
            val aliasDeleted = runCatching { deleteKeyAlias(alias) }.isSuccess
            val aliasStillPresent = runCatching { hasKeyAlias(alias) }.getOrDefault(true)
            if (!aliasDeleted || aliasStillPresent) ok = false
            return ok
        }

        internal fun wipeAt(
            filesDir: File,
            origin: String,
            userId: String,
            deleteKeyAlias: (String) -> Unit,
        ) {
            check(
                wipeVerifiedAt(
                    filesDir = filesDir,
                    origin = origin,
                    userId = userId,
                    storageNamespace = "",
                    deleteKeyAlias = deleteKeyAlias,
                    hasKeyAlias = { false },
                ),
            ) { "Failed to verify chat storage wipe." }
        }

        @CheckResult
        fun wipeVerified(
            context: Context,
            origin: String,
            userId: String,
            storageNamespace: String = "",
        ): Boolean = wipeVerifiedAt(
            filesDir = context.applicationContext.filesDir,
            origin = origin,
            userId = userId,
            storageNamespace = storageNamespace,
            deleteKeyAlias = { alias -> KeystoreCipher(alias).deleteKey() },
            hasKeyAlias = { alias -> KeystoreCipher(alias).hasKey() },
        )

        fun wipe(context: Context, origin: String, userId: String, storageNamespace: String = "") {
            check(wipeVerified(context, origin, userId, storageNamespace)) {
                "Failed to verify chat storage wipe."
            }
        }
    }
}

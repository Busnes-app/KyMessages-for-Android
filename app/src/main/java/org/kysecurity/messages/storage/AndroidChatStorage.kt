package org.kysecurity.messages.storage

import android.content.Context
import androidx.core.util.AtomicFile
import org.kysecurity.messages.core.chat.ChatSnapshot
import org.kysecurity.messages.core.chat.ChatStorage
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Android Keystore AES-256-GCM sealed on-device cache of decrypted room messages and metadata
 * (also backing on-device search). Stored under `filesDir/chat/`, excluded from backups.
 *
 * Splits room metadata (`meta.sealed`) from per-room message files (`room_<hash>.sealed`) and
 * tracks the last-written digest per file so metadata-only updates (bootstrap, read receipts) never
 * re-encrypt or rewrite unrelated message history.
 */
class AndroidChatStorage(
    context: Context,
    origin: String,
    userId: String,
    storageNamespace: String = "",
) : ChatStorage {
    private val rootDir = File(context.applicationContext.filesDir, "chat").apply { mkdirs() }
    private val accountHash = accountHash(origin, userId)
    private val dirName = dirName(origin, userId, storageNamespace)
    private val accountDir = File(rootDir, dirName).apply { mkdirs() }
    private val metaFile = File(accountDir, "meta.sealed")
    private val legacyFile = File(rootDir, "$dirName.chat.sealed")
    private val cipher = KeystoreCipher(keyAlias(origin, userId, storageNamespace))
    private val aadScope = if (storageNamespace.isBlank()) accountHash else "$storageNamespace/$accountHash"
    private val legacyAad = "org.kysecurity.messages/chat-cache/v1/$aadScope".toByteArray(StandardCharsets.UTF_8)
    private val metaAad = "org.kysecurity.messages/chat-meta/v2/$aadScope".toByteArray(StandardCharsets.UTF_8)

    private var lastMetaDigest: String? = null
    private val lastRoomDigestById = HashMap<String, String>()
    private var needsFullRoomMigration = false

    @Synchronized
    override fun load(): ChatSnapshot {
        lastMetaDigest = null
        lastRoomDigestById.clear()
        needsFullRoomMigration = false
        val metaRaw = readSealed(metaFile, metaAad)
        if (metaRaw != null) {
            return try {
                val (snap, roomIds) = ChatSnapshot.fromMetadataJsonString(metaRaw)
                lastMetaDigest = sha256Hex(metaRaw)
                var droppedRoom = false
                for (roomId in roomIds) {
                    val roomRaw = readSealed(roomFile(roomId), roomAad(roomId))
                    val parsed = if (roomRaw != null) {
                        runCatching { ChatSnapshot.parseRoomMessages(roomId, roomRaw) }.getOrNull()
                    } else {
                        null
                    }
                    if (parsed != null && roomRaw != null) {
                        snap.messagesByRoom[roomId] = parsed
                        lastRoomDigestById[roomId] = sha256Hex(roomRaw)
                    } else {
                        // Clear sync and pagination cursors for any room whose message file could
                        // not be loaded so normal sync rebuilds its missing history.
                        snap.messagesByRoom.remove(roomId)
                        snap.hasMoreByRoom.remove(roomId)
                        snap.syncedSeqByRoom.remove(roomId)
                        snap.oldestSyncedSeqByRoom.remove(roomId)
                        droppedRoom = true
                    }
                }
                if (droppedRoom) {
                    lastMetaDigest = null
                }
                snap
            } catch (_: Exception) {
                ChatSnapshot()
            }
        }
        val legacyRaw = readSealed(legacyFile, legacyAad) ?: return ChatSnapshot()
        return try {
            ChatSnapshot.fromJsonString(legacyRaw).also {
                needsFullRoomMigration = true
            }
        } catch (_: Exception) {
            ChatSnapshot()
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
        if (!accountDir.exists()) accountDir.mkdirs()

        val effectiveDirtyRooms: Set<String>? = if (needsFullRoomMigration) null else dirtyRoomIds
        val roomsToCheck: Collection<String> = effectiveDirtyRooms ?: snapshot.messagesByRoom.keys
        for (roomId in roomsToCheck) {
            if (roomId !in snapshot.messagesByRoom) {
                AtomicFile(roomFile(roomId)).delete()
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
        val removedRoomIds = lastRoomDigestById.keys.filter { it !in currentRoomIds }
        for (roomId in removedRoomIds) {
            AtomicFile(roomFile(roomId)).delete()
            lastRoomDigestById.remove(roomId)
        }

        // Write metadata only when rooms, cursors, or room-file membership changed.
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
            AtomicFile(legacyFile).delete()
        }
    }

    @Synchronized
    override fun clear() {
        lastMetaDigest = null
        lastRoomDigestById.clear()
        needsFullRoomMigration = false
        accountDir.listFiles()?.forEach { AtomicFile(it).delete() }
        AtomicFile(legacyFile).delete()
    }

    private fun roomFile(roomId: String): File = File(accountDir, "room_${sha256Hex(roomId)}.sealed")

    private fun roomAad(roomId: String): ByteArray =
        "org.kysecurity.messages/chat-room/v2/$aadScope/$roomId".toByteArray(StandardCharsets.UTF_8)

    private fun readSealed(file: File, aad: ByteArray): String? {
        val sealed = try {
            AtomicFile(file).readFully()
        } catch (_: FileNotFoundException) {
            return null
        }
        return try {
            val raw = cipher.open(sealed, aad)
            try {
                String(raw, StandardCharsets.UTF_8)
            } finally {
                raw.fill(0)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun writeSealed(file: File, aad: ByteArray, json: String) {
        val plaintext = json.toByteArray(StandardCharsets.UTF_8)
        try {
            val sealed = cipher.seal(plaintext, aad)
            val atomic = AtomicFile(file)
            val fos = atomic.startWrite()
            try {
                fos.write(sealed)
                fos.flush()
                fos.fd.sync()
                atomic.finishWrite(fos)
            } catch (e: IOException) {
                atomic.failWrite(fos)
                throw e
            } catch (e: RuntimeException) {
                atomic.failWrite(fos)
                throw e
            }
        } finally {
            plaintext.fill(0)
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
            val legacyFiles = listOf(
                "$name.chat.sealed",
                "$name.chat.sealed.new",
                "$name.chat.sealed.bak",
            ).map { File(root, it) }
            for (f in legacyFiles) {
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
            wipeVerifiedAt(
                filesDir = filesDir,
                origin = origin,
                userId = userId,
                storageNamespace = "",
                deleteKeyAlias = deleteKeyAlias,
                hasKeyAlias = { false },
            )
        }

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
            wipeVerified(context, origin, userId, storageNamespace)
        }
    }
}

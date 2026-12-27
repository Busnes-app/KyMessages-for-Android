package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.Base64

/**
 * Append-only AEAD-sealed journal storing `(seenSlot -> messageId)` replay-protection records,
 * one Base64-encoded ciphertext per `\n`-terminated ASCII line. A record may also carry the newest
 * [MessageVersion] shown of a message, so that the index and the version are stored in one step.
 *
 * On first open, any incomplete or corrupted **trailing** record left by an interrupted write
 * is truncated back to the last valid record boundary and synced to disk before appending so
 * subsequent appends never concatenate onto a partial fragment. Corruption in any non-trailing
 * record fails closed with [IOException].
 */
class SealedReplayJournal(
    private val file: File,
    private val seal: (ByteArray) -> ByteArray,
    private val open: (ByteArray) -> ByteArray,
    private val appendBytes: (File, ByteArray) -> Unit = { target, data ->
        FileOutputStream(target, true).use { fos ->
            fos.write(data)
            fos.flush()
            fos.fd.sync()
        }
    },
) {
    private class Loaded {
        val owners = LinkedHashMap<String, String>()
        val versions = HashMap<String, MessageVersion>()

        fun add(r: Record) {
            owners.putIfAbsent(r.slot, r.messageId)
            if (r.key != null && r.version != null && MessageVersion.mayShow(versions[r.key], r.version)) {
                versions[r.key] = r.version
            }
        }
    }

    private class Record(val slot: String, val messageId: String, val key: String?, val version: MessageVersion?)

    private var cache: Loaded? = null

    @Synchronized
    fun ownerOf(slot: String): String? = ensureLoadedLocked().owners[slot]

    /** The newest version recorded under [key] ([MessageVersion.keyOf]). */
    @Synchronized
    fun versionOf(key: String): MessageVersion? = ensureLoadedLocked().versions[key]

    @Synchronized
    fun record(slot: String, messageId: String, key: String? = null, version: MessageVersion? = null) {
        val loaded = ensureLoadedLocked()
        val newVersion = version?.takeIf { key != null && it != loaded.versions[key] && MessageVersion.mayShow(loaded.versions[key], it) }
        if (slot in loaded.owners && newVersion == null) return
        val linePlain = JSONObject()
            .put("s", slot)
            .put("m", messageId)
            .apply { if (newVersion != null) put("k", key).put("n", newVersion.revision).put("h", newVersion.hash) }
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        val encodedBytes = try {
            (Base64.getEncoder().encodeToString(seal(linePlain)) + "\n").toByteArray(StandardCharsets.US_ASCII)
        } finally {
            linePlain.fill(0)
        }
        val preAppendLength = if (file.exists()) file.length() else 0L
        try {
            appendBytes(file, encodedBytes)
        } catch (e: IOException) {
            cache = null
            runCatching {
                if (file.exists() && file.length() > preAppendLength) {
                    RandomAccessFile(file, "rw").use { raf ->
                        raf.setLength(preAppendLength)
                        raf.fd.sync()
                    }
                }
            }
            throw e
        } catch (e: RuntimeException) {
            cache = null
            runCatching {
                if (file.exists() && file.length() > preAppendLength) {
                    RandomAccessFile(file, "rw").use { raf ->
                        raf.setLength(preAppendLength)
                        raf.fd.sync()
                    }
                }
            }
            throw e
        }
        loaded.add(Record(slot, messageId, key, newVersion))
    }

    @Synchronized
    fun clear() {
        cache = null
        if (file.exists()) file.delete()
    }

    private fun ensureLoadedLocked(): Loaded {
        cache?.let { return it }
        val loaded = Loaded()
        if (file.exists()) {
            val bytes = file.readBytes()
            var offset = 0
            var validEndOffset = 0L
            var needsTruncate = false
            while (offset < bytes.size) {
                val nl = findNewline(bytes, offset)
                if (nl == -1) {
                    // Unterminated trailing fragment from an interrupted append.
                    needsTruncate = true
                    break
                }
                val isLastRecord = (nl + 1 == bytes.size)
                val line = String(bytes, offset, nl - offset, StandardCharsets.US_ASCII)
                val parsed = parseRecordOrNull(line)
                if (parsed == null) {
                    if (isLastRecord) {
                        needsTruncate = true
                        break
                    }
                    throw IOException("Corrupt replay-index journal record at byte offset $offset")
                }
                loaded.add(parsed)
                validEndOffset = (nl + 1).toLong()
                offset = nl + 1
            }
            if (needsTruncate) {
                RandomAccessFile(file, "rw").use { raf ->
                    raf.setLength(validEndOffset)
                    raf.fd.sync()
                }
            }
        }
        cache = loaded
        return loaded
    }

    private fun parseRecordOrNull(line: String): Record? {
        if (line.isBlank()) return null
        return try {
            val sealed = Base64.getDecoder().decode(line)
            val plain = open(sealed)
            try {
                val obj = JSONObject(String(plain, StandardCharsets.UTF_8))
                val s = obj.optString("s", "")
                val m = obj.optString("m", "")
                if (s.isEmpty() || m.isEmpty()) return null
                if (!obj.has("k")) return Record(s, m, null, null)
                val revision = MessageVersion.revisionIn(obj.opt("n")) ?: return null
                Record(s, m, obj.getString("k"), MessageVersion(revision, obj.getString("h")))
            } finally {
                plain.fill(0)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun findNewline(bytes: ByteArray, start: Int): Int {
        for (i in start until bytes.size) {
            if (bytes[i] == NEWLINE) return i
        }
        return -1
    }

    private companion object {
        const val NEWLINE: Byte = '\n'.code.toByte()
    }
}

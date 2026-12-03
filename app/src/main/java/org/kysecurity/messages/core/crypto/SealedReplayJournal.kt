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
 * one Base64-encoded ciphertext per `\n`-terminated ASCII line.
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
    private var cache: MutableMap<String, String>? = null

    @Synchronized
    fun ownerOf(slot: String): String? = ensureLoadedLocked()[slot]

    @Synchronized
    fun record(slot: String, messageId: String) {
        val map = ensureLoadedLocked()
        if (slot in map) return
        val linePlain = JSONObject()
            .put("s", slot)
            .put("m", messageId)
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
        map[slot] = messageId
    }

    @Synchronized
    fun clear() {
        cache = null
        if (file.exists()) file.delete()
    }

    private fun ensureLoadedLocked(): MutableMap<String, String> {
        cache?.let { return it }
        val map = LinkedHashMap<String, String>()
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
                val (slot, msgId) = parsed
                if (slot !in map) {
                    map[slot] = msgId
                }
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
        cache = map
        return map
    }

    private fun parseRecordOrNull(line: String): Pair<String, String>? {
        if (line.isBlank()) return null
        return try {
            val sealed = Base64.getDecoder().decode(line)
            val plain = open(sealed)
            try {
                val obj = JSONObject(String(plain, StandardCharsets.UTF_8))
                val s = obj.optString("s", "")
                val m = obj.optString("m", "")
                if (s.isNotEmpty() && m.isNotEmpty()) s to m else null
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

package org.kysecurity.messages.core.crypto

import org.json.JSONObject
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

enum class AttachmentBlobKind(val wireName: String) {
    FILE("file"),
    THUMB("thumb"),
}

data class SealedBlobDescriptor(
    val attachmentId: String,
    val keyBase64: String,
    val noncePrefixBase64: String,
    val chunkSize: Int,
    val sha256Hex: String,
    val ciphertextSize: Int,
    val plaintextSize: Int,
) {
    fun toJson(): JSONObject = JSONObject()
        .put("attachment_id", attachmentId)
        .put("v", 1)
        .put("alg", AttachmentCipher.ALG)
        .put("key", keyBase64)
        .put("nonce_prefix", noncePrefixBase64)
        .put("chunk_size", chunkSize)
        .put("sha256", sha256Hex)
        .put("ciphertext_size", ciphertextSize)
        .put("size", plaintextSize)
}

data class FileAttachmentDescriptor(
    val blob: SealedBlobDescriptor,
    val name: String,
    val mimeType: String,
    val width: Int? = null,
    val height: Int? = null,
    /** The upload that holds the web's small preview of this file. The app doesn't show it. */
    val thumbAttachmentId: String? = null,
) {
    fun toJson(): JSONObject = blob.toJson()
        .put("name", AttachmentCipher.cleanName(name))
        .put("mime_type", AttachmentCipher.cleanMime(mimeType))
        .apply {
            width?.let { put("width", it) }
            height?.let { put("height", it) }
        }
}

/**
 * Client-side attachment encryption matching `KyMessages-Native/web/src/crypto/attachments.ts`
 * (`A256GCM-STREAM`, version 1):
 * - Random 32-byte AES-256 key and 7-byte nonce prefix per blob.
 * - Chunked AES-256-GCM with `nonce = prefix(7) || u32be(index) || final(0|1)` and
 *   `aad = "kymessages.attachment.v1\0" || kind || u32be(index) || final(0|1)`.
 * - Full-ciphertext SHA-256 verified before any chunk is decrypted.
 */
object AttachmentCipher {
    const val ALG = "A256GCM-STREAM"
    const val DEFAULT_CHUNK_SIZE = 64 * 1024
    const val MIN_CHUNK_SIZE = 4 * 1024
    const val MAX_CHUNK_SIZE = 4 * 1024 * 1024
    const val MAX_CIPHERTEXT_BYTES = 100 * 1024 * 1024
    const val MAX_THUMB_CIPHERTEXT_BYTES = 1 * 1024 * 1024
    private const val TAG_BYTES = 16
    private val LABEL = "kymessages.attachment.v1".toByteArray(Charsets.UTF_8)
    private val MIME_REGEX = Regex("^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$")
    private val ID_REGEX = Regex("^[A-Za-z0-9_-]{1,128}$")
    private val THUMB_MIMES = setOf("image/jpeg", "image/png", "image/webp")
    private const val THUMB_MAX_PX = 400
    private val SHA256_REGEX = Regex("^[0-9a-f]{64}$")
    private val random = SecureRandom()

    fun chunkCount(plaintextSize: Int, chunkSize: Int): Int {
        require(plaintextSize >= 0) { "Negative plaintext size" }
        require(chunkSize in MIN_CHUNK_SIZE..MAX_CHUNK_SIZE) { "Invalid chunk size" }
        return if (plaintextSize == 0) 1 else ((plaintextSize - 1) / chunkSize) + 1
    }

    fun ciphertextSize(plaintextSize: Int, chunkSize: Int = DEFAULT_CHUNK_SIZE): Int =
        plaintextSize + TAG_BYTES * chunkCount(plaintextSize, chunkSize)

    /**
     * Maximum plaintext byte length whose chunked `A256GCM-STREAM` ciphertext fits within
     * [MAX_CIPHERTEXT_BYTES] (for files) or [MAX_THUMB_CIPHERTEXT_BYTES] (for thumbnails).
     */
    fun maxPlaintextBytes(
        kind: AttachmentBlobKind = AttachmentBlobKind.FILE,
        chunkSize: Int = DEFAULT_CHUNK_SIZE,
    ): Int {
        require(chunkSize in MIN_CHUNK_SIZE..MAX_CHUNK_SIZE) { "Invalid chunk size" }
        val maxCt = if (kind == AttachmentBlobKind.THUMB) MAX_THUMB_CIPHERTEXT_BYTES else MAX_CIPHERTEXT_BYTES
        val stride = chunkSize + TAG_BYTES
        val fullChunks = maxCt / stride
        val remainder = maxCt % stride
        val partialPlain = (remainder - TAG_BYTES).coerceAtLeast(0)
        return fullChunks * chunkSize + partialPlain
    }

    fun encryptBlob(
        plaintext: ByteArray,
        kind: AttachmentBlobKind = AttachmentBlobKind.FILE,
        chunkSize: Int = DEFAULT_CHUNK_SIZE,
    ): Pair<ByteArray, SealedBlobDescriptor> {
        require(chunkSize in MIN_CHUNK_SIZE..MAX_CHUNK_SIZE) { "Invalid chunk size" }
        val maxPlain = maxPlaintextBytes(kind, chunkSize)
        require(plaintext.size <= maxPlain) {
            "Attachment plaintext (${plaintext.size} bytes) exceeds encrypted size limit ($maxPlain bytes max plaintext)."
        }
        val keyBytes = ByteArray(32).also { random.nextBytes(it) }
        val prefix = ByteArray(7).also { random.nextBytes(it) }
        val n = chunkCount(plaintext.size, chunkSize)
        val out = ByteArray(ciphertextSize(plaintext.size, chunkSize))
        val keySpec = SecretKeySpec(keyBytes, "AES")

        var outOff = 0
        for (i in 0 until n) {
            val start = i * chunkSize
            val end = minOf(start + chunkSize, plaintext.size)
            val final = i == n - 1
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(128, chunkNonce(prefix, i, final)))
            cipher.updateAAD(chunkAad(kind, i, final))
            val ct = cipher.doFinal(plaintext, start, end - start)
            System.arraycopy(ct, 0, out, outOff, ct.size)
            outOff += ct.size
        }
        val sha256 = sha256Hex(out)
        val descriptor = SealedBlobDescriptor(
            attachmentId = "",
            keyBase64 = E2eeId.encodeBase64(keyBytes),
            noncePrefixBase64 = E2eeId.encodeBase64(prefix),
            chunkSize = chunkSize,
            sha256Hex = sha256,
            ciphertextSize = out.size,
            plaintextSize = plaintext.size,
        )
        return out to descriptor
    }

    fun decryptBlob(
        ciphertext: ByteArray,
        descriptor: SealedBlobDescriptor,
        kind: AttachmentBlobKind = AttachmentBlobKind.FILE,
    ): ByteArray {
        val maxCt = if (kind == AttachmentBlobKind.THUMB) MAX_THUMB_CIPHERTEXT_BYTES else MAX_CIPHERTEXT_BYTES
        val chunks = validateLayout(descriptor.ciphertextSize, descriptor.chunkSize, descriptor.plaintextSize, maxCt)
            ?: throw IllegalArgumentException("Unsupported attachment descriptor layout.")
        require(SHA256_REGEX.matches(descriptor.sha256Hex)) { "Invalid attachment digest." }
        if (ciphertext.size != descriptor.ciphertextSize || sha256Hex(ciphertext) != descriptor.sha256Hex) {
            throw IllegalArgumentException("This file is damaged or was changed after it was sent.")
        }
        val keyBytes = E2eeId.decodeBase64(descriptor.keyBase64)
        val prefix = E2eeId.decodeBase64(descriptor.noncePrefixBase64)
        require(keyBytes.size == 32 && prefix.size == 7) { "Invalid attachment key material." }

        val keySpec = SecretKeySpec(keyBytes, "AES")
        val plainOut = ByteArray(descriptor.plaintextSize)
        val fullChunkCt = descriptor.chunkSize + TAG_BYTES
        var plainOff = 0
        for (i in 0 until chunks) {
            val ctStart = i * fullChunkCt
            val ctEnd = minOf(ctStart + fullChunkCt, ciphertext.size)
            val final = i == chunks - 1
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(128, chunkNonce(prefix, i, final)))
            cipher.updateAAD(chunkAad(kind, i, final))
            val part = try {
                cipher.doFinal(ciphertext, ctStart, ctEnd - ctStart)
            } catch (_: Exception) {
                throw IllegalArgumentException("This file is damaged or was changed after it was sent.")
            }
            System.arraycopy(part, 0, plainOut, plainOff, part.size)
            plainOff += part.size
        }
        return plainOut
    }

    /** A JSON number without a fraction in [range]; null for text, `true` or anything else, as on the web. */
    internal fun intIn(value: Any?, range: IntRange): Int? {
        val n = (value as? Number)?.toDouble() ?: return null
        return n.toInt().takeIf { it.toDouble() == n && it in range }
    }

    private fun mime(value: Any?): String? = (value as? String)?.lowercase()?.takeIf(MIME_REGEX::matches)

    /** `parseBlob` in the web's `attachments.ts`: every field present, of the right type and canonical. */
    private fun parseBlob(obj: JSONObject, maxCt: Int): SealedBlobDescriptor? {
        if (intIn(obj.opt("v"), 1..1) == null || obj.opt("alg") != ALG) return null
        val id = (obj.opt("attachment_id") as? String)?.takeIf(ID_REGEX::matches) ?: return null
        val sha256 = (obj.opt("sha256") as? String)?.takeIf(SHA256_REGEX::matches) ?: return null
        val key = canonicalBase64(obj.opt("key"), 32) ?: return null
        val prefix = canonicalBase64(obj.opt("nonce_prefix"), 7) ?: return null
        val chunkSize = intIn(obj.opt("chunk_size"), MIN_CHUNK_SIZE..MAX_CHUNK_SIZE) ?: return null
        val ctSize = intIn(obj.opt("ciphertext_size"), TAG_BYTES..maxCt) ?: return null
        val ptSize = intIn(obj.opt("size"), 0..maxCt) ?: return null
        if (validateLayout(ctSize, chunkSize, ptSize, maxCt) == null) return null
        return SealedBlobDescriptor(id, key, prefix, chunkSize, sha256, ctSize, ptSize)
    }

    private fun canonicalBase64(value: Any?, bytes: Int): String? {
        val text = value as? String ?: return null
        val raw = runCatching { E2eeId.decodeBase64(text) }.getOrNull() ?: return null
        return text.takeIf { raw.size == bytes && E2eeId.encodeBase64(raw) == text }
    }

    /** The upload ID of a preview, or null when the preview is malformed. */
    private fun parseThumb(obj: JSONObject): String? {
        val blob = parseBlob(obj, MAX_THUMB_CIPHERTEXT_BYTES) ?: return null
        if (mime(obj.opt("mime_type")) !in THUMB_MIMES) return null
        intIn(obj.opt("width"), 1..THUMB_MAX_PX) ?: return null
        intIn(obj.opt("height"), 1..THUMB_MAX_PX) ?: return null
        return blob.attachmentId
    }

    /** `parseFileDescriptor` in the web's `attachments.ts`; what the web refuses is refused here too. */
    fun parseFileDescriptor(obj: JSONObject): FileAttachmentDescriptor? {
        val blob = parseBlob(obj, MAX_CIPHERTEXT_BYTES) ?: return null
        val name = (obj.opt("name") as? String)?.takeIf { it.length <= 1024 } ?: return null
        val mime = mime(obj.opt("mime_type")) ?: return null
        val width = if (obj.has("width")) intIn(obj.opt("width"), 1..65535) ?: return null else null
        val height = if (obj.has("height")) intIn(obj.opt("height"), 1..65535) ?: return null else null
        val thumbId = if (obj.has("thumb")) obj.optJSONObject("thumb")?.let(::parseThumb) ?: return null else null
        return FileAttachmentDescriptor(
            blob = blob,
            name = cleanName(name),
            mimeType = mime,
            width = width,
            height = height,
            thumbAttachmentId = thumbId,
        )
    }

    /** Strips control, bidi-format, line/paragraph separators, and path separators; never `.` or `..`. */
    fun cleanName(raw: String): String {
        val sb = StringBuilder()
        var codePoints = 0
        var i = 0
        while (i < raw.length && codePoints < 255) {
            val cp = raw.codePointAt(i)
            val type = Character.getType(cp)
            val unsafe = cp == '/'.code || cp == '\\'.code ||
                type == Character.CONTROL.toInt() ||
                type == Character.FORMAT.toInt() ||
                type == Character.LINE_SEPARATOR.toInt() ||
                type == Character.PARAGRAPH_SEPARATOR.toInt()
            if (unsafe) sb.append('_') else sb.appendCodePoint(cp)
            i += Character.charCount(cp)
            codePoints++
        }
        val trimmed = sb.toString().trim()
        return if (trimmed.isEmpty() || trimmed == "." || trimmed == "..") "file" else trimmed
    }

    fun cleanMime(raw: String): String {
        val lower = raw.trim().lowercase()
        return if (MIME_REGEX.matches(lower)) lower else "application/octet-stream"
    }

    private fun validateLayout(ctSize: Int, chunkSize: Int, ptSize: Int, maxCt: Int): Int? {
        if (chunkSize !in MIN_CHUNK_SIZE..MAX_CHUNK_SIZE) return null
        if (ctSize !in TAG_BYTES..maxCt || ptSize !in 0..maxCt) return null
        val full = chunkSize + TAG_BYTES
        val n = maxOf(1, (ctSize + full - 1) / full)
        val last = ctSize - (n - 1) * full
        if (last < TAG_BYTES || (n > 1 && last == TAG_BYTES)) return null
        return if (ctSize - TAG_BYTES * n == ptSize) n else null
    }

    private fun chunkNonce(prefix: ByteArray, index: Int, final: Boolean): ByteArray =
        ByteBuffer.allocate(12).apply {
            put(prefix)
            putInt(index)
            put(if (final) 1.toByte() else 0.toByte())
        }.array()

    private fun chunkAad(kind: AttachmentBlobKind, index: Int, final: Boolean): ByteArray {
        val kindBytes = kind.wireName.toByteArray(Charsets.UTF_8)
        return ByteBuffer.allocate(LABEL.size + 1 + kindBytes.size + 5).apply {
            put(LABEL)
            put(0)
            put(kindBytes)
            putInt(index)
            put(if (final) 1.toByte() else 0.toByte())
        }.array()
    }

    private fun sha256Hex(bytes: ByteArray): String =
        E2eeId.toHex(MessageDigest.getInstance("SHA-256").digest(bytes))
}

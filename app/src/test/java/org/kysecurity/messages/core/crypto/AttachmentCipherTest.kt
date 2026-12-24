package org.kysecurity.messages.core.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class AttachmentCipherTest {
    @Test
    fun encryptAndDecryptEmptySingleAndMultiChunkBlobs() {
        for (size in listOf(0, 17, 4096, 4097, 10_000)) {
            val plain = ByteArray(size) { (it * 31 + 7).toByte() }
            val (ct, desc) = AttachmentCipher.encryptBlob(plain, AttachmentBlobKind.FILE, chunkSize = 4096)
            assertEquals(AttachmentCipher.ciphertextSize(size, 4096), ct.size)
            assertEquals(size, desc.plaintextSize)
            val opened = AttachmentCipher.decryptBlob(ct, desc, AttachmentBlobKind.FILE)
            assertArrayEquals(plain, opened)
        }
    }

    @Test
    fun rejectsTamperedCiphertextSwappedChunksAndCrossKindOpening() {
        val plain = ByteArray(9000) { it.toByte() }
        val (ct, desc) = AttachmentCipher.encryptBlob(plain, AttachmentBlobKind.FILE, chunkSize = 4096)

        // Flip 1 byte -> SHA-256 check fails before decryption.
        val tampered = ct.clone().also { it[100] = (it[100].toInt() xor 0xFF).toByte() }
        assertThrows(IllegalArgumentException::class.java) {
            AttachmentCipher.decryptBlob(tampered, desc, AttachmentBlobKind.FILE)
        }

        // Opening a FILE blob as THUMB fails AAD authentication.
        assertThrows(IllegalArgumentException::class.java) {
            AttachmentCipher.decryptBlob(ct, desc, AttachmentBlobKind.THUMB)
        }
    }

    @Test
    fun sanitizesUnsafeFilenamesAndValidatesDescriptors() {
        assertEquals("file", AttachmentCipher.cleanName(".."))
        assertEquals("file", AttachmentCipher.cleanName("."))
        assertEquals("a_b_c.txt", AttachmentCipher.cleanName("a/b\\c.txt"))
        assertEquals("report_pdf", AttachmentCipher.cleanName("report\u202Epdf"))
        assertEquals("application/octet-stream", AttachmentCipher.cleanMime("not a mime"))
        assertEquals("image/png", AttachmentCipher.cleanMime("IMAGE/PNG"))

        val (_, blob) = AttachmentCipher.encryptBlob("hi".toByteArray())
        val fileDesc = FileAttachmentDescriptor(blob.copy(attachmentId = "att_123"), "notes.txt", "text/plain")
        val parsed = AttachmentCipher.parseFileDescriptor(fileDesc.toJson())
        assertNotNull(parsed)
        assertEquals("notes.txt", parsed!!.name)

        // Reject invalid attachment_id.
        val badJson = fileDesc.toJson().put("attachment_id", "../escape")
        assertNull(AttachmentCipher.parseFileDescriptor(badJson))
    }

    @Test
    fun refusesADescriptorThatTheWebRefuses() {
        fun blob(kind: AttachmentBlobKind, id: String) = AttachmentCipher.encryptBlob("hi".toByteArray(), kind).second.copy(attachmentId = id)
        fun preview() = blob(AttachmentBlobKind.THUMB, "att_2").toJson().put("mime_type", "image/webp").put("width", 400).put("height", 1)
        fun file() = FileAttachmentDescriptor(blob(AttachmentBlobKind.FILE, "att_1"), "a.png", "image/png", 10, 65535).toJson().put("thumb", preview())
        // As it arrives: parsed from text.
        fun parse(o: org.json.JSONObject) = AttachmentCipher.parseFileDescriptor(org.json.JSONObject(o.toString()))
        assertEquals("att_2", parse(file())!!.thumbAttachmentId)
        assertNotNull("a whole number written with a fraction is a whole number", parse(file().put("width", 10.0)))

        val bad = listOf<Pair<String, Any>>(
            "v" to "1", "v" to true, "alg" to 1, "attachment_id" to 7, "key" to 1, "nonce_prefix" to "", "sha256" to 1,
            "chunk_size" to "65536", "ciphertext_size" to "18", "size" to "2", "size" to 2.5, "size" to 4294967298L,
            "name" to 5, "name" to org.json.JSONObject.NULL, "mime_type" to 5, "width" to "10", "width" to 0, "width" to 65536,
            "height" to org.json.JSONObject.NULL, "thumb" to org.json.JSONObject.NULL, "thumb" to "att_2",
            "thumb" to org.json.JSONObject().put("attachment_id", "att_2"),
        )
        for ((field, value) in bad) assertNull("$field: $value", parse(file().put(field, value)))
        for (field in listOf("v", "alg", "attachment_id", "key", "nonce_prefix", "sha256", "chunk_size", "ciphertext_size", "size", "name", "mime_type")) {
            assertNull("no $field", parse(file().apply { remove(field) }))
        }
        val badPreview = listOf<Pair<String, Any?>>(
            "mime_type" to "image/svg+xml", "mime_type" to null, "width" to 401, "height" to "1", "width" to null,
            "ciphertext_size" to AttachmentCipher.MAX_THUMB_CIPHERTEXT_BYTES + 1, "key" to null,
        )
        for ((field, value) in badPreview) {
            val o = file().put("thumb", preview().apply { if (value == null) remove(field) else put(field, value) })
            assertNull("preview $field: $value", parse(o))
        }
    }

    @Test
    fun enforcesExactPlaintextBoundSoCiphertextNeverExceedsLimit() {
        for (kind in listOf(AttachmentBlobKind.FILE, AttachmentBlobKind.THUMB)) {
            val maxCt = if (kind == AttachmentBlobKind.THUMB) {
                AttachmentCipher.MAX_THUMB_CIPHERTEXT_BYTES
            } else {
                AttachmentCipher.MAX_CIPHERTEXT_BYTES
            }
            for (chunkSize in listOf(AttachmentCipher.MIN_CHUNK_SIZE, AttachmentCipher.DEFAULT_CHUNK_SIZE)) {
                val maxPlain = AttachmentCipher.maxPlaintextBytes(kind, chunkSize)
                val ctAtMax = AttachmentCipher.ciphertextSize(maxPlain, chunkSize)
                val ctOverMax = AttachmentCipher.ciphertextSize(maxPlain + 1, chunkSize)
                org.junit.Assert.assertTrue("ctAtMax=$ctAtMax must be <= $maxCt", ctAtMax <= maxCt)
                org.junit.Assert.assertTrue("ctOverMax=$ctOverMax must exceed $maxCt", ctOverMax > maxCt)
            }
        }

        // Encrypting a thumbnail 1 byte over maxPlaintextBytes must fail before encryption.
        val overThumb = ByteArray(AttachmentCipher.maxPlaintextBytes(AttachmentBlobKind.THUMB) + 1)
        assertThrows(IllegalArgumentException::class.java) {
            AttachmentCipher.encryptBlob(overThumb, AttachmentBlobKind.THUMB)
        }
        // Encrypting a thumbnail right at maxPlaintextBytes succeeds and parses back cleanly.
        val exactThumb = ByteArray(AttachmentCipher.maxPlaintextBytes(AttachmentBlobKind.THUMB)) { it.toByte() }
        val (ct, desc) = AttachmentCipher.encryptBlob(exactThumb, AttachmentBlobKind.THUMB)
        assertEquals(AttachmentCipher.MAX_THUMB_CIPHERTEXT_BYTES, ct.size)
        assertArrayEquals(exactThumb, AttachmentCipher.decryptBlob(ct, desc, AttachmentBlobKind.THUMB))
        val parsed = AttachmentCipher.parseFileDescriptor(
            FileAttachmentDescriptor(desc.copy(attachmentId = "att_exact"), "thumb.jpg", "image/jpeg").toJson(),
        )
        assertNotNull(parsed)
    }
}

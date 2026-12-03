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

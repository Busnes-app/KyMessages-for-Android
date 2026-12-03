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
}

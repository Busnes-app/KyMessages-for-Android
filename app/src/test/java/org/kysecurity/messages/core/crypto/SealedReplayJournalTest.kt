package org.kysecurity.messages.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class SealedReplayJournalTest {

    private fun testCodec(keyBytes: ByteArray): Pair<(ByteArray) -> ByteArray, (ByteArray) -> ByteArray> {
        val key = SecretKeySpec(keyBytes, "AES")
        val rng = SecureRandom()
        val aad = "test-replay-journal/v1".toByteArray(StandardCharsets.UTF_8)
        val seal: (ByteArray) -> ByteArray = { plain ->
            val iv = ByteArray(12).also { rng.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
            cipher.updateAAD(aad)
            iv + cipher.doFinal(plain)
        }
        val open: (ByteArray) -> ByteArray = { blob ->
            require(blob.size > 12 + 16)
            val iv = blob.copyOfRange(0, 12)
            val ct = blob.copyOfRange(12, blob.size)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            cipher.updateAAD(aad)
            cipher.doFinal(ct)
        }
        return seal to open
    }

    @Test
    fun repairsUnterminatedTrailingFragmentBeforeAppendingNewRecord() {
        val dir = Files.createTempDirectory("replay-journal-test").toFile()
        try {
            val file = File(dir, "seen.log")
            val (seal, open) = testCodec(ByteArray(32) { (it + 1).toByte() })

            val first = SealedReplayJournal(file, seal, open)
            first.record("sender\nsess1\n0", "msg-0")
            assertEquals("msg-0", first.ownerOf("sender\nsess1\n0"))

            // Simulate an unclean process kill leaving an unterminated trailing fragment.
            FileOutputStream(file, true).use { fos ->
                fos.write("PARTIAL_TRUNCATED_BASE64".toByteArray(StandardCharsets.US_ASCII))
            }

            // Reopen, append a new record, then reopen again to confirm the repair held.
            val reopened = SealedReplayJournal(file, seal, open)
            assertEquals("msg-0", reopened.ownerOf("sender\nsess1\n0"))
            reopened.record("sender\nsess1\n1", "msg-1")

            val afterRestart = SealedReplayJournal(file, seal, open)
            assertEquals("msg-0", afterRestart.ownerOf("sender\nsess1\n0"))
            assertEquals("msg-1", afterRestart.ownerOf("sender\nsess1\n1"))
            assertNull(afterRestart.ownerOf("sender\nsess1\n2"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun keepsTheNewestVersionOfAMessageBesideItsIndex() {
        val dir = Files.createTempDirectory("replay-journal-test").toFile()
        try {
            val file = File(dir, "seen.log")
            val (seal, open) = testCodec(ByteArray(32) { (it + 3).toByte() })
            fun reopened() = SealedReplayJournal(file, seal, open)
            val key = MessageVersion.keyOf("rm_1", "usr_a", "m1")
            fun v(n: Long, hash: String = "aa") = MessageVersion(n, hash)
            // Lines of an earlier version of the app have no version.
            SealedReplayJournal(file, seal, open).record("s\nsess\n0", "m1")
            assertNull(reopened().versionOf(key))
            reopened().record("s\nsess\n1", "m1", key, v(2))
            // A known index still brings its newer version, and an older one changes nothing.
            reopened().record("s\nsess\n0", "m1", key, v(3))
            val lines = file.readLines().size
            reopened().apply {
                record("s\nsess\n1", "m1", key, v(2))
                record("s\nsess\n0", "m1", key, v(3))
                assertEquals(v(3), versionOf(key))
            }
            assertEquals(lines, file.readLines().size)
            reopened().record("s\nsess\n2", "m1", key, v(1))
            assertEquals("m1", reopened().ownerOf("s\nsess\n2"))
            assertEquals(v(3), reopened().versionOf(key))
            reopened().record("s\nsess\n3", "m1", key, v(3, "bb"))
            assertEquals(v(3, "bb"), reopened().versionOf(key))
            assertNull(reopened().versionOf(MessageVersion.keyOf("rm_1", "usr_b", "m1")))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun repairsCorruptedTrailingTerminatedLineBeforeAppending() {
        val dir = Files.createTempDirectory("replay-journal-test").toFile()
        try {
            val file = File(dir, "seen.log")
            val (seal, open) = testCodec(ByteArray(32) { (it + 7).toByte() })

            SealedReplayJournal(file, seal, open).record("sender\nsess1\n0", "msg-0")
            FileOutputStream(file, true).use { fos ->
                fos.write("not-valid-ciphertext\n".toByteArray(StandardCharsets.US_ASCII))
            }

            val reopened = SealedReplayJournal(file, seal, open)
            reopened.record("sender\nsess1\n1", "msg-1")

            val afterRestart = SealedReplayJournal(file, seal, open)
            assertEquals("msg-0", afterRestart.ownerOf("sender\nsess1\n0"))
            assertEquals("msg-1", afterRestart.ownerOf("sender\nsess1\n1"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun corruptNonTrailingRecordFailsClosed() {
        val dir = Files.createTempDirectory("replay-journal-test").toFile()
        try {
            val file = File(dir, "seen.log")
            val (seal, open) = testCodec(ByteArray(32) { (it + 13).toByte() })

            val journal = SealedReplayJournal(file, seal, open)
            journal.record("sender\nsess1\n0", "msg-0")
            journal.record("sender\nsess1\n1", "msg-1")

            val lines = file.readLines(StandardCharsets.US_ASCII).toMutableList()
            lines[0] = "AAAAcorruptedMiddleRecord=="
            file.writeText(lines.joinToString("\n") + "\n", StandardCharsets.US_ASCII)

            val reopened = SealedReplayJournal(file, seal, open)
            assertThrows(IOException::class.java) {
                reopened.ownerOf("sender\nsess1\n1")
            }
            assertThrows(IOException::class.java) {
                reopened.record("sender\nsess1\n2", "msg-2")
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun retryAfterFailedPartialAppendOnSameInstanceRepairsAndPersists() {
        val dir = Files.createTempDirectory("replay-journal-test").toFile()
        try {
            val file = File(dir, "seen.log")
            val (seal, open) = testCodec(ByteArray(32) { (it + 19).toByte() })

            var failOnce = true
            val flakyJournal = SealedReplayJournal(
                file = file,
                seal = seal,
                open = open,
                appendBytes = { target, data ->
                    if (failOnce && target.exists() && target.length() > 0L) {
                        failOnce = false
                        FileOutputStream(target, true).use { fos ->
                            fos.write(data, 0, minOf(12, data.size))
                            fos.flush()
                        }
                        throw IOException("Simulated ENOSPC mid-append")
                    }
                    FileOutputStream(target, true).use { fos ->
                        fos.write(data)
                        fos.flush()
                        fos.fd.sync()
                    }
                },
            )

            flakyJournal.record("sender\nsess1\n0", "msg-0")
            assertThrows(IOException::class.java) {
                flakyJournal.record("sender\nsess1\n1", "msg-1")
            }

            // Retry on the same journal instance must repair/truncate the partial write and persist cleanly.
            flakyJournal.record("sender\nsess1\n1", "msg-1")
            assertEquals("msg-1", flakyJournal.ownerOf("sender\nsess1\n1"))

            // Reopen from disk to prove both records survived intact.
            val reopened = SealedReplayJournal(file, seal, open)
            assertEquals("msg-0", reopened.ownerOf("sender\nsess1\n0"))
            assertEquals("msg-1", reopened.ownerOf("sender\nsess1\n1"))
        } finally {
            dir.deleteRecursively()
        }
    }
}

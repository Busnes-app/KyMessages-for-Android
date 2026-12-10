package org.kysecurity.messages.storage

import android.content.Context
import androidx.core.util.AtomicFile
import org.kysecurity.messages.core.crypto.CryptoSnapshot
import org.kysecurity.messages.core.crypto.CryptoStorage
import org.kysecurity.messages.core.crypto.SealedReplayJournal
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Android Keystore AES-256-GCM backed storage for one `(origin, userId)` E2EE state.
 * Reuses [KeystoreCipher] (StrongBox when available, TEE otherwise) to seal the 32-byte
 * vodozemac pickle key, the serialized E2EE state snapshot, and an incremental encrypted
 * replay-index journal under `filesDir/e2ee/`.
 */
class AndroidCryptoStorage(
    context: Context,
    origin: String,
    userId: String,
) : CryptoStorage {
    private val dir = File(context.applicationContext.filesDir, "e2ee").apply { mkdirs() }
    private val accountHash = MessageDigest.getInstance("SHA-256")
        .digest("$origin\n$userId".toByteArray(StandardCharsets.UTF_8))
        .joinToString("") { "%02x".format(it) }
    private val stateFile = File(dir, "$accountHash.state.sealed")
    private val keyFile = File(dir, "$accountHash.picklekey.sealed")
    private val seenFile = File(dir, "$accountHash.seen.log")
    private val cipher = KeystoreCipher("org.kysecurity.messages.e2ee.v1.$accountHash")
    private val stateAad = "org.kysecurity.messages/e2ee-state/v1/$accountHash".toByteArray(StandardCharsets.UTF_8)
    private val keyAad = "org.kysecurity.messages/e2ee-pickle-key/v1/$accountHash".toByteArray(StandardCharsets.UTF_8)
    private val seenAad = "org.kysecurity.messages/e2ee-seen/v1/$accountHash".toByteArray(StandardCharsets.UTF_8)
    private val random = SecureRandom()
    private val seenJournal = SealedReplayJournal(
        file = seenFile,
        seal = { cipher.seal(it, seenAad) },
        open = { cipher.open(it, seenAad) },
    )

    @Synchronized
    override fun pickleKey(): ByteArray {
        val existing = try {
            AtomicFile(keyFile).readFully()
        } catch (_: FileNotFoundException) {
            null
        }
        if (existing != null) {
            val raw = cipher.open(existing, keyAad)
            if (raw.size == 32) return raw
        }
        val fresh = ByteArray(32).also { random.nextBytes(it) }
        writeAtomic(keyFile, cipher.seal(fresh, keyAad))
        return fresh
    }

    @Synchronized
    override fun load(): CryptoSnapshot {
        val sealed = try {
            AtomicFile(stateFile).readFully()
        } catch (_: FileNotFoundException) {
            return CryptoSnapshot()
        }
        val raw = cipher.open(sealed, stateAad)
        return try {
            CryptoSnapshot.fromJsonString(String(raw, StandardCharsets.UTF_8))
        } finally {
            raw.fill(0)
        }
    }

    @Synchronized
    override fun save(snapshot: CryptoSnapshot) {
        val plaintext = snapshot.toJsonString().toByteArray(StandardCharsets.UTF_8)
        try {
            writeAtomic(stateFile, cipher.seal(plaintext, stateAad))
        } finally {
            plaintext.fill(0)
        }
    }

    @Synchronized
    override fun seenOwner(slot: String): String? = seenJournal.ownerOf(slot)

    @Synchronized
    override fun recordSeenOwner(slot: String, messageId: String) {
        seenJournal.record(slot, messageId)
    }

    @Synchronized
    override fun clear() {
        AtomicFile(stateFile).delete()
        AtomicFile(keyFile).delete()
        seenJournal.clear()
    }

    /**
     * Writes [bytes] durably using [AtomicFile]: syncs the temporary file to storage before
     * atomically replacing [target], preserving the previous file intact on failure.
     */
    private fun writeAtomic(target: File, bytes: ByteArray) {
        val atomic = AtomicFile(target)
        val fos = atomic.startWrite()
        try {
            fos.write(bytes)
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
    }

    companion object {
        fun wipe(context: Context, origin: String, userId: String) {
            val hash = MessageDigest.getInstance("SHA-256")
                .digest("$origin\n$userId".toByteArray(StandardCharsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
            val dir = File(context.applicationContext.filesDir, "e2ee")
            listOf(
                File(dir, "$hash.state.sealed"),
                File(dir, "$hash.picklekey.sealed"),
                File(dir, "$hash.seen.log"),
            ).forEach { runCatching { if (it.exists()) it.delete() } }
            runCatching { KeystoreCipher("org.kysecurity.messages.e2ee.v1.$hash").deleteKey() }
        }
    }
}

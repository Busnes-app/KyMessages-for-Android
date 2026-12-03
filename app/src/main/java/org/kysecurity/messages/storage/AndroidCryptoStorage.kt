package org.kysecurity.messages.storage

import android.content.Context
import androidx.core.util.AtomicFile
import org.json.JSONObject
import org.kysecurity.messages.core.crypto.CryptoSnapshot
import org.kysecurity.messages.core.crypto.CryptoStorage
import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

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
    private var seenCache: MutableMap<String, String>? = null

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
    override fun seenOwner(slot: String): String? = ensureSeenCacheLocked()[slot]

    @Synchronized
    override fun recordSeenOwner(slot: String, messageId: String) {
        val cache = ensureSeenCacheLocked()
        if (slot in cache) return
        val linePlain = JSONObject().put("s", slot).put("m", messageId).toString().toByteArray(StandardCharsets.UTF_8)
        val encodedLine = try {
            Base64.getEncoder().encodeToString(cipher.seal(linePlain, seenAad)) + "\n"
        } finally {
            linePlain.fill(0)
        }
        FileOutputStream(seenFile, true).use { fos ->
            fos.write(encodedLine.toByteArray(StandardCharsets.US_ASCII))
            fos.flush()
            fos.fd.sync()
        }
        cache[slot] = messageId
    }

    @Synchronized
    override fun clear() {
        seenCache = null
        AtomicFile(stateFile).delete()
        AtomicFile(keyFile).delete()
        if (seenFile.exists()) seenFile.delete()
    }

    private fun ensureSeenCacheLocked(): MutableMap<String, String> {
        seenCache?.let { return it }
        val map = LinkedHashMap<String, String>()
        if (seenFile.exists()) {
            seenFile.forEachLine(StandardCharsets.US_ASCII) { line ->
                if (line.isBlank()) return@forEachLine
                try {
                    val sealed = Base64.getDecoder().decode(line)
                    val plain = cipher.open(sealed, seenAad)
                    try {
                        val obj = JSONObject(String(plain, StandardCharsets.UTF_8))
                        val s = obj.optString("s", "")
                        val m = obj.optString("m", "")
                        if (s.isNotEmpty() && m.isNotEmpty() && s !in map) {
                            map[s] = m
                        }
                    } finally {
                        plain.fill(0)
                    }
                } catch (_: Exception) {
                    // Ignore a partially written trailing record after an unclean process kill.
                }
            }
        }
        seenCache = map
        return map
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
}

package org.kysecurity.messages.storage

import android.content.Context
import org.kysecurity.messages.core.crypto.CryptoSnapshot
import org.kysecurity.messages.core.crypto.CryptoStorage
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Android Keystore AES-256-GCM backed storage for one `(origin, userId)` E2EE state.
 * Reuses [KeystoreCipher] (StrongBox when available, TEE otherwise) to seal both the
 * 32-byte vodozemac pickle key and the serialized E2EE state snapshot under `filesDir/e2ee/`.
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
    private val cipher = KeystoreCipher("org.kysecurity.messages.e2ee.v1.$accountHash")
    private val stateAad = "org.kysecurity.messages/e2ee-state/v1/$accountHash".toByteArray(StandardCharsets.UTF_8)
    private val keyAad = "org.kysecurity.messages/e2ee-pickle-key/v1/$accountHash".toByteArray(StandardCharsets.UTF_8)
    private val random = SecureRandom()

    @Synchronized
    override fun pickleKey(): ByteArray {
        if (keyFile.exists()) {
            val raw = cipher.open(keyFile.readBytes(), keyAad)
            if (raw.size == 32) return raw
        }
        val fresh = ByteArray(32).also { random.nextBytes(it) }
        writeAtomic(keyFile, cipher.seal(fresh, keyAad))
        return fresh
    }

    @Synchronized
    override fun load(): CryptoSnapshot {
        if (!stateFile.exists()) return CryptoSnapshot()
        val raw = cipher.open(stateFile.readBytes(), stateAad)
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
    override fun clear() {
        if (stateFile.exists()) stateFile.delete()
        if (keyFile.exists()) keyFile.delete()
    }

    private fun writeAtomic(target: File, bytes: ByteArray) {
        val tmp = File(target.parentFile, "${target.name}.tmp")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(target)) {
            target.writeBytes(bytes)
            tmp.delete()
        }
    }
}

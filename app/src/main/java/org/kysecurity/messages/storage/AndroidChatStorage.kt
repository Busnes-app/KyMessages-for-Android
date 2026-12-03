package org.kysecurity.messages.storage

import android.content.Context
import androidx.core.util.AtomicFile
import org.kysecurity.messages.core.chat.ChatSnapshot
import org.kysecurity.messages.core.chat.ChatStorage
import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Android Keystore AES-256-GCM sealed on-device cache of decrypted room messages and metadata
 * (also backing on-device search). Stored under `filesDir/chat/`, excluded from backups.
 */
class AndroidChatStorage(
    context: Context,
    origin: String,
    userId: String,
) : ChatStorage {
    private val dir = File(context.applicationContext.filesDir, "chat").apply { mkdirs() }
    private val accountHash = MessageDigest.getInstance("SHA-256")
        .digest("$origin\n$userId".toByteArray(StandardCharsets.UTF_8))
        .joinToString("") { "%02x".format(it) }
    private val file = File(dir, "$accountHash.chat.sealed")
    private val cipher = KeystoreCipher("org.kysecurity.messages.chat.v1.$accountHash")
    private val aad = "org.kysecurity.messages/chat-cache/v1/$accountHash".toByteArray(StandardCharsets.UTF_8)

    @Synchronized
    override fun load(): ChatSnapshot {
        val sealed = try {
            AtomicFile(file).readFully()
        } catch (_: FileNotFoundException) {
            return ChatSnapshot()
        }
        return try {
            val raw = cipher.open(sealed, aad)
            try {
                ChatSnapshot.fromJsonString(String(raw, StandardCharsets.UTF_8))
            } finally {
                raw.fill(0)
            }
        } catch (_: Exception) {
            ChatSnapshot()
        }
    }

    @Synchronized
    override fun save(snapshot: ChatSnapshot) {
        val plaintext = snapshot.toJsonString().toByteArray(StandardCharsets.UTF_8)
        try {
            val sealed = cipher.seal(plaintext, aad)
            val atomic = AtomicFile(file)
            val fos = atomic.startWrite()
            try {
                fos.write(sealed)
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
        } finally {
            plaintext.fill(0)
        }
    }

    @Synchronized
    override fun clear() {
        AtomicFile(file).delete()
    }
}

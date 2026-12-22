package org.kysecurity.messages.storage

import android.content.Context
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.security.KeyStoreException
import java.security.ProviderException
import javax.crypto.AEADBadTagException

/**
 * Minimal credential record retained solely to complete a server-side `POST /api/auth/logout`
 * after local sign-out has already wiped the user's session, keys, and local stores.
 */
data class PendingLogoutEntry(
    val origin: String,
    val pin: String?,
    val token: String,
    val queuedAtMs: Long,
    val firstPlainAuthErrorAtMs: Long? = null,
)

/**
 * Tri-state load result for [PendingLogoutStorage] so a temporarily locked or unreadable sealed
 * queue file is never mistaken for an empty queue and never deleted.
 */
sealed interface PendingLogoutLoadResult {
    /** The queue file does not exist on disk. */
    data object Empty : PendingLogoutLoadResult

    /** The queue file was decrypted and parsed cleanly. */
    data class Entries(val entries: List<PendingLogoutEntry>) : PendingLogoutLoadResult

    /**
     * The queue file exists on disk but could not be read or decrypted.
     *
     * - When [permanentKeyLoss] is `false` (e.g., Keystore/device locked, `UserNotAuthenticatedException`,
     *   `KeyStoreException`, `ProviderException`, `IOException`), the file MUST stay untouched on
     *   disk, new entries MUST be refused, and reads MUST retry later.
     * - When [permanentKeyLoss] is `true` (e.g., `KeyPermanentlyInvalidatedException`, missing
     *   Keystore alias when Keystore itself is accessible, `AEADBadTagException`, or structurally
     *   corrupt envelope/JSON), the file is atomically renamed aside (`setAsideUnreadable`)
     *   rather than deleted so future logouts are not permanently blocked.
     */
    data class Unreadable(
        val cause: Throwable,
        val permanentKeyLoss: Boolean,
    ) : PendingLogoutLoadResult
}

interface PendingLogoutStorage {
    fun loadResult(): PendingLogoutLoadResult

    /** Atomically persists [entries] (or removes the file when empty). Returns `true` on durable success. */
    fun saveAllChecked(entries: List<PendingLogoutEntry>): Boolean

    /** Atomically renames a permanently unreadable queue file aside instead of deleting it. */
    fun setAsideUnreadable(nowMs: Long = System.currentTimeMillis()): Boolean = false

    fun loadAll(): List<PendingLogoutEntry> = when (val r = loadResult()) {
        is PendingLogoutLoadResult.Entries -> r.entries
        PendingLogoutLoadResult.Empty,
        is PendingLogoutLoadResult.Unreadable,
        -> emptyList()
    }

    fun saveAll(entries: List<PendingLogoutEntry>) {
        if (!saveAllChecked(entries)) {
            throw IOException("Failed to persist pending logout queue.")
        }
    }
}

/**
 * Classifies whether a read/decrypt failure on a Keystore-sealed file indicates permanent key loss
 * or structural corruption (`true`) versus a transient/recoverable lock or I/O condition (`false`).
 */
object SealedStoreErrorClassifier {
    fun isPermanentKeyLoss(cause: Throwable): Boolean {
        val chain = generateSequence(cause) { it.cause }.toList()
        if (chain.any { it is KeyPermanentlyInvalidatedException }) return true
        // Transient lock, Keystore unavailability, or I/O errors are NEVER permanent key loss.
        if (chain.any { t ->
                t is UserNotAuthenticatedException ||
                    t is IOException ||
                    t is KeyStoreException ||
                    t is ProviderException ||
                    t.message.orEmpty().contains("DEVICE_LOCKED", ignoreCase = true) ||
                    t.message.orEmpty().contains("User not authenticated", ignoreCase = true) ||
                    t.message.orEmpty().contains("Key user not authenticated", ignoreCase = true)
            }
        ) {
            return false
        }
        return chain.any { t ->
            t is KeystoreKeyMissingException ||
                t is AEADBadTagException ||
                t is JSONException ||
                t is IllegalArgumentException
        }
    }
}

/**
 * Seals pending server-logout tokens in an isolated Keystore-encrypted file separate from
 * [SessionStore]. Entries stored here are never loaded as an account and are used only for
 * `POST /api/auth/logout`.
 */
class PendingLogoutStore internal constructor(
    private val file: File,
    private val sealBytes: (ByteArray, ByteArray) -> ByteArray,
    private val openBytes: (ByteArray, ByteArray) -> ByteArray,
    private val isPermanentFailure: (Throwable) -> Boolean = SealedStoreErrorClassifier::isPermanentKeyLoss,
) : PendingLogoutStorage {
    constructor(context: Context) : this(
        file = File(context.filesDir, FILENAME),
        cipher = KeystoreCipher(KEY_ALIAS),
    )

    private constructor(file: File, cipher: KeystoreCipher) : this(
        file = file,
        sealBytes = { plaintext, aad -> cipher.seal(plaintext, aad) },
        openBytes = { sealed, aad -> cipher.open(sealed, aad) },
    )

    @Synchronized
    override fun loadResult(): PendingLogoutLoadResult {
        if (!file.exists()) return PendingLogoutLoadResult.Empty
        return try {
            val sealed = Files.readAllBytes(file.toPath())
            val raw = openBytes(sealed, AAD)
            val arr = try {
                JSONArray(String(raw, StandardCharsets.UTF_8))
            } finally {
                raw.fill(0)
            }
            val out = ArrayList<PendingLogoutEntry>(arr.length())
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val origin = o.optString("origin", "").trim()
                val token = o.optString("token", "")
                val queuedAtMs = o.optLong("queuedAtMs", 0L)
                if (origin.isNotEmpty() && token.isNotEmpty() && queuedAtMs > 0L) {
                    val firstPlain = o.optLong("firstPlainAuthErrorAtMs", 0L).takeIf { it > 0L }
                    out += PendingLogoutEntry(
                        origin = origin,
                        pin = o.optString("pin", "").ifBlank { null },
                        token = token,
                        queuedAtMs = queuedAtMs,
                        firstPlainAuthErrorAtMs = firstPlain,
                    )
                }
            }
            PendingLogoutLoadResult.Entries(out)
        } catch (t: Throwable) {
            // Never delete an unreadable queue file on read: preserve it for retry or atomic set-aside.
            PendingLogoutLoadResult.Unreadable(
                cause = t,
                permanentKeyLoss = isPermanentFailure(t),
            )
        }
    }

    @Synchronized
    override fun saveAllChecked(entries: List<PendingLogoutEntry>): Boolean {
        if (entries.isEmpty()) {
            if (!file.exists()) return true
            val deleted = runCatching { file.delete() }.getOrDefault(false) && !file.exists()
            if (deleted) syncParentDir(file)
            return deleted
        }
        val arr = JSONArray()
        for (entry in entries) {
            val obj = JSONObject()
                .put("origin", entry.origin)
                .put("pin", entry.pin ?: "")
                .put("token", entry.token)
                .put("queuedAtMs", entry.queuedAtMs)
            entry.firstPlainAuthErrorAtMs?.let { obj.put("firstPlainAuthErrorAtMs", it) }
            arr.put(obj)
        }
        val plaintext = arr.toString().toByteArray(StandardCharsets.UTF_8)
        return try {
            val sealed = sealBytes(plaintext, AAD)
            file.parentFile?.mkdirs()
            val tmp = File(file.parentFile, "${file.name}.tmp")
            FileOutputStream(tmp).use { fos ->
                fos.write(sealed)
                fos.flush()
                fos.fd.sync()
            }
            val replaced = try {
                Files.move(
                    tmp.toPath(),
                    file.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
                true
            } catch (_: Throwable) {
                tmp.renameTo(file)
            }
            if (!replaced) {
                runCatching { tmp.delete() }
                return false
            }
            syncParentDir(file)
            true
        } catch (_: Throwable) {
            false
        } finally {
            plaintext.fill(0)
        }
    }

    @Synchronized
    override fun setAsideUnreadable(nowMs: Long): Boolean {
        if (!file.exists()) return true
        val target = File(file.parentFile, "${file.name}.corrupt.$nowMs")
        val moved = try {
            Files.move(
                file.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
            true
        } catch (_: Throwable) {
            file.renameTo(target)
        }
        if (moved) {
            syncParentDir(file)
        }
        return moved && !file.exists()
    }

    private fun syncParentDir(target: File) {
        val dir = target.parentFile ?: return
        if (!dir.isDirectory) return
        runCatching {
            FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
        }
    }

    companion object {
        const val FILENAME = "kymessages_pending_logout.sealed"
        private const val KEY_ALIAS = "org.kysecurity.messages.pending_logout.v1"
        private val AAD = "org.kysecurity.messages/pending-logout/v1".toByteArray(StandardCharsets.UTF_8)
    }
}

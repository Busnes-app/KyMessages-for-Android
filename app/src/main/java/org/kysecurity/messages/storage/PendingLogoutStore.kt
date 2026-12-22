package org.kysecurity.messages.storage

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets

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

interface PendingLogoutStorage {
    fun loadAll(): List<PendingLogoutEntry>
    fun saveAll(entries: List<PendingLogoutEntry>)
}

/**
 * Seals pending server-logout tokens in an isolated Keystore-encrypted file separate from
 * [SessionStore]. Entries stored here are never loaded as an account and are used only for
 * `POST /api/auth/logout`.
 */
class PendingLogoutStore(context: Context) : PendingLogoutStorage {
    private val file = File(context.filesDir, "kymessages_pending_logout.sealed")
    private val cipher = KeystoreCipher(KEY_ALIAS)

    @Synchronized
    override fun loadAll(): List<PendingLogoutEntry> {
        if (!file.exists()) return emptyList()
        return try {
            val raw = cipher.open(file.readBytes(), AAD)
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
            out
        } catch (_: Exception) {
            // Corrupt/unreadable pending-logout file cannot be used to log out; drop it safely.
            if (file.exists()) file.delete()
            emptyList()
        }
    }

    @Synchronized
    override fun saveAll(entries: List<PendingLogoutEntry>) {
        if (entries.isEmpty()) {
            if (file.exists()) file.delete()
            return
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
        try {
            val sealed = cipher.seal(plaintext, AAD)
            val tmp = File(file.parentFile, "${file.name}.tmp")
            tmp.writeBytes(sealed)
            if (!tmp.renameTo(file)) {
                file.writeBytes(sealed)
                tmp.delete()
            }
        } finally {
            plaintext.fill(0)
        }
    }

    companion object {
        private const val KEY_ALIAS = "org.kysecurity.messages.pending_logout.v1"
        private val AAD = "org.kysecurity.messages/pending-logout/v1".toByteArray(StandardCharsets.UTF_8)
    }
}

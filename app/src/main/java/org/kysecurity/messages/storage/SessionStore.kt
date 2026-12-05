package org.kysecurity.messages.storage

import android.content.Context
import org.json.JSONObject
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.ui.ThemeMode
import org.kysecurity.messages.ui.ThemeSelection
import org.kysecurity.messages.ui.Themes
import java.io.File
import java.nio.charset.StandardCharsets

enum class AuthMode { SESSION, PAIRED_DEVICE, DEMO }

data class StoredAccount(
    val origin: String,
    val pin: String?,
    val authMode: AuthMode,
    val userId: String,
    val username: String,
    val displayName: String,
    val role: String,
    val orgId: String,
    val sessionToken: String,
    val deviceName: String,
)

/** Stores the active account credentials sealed under an Android Keystore AES-256-GCM key. */
class SessionStore(context: Context) {
    private val file = File(context.filesDir, "kymessages_session.sealed")
    private val cipher = KeystoreCipher(KEY_ALIAS)

    @Synchronized
    fun load(): StoredAccount? {
        if (!file.exists()) return null
        return try {
            val raw = cipher.open(file.readBytes(), AAD)
            val json = try {
                JSONObject(String(raw, StandardCharsets.UTF_8))
            } finally {
                raw.fill(0)
            }
            val mode = AuthMode.valueOf(json.getString("authMode"))
            if (mode == AuthMode.DEMO) return null
            StoredAccount(
                origin = json.getString("origin"),
                pin = json.optString("pin", "").ifBlank { null },
                authMode = mode,
                userId = json.optString("userId", ""),
                username = json.optString("username", ""),
                displayName = json.optString("displayName", ""),
                role = json.optString("role", "user"),
                orgId = json.optString("orgId", ""),
                sessionToken = json.optString("sessionToken", ""),
                deviceName = json.optString("deviceName", "Android"),
            )
        } catch (_: Exception) {
            null
        }
    }

    @Synchronized
    fun save(account: StoredAccount) {
        require(account.authMode != AuthMode.DEMO) { "Demo sessions must never be persisted." }
        val json = JSONObject()
            .put("origin", account.origin)
            .put("pin", account.pin ?: "")
            .put("authMode", account.authMode.name)
            .put("userId", account.userId)
            .put("username", account.username)
            .put("displayName", account.displayName)
            .put("role", account.role)
            .put("orgId", account.orgId)
            .put("sessionToken", account.sessionToken)
            .put("deviceName", account.deviceName)
            .toString()
        val plaintext = json.toByteArray(StandardCharsets.UTF_8)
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

    @Synchronized
    fun clear() {
        if (file.exists()) file.delete()
    }

    companion object {
        private const val KEY_ALIAS = "org.kysecurity.messages.session.v1"
        private val AAD = "org.kysecurity.messages/session/v1".toByteArray(StandardCharsets.UTF_8)
    }
}

/** Non-secret UI preferences (theme choice and foldable navigation rail placement). */
class PreferencesStore(context: Context) {
    private val prefs = context.getSharedPreferences("kymessages_ui_prefs", Context.MODE_PRIVATE)

    fun themeSelection(): ThemeSelection {
        val pairId = prefs.getString(KEY_THEME_PAIR, BuildConfig.DEFAULT_THEME_PAIR)
        val modeId = prefs.getString(KEY_THEME_MODE, ThemeMode.SYSTEM.id)
        val validPair = Themes.pair(pairId, BuildConfig.BRAND_PROFILE).id
        return ThemeSelection(pairId = validPair, mode = Themes.mode(modeId))
    }

    fun setThemeSelection(selection: ThemeSelection) {
        prefs.edit()
            .putString(KEY_THEME_PAIR, selection.pairId)
            .putString(KEY_THEME_MODE, selection.mode.id)
            .apply()
    }

    /** Wide foldable rail sits on the right by default (owner UI contract). */
    fun railOnRight(): Boolean = prefs.getBoolean(KEY_RAIL_RIGHT, true)

    fun setRailOnRight(onRight: Boolean) {
        prefs.edit().putBoolean(KEY_RAIL_RIGHT, onRight).apply()
    }

    companion object {
        private const val KEY_THEME_PAIR = "theme_pair"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_RAIL_RIGHT = "rail_on_right"
    }
}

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
    val hostedKeyring: Boolean = false,
    val keyringUnverifiedBuild: Boolean = false,
    val keyringIssuer: String = "",
    val keyringOrgId: String = "",
    val keyringSubject: String = "",
    val keyringClientId: String = "",
    val keyringState: String = "",
    /** Set once the server's settings showed it is not a keyring server; until then no engine opens. */
    val keyringClassified: Boolean = false,
    /** Set when the session paused on an unexpected auth answer; keeps keys and local stores intact. */
    val reauthRequired: Boolean = false,
    /** First endpoint that returned an explicit revocation code while awaiting second-endpoint confirmation. */
    val pendingRevocationEndpoint: String? = null,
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
                hostedKeyring = json.optBoolean("hostedKeyring", false),
                keyringUnverifiedBuild = json.optBoolean("keyringUnverifiedBuild", false),
                keyringIssuer = json.optString("keyringIssuer", ""),
                keyringOrgId = json.optString("keyringOrgId", ""),
                keyringSubject = json.optString("keyringSubject", ""),
                keyringClientId = json.optString("keyringClientId", ""),
                keyringState = json.optString("keyringState", ""),
                keyringClassified = json.optBoolean("keyringClassified", false),
                reauthRequired = json.optBoolean("reauthRequired", false),
                pendingRevocationEndpoint = json.optString("pendingRevocationEndpoint", "").ifBlank { null },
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
            .put("hostedKeyring", account.hostedKeyring)
            .put("keyringUnverifiedBuild", account.keyringUnverifiedBuild)
            .put("keyringIssuer", account.keyringIssuer)
            .put("keyringOrgId", account.keyringOrgId)
            .put("keyringSubject", account.keyringSubject)
            .put("keyringClientId", account.keyringClientId)
            .put("keyringState", account.keyringState)
            .put("keyringClassified", account.keyringClassified)
            .put("reauthRequired", account.reauthRequired)
            .put("pendingRevocationEndpoint", account.pendingRevocationEndpoint ?: "")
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

    /** D1 opt-in: require device lock (biometric/credential) when unwrapping cached keyring subkey. */
    fun requireDeviceLockForKeyring(): Boolean = prefs.getBoolean(KEY_KEYRING_REQUIRE_LOCK, false)

    fun setRequireDeviceLockForKeyring(required: Boolean) {
        prefs.edit().putBoolean(KEY_KEYRING_REQUIRE_LOCK, required).apply()
    }

    /** Origins seen in keyring mode; only ever added to. */
    val keyringOrigins = object : org.kysecurity.messages.keyring.KeyringOriginMemory {
        // Stored entries are canonicalized on read too, so an entry saved in an older form still matches.
        override fun isKeyring(origin: String): Boolean {
            val norm = org.kysecurity.messages.core.keyring.KeyringOriginPolicy.normalizeOrigin(origin)
            return prefs.getStringSet(KEY_KEYRING_ORIGINS, emptySet()).orEmpty()
                .any { org.kysecurity.messages.core.keyring.KeyringOriginPolicy.normalizeOrigin(it) == norm }
        }

        override fun remember(origin: String) {
            val norm = org.kysecurity.messages.core.keyring.KeyringOriginPolicy.normalizeOrigin(origin)
            synchronized(this) {
                val now = prefs.getStringSet(KEY_KEYRING_ORIGINS, emptySet()).orEmpty()
                if (norm !in now) prefs.edit().putStringSet(KEY_KEYRING_ORIGINS, now + norm).commit()
            }
        }
    }

    companion object {
        private const val KEY_KEYRING_ORIGINS = "keyring_origins"
        private const val KEY_THEME_PAIR = "theme_pair"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_RAIL_RIGHT = "rail_on_right"
        private const val KEY_KEYRING_REQUIRE_LOCK = "keyring_require_device_lock"
    }
}

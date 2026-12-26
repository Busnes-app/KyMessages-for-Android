package org.kysecurity.messages.storage

import android.content.Context
import androidx.annotation.CheckResult
import org.json.JSONObject
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.core.keyring.SavedSessionState
import org.kysecurity.messages.core.keyring.lifecycle.PhoneTime
import org.kysecurity.messages.core.session.AtomicFileOps
import org.kysecurity.messages.core.session.WipeJournalEntry
import org.kysecurity.messages.core.session.WipeStage
import org.kysecurity.messages.ui.ThemeMode
import org.kysecurity.messages.ui.ThemeSelection
import org.kysecurity.messages.ui.Themes
import java.io.File
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.UUID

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
    /** Informational record that this server previously confirmed ordinary mode; restored ordinary sessions still start unclassified in memory until re-checked (10 Dec 2026 owner decision). */
    val keyringClassified: Boolean = false,
    /** Set when the session paused on a definite auth answer; keeps keys and local stores sealed on disk. */
    val reauthRequired: Boolean = false,
    /** First HTTP endpoint that returned an explicit revocation code while awaiting second-endpoint confirmation. */
    val pendingRevocationEndpoint: String? = null,
    /** Persisted UUID identifying this exact sign-in session across restarts and in the wipe journal. */
    val sessionId: String = "",
    /** Local store namespace (`""` for legacy/ordinary installs; `"hosted"` for newly signed-in hosted accounts). */
    val storageNamespace: String = "",
    /**
     * Single persisted lifecycle state (`active`, `paused`, `signing_out`).
     * Defaults from [reauthRequired]/[pendingRevocationEndpoint] for compatibility with pre-update callers.
     */
    val sessionState: SavedSessionState = if (reauthRequired || !pendingRevocationEndpoint.isNullOrBlank()) {
        SavedSessionState.PAUSED
    } else {
        SavedSessionState.ACTIVE
    },
    /** Optional machine-readable reason when [sessionState] is [SavedSessionState.PAUSED]. */
    val pauseReason: String? = null,
    /** When the server last accepted the hosted session. */
    val keyringVerified: PhoneTime? = null,
)

/** Typed load result distinguishing absence from an unreadable/corrupt session file. */
sealed interface SessionLoadResult {
    data object Empty : SessionLoadResult
    data class Loaded(
        val account: StoredAccount,
        val migrated: Boolean,
        val persisted: Boolean = true,
    ) : SessionLoadResult
    data class Unreadable(val file: File, val cause: Throwable) : SessionLoadResult
}

/** Stores the active account credentials sealed under an Android Keystore AES-256-GCM key. */
class SessionStore(
    private val file: File,
    private val sealBytes: (ByteArray, ByteArray) -> ByteArray,
    private val openBytes: (ByteArray, ByteArray) -> ByteArray,
    private val mintSessionId: () -> String = { UUID.randomUUID().toString() },
    private val deleteKeyMaterial: () -> Boolean = { false },
    /** Only a verified answer counts, never a Keystore that can't be asked just now. */
    private val isKeyGone: () -> Boolean = { false },
    private val moveFile: (source: File, destination: File) -> Unit = AtomicFileOps::moveReplacing,
) {
    constructor(context: Context) : this(
        file = File(context.filesDir, FILENAME),
        cipher = KeystoreCipher(KEY_ALIAS),
    )

    private constructor(file: File, cipher: KeystoreCipher) : this(
        file = file,
        sealBytes = { plaintext, aad -> cipher.seal(plaintext, aad) },
        openBytes = { sealed, aad -> cipher.open(sealed, aad) },
        deleteKeyMaterial = {
            runCatching {
                cipher.deleteKey()
                cipher.isKeyVerifiablyGone()
            }.getOrDefault(false)
        },
        isKeyGone = { cipher.isKeyVerifiablyGone() },
    )

    /**
     * Read-only inspection of the persisted session file WITHOUT migrating or writing to disk.
     * Used before draining wipe journal entries so an unreadable file or a live replacement
     * session in the same namespace is never overwritten or deleted.
     */
    @Synchronized
    fun peekResult(): SessionLoadResult = peekInternal().first

    /**
     * Reads the sealed session file with base-first + `.bak` fallback ordering.
     *
     * Only old versions of this app left a `.bak`. Trying `<name>` first keeps a newer valid session intact and
     * still recovers a valid `.bak` when `<name>` is absent or damaged.
     */
    private fun peekInternal(): Pair<SessionLoadResult, Boolean> {
        val backupFile = File("${file.path}.bak")
        if (!file.exists() && !backupFile.exists()) return SessionLoadResult.Empty to false
        if (file.exists()) {
            val primary = parseSealedFile(file)
            if (primary != null) {
                if (backupFile.exists()) backupFile.delete()
                return primary
            }
        }
        if (backupFile.exists()) {
            val backup = parseSealedFile(backupFile)
            if (backup != null) {
                if (runCatching {
                        AtomicFileOps.moveReplacing(backupFile, file)
                        file.exists()
                    }.getOrDefault(false)
                ) {
                    return backup
                }
            }
        }
        val target = if (file.exists()) file else backupFile
        return try {
            parseSealedFileOrThrow(target)
        } catch (t: Throwable) {
            SessionLoadResult.Unreadable(target, t) to false
        }
    }

    private fun parseSealedFile(target: File): Pair<SessionLoadResult, Boolean>? =
        runCatching { parseSealedFileOrThrow(target) }.getOrNull()

    private fun parseSealedFileOrThrow(target: File): Pair<SessionLoadResult, Boolean> {
        val sealed = target.readBytes()
        val raw = openBytes(sealed, AAD)
        val json = try {
            JSONObject(String(raw, StandardCharsets.UTF_8))
        } finally {
            raw.fill(0)
        }
        val mode = AuthMode.valueOf(json.getString("authMode"))
        if (mode == AuthMode.DEMO) return SessionLoadResult.Empty to false
        val sessionId = json.optString("sessionId", "").trim()
        val hasExplicitServerMode = json.has("serverMode")
        val explicitServerMode = json.optString("serverMode", "").trim().lowercase()
        val hostedKeyring = when (explicitServerMode) {
            SERVER_MODE_HOSTED -> true
            SERVER_MODE_ORDINARY, SERVER_MODE_UNKNOWN -> false
            else -> json.optBoolean("hostedKeyring", false)
        }
        val keyringClassified = when (explicitServerMode) {
            SERVER_MODE_ORDINARY -> true
            SERVER_MODE_UNKNOWN, SERVER_MODE_HOSTED -> false
            else -> json.optBoolean("keyringClassified", false)
        }
        val isLegacyPreUpdateFile = !hasExplicitServerMode && sessionId.isBlank()
        val rawReauth = json.optBoolean("reauthRequired", false)
        val rawPendingRevocation = json.optString("pendingRevocationEndpoint", "").ifBlank { null }
        val parsedSessionState = if (json.has("sessionState")) {
            val rawState = json.optString("sessionState", "").trim()
            SavedSessionState.fromWireValue(rawState)
                ?: throw IllegalArgumentException("Unknown saved sessionState: $rawState")
        } else if (rawReauth || rawPendingRevocation != null) {
            SavedSessionState.PAUSED
        } else {
            SavedSessionState.ACTIVE
        }
        val effectiveReauth = parsedSessionState != SavedSessionState.ACTIVE
        return SessionLoadResult.Loaded(
            account = StoredAccount(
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
                hostedKeyring = hostedKeyring,
                keyringUnverifiedBuild = json.optBoolean("keyringUnverifiedBuild", false),
                keyringIssuer = json.optString("keyringIssuer", ""),
                keyringOrgId = json.optString("keyringOrgId", ""),
                keyringSubject = json.optString("keyringSubject", ""),
                keyringClientId = json.optString("keyringClientId", ""),
                keyringState = json.optString("keyringState", ""),
                keyringClassified = keyringClassified,
                reauthRequired = effectiveReauth,
                pendingRevocationEndpoint = rawPendingRevocation,
                sessionId = sessionId,
                storageNamespace = json.optString("storageNamespace", "").trim(),
                sessionState = parsedSessionState,
                pauseReason = json.optString("pauseReason", "").ifBlank { null },
                // Missing in a session saved by an older version: not confirmed.
                keyringVerified = if (json.has("keyringVerifiedElapsedMs") && json.has("keyringVerifiedBoot")) {
                    PhoneTime(
                        json.getLong("keyringVerifiedAtMs"), json.getLong("keyringVerifiedElapsedMs"), json.getInt("keyringVerifiedBoot"),
                    )
                } else {
                    null
                },
            ),
            migrated = false,
            persisted = true,
        ) to isLegacyPreUpdateFile
    }

    /**
     * Loads the persisted session without swallowing errors.
     *
     * - Absent file → [SessionLoadResult.Empty].
     * - Corrupt or undecryptable file → [SessionLoadResult.Unreadable] (never treated as signed out
     *   and never deletes local stores).
     * - Legacy pre-update file (missing both `sessionId` and explicit `serverMode`) → mints a fresh
     *   `sessionId`, derives confirmed mode via [deriveLegacyOrdinaryConfirmed], keeps its existing
     *   [StoredAccount.storageNamespace] (`""`), and persists before returning; if saving fails,
     *   nothing is deleted and [SessionLoadResult.Loaded.persisted] is `false`.
     * - Post-update file with `serverMode == "unknown"` keeps `keyringClassified == false` across
     *   restarts and is never promoted to confirmed ordinary without a real server settings answer.
     */
    @Synchronized
    fun loadResult(
        deriveLegacyOrdinaryConfirmed: (StoredAccount) -> Boolean = { true },
    ): SessionLoadResult {
        val (peeked, isLegacyPreUpdateFile) = peekInternal()
        if (peeked !is SessionLoadResult.Loaded) return peeked
        val parsed = peeked.account

        val needsSessionId = parsed.sessionId.isBlank()
        // Only backfill ordinary mode for legacy pre-update files that had no sessionId/serverMode.
        // A post-update sign-in saved with unknown server mode MUST stay unclassified until verified.
        val needsModeBackfill = isLegacyPreUpdateFile &&
            !parsed.hostedKeyring &&
            !parsed.keyringClassified &&
            deriveLegacyOrdinaryConfirmed(parsed)
        if (!needsSessionId && !needsModeBackfill) {
            return SessionLoadResult.Loaded(parsed, migrated = false, persisted = true)
        }
        val migrated = parsed.copy(
            sessionId = if (needsSessionId) mintSessionId() else parsed.sessionId,
            keyringClassified = if (needsModeBackfill) true else parsed.keyringClassified,
        )
        // Persist the minted sessionId and derived mode before anything uses it; if saving fails
        // (e.g., full disk), nothing is deleted, the legacy file remains intact, and callers see
        // persisted = false.
        val saved = saveChecked(migrated)
        return SessionLoadResult.Loaded(migrated, migrated = true, persisted = saved)
    }

    /** Convenience accessor returning the loaded account or `null` when empty/unreadable. */
    @Synchronized
    fun load(): StoredAccount? = (loadResult() as? SessionLoadResult.Loaded)?.account

    /**
     * Persists [account] atomically ([AtomicFileOps.writeAtomically]). Returns `true` iff the new file
     * is in place; on failure the previous one stays as it was, unless nobody could read it any more.
     */
    @CheckResult
    @Synchronized
    fun saveChecked(account: StoredAccount): Boolean {
        require(account.authMode != AuthMode.DEMO) { "Demo sessions must never be persisted." }
        val effective = if (account.sessionId.isBlank()) {
            account.copy(sessionId = mintSessionId())
        } else {
            account
        }
        val serverMode = when {
            effective.hostedKeyring -> SERVER_MODE_HOSTED
            effective.keyringClassified -> SERVER_MODE_ORDINARY
            else -> SERVER_MODE_UNKNOWN
        }
        val json = JSONObject()
            .put("origin", effective.origin)
            .put("pin", effective.pin ?: "")
            .put("authMode", effective.authMode.name)
            .put("userId", effective.userId)
            .put("username", effective.username)
            .put("displayName", effective.displayName)
            .put("role", effective.role)
            .put("orgId", effective.orgId)
            .put("sessionToken", effective.sessionToken)
            .put("deviceName", effective.deviceName)
            .put("hostedKeyring", effective.hostedKeyring)
            .put("keyringUnverifiedBuild", effective.keyringUnverifiedBuild)
            .put("keyringIssuer", effective.keyringIssuer)
            .put("keyringOrgId", effective.keyringOrgId)
            .put("keyringSubject", effective.keyringSubject)
            .put("keyringClientId", effective.keyringClientId)
            .put("keyringState", effective.keyringState)
            .put("keyringClassified", effective.keyringClassified)
            .put("serverMode", serverMode)
            .put("sessionState", effective.sessionState.wireValue)
            .put("pauseReason", effective.pauseReason ?: "")
            .put("keyringVerifiedAtMs", effective.keyringVerified?.wallMs)
            .put("keyringVerifiedElapsedMs", effective.keyringVerified?.elapsedMs)
            .put("keyringVerifiedBoot", effective.keyringVerified?.boot)
            .put("reauthRequired", effective.reauthRequired || effective.sessionState != SavedSessionState.ACTIVE)
            .put("pendingRevocationEndpoint", effective.pendingRevocationEndpoint ?: "")
            .put("sessionId", effective.sessionId)
            .put("storageNamespace", effective.storageNamespace)
            .toString()
        val plaintext = json.toByteArray(StandardCharsets.UTF_8)
        return try {
            // Sealing makes a new key, which can't open an old file whose key is gone. That file would then look
            // like one that can't be read just now, so it goes first.
            if (savedSessionKeyIsGone() && !clearChecked()) return false
            val sealed = sealBytes(plaintext, AAD)
            val saved = AtomicFileOps.writeAtomically(file, sealed, moveFile = moveFile)
            if (saved) deleteLeftovers()
            saved
        } catch (_: Throwable) {
            false
        } finally {
            plaintext.fill(0)
        }
    }

    @Synchronized
    fun save(account: StoredAccount) {
        if (!saveChecked(account)) {
            throw IOException("Failed to persist session.")
        }
    }

    /**
     * Deletes the persisted session file ONLY when it is readable and belongs to
     * [expectedSessionId], preventing a delayed revocation or wipe from deleting either a newer
     * replacement session or an unreadable/corrupt session file.
     */
    @CheckResult
    @Synchronized
    fun clearIfSessionMatches(expectedSessionId: String): Boolean {
        if (!file.exists() && !File("${file.path}.bak").exists()) return clearChecked()
        val peeked = peekResult()
        if (peeked !is SessionLoadResult.Loaded || peeked.account.sessionId != expectedSessionId) {
            return false
        }
        return clearChecked()
    }

    /** There is a session file, but its key certainly doesn't exist any more: nobody will ever read it again. */
    @Synchronized
    fun savedSessionKeyIsGone(): Boolean =
        (file.exists() || File("${file.path}.bak").exists()) &&
            runCatching { isKeyGone() }.getOrDefault(false) &&
            peekResult() is SessionLoadResult.Unreadable

    /**
     * Like [clearIfSessionMatches], and also deletes a file without a key ([savedSessionKeyIsGone]), unless
     * another session is open: [openSessionId], null if none is. The file is that session's then.
     */
    @CheckResult
    @Synchronized
    fun clearIfOwnedBy(expectedSessionId: String, openSessionId: String?): Boolean =
        if ((openSessionId == null || openSessionId == expectedSessionId) && savedSessionKeyIsGone()) {
            clearChecked()
        } else {
            clearIfSessionMatches(expectedSessionId)
        }

    @CheckResult
    @Synchronized
    fun clearChecked(): Boolean {
        clear()
        return !file.exists() && leftovers().none { it.exists() }
    }

    /**
     * Disk-free last-resort seal: deletes the Android Keystore key protecting `kymessages_session.sealed`
     * and verifies its absence so an offline restart can never decrypt or reopen the old session file.
     */
    @CheckResult
    @Synchronized
    fun destroySessionKey(): Boolean = runCatching { deleteKeyMaterial() }.getOrDefault(false)

    /**
     * Atomically renames an unreadable session file aside BEFORE any new session file can be
     * written, preserving the unreadable artifact for diagnostics while keeping local stores intact.
     */
    @CheckResult
    @Synchronized
    fun setAsideCorrupt(nowMs: Long = System.currentTimeMillis()): File? =
        AtomicFileOps.setAsideUnreadable(file, nowMs)

    @Synchronized
    fun clear() {
        file.delete()
        deleteLeftovers()
        AtomicFileOps.syncParentDir(file)
    }

    /** What an interrupted save, or an older version of the app, may have left beside [file]. */
    private fun leftovers(): List<File> = listOf(".tmp", ".new", ".bak").map { File(file.path + it) }

    private fun deleteLeftovers() = leftovers().forEach { it.delete() }

    companion object {
        const val FILENAME = "kymessages_session.sealed"
        const val HOSTED_STORAGE_NAMESPACE = "hosted"
        private const val SERVER_MODE_HOSTED = "hosted"
        private const val SERVER_MODE_ORDINARY = "ordinary"
        private const val SERVER_MODE_UNKNOWN = "unknown"
        private const val KEY_ALIAS = "org.kysecurity.messages.session.v1"
        private val AAD = "org.kysecurity.messages/session/v1".toByteArray(StandardCharsets.UTF_8)
    }
}

/** Non-secret UI preferences (theme choice and foldable navigation rail placement). */
internal fun callAddressKey(origin: String, userId: String): String {
    val account = MessageDigest.getInstance("SHA-256").digest("$origin\n$userId".toByteArray())
    return "call_address_told_" + account.joinToString("") { "%02x".format(it) }
}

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

    /** Whether this account has read, on this device, that a direct call shows the others its internet address. */
    fun callAddressTold(origin: String, userId: String): Boolean = prefs.getBoolean(callAddressKey(origin, userId), false)

    fun rememberCallAddressTold(origin: String, userId: String) {
        prefs.edit().putBoolean(callAddressKey(origin, userId), true).apply()
    }

    /** D1 opt-in: require device lock (biometric/credential) when unwrapping cached keyring subkey. */
    fun requireDeviceLockForKeyring(): Boolean = prefs.getBoolean(KEY_KEYRING_REQUIRE_LOCK, false)

    fun setRequireDeviceLockForKeyring(required: Boolean) {
        prefs.edit().putBoolean(KEY_KEYRING_REQUIRE_LOCK, required).apply()
    }

    /** Tiny fallback marker set when full storage prevents persisting a pause to [SessionStore]. */
    @CheckResult
    fun markPausePersistPending(sessionId: String): Boolean =
        if (sessionId.isBlank()) false else prefs.edit().putBoolean("$KEY_PAUSE_PENDING_PREFIX$sessionId", true).commit()

    fun isPausePersistPending(sessionId: String): Boolean =
        sessionId.isNotBlank() && prefs.getBoolean("$KEY_PAUSE_PENDING_PREFIX$sessionId", false)

    @CheckResult
    fun clearPausePersistPending(sessionId: String): Boolean =
        if (sessionId.isBlank()) true else prefs.edit().remove("$KEY_PAUSE_PENDING_PREFIX$sessionId").commit()

    /** Tiny fallback marker set when full storage prevents persisting `signing_out` to [SessionStore]. */
    @CheckResult
    fun markSigningOutPersistPending(sessionId: String): Boolean =
        if (sessionId.isBlank()) false else prefs.edit().putBoolean("$KEY_SIGNING_OUT_PENDING_PREFIX$sessionId", true).commit()

    fun isSigningOutPersistPending(sessionId: String): Boolean =
        sessionId.isNotBlank() && prefs.getBoolean("$KEY_SIGNING_OUT_PENDING_PREFIX$sessionId", false)

    @CheckResult
    fun clearSigningOutPersistPending(sessionId: String): Boolean =
        if (sessionId.isBlank()) true else prefs.edit().remove("$KEY_SIGNING_OUT_PENDING_PREFIX$sessionId").commit()

    /** Tiny fallback marker set when clearing a denied-origin session from [SessionStore] fails. */
    @CheckResult
    fun markDeniedPersistPending(sessionId: String): Boolean =
        if (sessionId.isBlank()) false else prefs.edit().putBoolean("$KEY_DENIED_PENDING_PREFIX$sessionId", true).commit()

    fun isDeniedPersistPending(sessionId: String): Boolean =
        sessionId.isNotBlank() && prefs.getBoolean("$KEY_DENIED_PENDING_PREFIX$sessionId", false)

    @CheckResult
    fun clearDeniedPersistPending(sessionId: String): Boolean =
        if (sessionId.isBlank()) true else prefs.edit().remove("$KEY_DENIED_PENDING_PREFIX$sessionId").commit()

    /** Tiny fallback marker set when committing a wipe to `WipeJournal` fails on disk. */
    @CheckResult
    fun markWipePersistPending(entry: WipeJournalEntry): Boolean {
        if (entry.sessionId.isBlank()) return false
        val encoded = JSONObject()
            .put("sessionId", entry.sessionId)
            .put("origin", entry.origin)
            .put("userId", entry.userId)
            .put("storageNamespace", entry.storageNamespace)
            .put("hostedKeyring", entry.hostedKeyring)
            .put("reason", entry.reason)
            .put("createdAtMs", entry.createdAtMs)
            .apply {
                if (!entry.keyringSubject.isNullOrBlank()) put("keyringSubject", entry.keyringSubject)
                if (!entry.keyringOrgId.isNullOrBlank()) put("keyringOrgId", entry.keyringOrgId)
            }
            .toString()
        return prefs.edit().putString("$KEY_WIPE_PENDING_PREFIX${entry.sessionId}", encoded).commit()
    }

    fun loadPendingWipes(): List<WipeJournalEntry> {
        val out = mutableListOf<WipeJournalEntry>()
        for ((k, v) in prefs.all) {
            if (!k.startsWith(KEY_WIPE_PENDING_PREFIX)) continue
            val raw = v as? String ?: continue
            val parsed = runCatching {
                val obj = JSONObject(raw)
                WipeJournalEntry(
                    sessionId = obj.getString("sessionId"),
                    origin = obj.getString("origin"),
                    userId = obj.getString("userId"),
                    storageNamespace = obj.optString("storageNamespace", ""),
                    hostedKeyring = obj.optBoolean("hostedKeyring", false),
                    stage = WipeStage.COMMITTED,
                    reason = obj.optString("reason", "fallback_wipe"),
                    createdAtMs = obj.optLong("createdAtMs", 0L),
                    confirmed = true,
                    keyringSubject = obj.optString("keyringSubject", "").ifBlank { null },
                    keyringOrgId = obj.optString("keyringOrgId", "").ifBlank { null },
                )
            }.getOrNull() ?: continue
            out.add(parsed)
        }
        return out
    }

    @CheckResult
    fun clearWipePersistPending(sessionId: String): Boolean =
        if (sessionId.isBlank()) true else prefs.edit().remove("$KEY_WIPE_PENDING_PREFIX$sessionId").commit()

    @CheckResult
    fun markVaultWipePending(): Boolean =
        prefs.edit().putBoolean(KEY_VAULT_WIPE_PENDING, true).commit()

    fun isVaultWipePending(): Boolean = prefs.getBoolean(KEY_VAULT_WIPE_PENDING, false)

    @CheckResult
    fun clearVaultWipePending(): Boolean =
        prefs.edit().remove(KEY_VAULT_WIPE_PENDING).commit()

    /** What the sign-in screen says until the next account opens: the last one was erased from here. */
    fun accountEndedNotice(): Boolean = prefs.getBoolean(KEY_ACCOUNT_ENDED_NOTICE, false)

    fun setAccountEndedNotice(shown: Boolean) {
        prefs.edit().putBoolean(KEY_ACCOUNT_ENDED_NOTICE, shown).apply()
    }

    /** Drops every note about a saved session. Only when nothing of any account is left. */
    @CheckResult
    fun clearSessionMarkers(): Boolean {
        val prefixes = listOf(
            KEY_PAUSE_PENDING_PREFIX,
            KEY_SIGNING_OUT_PENDING_PREFIX,
            KEY_DENIED_PENDING_PREFIX,
            KEY_WIPE_PENDING_PREFIX,
            KEY_VAULT_WIPE_PENDING,
        )
        val editor = prefs.edit()
        prefs.all.keys.filter { key -> prefixes.any { key.startsWith(it) } }.forEach { editor.remove(it) }
        return editor.commit()
    }

    /** What [keyringOrigins] holds. Throws when it can't be read. */
    fun rememberedKeyringOrigins(): Set<String> = prefs.getStringSet(KEY_KEYRING_ORIGINS, emptySet()).orEmpty()

    /** Origins seen in keyring mode; only ever added to. */
    val keyringOrigins = object : org.kysecurity.messages.keyring.KeyringOriginMemory {
        // Stored entries are canonicalized on read too, so an entry saved in an older form still matches.
        override fun isKeyring(origin: String): Boolean {
            val norm = org.kysecurity.messages.core.keyring.KeyringOriginPolicy.normalizeOrigin(origin)
            return rememberedKeyringOrigins()
                .any { org.kysecurity.messages.core.keyring.KeyringOriginPolicy.normalizeOrigin(it) == norm }
        }

        override fun remember(origin: String) {
            val norm = org.kysecurity.messages.core.keyring.KeyringOriginPolicy.normalizeOrigin(origin)
            synchronized(this) {
                val now = rememberedKeyringOrigins()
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
        private const val KEY_PAUSE_PENDING_PREFIX = "pause_pending_"
        private const val KEY_SIGNING_OUT_PENDING_PREFIX = "signing_out_pending_"
        private const val KEY_DENIED_PENDING_PREFIX = "denied_pending_"
        private const val KEY_WIPE_PENDING_PREFIX = "wipe_pending_"
        private const val KEY_ACCOUNT_ENDED_NOTICE = "account_ended_notice"
        private const val KEY_VAULT_WIPE_PENDING = "vault_wipe_pending"
    }
}

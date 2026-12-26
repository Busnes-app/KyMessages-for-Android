package org.kysecurity.messages.storage

import android.content.Context
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import org.json.JSONObject
import org.kysecurity.messages.core.keyring.KeyringProtocol
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.core.keyring.KeyringUserAuthRequiredException
import org.kysecurity.messages.core.keyring.PendingNativeFlow
import org.kysecurity.messages.core.keyring.lifecycle.KeyringAccount
import org.kysecurity.messages.core.keyring.lifecycle.SealedSubkey
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyAliases
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyFileLayout
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyLoadStart
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyOpenRequest
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyOpenResult
import org.kysecurity.messages.core.keyring.lifecycle.SubkeySealRequest
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyVault
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.util.UUID
import java.util.concurrent.locks.ReentrantLock
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import kotlin.concurrent.withLock

/**
 * Hardware-backed subkey cache (spec §4) for [org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle],
 * which is its only caller and calls it only from its own thread.
 *
 * - One AES-256-GCM Keystore key per save (`<alias>.<ownerId>`), StrongBox with TEE fallback,
 *   `setUnlockedDeviceRequired(true)`, and with D1 on, auth-per-use through `BiometricPrompt.CryptoObject`.
 * - Record: `0x01 || iv[12] || ct[32] || tag[16]`, AAD = canonical
 *   `["ky-android-keyring-cache/1", packageName, issuer, org_id, user_id, client_id, keyring_version, key_version]`.
 * - Files and crash recovery: [SubkeyFileLayout], all under `noBackupFilesDir`.
 * - Declining the device-lock prompt never deletes anything.
 */
class KeyringSubkeyStore(
    private val context: Context,
    private val requireDeviceLockProvider: () -> Boolean = { false },
    private val authenticateCipher: (suspend (cipher: Cipher, aad: ByteArray, input: ByteArray) -> Pair<ByteArray?, ByteArray>?)? = null,
    crashPoint: (String) -> Unit = {},
    /** Keystore access for the pending-seed keys; replaceable only so tests can make deletes fail. */
    private val pendingKeys: PendingKeys = KeystorePendingKeys,
) : SubkeyVault {
    /** The Keystore keys sealing pending sign-in seeds, one per flow. */
    interface PendingKeys {
        fun delete(alias: String)
        fun aliases(): List<String>
    }

    private object KeystorePendingKeys : PendingKeys {
        private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        override fun delete(alias: String) {
            val ks = keyStore()
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        }
        override fun aliases(): List<String> =
            keyStore().aliases().toList().filter { it == PENDING_SEED_KEY_ALIAS || it.startsWith("$PENDING_SEED_KEY_ALIAS.") }
    }

    /** Flow ids whose cleanup failed: never loaded again, across restarts. Kept outside noBackupFilesDir. */
    private val pendingTombstones = context.getSharedPreferences("keyring_pending_tombstones", Context.MODE_PRIVATE)

    private val dir: File = context.noBackupFilesDir
    private val layout = SubkeyFileLayout(dir, KeystoreAliases, crashPoint)
    private val pendingFile = File(dir, PENDING_SEED_FILENAME)
    private val pendingMetaFile = File(dir, PENDING_META_FILENAME)
    private val pendingLock = ReentrantLock()

    override fun reconcile() = layout.reconcile()

    override fun hasCachedSubkey(): Boolean = layout.readActive() != null

    override fun activeScope(): KeyringSubkeyScope? =
        layout.readActive()?.let { (_, metaBytes, _) -> runCatching { parseScope(metaBytes) }.getOrNull() }

    internal fun activeSubkeyFileForTest(): File? =
        layout.activeOwner()?.let { File(dir, "${SubkeyFileLayout.PREFIX}$it.bin") }

    override fun beginLoad(account: KeyringAccount): SubkeyLoadStart {
        val (owner, metaBytes, wire) = layout.readActive() ?: return SubkeyLoadStart.Missing
        val scope = runCatching { parseScope(metaBytes) }.getOrNull() ?: return SubkeyLoadStart.Invalidated
        if (!scope.matchesAccount(account.issuer, account.orgId, account.subject, account.clientId)) {
            return SubkeyLoadStart.ScopeMismatch
        }
        if (wire.size != RECORD_BYTES || wire[0] != RECORD_VERSION) return SubkeyLoadStart.Invalidated
        val inner = ByteBuffer.allocate(wire.size).put(IV_BYTES.toByte()).put(wire, 1, wire.size - 1).array()
        val requireAuth = requireDeviceLockProvider()
        val ks = cipherFor(owner, requireAuth)
        val aad = scope.aad(context.packageName)
        val (cipher, ciphertext) = try {
            ks.initDecryptCipher(inner)
        } catch (e: Exception) {
            return when {
                e is KeyPermanentlyInvalidatedException || e is AEADBadTagException -> SubkeyLoadStart.Invalidated
                isDeviceAuthOrLockError(e) && runCatching { ks.hasKey() }.getOrDefault(false) ->
                    SubkeyLoadStart.AuthenticationRequired
                else -> SubkeyLoadStart.Invalidated
            }
        }
        return SubkeyLoadStart.Ready(
            SubkeyOpenRequest {
                val plain = try {
                    if (requireAuth) {
                        val auth = authenticateCipher ?: return@SubkeyOpenRequest SubkeyOpenResult.AuthenticationRequired
                        auth(cipher, aad, ciphertext)?.second ?: return@SubkeyOpenRequest SubkeyOpenResult.AuthenticationRequired
                    } else {
                        cipher.updateAAD(aad)
                        cipher.doFinal(ciphertext)
                    }
                } catch (e: Exception) {
                    if (e is kotlinx.coroutines.CancellationException) throw e
                    return@SubkeyOpenRequest when {
                        e is KeyPermanentlyInvalidatedException || e is AEADBadTagException -> SubkeyOpenResult.Invalidated
                        isDeviceAuthOrLockError(e) -> SubkeyOpenResult.AuthenticationRequired
                        else -> SubkeyOpenResult.Invalidated
                    }
                }
                if (plain.size != KeyringProtocol.SUBKEY_BYTES) {
                    plain.fill(0)
                    SubkeyOpenResult.Invalidated
                } else {
                    SubkeyOpenResult.Loaded(scope, plain)
                }
            },
        )
    }

    override fun beginSeal(scope: KeyringSubkeyScope): SubkeySealRequest {
        val owner = UUID.randomUUID().toString()
        val requireAuth = requireDeviceLockProvider()
        val ks = cipherFor(owner, requireAuth)
        val cipher = try {
            ks.initEncryptCipher()
        } catch (e: Exception) {
            runCatching { ks.deleteKey() }
            throw mapSaveError(e)
        }
        val aad = scope.aad(context.packageName)
        return object : SubkeySealRequest {
            override val ownerId: String = owner

            override suspend fun seal(subkey: ByteArray): SealedSubkey {
                require(subkey.size == KeyringProtocol.SUBKEY_BYTES) { "Subkey must be 32 bytes." }
                val inner = try {
                    if (requireAuth) {
                        val auth = authenticateCipher ?: throw KeyringUserAuthRequiredException(AUTH_PROMPT_REASON)
                        val (iv, ct) = auth(cipher, aad, subkey) ?: throw KeyringUserAuthRequiredException(AUTH_PROMPT_REASON)
                        ks.packSealed(iv ?: throw KeyringUserAuthRequiredException("Authenticated cipher returned no IV."), ct)
                    } else {
                        ks.finishSeal(cipher, subkey, aad)
                    }
                } catch (e: Exception) {
                    if (e is kotlinx.coroutines.CancellationException) throw e
                    throw mapSaveError(e)
                }
                // Wire format drops the IV-length byte: 0x01 || iv || ct || tag.
                val record = ByteBuffer.allocate(inner.size).put(RECORD_VERSION).put(inner, 1, inner.size - 1).array()
                inner.fill(0)
                return SealedSubkey(owner, scope, record)
            }
        }
    }

    override fun commit(sealed: SealedSubkey) {
        layout.commit(sealed.ownerId, scopeJson(sealed.scope), sealed.record)
    }

    override fun discard(ownerId: String) = layout.discard(ownerId)

    override fun wipe(): Boolean = layout.wipe()

    override fun savePendingFlow(flow: PendingNativeFlow): Unit = pendingLock.withLock {
        val meta = JSONObject()
            .put("origin", flow.origin)
            .put("pin", flow.pin ?: "")
            .put("expected_issuer", flow.expectedIssuer)
            .put("expected_client_id", flow.expectedClientId)
            .put("redirect_uri", flow.redirectUri)
            .put("state", flow.state)
            .put("keyring_pk", flow.keyringPk)
            .put("expires_at_ms", flow.expiresAtMs)
            .put("fresh", flow.fresh)
            .put("after_removal", flow.afterRemoval)
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        // A fresh id and Keystore key per flow, so one flow's leftovers can never open another's.
        runCatching { clearPendingFlowLocked() }
        val flowId = UUID.randomUUID().toString()
        val metaWithId = JSONObject(String(meta, StandardCharsets.UTF_8)).put("flow_id", flowId).toString().toByteArray(StandardCharsets.UTF_8)
        val secretJson = JSONObject()
            .put("seed", KeyringProtocol.encodeBase64UrlNoPad(flow.seed))
            .put("code_verifier", flow.codeVerifier)
            .put("code_challenge", flow.codeChallenge)
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        try {
            val aad = pendingAad(flow.state, flow.keyringPk)
            val sealed = pendingCipher(flowId).seal(secretJson, aad)
            atomicWrite(pendingMetaFile, metaWithId)
            atomicWrite(pendingFile, sealed)
        } finally {
            secretJson.fill(0)
        }
    }

    override fun loadPendingFlow(nowMs: Long): PendingNativeFlow? = pendingLock.withLock {
        if (!pendingFile.exists() || !pendingMetaFile.exists()) return null
        return try {
            val meta = JSONObject(String(pendingMetaFile.readBytes(), StandardCharsets.UTF_8))
            val expiresAtMs = meta.getLong("expires_at_ms")
            if (expiresAtMs <= nowMs) {
                runCatching { clearPendingFlowLocked() }
                return null
            }
            val flowId = meta.getString("flow_id")
            if (isTombstoned(flowId)) return null
            val state = meta.getString("state")
            val keyringPk = meta.getString("keyring_pk")
            val raw = pendingCipher(flowId).open(pendingFile.readBytes(), pendingAad(state, keyringPk))
            try {
                val sec = JSONObject(String(raw, StandardCharsets.UTF_8))
                val seed = KeyringProtocol.decodeStrictBase64UrlNoPad(sec.getString("seed"))
                    ?: run {
                        runCatching { clearPendingFlowLocked() }
                        return null
                    }
                PendingNativeFlow(
                    origin = meta.getString("origin"),
                    pin = meta.optString("pin", "").ifBlank { null },
                    expectedIssuer = meta.getString("expected_issuer"),
                    expectedClientId = meta.getString("expected_client_id"),
                    redirectUri = meta.getString("redirect_uri"),
                    state = state,
                    keyringPk = keyringPk,
                    seed = seed,
                    codeVerifier = sec.getString("code_verifier"),
                    codeChallenge = sec.getString("code_challenge"),
                    expiresAtMs = expiresAtMs,
                    fresh = meta.optBoolean("fresh", false),
                    afterRemoval = meta.optBoolean("after_removal", false),
                )
            } finally {
                raw.fill(0)
            }
        } catch (_: Exception) {
            runCatching { clearPendingFlowLocked() }
            null
        }
    }

    override fun clearPendingFlow(): Unit = pendingLock.withLock {
        clearPendingFlowLocked()
    }

    /**
     * Deletes the pending sign-in. If a file survives, the Keystore key that seals its seed is
     * destroyed so the leftover can never be opened, and the failure is reported.
     */
    /**
     * Deletes the pending sign-in: both files and every pending-seed key, then checks they are
     * gone. If anything survives, the flow is tombstoned durably (it is never loaded again, even
     * after a restart) and the failure is reported.
     */
    private fun clearPendingFlowLocked() {
        val flowId = runCatching {
            JSONObject(String(pendingMetaFile.readBytes(), StandardCharsets.UTF_8)).optString("flow_id", "")
        }.getOrNull()?.takeIf { it.isNotBlank() }
        pendingFile.delete()
        pendingMetaFile.delete()
        runCatching { pendingKeys.aliases().forEach { runCatching { pendingKeys.delete(it) } } }
        val keysLeft = runCatching { pendingKeys.aliases().isNotEmpty() }.getOrDefault(true)
        if (pendingFile.exists() || pendingMetaFile.exists() || keysLeft) {
            flowId?.let { id ->
                val now = pendingTombstones.getStringSet(TOMBSTONES, emptySet()).orEmpty()
                pendingTombstones.edit().putStringSet(TOMBSTONES, now + id).commit()
            }
            throw java.io.IOException("Could not delete the pending sign-in.")
        }
    }

    private fun isTombstoned(flowId: String): Boolean =
        flowId in pendingTombstones.getStringSet(TOMBSTONES, emptySet()).orEmpty()

    private fun cipherFor(owner: String, requireAuth: Boolean) = KeystoreCipher(
        alias = "$SUBKEY_KEY_ALIAS.$owner",
        unlockedDeviceRequired = true,
        userAuthenticationRequired = requireAuth,
    )

    private fun pendingCipher(flowId: String): KeystoreCipher = KeystoreCipher(
        alias = "$PENDING_SEED_KEY_ALIAS.$flowId",
        unlockedDeviceRequired = true,
        userAuthenticationRequired = false,
    )

    private fun mapSaveError(e: Exception): Exception = when {
        e is KeyringUserAuthRequiredException -> e
        e is UserNotAuthenticatedException || isDeviceAuthOrLockError(e) ->
            KeyringUserAuthRequiredException("Device unlock confirmation is required to protect your encryption key.", e)
        generateSequence<Throwable>(e) { it.cause }.any { it.message.orEmpty().contains("Secure lock screen", ignoreCase = true) } ->
            IllegalStateException(
                "Set a device PIN, pattern, password, or biometric lock in Android settings to protect your encryption key.",
                e,
            )
        else -> e
    }

    private fun scopeJson(scope: KeyringSubkeyScope): ByteArray = JSONObject()
        .put("issuer", scope.issuer)
        .put("org_id", scope.orgId)
        .put("user_id", scope.userId)
        .put("client_id", scope.clientId)
        .put("keyring_version", scope.keyringVersion)
        .put("key_version", scope.keyVersion)
        .toString()
        .toByteArray(StandardCharsets.UTF_8)

    private fun parseScope(bytes: ByteArray): KeyringSubkeyScope {
        val j = JSONObject(String(bytes, StandardCharsets.UTF_8))
        return KeyringSubkeyScope(
            issuer = j.getString("issuer"),
            orgId = j.getString("org_id"),
            userId = j.getString("user_id"),
            clientId = j.getString("client_id"),
            keyringVersion = j.getString("keyring_version"),
            keyVersion = j.getInt("key_version"),
        )
    }

    private fun isDeviceAuthOrLockError(t: Throwable): Boolean {
        var cur: Throwable? = t
        while (cur != null) {
            if (cur is UserNotAuthenticatedException) return true
            val msg = cur.message.orEmpty()
            if (msg.contains("User not authenticated", ignoreCase = true) ||
                msg.contains("DEVICE_LOCKED", ignoreCase = true) ||
                msg.contains("Key user not authenticated", ignoreCase = true)
            ) {
                return true
            }
            cur = cur.cause
        }
        return false
    }

    private fun pendingAad(state: String, keyringPk: String): ByteArray =
        "keyring-pending-seed/v1|$state|$keyringPk".toByteArray(StandardCharsets.UTF_8)

    private fun atomicWrite(target: File, bytes: ByteArray) {
        dir.mkdirs()
        val tmp = File(dir, "${target.name}.tmp")
        FileOutputStream(tmp).use { fos ->
            fos.write(bytes)
            fos.fd.sync()
        }
        if (!tmp.renameTo(target)) {
            tmp.delete()
            throw java.io.IOException("Could not replace ${target.name}.")
        }
    }

    private object KeystoreAliases : SubkeyAliases {
        private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

        override fun delete(ownerId: String) {
            val ks = keyStore()
            val alias = "$SUBKEY_KEY_ALIAS.$ownerId"
            if (ks.containsAlias(alias)) ks.deleteEntry(alias)
        }

        override fun ownerIds(): List<String> =
            keyStore().aliases().toList().filter { it.startsWith("$SUBKEY_KEY_ALIAS.") }.map { it.removePrefix("$SUBKEY_KEY_ALIAS.") }

        override fun deleteLegacy() {
            val ks = keyStore()
            if (ks.containsAlias(SUBKEY_KEY_ALIAS)) ks.deleteEntry(SUBKEY_KEY_ALIAS)
        }

        override fun hasLegacyAlias(): Boolean = keyStore().containsAlias(SUBKEY_KEY_ALIAS)
    }

    companion object {
        const val SUBKEY_KEY_ALIAS = "org.kysecurity.messages.keyring_subkey.v1"
        const val PENDING_SEED_KEY_ALIAS = "org.kysecurity.messages.keyring_pending_seed.v1"
        private const val TOMBSTONES = "tombstones"
        const val PENDING_SEED_FILENAME = "keyring-pending-seed.bin"
        const val PENDING_META_FILENAME = "keyring-pending-seed-meta.json"
        private const val AUTH_PROMPT_REASON = "Confirm your device lock to protect encryption keys, then try again."
        private const val RECORD_VERSION: Byte = 0x01
        private const val IV_BYTES = 12
        private const val RECORD_BYTES = 1 + IV_BYTES + KeyringProtocol.SUBKEY_BYTES + 16
    }
}

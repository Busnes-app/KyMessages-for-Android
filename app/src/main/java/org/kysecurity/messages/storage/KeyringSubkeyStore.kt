package org.kysecurity.messages.storage

import android.content.Context
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import org.json.JSONObject
import org.kysecurity.messages.core.keyring.KeyringProtocol
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.core.keyring.KeyringUserAuthRequiredException
import org.kysecurity.messages.core.keyring.KeyringVault
import org.kysecurity.messages.core.keyring.PendingNativeFlow
import org.kysecurity.messages.core.keyring.SubkeyLoadResult
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import javax.crypto.AEADBadTagException

/**
 * Hardware-backed Android Keystore storage for the 32-byte keyring subkey and transient
 * pending X-Wing seed (spec §3.2, §4):
 * - Dedicated AES-256-GCM alias (`org.kysecurity.messages.keyring_subkey.v1`), StrongBox with
 *   TEE fallback, **`setUnlockedDeviceRequired(true)`** (API 28+; minSdk is 31), and opt-in
 *   `setUserAuthenticationRequired` (D1 toggle).
 * - Atomic writes (`*.tmp` -> `fsync` -> rename) exclusively under `context.noBackupFilesDir`.
 * - Subkey file format: `0x01 || iv[12] || AES-256-GCM(subkey[32]) || tag[16]`, AAD = canonical
 *   JSON `["ky-android-keyring-cache/1", packageName, issuer, org_id, user_id, client_id,
 *   keyring_version, key_version]`.
 * - Scope mismatch or `KeyPermanentlyInvalidatedException` deletes the file & alias and fails
 *   closed (never silently regenerates an account key).
 */
class KeyringSubkeyStore(
    private val context: Context,
    private val requireDeviceLockProvider: () -> Boolean = { false },
) : KeyringVault {
    private val dir: File = context.noBackupFilesDir
    private val subkeyFile = File(dir, SUBKEY_FILENAME)
    private val metaFile = File(dir, META_FILENAME)
    private val pendingFile = File(dir, PENDING_SEED_FILENAME)
    private val pendingMetaFile = File(dir, PENDING_META_FILENAME)

    private fun subkeyCipher(): KeystoreCipher = KeystoreCipher(
        alias = SUBKEY_KEY_ALIAS,
        unlockedDeviceRequired = true,
        userAuthenticationRequired = requireDeviceLockProvider(),
    )

    private fun pendingCipher(): KeystoreCipher = KeystoreCipher(
        alias = PENDING_SEED_KEY_ALIAS,
        unlockedDeviceRequired = true,
        userAuthenticationRequired = false,
    )

    @Synchronized
    override fun saveSubkey(scope: KeyringSubkeyScope, subkey: ByteArray) {
        require(subkey.size == KeyringProtocol.SUBKEY_BYTES) { "Subkey must be 32 bytes." }
        val cipher = subkeyCipher()
        val aad = scope.aad(context.packageName)
        val inner = try {
            cipher.seal(subkey, aad)
        } catch (e: UserNotAuthenticatedException) {
            throw KeyringUserAuthRequiredException(
                "Device unlock confirmation is required to protect your encryption key.",
                e,
            )
        } catch (e: Exception) {
            if (isDeviceAuthOrLockError(e)) {
                throw KeyringUserAuthRequiredException(
                    "Device unlock confirmation is required to protect your encryption key.",
                    e,
                )
            }
            throw e
        }
        // Format: 0x01 || iv[12] || ct[32] || tag[16] (inner is ivLen[1](=12) || iv[12] || ct || tag)
        val wire = ByteBuffer.allocate(1 + (inner.size - 1))
            .put(RECORD_VERSION)
            .put(inner, 1, inner.size - 1)
            .array()
        val metaJson = JSONObject()
            .put("issuer", scope.issuer)
            .put("org_id", scope.orgId)
            .put("user_id", scope.userId)
            .put("client_id", scope.clientId)
            .put("keyring_version", scope.keyringVersion)
            .put("key_version", scope.keyVersion)
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        atomicWrite(metaFile, metaJson)
        atomicWrite(subkeyFile, wire)
    }

    @Synchronized
    override fun loadSubkey(
        expectedIssuer: String,
        expectedOrgId: String,
        expectedUserId: String,
        expectedClientId: String,
    ): SubkeyLoadResult {
        if (!subkeyFile.exists() || !metaFile.exists()) return SubkeyLoadResult.Missing
        val scope = try {
            val j = JSONObject(String(metaFile.readBytes(), StandardCharsets.UTF_8))
            KeyringSubkeyScope(
                issuer = j.getString("issuer"),
                orgId = j.getString("org_id"),
                userId = j.getString("user_id"),
                clientId = j.getString("client_id"),
                keyringVersion = j.getString("keyring_version"),
                keyVersion = j.getInt("key_version"),
            )
        } catch (_: Exception) {
            wipeSubkey()
            return SubkeyLoadResult.Invalidated
        }
        if (!scope.matchesAccount(expectedIssuer, expectedOrgId, expectedUserId, expectedClientId)) {
            wipeSubkey()
            return SubkeyLoadResult.ScopeMismatch
        }
        val wire = try {
            subkeyFile.readBytes()
        } catch (_: Exception) {
            return SubkeyLoadResult.Missing
        }
        if (wire.size != 1 + 12 + KeyringProtocol.SUBKEY_BYTES + 16 || wire[0] != RECORD_VERSION) {
            wipeSubkey()
            return SubkeyLoadResult.Invalidated
        }
        val inner = ByteBuffer.allocate(1 + (wire.size - 1))
            .put(12.toByte())
            .put(wire, 1, wire.size - 1)
            .array()
        return try {
            val plain = subkeyCipher().open(inner, scope.aad(context.packageName))
            if (plain.size != KeyringProtocol.SUBKEY_BYTES) {
                plain.fill(0)
                wipeSubkey()
                SubkeyLoadResult.Invalidated
            } else {
                SubkeyLoadResult.Loaded(scope, plain)
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            wipeSubkey()
            SubkeyLoadResult.Invalidated
        } catch (_: AEADBadTagException) {
            wipeSubkey()
            SubkeyLoadResult.Invalidated
        } catch (_: UserNotAuthenticatedException) {
            // Do NOT wipe: the D1 auth window expired or device needs biometric/PIN confirmation.
            SubkeyLoadResult.AuthenticationRequired
        } catch (e: Exception) {
            if (isDeviceAuthOrLockError(e) && runCatching { subkeyCipher().hasKey() }.getOrDefault(false)) {
                // Device is locked or needs fresh user auth; preserve cached subkey for prompt/retry.
                SubkeyLoadResult.AuthenticationRequired
            } else {
                wipeSubkey()
                SubkeyLoadResult.Invalidated
            }
        }
    }

    @Synchronized
    override fun hasCachedSubkey(): Boolean = subkeyFile.exists() && metaFile.exists()

    @Synchronized
    override fun wipeSubkey() {
        subkeyFile.delete()
        metaFile.delete()
        runCatching { subkeyCipher().deleteKey() }
    }

    /**
     * Rotates the Keystore key when the user toggles D1 "Require device lock for encryption key".
     * Caller re-seals if an unlocked subkey is available, or wipes so the next unlock re-creates it.
     */
    @Synchronized
    fun recreateKeyForPolicyChange() {
        wipeSubkey()
    }

    @Synchronized
    override fun savePendingFlow(flow: PendingNativeFlow) {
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
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        val secretJson = JSONObject()
            .put("seed", KeyringProtocol.encodeBase64UrlNoPad(flow.seed))
            .put("code_verifier", flow.codeVerifier)
            .put("code_challenge", flow.codeChallenge)
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        try {
            val aad = pendingAad(flow.state, flow.keyringPk)
            val sealed = pendingCipher().seal(secretJson, aad)
            atomicWrite(pendingMetaFile, meta)
            atomicWrite(pendingFile, sealed)
        } finally {
            secretJson.fill(0)
        }
    }

    @Synchronized
    override fun loadPendingFlow(nowMs: Long): PendingNativeFlow? {
        if (!pendingFile.exists() || !pendingMetaFile.exists()) return null
        return try {
            val meta = JSONObject(String(pendingMetaFile.readBytes(), StandardCharsets.UTF_8))
            val expiresAtMs = meta.getLong("expires_at_ms")
            if (expiresAtMs <= nowMs) {
                clearPendingFlow()
                return null
            }
            val state = meta.getString("state")
            val keyringPk = meta.getString("keyring_pk")
            val raw = pendingCipher().open(pendingFile.readBytes(), pendingAad(state, keyringPk))
            try {
                val sec = JSONObject(String(raw, StandardCharsets.UTF_8))
                val seed = KeyringProtocol.decodeStrictBase64UrlNoPad(sec.getString("seed"))
                    ?: run {
                        clearPendingFlow()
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
                )
            } finally {
                raw.fill(0)
            }
        } catch (_: Exception) {
            clearPendingFlow()
            null
        }
    }

    @Synchronized
    override fun clearPendingFlow() {
        pendingFile.delete()
        pendingMetaFile.delete()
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
            FileOutputStream(target).use { fos ->
                fos.write(bytes)
                fos.fd.sync()
            }
            tmp.delete()
        }
    }

    companion object {
        const val SUBKEY_KEY_ALIAS = "org.kysecurity.messages.keyring_subkey.v1"
        const val PENDING_SEED_KEY_ALIAS = "org.kysecurity.messages.keyring_pending_seed.v1"
        const val SUBKEY_FILENAME = "keyring-subkey.bin"
        const val META_FILENAME = "keyring-subkey-meta.json"
        const val PENDING_SEED_FILENAME = "keyring-pending-seed.bin"
        const val PENDING_META_FILENAME = "keyring-pending-seed-meta.json"
        private const val RECORD_VERSION: Byte = 0x01
    }
}

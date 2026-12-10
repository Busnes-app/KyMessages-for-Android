package org.kysecurity.messages.storage

import android.content.Context
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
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
import javax.crypto.Cipher

/**
 * Hardware-backed Android Keystore storage for the 32-byte keyring subkey and transient
 * pending X-Wing seed (spec §3.2, §4):
 * - Dedicated AES-256-GCM alias (`org.kysecurity.messages.keyring_subkey.v1`), StrongBox with
 *   TEE fallback, **`setUnlockedDeviceRequired(true)`** (API 28+; minSdk is 31), and opt-in
 *   D1 `setUserAuthenticationRequired(true)` with timeout 0 driven through
 *   `BiometricPrompt.CryptoObject` (`authenticateCipher`).
 * - Atomic writes (`*.tmp` -> `fsync` -> rename) exclusively under `context.noBackupFilesDir`.
 * - Subkey file format: `0x01 || iv[12] || AES-256-GCM(subkey[32]) || tag[16]`, AAD = canonical
 *   JSON `["ky-android-keyring-cache/1", packageName, issuer, org_id, user_id, client_id,
 *   keyring_version, key_version]`.
 * - Scope mismatch or `KeyPermanentlyInvalidatedException` deletes the file & alias and fails
 *   closed (never silently regenerates an account key). Declining or lacking device auth under
 *   D1 NEVER wipes the cached subkey.
 */
class KeyringSubkeyStore(
    private val context: Context,
    private val requireDeviceLockProvider: () -> Boolean = { false },
    private val authenticateCipher: (suspend (cipher: Cipher, aad: ByteArray, input: ByteArray) -> Pair<ByteArray?, ByteArray>?)? = null,
) : KeyringVault {
    private val dir: File = context.noBackupFilesDir
    private val subkeyFile = File(dir, SUBKEY_FILENAME)
    private val metaFile = File(dir, META_FILENAME)
    private val pendingFile = File(dir, PENDING_SEED_FILENAME)
    private val pendingMetaFile = File(dir, PENDING_META_FILENAME)
    private val subkeyMutex = Mutex()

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

    override suspend fun saveSubkey(scope: KeyringSubkeyScope, subkey: ByteArray) = subkeyMutex.withLock {
        require(subkey.size == KeyringProtocol.SUBKEY_BYTES) { "Subkey must be 32 bytes." }
        val requireAuth = requireDeviceLockProvider()
        val ksCipher = KeystoreCipher(
            alias = SUBKEY_KEY_ALIAS,
            unlockedDeviceRequired = true,
            userAuthenticationRequired = requireAuth,
        )
        val aad = scope.aad(context.packageName)
        val inner = try {
            if (requireAuth) {
                val encCipher = ksCipher.initEncryptCipher()
                val auth = authenticateCipher
                    ?: throw KeyringUserAuthRequiredException(
                        "Confirm your device lock to protect encryption keys, then try again.",
                    )
                val pair = auth(encCipher, aad, subkey)
                    ?: throw KeyringUserAuthRequiredException(
                        "Confirm your device lock to protect encryption keys, then try again.",
                    )
                val iv = pair.first
                    ?: throw KeyringUserAuthRequiredException("Authenticated cipher returned no IV.")
                ksCipher.packSealed(iv, pair.second)
            } else {
                ksCipher.seal(subkey, aad)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: KeyringUserAuthRequiredException) {
            throw e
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
            if (e.message.orEmpty().contains("Secure lock screen", ignoreCase = true) ||
                e.cause?.message.orEmpty().contains("Secure lock screen", ignoreCase = true)
            ) {
                throw IllegalStateException(
                    "Set a device PIN, pattern, password, or biometric lock in Android settings to protect your encryption key.",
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

    override suspend fun loadSubkey(
        expectedIssuer: String,
        expectedOrgId: String,
        expectedUserId: String,
        expectedClientId: String,
    ): SubkeyLoadResult = subkeyMutex.withLock {
        if (!subkeyFile.exists() || !metaFile.exists()) return@withLock SubkeyLoadResult.Missing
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
            return@withLock SubkeyLoadResult.Invalidated
        }
        if (!scope.matchesAccount(expectedIssuer, expectedOrgId, expectedUserId, expectedClientId)) {
            wipeSubkey()
            return@withLock SubkeyLoadResult.ScopeMismatch
        }
        val wire = try {
            subkeyFile.readBytes()
        } catch (_: Exception) {
            return@withLock SubkeyLoadResult.Missing
        }
        if (wire.size != 1 + 12 + KeyringProtocol.SUBKEY_BYTES + 16 || wire[0] != RECORD_VERSION) {
            wipeSubkey()
            return@withLock SubkeyLoadResult.Invalidated
        }
        val inner = ByteBuffer.allocate(1 + (wire.size - 1))
            .put(12.toByte())
            .put(wire, 1, wire.size - 1)
            .array()
        val requireAuth = requireDeviceLockProvider()
        val ksCipher = KeystoreCipher(
            alias = SUBKEY_KEY_ALIAS,
            unlockedDeviceRequired = true,
            userAuthenticationRequired = requireAuth,
        )
        val aad = scope.aad(context.packageName)
        return@withLock try {
            val plain = if (requireAuth) {
                val (decCipher, ciphertext) = ksCipher.initDecryptCipher(inner)
                val auth = authenticateCipher ?: return@withLock SubkeyLoadResult.AuthenticationRequired
                val pair = auth(decCipher, aad, ciphertext)
                    ?: return@withLock SubkeyLoadResult.AuthenticationRequired
                pair.second
            } else {
                ksCipher.open(inner, aad)
            }
            if (plain.size != KeyringProtocol.SUBKEY_BYTES) {
                plain.fill(0)
                wipeSubkey()
                SubkeyLoadResult.Invalidated
            } else {
                SubkeyLoadResult.Loaded(scope, plain)
            }
        } catch (e: CancellationException) {
            // Never wipe on coroutine cancellation (e.g. LaunchedEffect restart or activity recreation).
            throw e
        } catch (_: KeyPermanentlyInvalidatedException) {
            wipeSubkey()
            SubkeyLoadResult.Invalidated
        } catch (_: AEADBadTagException) {
            wipeSubkey()
            SubkeyLoadResult.Invalidated
        } catch (_: UserNotAuthenticatedException) {
            // Do NOT wipe: device needs biometric/PIN CryptoObject confirmation.
            SubkeyLoadResult.AuthenticationRequired
        } catch (e: Exception) {
            if (isDeviceAuthOrLockError(e) && runCatching { ksCipher.hasKey() }.getOrDefault(false)) {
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

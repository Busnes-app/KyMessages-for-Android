package org.kysecurity.messages.storage

import android.content.Context
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import kotlinx.coroutines.CancellationException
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
import java.security.KeyStore
import java.util.UUID
import java.util.concurrent.locks.ReentrantLock
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import kotlin.concurrent.withLock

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
    private val activePointerFile = File(dir, ACTIVE_POINTER_FILENAME)
    private val legacySubkeyFile = File(dir, SUBKEY_FILENAME)
    private val legacyMetaFile = File(dir, META_FILENAME)
    private val pendingFile = File(dir, PENDING_SEED_FILENAME)
    private val pendingMetaFile = File(dir, PENDING_META_FILENAME)

    // Single lock serializing save, load, policy rotation, hasCachedSubkey, and wipe.
    // Never held across the suspendable BiometricPrompt callback; each save owns its own
    // unique ownerId (dedicated files + Keystore alias) and subkeyGeneration fences any
    // in-flight prompt so stale cleanup can NEVER delete a newer valid cache or alias.
    private val subkeyLock = ReentrantLock()
    private var subkeyGeneration: Long = 0L
    private val pendingLock = ReentrantLock()

    private data class PreparedEncrypt(
        val startGen: Long,
        val ownerId: String,
        val ksCipher: KeystoreCipher,
        val encCipher: Cipher,
    )

    private data class PreparedDecrypt(
        val startGen: Long,
        val ownerId: String,
        val scope: KeyringSubkeyScope,
        val ksCipher: KeystoreCipher,
        val decCipher: Cipher,
        val ciphertext: ByteArray,
        val aad: ByteArray,
    )

    private fun aliasFor(ownerId: String): String = "$SUBKEY_KEY_ALIAS.$ownerId"

    private fun subkeyFileFor(ownerId: String): File = File(dir, "$OWNED_SUBKEY_PREFIX$ownerId.bin")

    private fun metaFileFor(ownerId: String): File = File(dir, "$OWNED_SUBKEY_PREFIX$ownerId.json")

    private fun newOwnerId(): String = UUID.randomUUID().toString()

    private fun activeOwnerIdLocked(): String? {
        if (!activePointerFile.exists()) return null
        return try {
            val id = JSONObject(String(activePointerFile.readBytes(), StandardCharsets.UTF_8))
                .optString("owner_id", "")
                .trim()
            id.takeIf { it.isNotEmpty() && OWNER_ID_REGEX.matches(it) }
        } catch (_: Exception) {
            null
        }
    }

    private fun writeActiveOwnerLocked(ownerId: String) {
        val bytes = JSONObject()
            .put("owner_id", ownerId)
            .toString()
            .toByteArray(StandardCharsets.UTF_8)
        atomicWrite(activePointerFile, bytes)
    }

    private fun deleteOwnerArtifactsLocked(ownerId: String) {
        subkeyFileFor(ownerId).delete()
        metaFileFor(ownerId).delete()
        runCatching {
            KeystoreCipher(
                alias = aliasFor(ownerId),
                unlockedDeviceRequired = true,
                userAuthenticationRequired = false,
            ).deleteKey()
        }
    }

    private fun deleteLegacyArtifactsLocked() {
        legacySubkeyFile.delete()
        legacyMetaFile.delete()
        runCatching {
            KeystoreCipher(
                alias = SUBKEY_KEY_ALIAS,
                unlockedDeviceRequired = true,
                userAuthenticationRequired = false,
            ).deleteKey()
        }
    }

    private fun pendingCipher(): KeystoreCipher = KeystoreCipher(
        alias = PENDING_SEED_KEY_ALIAS,
        unlockedDeviceRequired = true,
        userAuthenticationRequired = false,
    )

    private fun mapSaveError(e: Exception): Nothing {
        if (e is CancellationException) throw e
        if (e is KeyringUserAuthRequiredException) throw e
        if (e is UserNotAuthenticatedException || isDeviceAuthOrLockError(e)) {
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

    private fun commitOwnedSubkeyLocked(ownerId: String, scope: KeyringSubkeyScope, inner: ByteArray) {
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
        atomicWrite(metaFileFor(ownerId), metaJson)
        atomicWrite(subkeyFileFor(ownerId), wire)
        val previousOwner = activeOwnerIdLocked()
        writeActiveOwnerLocked(ownerId)
        subkeyGeneration++
        if (previousOwner != null && previousOwner != ownerId) {
            deleteOwnerArtifactsLocked(previousOwner)
        }
        deleteLegacyArtifactsLocked()
    }

    override suspend fun saveSubkey(scope: KeyringSubkeyScope, subkey: ByteArray) {
        require(subkey.size == KeyringProtocol.SUBKEY_BYTES) { "Subkey must be 32 bytes." }
        val aad = scope.aad(context.packageName)

        val prepared: PreparedEncrypt? = subkeyLock.withLock {
            val startGen = subkeyGeneration
            val ownerId = newOwnerId()
            val requireAuth = requireDeviceLockProvider()
            val ksCipher = KeystoreCipher(
                alias = aliasFor(ownerId),
                unlockedDeviceRequired = true,
                userAuthenticationRequired = requireAuth,
            )
            try {
                if (!requireAuth) {
                    val inner = ksCipher.seal(subkey, aad)
                    commitOwnedSubkeyLocked(ownerId, scope, inner)
                    return@withLock null
                }
                val encCipher = ksCipher.initEncryptCipher()
                PreparedEncrypt(startGen, ownerId, ksCipher, encCipher)
            } catch (e: Exception) {
                deleteOwnerArtifactsLocked(ownerId)
                mapSaveError(e)
            }
        }
        if (prepared == null) return

        // D1 CryptoObject prompt runs outside subkeyLock so concurrent wipe/save never deadlocks.
        val inner = try {
            val auth = authenticateCipher
                ?: throw KeyringUserAuthRequiredException(
                    "Confirm your device lock to protect encryption keys, then try again.",
                )
            val pair = auth(prepared.encCipher, aad, subkey)
                ?: throw KeyringUserAuthRequiredException(
                    "Confirm your device lock to protect encryption keys, then try again.",
                )
            val iv = pair.first
                ?: throw KeyringUserAuthRequiredException("Authenticated cipher returned no IV.")
            prepared.ksCipher.packSealed(iv, pair.second)
        } catch (e: Exception) {
            subkeyLock.withLock {
                deleteOwnerArtifactsLocked(prepared.ownerId)
            }
            mapSaveError(e)
        }

        subkeyLock.withLock {
            if (subkeyGeneration != prepared.startGen) {
                // Concurrent wipe, policy rotation, or newer save occurred while awaiting device
                // lock prompt: delete ONLY this stale save's own artifacts and alias so any newer
                // active cache and its Keystore alias survive untouched.
                deleteOwnerArtifactsLocked(prepared.ownerId)
                return@withLock
            }
            commitOwnedSubkeyLocked(prepared.ownerId, scope, inner)
        }
    }

    override suspend fun loadSubkey(
        expectedIssuer: String,
        expectedOrgId: String,
        expectedUserId: String,
        expectedClientId: String,
    ): SubkeyLoadResult {
        var immediateResult: SubkeyLoadResult? = null
        val prepared: PreparedDecrypt? = subkeyLock.withLock {
            val startGen = subkeyGeneration
            val ownerId = activeOwnerIdLocked()
            if (ownerId == null) {
                immediateResult = SubkeyLoadResult.Missing
                return@withLock null
            }
            val subkeyFile = subkeyFileFor(ownerId)
            val metaFile = metaFileFor(ownerId)
            if (!subkeyFile.exists() || !metaFile.exists()) {
                immediateResult = SubkeyLoadResult.Missing
                return@withLock null
            }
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
                wipeSubkeyLocked()
                immediateResult = SubkeyLoadResult.Invalidated
                return@withLock null
            }
            if (!scope.matchesAccount(expectedIssuer, expectedOrgId, expectedUserId, expectedClientId)) {
                wipeSubkeyLocked()
                immediateResult = SubkeyLoadResult.ScopeMismatch
                return@withLock null
            }
            val wire = try {
                subkeyFile.readBytes()
            } catch (_: Exception) {
                immediateResult = SubkeyLoadResult.Missing
                return@withLock null
            }
            if (wire.size != 1 + 12 + KeyringProtocol.SUBKEY_BYTES + 16 || wire[0] != RECORD_VERSION) {
                wipeSubkeyLocked()
                immediateResult = SubkeyLoadResult.Invalidated
                return@withLock null
            }
            val inner = ByteBuffer.allocate(1 + (wire.size - 1))
                .put(12.toByte())
                .put(wire, 1, wire.size - 1)
                .array()
            val requireAuth = requireDeviceLockProvider()
            val ksCipher = KeystoreCipher(
                alias = aliasFor(ownerId),
                unlockedDeviceRequired = true,
                userAuthenticationRequired = requireAuth,
            )
            val aad = scope.aad(context.packageName)
            try {
                if (!requireAuth) {
                    val plain = ksCipher.open(inner, aad)
                    if (plain.size != KeyringProtocol.SUBKEY_BYTES) {
                        plain.fill(0)
                        wipeSubkeyLocked()
                        immediateResult = SubkeyLoadResult.Invalidated
                    } else {
                        immediateResult = SubkeyLoadResult.Loaded(scope, plain)
                    }
                    return@withLock null
                }
                val (decCipher, ciphertext) = ksCipher.initDecryptCipher(inner)
                PreparedDecrypt(startGen, ownerId, scope, ksCipher, decCipher, ciphertext, aad)
            } catch (_: KeyPermanentlyInvalidatedException) {
                wipeSubkeyLocked()
                immediateResult = SubkeyLoadResult.Invalidated
                null
            } catch (_: AEADBadTagException) {
                wipeSubkeyLocked()
                immediateResult = SubkeyLoadResult.Invalidated
                null
            } catch (_: UserNotAuthenticatedException) {
                immediateResult = SubkeyLoadResult.AuthenticationRequired
                null
            } catch (e: Exception) {
                if (isDeviceAuthOrLockError(e) && runCatching { ksCipher.hasKey() }.getOrDefault(false)) {
                    immediateResult = SubkeyLoadResult.AuthenticationRequired
                } else {
                    wipeSubkeyLocked()
                    immediateResult = SubkeyLoadResult.Invalidated
                }
                null
            }
        }
        immediateResult?.let { return it }
        val ready = prepared ?: return SubkeyLoadResult.Missing

        // D1 CryptoObject prompt runs outside subkeyLock so concurrent wipeSubkey() never deadlocks.
        val plain = try {
            val auth = authenticateCipher ?: return SubkeyLoadResult.AuthenticationRequired
            val pair = auth(ready.decCipher, ready.aad, ready.ciphertext)
                ?: return SubkeyLoadResult.AuthenticationRequired
            pair.second
        } catch (e: CancellationException) {
            // Never wipe on coroutine cancellation (e.g. LaunchedEffect restart or activity recreation).
            throw e
        } catch (_: KeyPermanentlyInvalidatedException) {
            subkeyLock.withLock {
                if (subkeyGeneration == ready.startGen && activeOwnerIdLocked() == ready.ownerId) {
                    wipeSubkeyLocked()
                }
            }
            return SubkeyLoadResult.Invalidated
        } catch (_: AEADBadTagException) {
            subkeyLock.withLock {
                if (subkeyGeneration == ready.startGen && activeOwnerIdLocked() == ready.ownerId) {
                    wipeSubkeyLocked()
                }
            }
            return SubkeyLoadResult.Invalidated
        } catch (_: UserNotAuthenticatedException) {
            return SubkeyLoadResult.AuthenticationRequired
        } catch (e: Exception) {
            if (isDeviceAuthOrLockError(e) && runCatching { ready.ksCipher.hasKey() }.getOrDefault(false)) {
                return SubkeyLoadResult.AuthenticationRequired
            }
            subkeyLock.withLock {
                if (subkeyGeneration == ready.startGen && activeOwnerIdLocked() == ready.ownerId) {
                    wipeSubkeyLocked()
                }
            }
            return SubkeyLoadResult.Invalidated
        }

        return subkeyLock.withLock {
            if (subkeyGeneration != ready.startGen || activeOwnerIdLocked() != ready.ownerId) {
                // Concurrent wipe, policy rotation, or newer save invalidated this load while prompt was open.
                plain.fill(0)
                return@withLock SubkeyLoadResult.Missing
            }
            if (plain.size != KeyringProtocol.SUBKEY_BYTES) {
                plain.fill(0)
                wipeSubkeyLocked()
                SubkeyLoadResult.Invalidated
            } else {
                SubkeyLoadResult.Loaded(ready.scope, plain)
            }
        }
    }

    override fun hasCachedSubkey(): Boolean = subkeyLock.withLock {
        val ownerId = activeOwnerIdLocked() ?: return@withLock false
        subkeyFileFor(ownerId).exists() && metaFileFor(ownerId).exists()
    }

    internal fun activeSubkeyFileForTest(): File? = subkeyLock.withLock {
        val ownerId = activeOwnerIdLocked() ?: return@withLock null
        subkeyFileFor(ownerId)
    }

    override fun wipeSubkey() {
        subkeyLock.withLock {
            wipeSubkeyLocked()
        }
    }

    private fun wipeSubkeyLocked() {
        subkeyGeneration++
        val activeOwner = activeOwnerIdLocked()
        activePointerFile.delete()
        if (activeOwner != null) {
            deleteOwnerArtifactsLocked(activeOwner)
        }
        // Sweep any orphaned owned subkey files on disk along with their Keystore aliases.
        dir.listFiles()?.forEach { file ->
            val name = file.name
            if (name.startsWith(OWNED_SUBKEY_PREFIX) && (name.endsWith(".bin") || name.endsWith(".json"))) {
                val candidateId = name.removePrefix(OWNED_SUBKEY_PREFIX)
                    .removeSuffix(".bin")
                    .removeSuffix(".json")
                if (OWNER_ID_REGEX.matches(candidateId)) {
                    deleteOwnerArtifactsLocked(candidateId)
                } else {
                    file.delete()
                }
            }
        }
        // Also sweep any orphaned Keystore aliases left behind if the process died mid-prompt.
        runCatching {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val prefix = "$SUBKEY_KEY_ALIAS."
            val aliases = ks.aliases().toList()
            for (alias in aliases) {
                if (alias.startsWith(prefix)) {
                    runCatching { ks.deleteEntry(alias) }
                }
            }
        }
        deleteLegacyArtifactsLocked()
    }

    /**
     * Atomically applies a D1 policy change and wipes the Keystore key + wrapped subkey under
     * [subkeyLock] so in-flight loads/saves are fenced out and the next unlock wraps under the
     * new Keystore authentication policy.
     */
    fun recreateKeyForPolicyChange(applyPolicyChange: () -> Unit = {}) {
        subkeyLock.withLock {
            applyPolicyChange()
            wipeSubkeyLocked()
        }
    }

    override fun savePendingFlow(flow: PendingNativeFlow) = pendingLock.withLock {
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

    override fun loadPendingFlow(nowMs: Long): PendingNativeFlow? = pendingLock.withLock {
        if (!pendingFile.exists() || !pendingMetaFile.exists()) return null
        return try {
            val meta = JSONObject(String(pendingMetaFile.readBytes(), StandardCharsets.UTF_8))
            val expiresAtMs = meta.getLong("expires_at_ms")
            if (expiresAtMs <= nowMs) {
                clearPendingFlowLocked()
                return null
            }
            val state = meta.getString("state")
            val keyringPk = meta.getString("keyring_pk")
            val raw = pendingCipher().open(pendingFile.readBytes(), pendingAad(state, keyringPk))
            try {
                val sec = JSONObject(String(raw, StandardCharsets.UTF_8))
                val seed = KeyringProtocol.decodeStrictBase64UrlNoPad(sec.getString("seed"))
                    ?: run {
                        clearPendingFlowLocked()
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
            clearPendingFlowLocked()
            null
        }
    }

    override fun clearPendingFlow() = pendingLock.withLock {
        clearPendingFlowLocked()
    }

    private fun clearPendingFlowLocked() {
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
        const val ACTIVE_POINTER_FILENAME = "keyring-subkey-active.json"
        const val OWNED_SUBKEY_PREFIX = "keyring-subkey-gen-"
        const val SUBKEY_FILENAME = "keyring-subkey.bin"
        const val META_FILENAME = "keyring-subkey-meta.json"
        const val PENDING_SEED_FILENAME = "keyring-pending-seed.bin"
        const val PENDING_META_FILENAME = "keyring-pending-seed-meta.json"
        private val OWNER_ID_REGEX = Regex("""^[0-9a-fA-F-]{8,64}$""")
        private const val RECORD_VERSION: Byte = 0x01
    }
}

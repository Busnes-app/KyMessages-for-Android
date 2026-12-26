package org.kysecurity.messages.core.keyring

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import org.kysecurity.messages.core.PairPayload
import org.kysecurity.messages.core.crypto.XWing
import java.net.URI
import java.net.URLDecoder
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class KeyringBinding(
    val handoffExpected: Boolean,
    val issuer: String,
    val orgId: String,
    val userId: String,
    val clientId: String,
    val redirectUri: String,
    val code: String,
    val nonce: String,
    val keyringPk: String,
)

data class HandoffFragment(
    val kh: ByteArray,
    val khPk: String,
    val keyVersion: Int,
    val keyringVersion: String,
) {
    fun wipe() {
        kh.fill(0)
    }
}

data class PendingNativeFlow(
    val origin: String,
    val pin: String?,
    val expectedIssuer: String,
    val expectedClientId: String,
    val redirectUri: String,
    val state: String,
    val keyringPk: String,
    val seed: ByteArray,
    val codeVerifier: String,
    val codeChallenge: String,
    val expiresAtMs: Long,
    val fresh: Boolean = false,
    /** This device had been taken off the user's list when they started the sign-in: it verifies it again. */
    val afterRemoval: Boolean = false,
) {
    fun wipe() {
        seed.fill(0)
    }
}

sealed class CallbackParseResult {
    /** Missing or mismatched state, or wrong scheme/host/path: MUST NOT touch live pending seed. */
    data object Ignored : CallbackParseResult()

    data class OAuthError(
        val state: String,
        val error: String,
        val errorDescription: String,
    ) : CallbackParseResult()

    data class Success(
        val state: String,
        val code: String,
        val fragment: HandoffFragment?,
    ) : CallbackParseResult()

    data class FragmentRejected(
        val state: String,
        val code: KeyringErrorCode,
        val message: String,
    ) : CallbackParseResult()
}

data class ChatKeyringWrapSecrets(
    val master: ByteArray,
    val backup: ByteArray,
) {
    fun wipe() {
        master.fill(0)
        backup.fill(0)
    }
}

/**
 * Wave 3 native Android keyring handoff protocol matching KyIdentity-server, ky-primitives,
 * and ky-ui `src/keyring.js`. Zero Android imports so every vector and guard runs on the JVM.
 */
object KeyringProtocol {
    const val APP_NAME = "messages"
    const val CALLBACK_PATH = "/auth/android/callback"
    const val XWING_MARKER = "xwing:1"
    const val XWING_PK_B64_LEN = 1622
    const val XWING_PACKET_BYTES = 1 + XWing.ENCAPSULATION_BYTES + 32 + 16 // 1169
    const val SUBKEY_BYTES = 32

    /** Covers KyIdentity's 5m login + 10m handoff + 60s code + 60s binding + 60s margin. */
    const val SEED_TTL_MS = 18L * 60L * 1000L

    private val UUID_RE = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    private val B64URL_RE = Regex("^[A-Za-z0-9_-]+$")
    private val random = SecureRandom()

    fun generateEphemeralCredentials(): EphemeralCredentials {
        val seed = ByteArray(XWing.SEED_BYTES)
        random.nextBytes(seed)
        val priv = XWing.fromSeed(seed)
        val keyringPk = encodeBase64UrlNoPad(priv.publicKey.bytes)
        require(keyringPk.length == XWING_PK_B64_LEN) { "Unexpected X-Wing public key length: ${keyringPk.length}" }

        val verifierBytes = ByteArray(32)
        random.nextBytes(verifierBytes)
        val codeVerifier = encodeBase64UrlNoPad(verifierBytes)
        verifierBytes.fill(0)

        val digest = MessageDigest.getInstance("SHA-256")
            .digest(codeVerifier.toByteArray(StandardCharsets.US_ASCII))
        val codeChallenge = encodeBase64UrlNoPad(digest)
        return EphemeralCredentials(
            seed = seed,
            keyringPk = keyringPk,
            codeVerifier = codeVerifier,
            codeChallenge = codeChallenge,
        )
    }

    data class EphemeralCredentials(
        val seed: ByteArray,
        val keyringPk: String,
        val codeVerifier: String,
        val codeChallenge: String,
    ) {
        fun wipe() {
            seed.fill(0)
        }
    }

    /**
     * Validates an `authorize_url` returned by `POST /api/sso/kyidentity/native/start` before
     * storing the pending flow or opening Custom Tabs (spec §2.3 step 5).
     */
    fun assertNativeAuthorizeUrl(
        rawUrl: String,
        expectedIssuerOrigin: String,
        expectedRedirectUri: String,
        expectedKeyringPk: String,
        expectedCodeChallenge: String,
        expectedState: String,
        allowLoopbackHttp: Boolean = false,
    ): String {
        val uri = try {
            URI(rawUrl)
        } catch (e: Exception) {
            throw KeyringException(KeyringErrorCode.INVALID_AUTHORIZE_URL, "Malformed authorize URL.", e)
        }
        val issuer = try {
            URI(expectedIssuerOrigin)
        } catch (e: Exception) {
            throw KeyringException(KeyringErrorCode.INVALID_AUTHORIZE_URL, "Malformed issuer origin.", e)
        }
        val scheme = uri.scheme?.lowercase() ?: ""
        val issuerScheme = issuer.scheme?.lowercase() ?: ""
        val allowedScheme = scheme == "https" || (allowLoopbackHttp && scheme == "http" && isLoopback(PairPayload.hostPort(uri)?.first))
        if (!allowedScheme || scheme != issuerScheme) {
            throw KeyringException(KeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL scheme rejected.")
        }
        if (uri.userInfo != null || uri.rawFragment != null) {
            throw KeyringException(KeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL must not contain credentials or fragment.")
        }
        if (!originEquals(uri, issuer)) {
            throw KeyringException(KeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL origin does not match issuer.")
        }
        val params = try {
            parseQueryMulti(uri.rawQuery)
        } catch (e: IllegalArgumentException) {
            throw KeyringException(KeyringErrorCode.INVALID_AUTHORIZE_URL, "Malformed query encoding in authorize URL.", e)
        }
        fun single(name: String): String {
            val values = params[name]
            if (values == null || values.size != 1 || values[0].isEmpty()) {
                throw KeyringException(KeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL missing single $name.")
            }
            return values[0]
        }
        if (single("keyring_pk") != expectedKeyringPk) {
            throw KeyringException(KeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL keyring_pk mismatch.")
        }
        if (single("code_challenge") != expectedCodeChallenge) {
            throw KeyringException(KeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL code_challenge mismatch.")
        }
        if (single("code_challenge_method") != "S256") {
            throw KeyringException(KeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL must use S256 PKCE.")
        }
        if (single("redirect_uri") != expectedRedirectUri) {
            throw KeyringException(KeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL redirect_uri mismatch.")
        }
        if (single("state") != expectedState) {
            throw KeyringException(KeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL state mismatch.")
        }
        val prompts = params["prompt"].orEmpty()
        if (prompts.any { p -> p.split(' ').any { it.equals("none", ignoreCase = true) } }) {
            throw KeyringException(KeyringErrorCode.INVALID_AUTHORIZE_URL, "Authorize URL must not use prompt=none.")
        }
        return rawUrl
    }

    /**
     * Parses an App Link callback URI delivered to `KeyringCallbackActivity` (spec §2.3 step 6).
     *
     * Security invariant: checks scheme/host/path AND constant-time `state` equality BEFORE
     * returning anything other than [CallbackParseResult.Ignored], so a forged Intent sent to the
     * exported callback Activity can never wipe a live pending seed.
     */
    fun parseCallbackUri(
        rawUri: String?,
        expectedHost: String,
        expectedPath: String = CALLBACK_PATH,
        expectedState: String?,
        allowLoopbackHttp: Boolean = false,
    ): CallbackParseResult {
        if (rawUri.isNullOrBlank() || expectedState.isNullOrBlank()) return CallbackParseResult.Ignored
        // Split fragment before URI parsing so a malformed percent-escape inside `#...` still
        // validates scheme/host/path/state first and maps to FragmentRejected (never crashing
        // and never touching a live seed when state does not match).
        val hashIdx = rawUri.indexOf('#')
        val basePart = if (hashIdx >= 0) rawUri.substring(0, hashIdx) else rawUri
        val rawFragment = if (hashIdx >= 0) rawUri.substring(hashIdx + 1) else null
        val uri = try {
            URI(basePart)
        } catch (_: Exception) {
            return CallbackParseResult.Ignored
        }
        val scheme = uri.scheme?.lowercase() ?: return CallbackParseResult.Ignored
        val schemeOk = scheme == "https" || (allowLoopbackHttp && scheme == "http" && isLoopback(PairPayload.hostPort(uri)?.first))
        if (!schemeOk) return CallbackParseResult.Ignored
        // The declared callback host exactly: an alternate spelling is ignored, never accepted.
        if (!uri.host.equals(expectedHost, ignoreCase = true)) return CallbackParseResult.Ignored
        if (uri.rawPath != expectedPath) return CallbackParseResult.Ignored

        val query = try {
            parseQueryMulti(uri.rawQuery)
        } catch (_: IllegalArgumentException) {
            return CallbackParseResult.Ignored
        }
        val states = query["state"]
        if (states == null || states.size != 1) return CallbackParseResult.Ignored
        val gotState = states[0]
        if (!MessageDigest.isEqual(
                gotState.toByteArray(StandardCharsets.UTF_8),
                expectedState.toByteArray(StandardCharsets.UTF_8),
            )
        ) {
            return CallbackParseResult.Ignored
        }

        val errors = query["error"]
        if (errors != null && errors.isNotEmpty()) {
            val err = errors.firstOrNull().orEmpty().ifBlank { "access_denied" }
            val desc = query["error_description"]?.firstOrNull().orEmpty()
            return CallbackParseResult.OAuthError(gotState, err, desc)
        }

        val codes = query["code"]
        if (codes == null || codes.size != 1 || codes[0].isBlank()) {
            return CallbackParseResult.FragmentRejected(
                gotState,
                KeyringErrorCode.INVALID_FRAGMENT,
                "Missing authorization code in callback.",
            )
        }
        val code = codes[0]
        if (rawFragment.isNullOrEmpty()) {
            return CallbackParseResult.Success(gotState, code, fragment = null)
        }

        val fragParams = try {
            parseQueryMulti(rawFragment)
        } catch (_: IllegalArgumentException) {
            return CallbackParseResult.FragmentRejected(
                gotState,
                KeyringErrorCode.INVALID_FRAGMENT,
                "Malformed percent-encoding in keyring fragment.",
            )
        }
        val khValues = fragParams["kh"]
        val pkValues = fragParams["kh_pk"]
        val kvValues = fragParams["kh_kv"]
        val rvValues = fragParams["kh_rv"]
        if (khValues == null && pkValues == null && kvValues == null && rvValues == null) {
            return CallbackParseResult.Success(gotState, code, fragment = null)
        }
        if (khValues?.size != 1 || pkValues?.size != 1 || kvValues?.size != 1 || rvValues?.size != 1) {
            return CallbackParseResult.FragmentRejected(
                gotState,
                KeyringErrorCode.INVALID_FRAGMENT,
                "Incomplete or duplicate keyring fragment parameters.",
            )
        }
        val khPk = pkValues[0]
        if (khPk != XWING_MARKER) {
            return CallbackParseResult.FragmentRejected(
                gotState,
                KeyringErrorCode.DOWNGRADE_REFUSED,
                "Refusing non-X-Wing keyring handoff ($khPk).",
            )
        }
        val kv = kvValues[0].toIntOrNull()
        if (kv == null || kv < 1) {
            return CallbackParseResult.FragmentRejected(
                gotState,
                KeyringErrorCode.INVALID_FRAGMENT,
                "Invalid keyring key version.",
            )
        }
        val rv = rvValues[0]
        if (!UUID_RE.matches(rv)) {
            return CallbackParseResult.FragmentRejected(
                gotState,
                KeyringErrorCode.INVALID_FRAGMENT,
                "Invalid keyring version identifier.",
            )
        }
        val khRaw = decodeStrictBase64UrlNoPad(khValues[0])
            ?: return CallbackParseResult.FragmentRejected(
                gotState,
                KeyringErrorCode.INVALID_FRAGMENT,
                "Malformed base64url keyring packet.",
            )
        if (khRaw.size != XWING_PACKET_BYTES || khRaw[0] != XWing.VERSION) {
            khRaw.fill(0)
            return CallbackParseResult.FragmentRejected(
                gotState,
                KeyringErrorCode.DOWNGRADE_REFUSED,
                "Unexpected keyring packet length or version.",
            )
        }
        return CallbackParseResult.Success(
            state = gotState,
            code = code,
            fragment = HandoffFragment(
                kh = khRaw,
                khPk = khPk,
                keyVersion = kv,
                keyringVersion = rv,
            ),
        )
    }

    /**
     * Verifies server-claimed binding coordinates against local expectations, builds canonical `H`,
     * and opens the X-Wing `#kh=` packet into the 32-byte app subkey.
     */
    fun openHandoffPacket(
        seed: ByteArray,
        binding: KeyringBinding,
        fragment: HandoffFragment,
        expectedIssuer: String,
        expectedClientId: String,
        expectedRedirectUri: String,
        expectedKeyringPk: String,
    ): ByteArray {
        if (binding.issuer != expectedIssuer ||
            binding.clientId != expectedClientId ||
            binding.redirectUri != expectedRedirectUri ||
            binding.keyringPk != expectedKeyringPk
        ) {
            throw KeyringException(KeyringErrorCode.DECRYPT_FAILED, "Keyring binding coordinates do not match.")
        }
        if (fragment.khPk != XWING_MARKER || fragment.kh.size != XWING_PACKET_BYTES || fragment.kh[0] != XWing.VERSION) {
            throw KeyringException(KeyringErrorCode.DOWNGRADE_REFUSED, "Refusing non-X-Wing handoff packet.")
        }
        val (info, aad) = CanonicalTranscript.handoffTranscript(binding, fragment.keyVersion, fragment.keyringVersion)
        val priv = try {
            XWing.fromSeed(seed)
        } catch (e: Exception) {
            throw KeyringException(KeyringErrorCode.SEED_MISSING, "Invalid X-Wing seed.", e)
        }
        val subkey = try {
            XWing.open(priv, info, aad, fragment.kh)
        } catch (e: Exception) {
            throw KeyringException(KeyringErrorCode.DECRYPT_FAILED, "Could not open keyring handoff packet.", e)
        }
        if (subkey.size != SUBKEY_BYTES) {
            subkey.fill(0)
            throw KeyringException(KeyringErrorCode.DECRYPT_FAILED, "Unexpected subkey length: ${subkey.size}")
        }
        return subkey
    }

    fun wrapInfo(app: String, orgId: String, userId: String, purpose: String, keyVersion: Int): ByteArray {
        require(keyVersion >= 1) { "Invalid key version" }
        for (part in listOf(app, orgId, userId, purpose)) {
            if (part.isEmpty() || part.indexOf('\u0000') >= 0) {
                throw KeyringException(KeyringErrorCode.INVALID_TRANSCRIPT, "Invalid wrapInfo field.")
            }
            CanonicalTranscript.requireValidString(part)
        }
        return "$app/keyring-wrap/v1\u0000$orgId\u0000$userId\u0000$purpose\u0000$keyVersion"
            .toByteArray(StandardCharsets.UTF_8)
    }

    /**
     * HKDF-SHA-256 derivation matching `ky-ui/src/keyring.js` `deriveSecret` (salt = 32 zero bytes).
     */
    fun deriveSecret(
        subkey: ByteArray,
        app: String,
        orgId: String,
        userId: String,
        purpose: String,
        keyVersion: Int,
    ): ByteArray {
        require(subkey.size == SUBKEY_BYTES) { "Subkey must be $SUBKEY_BYTES bytes" }
        val info = wrapInfo(app, orgId, userId, purpose, keyVersion)
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(subkey, ByteArray(32), info))
        val out = ByteArray(32)
        hkdf.generateBytes(out, 0, out.size)
        return out
    }

    /**
     * Chat option (b): derives the two 32-byte raw secrets (`master` and `backup`) under
     * `app = "messages"` and KyIdentity's `(orgId, userId)` matching `KyMessages-Native`
     * `web/src/chat/keyring.ts:192-201`.
     */
    fun deriveChatWrapSecrets(
        subkey: ByteArray,
        orgId: String,
        userId: String,
        keyVersion: Int,
    ): ChatKeyringWrapSecrets {
        val master = deriveSecret(subkey, APP_NAME, orgId, userId, "master", keyVersion)
        val backup = try {
            deriveSecret(subkey, APP_NAME, orgId, userId, "backup", keyVersion)
        } catch (e: Exception) {
            master.fill(0)
            throw e
        }
        return ChatKeyringWrapSecrets(master = master, backup = backup)
    }

    /**
     * Opens a `keyring/1` envelope (`0x01 || key_version[4, BE] || nonce[12] || ct || tag[16]`),
     * verified against `ky-primitives/keyringhandoff/testdata/vectors.json`.
     */
    fun openKeyringV1(
        subkey: ByteArray,
        app: String,
        orgId: String,
        userId: String,
        purpose: String,
        envelope: ByteArray,
    ): ByteArray {
        require(envelope.size >= 1 + 4 + 12 + 16 && envelope[0] == 1.toByte()) { "Invalid keyring/1 envelope" }
        val keyVersion = ByteBuffer.wrap(envelope, 1, 4).int
        require(keyVersion >= 1) { "Invalid keyring/1 version" }
        val nonce = envelope.copyOfRange(5, 17)
        val ct = envelope.copyOfRange(17, envelope.size)
        val info = wrapInfo(app, orgId, userId, purpose, keyVersion)
        val wrapKey = deriveSecret(subkey, app, orgId, userId, purpose, keyVersion)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(wrapKey, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(info)
            cipher.doFinal(ct)
        } catch (e: Exception) {
            throw KeyringException(KeyringErrorCode.DECRYPT_FAILED, "Could not open keyring/1 envelope.", e)
        } finally {
            wrapKey.fill(0)
        }
    }

    fun encodeBase64UrlNoPad(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun decodeStrictBase64UrlNoPad(s: String): ByteArray? {
        if (s.isEmpty() || !B64URL_RE.matches(s) || s.length % 4 == 1) return null
        return try {
            val decoded = Base64.getUrlDecoder().decode(s)
            if (encodeBase64UrlNoPad(decoded) != s) null else decoded
        } catch (_: Exception) {
            null
        }
    }

    private fun originEquals(a: URI, b: URI): Boolean {
        val (hostA, portA) = PairPayload.hostPort(a) ?: return false
        val (hostB, portB) = PairPayload.hostPort(b) ?: return false
        return hostA == hostB && effectivePort(a.scheme, portA) == effectivePort(b.scheme, portB)
    }

    private fun effectivePort(scheme: String?, port: Int): Int = when {
        port != -1 -> port
        scheme.equals("https", ignoreCase = true) -> 443
        scheme.equals("http", ignoreCase = true) -> 80
        else -> -1
    }

    // Canonical hosts only (PairPayload.hostPort).
    private fun isLoopback(host: String?): Boolean =
        host == "127.0.0.1" || host == "localhost" || host == "[::1]"

    private fun parseQueryMulti(raw: String?): Map<String, List<String>> {
        if (raw.isNullOrEmpty()) return emptyMap()
        val out = LinkedHashMap<String, MutableList<String>>()
        for (pair in raw.split('&')) {
            if (pair.isEmpty()) continue
            val eq = pair.indexOf('=')
            val rawKey = if (eq >= 0) pair.substring(0, eq) else pair
            val rawVal = if (eq >= 0) pair.substring(eq + 1) else ""
            val key = decodeUrlComponent(rawKey)
            val value = decodeUrlComponent(rawVal)
            out.getOrPut(key) { mutableListOf() }.add(value)
        }
        return out
    }

    private fun decodeUrlComponent(raw: String): String =
        URLDecoder.decode(raw.replace("+", "%2B"), StandardCharsets.UTF_8.name())
}

package org.kysecurity.messages.core

import org.json.JSONException
import org.json.JSONObject
import org.kysecurity.messages.core.keyring.KeyringBinding
import org.kysecurity.messages.core.keyring.KeyringProtocol
import org.kysecurity.messages.core.keyring.AuthResponseClassifier
import org.kysecurity.messages.core.keyring.ClassifiedAuthResponse
import org.kysecurity.messages.core.keyring.VerifiedAuthRejection
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.nio.charset.StandardCharsets
import javax.net.ssl.HttpsURLConnection

enum class SignInMode { HOSTED, EMAIL, PASSWORD }

enum class SignInRouteKind { SSO, PASSWORD }

data class KeyringServerConfig(
    val issuer: String,
    val clientId: String,
    val redirectUri: String,
)

data class ServerSettings(
    val origin: String,
    val appName: String,
    val signInMode: SignInMode,
    val ssoEnabled: Boolean,
    val captchaProvider: String,
    val keyring: KeyringServerConfig? = null,
    /** The server's own idea of its origin (`app_url`), blank if it didn't say. */
    val appUrl: String = "",
)

data class AccountProfile(
    val id: String,
    val username: String,
    val displayName: String,
    val role: String,
    val orgId: String,
    val keyringState: String? = null,
)

data class NativeKeyringStartResponse(
    val authorizeUrl: String,
    val state: String,
)

data class NativeKeyringExchangeResponse(
    val token: String,
    val userId: String,
    val orgId: String,
    val handoffExpected: Boolean,
)

enum class SessionCheckStatus {
    VALID,
    REVOKED,
    EXPIRED,
    UNAUTHENTICATED,

    /** The organization is suspended or inactive; the session itself goes on. */
    ORG_NOT_ACTIVE,
    TRANSIENT_ERROR,
}

enum class LogoutAttemptOutcome {
    CONFIRMED,
    EXPLICITLY_ENDED,
    PLAIN_AUTH_REJECTED,
    RETRY,
}

/**
 * Event emitted by [AuthApi] whenever an authenticated HTTP or WebSocket call (carrying a
 * non-empty Bearer token) receives a strictly verified `Revoked` or `Pause` classification from
 * [AuthResponseClassifier]. Observed centrally by `SignInController` and `KeyringLifecycle`.
 */
data class AuthenticatedRejection(
    val origin: String,
    val bearerToken: String,
    val verified: VerifiedAuthRejection,
    val path: String,
) {
    val statusCode: Int get() = verified.statusCode
    val errorCode: String? get() = verified.errorCode
    val classification: ClassifiedAuthResponse get() = verified.classification
}

data class SignedInSession(
    val origin: String,
    val pin: String?,
    val sessionToken: String,
    val deviceName: String,
    val paired: Boolean,
    val user: AccountProfile,
)

data class VerifiedPairing(
    val origin: String,
    val pin: String?,
    val sessionToken: String,
    val deviceName: String,
)

sealed class LoginOutcome {
    data class Authenticated(val session: SignedInSession) : LoginOutcome()
    data class MfaRequired(val origin: String, val pin: String?, val mfaToken: String) : LoginOutcome()
}

class AuthApiException(
    val statusCode: Int,
    message: String,
    val errorCode: String? = null,
    val classification: ClassifiedAuthResponse = ClassifiedAuthResponse.Outage,
    val verifiedRejection: VerifiedAuthRejection? = null,
) : IOException(message) {
    val isApiFormat: Boolean
        get() = verifiedRejection != null ||
            classification is ClassifiedAuthResponse.Revoked ||
            classification is ClassifiedAuthResponse.Pause
}

/**
 * HTTP client for KyMessages-Native discovery, SSO initiation, QR device pairing,
 * local self-hosted sign-in (with PoW and TOTP/recovery MFA), and logout.
 *
 * All production traffic passes through [tls] with redirects disabled and bounded reads.
 */
/** A server this build may never contact, such as production from a staging build. */
class DeniedOriginException : SecurityException("This build can't sign in to that server.")

class AuthApi(
    private val tls: Tls,
    private val allowLoopbackHttp: Boolean = false,
    private val connectTimeoutMs: Int = 15_000,
    private val readTimeoutMs: Int = 15_000,
    /** Checked before every request and every sign-in URL: a denied origin is never contacted. */
    private val deniesOrigin: (String) -> Boolean = { false },
) {
    /**
     * Centralized observer invoked on authenticated `401`/`403` responses across all callers.
     * Wired by `SignInController` so startup validation, chat, key-server, call, and background
     * unread-poll traffic all enforce the spec #422 §4 fail-closed policy.
     */
    @Volatile
    var onAuthenticatedRejection: ((AuthenticatedRejection) -> Unit)? = null

    /** A session the server issued in an answer this app can't use, so no caller ever gets to see it. */
    @Volatile
    var onUnusableSession: ((origin: String, pin: String?, token: String) -> Unit)? = null

    /**
     * Reports a strictly verified authenticated auth rejection (used internally by
     * [requestBytes]/[fetchMe] and externally by authenticated WebSocket/ring clients).
     *
     * Accepts ONLY a [VerifiedAuthRejection] produced by [AuthResponseClassifier] from the real
     * HTTP status, `Content-Type`, and response body, making it impossible at compile time to
     * pause or wipe a session on a route-level `403`, `403 reauthentication_required`, or a proxy's
     * HTML/JSON error page.
     */
    fun notifyAuthenticatedRejection(
        origin: String,
        bearerToken: String,
        rejection: VerifiedAuthRejection,
        path: String = "",
    ) {
        if (bearerToken.isEmpty()) return
        val normalizedOrigin = PairPayload.parseOrigin(origin, allowLoopbackHttp) ?: origin.trim().trimEnd('/')
        onAuthenticatedRejection?.invoke(
            AuthenticatedRejection(
                origin = normalizedOrigin,
                bearerToken = bearerToken,
                verified = rejection,
                path = path,
            ),
        )
    }
    fun hostedSsoUrl(origin: String): String {
        val valid = requireOrigin(origin)
        return "$valid/api/sso/kyidentity/login?web=1"
    }

    fun fetchSettings(origin: String, pin: String? = null): ServerSettings {
        val validOrigin = requireOrigin(origin)
        val resp = request(
            method = "GET",
            url = "$validOrigin/api/settings",
            pin = pin,
        )
        if (resp.code != 200) {
            throw AuthApiException(resp.code, extractError(resp.body, "Could not reach server (${resp.code})"))
        }
        val json = parseObject(resp.body, "Invalid server settings response")
        val mode = when (json.optString("sign_in_mode", "").lowercase()) {
            "hosted" -> SignInMode.HOSTED
            "email" -> SignInMode.EMAIL
            else -> SignInMode.PASSWORD
        }
        val keyringObj = json.optJSONObject("keyring")
        val keyring = if (keyringObj != null) {
            val issuer = keyringObj.optString("issuer", "").trim()
            val clientId = keyringObj.optString("client_id", "").trim()
            val redirectUri = keyringObj.optString("redirect_uri", "").trim()
            if (issuer.isNotEmpty() && clientId.isNotEmpty()) {
                KeyringServerConfig(issuer = issuer, clientId = clientId, redirectUri = redirectUri)
            } else {
                null
            }
        } else {
            null
        }
        return ServerSettings(
            origin = validOrigin,
            appName = json.optString("app_name", ""),
            appUrl = json.optString("app_url", "").trim(),
            signInMode = mode,
            ssoEnabled = json.optBoolean("sso_enabled", false),
            captchaProvider = json.optString("captcha_provider", "none").lowercase(),
            keyring = keyring,
        )
    }

    fun resolveSignInRoute(origin: String, email: String, pin: String? = null): SignInRouteKind {
        val validOrigin = requireOrigin(origin)
        val trimmed = email.trim()
        require(trimmed.isNotEmpty() && trimmed.length <= 254) { "Enter a valid email address." }
        val resp = request(
            method = "POST",
            url = "$validOrigin/api/auth/sign-in-route",
            body = JSONObject().put("email", trimmed).toString(),
            pin = pin,
        )
        if (resp.code == 429) {
            throw AuthApiException(429, "Too many sign-in attempts. Wait a minute and try again.")
        }
        if (resp.code == 404) {
            // Hosted multi-tenant cells gate /api/auth/sign-in-route as single-mode-only (404);
            // fall back to /api/settings so Ky-flavour builds can sign in to hosted Krotri Chat.
            val settings = runCatching { fetchSettings(validOrigin, pin) }.getOrNull()
            return if (settings != null && (settings.signInMode == SignInMode.HOSTED || settings.ssoEnabled)) {
                SignInRouteKind.SSO
            } else {
                SignInRouteKind.PASSWORD
            }
        }
        if (resp.code != 200) {
            throw AuthApiException(resp.code, extractError(resp.body, "Could not check sign-in method (${resp.code})"))
        }
        val json = parseObject(resp.body, "Invalid sign-in route response")
        return when (json.optString("method", "")) {
            "sso" -> SignInRouteKind.SSO
            "password" -> SignInRouteKind.PASSWORD
            else -> throw AuthApiException(resp.code, "Unexpected sign-in route from server")
        }
    }

    fun startEmailSso(origin: String, email: String, pin: String? = null): String {
        val validOrigin = requireOrigin(origin)
        val trimmed = email.trim()
        require(trimmed.isNotEmpty() && trimmed.length <= 254) { "Enter a valid email address." }
        val resp = request(
            method = "POST",
            url = "$validOrigin/api/sso/kyidentity/login",
            body = JSONObject()
                .put("login_hint", trimmed)
                .put("return_to", "/")
                .toString(),
            pin = pin,
        )
        if (resp.code != 200) {
            throw AuthApiException(resp.code, extractError(resp.body, "Could not start SSO sign-in (${resp.code})"))
        }
        val json = parseObject(resp.body, "Invalid SSO start response")
        val rawUrl = json.optString("authorization_url", "")
        val url = PairPayload.parseSafeBrowserUrl(rawUrl, allowLoopbackHttp)
            ?: throw AuthApiException(resp.code, "Server returned an unsafe SSO redirect URL")
        if (deniesOrigin(url)) throw DeniedOriginException()
        return url
    }

    fun verifyPairing(payload: PairPayload, deviceName: String = "Android"): VerifiedPairing {
        val validOrigin = requireOrigin(payload.origin)
        val cleanName = deviceName.trim().ifEmpty { "Android" }.take(128)
        val body = JSONObject()
            .put("secret", payload.secret)
            .put("device_name", cleanName)
            .put("platform", "android")
            .toString()
        val resp = request(
            method = "POST",
            url = "$validOrigin/api/devices/pair/verify",
            body = body,
            pin = payload.pin,
        )
        if (resp.code != 200) {
            throw AuthApiException(resp.code, extractError(resp.body, "Device pairing failed (${resp.code})"))
        }
        val json = parseObject(resp.body, "Invalid pairing response")
        if (!json.optBoolean("paired", false)) {
            throw AuthApiException(resp.code, "Server did not confirm pairing")
        }
        val token = json.optString("session_token", "")
        if (token.isBlank()) {
            throw AuthApiException(resp.code, "Server did not issue a session token")
        }
        val assignedName = json.optString("device_name", cleanName).ifBlank { cleanName }
        return VerifiedPairing(
            origin = validOrigin,
            pin = payload.pin,
            sessionToken = token,
            deviceName = assignedName,
        )
    }

    fun completePairing(verified: VerifiedPairing): SignedInSession {
        val profile = fetchMe(verified.origin, verified.sessionToken, verified.pin)
        return SignedInSession(
            origin = verified.origin,
            pin = verified.pin,
            sessionToken = verified.sessionToken,
            deviceName = verified.deviceName,
            paired = true,
            user = profile,
        )
    }

    fun exchangeReviewCode(
        endpointOrigin: String,
        path: String,
        code: String,
        app: String = ReviewPairing.APP_ID,
    ): JSONObject {
        val validOrigin = requireOrigin(endpointOrigin)
        requireRelativePath(path)
        val payload = JSONObject()
            .put("code", code)
            .put("app", app)
            .toString()
        val resp = request(
            method = "POST",
            url = "$validOrigin$path",
            body = payload,
        )
        if (resp.code !in 200..299) {
            throw AuthApiException(resp.code, extractError(resp.body, "Review pairing failed (${resp.code})"))
        }
        return parseObject(resp.body, "Invalid review pairing response")
    }

    fun loginWithPassword(
        origin: String,
        username: String,
        password: CharArray,
        pin: String? = null,
    ): LoginOutcome {
        val validOrigin = requireOrigin(origin)
        val trimmedUser = username.trim()
        if (trimmedUser.isEmpty() || password.isEmpty()) {
            password.fill('\u0000')
            throw IllegalArgumentException("Username and password are required.")
        }
        try {
            val settings = fetchSettings(validOrigin, pin)
            if (settings.signInMode == SignInMode.HOSTED) {
                throw AuthApiException(400, "Hosted accounts must sign in through the browser.")
            }
            val captchaToken = if (settings.captchaProvider == "pow") {
                solvePowChallenge(validOrigin, pin)
            } else {
                ""
            }
            val payload = JSONObject()
                .put("username", trimmedUser)
                .put("password", String(password))
                .apply { if (captchaToken.isNotEmpty()) put("captcha_token", captchaToken) }
                .toString()
            val resp = request(
                method = "POST",
                url = "$validOrigin/api/auth/login",
                body = payload,
                pin = pin,
            )
            if (resp.code != 200) {
                throw AuthApiException(resp.code, extractError(resp.body, "Sign-in failed (${resp.code})"))
            }
            val json = parseObject(resp.body, "Invalid sign-in response")
            if (json.optBoolean("mfa_required", false)) {
                val mfaToken = json.optString("mfa_token", "")
                if (mfaToken.isBlank()) {
                    throw AuthApiException(resp.code, "Server requested MFA without a challenge token")
                }
                return LoginOutcome.MfaRequired(origin = validOrigin, pin = pin, mfaToken = mfaToken)
            }
            return LoginOutcome.Authenticated(extractSessionFromAuthResponse(validOrigin, pin, json, resp.setCookies))
        } finally {
            password.fill('\u0000')
        }
    }

    fun verifyMfa(
        origin: String,
        mfaToken: String,
        code: String,
        isRecoveryCode: Boolean,
        pin: String? = null,
    ): SignedInSession {
        val validOrigin = requireOrigin(origin)
        val cleanCode = code.trim()
        require(mfaToken.isNotBlank() && cleanCode.isNotEmpty()) { "Enter your verification code." }
        val path = if (isRecoveryCode) "/api/auth/mfa/recovery-code" else "/api/auth/mfa/totp"
        val resp = request(
            method = "POST",
            url = "$validOrigin$path",
            body = JSONObject().put("mfa_token", mfaToken).put("code", cleanCode).toString(),
            pin = pin,
        )
        if (resp.code != 200) {
            throw AuthApiException(resp.code, extractError(resp.body, "MFA verification failed (${resp.code})"))
        }
        val json = parseObject(resp.body, "Invalid MFA response")
        return extractSessionFromAuthResponse(validOrigin, pin, json, resp.setCookies)
    }

    fun fetchMe(
        origin: String,
        sessionToken: String,
        pin: String? = null,
        notifyRejection: Boolean = true,
    ): AccountProfile {
        val validOrigin = requireOrigin(origin)
        val resp = request(
            method = "GET",
            url = "$validOrigin/api/auth/me",
            bearerToken = sessionToken,
            pin = pin,
            notifyRejection = notifyRejection,
        )
        if (resp.code != 200) {
            val classified = AuthResponseClassifier.classifyHttpError(resp.code, resp.contentType, resp.body)
            val verified = AuthResponseClassifier.verifyHttpError(resp.code, resp.contentType, resp.body)
            throw AuthApiException(
                statusCode = resp.code,
                message = extractError(resp.body, "Session check failed (${resp.code})"),
                errorCode = verified?.errorCode ?: extractErrorCode(resp.body),
                classification = classified,
                verifiedRejection = verified,
            )
        }
        val me200Verified = AuthResponseClassifier.verifyMe200(resp.contentType, resp.body)
        if (me200Verified != null) {
            if (notifyRejection) {
                notifyAuthenticatedRejection(
                    origin = validOrigin,
                    bearerToken = sessionToken,
                    rejection = me200Verified,
                    path = "/api/auth/me",
                )
            }
            throw AuthApiException(
                statusCode = 401,
                message = "Session is not authenticated",
                errorCode = null,
                classification = me200Verified.classification,
                verifiedRejection = me200Verified,
            )
        }
        val me200Class = AuthResponseClassifier.classifyMe200(resp.contentType, resp.body)
        if (me200Class is ClassifiedAuthResponse.Outage) {
            throw AuthApiException(502, "Invalid /api/auth/me response", classification = ClassifiedAuthResponse.Outage)
        }
        val json = parseObject(resp.body, "Invalid /api/auth/me response")
        val user = json.optJSONObject("user")
            ?: throw AuthApiException(502, "Missing user profile in response", classification = ClassifiedAuthResponse.Outage)
        val keyringState = json.optString("keyring", "").ifBlank { null }
        return parseUser(user).copy(keyringState = keyringState)
    }

    /**
     * Checks an authenticated route (`GET /api/v1/suite/apps` or `GET /api/auth/me`) with
     * `notifyRejection = false` so diagnostic and second-endpoint confirmation checks never
     * recurse into [onAuthenticatedRejection]. Unreadable/HTML/unknown answers map to
     * [SessionCheckStatus.TRANSIENT_ERROR].
     */
    fun checkSessionStatus(
        origin: String,
        sessionToken: String,
        pin: String? = null,
        path: String = "/api/v1/suite/apps",
        expectedUserId: String? = null,
    ): SessionCheckStatus {
        val validOrigin = requireOrigin(origin)
        val normalizedPath = if (path.startsWith("/")) path else "/$path"
        return try {
            val resp = request(
                method = "GET",
                url = "$validOrigin$normalizedPath",
                bearerToken = sessionToken,
                pin = pin,
                notifyRejection = false,
            )
            when {
                resp.code == 200 -> classifySuccessStatusBody(normalizedPath, resp.contentType, resp.body, expectedUserId)
                resp.code == 401 || resp.code == 403 ->
                    when (val classified = AuthResponseClassifier.classifyHttpError(resp.code, resp.contentType, resp.body)) {
                        is ClassifiedAuthResponse.Revoked -> SessionCheckStatus.REVOKED
                        is ClassifiedAuthResponse.Pause -> when (classified.code) {
                            "session_expired", "device_expired" -> SessionCheckStatus.EXPIRED
                            AuthResponseClassifier.ORG_NOT_ACTIVE -> SessionCheckStatus.ORG_NOT_ACTIVE
                            else -> SessionCheckStatus.UNAUTHENTICATED
                        }
                        ClassifiedAuthResponse.NonSessionForbidden,
                        ClassifiedAuthResponse.Outage,
                        -> SessionCheckStatus.TRANSIENT_ERROR
                    }
                else -> SessionCheckStatus.TRANSIENT_ERROR
            }
        } catch (_: Exception) {
            SessionCheckStatus.TRANSIENT_ERROR
        }
    }

    private fun classifySuccessStatusBody(
        path: String,
        contentType: String?,
        body: String,
        expectedUserId: String? = null,
    ): SessionCheckStatus {
        if (!AuthResponseClassifier.isJsonContentType(contentType)) {
            return SessionCheckStatus.TRANSIENT_ERROR
        }
        val json = try {
            JSONObject(body)
        } catch (_: Exception) {
            return SessionCheckStatus.TRANSIENT_ERROR
        }
        return when (path) {
            "/api/auth/me" -> {
                val meClass = AuthResponseClassifier.classifyMe200(contentType, body)
                if (meClass is ClassifiedAuthResponse.Pause) return SessionCheckStatus.UNAUTHENTICATED
                if (meClass is ClassifiedAuthResponse.Outage) return SessionCheckStatus.TRANSIENT_ERROR
                val userId = json.optJSONObject("user")?.optString("id", "").orEmpty().trim()
                if (userId.isEmpty()) {
                    SessionCheckStatus.TRANSIENT_ERROR
                } else if (!expectedUserId.isNullOrBlank() && userId != expectedUserId) {
                    SessionCheckStatus.UNAUTHENTICATED
                } else {
                    SessionCheckStatus.VALID
                }
            }
            "/api/v1/suite/apps" -> {
                if (json.optJSONArray("apps") != null) {
                    SessionCheckStatus.VALID
                } else {
                    SessionCheckStatus.TRANSIENT_ERROR
                }
            }
            else -> SessionCheckStatus.TRANSIENT_ERROR
        }
    }

    /**
     * Wave 3 native keyring start (`POST /api/sso/kyidentity/native/start`, spec §2.3 step 3).
     * Never uses GET so `keyring_pk` never reaches an access log.
     */
    fun startNativeKeyringSignIn(
        origin: String,
        keyringPk: String,
        codeChallenge: String,
        fresh: Boolean = false,
        pin: String? = null,
    ): NativeKeyringStartResponse {
        val validOrigin = requireOrigin(origin)
        require(keyringPk.length == KeyringProtocol.XWING_PK_B64_LEN) { "Invalid X-Wing public key." }
        require(codeChallenge.isNotBlank()) { "Missing PKCE code_challenge." }
        val payload = JSONObject()
            .put("keyring_pk", keyringPk)
            .put("code_challenge", codeChallenge)
            .put("code_challenge_method", "S256")
            .apply { if (fresh) put("fresh", true) }
            .toString()
        val resp = request(
            method = "POST",
            url = "$validOrigin/api/sso/kyidentity/native/start",
            body = payload,
            pin = pin,
        )
        if (resp.code == 429) {
            throw AuthApiException(429, "Too many sign-in attempts. Wait a minute and try again.", "rate_limited")
        }
        if (resp.code != 200) {
            throw AuthApiException(
                resp.code,
                extractError(resp.body, "Could not start sign-in (${resp.code})"),
                extractErrorCode(resp.body),
            )
        }
        val json = parseObject(resp.body, "Invalid native sign-in start response")
        val authorizeUrl = json.optString("authorize_url", "")
        val state = json.optString("state", "")
        if (authorizeUrl.isBlank() || state.isBlank()) {
            throw AuthApiException(502, "Incomplete native sign-in start response")
        }
        if (deniesOrigin(authorizeUrl)) throw DeniedOriginException()
        return NativeKeyringStartResponse(authorizeUrl = authorizeUrl, state = state)
    }

    /**
     * Wave 3 native keyring code exchange (`POST /api/sso/kyidentity/native/exchange`, spec §2.3 step 7).
     * Never transmits `#kh=` to the app server.
     */
    fun exchangeNativeKeyringCode(
        origin: String,
        code: String,
        state: String,
        codeVerifier: String,
        keyringPk: String,
        pin: String? = null,
    ): NativeKeyringExchangeResponse {
        val validOrigin = requireOrigin(origin)
        val payload = JSONObject()
            .put("code", code)
            .put("state", state)
            .put("code_verifier", codeVerifier)
            .put("keyring_pk", keyringPk)
            .toString()
        val resp = request(
            method = "POST",
            url = "$validOrigin/api/sso/kyidentity/native/exchange",
            body = payload,
            pin = pin,
        )
        if (resp.code != 200) {
            throw AuthApiException(
                resp.code,
                extractError(resp.body, "Could not complete sign-in (${resp.code})"),
                extractErrorCode(resp.body),
            )
        }
        val json = parseObject(resp.body, "Invalid native sign-in exchange response")
        val token = json.optString("token", "")
        val userId = json.optString("user_id", "")
        val orgId = json.optString("org_id", "")
        if (token.isBlank() || userId.isBlank() || orgId.isBlank()) {
            if (token.isNotBlank()) onUnusableSession?.invoke(validOrigin, pin, token)
            throw AuthApiException(502, "Incomplete native sign-in exchange response")
        }
        return NativeKeyringExchangeResponse(
            token = token,
            userId = userId,
            orgId = orgId,
            handoffExpected = json.optBoolean("handoff_expected", false),
        )
    }

    /**
     * Claims the single-use 60-second keyring binding (`POST /api/auth/sso/keyring-binding`,
     * Bearer-authenticated, no CSRF). Returns `null` on `404` (expired or replayed).
     */
    fun claimKeyringBinding(
        origin: String,
        sessionToken: String,
        pin: String? = null,
    ): KeyringBinding? {
        val validOrigin = requireOrigin(origin)
        for (attempt in 0..2) {
            val resp = request(
                method = "POST",
                url = "$validOrigin/api/auth/sso/keyring-binding",
                body = "{}",
                bearerToken = sessionToken,
                pin = pin,
            )
            if (resp.code == 404) return null
            if (resp.code == 429 && attempt < 2) {
                val waitSec = (resp.retryAfterSec ?: 1L).coerceIn(1L, 10L)
                Thread.sleep(waitSec * 1000L)
                continue
            }
            if (resp.code != 200) {
                throw AuthApiException(
                    resp.code,
                    extractError(resp.body, "Could not claim keyring binding (${resp.code})"),
                    extractErrorCode(resp.body),
                )
            }
            val json = parseObject(resp.body, "Invalid keyring binding response")
            return KeyringBinding(
                handoffExpected = json.optBoolean("handoff_expected", false),
                issuer = json.optString("issuer", ""),
                orgId = json.optString("org_id", ""),
                userId = json.optString("user_id", ""),
                clientId = json.optString("client_id", ""),
                redirectUri = json.optString("redirect_uri", ""),
                code = json.optString("code", ""),
                nonce = json.optString("nonce", ""),
                keyringPk = json.optString("keyring_pk", ""),
            )
        }
        throw AuthApiException(429, "Too many keyring binding requests", "rate_limited")
    }

    /**
     * Requests server-side session termination (`POST /api/auth/logout`) and classifies the
     * outcome for [PendingLogoutQueue] so captive-portal HTML 200s or transient plain 401/403
     * outage answers are distinguished from confirmed termination.
     */
    fun logoutAttempt(origin: String, sessionToken: String, pin: String? = null): LogoutAttemptOutcome {
        val validOrigin = requireOrigin(origin)
        return try {
            val resp = request(
                method = "POST",
                url = "$validOrigin/api/auth/logout",
                body = "{}",
                bearerToken = sessionToken,
                pin = pin,
                notifyRejection = false,
            )
            when {
                resp.code == 204 -> LogoutAttemptOutcome.CONFIRMED
                resp.code in 200..299 -> {
                    val trimmed = resp.body.trim()
                    if (trimmed.isEmpty()) {
                        LogoutAttemptOutcome.CONFIRMED
                    } else {
                        val parsed = runCatching { org.json.JSONTokener(trimmed).nextValue() }.getOrNull()
                        when (parsed) {
                            is JSONObject -> {
                                if (parsed.has("authenticated") && !parsed.optBoolean("authenticated", true)) {
                                    when (extractErrorCode(trimmed)) {
                                        "session_revoked", "device_revoked", "session_expired", "device_expired" ->
                                            LogoutAttemptOutcome.EXPLICITLY_ENDED
                                        else -> LogoutAttemptOutcome.PLAIN_AUTH_REJECTED
                                    }
                                } else {
                                    LogoutAttemptOutcome.CONFIRMED
                                }
                            }
                            is org.json.JSONArray -> LogoutAttemptOutcome.CONFIRMED
                            else -> LogoutAttemptOutcome.RETRY
                        }
                    }
                }
                resp.code == 401 || resp.code == 403 -> when (extractErrorCode(resp.body)) {
                    "session_revoked", "device_revoked", "session_expired", "device_expired" ->
                        LogoutAttemptOutcome.EXPLICITLY_ENDED
                    else -> LogoutAttemptOutcome.PLAIN_AUTH_REJECTED
                }
                else -> LogoutAttemptOutcome.RETRY
            }
        } catch (_: Exception) {
            LogoutAttemptOutcome.RETRY
        }
    }

    /**
     * Requests server-side session termination (`POST /api/auth/logout`). Returns `true` once the
     * server confirms (`2xx` valid JSON/204) or returns an explicit terminal auth code, and `false`
     * on `5xx`, redirects, HTML `200`, plain `401`/`403`, or network failures.
     */
    fun logout(origin: String, sessionToken: String, pin: String? = null): Boolean =
        when (logoutAttempt(origin, sessionToken, pin)) {
            LogoutAttemptOutcome.CONFIRMED,
            LogoutAttemptOutcome.EXPLICITLY_ENDED,
            -> true
            LogoutAttemptOutcome.PLAIN_AUTH_REJECTED,
            LogoutAttemptOutcome.RETRY,
            -> false
        }

    /**
     * Executes an authenticated JSON request over the single audited [tls] boundary.
     * Used by E2EE key-server and chat clients so every HTTPS connection shares [CertFloor],
     * leaf pinning, disabled redirects, and bounded response reads.
     */
    fun sendAuthenticatedJson(
        origin: String,
        path: String,
        method: String,
        sessionToken: String,
        body: String? = null,
        pin: String? = null,
        maxResponseBytes: Int = MAX_API_RESPONSE_BYTES,
    ): Pair<Int, String> {
        val resp = sendAuthenticatedJsonWithContentType(origin, path, method, sessionToken, body, pin, maxResponseBytes)
        return resp.first to resp.second
    }

    internal fun sendAuthenticatedJsonWithContentType(
        origin: String,
        path: String,
        method: String,
        sessionToken: String,
        body: String? = null,
        pin: String? = null,
        maxResponseBytes: Int = MAX_API_RESPONSE_BYTES,
    ): Triple<Int, String, String?> {
        val validOrigin = requireOrigin(origin)
        requireRelativePath(path)
        val resp = request(
            method = method,
            url = "$validOrigin$path",
            body = body,
            bearerToken = sessionToken,
            pin = pin,
            maxResponseBytes = maxResponseBytes,
        )
        return Triple(resp.code, resp.body, resp.contentType)
    }

    /**
     * Uploads a single multipart/form-data file part over the audited [tls] boundary
     * (used for `POST /api/v1/rooms/{id}/attachments?encrypted=1`).
     */
    fun sendAuthenticatedMultipartFile(
        origin: String,
        path: String,
        sessionToken: String,
        partName: String,
        filename: String,
        fileBytes: ByteArray,
        pin: String? = null,
    ): Pair<Int, String> {
        val validOrigin = requireOrigin(origin)
        requireRelativePath(path)
        val boundary = "KyMsgBoundary" + java.util.UUID.randomUUID().toString().replace("-", "")
        val header = buildString {
            append("--").append(boundary).append("\r\n")
            append("Content-Disposition: form-data; name=\"").append(partName)
                .append("\"; filename=\"").append(filename).append("\"\r\n")
            append("Content-Type: application/octet-stream\r\n\r\n")
        }.toByteArray(StandardCharsets.UTF_8)
        val footer = "\r\n--$boundary--\r\n".toByteArray(StandardCharsets.UTF_8)
        val payload = ByteArray(header.size + fileBytes.size + footer.size).also { out ->
            System.arraycopy(header, 0, out, 0, header.size)
            System.arraycopy(fileBytes, 0, out, header.size, fileBytes.size)
            System.arraycopy(footer, 0, out, header.size + fileBytes.size, footer.size)
        }
        val resp = requestBytes(
            method = "POST",
            url = "$validOrigin$path",
            bodyBytes = payload,
            contentType = "multipart/form-data; boundary=$boundary",
            accept = "application/json",
            bearerToken = sessionToken,
            pin = pin,
            maxResponseBytes = MAX_API_RESPONSE_BYTES,
            readTimeoutOverrideMs = 120_000,
        )
        return resp.code to String(resp.body, StandardCharsets.UTF_8)
    }

    /** Downloads bounded binary bytes over the audited [tls] boundary (encrypted attachments). */
    fun downloadAuthenticatedBytes(
        origin: String,
        path: String,
        sessionToken: String,
        maxBytes: Int,
        pin: String? = null,
    ): Pair<Int, ByteArray> {
        val validOrigin = requireOrigin(origin)
        requireRelativePath(path)
        val resp = requestBytes(
            method = "GET",
            url = "$validOrigin$path",
            bodyBytes = null,
            contentType = null,
            accept = "application/octet-stream",
            bearerToken = sessionToken,
            pin = pin,
            maxResponseBytes = maxBytes,
            readTimeoutOverrideMs = 120_000,
        )
        return resp.code to resp.body
    }

    private fun requireRelativePath(path: String) {
        require(path.startsWith("/") && !path.startsWith("//") && "://" !in path) {
            "API path must be relative to origin"
        }
    }

    private fun solvePowChallenge(origin: String, pin: String?): String {
        val resp = request(
            method = "GET",
            url = "$origin/api/auth/pow-challenge",
            pin = pin,
        )
        if (resp.code != 200) {
            throw AuthApiException(resp.code, extractError(resp.body, "Could not fetch security challenge (${resp.code})"))
        }
        val json = parseObject(resp.body, "Invalid security challenge")
        val challenge = PowChallenge(
            algorithm = json.optString("algorithm", ""),
            salt = json.optString("salt", ""),
            challenge = json.optString("challenge", ""),
            maxNumber = json.optInt("maxnumber", -1),
            expiresAt = json.optLong("expires_at", -1L),
            signature = json.optString("signature", ""),
        )
        return PowSolver.solve(challenge)
    }

    private fun extractSessionFromAuthResponse(
        origin: String,
        pin: String?,
        json: JSONObject,
        setCookies: List<String>,
    ): SignedInSession {
        if (!json.optBoolean("authenticated", false)) {
            throw AuthApiException(401, "Sign-in was not accepted")
        }
        val sessionToken = extractCookieValue(setCookies, "__Host-ky_session")
            ?: extractCookieValue(setCookies, "ky_session")
            ?: throw AuthApiException(500, "Server did not issue a session token")
        val user = try {
            parseUser(json.optJSONObject("user") ?: throw AuthApiException(500, "Missing user profile in sign-in response"))
        } catch (e: AuthApiException) {
            onUnusableSession?.invoke(origin, pin, sessionToken)
            throw e
        }
        return SignedInSession(
            origin = origin,
            pin = pin,
            sessionToken = sessionToken,
            deviceName = "Android",
            paired = false,
            user = user,
        )
    }

    private fun parseUser(user: JSONObject): AccountProfile {
        val id = user.optString("id", "")
        val username = user.optString("username", "")
        if (id.isBlank() || username.isBlank()) {
            throw AuthApiException(500, "Incomplete user profile from server")
        }
        return AccountProfile(
            id = id,
            username = username,
            displayName = user.optString("display_name", "").ifBlank { username },
            role = user.optString("role", "user").ifBlank { "user" },
            orgId = user.optString("org_id", ""),
        )
    }

    private fun requireOrigin(origin: String): String {
        val valid = PairPayload.parseOrigin(origin, allowLoopbackHttp)
            ?: throw IllegalArgumentException("Enter a valid HTTPS server URL.")
        if (deniesOrigin(valid)) throw DeniedOriginException()
        return valid
    }

    private data class HttpResponse(
        val code: Int,
        val body: String,
        val setCookies: List<String>,
        val retryAfterSec: Long? = null,
        val contentType: String? = null,
    )

    private data class HttpBytesResponse(
        val code: Int,
        val body: ByteArray,
        val setCookies: List<String>,
        val retryAfterSec: Long? = null,
        val contentType: String? = null,
    )

    private fun request(
        method: String,
        url: String,
        body: String? = null,
        bearerToken: String? = null,
        pin: String? = null,
        maxResponseBytes: Int = MAX_RESPONSE_BYTES,
        notifyRejection: Boolean = true,
    ): HttpResponse {
        val raw = requestBytes(
            method = method,
            url = url,
            bodyBytes = body?.toByteArray(StandardCharsets.UTF_8),
            contentType = if (body != null) "application/json" else null,
            accept = "application/json",
            bearerToken = bearerToken,
            pin = pin,
            maxResponseBytes = maxResponseBytes,
            readTimeoutOverrideMs = null,
            notifyRejection = notifyRejection,
        )
        return HttpResponse(
            code = raw.code,
            body = String(raw.body, StandardCharsets.UTF_8),
            setCookies = raw.setCookies,
            retryAfterSec = raw.retryAfterSec,
            contentType = raw.contentType,
        )
    }

    private fun requestBytes(
        method: String,
        url: String,
        bodyBytes: ByteArray?,
        contentType: String?,
        accept: String,
        bearerToken: String?,
        pin: String?,
        maxResponseBytes: Int,
        readTimeoutOverrideMs: Int?,
        notifyRejection: Boolean = true,
    ): HttpBytesResponse {
        if (deniesOrigin(url)) throw DeniedOriginException()
        val parsedUri = URI(url)
        val conn = parsedUri.toURL().openConnection() as HttpURLConnection
        // Never answer from a cache: session state and server mode must come from the server now.
        conn.useCaches = false
        val response = try {
            if (conn is HttpsURLConnection) {
                tls.secure(conn, pin)
            } else if (!allowLoopbackHttp) {
                throw IOException("Refusing cleartext HTTP connection")
            }
            conn.requestMethod = method
            conn.instanceFollowRedirects = false
            conn.connectTimeout = connectTimeoutMs
            conn.readTimeout = readTimeoutOverrideMs ?: readTimeoutMs
            conn.setRequestProperty("Accept", accept)
            if (!bearerToken.isNullOrEmpty()) {
                conn.setRequestProperty("Authorization", "Bearer $bearerToken")
            }
            if (bodyBytes != null) {
                conn.doOutput = true
                if (!contentType.isNullOrEmpty()) {
                    conn.setRequestProperty("Content-Type", contentType)
                }
                // Only use fixed-length streaming for large uploads: JDK HttpURLConnection leaves
                // errorStream null on HTTP 401 in streaming mode, losing JSON error codes like
                // session_revoked/session_expired on authenticated POST/PUT requests.
                if (bodyBytes.size > MAX_RESPONSE_BYTES) {
                    conn.setFixedLengthStreamingMode(bodyBytes.size)
                }
                conn.outputStream.use { it.write(bodyBytes) }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            // For 401/403 responses, read error bodies fault-tolerantly so an oversized or broken
            // HTML error page cannot throw before the auth rejection callback pauses the session.
            val bytes = if (code == 401 || code == 403) {
                try {
                    stream?.use { readBoundedBytes(it, maxResponseBytes) } ?: ByteArray(0)
                } catch (_: IOException) {
                    ByteArray(0)
                }
            } else {
                stream?.use { readBoundedBytes(it, maxResponseBytes) } ?: ByteArray(0)
            }
            val cookies = conn.headerFields
                .filterKeys { it.equals("Set-Cookie", ignoreCase = true) }
                .values
                .flatten()
            val retryAfter = conn.getHeaderField("Retry-After")?.trim()?.toLongOrNull()
            val respContentType = conn.getHeaderField("Content-Type")
            HttpBytesResponse(
                code = code,
                body = bytes,
                setCookies = cookies,
                retryAfterSec = retryAfter,
                contentType = respContentType,
            )
        } finally {
            conn.disconnect()
        }
        if (notifyRejection && !bearerToken.isNullOrEmpty() && (response.code == 401 || response.code == 403)) {
            val bodyStr = String(response.body, StandardCharsets.UTF_8)
            val verified = AuthResponseClassifier.verifyHttpError(response.code, response.contentType, bodyStr)
            if (verified != null) {
                val (reqHost, reqPort) = PairPayload.hostPort(parsedUri) ?: ("" to -1)
                val reqOrigin = parsedUri.scheme?.lowercase().orEmpty() + "://" + reqHost + if (reqPort != -1) ":$reqPort" else ""
                notifyAuthenticatedRejection(
                    origin = reqOrigin,
                    bearerToken = bearerToken,
                    rejection = verified,
                    path = parsedUri.rawPath.orEmpty(),
                )
            }
        }
        return response
    }

    private fun parseObject(body: String, fallbackError: String): JSONObject = try {
        JSONObject(body)
    } catch (_: JSONException) {
        throw AuthApiException(502, fallbackError)
    }

    private fun extractError(body: String, fallback: String): String {
        val parsed = try {
            JSONObject(body).optString("error", "").trim()
        } catch (_: JSONException) {
            ""
        }
        return if (parsed.isNotEmpty() && parsed.length <= 240) parsed else fallback
    }

    private fun extractErrorCode(body: String): String? {
        val parsed = try {
            JSONObject(body).optString("code", "").trim()
        } catch (_: JSONException) {
            ""
        }
        return parsed.takeIf { it.isNotEmpty() && it.length <= 64 }
    }

    private fun extractCookieValue(setCookies: List<String>, name: String): String? {
        val prefix = "$name="
        for (header in setCookies) {
            val firstPair = header.substringBefore(';').trim()
            if (firstPair.startsWith(prefix)) {
                val value = firstPair.removePrefix(prefix).trim()
                if (value.isNotEmpty()) return value
            }
        }
        return null
    }

    private fun readBoundedBytes(stream: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0
        while (true) {
            val n = stream.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) {
                throw IOException("Server response exceeded $maxBytes bytes")
            }
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    companion object {
        const val HOSTED_ORIGIN = "https://chat.krotri.app"
        private const val MAX_RESPONSE_BYTES = 64 * 1024
        private const val MAX_API_RESPONSE_BYTES = 2 * 1024 * 1024
    }
}

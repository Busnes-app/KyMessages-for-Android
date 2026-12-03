package org.kysecurity.messages.core

import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI
import java.nio.charset.StandardCharsets
import javax.net.ssl.HttpsURLConnection

enum class SignInMode { HOSTED, EMAIL, PASSWORD }

enum class SignInRouteKind { SSO, PASSWORD }

data class ServerSettings(
    val origin: String,
    val appName: String,
    val signInMode: SignInMode,
    val ssoEnabled: Boolean,
    val captchaProvider: String,
)

data class AccountProfile(
    val id: String,
    val username: String,
    val displayName: String,
    val role: String,
    val orgId: String,
)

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

class AuthApiException(val statusCode: Int, message: String) : IOException(message)

/**
 * HTTP client for KyMessages-Native discovery, SSO initiation, QR device pairing,
 * local self-hosted sign-in (with PoW and TOTP/recovery MFA), and logout.
 *
 * All production traffic passes through [tls] with redirects disabled and bounded reads.
 */
class AuthApi(
    private val tls: Tls,
    private val allowLoopbackHttp: Boolean = false,
    private val connectTimeoutMs: Int = 15_000,
    private val readTimeoutMs: Int = 15_000,
) {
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
        return ServerSettings(
            origin = validOrigin,
            appName = json.optString("app_name", ""),
            signInMode = mode,
            ssoEnabled = json.optBoolean("sso_enabled", false),
            captchaProvider = json.optString("captcha_provider", "none").lowercase(),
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
            return SignInRouteKind.PASSWORD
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
        return PairPayload.parseSafeBrowserUrl(rawUrl, allowLoopbackHttp)
            ?: throw AuthApiException(resp.code, "Server returned an unsafe SSO redirect URL")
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

    fun redeemPairing(payload: PairPayload, deviceName: String = "Android"): SignedInSession =
        completePairing(verifyPairing(payload, deviceName))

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

    fun fetchMe(origin: String, sessionToken: String, pin: String? = null): AccountProfile {
        val validOrigin = requireOrigin(origin)
        val resp = request(
            method = "GET",
            url = "$validOrigin/api/auth/me",
            bearerToken = sessionToken,
            pin = pin,
        )
        if (resp.code != 200) {
            throw AuthApiException(resp.code, extractError(resp.body, "Session check failed (${resp.code})"))
        }
        val json = parseObject(resp.body, "Invalid /api/auth/me response")
        if (!json.optBoolean("authenticated", false)) {
            throw AuthApiException(401, "Session is not authenticated")
        }
        val user = json.optJSONObject("user")
            ?: throw AuthApiException(resp.code, "Missing user profile in response")
        return parseUser(user)
    }

    fun logout(origin: String, sessionToken: String, pin: String? = null) {
        val validOrigin = requireOrigin(origin)
        request(
            method = "POST",
            url = "$validOrigin/api/auth/logout",
            body = "{}",
            bearerToken = sessionToken,
            pin = pin,
        )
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
        val validOrigin = requireOrigin(origin)
        require(path.startsWith("/") && !path.startsWith("//") && "://" !in path) {
            "API path must be relative to origin"
        }
        val resp = request(
            method = method,
            url = "$validOrigin$path",
            body = body,
            bearerToken = sessionToken,
            pin = pin,
            maxResponseBytes = maxResponseBytes,
        )
        return resp.code to resp.body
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
        val userObj = json.optJSONObject("user")
            ?: throw AuthApiException(500, "Missing user profile in sign-in response")
        return SignedInSession(
            origin = origin,
            pin = pin,
            sessionToken = sessionToken,
            deviceName = "Android",
            paired = false,
            user = parseUser(userObj),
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

    private fun requireOrigin(origin: String): String =
        PairPayload.parseOrigin(origin, allowLoopbackHttp)
            ?: throw IllegalArgumentException("Enter a valid HTTPS server URL.")

    private data class HttpResponse(
        val code: Int,
        val body: String,
        val setCookies: List<String>,
    )

    private fun request(
        method: String,
        url: String,
        body: String? = null,
        bearerToken: String? = null,
        pin: String? = null,
        maxResponseBytes: Int = MAX_RESPONSE_BYTES,
    ): HttpResponse {
        val conn = URI(url).toURL().openConnection() as HttpURLConnection
        try {
            if (conn is HttpsURLConnection) {
                tls.secure(conn, pin)
            } else if (!allowLoopbackHttp) {
                throw IOException("Refusing cleartext HTTP connection")
            }
            conn.requestMethod = method
            conn.instanceFollowRedirects = false
            conn.connectTimeout = connectTimeoutMs
            conn.readTimeout = readTimeoutMs
            conn.setRequestProperty("Accept", "application/json")
            if (!bearerToken.isNullOrEmpty()) {
                conn.setRequestProperty("Authorization", "Bearer $bearerToken")
            }
            if (body != null) {
                val bytes = body.toByteArray(StandardCharsets.UTF_8)
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.setFixedLengthStreamingMode(bytes.size)
                conn.outputStream.use { it.write(bytes) }
            }
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val text = stream?.use { readBoundedUtf8(it, maxResponseBytes) } ?: ""
            val cookies = conn.headerFields
                .filterKeys { it.equals("Set-Cookie", ignoreCase = true) }
                .values
                .flatten()
            return HttpResponse(code = code, body = text, setCookies = cookies)
        } finally {
            conn.disconnect()
        }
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

    private fun readBoundedUtf8(stream: InputStream, maxBytes: Int): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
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
        return out.toString(StandardCharsets.UTF_8.name())
    }

    companion object {
        const val HOSTED_ORIGIN = "https://chat.krotri.app"
        private const val MAX_RESPONSE_BYTES = 64 * 1024
        private const val MAX_API_RESPONSE_BYTES = 2 * 1024 * 1024
    }
}

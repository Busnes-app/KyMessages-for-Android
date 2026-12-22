package org.kysecurity.messages.core.keyring

import org.json.JSONException
import org.json.JSONObject
import java.util.Locale

/**
 * Strict classification of authenticated HTTP responses from `KyMessages-Native` (including PR 154).
 *
 * Anything unknown, malformed, missing `application/json`, or returned by an intermediate proxy,
 * captive portal, or older server with an unexpected shape classifies as [Outage] — never pausing
 * or wiping local data.
 */
sealed interface ClassifiedAuthResponse {
    /**
     * Explicit server revocation (`401` + `application/json` + `code` in `session_revoked` /
     * `device_revoked`). Still requires two distinct HTTP endpoints before wiping.
     */
    data class Revoked(val code: String) : ClassifiedAuthResponse

    /**
     * Definite session-level pause (`session_expired`, `device_expired`, `Authentication required`,
     * `password_change_required`, `Organization is suspended or inactive`, or `200 /api/auth/me`
     * `{"authenticated":false}`). Pauses access while keeping keys and local stores sealed.
     */
    data class Pause(val code: String?) : ClassifiedAuthResponse

    /** Route-level `403` (e.g., `no_shared_room`, moderator role required): never pauses or wipes. */
    data object NonSessionForbidden : ClassifiedAuthResponse

    /**
     * Outage or unrecognized response (`503 {"code":"unavailable"}`, `token_expired`, proxy JSON,
     * HTML, `3xx`, `5xx`, timeout, TLS failure): changes nothing.
     */
    data object Outage : ClassifiedAuthResponse
}

object AuthResponseClassifier {
    private const val EXACT_UNAUTH_ERROR = "Authentication required"
    private const val EXACT_ORG_INACTIVE_ERROR = "Organization is suspended or inactive"

    private val REVOCATION_CODES = setOf("session_revoked", "device_revoked")
    private val PAUSE_401_CODES = setOf("session_expired", "device_expired")

    /** Returns `true` iff [contentType]'s media type is strictly `application/json`. */
    fun isJsonContentType(contentType: String?): Boolean {
        val mediaType = contentType
            ?.substringBefore(';')
            ?.trim()
            ?.lowercase(Locale.US)
        return mediaType == "application/json"
    }

    /**
     * Classifies a non-2xx HTTP response from an authenticated route.
     *
     * Rules (from `KyMessages-Native` `internal/api/server.go` `writeAuthError` + PR 154):
     * - Non-JSON `Content-Type` or malformed JSON → [ClassifiedAuthResponse.Outage].
     * - `401` + `code` ∈ `{"session_revoked", "device_revoked"}` → [ClassifiedAuthResponse.Revoked].
     * - `401` + `code` ∈ `{"session_expired", "device_expired"}` → [ClassifiedAuthResponse.Pause].
     * - `401` + absent `code` + exact `error == "Authentication required"` → [ClassifiedAuthResponse.Pause].
     * - `403` + `code == "password_change_required"` → [ClassifiedAuthResponse.Pause].
     * - `403` + absent `code` + exact `error == "Organization is suspended or inactive"` → [ClassifiedAuthResponse.Pause].
     * - Any other `403` JSON → [ClassifiedAuthResponse.NonSessionForbidden].
     * - Everything else (including `token_expired`, `503 {"code":"unavailable"}`, unknown `401`
     *   JSON from a proxy/WAF) → [ClassifiedAuthResponse.Outage].
     */
    fun classifyHttpError(
        statusCode: Int,
        contentType: String?,
        body: String,
    ): ClassifiedAuthResponse {
        if (statusCode != 401 && statusCode != 403) return ClassifiedAuthResponse.Outage
        if (!isJsonContentType(contentType)) return ClassifiedAuthResponse.Outage
        val json = parseJsonObjectOrNull(body) ?: return ClassifiedAuthResponse.Outage
        val rawCode = json.opt("code")
        val code = (rawCode as? String)?.trim()?.takeIf { it.isNotEmpty() && it.length <= 64 }
        val rawError = json.opt("error")
        val errorMsg = (rawError as? String)?.trim().orEmpty()

        return when (statusCode) {
            401 -> when {
                code != null && code in REVOCATION_CODES -> ClassifiedAuthResponse.Revoked(code)
                code != null && code in PAUSE_401_CODES -> ClassifiedAuthResponse.Pause(code)
                // `token_expired` (bots only) and any unknown proxy/WAF code are outages.
                code == null && errorMsg == EXACT_UNAUTH_ERROR -> ClassifiedAuthResponse.Pause(null)
                else -> ClassifiedAuthResponse.Outage
            }
            403 -> when {
                code == "password_change_required" -> ClassifiedAuthResponse.Pause(code)
                code == null && errorMsg == EXACT_ORG_INACTIVE_ERROR -> ClassifiedAuthResponse.Pause(null)
                else -> ClassifiedAuthResponse.NonSessionForbidden
            }
            else -> ClassifiedAuthResponse.Outage
        }
    }

    /**
     * Classifies a `200` response from `GET /api/auth/me`.
     *
     * Returns [ClassifiedAuthResponse.Pause] ONLY for strict `application/json` with boolean
     * `authenticated === false` and no `"user"` object. Any other non-authenticated body (HTML,
     * malformed JSON, missing boolean) is [ClassifiedAuthResponse.Outage].
     */
    fun classifyMe200(contentType: String?, body: String): ClassifiedAuthResponse? {
        if (!isJsonContentType(contentType)) return ClassifiedAuthResponse.Outage
        val json = parseJsonObjectOrNull(body) ?: return ClassifiedAuthResponse.Outage
        val authVal = json.opt("authenticated")
        if (authVal !is Boolean) return ClassifiedAuthResponse.Outage
        if (!authVal) {
            return if (json.optJSONObject("user") == null) {
                ClassifiedAuthResponse.Pause(null)
            } else {
                ClassifiedAuthResponse.Outage
            }
        }
        return null // authenticated === true; caller validates user profile.
    }

    private fun parseJsonObjectOrNull(body: String): JSONObject? = try {
        val trimmed = body.trim()
        if (!trimmed.startsWith("{")) null else JSONObject(trimmed)
    } catch (_: JSONException) {
        null
    } catch (_: Exception) {
        null
    }
}

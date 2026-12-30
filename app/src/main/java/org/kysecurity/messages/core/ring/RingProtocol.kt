package org.kysecurity.messages.core.ring

import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.AuthApiException
import org.kysecurity.messages.core.DeniedOriginException
import org.kysecurity.messages.core.keyring.AuthResponseClassifier
import org.kysecurity.messages.core.keyring.VerifiedAuthRejection
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * Transport-neutral push ringing wire contract matching `KyMessages-Native`
 * (`2026-12-11-android-call-ringing-design.md` §4.1, §4.4, §4.6, §5.1).
 */
object RingProtocol {
    const val CAPABILITY_RING_V1 = "ring.v1"
    const val TRANSPORT_FCM = "fcm"
    const val TRANSPORT_UNIFIEDPUSH = "unifiedpush"

    /** Re-registers after 24 h even with unchanged session/token to reconcile 10-target eviction (§5.1). */
    const val REGISTRATION_REFRESH_MS = 24L * 60L * 60L * 1000L

    /** Our payload is 51 bytes; anything above this is refused before it is decoded or parsed. */
    const val MAX_WAKE_PAYLOAD_BYTES = 256

    /** 32 random bytes base64url (unpadded) = 43 characters (§4.4). */
    private val WAKE_ID_RE = Regex("^[A-Za-z0-9_-]{43}$")

    /** [parseWakePayload] for raw push bytes, bounded by [MAX_WAKE_PAYLOAD_BYTES]. */
    fun parseWakePayload(content: ByteArray): String? {
        if (content.size > MAX_WAKE_PAYLOAD_BYTES) return null
        return parseWakePayload(String(content, StandardCharsets.UTF_8))
    }

    /**
     * Parses a push payload. Accepts ONLY `{"w":"<43 base64url chars>"}` with zero extra keys
     * (§4.4 golden invariant). Returns `null` on any malformed or non-ring payload.
     */
    fun parseWakePayload(rawJson: String?): String? {
        if (rawJson.isNullOrBlank()) return null
        val obj = try {
            JSONObject(rawJson)
        } catch (_: Exception) {
            return null
        }
        if (obj.length() != 1 || !obj.has("w")) return null
        val w = obj.opt("w") as? String ?: return null
        return w.takeIf { WAKE_ID_RE.matches(it) }
    }

    /**
     * Whether an extra of an FCM push belongs to a notification that the Firebase library would show by itself,
     * in the server's words. This app takes only a wake from a push, so those are removed before the library reads them.
     */
    fun isPushNotificationField(name: String): Boolean =
        name.startsWith("gcm.n.") || name.startsWith("gcm.notification.")

    /** Parses an FCM data map (`mapOf("w" to "<43 chars>")`) enforcing the exact single-key invariant. */
    fun parseWakeMap(data: Map<String, String>): String? {
        if (data.size != 1) return null
        val w = data["w"] ?: return null
        return w.takeIf { WAKE_ID_RE.matches(it) }
    }

    fun sha256Hex(raw: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(raw.toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }
}

/**
 * Cached native push registration metadata (§5.1). Never stores raw bearer tokens or raw push tokens.
 */
data class NativePushRegistrationCache(
    val sessionTokenHash: String,
    val transport: String,
    val tokenHash: String,
    val registeredAtMs: Long,
) {
    fun needsRegistration(
        sessionTokenHash: String,
        transport: String,
        tokenHash: String,
        nowMs: Long,
    ): Boolean {
        if (this.sessionTokenHash != sessionTokenHash) return true
        if (this.transport != transport) return true
        if (this.tokenHash != tokenHash) return true
        return (nowMs - this.registeredAtMs) >= RingProtocol.REGISTRATION_REFRESH_MS
    }
}

sealed class RingClaimResult {
    data class LiveRing(
        val ringId: String,
        val roomId: String,
        val callerUserId: String,
        val callerDisplayName: String,
        val video: Boolean,
        val expiresAtMs: Long,
        val guests: Boolean,
    ) : RingClaimResult()

    data class FinalState(
        val kind: String,
        val ringId: String,
        val state: String,
    ) : RingClaimResult()

    data object NotFound : RingClaimResult()

    data class Unauthorized(
        val rejection: VerifiedAuthRejection,
    ) : RingClaimResult() {
        val statusCode: Int get() = rejection.statusCode
        val errorCode: String? get() = rejection.errorCode
    }

    data object DeniedOrigin : RingClaimResult()

    data class TransientError(
        val statusCode: Int,
        val retryAfterSec: Long? = null,
    ) : RingClaimResult()
}

sealed class RingDeclineResult {
    data class Done(val ringId: String, val state: String) : RingDeclineResult()
    data class Unauthorized(
        val rejection: VerifiedAuthRejection,
    ) : RingDeclineResult() {
        val statusCode: Int get() = rejection.statusCode
        val errorCode: String? get() = rejection.errorCode
    }
    data object DeniedOrigin : RingDeclineResult()
    data class PermanentFailure(val statusCode: Int) : RingDeclineResult()
    data class TransientError(val statusCode: Int, val retryAfterSec: Long? = null) : RingDeclineResult()
}

/**
 * Narrow ring network port (§5.4): holds ONLY session-credential operations (`claim`, `decline`),
 * with zero access to [org.kysecurity.messages.core.chat.ChatEngine] or any E2EE store.
 */
interface RingWakePort {
    suspend fun claim(wakeId: String): RingClaimResult
    suspend fun decline(ringId: String): RingDeclineResult
}

interface RingApiClient {
    fun registerNativePush(
        origin: String,
        sessionToken: String,
        transport: String,
        token: String,
        p256dh: String? = null,
        auth: String? = null,
        pin: String? = null,
    ): Boolean

    fun deleteNativePush(
        origin: String,
        sessionToken: String,
        pin: String? = null,
    ): Boolean

    fun claimWake(
        origin: String,
        sessionToken: String,
        wakeId: String,
        pin: String? = null,
    ): RingClaimResult

    fun declineRing(
        origin: String,
        sessionToken: String,
        ringId: String,
        pin: String? = null,
    ): RingDeclineResult
}

/**
 * Authenticated HTTP client for `KyMessages-Native` native push and ring routes (§4.1, §4.6),
 * routed through [AuthApi] so every call inherits CertFloor, leaf pinning, and DENIED-origin refusal.
 */
class HttpRingApiClient(
    private val authApi: AuthApi,
) : RingApiClient {

    override fun registerNativePush(
        origin: String,
        sessionToken: String,
        transport: String,
        token: String,
        p256dh: String?,
        auth: String?,
        pin: String?,
    ): Boolean {
        val body = JSONObject()
            .put("transport", transport)
            .put("token", token)
            .put("capabilities", JSONArray().put(RingProtocol.CAPABILITY_RING_V1))
            .apply {
                if (!p256dh.isNullOrBlank()) put("p256dh", p256dh)
                if (!auth.isNullOrBlank()) put("auth", auth)
            }
            .toString()
        return try {
            val (code, _) = authApi.sendAuthenticatedJson(
                origin = origin,
                path = "/api/v1/push/native",
                method = "PUT",
                sessionToken = sessionToken,
                body = body,
                pin = pin,
            )
            code in 200..299
        } catch (_: DeniedOriginException) {
            false
        } catch (_: Exception) {
            false
        }
    }

    override fun deleteNativePush(
        origin: String,
        sessionToken: String,
        pin: String?,
    ): Boolean {
        return try {
            val (code, _) = authApi.sendAuthenticatedJson(
                origin = origin,
                path = "/api/v1/push/native",
                method = "DELETE",
                sessionToken = sessionToken,
                body = null,
                pin = pin,
            )
            code in 200..299 || code == 404
        } catch (_: DeniedOriginException) {
            false
        } catch (_: Exception) {
            false
        }
    }

    override fun claimWake(
        origin: String,
        sessionToken: String,
        wakeId: String,
        pin: String?,
    ): RingClaimResult {
        val (code, respBody, contentType) = try {
            authApi.sendAuthenticatedJsonWithContentType(
                origin = origin,
                path = "/api/v1/wakes/${enc(wakeId)}/claim",
                method = "POST",
                sessionToken = sessionToken,
                body = "{}",
                pin = pin,
            )
        } catch (_: DeniedOriginException) {
            return RingClaimResult.DeniedOrigin
        } catch (e: AuthApiException) {
            return classifyClaimHttpFailure(e)
        } catch (_: Exception) {
            return RingClaimResult.TransientError(0)
        }
        return when {
            code in 200..299 -> parseClaimBody(respBody)
            code == 404 -> RingClaimResult.NotFound
            code == 401 || code == 403 -> {
                val verified = AuthResponseClassifier.verifyHttpError(
                    statusCode = code,
                    contentType = contentType,
                    body = respBody,
                )
                when {
                    verified != null -> RingClaimResult.Unauthorized(verified)
                    code == 403 -> RingClaimResult.NotFound
                    else -> RingClaimResult.TransientError(code)
                }
            }
            code == 429 || code in 500..599 -> RingClaimResult.TransientError(code)
            else -> RingClaimResult.NotFound
        }
    }

    override fun declineRing(
        origin: String,
        sessionToken: String,
        ringId: String,
        pin: String?,
    ): RingDeclineResult {
        val (code, respBody, contentType) = try {
            authApi.sendAuthenticatedJsonWithContentType(
                origin = origin,
                path = "/api/v1/rings/${enc(ringId)}/decline",
                method = "POST",
                sessionToken = sessionToken,
                body = "{}",
                pin = pin,
            )
        } catch (_: DeniedOriginException) {
            return RingDeclineResult.DeniedOrigin
        } catch (e: AuthApiException) {
            val verified = e.verifiedRejection
            return when {
                verified != null -> RingDeclineResult.Unauthorized(verified)
                e.statusCode == 403 -> RingDeclineResult.PermanentFailure(403)
                e.statusCode == 401 || e.statusCode == 429 || e.statusCode in 500..599 ->
                    RingDeclineResult.TransientError(e.statusCode)
                else -> RingDeclineResult.PermanentFailure(e.statusCode)
            }
        } catch (_: Exception) {
            return RingDeclineResult.TransientError(0)
        }
        return when {
            code in 200..299 -> {
                val obj = runCatching { JSONObject(respBody) }.getOrNull()
                RingDeclineResult.Done(
                    ringId = obj?.optString("ring_id", ringId).orEmpty().ifBlank { ringId },
                    state = obj?.optString("state", "declined").orEmpty().ifBlank { "declined" },
                )
            }
            code == 401 || code == 403 -> {
                val verified = AuthResponseClassifier.verifyHttpError(
                    statusCode = code,
                    contentType = contentType,
                    body = respBody,
                )
                when {
                    verified != null -> RingDeclineResult.Unauthorized(verified)
                    code == 403 -> RingDeclineResult.PermanentFailure(403)
                    else -> RingDeclineResult.TransientError(code)
                }
            }
            code == 429 || code in 500..599 -> RingDeclineResult.TransientError(code)
            else -> RingDeclineResult.PermanentFailure(code)
        }
    }

    private fun parseClaimBody(respBody: String): RingClaimResult {
        val obj = try {
            JSONObject(respBody)
        } catch (_: Exception) {
            return RingClaimResult.TransientError(502)
        }
        val kind = obj.optString("kind", "")
        val ringId = obj.optString("ring_id", "")
        val state = obj.optString("state", "")
        if (ringId.isBlank() || state.isBlank()) {
            return RingClaimResult.TransientError(502)
        }
        if (kind == "ring" && state == "ringing") {
            val roomId = obj.optString("room_id", "")
            val callerObj = obj.optJSONObject("caller")
            val callerUserId = callerObj?.optString("user_id", "").orEmpty()
            val callerName = callerObj?.optString("display_name", "").orEmpty()
            val expiresAt = obj.optLong("expires_at", 0L)
            if (roomId.isBlank() || expiresAt <= 0L) {
                return RingClaimResult.TransientError(502)
            }
            return RingClaimResult.LiveRing(
                ringId = ringId,
                roomId = roomId,
                callerUserId = callerUserId,
                callerDisplayName = callerName,
                video = obj.optBoolean("video", false),
                expiresAtMs = expiresAt,
                guests = obj.optBoolean("guests", false),
            )
        }
        return RingClaimResult.FinalState(kind = kind, ringId = ringId, state = state)
    }

    private fun classifyClaimHttpFailure(e: AuthApiException): RingClaimResult = when {
        e.verifiedRejection != null -> RingClaimResult.Unauthorized(e.verifiedRejection)
        e.statusCode == 403 || e.statusCode == 404 -> RingClaimResult.NotFound
        else -> RingClaimResult.TransientError(e.statusCode)
    }

    private fun parseErrorCode(body: String): String? = runCatching {
        JSONObject(body).optString("code", "").takeIf { it.isNotBlank() }
    }.getOrNull()

    private fun enc(value: String): String = URLEncoder.encode(value, Charsets.UTF_8.name())
}

package org.kysecurity.messages.core.calls

import org.json.JSONObject
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.AuthApiException
import java.net.URLEncoder

class CallApiException(
    val statusCode: Int,
    val code: String?,
    message: String,
) : Exception(message) {
    /** The server itself refused, so nothing was joined. A gateway's answer leaves that open. */
    val isRefusal: Boolean get() = statusCode in 400..599 && statusCode != 502 && statusCode != 504
}

interface CallServerClient {
    fun getCallState(roomId: String): CallStateResponse
    fun joinCall(
        roomId: String,
        audio: Boolean = true,
        video: Boolean = false,
        screenShare: Boolean = false,
        protectIp: Boolean = false,
    ): CallJoinResponse

    /** Answers a push ring, binding seat admission atomically to `ring_id` (spec §4.6). */
    fun joinCallForRing(
        roomId: String,
        ringId: String,
        audio: Boolean = true,
        video: Boolean = false,
        screenShare: Boolean = false,
        protectIp: Boolean = false,
    ): CallJoinResponse = joinCall(roomId, audio, video, screenShare, protectIp)

    fun leaveCall(roomId: String)

    /** Leaves a call that this device lost and may join again: a full call keeps the place for a while. */
    fun leaveLostCall(roomId: String) = leaveCall(roomId)
    fun escalateCall(roomId: String, reason: String = "manual"): CallState?
}

/**
 * Authenticated REST client for `KyMessages-Native` `/api/v1/rooms/{id}/calls/` routes,
 * routed through [AuthApi] so every call inherits [org.kysecurity.messages.core.CertFloor]
 * and optional leaf certificate pinning.
 */
class HttpCallServerClient(
    private val authApi: AuthApi,
    private val origin: String,
    private val sessionToken: String,
    private val pin: String? = null,
) : CallServerClient {

    override fun getCallState(roomId: String): CallStateResponse {
        val json = callObject("GET", "/api/v1/rooms/${enc(roomId)}/calls/state", null)
        val callObj = json.optJSONObject("call")
        return CallStateResponse(
            call = callObj?.let { CallJsonParser.parseCallState(it, roomId) },
            sfuAvailable = json.optBoolean("sfu_available", false),
            iceServers = CallJsonParser.parseIceServers(json.optJSONArray("ice_servers")),
        )
    }

    override fun joinCall(
        roomId: String,
        audio: Boolean,
        video: Boolean,
        screenShare: Boolean,
        protectIp: Boolean,
    ): CallJoinResponse = joinCallInternal(roomId, audio, video, screenShare, protectIp, ringId = null)

    override fun joinCallForRing(
        roomId: String,
        ringId: String,
        audio: Boolean,
        video: Boolean,
        screenShare: Boolean,
        protectIp: Boolean,
    ): CallJoinResponse = joinCallInternal(roomId, audio, video, screenShare, protectIp, ringId = ringId)

    private fun joinCallInternal(
        roomId: String,
        audio: Boolean,
        video: Boolean,
        screenShare: Boolean,
        protectIp: Boolean,
        ringId: String?,
    ): CallJoinResponse {
        val body = JSONObject()
            .put("audio", audio)
            .put("video", video)
            .put("screen_share", screenShare)
            .put("protect_ip", protectIp)
            .put("direct_rules", DIRECT_RULES)
            .apply {
                if (!ringId.isNullOrBlank()) put("ring_id", ringId)
            }
            .toString()
        val json = callObject("POST", "/api/v1/rooms/${enc(roomId)}/calls/join", body)
        val parsed = CallJsonParser.parseJoinResponse(json)
        if (parsed.callId.isBlank() || parsed.roomId.isBlank()) {
            throw CallApiException(502, null, "Server returned an invalid call join payload.")
        }
        return parsed
    }

    override fun leaveCall(roomId: String) = leave(roomId, lost = false)

    override fun leaveLostCall(roomId: String) = leave(roomId, lost = true)

    private fun leave(roomId: String, lost: Boolean) {
        callExpectOk("POST", "/api/v1/rooms/${enc(roomId)}/calls/leave", JSONObject().put("lost", lost).toString())
    }

    override fun escalateCall(roomId: String, reason: String): CallState? {
        val body = JSONObject().put("reason", reason).toString()
        val json = callObject("POST", "/api/v1/rooms/${enc(roomId)}/calls/escalate", body)
        return json.optJSONObject("call")?.let { CallJsonParser.parseCallState(it, roomId) }
    }

    private fun callObject(method: String, path: String, body: String?): JSONObject {
        val raw = callExpectOk(method, path, body)
        return JSONObject(raw.ifBlank { "{}" })
    }

    private fun callExpectOk(method: String, path: String, body: String?): String {
        val (code, respBody) = try {
            authApi.sendAuthenticatedJson(
                origin = origin,
                path = path,
                method = method,
                sessionToken = sessionToken,
                body = body,
                pin = pin,
            )
        } catch (e: AuthApiException) {
            throw CallApiException(e.statusCode, null, e.message ?: "Call request failed (${e.statusCode})")
        }
        if (code in 200..299) return respBody
        val (errCode, errMsg) = extractError(respBody, "Call API returned HTTP $code")
        throw CallApiException(code, errCode, errMsg)
    }

    private fun extractError(body: String, fallback: String): Pair<String?, String> = try {
        val obj = JSONObject(body)
        val code = obj.optString("code", "").takeIf { it.isNotBlank() }
        val msg = obj.optString("error", "").takeIf { it.isNotBlank() } ?: fallback
        code to msg
    } catch (_: Exception) {
        null to fallback
    }

    private fun enc(value: String): String = URLEncoder.encode(value, Charsets.UTF_8.name())

    private companion object {
        /** The rules for direct calls this app follows; a hosted server refuses an app from before them. */
        const val DIRECT_RULES = 1
    }
}

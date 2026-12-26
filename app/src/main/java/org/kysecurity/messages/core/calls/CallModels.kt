package org.kysecurity.messages.core.calls

import org.json.JSONArray
import org.json.JSONObject

enum class CallMode(val wireValue: String) {
    P2P_MESH("p2p_mesh"),
    SFU_LIVEKIT("sfu_livekit"),
    ;

    companion object {
        /** Null for a mode this app doesn't know, which must never be taken for direct links. */
        fun fromWire(value: String?): CallMode? = entries.firstOrNull { it.wireValue == value }
    }
}

enum class CallSignalKind(val wireValue: String) {
    OFFER("offer"),
    ANSWER("answer"),
    ICE("ice"),
    E2EE_KEY("e2ee_key"),

    /** The sender's side of the direct link to us failed. */
    LINK_FAILED("link_failed"),

    /** To a guest: a member's user is being asked about them, so the missing answer is no failure. */
    ASKING("asking"),
    ;

    companion object {
        fun fromWire(value: String?): CallSignalKind? = entries.firstOrNull { it.wireValue == value }
    }
}

/**
 * What protects this call's media right now, derived from the active connections themselves
 * (spec §7, matching `web/src/components/chat/CallStage.tsx`).
 */
enum class CallEncryption(val label: String, val detail: String) {
    E2EE(
        label = "End-to-end encrypted",
        detail = "Audio and video are encrypted on each device; the server cannot read them (not independently audited).",
    ),
    GUESTS(
        label = "Guests: in transit only",
        detail = "Members are end-to-end encrypted; guests' audio and video are encrypted in transit only, so the server could read them.",
    ),
    RELAY(
        label = "Relay: in transit only",
        detail = "With a guest in the call, the relay carries it encrypted in transit only, so the relay server could read it.",
    ),
    TRANSIT(
        label = "Encrypted in transit",
        detail = "Audio and video are encrypted in transit only, so the server could read them.",
    ),
}

/**
 * What a member's call is holding back until the user explicitly answers
 * "Continue without end-to-end encryption?" for this call ID (KM-1 / spec §7).
 */
enum class CallConsent {
    RELAY,
    GUESTS,
}

data class CallIceServer(
    val urls: List<String>,
    val username: String? = null,
    val credential: String? = null,
)

data class CallPeer(
    val peerId: String,
    val userId: String,
    val displayName: String,
    val isGuest: Boolean,
    val audio: Boolean,
    val video: Boolean,
    val screenShare: Boolean,
    val protectIp: Boolean,
    val joinedAtMs: Long,
) {
    val peerKey: String get() = peerId.ifBlank { userId }
}

data class CallState(
    val callId: String,
    val roomId: String,
    val active: Boolean,
    val mode: CallMode,
    val epoch: Int,
    val sfuSticky: Boolean,
    val sfuAvailable: Boolean,
    val livekitUrl: String?,
    val ended: Boolean,
    val peers: List<CallPeer>,
)

data class CallJoinResponse(
    val callWsPath: String?,
    val callId: String,
    val roomId: String,
    val peerId: String,
    val mode: CallMode,
    val epoch: Int,
    val sfuSticky: Boolean,
    val iceServers: List<CallIceServer>,
    val livekitUrl: String?,
    val livekitToken: String?,
    val livekitRoom: String?,
    val peers: List<CallPeer>,
    val sfuAvailable: Boolean = false,
    /** Hosted: how many people a direct call takes with video; 0 means no limit. */
    val directMaxVideo: Int = 0,
)

/** The [CallMigratePayload.reason] that is no move: this session's camera and screen stay off. */
const val CALL_VIDEO_REFUSED = "video_refused"

data class CallMigratePayload(
    val callId: String,
    val roomId: String,
    val epoch: Int,
    val targetMode: CallMode,
    val reason: String,
    val livekitUrl: String?,
    val livekitToken: String?,
    val livekitRoom: String?,
    val iceServers: List<CallIceServer>,
    val peers: List<CallPeer>,
)

data class CallSignal(
    val callId: String,
    val roomId: String,
    val fromPeerId: String,
    val toPeerId: String,
    val kind: CallSignalKind,
    val payload: Any?,
)

data class CallStateResponse(
    val call: CallState?,
    val sfuAvailable: Boolean,
    val iceServers: List<CallIceServer>,
)

sealed interface CallWireEvent {
    data class Hello(val userId: String) : CallWireEvent
    data object Pong : CallWireEvent
    data class CallStateEvent(val roomId: String, val state: CallState) : CallWireEvent
    data class CallSignalEvent(val roomId: String, val signal: CallSignal) : CallWireEvent
    data class CallMigrateEvent(val roomId: String, val migrate: CallMigratePayload) : CallWireEvent
    data object AuthRevoked : CallWireEvent

    /** The server can't serve this session for now and has ended its calls. The session stays. */
    data object Unavailable : CallWireEvent
    data class RoomClosed(val roomId: String) : CallWireEvent
}

data class CallParticipantTile(
    val id: String,
    val userId: String,
    val displayName: String,
    val isLocal: Boolean,
    val isGuest: Boolean,
    val audio: Boolean,
    val video: Boolean,
    val screenShare: Boolean,
    /** Their direct link to us is still connecting, or gave up; null while it works. */
    val link: DirectLinkState? = null,
)

data class CallSnapshot(
    val callId: String,
    val roomId: String,
    val myPeerId: String,
    val mode: CallMode,
    val sfuSticky: Boolean,
    val sfuAvailable: Boolean,
    val migrating: Boolean,
    val migrationReason: String,
    val audio: Boolean,
    val video: Boolean,
    val screenShare: Boolean,
    val protectIp: Boolean,
    val protectIpPending: Boolean,
    val startedAtMs: Long,
    val notice: String,
    val encryption: CallEncryption,
    val consent: CallConsent?,
    val tiles: List<CallParticipantTile>,
    /**
     * SFU participants the call roster does not name (rotation v2 Q4): the server let someone
     * into the media room who is not in the call. Shown as a warning; never trusted.
     */
    val unrostered: List<String> = emptyList(),
) {
    val guestNames: List<String>
        get() = tiles.filter { it.isGuest && !it.isLocal }.map { it.displayName.ifBlank { it.userId } }

    /** The people we have no working direct link to. */
    val unlinkedNames: List<String>
        get() = tiles.filter { it.link == DirectLinkState.FAILED }.map { it.displayName.ifBlank { it.userId } }
}

internal object CallJsonParser {
    fun parseIceServers(arr: JSONArray?): List<CallIceServer> {
        if (arr == null) return emptyList()
        val out = ArrayList<CallIceServer>(arr.length())
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val rawUrls = obj.opt("urls")
            val urls = if (rawUrls is String) {
                listOf(rawUrls).filter { it.isNotBlank() }
            } else if (rawUrls is JSONArray) {
                buildList {
                    for (j in 0 until rawUrls.length()) {
                        val u = rawUrls.optString(j, "")
                        if (u.isNotBlank()) add(u)
                    }
                }
            } else {
                emptyList()
            }
            if (urls.isEmpty()) continue
            out += CallIceServer(
                urls = urls,
                username = obj.optString("username", "").takeIf { it.isNotBlank() },
                credential = obj.optString("credential", "").takeIf { it.isNotBlank() },
            )
        }
        return out
    }

    fun parsePeers(arr: JSONArray?): List<CallPeer> {
        if (arr == null) return emptyList()
        val out = ArrayList<CallPeer>(arr.length())
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val userId = obj.optString("user_id", "")
            val peerId = obj.optString("peer_id", "").ifBlank { userId }
            if (peerId.isEmpty() && userId.isEmpty()) continue
            out += CallPeer(
                peerId = peerId,
                userId = userId.ifBlank { peerId },
                displayName = obj.optString("display_name", "").ifBlank { userId.ifBlank { peerId } },
                isGuest = obj.optBoolean("is_guest", false),
                audio = obj.optBoolean("audio", false),
                video = obj.optBoolean("video", false),
                screenShare = obj.optBoolean("screen_share", false),
                protectIp = obj.optBoolean("protect_ip", false),
                joinedAtMs = obj.optLong("joined_at", 0L),
            )
        }
        return out
    }

    fun parseCallState(obj: JSONObject, fallbackRoomId: String = ""): CallState {
        val ended = obj.optBoolean("ended", false)
        val active = if (obj.has("active")) obj.optBoolean("active", !ended) else !ended
        return CallState(
            callId = obj.optString("call_id", ""),
            roomId = obj.optString("room_id", "").ifBlank { fallbackRoomId },
            active = active && !ended,
            mode = CallMode.fromWire(obj.optString("mode")) ?: CallMode.P2P_MESH, // moves nobody: only join and migrate do
            epoch = obj.optInt("epoch", 0),
            sfuSticky = obj.optBoolean("sfu_sticky", false),
            sfuAvailable = obj.optBoolean("sfu_available", false),
            livekitUrl = obj.optString("livekit_url", "").takeIf { it.isNotBlank() && !obj.isNull("livekit_url") },
            ended = ended || !active,
            peers = parsePeers(obj.optJSONArray("peers")),
        )
    }

    fun parseJoinResponse(obj: JSONObject): CallJoinResponse {
        val peerId = obj.optString("peer_id", "")
        return CallJoinResponse(
            callWsPath = obj.optString("call_ws_path", "").takeIf { it.isNotBlank() && !obj.isNull("call_ws_path") },
            callId = obj.optString("call_id", ""),
            roomId = obj.optString("room_id", ""),
            peerId = peerId,
            mode = CallMode.fromWire(obj.optString("mode"))
                ?: throw CallApiException(502, null, "Server returned an invalid call join payload."),
            epoch = obj.optInt("epoch", 0),
            sfuSticky = obj.optBoolean("sfu_sticky", false),
            iceServers = parseIceServers(obj.optJSONArray("ice_servers")),
            livekitUrl = obj.optString("livekit_url", "").takeIf { it.isNotBlank() && !obj.isNull("livekit_url") },
            livekitToken = obj.optString("livekit_token", "").takeIf { it.isNotBlank() && !obj.isNull("livekit_token") },
            livekitRoom = obj.optString("livekit_room", "").takeIf { it.isNotBlank() && !obj.isNull("livekit_room") },
            peers = parsePeers(obj.optJSONArray("peers")),
            sfuAvailable = obj.optBoolean("sfu_available", false),
            directMaxVideo = obj.optInt("direct_max_video", 0).coerceAtLeast(0),
        )
    }

    /** Null without a known target: every server names it, and direct links are nobody's fallback. */
    fun parseMigratePayload(obj: JSONObject, fallbackRoomId: String = ""): CallMigratePayload? {
        return CallMigratePayload(
            callId = obj.optString("call_id", ""),
            roomId = obj.optString("room_id", "").ifBlank { fallbackRoomId },
            epoch = obj.optInt("epoch", 0),
            targetMode = CallMode.fromWire(obj.optString("target_mode")) ?: return null,
            reason = obj.optString("reason", ""),
            livekitUrl = obj.optString("livekit_url", "").takeIf { it.isNotBlank() && !obj.isNull("livekit_url") },
            livekitToken = obj.optString("livekit_token", "").takeIf { it.isNotBlank() && !obj.isNull("livekit_token") },
            livekitRoom = obj.optString("livekit_room", "").takeIf { it.isNotBlank() && !obj.isNull("livekit_room") },
            iceServers = parseIceServers(obj.optJSONArray("ice_servers")),
            peers = parsePeers(obj.optJSONArray("peers")),
        )
    }

    fun parseCallSignal(obj: JSONObject, fallbackRoomId: String = ""): CallSignal? {
        val kind = CallSignalKind.fromWire(obj.optString("kind", "")) ?: return null
        val from = obj.optString("from_peer_id", "").ifBlank { obj.optString("from", "") }
        val to = obj.optString("to_peer_id", "").ifBlank { obj.optString("to", "") }
        val callId = obj.optString("call_id", "")
        if (callId.isEmpty() || from.isEmpty()) return null
        val payload = if (obj.has("data")) obj.opt("data") else obj.opt("payload")
        return CallSignal(
            callId = callId,
            roomId = obj.optString("room_id", "").ifBlank { fallbackRoomId },
            fromPeerId = from,
            toPeerId = to,
            kind = kind,
            payload = payload,
        )
    }
}

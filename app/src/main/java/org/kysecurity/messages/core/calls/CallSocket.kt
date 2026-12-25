package org.kysecurity.messages.core.calls

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import org.kysecurity.messages.core.keyring.AuthResponseClassifier
import org.kysecurity.messages.core.keyring.VerifiedAuthRejection
import org.kysecurity.messages.core.PairPayload
import org.kysecurity.messages.core.RetryDelay
import java.net.URI
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

enum class CallSocketStatus {
    CONNECTING,
    LIVE,
    RECONNECTING,
    OFFLINE,
    REVOKED,
}

interface CallSignalTransport {
    fun sendCallSignal(roomId: String, callId: String, toPeerId: String, kind: CallSignalKind, data: Any?): Boolean
    fun sendCallMedia(roomId: String, callId: String, audio: Boolean, video: Boolean, screenShare: Boolean, protectIp: Boolean): Boolean
    fun sendCallMigrated(roomId: String, callId: String, epoch: Int?): Boolean
    fun sendCallIceFailed(roomId: String, callId: String): Boolean

    /** The direct link to that peer was answered, never worked and will not: the server only counts it. */
    fun sendCallLinkFailed(roomId: String, callId: String, peerId: String): Boolean = false
    fun close()
}

/**
 * Authenticated WebSocket signalling client for `KyMessages-Native` (`/api/v1/ws` or room-routed
 * `call_ws_path`). Uses `Authorization: Bearer <token>` and a caller-provided [OkHttpClient]
 * configured with [org.kysecurity.messages.core.CertFloor] + optional leaf pin.
 *
 * Refuses `ws://` outside explicit loopback test mode ([allowLoopbackHttp]).
 */
class CallSocket(
    private val client: OkHttpClient,
    private val origin: String,
    private val sessionToken: String,
    private val wsPath: String = "/api/v1/ws",
    private val allowLoopbackHttp: Boolean = false,
    private val onStatus: (CallSocketStatus) -> Unit = {},
    private val onEvent: (CallWireEvent) -> Unit,
    private val onReconnect: () -> Unit = {},
    private val onAuthRejected: (VerifiedAuthRejection) -> Unit = {},
    private val onSessionCheckRequested: () -> Unit = {},
    private val reconnectDelay: RetryDelay = RetryDelay(firstMs = 1_000L, capMs = 15_000L),
) : CallSignalTransport {

    private val lock = ReentrantLock()
    private val scheduler = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "kymessages-call-ws").apply { isDaemon = true }
    }
    private val closed = AtomicBoolean(false)
    private val revoked = AtomicBoolean(false)
    private var hasConnectedOnce = false
    private var endSaid = false
    private var attempt = 0
    private var ws: WebSocket? = null
    private var pingFuture: ScheduledFuture<*>? = null
    private var reconnectFuture: ScheduledFuture<*>? = null
    private var liveReady: CompletableDeferred<Boolean> = CompletableDeferred()

    /** Suspends until this socket is open (LIVE), closed/revoked (false), or [timeoutMs] elapses. */
    suspend fun awaitConnected(timeoutMs: Long = 10_000L): Boolean {
        val deferred = lock.withLock {
            if (closed.get() || revoked.get()) return false
            liveReady
        }
        return withTimeoutOrNull(timeoutMs) { deferred.await() } == true
    }

    internal fun handleInboundFrame(text: String) {
        if (closed.get()) return
        val event = parseServerFrame(text) ?: return
        if (event is CallWireEvent.AuthRevoked || event is CallWireEvent.Unavailable) {
            // The frame comes just before the close that means the same.
            if (lock.withLock { endSaid.also { endSaid = true } }) return
        }
        if (event is CallWireEvent.AuthRevoked) {
            // The server's auth.revoked frame carries no code and may be sent for non-revocation
            // reasons; trigger HTTP checks instead of inventing session_revoked or pausing here.
            lock.withLock { liveReady.complete(false) }
            onSessionCheckRequested()
        }
        onEvent(event)
    }

    /** The server closed this socket: with these codes it has also ended the session's calls. */
    private fun handleServerClose(socket: WebSocket, code: Int, reason: String) {
        if (closed.get() || lock.withLock { ws !== socket || endSaid.also { if (endsCalls(code, reason)) endSaid = true } }) return
        if (code == CLOSE_POLICY_VIOLATION) {
            onSessionCheckRequested()
            onEvent(CallWireEvent.AuthRevoked)
        } else if (endsCalls(code, reason)) {
            onEvent(CallWireEvent.Unavailable)
        }
    }

    // 1013 alone also closes overloaded and slow sockets, whose calls go on.
    private fun endsCalls(code: Int, reason: String) =
        code == CLOSE_POLICY_VIOLATION || (code == CLOSE_TRY_AGAIN_LATER && reason == CLOSE_REASON_UNAVAILABLE)

    fun connect() {
        if (closed.get() || revoked.get()) return
        val wsUrl = buildWebSocketUrl(origin, wsPath, allowLoopbackHttp)
        val status = lock.withLock {
            if (closed.get() || revoked.get()) return
            if (hasConnectedOnce) CallSocketStatus.RECONNECTING else CallSocketStatus.CONNECTING
        }
        onStatus(status)

        val request = Request.Builder()
            .url(wsUrl)
            .header("Authorization", "Bearer $sessionToken")
            .header("Origin", origin.trimEnd('/'))
            .build()

        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                val isReconnect = lock.withLock {
                    if (closed.get() || ws !== webSocket) {
                        webSocket.close(1000, "superseded")
                        return
                    }
                    val re = hasConnectedOnce
                    hasConnectedOnce = true
                    attempt = 0
                    endSaid = false
                    liveReady.complete(true)
                    startPingLocked()
                    re
                }
                onStatus(CallSocketStatus.LIVE)
                if (isReconnect) {
                    onReconnect()
                }
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                handleInboundFrame(text)
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                val code = response?.code
                if (code == 401 || code == 403) {
                    val contentType = response.header("Content-Type")
                    val raw = runCatching { response.peekBody(4096).string() }.getOrDefault("")
                    val verified = AuthResponseClassifier.verifyHttpError(code, contentType, raw)
                    if (verified != null) {
                        revoked.set(true)
                        lock.withLock { liveReady.complete(false) }
                        onStatus(CallSocketStatus.REVOKED)
                        onAuthRejected(verified)
                    }
                }
                handleDisconnect(webSocket)
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                runCatching { webSocket.close(code, reason) }
                handleServerClose(webSocket, code, reason)
                handleDisconnect(webSocket)
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                handleServerClose(webSocket, code, reason)
                handleDisconnect(webSocket)
            }
        }
        val replaced = lock.withLock {
            if (closed.get() || revoked.get()) return
            val prev = ws
            // Assign ws under lock together with newWebSocket so fast callbacks never observe ws == null.
            ws = client.newWebSocket(request, listener)
            prev
        }
        runCatching { replaced?.close(1000, "superseded") }
    }

    override fun sendCallSignal(
        roomId: String,
        callId: String,
        toPeerId: String,
        kind: CallSignalKind,
        data: Any?,
    ): Boolean = sendJson(
        JSONObject()
            .put("t", "call.signal")
            .put("room", roomId)
            .put("call_id", callId)
            .put("to_peer_id", toPeerId)
            .put("kind", kind.wireValue)
            .put("data", data ?: JSONObject.NULL),
    )

    override fun sendCallMedia(
        roomId: String,
        callId: String,
        audio: Boolean,
        video: Boolean,
        screenShare: Boolean,
        protectIp: Boolean,
    ): Boolean = sendJson(
        JSONObject()
            .put("t", "call.media")
            .put("room", roomId)
            .put("call_id", callId)
            .put("audio", audio)
            .put("video", video)
            .put("screen_share", screenShare)
            .put("protect_ip", protectIp),
    )

    override fun sendCallMigrated(roomId: String, callId: String, epoch: Int?): Boolean {
        val obj = JSONObject()
            .put("t", "call.migrated")
            .put("room", roomId)
            .put("call_id", callId)
        if (epoch != null) obj.put("epoch", epoch)
        return sendJson(obj)
    }

    override fun sendCallIceFailed(roomId: String, callId: String): Boolean = sendJson(
        JSONObject()
            .put("t", "call.ice_failed")
            .put("room", roomId)
            .put("call_id", callId),
    )

    override fun sendCallLinkFailed(roomId: String, callId: String, peerId: String): Boolean = sendJson(
        JSONObject()
            .put("t", "call.link_failed")
            .put("room", roomId)
            .put("call_id", callId)
            .put("to_peer_id", peerId),
    )

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        val active = lock.withLock {
            stopPingLocked()
            reconnectFuture?.cancel(false)
            reconnectFuture = null
            liveReady.complete(false)
            val current = ws
            ws = null
            current
        }
        runCatching { active?.close(1000, "client_close") }
        scheduler.shutdownNow()
        onStatus(CallSocketStatus.OFFLINE)
    }

    private fun sendJson(obj: JSONObject): Boolean {
        val active = lock.withLock { ws } ?: return false
        return runCatching { active.send(obj.toString()) }.getOrDefault(false)
    }

    private fun handleDisconnect(socket: WebSocket) {
        val shouldReconnect = lock.withLock {
            if (ws !== socket) return@withLock false
            ws = null
            stopPingLocked()
            val canReconnect = !closed.get() && !revoked.get()
            if (canReconnect) {
                if (liveReady.isCompleted) {
                    liveReady = CompletableDeferred()
                }
            } else {
                liveReady.complete(false)
            }
            canReconnect
        }
        if (shouldReconnect) {
            scheduleReconnect()
        }
    }

    private fun startPingLocked() {
        stopPingLocked()
        if (closed.get()) return
        pingFuture = scheduler.scheduleAtFixedRate(
            {
                if (!closed.get()) {
                    sendJson(JSONObject().put("t", "ping"))
                }
            },
            25L,
            25L,
            TimeUnit.SECONDS,
        )
    }

    private fun stopPingLocked() {
        pingFuture?.cancel(false)
        pingFuture = null
    }

    private fun scheduleReconnect() {
        lock.withLock {
            if (closed.get() || revoked.get()) return
            reconnectFuture?.cancel(false)
            val delayMs = reconnectDelay.forAttempt(attempt++)
            reconnectFuture = scheduler.schedule(
                { if (!closed.get() && !revoked.get()) connect() },
                delayMs,
                TimeUnit.MILLISECONDS,
            )
        }
        onStatus(CallSocketStatus.RECONNECTING)
    }

    companion object {
        private const val CLOSE_POLICY_VIOLATION = 1008
        private const val CLOSE_TRY_AGAIN_LATER = 1013
        private const val CLOSE_REASON_UNAVAILABLE = "unavailable"

        fun buildWebSocketUrl(origin: String, path: String, allowLoopbackHttp: Boolean): String {
            val uri = URI(origin.trim().trimEnd('/'))
            val scheme = uri.scheme?.lowercase()
                ?: throw IllegalArgumentException("Missing URL scheme for call WebSocket")
            if (!uri.userInfo.isNullOrEmpty()) {
                throw IllegalArgumentException("Userinfo is not allowed in call WebSocket origin")
            }
            val (host, port) = PairPayload.hostPort(uri)
                ?: throw IllegalArgumentException("Missing or invalid host for call WebSocket")
            val wsScheme = when (scheme) {
                "https" -> "wss"
                "http" -> {
                    if (!allowLoopbackHttp || host !in LOOPBACK_HOSTS) {
                        throw IllegalArgumentException("Cleartext ws:// is forbidden outside loopback tests")
                    }
                    "ws"
                }
                else -> throw IllegalArgumentException("Unsupported scheme for call WebSocket: $scheme")
            }
            val normalizedPath = path.trim()
            require(normalizedPath.startsWith("/") && !normalizedPath.startsWith("//")) {
                "Invalid call WebSocket path: $path"
            }
            val portPart = if (port > 0) ":$port" else ""
            return "$wsScheme://$host$portPart$normalizedPath"
        }

        fun validateLiveKitUrl(rawUrl: String, allowLoopbackHttp: Boolean): String {
            val trimmed = rawUrl.trim()
            val uri = URI(trimmed)
            val scheme = uri.scheme?.lowercase()
                ?: throw IllegalArgumentException("LiveKit URL is missing a scheme")
            if (!uri.userInfo.isNullOrEmpty()) {
                throw IllegalArgumentException("LiveKit URL must not contain userinfo")
            }
            val host = PairPayload.hostPort(uri)?.first
                ?: throw IllegalArgumentException("LiveKit URL is missing a valid host")
            when (scheme) {
                "wss", "https" -> Unit
                "ws", "http" -> {
                    if (!allowLoopbackHttp || host !in LOOPBACK_HOSTS) {
                        throw IllegalArgumentException("Refusing unencrypted LiveKit URL: $scheme://$host")
                    }
                }
                else -> throw IllegalArgumentException("Unsupported LiveKit URL scheme: $scheme")
            }
            return trimmed
        }

        // Canonical hosts (PairPayload.hostPort).
        private val LOOPBACK_HOSTS = setOf("127.0.0.1", "localhost", "[::1]")

        fun parseServerFrame(rawText: String): CallWireEvent? {
            val obj = try {
                JSONObject(rawText)
            } catch (_: Exception) {
                return null
            }
            val t = obj.optString("t", "")
            val roomId = obj.optString("room", "")
            val data = obj.optJSONObject("d")
            return when (t) {
                "hello" -> CallWireEvent.Hello(userId = data?.optString("user_id", "").orEmpty())
                "pong" -> CallWireEvent.Pong
                "auth.revoked" -> CallWireEvent.AuthRevoked
                "unavailable" -> CallWireEvent.Unavailable
                "room.closed" -> if (roomId.isNotEmpty()) CallWireEvent.RoomClosed(roomId) else null
                "call.state" -> {
                    if (data == null) return null
                    val st = CallJsonParser.parseCallState(data, roomId)
                    if (st.roomId.isEmpty()) return null
                    CallWireEvent.CallStateEvent(st.roomId, st)
                }
                "call.signal" -> {
                    if (data == null) return null
                    val sig = CallJsonParser.parseCallSignal(data, roomId) ?: return null
                    if (sig.roomId.isBlank()) return null
                    CallWireEvent.CallSignalEvent(sig.roomId, sig)
                }
                "call.migrate" -> {
                    if (data == null) return null
                    val mig = CallJsonParser.parseMigratePayload(data, roomId) ?: return null
                    if (mig.roomId.isEmpty() || mig.callId.isEmpty()) return null
                    CallWireEvent.CallMigrateEvent(mig.roomId, mig)
                }
                else -> null
            }
        }
    }
}

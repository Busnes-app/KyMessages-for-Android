package org.kysecurity.messages.calls

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import org.kysecurity.messages.DeviceTls
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.calls.CallServerClient
import org.kysecurity.messages.core.calls.CallSessionCoordinator
import org.kysecurity.messages.core.calls.CallSnapshot
import org.kysecurity.messages.core.calls.CallSocket
import org.kysecurity.messages.core.calls.CallState
import org.kysecurity.messages.core.calls.CallWireEvent
import org.kysecurity.messages.core.calls.CryptoEngineCallCrypto
import org.kysecurity.messages.core.calls.HttpCallServerClient
import org.kysecurity.messages.core.calls.InitialCallMedia
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.storage.StoredAccount
import java.net.URI

/**
 * Account-scoped call manager bridging [CallSocket] (`/api/v1/ws`), [HttpCallServerClient],
 * [CallSessionCoordinator], [AndroidCallMediaBackend], and [CallForegroundService].
 */
class CallManager(
    private val appContext: Context,
    private val account: StoredAccount,
    authApi: AuthApi,
    private val crypto: CryptoEngine,
    private val allowLoopbackForTest: Boolean = false,
    private val customOkHttpFactory: ((host: String, pin: String?) -> OkHttpClient)? = null,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val opMutex = Mutex()
    private val callApi: CallServerClient = HttpCallServerClient(
        authApi = authApi,
        origin = account.origin,
        sessionToken = account.sessionToken,
        pin = account.pin,
    )

    private val _activeCall = MutableStateFlow<CallSnapshot?>(null)
    val activeCall: StateFlow<CallSnapshot?> = _activeCall.asStateFlow()

    private val _activeCallsByRoom = MutableStateFlow<Map<String, CallState>>(emptyMap())
    val activeCallsByRoom: StateFlow<Map<String, CallState>> = _activeCallsByRoom.asStateFlow()

    private val _sfuAvailable = MutableStateFlow(false)
    val sfuAvailable: StateFlow<Boolean> = _sfuAvailable.asStateFlow()

    private val _renderState = MutableStateFlow<CallVideoRenderState?>(null)
    val renderState: StateFlow<CallVideoRenderState?> = _renderState.asStateFlow()

    private val _callError = MutableStateFlow<String?>(null)
    val callError: StateFlow<String?> = _callError.asStateFlow()

    @Volatile
    private var coordinator: CallSessionCoordinator? = null

    @Volatile
    private var backend: AndroidCallMediaBackend? = null
    private var renderCollectorJob: Job? = null

    @Volatile
    private var sharedSocket: CallSocket? = null

    @Volatile
    private var closed = false

    private val originHost: String = runCatching { URI(account.origin).host?.lowercase().orEmpty() }.getOrDefault("")

    private fun okHttpForUrl(rawUrl: String): OkHttpClient {
        val host = URI(rawUrl).host?.lowercase().orEmpty()
        val pin = if (host.isNotEmpty() && host == originHost) account.pin else null
        return customOkHttpFactory?.invoke(host, pin) ?: DeviceTls.okHttpClientForHost(host, pin)
    }

    /** Ensures the shared `/api/v1/ws` socket is connected for live `call.state` / P2P signalling. */
    fun ensureSocketConnected() {
        if (closed || sharedSocket != null) return
        val client = runCatching { okHttpForUrl(account.origin) }.getOrNull() ?: return
        val sock = CallSocket(
            client = client,
            origin = account.origin,
            sessionToken = account.sessionToken,
            wsPath = "/api/v1/ws",
            allowLoopbackHttp = allowLoopbackForTest,
            onEvent = { event -> dispatchSharedEvent(event) },
        )
        sharedSocket = sock
        sock.connect()
    }

    fun updateBootstrapCalls(activeCalls: Map<String, CallState>, sfuAvailable: Boolean) {
        _sfuAvailable.value = sfuAvailable
        _activeCallsByRoom.value = activeCalls
    }

    suspend fun refreshRoomCallState(roomId: String) {
        if (closed) return
        runCatching {
            val resp = withContext(Dispatchers.IO) { callApi.getCallState(roomId) }
            if (resp.sfuAvailable) _sfuAvailable.value = true
            _activeCallsByRoom.update { current ->
                val next = current.toMutableMap()
                val st = resp.call
                if (st != null && st.active && !st.ended && st.peers.isNotEmpty()) {
                    next[roomId] = st
                } else {
                    next.remove(roomId)
                }
                next
            }
        }
    }

    fun clearError() {
        _callError.value = null
    }

    suspend fun startOrJoinCall(
        roomId: String,
        video: Boolean,
        protectIp: Boolean = false,
    ) = opMutex.withLock {
        if (closed) return@withLock
        _callError.value = null
        ensureSocketConnected()

        // End any previous active call cleanly before starting a new one.
        if (coordinator != null) {
            leaveCallLocked()
        }

        try {
            val stateResp = runCatching { withContext(Dispatchers.IO) { callApi.getCallState(roomId) } }.getOrNull()
            val sfuAvail = (stateResp?.sfuAvailable == true) || _sfuAvailable.value
            if (sfuAvail) _sfuAvailable.value = true

            val joinResp = withContext(Dispatchers.IO) {
                callApi.joinCall(
                    roomId = roomId,
                    audio = true,
                    video = video,
                    screenShare = false,
                    protectIp = protectIp,
                )
            }

            val media = AndroidCallMediaBackend(
                appContext = appContext,
                okHttpForLiveKitUrl = { url -> okHttpForUrl(url) },
                allowLoopbackLiveKit = allowLoopbackForTest,
            )
            backend = media
            renderCollectorJob?.cancel()
            renderCollectorJob = scope.launch {
                media.renderState.collect { st -> _renderState.value = st }
            }

            val displayName = account.displayName.ifBlank { account.username.ifBlank { account.userId } }
            var createdCoord: CallSessionCoordinator? = null
            val coord = CallSessionCoordinator(
                localUserId = account.userId,
                localDisplayName = displayName,
                isGuest = false,
                sfuAvailableInitial = sfuAvail,
                crypto = CryptoEngineCallCrypto(crypto),
                media = media,
                sharedSocket = { sharedSocket },
                openRoomSocketFactory = { path, onEvent, onReconnect, onRevoked ->
                    val roomSock = CallSocket(
                        client = okHttpForUrl(account.origin),
                        origin = account.origin,
                        sessionToken = account.sessionToken,
                        wsPath = path,
                        allowLoopbackHttp = allowLoopbackForTest,
                        onStatus = { status ->
                            if (status == org.kysecurity.messages.core.calls.CallSocketStatus.REVOKED) {
                                onRevoked()
                            }
                        },
                        onEvent = onEvent,
                        onReconnect = onReconnect,
                    )
                    roomSock.connect()
                    roomSock
                },
                rejoin = { a, v, s, p ->
                    withContext(Dispatchers.IO) {
                        callApi.joinCall(roomId, audio = a, video = v, screenShare = s, protectIp = p)
                    }
                },
                onChange = { snap ->
                    val origin = createdCoord
                    if (origin != null && coordinator === origin) {
                        _activeCall.value = snap
                        CallForegroundService.start(appContext, cameraActive = snap.video)
                    }
                },
                onEnded = {
                    val ended = createdCoord
                    scope.launch {
                        opMutex.withLock {
                            if (ended != null && coordinator === ended) {
                                cleanupEndedCallLocked()
                            }
                        }
                    }
                },
                parentScope = scope,
            )
            createdCoord = coord
            coordinator = coord
            CallForegroundService.start(appContext, cameraActive = video)
            coord.start(joinResp, InitialCallMedia(audio = true, video = video, protectIp = protectIp))
        } catch (e: Throwable) {
            cleanupEndedCallLocked()
            runCatching { withContext(Dispatchers.IO) { callApi.leaveCall(roomId) } }
            _callError.value = e.message ?: "Could not start encrypted call."
        }
    }

    suspend fun leaveCall() = opMutex.withLock {
        leaveCallLocked()
    }

    private suspend fun leaveCallLocked() {
        val activeRoomId = _activeCall.value?.roomId
        val coord = coordinator
        coordinator = null
        renderCollectorJob?.cancel()
        renderCollectorJob = null
        backend = null
        _activeCall.value = null
        _renderState.value = null
        CallForegroundService.stop(appContext)
        runCatching { coord?.dispose() }
        if (!activeRoomId.isNullOrBlank()) {
            runCatching { withContext(Dispatchers.IO) { callApi.leaveCall(activeRoomId) } }
            refreshRoomCallState(activeRoomId)
        }
    }

    private suspend fun cleanupEndedCallLocked() {
        val coord = coordinator
        coordinator = null
        renderCollectorJob?.cancel()
        renderCollectorJob = null
        backend = null
        _activeCall.value = null
        _renderState.value = null
        CallForegroundService.stop(appContext)
        runCatching { coord?.dispose() }
    }

    suspend fun allowWithoutE2EE() {
        coordinator?.allowWithoutE2EE()
    }

    suspend fun toggleAudio() {
        coordinator?.toggleAudio()
    }

    suspend fun toggleVideo() {
        coordinator?.toggleVideo()
    }

    suspend fun switchCamera() {
        coordinator?.switchCamera()
    }

    fun toggleSpeakerphone() {
        val current = _renderState.value?.speakerphoneEnabled ?: false
        coordinator?.setSpeakerphone(!current)
    }

    suspend fun toggleProtectIp() {
        coordinator?.toggleProtectIp()
    }

    private fun dispatchSharedEvent(event: CallWireEvent) {
        when (event) {
            is CallWireEvent.CallStateEvent -> {
                _activeCallsByRoom.update { current ->
                    val next = current.toMutableMap()
                    if (event.state.active && !event.state.ended && event.state.peers.isNotEmpty()) {
                        next[event.roomId] = event.state
                    } else {
                        next.remove(event.roomId)
                    }
                    next
                }
                if (event.state.sfuAvailable) _sfuAvailable.value = true
                coordinator?.handleCallState(event.state)
            }
            is CallWireEvent.CallSignalEvent -> coordinator?.handleSignal(event.signal)
            is CallWireEvent.CallMigrateEvent -> coordinator?.handleMigrate(event.migrate)
            is CallWireEvent.AuthRevoked -> {
                scope.launch { opMutex.withLock { leaveCallLocked() } }
            }
            is CallWireEvent.RoomClosed -> {
                _activeCallsByRoom.update { it - event.roomId }
                if (_activeCall.value?.roomId == event.roomId) {
                    scope.launch { opMutex.withLock { leaveCallLocked() } }
                }
            }
            else -> Unit
        }
    }

    fun close() {
        if (closed) return
        closed = true
        sharedSocket?.close()
        sharedSocket = null
        val coord = coordinator
        coordinator = null
        renderCollectorJob?.cancel()
        renderCollectorJob = null
        backend = null
        _activeCall.value = null
        _renderState.value = null
        CallForegroundService.stop(appContext)
        scope.launch {
            runCatching { coord?.dispose() }
            scope.cancel()
        }
    }
}

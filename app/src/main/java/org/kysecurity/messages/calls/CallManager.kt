package org.kysecurity.messages.calls

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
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
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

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
    // Dedicated scope for hang-up and sign-out teardown so Activity recreation cannot cancel
    // media disposal or server leave notification.
    private val teardownScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val opMutex = Mutex()
    private val callEpoch = AtomicLong(0L)
    private val inFlightRoomId = AtomicReference<String?>(null)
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
    private val socketLock = Any()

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
        val sock = synchronized(socketLock) {
            if (closed || sharedSocket != null) return
            val client = runCatching { okHttpForUrl(account.origin) }.getOrNull() ?: return
            CallSocket(
                client = client,
                origin = account.origin,
                sessionToken = account.sessionToken,
                wsPath = "/api/v1/ws",
                allowLoopbackHttp = allowLoopbackForTest,
                onEvent = { event -> dispatchSharedEvent(event) },
                onReconnect = {
                    val activeCoord = coordinator
                    if (!closed && activeCoord != null) {
                        scope.launch { activeCoord.handleSharedSocketReconnect() }
                    }
                },
            ).also { sharedSocket = it }
        }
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
    ) {
        val myEpoch = callEpoch.incrementAndGet()
        inFlightRoomId.set(roomId)
        opMutex.withLock {
            if (closed || callEpoch.get() != myEpoch) return@withLock
            _callError.value = null
            ensureSocketConnected()

            // End any previous active call cleanly before starting a new one.
            if (coordinator != null || backend != null) {
                leaveCallLocked()
            }
            if (closed || callEpoch.get() != myEpoch) return@withLock

            var joinedOnServer = false
            try {
                val stateResp = runCatching { withContext(Dispatchers.IO) { callApi.getCallState(roomId) } }.getOrNull()
                if (closed || callEpoch.get() != myEpoch) return@withLock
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
                joinedOnServer = true
                if (closed || callEpoch.get() != myEpoch) {
                    withContext(NonCancellable) {
                        runCatching { withContext(Dispatchers.IO) { callApi.leaveCall(roomId) } }
                    }
                    return@withLock
                }

                if (joinResp.callWsPath.isNullOrBlank()) {
                    val connected = sharedSocket?.awaitConnected(timeoutMs = 10_000L) == true
                    if (closed || callEpoch.get() != myEpoch) {
                        withContext(NonCancellable) {
                            runCatching { withContext(Dispatchers.IO) { callApi.leaveCall(roomId) } }
                        }
                        return@withLock
                    }
                    if (!connected) {
                        throw IllegalStateException("Call signalling connection unavailable; try again.")
                    }
                }

                val media = AndroidCallMediaBackend(
                    appContext = appContext,
                    okHttpForLiveKitUrl = { url -> okHttpForUrl(url) },
                    allowLoopbackLiveKit = allowLoopbackForTest,
                )
                backend = media
                renderCollectorJob?.cancel()
                renderCollectorJob = scope.launch {
                    media.renderState.collect { st ->
                        if (!closed && callEpoch.get() == myEpoch && backend === media) {
                            _renderState.value = st
                        }
                    }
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
                        if (!closed && callEpoch.get() == myEpoch && origin != null && coordinator === origin) {
                            _activeCall.value = snap
                            CallForegroundService.start(appContext, cameraActive = snap.video)
                        }
                    },
                    onEnded = {
                        val ended = createdCoord
                        teardownScope.launch {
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
                if (closed || callEpoch.get() != myEpoch) {
                    withContext(NonCancellable) {
                        coord.dispose()
                        runCatching { withContext(Dispatchers.IO) { callApi.leaveCall(roomId) } }
                    }
                    return@withLock
                }
                coordinator = coord
                CallForegroundService.start(appContext, cameraActive = video)
                coord.start(joinResp, InitialCallMedia(audio = true, video = video, protectIp = protectIp))
                if (closed || callEpoch.get() != myEpoch) {
                    withContext(NonCancellable) {
                        leaveCallLocked(fallbackRoomId = roomId)
                    }
                }
            } catch (e: Throwable) {
                withContext(NonCancellable) {
                    cleanupEndedCallLocked()
                    if (joinedOnServer) {
                        runCatching { withContext(Dispatchers.IO) { callApi.leaveCall(roomId) } }
                    }
                }
                if (!closed && callEpoch.get() == myEpoch) {
                    _callError.value = e.message ?: "Could not start encrypted call."
                }
            } finally {
                inFlightRoomId.compareAndSet(roomId, null)
            }
        }
    }

    suspend fun leaveCall() {
        // Immediately bump callEpoch and abort any active or in-flight call BEFORE waiting on
        // opMutex so a stalled SFU/P2P handshake cannot block hang-up, and run full disposal on
        // manager-owned teardownScope so Activity recreation cannot cancel media cleanup.
        callEpoch.incrementAndGet()
        val immediateRoomId = _activeCall.value?.roomId ?: inFlightRoomId.getAndSet(null)
        val immediateCoord = coordinator
        val immediateMedia = backend
        coordinator = null
        backend = null
        renderCollectorJob?.cancel()
        renderCollectorJob = null
        _activeCall.value = null
        _renderState.value = null
        CallForegroundService.stop(appContext)
        runCatching { immediateCoord?.abortImmediately() }
        runCatching { immediateMedia?.stopCaptureImmediately() }

        val job = teardownScope.launch {
            runCatching { immediateCoord?.dispose() }
            if (immediateCoord == null && immediateMedia != null) {
                runCatching { immediateMedia.close() }
            }
            if (!immediateRoomId.isNullOrBlank()) {
                runCatching { callApi.leaveCall(immediateRoomId) }
                refreshRoomCallState(immediateRoomId)
            }
            opMutex.withLock {
                leaveCallLocked()
            }
        }
        job.join()
    }

    private suspend fun leaveCallLocked(fallbackRoomId: String? = null) = withContext(NonCancellable) {
        val activeRoomId = _activeCall.value?.roomId ?: fallbackRoomId
        val coord = coordinator
        val media = backend
        coordinator = null
        renderCollectorJob?.cancel()
        renderCollectorJob = null
        backend = null
        _activeCall.value = null
        _renderState.value = null
        CallForegroundService.stop(appContext)
        // Stop mic/camera capture and revoke keys synchronously before awaiting disposal.
        runCatching { coord?.abortImmediately() }
        runCatching { media?.stopCaptureImmediately() }
        runCatching { coord?.dispose() }
        if (coord == null && media != null) {
            runCatching { media.close() }
        }
        if (!activeRoomId.isNullOrBlank()) {
            runCatching { withContext(Dispatchers.IO) { callApi.leaveCall(activeRoomId) } }
            refreshRoomCallState(activeRoomId)
        }
    }

    private suspend fun cleanupEndedCallLocked() = withContext(NonCancellable) {
        val coord = coordinator
        val media = backend
        coordinator = null
        renderCollectorJob?.cancel()
        renderCollectorJob = null
        backend = null
        _activeCall.value = null
        _renderState.value = null
        CallForegroundService.stop(appContext)
        runCatching { coord?.abortImmediately() }
        runCatching { media?.stopCaptureImmediately() }
        runCatching { coord?.dispose() }
        if (coord == null && media != null) {
            runCatching { media.close() }
        }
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
        val sock = synchronized(socketLock) {
            if (closed) return
            closed = true
            val current = sharedSocket
            sharedSocket = null
            current
        }
        callEpoch.incrementAndGet()
        // Immediately revoke capture, keys, signalling, and in-flight work synchronously before
        // awaiting opMutex so peers cannot receive media while a transition or network call unwinds.
        val activeRoomId = _activeCall.value?.roomId ?: inFlightRoomId.getAndSet(null)
        val coord = coordinator
        val media = backend
        coordinator = null
        backend = null
        renderCollectorJob?.cancel()
        renderCollectorJob = null
        _activeCall.value = null
        _renderState.value = null
        CallForegroundService.stop(appContext)
        runCatching { sock?.close() }
        runCatching { coord?.abortImmediately() }
        runCatching { media?.stopCaptureImmediately() }
        scope.cancel()

        teardownScope.launch {
            runCatching { coord?.dispose() }
            if (coord == null && media != null) {
                runCatching { media.close() }
            }
            if (!activeRoomId.isNullOrBlank()) {
                runCatching { callApi.leaveCall(activeRoomId) }
            }
            opMutex.withLock {
                leaveCallLocked()
            }
            teardownScope.cancel()
        }
    }
}

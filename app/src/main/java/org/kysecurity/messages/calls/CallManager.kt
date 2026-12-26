package org.kysecurity.messages.calls

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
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
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.DeviceTls
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.DeniedOriginException
import org.kysecurity.messages.core.PairPayload
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.VerifiedAuthRejection
import org.kysecurity.messages.core.calls.CallApiException
import org.kysecurity.messages.core.calls.CallCrypto
import org.kysecurity.messages.core.calls.CallMediaBackend
import org.kysecurity.messages.core.calls.CallServerClient
import org.kysecurity.messages.core.calls.CallSessionCoordinator
import org.kysecurity.messages.core.calls.CallSignalTransport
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
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

/**
 * Account-scoped call manager bridging [CallSocket] (`/api/v1/ws`), [HttpCallServerClient],
 * [CallSessionCoordinator], [AndroidCallMediaBackend], and [CallForegroundService].
 */
class CallManager internal constructor(
    private val appContext: Context?,
    private val account: StoredAccount,
    private val callApi: CallServerClient,
    private val callCrypto: CallCrypto,
    private val allowLoopbackForTest: Boolean = false,
    private val customOkHttpFactory: ((host: String, pin: String?) -> OkHttpClient)? = null,
    private val mediaBackendFactory: (() -> CallMediaBackend)? = null,
    private val onForegroundService: ((active: Boolean, cameraActive: Boolean) -> Unit)? = null,
    private val sharedSocketOverride: CallSignalTransport? = null,
    private val onAuthRejected: (VerifiedAuthRejection, path: String) -> Unit = { _, _ -> },
    private val onSessionCheckRequested: () -> Unit = {},
) {
    constructor(
        appContext: Context,
        account: StoredAccount,
        authApi: AuthApi,
        crypto: CryptoEngine,
        allowLoopbackForTest: Boolean = false,
        customOkHttpFactory: ((host: String, pin: String?) -> OkHttpClient)? = null,
        onSessionCheckRequested: () -> Unit = {},
    ) : this(
        appContext = appContext,
        account = account,
        callApi = HttpCallServerClient(
            authApi = authApi,
            origin = account.origin,
            sessionToken = account.sessionToken,
            pin = account.pin,
        ),
        callCrypto = CryptoEngineCallCrypto(crypto),
        allowLoopbackForTest = allowLoopbackForTest,
        customOkHttpFactory = customOkHttpFactory,
        onAuthRejected = { rejection, path ->
            authApi.notifyAuthenticatedRejection(
                origin = account.origin,
                bearerToken = account.sessionToken,
                rejection = rejection,
                path = path,
            )
        },
        onSessionCheckRequested = onSessionCheckRequested,
    )

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    // Dedicated scope for hang-up and sign-out teardown so Activity recreation cannot cancel
    // media disposal or server leave notification.
    private val teardownScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val opMutex = Mutex()
    private val callStateLock = Any()
    private val callEpoch = AtomicLong(0L)
    private val inFlightRoomId = AtomicReference<String?>(null)
    // Tracks in-flight out-of-lock server leaveCall() jobs per room so a rapid rejoin of the same
    // room waits for its previous server leave to finish before issuing joinCall().
    private val pendingLeaveByRoom = ConcurrentHashMap<String, Job>()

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

    /** A call that ended because its connection was lost: [why] to show, and what joining again needs. */
    data class LostCall(val roomId: String, val video: Boolean, val protectIp: Boolean, val why: String)

    private val _lostCall = MutableStateFlow<LostCall?>(null)
    val lostCall: StateFlow<LostCall?> = _lostCall.asStateFlow()

    fun clearLostCall() {
        _lostCall.value = null
    }

    @Volatile
    private var coordinator: CallSessionCoordinator? = null
    // Buffers shared-socket call events arriving between REST joinCall and coord.start() completion
    // so early roster updates, E2EE keys, and SDP offers are replayed in strict FIFO order.
    private var startupBufferEpoch: Long = 0L
    private var startupBufferRoomId: String? = null
    private val startupBufferedEvents = ArrayDeque<CallWireEvent>()

    @Volatile
    private var backend: CallMediaBackend? = null
    private var renderCollectorJob: Job? = null
    private var activeRingId: String? = null
    private var activeRingEndedCallback: ((String) -> Unit)? = null
    private val cancelledRingIds = LinkedHashSet<String>()

    private fun detachActiveRingLocked(): Pair<String, (String) -> Unit>? {
        val r = activeRingId
        val cb = activeRingEndedCallback
        activeRingId = null
        activeRingEndedCallback = null
        return if (r != null && cb != null) r to cb else null
    }

    @Volatile
    private var sharedSocket: CallSocket? = null
    private val socketLock = Any()

    @Volatile
    private var closed = false

    private val originHost: String? = runCatching { PairPayload.hostPort(URI(account.origin))?.first }.getOrNull()

    /** What the foreground service was last started for; null while it is stopped. */
    private var serviceCamera: Boolean? = null

    private fun startForegroundService(cameraActive: Boolean) {
        if (serviceCamera == cameraActive) return
        val started = if (onForegroundService != null) {
            onForegroundService.invoke(true, cameraActive)
            true
        } else {
            appContext?.let { CallForegroundService.start(it, cameraActive = cameraActive) } == true
        }
        if (started) serviceCamera = cameraActive
    }

    private fun stopForegroundService() {
        serviceCamera = null
        onForegroundService?.invoke(false, false)
            ?: appContext?.let { CallForegroundService.stop(it) }
    }

    private fun okHttpForUrl(rawUrl: String): OkHttpClient {
        val (host, pin) = clientTarget(rawUrl, originHost, account.pin, BuildConfig.IS_STAGING)
        return customOkHttpFactory?.invoke(host, pin) ?: DeviceTls.okHttpClientForHost(host, pin)
    }

    /** Ensures the shared `/api/v1/ws` socket is connected for live `call.state` / P2P signalling. */
    fun ensureSocketConnected() {
        if (sharedSocketOverride != null) return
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
                onAuthRejected = { rejection -> onAuthRejected(rejection, "/api/v1/ws") },
                onSessionCheckRequested = onSessionCheckRequested,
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
        audio: Boolean = true,
        ringId: String? = null,
        isRingStillCurrent: (() -> Boolean)? = null,
        onRingJoinSettled: ((ringId: String, joined: Boolean) -> Unit)? = null,
        onRingCallEnded: ((String) -> Unit)? = null,
    ) = startOrJoinCallInternal(
        roomId = roomId,
        video = video,
        protectIp = protectIp,
        audio = audio,
        ringId = ringId,
        isRingStillCurrent = isRingStillCurrent,
        onRingJoinSettled = onRingJoinSettled,
        onRingCallEnded = onRingCallEnded,
        requiredEpoch = null,
    )

    private suspend fun startOrJoinCallInternal(
        roomId: String,
        video: Boolean,
        protectIp: Boolean,
        audio: Boolean,
        ringId: String? = null,
        isRingStillCurrent: (() -> Boolean)? = null,
        onRingJoinSettled: ((ringId: String, joined: Boolean) -> Unit)? = null,
        onRingCallEnded: ((String) -> Unit)? = null,
        requiredEpoch: Long?,
    ) {
        val myEpoch = synchronized(callStateLock) {
            if (closed ||
                (requiredEpoch != null && callEpoch.get() != requiredEpoch) ||
                (ringId != null && (ringId in cancelledRingIds || isRingStillCurrent?.invoke() == false))
            ) {
                if (ringId != null) onRingJoinSettled?.invoke(ringId, false)
                return
            }
            callEpoch.incrementAndGet().also { inFlightRoomId.set(roomId) }
        }
        var ringSettled = false
        opMutex.withLock {
            val ringCancelled = ringId != null &&
                (synchronized(callStateLock) { ringId in cancelledRingIds } || isRingStillCurrent?.invoke() == false)
            if (closed || callEpoch.get() != myEpoch || ringCancelled) {
                if (ringId != null) {
                    ringSettled = true
                    onRingJoinSettled?.invoke(ringId, false)
                }
                return@withLock
            }
            _callError.value = null
            _lostCall.value = null
            ensureSocketConnected()

            // End any previous active call cleanly before starting a new one.
            if (coordinator != null || backend != null) {
                leaveCallLocked()
            }
            if (closed || callEpoch.get() != myEpoch) {
                if (ringId != null) {
                    ringSettled = true
                    onRingJoinSettled?.invoke(ringId, false)
                }
                return@withLock
            }

            // Serialize same-room joins behind any in-flight server leaveCall() so a delayed HTTP
            // leave from the previous call can never remove the replacement call's seat.
            while (true) {
                val pendingLeave = pendingLeaveByRoom[roomId] ?: break
                pendingLeave.join()
                if (closed || callEpoch.get() != myEpoch) {
                    if (ringId != null) {
                        ringSettled = true
                        onRingJoinSettled?.invoke(ringId, false)
                    }
                    return@withLock
                }
            }

            var joinAttemptedOnServer = false
            var localCoord: CallSessionCoordinator? = null

            // [handleLost] then gives the seat back, as lost: a second, plain leave could take the new one.
            val lostHere = AtomicBoolean(false)
            var localMedia: CallMediaBackend? = null
            try {
                val stateResp = runCatching { withContext(Dispatchers.IO) { callApi.getCallState(roomId) } }.getOrNull()
                if (closed || callEpoch.get() != myEpoch) return@withLock
                val sfuAvail = (stateResp?.sfuAvailable == true) || _sfuAvailable.value
                if (sfuAvail) _sfuAvailable.value = true

                synchronized(callStateLock) {
                    if (!closed && callEpoch.get() == myEpoch) {
                        startupBufferEpoch = myEpoch
                        startupBufferRoomId = roomId
                        startupBufferedEvents.clear()
                    }
                }
                val joinResp = withContext(Dispatchers.IO) {
                    // Mark attempted BEFORE the blocking HTTP call so if the caller coroutine is
                    // cancelled while joinCall succeeds on the server (withContext discards the
                    // response), the catch block still issues an idempotent server leaveCall.
                    joinAttemptedOnServer = true
                    if (ringId != null) {
                        callApi.joinCallForRing(
                            roomId = roomId,
                            ringId = ringId,
                            audio = audio,
                            video = video,
                            screenShare = false,
                            protectIp = protectIp,
                        )
                    } else {
                        callApi.joinCall(
                            roomId = roomId,
                            audio = audio,
                            video = video,
                            screenShare = false,
                            protectIp = protectIp,
                        )
                    }
                }
                if (closed || callEpoch.get() != myEpoch) {
                    withContext(NonCancellable) {
                        runCatching { withContext(Dispatchers.IO) { callApi.leaveCall(roomId) } }
                    }
                    return@withLock
                }

                if (joinResp.callWsPath.isNullOrBlank() && sharedSocketOverride == null) {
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

                val media: CallMediaBackend = mediaBackendFactory?.invoke() ?: AndroidCallMediaBackend(
                    appContext = requireNotNull(appContext) { "appContext required for AndroidCallMediaBackend" },
                    okHttpForLiveKitUrl = { url -> okHttpForUrl(url) },
                    allowLoopbackLiveKit = allowLoopbackForTest,
                )
                localMedia = media

                val displayName = account.displayName.ifBlank { account.username.ifBlank { account.userId } }
                var createdCoord: CallSessionCoordinator? = null
                val coord = CallSessionCoordinator(
                    localUserId = account.userId,
                    localDisplayName = displayName,
                    isGuest = false,
                    sfuAvailableInitial = sfuAvail,
                    crypto = callCrypto,
                    media = media,
                    sharedSocket = { sharedSocketOverride ?: sharedSocket },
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
                            onAuthRejected = { rejection -> onAuthRejected(rejection, path) },
                            onSessionCheckRequested = onSessionCheckRequested,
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
                        synchronized(callStateLock) {
                            if (!closed && callEpoch.get() == myEpoch && origin != null && coordinator === origin) {
                                _activeCall.value = snap
                                startForegroundService(cameraActive = snap.video)
                            }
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
                    onLost = { hadVideo, hidIp, why ->
                        lostHere.set(true)
                        handleLost(myEpoch, createdCoord, LostCall(roomId, hadVideo, hidIp, why))
                    },
                    onUnavailable = { endCallAsUnavailable() },
                    onKeyFailure = { restart, message ->
                        handleKeyFailure(
                            expectedEpoch = myEpoch,
                            failed = createdCoord,
                            roomId = roomId,
                            fallbackAudio = audio,
                            fallbackVideo = video,
                            fallbackProtectIp = protectIp,
                            restart = restart,
                            message = message,
                        )
                    },
                    parentScope = scope,
                )
                createdCoord = coord
                localCoord = coord

                val installed = synchronized(callStateLock) {
                    if (closed ||
                        callEpoch.get() != myEpoch ||
                        (ringId != null && (ringId in cancelledRingIds || isRingStillCurrent?.invoke() == false))
                    ) {
                        false
                    } else {
                        backend = media
                        coordinator = coord
                        activeRingId = ringId
                        activeRingEndedCallback = onRingCallEnded
                        renderCollectorJob?.cancel()
                        renderCollectorJob = if (media is AndroidCallMediaBackend) {
                            scope.launch {
                                media.renderState.collect { st ->
                                    synchronized(callStateLock) {
                                        if (!closed && callEpoch.get() == myEpoch && backend === media) {
                                            _renderState.value = st
                                        }
                                    }
                                }
                            }
                        } else {
                            null
                        }
                        startForegroundService(cameraActive = video)
                        true
                    }
                }
                if (!installed) {
                    withContext(NonCancellable) {
                        runCatching { coord.abortImmediately() }
                        runCatching { media.stopCaptureImmediately() }
                        runCatching { coord.dispose() }
                        runCatching { withContext(Dispatchers.IO) { callApi.leaveCall(roomId) } }
                    }
                    return@withLock
                }
                if (ringId != null) {
                    ringSettled = true
                    onRingJoinSettled?.invoke(ringId, true)
                }

                coord.start(
                    joinResp = joinResp,
                    initialMedia = InitialCallMedia(audio = audio, video = video, protectIp = protectIp),
                    onIdentityReady = { drainStartupBuffer(myEpoch, coord) },
                )
                if (closed || callEpoch.get() != myEpoch) {
                    withContext(NonCancellable) {
                        runCatching { coord.abortImmediately() }
                        runCatching { media.stopCaptureImmediately() }
                        runCatching { coord.dispose() }
                        if (callEpoch.get() == myEpoch) {
                            leaveCallLocked(fallbackRoomId = roomId)
                        } else if (!lostHere.get()) {
                            runCatching { withContext(Dispatchers.IO) { callApi.leaveCall(roomId) } }
                        }
                    }
                } else if (coord.isDisposed()) {
                    cleanupEndedCallLocked()
                } else {
                    drainStartupBuffer(myEpoch, coord)
                }
            } catch (e: Throwable) {
                withContext(NonCancellable) {
                    if (callEpoch.get() == myEpoch) {
                        cleanupEndedCallLocked()
                    } else {
                        runCatching { localCoord?.abortImmediately() }
                        runCatching { localMedia?.stopCaptureImmediately() }
                        runCatching { localCoord?.dispose() }
                        if (localCoord == null && localMedia != null) {
                            runCatching { localMedia.close() }
                        }
                    }
                    // A refused join took no place, and leaving could end the call this person is
                    // in on another device. Without the server's answer there may be a place.
                    if (joinAttemptedOnServer && (e as? CallApiException)?.isRefusal != true) {
                        runCatching { withContext(Dispatchers.IO) { callApi.leaveCall(roomId) } }
                    }
                }
                if (e !is kotlinx.coroutines.CancellationException && !closed && callEpoch.get() == myEpoch) {
                    _callError.value = e.message ?: "Could not start encrypted call."
                }
            } finally {
                synchronized(callStateLock) {
                    if (startupBufferEpoch == myEpoch) {
                        startupBufferRoomId = null
                        startupBufferedEvents.clear()
                    }
                }
                inFlightRoomId.compareAndSet(roomId, null)
                if (ringId != null && !ringSettled) {
                    ringSettled = true
                    onRingJoinSettled?.invoke(ringId, false)
                }
            }
        }
    }

    suspend fun leaveCallIfInRoom(roomId: String, ringId: String? = null) {
        val matches = synchronized(callStateLock) {
            if (ringId != null) {
                cancelledRingIds.add(ringId)
                while (cancelledRingIds.size > 64) {
                    cancelledRingIds.remove(cancelledRingIds.first())
                }
            }
            _activeCall.value?.roomId == roomId || inFlightRoomId.get() == roomId
        }
        if (matches) {
            leaveCall()
        }
    }

    suspend fun leaveCall() {
        leaveCallInternal(expectedEpoch = null, expectedCoordinator = null)
    }

    /** [lost]: this device lost the call and may join again, so a full call keeps the person's place for a while. */
    private suspend fun leaveCallInternal(
        expectedEpoch: Long?,
        expectedCoordinator: CallSessionCoordinator?,
        lost: Boolean = false,
        seatRefused: Boolean = false,
        thenShow: LostCall? = null,
        thenSay: String? = null,
    ): Long? {
        // Atomically bump callEpoch, detach any active or in-flight call, and register the
        // room's pending server-leave job BEFORE waiting on opMutex so:
        // - a stalled SFU/P2P handshake cannot block hang-up;
        // - a rapid rejoin of the same room waits for this server leave to complete first;
        // - delayed manager cleanup under opMutex is restricted to leaveEpoch so a newer call is untouched.
        var leaveHttpJob: Job? = null
        var detachedRing: Pair<String, (String) -> Unit>? = null
        val target = synchronized(callStateLock) {
            if (expectedEpoch != null && (closed || callEpoch.get() != expectedEpoch)) {
                return null
            }
            if (expectedCoordinator != null && coordinator !== expectedCoordinator) {
                return null
            }
            val epochNow = callEpoch.incrementAndGet()
            val room = _activeCall.value?.roomId ?: inFlightRoomId.getAndSet(null)
            val coord = coordinator
            val media = backend
            coordinator = null
            backend = null
            detachedRing = detachActiveRingLocked()
            startupBufferRoomId = null
            startupBufferedEvents.clear()
            renderCollectorJob?.cancel()
            renderCollectorJob = null
            if (!room.isNullOrBlank()) {
                val prevLeave = pendingLeaveByRoom[room]
                val job = teardownScope.launch(start = CoroutineStart.LAZY) {
                    prevLeave?.join()
                    runCatching { coord?.dispose() }
                    if (coord == null && media != null) {
                        runCatching { media.close() }
                    }
                    if (!seatRefused) runCatching { if (lost) callApi.leaveLostCall(room) else callApi.leaveCall(room) }
                    refreshRoomCallState(room)
                }
                pendingLeaveByRoom[room] = job
                job.invokeOnCompletion { pendingLeaveByRoom.remove(room, job) }
                leaveHttpJob = job
            }
            _activeCall.value = null
            _renderState.value = null
            if (thenShow != null) _lostCall.value = thenShow
            if (thenSay != null) _callError.value = thenSay
            stopForegroundService()
            CallTeardownTarget(epochNow, room, coord, media)
        }
        val (leaveEpoch, _, immediateCoord, immediateMedia) = target
        runCatching { immediateCoord?.abortImmediately() }
        runCatching { immediateMedia?.stopCaptureImmediately() }
        detachedRing?.let { (endedRingId, cb) -> runCatching { cb(endedRingId) } }
        leaveHttpJob?.start()

        val finalizeJob = teardownScope.launch {
            if (leaveHttpJob != null) {
                leaveHttpJob.join()
            } else {
                runCatching { immediateCoord?.dispose() }
                if (immediateCoord == null && immediateMedia != null) {
                    runCatching { immediateMedia.close() }
                }
            }
            opMutex.withLock {
                if (callEpoch.get() == leaveEpoch) {
                    leaveCallLocked()
                }
            }
        }
        finalizeJob.join()
        return leaveEpoch
    }

    private suspend fun leaveCallLocked(fallbackRoomId: String? = null) = withContext(NonCancellable) {
        var detachedRing: Pair<String, (String) -> Unit>? = null
        val (activeRoomId, coord, media) = synchronized(callStateLock) {
            val room = _activeCall.value?.roomId ?: fallbackRoomId
            val c = coordinator
            val m = backend
            coordinator = null
            renderCollectorJob?.cancel()
            renderCollectorJob = null
            backend = null
            detachedRing = detachActiveRingLocked()
            _activeCall.value = null
            _renderState.value = null
            stopForegroundService()
            Triple(room, c, m)
        }
        // Stop mic/camera capture and revoke keys synchronously before awaiting disposal.
        runCatching { coord?.abortImmediately() }
        runCatching { media?.stopCaptureImmediately() }
        detachedRing?.let { (endedRingId, cb) -> runCatching { cb(endedRingId) } }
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
        var detachedRing: Pair<String, (String) -> Unit>? = null
        val (coord, media) = synchronized(callStateLock) {
            val c = coordinator
            val m = backend
            coordinator = null
            renderCollectorJob?.cancel()
            renderCollectorJob = null
            backend = null
            detachedRing = detachActiveRingLocked()
            _activeCall.value = null
            _renderState.value = null
            stopForegroundService()
            c to m
        }
        runCatching { coord?.abortImmediately() }
        runCatching { media?.stopCaptureImmediately() }
        detachedRing?.let { (endedRingId, cb) -> runCatching { cb(endedRingId) } }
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

    /**
     * The connection is gone for good and media is already stopped: say why, and leave. Joining
     * again waits for that leave, because a late one would take the new seat.
     */
    private fun handleLost(expectedEpoch: Long, lost: CallSessionCoordinator?, notice: LostCall) {
        if (lost == null) return
        // Undispatched: the call is claimed before a start() that is still running looks at it.
        teardownScope.launch(start = CoroutineStart.UNDISPATCHED) {
            leaveCallInternal(
                expectedEpoch = expectedEpoch,
                expectedCoordinator = lost,
                lost = true,
                seatRefused = lost.seatRefused,
                thenShow = notice,
            )
        }
    }

    /** The server ended this person's call, because it can't serve the session for now. The session stays. */
    private fun endCallAsUnavailable() {
        val epoch = synchronized(callStateLock) {
            if (closed || (coordinator == null && inFlightRoomId.get() == null)) return
            callEpoch.get()
        }
        teardownScope.launch(start = CoroutineStart.UNDISPATCHED) {
            // Said before the leave: the server may answer that late or never.
            leaveCallInternal(expectedEpoch = epoch, expectedCoordinator = null, thenSay = CALL_UNAVAILABLE)
        }
    }

    private fun handleKeyFailure(
        expectedEpoch: Long,
        failed: CallSessionCoordinator?,
        roomId: String,
        fallbackAudio: Boolean,
        fallbackVideo: Boolean,
        fallbackProtectIp: Boolean,
        restart: Boolean,
        message: String,
    ) {
        // Rotation v2 §1.8 / §1.5: the coordinator already stopped media. Leave;
        // past GEN_MAX join again (a fresh peer ID starts a fresh key state), preserving
        // the user's current audio, video, and Hide IP privacy settings. Bind both teardown
        // and rejoin to expectedEpoch/leaveEpoch so any user hang-up or call switch cancels
        // automatic recovery atomically.
        teardownScope.launch {
            val captured = synchronized(callStateLock) {
                if (closed || failed == null || coordinator !== failed || callEpoch.get() != expectedEpoch) {
                    null
                } else {
                    val snap = _activeCall.value
                    Triple(
                        snap?.audio ?: fallbackAudio,
                        snap?.video ?: fallbackVideo,
                        snap?.let { it.protectIp || it.protectIpPending } ?: fallbackProtectIp,
                    )
                }
            } ?: return@launch
            val leaveEpoch = leaveCallInternal(
                expectedEpoch = expectedEpoch,
                expectedCoordinator = failed,
                lost = restart,
            ) ?: return@launch
            if (restart) {
                startOrJoinCallInternal(
                    roomId = roomId,
                    video = captured.second,
                    protectIp = captured.third,
                    audio = captured.first,
                    requiredEpoch = leaveEpoch,
                )
            } else {
                synchronized(callStateLock) {
                    if (!closed && callEpoch.get() == leaveEpoch) {
                        _callError.value = message
                    }
                }
            }
        }
    }

    internal fun triggerKeyFailureRestartForTest(roomId: String) {
        val (currentCoord, currentEpoch) = synchronized(callStateLock) {
            coordinator to callEpoch.get()
        }
        handleKeyFailure(
            expectedEpoch = currentEpoch,
            failed = currentCoord,
            roomId = roomId,
            fallbackAudio = true,
            fallbackVideo = false,
            fallbackProtectIp = false,
            restart = true,
            message = "This call used every encryption key it can. Rejoining it.",
        )
    }

    internal fun dispatchSharedEventForTest(event: CallWireEvent) = dispatchSharedEvent(event)

    private fun deliverEventToCoordinator(target: CallSessionCoordinator, event: CallWireEvent) {
        when (event) {
            is CallWireEvent.CallStateEvent -> target.handleCallState(event.state)
            is CallWireEvent.CallSignalEvent -> target.handleSignal(event.signal)
            is CallWireEvent.CallMigrateEvent -> target.handleMigrate(event.migrate)
            else -> Unit
        }
    }

    private fun drainStartupBuffer(expectedEpoch: Long, target: CallSessionCoordinator) {
        synchronized(callStateLock) {
            if (!closed && callEpoch.get() == expectedEpoch && coordinator === target && startupBufferEpoch == expectedEpoch) {
                startupBufferRoomId = null
                while (startupBufferedEvents.isNotEmpty()) {
                    deliverEventToCoordinator(target, startupBufferedEvents.removeFirst())
                }
            }
        }
    }

    private fun routeCallEvent(roomId: String, event: CallWireEvent) {
        synchronized(callStateLock) {
            if (startupBufferRoomId != null) {
                if (roomId == startupBufferRoomId && startupBufferedEvents.size < 256) {
                    startupBufferedEvents.addLast(event)
                }
                return
            }
            val target = coordinator ?: return
            deliverEventToCoordinator(target, event)
        }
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
                routeCallEvent(event.roomId, event)
            }
            is CallWireEvent.CallSignalEvent -> routeCallEvent(event.signal.roomId, event)
            is CallWireEvent.CallMigrateEvent -> routeCallEvent(event.migrate.roomId, event)
            is CallWireEvent.AuthRevoked -> {
                teardownScope.launch { leaveCall() }
            }
            is CallWireEvent.Unavailable -> endCallAsUnavailable()
            is CallWireEvent.RoomClosed -> {
                _activeCallsByRoom.update { it - event.roomId }
                if (_activeCall.value?.roomId == event.roomId || inFlightRoomId.get() == event.roomId) {
                    teardownScope.launch { leaveCall() }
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
        // Immediately revoke capture, keys, signalling, and in-flight work synchronously before
        // awaiting opMutex so peers cannot receive media while a transition or network call unwinds.
        var detachedRing: Pair<String, (String) -> Unit>? = null
        val (_, activeRoomId, coord, media) = synchronized(callStateLock) {
            val epochNow = callEpoch.incrementAndGet()
            val room = _activeCall.value?.roomId ?: inFlightRoomId.getAndSet(null)
            val c = coordinator
            val m = backend
            coordinator = null
            backend = null
            detachedRing = detachActiveRingLocked()
            startupBufferRoomId = null
            startupBufferedEvents.clear()
            renderCollectorJob?.cancel()
            renderCollectorJob = null
            _activeCall.value = null
            _renderState.value = null
            stopForegroundService()
            CallTeardownTarget(epochNow, room, c, m)
        }
        runCatching { sock?.close() }
        runCatching { coord?.abortImmediately() }
        runCatching { media?.stopCaptureImmediately() }
        detachedRing?.let { (endedRingId, cb) -> runCatching { cb(endedRingId) } }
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

    private data class CallTeardownTarget(
        val epoch: Long,
        val roomId: String?,
        val coord: CallSessionCoordinator?,
        val media: CallMediaBackend?,
    )

    internal companion object {
        const val CALL_UNAVAILABLE = "The call ended because the service is temporarily unavailable."

        /**
         * The canonical host a call URL (the account's socket or the server-supplied LiveKit URL)
         * connects to, with the account's leaf pin when it is the account's own host. Throws for an
         * invalid host or a denied origin.
         */
        fun clientTarget(rawUrl: String, accountHost: String?, accountPin: String?, stagingEnabled: Boolean): Pair<String, String?> {
            val host = PairPayload.hostPort(URI(rawUrl.trim()))?.first
                ?: throw IllegalArgumentException("Invalid call server host.")
            if (KeyringOriginPolicy.isProductionOriginBlockedInStaging(rawUrl, stagingEnabled)) throw DeniedOriginException()
            return host to accountPin.takeIf { host == accountHost }
        }
    }
}

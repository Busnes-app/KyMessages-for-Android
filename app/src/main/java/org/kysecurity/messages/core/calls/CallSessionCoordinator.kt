package org.kysecurity.messages.core.calls

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.kysecurity.messages.core.crypto.CryptoEngine
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

data class InitialCallMedia(
    val audio: Boolean = true,
    val video: Boolean = false,
    val protectIp: Boolean = false,
)

/**
 * Native media transport abstraction (implemented on Android with `io.livekit:livekit-android`
 * `Room` + `FrameCryptor` for SFU and `livekit.org.webrtc.PeerConnection` + `FrameCryptorFactory`
 * for P2P, and mocked/faked in pure-JVM tests).
 */
interface CallMediaBackend {
    /**
     * Connects to the LiveKit SFU. When [e2ee] is true, encryption MUST be enabled before
     * any track is published and [keyFanout] receives the SFU [CallKeySink] (and detaches on disconnect).
     */
    suspend fun connectSfu(
        url: String,
        token: String,
        myPeerId: String,
        iceServers: List<CallIceServer>,
        e2ee: Boolean,
        keyFanout: KeyFanout?,
        audioEnabled: Boolean,
        videoEnabled: Boolean,
        mediaVersion: Long = 0L,
        onDisconnected: (reason: String) -> Unit = {},
    )

    suspend fun disconnectSfu()

    /** Returns true when an active SFU room is currently connected. */
    fun isSfuConnected(): Boolean = false

    /**
     * Reconciles P2P links for [peers]. Each entry in [framedPeerIds] MUST attach FrameCryptor
     * before SDP negotiation and negotiate VP8-only video. Peers in [unencryptedPeerIds] are
     * guest links (DTLS-SRTP only, allowed only after explicit user consent). Any peer whose
     * framed/unencrypted class changes MUST replace its link rather than reuse it.
     */
    suspend fun reconcileP2P(
        myPeerId: String,
        roomId: String,
        callId: String,
        peers: List<CallPeer>,
        framedPeerIds: Set<String>,
        unencryptedPeerIds: Set<String>,
        forceOfferPeerIds: Set<String> = emptySet(),
        iceServers: List<CallIceServer>,
        keyFanout: KeyFanout?,
        audioEnabled: Boolean,
        videoEnabled: Boolean,
        staged: Boolean = false,
        sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
        onIceFailed: () -> Unit,
    )

    /**
     * Promotes staged candidate P2P links (created with `staged = true` during SFU-to-P2P
     * step-down) to the active transport after the SFU disconnects, unmuting remote P2P audio.
     */
    suspend fun activateStagedP2P() = Unit

    suspend fun handleP2PSignal(
        fromPeerId: String,
        kind: CallSignalKind,
        payload: Any?,
        framed: Boolean,
        sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
    )

    suspend fun resendUnansweredP2POffers(
        myPeerId: String,
        peers: List<CallPeer>,
        sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
    )

    suspend fun closeAllP2P()

    /**
     * Waits up to [timeoutMs] for all P2P links in [peerIds] to be simultaneously connected.
     * Returns `true` when every required peer link is live and connected, or `false` if any link
     * fails, closes, is missing, or the timeout expires.
     */
    suspend fun awaitP2PConnected(peerIds: Set<String>, timeoutMs: Long): Boolean = true

    /** Returns true when every peer in [peerIds] currently has a live connected P2P ICE link. */
    fun areP2PPeersConnected(peerIds: Set<String>): Boolean = true

    /** Returns true when every active P2P link currently has FrameCryptor attached and enabled. */
    fun allActiveP2PLinksGuarded(): Boolean

    suspend fun setLocalAudioEnabled(enabled: Boolean, mediaVersion: Long = 0L)
    suspend fun setLocalVideoEnabled(enabled: Boolean, mediaVersion: Long = 0L)
    suspend fun switchCamera()
    fun setSpeakerphoneEnabled(enabled: Boolean)

    /**
     * Synchronously stops local mic/camera capture, revokes send keys, and puts the backend into
     * a terminal stopped state (refusing subsequent track creation, enabling, or publishing)
     * without waiting on any in-flight media transition mutex. Called immediately on leave or
     * sign-out teardown.
     */
    fun stopCaptureImmediately() = Unit

    /**
     * Synchronously closes active P2P connections for departed peers without waiting on any
     * in-flight media transition mutex (e.g., while an SFU migration handshake is running).
     */
    fun revokeP2PPeersImmediately(peerIds: Set<String>) = Unit

    /**
     * Rotation v2 stall recovery (§1.2 receiver step 4): reports each receiving cryptor's state,
     * per sender peer and track: [failing] while its frames fail to open or have no key, false
     * once they open. Null stops reporting.
     */
    fun setReceiveKeyListener(listener: ((peerId: String, trackId: String, failing: Boolean) -> Unit)?) = Unit

    /**
     * Reports what happens to each direct link, in order. A link's ID is never used again, so a
     * late event of a replaced link can be told apart.
     */
    fun setP2PLinkListener(listener: ((peerId: String, linkId: Long, event: DirectLinkEvent) -> Unit)?) = Unit

    /** Asked right before our camera is put on each direct link; a link without it gets it later. */
    fun setP2PVideoCheck(mayAdd: () -> Boolean) = Unit

    /** Reports the remote identities in the SFU room whenever they change (rotation v2 Q4). */
    fun setSfuParticipantsListener(listener: ((Set<String>) -> Unit)?) = Unit

    suspend fun close()
}

/** `call.migrate` reason: somebody can be signalled now. Its peers name only them. */
private const val PEER_READY = "peer_signaling_ready"

/**
 * Pure-JVM hybrid call state machine matching `KyMessages-Native/web/src/rtc/hybridCall.ts`
 * (spec §7 + KM-1 + E6 PR 2):
 *
 * - Per-sender `kymessages.call_key.v3` keys with departure barrier (`CallKeys`) fanned out to
 *   both P2P and SFU `FrameCryptor` sinks (`KeyFanout`).
 * - Member-only SFU calls are E2EE and require no consent (including Hide IP).
 * - Guests (P2P or SFU relay with a guest present) fail closed behind explicit per-call
 *   "Continue without end-to-end encryption?" consent, rechecked against the live roster at
 *   connection time. When the last guest leaves, the call reconnects encrypted automatically.
 * - Incompatible `kymessages.call_key.v2` clients are refused explicitly with [CryptoEngine.OLD_CALL_CLIENT].
 * - Derived [CallEncryption] status reflects the actual active links/relay.
 */
class CallSessionCoordinator(
    private val localUserId: String,
    private val localDisplayName: String,
    private val isGuest: Boolean,
    private val sfuAvailableInitial: Boolean,
    private val crypto: CallCrypto?,
    private val media: CallMediaBackend,
    private val sharedSocket: () -> CallSignalTransport?,
    private val openRoomSocketFactory: ((path: String, onEvent: (CallWireEvent) -> Unit, onReconnect: () -> Unit, onRevoked: () -> Unit) -> CallSignalTransport)? = null,
    private val rejoin: (suspend (audio: Boolean, video: Boolean, screenShare: Boolean, protectIp: Boolean) -> CallJoinResponse)? = null,
    private val onChange: (CallSnapshot) -> Unit,
    private val onEnded: () -> Unit = {},
    /**
     * Our call key can no longer reach media (rotation v2 §1.8), or would pass GEN_MAX
     * ([restart]: leave and join again for a fresh peer ID). Media is already stopped.
     */
    private val onKeyFailure: (restart: Boolean, message: String) -> Unit = { _, _ -> },
    /**
     * The call server, our seat or every direct link is gone for good, so the call is over; [video]
     * says whether the camera was on, [why] is the text to show. Media is already stopped.
     */
    private val onLost: ((video: Boolean, protectIp: Boolean, why: String) -> Unit)? = null,
    /** The server can't serve the session for now and has ended the person's calls. */
    private val onUnavailable: (() -> Unit)? = null,
    private val directLimits: DirectCallLimits = DirectCallLimits(),
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val stallLimits: StallLimits = StallLimits(),
    private val protectIpTimeoutMs: Long = 10_000L,
    private val roomSocketConnectTimeoutMs: Long = 10_000L,
    private val p2pStepDownTimeoutMs: Long = 10_000L,
    parentScope: CoroutineScope? = null,
) {
    private val stateLock = ReentrantLock()
    private val transitionMutex = Mutex()
    // Serializes local audio/video toggle state flips with their backend calls so rapid toggles
    // always reach the media backend in the exact same order as snapshot updates.
    private val mediaToggleMutex = Mutex()
    private val coordJob = SupervisorJob(parentScope?.coroutineContext?.get(Job))
    private val scope = CoroutineScope(coordJob + Dispatchers.IO + CoroutineExceptionHandler { _, _ -> })
    // Separate from coordJob so immediate abort (which cancels coordJob) can still complete
    // asynchronous media.close() and onEnded() callbacks cleanly.
    private val teardownJob = SupervisorJob(parentScope?.coroutineContext?.get(Job))
    private val teardownScope = CoroutineScope(teardownJob + Dispatchers.IO + CoroutineExceptionHandler { _, _ -> })

    private sealed interface QueuedEvent {
        data class State(val state: CallState) : QueuedEvent
        data class Signal(val signal: CallSignal) : QueuedEvent
        data class Migrate(val mig: CallMigratePayload) : QueuedEvent
    }

    // Preserves strict socket delivery order across CallState, CallSignal, and CallMigrate events
    // instead of letting independent IO coroutines race for transitionMutex.
    private val eventQueue = Channel<QueuedEvent>(Channel.UNLIMITED)

    private val directLinks = DirectLinks(
        scope,
        directLimits,
        object : DirectLinks.Host {
            override fun isDirect() = stateLock.withLock { !disposed && mode == CallMode.P2P_MESH }
            override fun isMoving() = stateLock.withLock { migrating || heldRelay != null }
            override fun sendIceFailed() = this@CallSessionCoordinator.sendIceFailed()
            override fun sendFailedTo(peerId: String) = sendPlainSignal(peerId, CallSignalKind.LINK_FAILED)
            override fun reportNeverWorked(peerId: String) {
                val (rId, cId) = stateLock.withLock { roomId to callId }
                signalSocket()?.sendCallLinkFailed(rId, cId, peerId)
            }

            // Off WebRTC's thread: showing it waits for the manager's lock, whose holder may be
            // closing a link and waiting for that thread.
            override fun onLinkChanged() { scope.launch { emit() } }
            override fun onLinkGivenUp() {
                // After whatever the call is doing now: a new person's link may still work.
                scope.launch { transitionMutex.withLock { endIfNoLinkWorks() } }
            }
        },
    )

    init {
        media.setP2PLinkListener { peer, link, event -> directLinks.onEvent(peer, link, event) }
        media.setP2PVideoCheck { videoRoom() == VideoRoom.HERE }
        media.setReceiveKeyListener { peer, track, failing ->
            synchronized(stallLock) { stall?.receiveState(peer, track, failing, clockMs()) }
        }
        media.setSfuParticipantsListener { ids ->
            stateLock.withLock { sfuIdentities = ids }
            emit()
        }
        scope.launch {
            for (ev in eventQueue) {
                try {
                    transitionMutex.withRelayCheck {
                        when (ev) {
                            is QueuedEvent.State -> applyCallState(ev.state)
                            is QueuedEvent.Signal -> applySignal(ev.signal)
                            is QueuedEvent.Migrate -> applyMigration(ev.mig)
                        }
                    }
                } catch (ce: CancellationException) {
                    throw ce
                } catch (e: Throwable) {
                    stateLock.withLock {
                        if (!disposed) {
                            notice = e.message?.takeIf { it.isNotBlank() } ?: "Call update failed."
                        }
                    }
                    emit()
                }
            }
        }
    }

    private var callId = ""
    private var roomId = ""
    private var myPeerId = localUserId
    private var mode = CallMode.P2P_MESH
    private var sfuSticky = false
    private var sfuAvailable = sfuAvailableInitial
    private var migrating = false
    private var migrationReason = ""
    private var notice = ""
    private var startedAtMs = clockMs()
    private var epoch = 0
    private var appliedSfuEpoch = 0

    private var audioEnabled = true
    private var videoEnabled = false
    private var mediaStateVersion = 0L
    private var screenShareEnabled = false
    private data class PendingP2PStepDown(
        val token: Long,
        val epoch: Int,
        val roomId: String,
        val callId: String,
        val requiredPeers: Set<String>,
        val job: Job,
    )

    private var protectIp = false
    private var protectIpPending = false
    private var protectIpTimerJob: Job? = null

    // While the user hides their address or asked for it, no direct link is opened. relayOnly: the
    // call was asked for or already ran that way, so without a call server it ends. Otherwise the
    // links it had before the request stay, and after a request that failed the skipped ones open.
    private var relayOnly = false
    private var directSkipped = false
    private var stepDownRefused = false
    private var nextStepDownToken = 0L
    private var pendingP2PStepDown: PendingP2PStepDown? = null

    private var iceServers: List<CallIceServer> = emptyList()
    private val peersMeta = LinkedHashMap<String, CallPeer>()

    // Signals of people the roster doesn't name yet: whether they are guests decides what happens.
    private val unnamedSignals = LinkedHashMap<String, ArrayDeque<CallSignal>>()

    // Hosted: how many people a direct call takes with video (0: no limit), and whether a call
    // server could take over. While our camera waits for that move, waitingVideo is its time limit.
    private var directMaxVideo = 0
    private var relayAvailable = false
    private var waitingVideo: Job? = null

    private var keyFanout: KeyFanout? = null
    private var callKeys: CallKeys? = null

    // Rotation v2 stall recovery: its own lock, taken before the call keys' and never under stateLock.
    private val stallLock = Any()
    private var stall: StallWatch? = null
    private var stallJob: Job? = null
    private var stallRoster: Set<String> = emptySet()
    private val keyEvents = ArrayDeque<CallKeyEvent>()
    private var sfuIdentities: Set<String> = emptySet()

    private var sfuConnected = false
    private var relayE2EE = false
    private var relayAccess: Pair<String, String>? = null
    private var relayCall = ""
    private var nextSfuConnectionId = 0L
    private var activeSfuConnectionId = 0L

    // KM-1 consent state: per call ID only, never carries over to a new call.
    private var withoutE2EE = ""
    private var heldRelay: (suspend () -> Unit)? = null
    private val heldGuests = LinkedHashSet<String>()
    private var askingJob: Job? = null

    private var roomSocket: CallSignalTransport? = null
    private var mediaReady = false
    private var disposed = false

    /** The server answered that we have no seat: leaving could end the person's call elsewhere. */
    @Volatile
    var seatRefused = false
        private set

    // Test hook invoked inside reconcileP2PLinks right before acquiring mediaToggleMutex.
    internal var onBeforeReconcileMediaLock: (suspend () -> Unit)? = null
    // Test hook invoked inside connectSfuForCurrentCall right after snapshotting media flags.
    internal var onBeforeSfuConnect: (suspend () -> Unit)? = null

    private fun signalSocket(): CallSignalTransport? = stateLock.withLock { roomSocket } ?: sharedSocket()

    private fun isSelfPeer(peer: CallPeer): Boolean =
        if (myPeerId.isNotEmpty()) peer.peerKey == myPeerId else peer.userId == localUserId

    private fun hasGuestsLocked(): Boolean =
        peersMeta.values.any { it.isGuest && !isSelfPeer(it) }

    private fun mayDropE2EELocked(): Boolean =
        crypto == null || (callId.isNotEmpty() && withoutE2EE == callId)

    private fun sfuE2EELocked(): Boolean =
        crypto != null && !hasGuestsLocked()

    /**
     * Runs a caller-invoked media operation inside [scope] so [abortImmediately] (which cancels
     * [coordJob]) immediately cancels in-flight handshakes and prevents post-abort track activation.
     */
    private suspend fun runBoundToCoordinator(block: suspend () -> Unit) {
        if (stateLock.withLock { disposed }) return
        val deferred = scope.async { block() }
        try {
            deferred.await()
        } catch (ce: CancellationException) {
            deferred.cancel(ce)
            currentCoroutineContext().ensureActive()
            if (!stateLock.withLock { disposed }) throw ce
        }
    }

    /**
     * Runs a serialized local media control (audio/video toggle) inside [scope] so UI caller
     * cancellation (e.g. Activity recreation) lets the pending mute/disable finish cleanly in
     * coordinator scope, while hang-up ([abortImmediately] -> [coordJob.cancel]) still cancels it.
     */
    private suspend fun runDetachedOnCoordinator(block: suspend () -> Unit) {
        if (stateLock.withLock { disposed }) return
        val deferred = scope.async { block() }
        try {
            deferred.await()
        } catch (ce: CancellationException) {
            currentCoroutineContext().ensureActive()
            if (!stateLock.withLock { disposed }) throw ce
        }
    }

    fun isDisposed(): Boolean = stateLock.withLock { disposed }

    suspend fun start(
        joinResp: CallJoinResponse,
        initialMedia: InitialCallMedia,
        onIdentityReady: () -> Unit = {},
    ) = runBoundToCoordinator {
        transitionMutex.withLock {
            if (stateLock.withLock { disposed }) return@withLock
            var effectiveJoin = joinResp
            stateLock.withLock {
                roomId = joinResp.roomId
                if (crypto != null && keyFanout == null) {
                    keyFanout = KeyFanout()
                }
            }

            if (!joinResp.callWsPath.isNullOrBlank()) {
                val opener = openRoomSocketFactory ?: error("Room call socket factory unavailable")
                val rejoinFn = rejoin ?: error("Call reconnect is unavailable")
                try {
                    openRoomSocket(joinResp.callWsPath, opener)
                    if (stateLock.withLock { disposed }) return@withLock
                    effectiveJoin = rejoinFn(initialMedia.audio, initialMedia.video, false, initialMedia.protectIp)
                } catch (e: Throwable) {
                    withContext(NonCancellable) { disposeInternal() }
                    throw e
                }
            }
            if (stateLock.withLock { disposed }) return@withLock

            val lkUrl = effectiveJoin.livekitUrl?.takeIf { it.isNotBlank() }
            val lkToken = effectiveJoin.livekitToken?.takeIf { it.isNotBlank() }
            val hasRelayAccess = effectiveJoin.mode == CallMode.SFU_LIVEKIT &&
                lkUrl != null &&
                lkToken != null
            if (effectiveJoin.mode == CallMode.SFU_LIVEKIT && !hasRelayAccess && initialMedia.protectIp) {
                withContext(NonCancellable) { disposeInternal() }
                throw IllegalStateException("Relay credentials missing for IP-protected call; try again.")
            }
            val effectiveMode = if (hasRelayAccess) CallMode.SFU_LIVEKIT else CallMode.P2P_MESH

            stateLock.withLock {
                epoch = effectiveJoin.epoch
                appliedSfuEpoch = 0
                callId = effectiveJoin.callId
                roomId = effectiveJoin.roomId
                myPeerId = effectiveJoin.peerId.ifBlank { localUserId }
                mode = effectiveMode
                sfuSticky = effectiveJoin.sfuSticky
                iceServers = effectiveJoin.iceServers
                takeLimitsLocked(effectiveJoin)
                val refused = videoRefusedLocked(effectiveJoin, asked = initialMedia.video)
                audioEnabled = initialMedia.audio
                videoEnabled = initialMedia.video && !refused
                if (refused) notice = DirectCallTexts.videoFull(directMaxVideo)
                mediaStateVersion++
                protectIp = initialMedia.protectIp && effectiveMode == CallMode.SFU_LIVEKIT
                protectIpPending = initialMedia.protectIp && effectiveMode != CallMode.SFU_LIVEKIT
                relayOnly = initialMedia.protectIp
                startedAtMs = clockMs()
                mediaReady = true
            }
            syncPeersMeta(effectiveJoin.peers)
            emit()
            onIdentityReady()
            if (stateLock.withLock { disposed }) return@withLock

            try {
                if (hasRelayAccess) {
                    val targetEpoch = effectiveJoin.epoch
                    relayOrHold { connectSfuForCurrentCall(lkUrl, lkToken, targetEpoch) }
                } else {
                    if (stateLock.withLock { protectIpPending }) {
                        scheduleProtectIpTimeout()
                    }
                    reconcileP2PLinks()
                }
            } catch (t: Throwable) {
                if (hasRelayAccess && t !is CancellationException) {
                    lost(DirectCallTexts.CALL_LOST) // the seat is ours, so they may join again
                    return@withLock
                }
                withContext(NonCancellable) { disposeInternal() }
                throw t
            }
            if (!stateLock.withLock { disposed }) emit()
        }
    }

    private suspend fun openRoomSocket(
        path: String,
        opener: (String, (CallWireEvent) -> Unit, () -> Unit, () -> Unit) -> CallSignalTransport,
    ) {
        val ready = CompletableDeferred<Unit>()
        var reconnecting = false
        val socket = opener(
            path,
            { event ->
                when (event) {
                    is CallWireEvent.Hello -> {
                        if (!ready.isCompleted) ready.complete(Unit)
                        if (reconnecting) {
                            reconnecting = false
                            scope.launch { recoverRoom() }
                        }
                    }
                    is CallWireEvent.CallStateEvent -> handleCallState(event.state)
                    is CallWireEvent.CallSignalEvent -> handleSignal(event.signal)
                    is CallWireEvent.CallMigrateEvent -> handleMigrate(event.migrate)
                    is CallWireEvent.AuthRevoked, is CallWireEvent.RoomClosed -> {
                        abortImmediately()
                        teardownScope.launch {
                            dispose()
                            onEnded()
                        }
                    }
                    is CallWireEvent.Unavailable -> {
                        abortImmediately()
                        onUnavailable?.invoke() ?: teardownScope.launch {
                            dispose()
                            onEnded()
                        }
                    }
                    CallWireEvent.Pong -> Unit
                }
            },
            { reconnecting = true },
            {
                abortImmediately()
                teardownScope.launch {
                    dispose()
                    onEnded()
                }
            },
        )
        stateLock.withLock { roomSocket = socket }
        try {
            withTimeout(roomSocketConnectTimeoutMs) { ready.await() }
        } catch (e: Throwable) {
            stateLock.withLock {
                if (roomSocket === socket) roomSocket = null
            }
            socket.close()
            if (e is CancellationException) throw e
            throw IllegalStateException("Call connection unavailable; join again", e)
        }
    }

    /** Recovers signalling and media when a shared `/api/v1/ws` socket reconnects mid-call. */
    suspend fun handleSharedSocketReconnect() = runBoundToCoordinator {
        val usesShared = stateLock.withLock { !disposed && roomSocket == null && callId.isNotEmpty() }
        if (!usesShared) return@runBoundToCoordinator
        recoverRoom()
    }

    private suspend fun recoverRoom() {
        val rejoinFn = rejoin ?: return
        transitionMutex.withRelayCheck {
            recoverRoomLocked(rejoinFn)
        }
    }

    private suspend fun recoverRoomLocked(
        rejoinFn: suspend (audio: Boolean, video: Boolean, screenShare: Boolean, protectIp: Boolean) -> CallJoinResponse,
    ) {
        if (stateLock.withLock { disposed }) return
        val prevRelay = stateLock.withLock {
            if (mode == CallMode.SFU_LIVEKIT && sfuConnected && media.isSfuConnected() && relayAccess != null) {
                Data4(relayAccess!!, appliedSfuEpoch, relayE2EE, activeSfuConnectionId)
            } else {
                null
            }
        }
        val prevP2P = stateLock.withLock {
            mode == CallMode.P2P_MESH && mediaReady
        }
        var acceptedRejoin = false
        val waited = dropWaiting()
        try {
            cancelPendingP2PStepDown(closeP2P = prevRelay != null)
            stateLock.withLock {
                migrating = false
                migrationReason = ""
            }
            val wasMode = stateLock.withLock { mode }
            if (wasMode != CallMode.P2P_MESH && prevRelay == null) {
                closeAllLinks()
                disconnectSfuInternal()
            }
            if (stateLock.withLock { disposed }) return
            val (a, v, s, p) = stateLock.withLock {
                listOf(audioEnabled, videoEnabled, screenShareEnabled, protectIp || protectIpPending)
            }
            val resp = rejoinFn(a, v, s, p)
            if (stateLock.withLock { disposed }) return
            val sameP2PSeat = stateLock.withLock {
                mode == CallMode.P2P_MESH &&
                    resp.mode == CallMode.P2P_MESH &&
                    resp.callId == callId &&
                    resp.peerId.ifBlank { localUserId } == myPeerId
            }
            val lkUrl = resp.livekitUrl?.takeIf { it.isNotBlank() }
            val lkToken = resp.livekitToken?.takeIf { it.isNotBlank() }
            val hasRelayAccess = resp.mode == CallMode.SFU_LIVEKIT &&
                lkUrl != null &&
                lkToken != null
            if (resp.mode == CallMode.SFU_LIVEKIT && !hasRelayAccess) {
                if (prevRelay != null || stateLock.withLock { protectIp || protectIpPending }) {
                    throw IllegalStateException("Relay credentials missing on rejoin")
                }
            }
            acceptedRejoin = true
            val effectiveMode = if (hasRelayAccess) CallMode.SFU_LIVEKIT else CallMode.P2P_MESH
            // What the user agreed to counted for the old call only, so nothing of it goes on into another
            // one; an unencrypted connection to the call server goes on only with that agreement.
            val (sameCall, mayKeepRelay) = stateLock.withLock {
                val same = resp.callId == callId
                same to (same && prevRelay != null && (prevRelay.c || mayDropE2EELocked()))
            }
            if (!sameCall || (prevRelay != null && !mayKeepRelay) || (!sameP2PSeat && !hasRelayAccess)) {
                closeAllLinks()
                disconnectSfuInternal()
                if (stateLock.withLock { disposed }) return
            }
            stateLock.withLock {
                heldRelay = null // the answer decides; [relayOrHold] asks again
                callId = resp.callId
                myPeerId = resp.peerId.ifBlank { localUserId }
                epoch = resp.epoch
                if (!hasRelayAccess) appliedSfuEpoch = 0
                mode = effectiveMode
                sfuSticky = resp.sfuSticky
                takeLimitsLocked(resp)
                if (resp.iceServers.isNotEmpty()) iceServers = resp.iceServers
                val wantedProtect = protectIp || protectIpPending
                if (hasRelayAccess) {
                    protectIp = wantedProtect
                    relayOnly = wantedProtect
                    stepDownRefused = false
                    protectIpPending = false
                } else {
                    protectIp = false
                    protectIpPending = wantedProtect
                }
                notice = if (waited) DirectCallTexts.VIDEO_STAYS_OFF else ""
            }
            clearProtectIpTimer()
            syncPeersMeta(resp.peers)
            stateLock.withLock { callKeys }?.resyncAfterReconnect()
            // Before any link: a new one would start with the camera on.
            if (stateLock.withLock { videoRefusedLocked(resp, asked = v) }) stopVideo()
            if (hasRelayAccess) {
                val targetEpoch = resp.epoch
                val keepExistingRelay = prevRelay != null &&
                    mayKeepRelay &&
                    media.isSfuConnected() &&
                    prevRelay.a == (lkUrl to lkToken) &&
                    stateLock.withLock { relayE2EE == sfuE2EELocked() }
                if (keepExistingRelay) {
                    stateLock.withLock {
                        sfuConnected = true
                        activeSfuConnectionId = prevRelay.d
                        if (targetEpoch > appliedSfuEpoch) appliedSfuEpoch = targetEpoch
                    }
                    closeAllLinks()
                } else {
                    relayOrHold {
                        connectSfuForCurrentCall(
                            url = lkUrl,
                            token = lkToken,
                            targetEpoch = targetEpoch,
                            preserveExistingOnFailure = mayKeepRelay,
                        )
                    }
                    if (!stateLock.withLock { disposed } && media.isSfuConnected()) {
                        closeAllLinks()
                    }
                }
            } else {
                if (stateLock.withLock { protectIpPending }) {
                    scheduleProtectIpTimeout()
                }
                reconcileP2PLinks()
                if (sameP2PSeat) resendUnanswered(resp.peers)
            }
        } catch (ce: CancellationException) {
            withContext(NonCancellable) {
                if (acceptedRejoin || !prevP2P) {
                    runCatching { closeAllLinks() }
                }
                if (prevRelay == null || !media.isSfuConnected()) {
                    disconnectSfuInternal()
                }
            }
            throw ce
        } catch (e: Throwable) {
            clearProtectIpTimer()
            if ((e as? CallApiException)?.statusCode in SEAT_REFUSED) {
                seatRefused = true
                lost(DirectCallTexts.CALL_LOST)
                return
            }
            if (waited) sendMediaUpdate()
            if (prevRelay != null && media.isSfuConnected() && !stateLock.withLock { stepDownRefused }) {
                // Keep the already-healthy SFU relay live when the signalling refresh fails transiently.
                stateLock.withLock {
                    mode = CallMode.SFU_LIVEKIT
                    sfuConnected = true
                    relayAccess = prevRelay.a
                    appliedSfuEpoch = prevRelay.b
                    relayE2EE = prevRelay.c
                    activeSfuConnectionId = prevRelay.d
                    protectIpPending = false
                    notice = "Signalling reconnected, but relay refresh failed — keeping current connection."
                }
            } else if (!acceptedRejoin && prevP2P && !stateLock.withLock { relayOnly }) {
                // Keep the already-working P2P seat and links live when the signalling refresh
                // fails before a replacement join response is accepted.
                val revertProtectIp = stateLock.withLock {
                    val wasPending = protectIpPending
                    protectIpPending = false
                    notice = "Signalling reconnected, but session refresh failed — keeping direct connection."
                    wasPending
                }
                if (revertProtectIp) sendMediaUpdate()
                openSkippedLinksLocked()
            } else {
                lost(DirectCallTexts.CALL_LOST)
            }
        } finally {
            if (!stateLock.withLock { disposed }) emit()
        }
    }

    private enum class PreStateAction { CONTINUE, END_NOW }

    /**
     * Synchronously validates an incoming [CallState] BEFORE queuing behind [transitionMutex]:
     * - Accepted call-termination events immediately abort capture/keys so peers cannot receive
     *   media while an SFU migration or other transition unwinds.
     * - Member or guest departures immediately suspend sending / rotate away from departed peers
     *   via [CallKeys.setMembers] and close their P2P connections via [CallMediaBackend.revokeP2PPeersImmediately].
     */
    private fun preValidateAndRevokeOnCallState(state: CallState): PreStateAction {
        var endNow = false
        var keysToRevoke: CallKeys? = null
        var nextMembers: Map<String, String>? = null
        var departedPeers: Set<String> = emptySet()

        stateLock.withLock {
            if (disposed || (roomId.isNotEmpty() && state.roomId != roomId)) {
                return PreStateAction.CONTINUE
            }
            if (callId.isEmpty() || state.callId != callId || state.epoch < epoch) {
                return PreStateAction.CONTINUE
            }
            if (state.ended || !state.active) {
                endNow = true
                return@withLock
            }
            val incomingByPeer = state.peers.associateBy { it.peerKey }
            val departed = LinkedHashSet<String>()
            for ((pid, prev) in peersMeta) {
                if (isSelfPeer(prev)) continue
                val cur = incomingByPeer[pid]
                if (cur == null || cur.userId != prev.userId) {
                    departed += pid
                }
            }
            if (departed.isNotEmpty()) {
                departedPeers = departed
                val k = callKeys
                if (k != null && k.callId == callId) {
                    val mems = LinkedHashMap<String, String>()
                    for (p in state.peers) {
                        if (!isSelfPeer(p) && !p.isGuest) {
                            mems[p.peerKey] = p.userId
                        }
                    }
                    keysToRevoke = k
                    nextMembers = mems
                }
            }
        }

        if (endNow) {
            abortImmediately()
            return PreStateAction.END_NOW
        }
        if (departedPeers.isNotEmpty()) {
            nextMembers?.let { mems -> keysToRevoke?.setMembers(mems) }
            runCatching { media.revokeP2PPeersImmediately(departedPeers) }
        }
        return PreStateAction.CONTINUE
    }

    fun handleCallState(state: CallState) {
        if (preValidateAndRevokeOnCallState(state) == PreStateAction.END_NOW) {
            teardownScope.launch {
                dispose()
                onEnded()
            }
            return
        }
        eventQueue.trySend(QueuedEvent.State(state))
    }

    suspend fun handleCallStateSync(state: CallState) {
        if (preValidateAndRevokeOnCallState(state) == PreStateAction.END_NOW) {
            dispose()
            onEnded()
            return
        }
        runBoundToCoordinator {
            transitionMutex.withRelayCheck {
                applyCallState(state)
            }
        }
    }

    private suspend fun applyCallState(state: CallState) {
        val (ignore, shouldEnd) = stateLock.withLock {
            if (disposed || (roomId.isNotEmpty() && state.roomId != roomId)) {
                return@withLock true to false
            }
            if (callId.isEmpty() || state.callId != callId || state.epoch < epoch) {
                return@withLock true to false
            }
            false to (state.ended || !state.active)
        }
        if (ignore) return
        if (shouldEnd) {
            disposeInternal()
            onEnded()
            return
        }
        val obsoleteStepDown = stateLock.withLock {
            if (state.epoch > epoch) {
                epoch = state.epoch
            }
            sfuSticky = state.sfuSticky
            if (state.sfuAvailable) sfuAvailable = true
            pendingP2PStepDown?.let { it.epoch < epoch } == true
        }
        if (obsoleteStepDown) {
            cancelPendingP2PStepDown(closeP2P = true)
            stateLock.withLock {
                migrating = false
                migrationReason = ""
            }
        }
        syncPeersMeta(state.peers)
        syncRelayE2EE()

        val (isP2P, activeStepDown) = stateLock.withLock {
            (mode == CallMode.P2P_MESH && mediaReady) to (if (mediaReady) pendingP2PStepDown else null)
        }
        if (isP2P) {
            reconcileP2PLinks()
        } else if (activeStepDown != null) {
            reconcilePendingP2PStepDownLocked(activeStepDown)
        }
        if (!disposed) emit()
    }

    fun handleSignal(signal: CallSignal) {
        eventQueue.trySend(QueuedEvent.Signal(signal))
    }

    suspend fun handleSignalSync(signal: CallSignal) = runBoundToCoordinator {
        transitionMutex.withRelayCheck {
            applySignal(signal)
        }
    }

    private suspend fun applySignal(signal: CallSignal) {
        val (valid, acceptP2P, rId, cId, keys) = stateLock.withLock {
            val isSelf = if (myPeerId.isNotEmpty()) {
                signal.fromPeerId == myPeerId
            } else {
                signal.fromPeerId == localUserId
            }
            val ok = !disposed &&
                signal.callId == callId &&
                signal.roomId == roomId &&
                (signal.toPeerId.isEmpty() || signal.toPeerId == myPeerId) &&
                !isSelf
            Data5(ok, mode == CallMode.P2P_MESH || pendingP2PStepDown != null, roomId, callId, callKeys)
        }
        if (!valid) return
        if (signal.kind == CallSignalKind.E2EE_KEY) {
            if (keys?.callId == signal.callId) {
                keys.onSignal(signal.fromPeerId, signal.payload).join()
            }
            return
        }
        if (!acceptP2P) return
        if (signal.kind == CallSignalKind.LINK_FAILED) {
            directLinks.onReportedBy(signal.fromPeerId)
            return
        }
        if (signal.kind == CallSignalKind.ASKING) return // only a guest waits for it
        if (stateLock.withLock { holdUnnamedLocked(signal) || skipDirectLocked(signal.fromPeerId) }) return

        val (allowed, framed, newlyHeld) = stateLock.withLock {
            val peer = peersMeta[signal.fromPeerId]
            val isFramed = crypto != null && peer?.isGuest != true
            if (!isFramed && !mayDropE2EELocked()) {
                Triple(false, false, heldGuests.add(signal.fromPeerId))
            } else {
                Triple(true, isFramed, false)
            }
        }
        if (!allowed) {
            if (newlyHeld || signal.kind == CallSignalKind.OFFER) sayAsking(listOf(signal.fromPeerId))
            emit()
            return
        }
        try {
            media.handleP2PSignal(
                fromPeerId = signal.fromPeerId,
                kind = signal.kind,
                payload = signal.payload,
                framed = framed,
                sendSignal = { to, kind, data -> signalSocket()?.sendCallSignal(rId, cId, to, kind, data) },
            )
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            // Contain malformed peer SDP / ICE errors so a peer cannot crash the client process.
        }
    }

    /** Keeps a signal whose sender the roster doesn't name yet. Only so many of them. */
    private fun holdUnnamedLocked(signal: CallSignal): Boolean {
        val from = signal.fromPeerId
        if (crypto == null || from in peersMeta) return false
        if (from !in unnamedSignals && unnamedSignals.size >= MAX_UNNAMED_SENDERS) {
            unnamedSignals.remove(unnamedSignals.keys.first())
        }
        val held = unnamedSignals.getOrPut(from) { ArrayDeque() }
        if (held.size < MAX_UNNAMED_SIGNALS) held.addLast(signal)
        return true
    }

    /** Handles, in their order, the signals of everybody the roster names by now. */
    private suspend fun applyNamedSignals() {
        while (true) {
            val held = stateLock.withLock {
                if (disposed || (mode != CallMode.P2P_MESH && pendingP2PStepDown == null)) return
                val named = unnamedSignals.keys.firstOrNull { it in peersMeta } ?: return
                unnamedSignals.remove(named).orEmpty()
            }
            for (signal in held) applySignal(signal)
        }
    }

    private fun hidesIpLocked() = protectIp || protectIpPending

    /** Whether no direct link may be opened to [peerId], because the user hides their address. */
    private fun skipDirectLocked(peerId: String): Boolean {
        if (!hidesIpLocked() || peerId in directLinks.peers()) return false
        directSkipped = true
        return true
    }

    /** The user no longer hides their address: opens the links that were left out. Holds [transitionMutex]. */
    private suspend fun openSkippedLinksLocked() {
        val missing = stateLock.withLock {
            if (disposed || !directSkipped || hidesIpLocked() || mode != CallMode.P2P_MESH || !mediaReady) return
            directSkipped = false
            peersMeta.keys - myPeerId - directLinks.peers()
        }
        reconcileP2PLinks(forceOfferPeerIds = missing)
        if (!stateLock.withLock { disposed }) emit()
    }

    /**
     * The server moves the call to direct links while the user hides their address: we stay on the
     * call server and say so again. If the call doesn't come back in time, it ends here.
     */
    private suspend fun refuseStepDownLocked() {
        val staged = stateLock.withLock { pendingP2PStepDown != null || migrating }
        cancelPendingP2PStepDown(closeP2P = true)
        val waiting = stateLock.withLock {
            migrating = false
            migrationReason = ""
            stepDownRefused.also { stepDownRefused = true }
        }
        if (staged) reapplyCurrentMediaState()
        sendMediaUpdate()
        if (!waiting) {
            clearProtectIpTimer()
            protectIpTimerJob = scope.launch {
                delay(protectIpTimeoutMs)
                if (stateLock.withLock { stepDownRefused && hidesIpLocked() }) lost(DirectCallTexts.CALL_LOST)
            }
        }
        if (!stateLock.withLock { disposed }) emit()
    }

    private fun preValidateAndRevokeOnMigrate(mig: CallMigratePayload) {
        if (mig.peers.isEmpty() || mig.reason == PEER_READY) return
        var keysToRevoke: CallKeys? = null
        var nextMembers: Map<String, String>? = null
        var departedPeers: Set<String> = emptySet()

        stateLock.withLock {
            if (disposed || mig.roomId != roomId) return
            if (callId.isEmpty() || mig.callId != callId || mig.epoch < epoch) return
            if (mig.targetMode == CallMode.SFU_LIVEKIT) {
                if (mig.livekitUrl.isNullOrBlank() || mig.livekitToken.isNullOrBlank()) return
                if (mode == CallMode.SFU_LIVEKIT && sfuConnected && mig.epoch <= appliedSfuEpoch) return
            }
            val incomingByPeer = mig.peers.associateBy { it.peerKey }
            val departed = LinkedHashSet<String>()
            for ((pid, prev) in peersMeta) {
                if (isSelfPeer(prev)) continue
                val cur = incomingByPeer[pid]
                if (cur == null || cur.userId != prev.userId) {
                    departed += pid
                }
            }
            if (departed.isNotEmpty()) {
                departedPeers = departed
                val k = callKeys
                if (k != null && k.callId == callId) {
                    val mems = LinkedHashMap<String, String>()
                    for (p in mig.peers) {
                        if (!isSelfPeer(p) && !p.isGuest) {
                            mems[p.peerKey] = p.userId
                        }
                    }
                    keysToRevoke = k
                    nextMembers = mems
                }
            }
        }
        if (departedPeers.isNotEmpty()) {
            nextMembers?.let { mems -> keysToRevoke?.setMembers(mems) }
            runCatching { media.revokeP2PPeersImmediately(departedPeers) }
        }
    }

    fun handleMigrate(mig: CallMigratePayload) {
        preValidateAndRevokeOnMigrate(mig)
        eventQueue.trySend(QueuedEvent.Migrate(mig))
    }

    suspend fun handleMigrateSync(mig: CallMigratePayload) {
        preValidateAndRevokeOnMigrate(mig)
        runBoundToCoordinator {
            var stepDownJob = transitionMutex.withRelayCheck {
                applyMigration(mig)
            }
            while (stepDownJob != null) {
                stepDownJob.join()
                val joined = stepDownJob
                stepDownJob = stateLock.withLock {
                    val cur = pendingP2PStepDown
                    if (cur != null && cur.epoch == mig.epoch && cur.job !== joined) cur.job else null
                }
            }
        }
    }

    private suspend fun cancelPendingP2PStepDown(closeP2P: Boolean) {
        val job = stateLock.withLock {
            val j = pendingP2PStepDown?.job
            pendingP2PStepDown = null
            j
        }
        job?.cancel()
        if (closeP2P) {
            runCatching { closeAllLinks() }
            stateLock.withLock { heldGuests.clear() }
        }
    }

    private fun currentRequiredP2PPeersLocked(): Set<String> {
        val out = LinkedHashSet<String>()
        for (p in peersMeta.values) {
            if (isSelfPeer(p)) continue
            if ((crypto != null && !p.isGuest) || mayDropE2EELocked()) {
                out += p.peerKey
            }
        }
        return out
    }

    private suspend fun launchP2PStepDownWaiterLocked(
        rId: String,
        cId: String,
        stepDownEpoch: Int,
        requiredPeers: Set<String>,
    ): Job? {
        val prevJob = stateLock.withLock {
            val j = pendingP2PStepDown?.job
            pendingP2PStepDown = null
            j
        }
        prevJob?.cancel()
        if (stateLock.withLock { disposed }) return null
        if (requiredPeers.isEmpty()) {
            completeP2PStepDownLocked(rId, cId, stepDownEpoch)
            return null
        }
        val token = stateLock.withLock { ++nextStepDownToken }
        val stepDownJob = scope.launch {
            awaitAndFinishP2PStepDown(token, rId, cId, stepDownEpoch, requiredPeers)
        }
        val keepJob = stateLock.withLock {
            if (disposed || callId != cId || mode != CallMode.SFU_LIVEKIT) {
                false
            } else {
                pendingP2PStepDown = PendingP2PStepDown(
                    token = token,
                    epoch = stepDownEpoch,
                    roomId = rId,
                    callId = cId,
                    requiredPeers = requiredPeers,
                    job = stepDownJob,
                )
                true
            }
        }
        if (!keepJob) {
            stepDownJob.cancel()
            return null
        }
        applyNamedSignals()
        return stepDownJob
    }

    private suspend fun reconcilePendingP2PStepDownLocked(
        active: PendingP2PStepDown,
        forceOfferPeerIds: Set<String> = emptySet(),
    ): Job? {
        if (stateLock.withLock { hidesIpLocked() }) {
            refuseStepDownLocked()
            return null
        }
        val updatedRequired = try {
            reconcileP2PLinks(forceOfferPeerIds = forceOfferPeerIds, staged = true)
        } catch (ce: CancellationException) {
            withContext(NonCancellable) { cancelPendingP2PStepDown(closeP2P = true) }
            stateLock.withLock {
                migrating = false
                migrationReason = ""
            }
            throw ce
        } catch (e: Throwable) {
            cancelPendingP2PStepDown(closeP2P = true)
            stateLock.withLock {
                migrating = false
                migrationReason = ""
                if (!disposed) {
                    notice = "Direct handoff failed: ${e.message ?: "could not reconcile media"}"
                }
            }
            if (!stateLock.withLock { disposed }) {
                reapplyCurrentMediaState()
                emit()
            }
            return null
        }
        if (stateLock.withLock { disposed }) return null
        val stillSame = stateLock.withLock { pendingP2PStepDown?.token == active.token }
        if (!stillSame) return stateLock.withLock { pendingP2PStepDown?.job }
        return if (updatedRequired != active.requiredPeers) {
            launchP2PStepDownWaiterLocked(
                rId = active.roomId,
                cId = active.callId,
                stepDownEpoch = active.epoch,
                requiredPeers = updatedRequired,
            )
        } else {
            active.job
        }
    }

    private suspend fun applyMigration(mig: CallMigratePayload, fromHeldRetry: Boolean = false): Job? {
        val shouldIgnore = stateLock.withLock {
            if (disposed || mig.roomId != roomId) return@withLock true
            if (callId.isEmpty() || mig.callId != callId) return@withLock true
            if (!fromHeldRetry && mig.epoch < epoch) return@withLock true
            if (mig.iceServers.isNotEmpty()) iceServers = mig.iceServers
            false
        }
        if (shouldIgnore) return null
        if (mig.reason == CALL_VIDEO_REFUSED) {
            if (!videoStaysOff()) stopVideo()
            return null
        }

        if (mig.targetMode == CallMode.SFU_LIVEKIT &&
            !mig.livekitUrl.isNullOrBlank() &&
            !mig.livekitToken.isNullOrBlank()
        ) {
            val hadPendingStepDown = stateLock.withLock { pendingP2PStepDown != null }
            if (hadPendingStepDown) {
                cancelPendingP2PStepDown(closeP2P = true)
                stateLock.withLock {
                    migrating = false
                    migrationReason = ""
                }
                if (!stateLock.withLock { disposed }) {
                    reapplyCurrentMediaState()
                    emit()
                }
            }
            val (alreadySfu, prevRelay) = stateLock.withLock {
                val active = mode == CallMode.SFU_LIVEKIT && sfuConnected
                val prev = if (active && relayAccess != null) {
                    Data4(relayAccess!!, appliedSfuEpoch, relayE2EE, activeSfuConnectionId)
                } else {
                    null
                }
                active to prev
            }
            if (alreadySfu) {
                val older = stateLock.withLock { mig.epoch <= appliedSfuEpoch }
                if (older) return null
            }
            if (disposed) return null
            if (mig.peers.isNotEmpty()) {
                syncPeersMeta(mig.peers)
            }

            // Preserve the current live roster when retrying a consent-held migration so a guest
            // who left before consent is never restored from the original migration payload.
            val retryMig: suspend () -> Unit = {
                applyMigration(mig.copy(peers = emptyList()), fromHeldRetry = true)
            }
            val mustHold = stateLock.withLock { !mayDropE2EELocked() && !sfuE2EELocked() }
            if (mustHold) {
                clearProtectIpTimer()
                stateLock.withLock { heldRelay = retryMig }
                emit()
                return null
            }

            stateLock.withLock {
                if (mig.epoch > epoch) epoch = mig.epoch
                migrating = true
                migrationReason = mig.reason.ifBlank { "escalating" }
                heldRelay = null
            }
            clearProtectIpTimer()
            emit()
            try {
                // Make-before-break: connect the target SFU BEFORE disconnecting any previous SFU
                // or P2P links, so a failed replacement preserves the existing working connection.
                connectSfuForCurrentCall(
                    url = mig.livekitUrl,
                    token = mig.livekitToken,
                    targetEpoch = mig.epoch,
                    preserveExistingOnFailure = prevRelay != null,
                )
                if (disposed) return null
                val reheldByNewGuest = stateLock.withLock { heldRelay != null }
                if (reheldByNewGuest) {
                    stateLock.withLock { heldRelay = retryMig }
                    return null
                }
                stateLock.withLock {
                    mode = CallMode.SFU_LIVEKIT
                    if (protectIpPending) {
                        protectIp = true
                        protectIpPending = false
                    }
                    relayOnly = protectIp
                    stepDownRefused = false
                    notice = ""
                }
                closeAllLinks()
                val (rId, cId) = stateLock.withLock { roomId to callId }
                signalSocket()?.sendCallMigrated(rId, cId, mig.epoch)
                startWaitingVideo()
            } catch (ce: CancellationException) {
                withContext(NonCancellable) {
                    if (prevRelay == null || !media.isSfuConnected()) {
                        disconnectSfuInternal()
                    }
                }
                throw ce
            } catch (e: Throwable) {
                if (prevRelay != null) {
                    // Preserve the previous working relay if it stayed connected; otherwise
                    // explicitly reconnect it before falling back to disconnected state.
                    if (media.isSfuConnected()) {
                        stateLock.withLock {
                            sfuConnected = true
                            relayAccess = prevRelay.a
                            appliedSfuEpoch = prevRelay.b
                            relayE2EE = prevRelay.c
                            activeSfuConnectionId = prevRelay.d
                        }
                    } else {
                        val restored = runCatching {
                            connectSfuForCurrentCall(
                                url = prevRelay.a.first,
                                token = prevRelay.a.second,
                                targetEpoch = prevRelay.b,
                                preserveExistingOnFailure = false,
                            )
                        }.isSuccess && media.isSfuConnected()
                        if (!restored) {
                            disconnectSfuInternal()
                        }
                    }
                } else {
                    disconnectSfuInternal()
                }
                // The user hides their address, and this was the only other way.
                if (stateLock.withLock { stepDownRefused || (relayOnly && protectIpPending) }) {
                    lost(DirectCallTexts.CALL_LOST)
                    return null
                }
                videoStaysOff()
                val revertProtectIp = stateLock.withLock {
                    val wasPending = protectIpPending
                    if (wasPending) {
                        protectIp = false
                        protectIpPending = false
                    }
                    notice = "Relay handoff failed: ${e.message ?: "could not connect"}"
                    wasPending
                }
                if (revertProtectIp) {
                    sendMediaUpdate()
                    openSkippedLinksLocked()
                }
            } finally {
                stateLock.withLock {
                    migrating = false
                    migrationReason = ""
                }
                if (!stateLock.withLock { disposed }) emit()
            }
            return null
        }

        if (mig.targetMode == CallMode.P2P_MESH) {
            // This one names only the person who is ready now; the others are still here. It moves nobody.
            val peerReady = mig.reason == PEER_READY
            if (peerReady && stateLock.withLock { mode != CallMode.P2P_MESH && pendingP2PStepDown == null }) return null
            val (wasP2P, hidesIp, rId, cId) = stateLock.withLock {
                epoch = mig.epoch
                val p2p = mode == CallMode.P2P_MESH
                // The server is back at direct links, which we never left. Otherwise the question about
                // the call server stays until [completeP2PStepDownLocked] has really taken them.
                if (p2p && !peerReady) heldRelay = null
                Data4(p2p, hidesIpLocked(), roomId, callId)
            }
            if (mig.peers.isNotEmpty() && !peerReady) {
                syncPeersMeta(mig.peers)
            }
            if (wasP2P) {
                if (peerReady) {
                    resendUnanswered(mig.peers)
                } else if (mig.peers.isNotEmpty() && stateLock.withLock { mediaReady }) {
                    reconcileP2PLinks()
                }
                if (!stateLock.withLock { disposed }) emit()
                return null
            }
            if (hidesIp) {
                refuseStepDownLocked()
                return null
            }
            val existingSameEpoch = stateLock.withLock {
                pendingP2PStepDown?.takeIf { it.epoch == mig.epoch && it.job.isActive }
            }
            if (existingSameEpoch != null) {
                val activeJob = if (!peerReady && mig.peers.isNotEmpty() && stateLock.withLock { mediaReady }) {
                    reconcilePendingP2PStepDownLocked(existingSameEpoch)
                } else {
                    existingSameEpoch.job
                }
                if (peerReady) {
                    resendUnanswered(mig.peers)
                }
                return activeJob
            }
            cancelPendingP2PStepDown(closeP2P = false)
            clearProtectIpTimer()
            stateLock.withLock {
                migrating = true
                migrationReason = "stepping_down_to_p2p"
            }
            emit()
            // Make-before-break: stage candidate P2P links (audio muted, camera still owned by SFU)
            // AND wait for ICE connectivity BEFORE disconnecting SFU or committing P2P mode,
            // releasing transitionMutex while awaiting ICE so incoming OFFER/ANSWER/ICE signals
            // and roster updates are processed without deadlocking.
            val requiredPeers = try {
                reconcileP2PLinks(staged = true)
            } catch (ce: CancellationException) {
                withContext(NonCancellable) { runCatching { closeAllLinks() } }
                stateLock.withLock {
                    pendingP2PStepDown = null
                    migrating = false
                    migrationReason = ""
                }
                throw ce
            } catch (e: Throwable) {
                runCatching { closeAllLinks() }
                stateLock.withLock {
                    pendingP2PStepDown = null
                    heldGuests.clear()
                    migrating = false
                    migrationReason = ""
                    if (!disposed) {
                        notice = "Direct handoff failed: ${e.message ?: "could not reconcile media"}"
                    }
                }
                if (!stateLock.withLock { disposed }) {
                    reapplyCurrentMediaState()
                    emit()
                }
                return null
            }
            if (stateLock.withLock { disposed }) {
                stateLock.withLock {
                    pendingP2PStepDown = null
                    migrating = false
                    migrationReason = ""
                }
                return null
            }
            return launchP2PStepDownWaiterLocked(rId, cId, mig.epoch, requiredPeers)
        }
        return null
    }

    private suspend fun awaitAndFinishP2PStepDown(
        token: Long,
        rId: String,
        cId: String,
        stepDownEpoch: Int,
        requiredPeers: Set<String>,
    ) {
        val connected = try {
            media.awaitP2PConnected(requiredPeers, p2pStepDownTimeoutMs)
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: Throwable) {
            false
        }
        transitionMutex.withLock {
            val active = stateLock.withLock {
                val cur = pendingP2PStepDown
                if (disposed ||
                    callId != cId ||
                    mode != CallMode.SFU_LIVEKIT ||
                    cur == null ||
                    cur.token != token ||
                    cur.epoch < epoch
                ) {
                    null
                } else {
                    cur
                }
            } ?: return@withLock
            if (stateLock.withLock { hidesIpLocked() }) {
                stateLock.withLock { pendingP2PStepDown = null } // this job itself, which goes on
                refuseStepDownLocked()
                return@withLock
            }
            if (connected) {
                val liveRequired = stateLock.withLock { currentRequiredP2PPeersLocked() }
                if (liveRequired != active.requiredPeers) {
                    reconcilePendingP2PStepDownLocked(active)
                    return@withLock
                }
                // Revalidate live ICE connectivity for every required peer right before cutover so
                // a peer that dropped while another was still connecting cannot leave broken P2P.
                if (media.areP2PPeersConnected(active.requiredPeers)) {
                    completeP2PStepDownLocked(rId, cId, stepDownEpoch)
                    return@withLock
                }
            }
            // Direct P2P negotiation failed, timed out, or a required peer dropped before cutover:
            // discard P2P links and retain the working SFU.
            runCatching { closeAllLinks() }
            stateLock.withLock {
                pendingP2PStepDown = null
                heldGuests.clear()
                migrating = false
                migrationReason = ""
                if (!disposed) {
                    notice = "Direct handoff failed: staying on relay"
                }
            }
            if (!stateLock.withLock { disposed }) {
                reapplyCurrentMediaState()
                emit()
            }
        }
    }

    private suspend fun completeP2PStepDownLocked(
        rId: String,
        cId: String,
        stepDownEpoch: Int,
    ) {
        disconnectSfuInternal()
        if (stateLock.withLock { disposed }) return
        val hidden = stateLock.withLock {
            if (hidesIpLocked()) return@withLock true // asked for while we disconnected
            mode = CallMode.P2P_MESH
            heldRelay = null
            appliedSfuEpoch = 0
            pendingP2PStepDown = null
            migrating = false
            migrationReason = ""
            false
        }
        if (hidden) {
            lost(DirectCallTexts.CALL_LOST)
            return
        }
        // Promote staged P2P links to active now that SFU has disconnected and released the camera,
        // then apply the latest desired local audio/video state under mediaToggleMutex.
        media.activateStagedP2P()
        reapplyCurrentMediaState()
        runCatching { signalSocket()?.sendCallMigrated(rId, cId, stepDownEpoch) }
        if (!stateLock.withLock { disposed }) emit()
    }

    /**
     * Records the user's explicit per-call consent to continue without end-to-end encryption
     * for the current [callId] only (never carries over to a subsequent call).
     */
    suspend fun allowWithoutE2EE() = runBoundToCoordinator {
        val approved = stateLock.withLock {
            if (disposed || callId.isEmpty()) return@runBoundToCoordinator
            withoutE2EE = callId
            callId
        }
        transitionMutex.withRelayCheck {
            if (stateLock.withLock { disposed }) return@withRelayCheck
            val stillSameCall = stateLock.withLock { callId == approved }
            if (!stillSameCall) {
                emit()
                return@withRelayCheck
            }
            val connect = stateLock.withLock {
                val h = heldRelay
                heldRelay = null
                h
            }
            if (connect != null) {
                try {
                    connect()
                } catch (ce: CancellationException) {
                    withContext(NonCancellable) { disconnectSfuInternal() }
                    throw ce
                } catch (e: Throwable) {
                    disconnectSfuInternal()
                    stateLock.withLock {
                        notice = "Relay handoff failed: ${e.message ?: "could not connect"}"
                    }
                }
            }
            val (isP2PReady, activeStepDown) = stateLock.withLock {
                (!disposed && mode == CallMode.P2P_MESH && mediaReady) to
                    (if (!disposed && mediaReady) pendingP2PStepDown else null)
            }
            if (isP2PReady || activeStepDown != null) {
                val previouslyHeld = stateLock.withLock {
                    val copy = heldGuests.toSet()
                    heldGuests.clear()
                    copy
                }
                if (isP2PReady) {
                    reconcileP2PLinks(forceOfferPeerIds = previouslyHeld)
                } else if (activeStepDown != null) {
                    reconcilePendingP2PStepDownLocked(activeStepDown, forceOfferPeerIds = previouslyHeld)
                }
            }
            if (!stateLock.withLock { disposed }) emit()
        }
    }

    suspend fun toggleAudio() = runDetachedOnCoordinator {
        mediaToggleMutex.withLock {
            val (next, nextVer) = stateLock.withLock {
                if (disposed) return@withLock null
                (!audioEnabled) to (++mediaStateVersion)
            } ?: return@withLock
            try {
                media.setLocalAudioEnabled(next, nextVer)
            } catch (ce: CancellationException) {
                throw ce
            } catch (e: Throwable) {
                if (next) runCatching { media.setLocalAudioEnabled(false, nextVersion()) }
                stateLock.withLock {
                    if (!disposed) {
                        notice = if (next) {
                            DirectCallTexts.notSent("microphone", e)
                        } else {
                            "Could not update microphone: ${e.message ?: "unavailable"}"
                        }
                    }
                }
                sendMediaUpdate()
                emit()
                return@withLock
            }
            val committed = stateLock.withLock {
                if (disposed) return@withLock false
                audioEnabled = next
                if (next && notice.startsWith(DirectCallTexts.NO_MICROPHONE)) notice = ""
                true
            }
            if (committed) {
                sendMediaUpdate()
                emit()
            }
        }
    }

    suspend fun toggleVideo() = runDetachedOnCoordinator {
        mediaToggleMutex.withLock {
            if (videoStaysOff("")) return@withLock // it waited for the call server
            val next = stateLock.withLock {
                if (disposed) return@withLock null
                !videoEnabled
            } ?: return@withLock
            if (!next || videoMayStart()) switchVideoLocked(next)
        }
    }

    /** Turns our camera on or off. The caller holds [mediaToggleMutex]. */
    private suspend fun switchVideoLocked(on: Boolean) {
        try {
            media.setLocalVideoEnabled(on, nextVersion())
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Throwable) {
            // Nobody sees it, so it goes off again.
            if (on) runCatching { media.setLocalVideoEnabled(false, nextVersion()) }
            stateLock.withLock {
                if (!disposed) {
                    notice = if (on) {
                        DirectCallTexts.notSent("camera", e)
                    } else {
                        "Could not update camera: ${e.message ?: "unavailable"}"
                    }
                }
            }
            sendMediaUpdate()
            emit()
            return
        }
        // Opening the camera takes a while: others may have joined meanwhile.
        if (on && !videoMayStart()) {
            runCatching { media.setLocalVideoEnabled(false, nextVersion()) }
            return
        }
        val committed = stateLock.withLock {
            if (!disposed) {
                videoEnabled = on
                if (on) notice = ""
            }
            !disposed
        }
        if (committed) {
            sendMediaUpdate()
            emit()
        }
    }

    private fun nextVersion(): Long = stateLock.withLock { ++mediaStateVersion }

    private enum class VideoRoom { HERE, RELAY, NONE }

    /**
     * Whether a camera more fits this direct call, needs the call moved to its call server first,
     * or has no room at all. The server also counts who lost the connection and may come back, so
     * it can still refuse.
     */
    private fun videoRoom(): VideoRoom = stateLock.withLock {
        if (mode != CallMode.P2P_MESH || directMaxVideo == 0) return@withLock VideoRoom.HERE
        val others = peersMeta.values.filterNot { isSelfPeer(it) }
        // Somebody's offer can be here before the roster that names them.
        val count = (others.map { it.peerKey } + directLinks.peers()).toSet().size
        when {
            count + 1 <= directMaxVideo -> VideoRoom.HERE
            // Members alone move to the call server instead.
            relayAvailable && !isGuest && others.none { it.isGuest } -> VideoRoom.RELAY
            else -> VideoRoom.NONE
        }
    }

    /** Whether our camera may go out now; if not, it waits for the move or the notice says why. */
    private fun videoMayStart(): Boolean {
        when (videoRoom()) {
            VideoRoom.HERE -> return true
            VideoRoom.RELAY -> waitForRelay()
            VideoRoom.NONE -> {
                stateLock.withLock { notice = DirectCallTexts.videoFull(directMaxVideo) }
                emit()
            }
        }
        return false
    }

    /** Asks for the move that our camera needs. Nothing is sent before it worked. */
    private fun waitForRelay() {
        val timer = scope.launch(start = CoroutineStart.LAZY) {
            do delay(directLimits.videoMoveMs) while (stateLock.withLock { migrating })
            if (stateLock.withLock { waitingVideo === coroutineContext[Job] }) videoStaysOff()
        }
        stateLock.withLock {
            if (disposed) return
            waitingVideo?.cancel()
            waitingVideo = timer
        }
        timer.start()
        if (!sendMediaUpdate()) {
            videoStaysOff()
            return
        }
        stateLock.withLock { if (waitingVideo === timer) notice = DirectCallTexts.VIDEO_WAITS }
        emit()
    }

    private fun dropWaiting(): Boolean = stateLock.withLock {
        val timer = waitingVideo ?: return@withLock false
        waitingVideo = null
        timer.cancel()
        true
    }

    /** Ends the wait for the call server, if our camera waits for it. */
    private fun videoStaysOff(text: String = DirectCallTexts.VIDEO_STAYS_OFF): Boolean {
        if (!dropWaiting()) return false
        sendMediaUpdate()
        stateLock.withLock { notice = text }
        emit()
        return true
    }

    /** The call has moved: the camera that waited for it starts now. */
    private suspend fun startWaitingVideo() {
        if (!dropWaiting()) return
        mediaToggleMutex.withLock {
            if (stateLock.withLock { !disposed && !videoEnabled }) switchVideoLocked(true)
        }
    }

    /** The server refused our camera: the call goes on without it. */
    private suspend fun stopVideo() {
        mediaToggleMutex.withLock {
            if (stateLock.withLock { videoEnabled }) switchVideoLocked(false)
        }
        stateLock.withLock { notice = DirectCallTexts.videoFull(directMaxVideo) }
        emit()
    }

    private fun takeLimitsLocked(resp: CallJoinResponse) {
        directMaxVideo = resp.directMaxVideo
        relayAvailable = resp.sfuAvailable
        if (resp.sfuAvailable) sfuAvailable = true
    }

    /** The server seated us without the camera we asked for. */
    private fun videoRefusedLocked(resp: CallJoinResponse, asked: Boolean): Boolean {
        val seat = resp.peers.firstOrNull { it.peerKey == resp.peerId } ?: return false
        return asked && directMaxVideo > 0 && !seat.video && !seat.screenShare
    }

    private suspend fun closeAllLinks() {
        media.closeAllP2P()
        directLinks.forgetClosed()
    }

    private suspend fun resendUnanswered(peers: List<CallPeer>) {
        val (selfId, rId, cId) = stateLock.withLock { Triple(myPeerId, roomId, callId) }
        // The first time, their socket may not have been there yet.
        sayAsking(stateLock.withLock { peers.map { it.peerKey }.filter { it in heldGuests } })
        media.resendUnansweredP2POffers(selfId, peers) { to, kind, data ->
            signalSocket()?.sendCallSignal(rId, cId, to, kind, data)
        }
    }

    private fun sendPlainSignal(peerId: String, kind: CallSignalKind) {
        val (rId, cId) = stateLock.withLock { roomId to callId }
        signalSocket()?.sendCallSignal(rId, cId, peerId, kind, JSONObject())
    }

    private fun sendIceFailed() {
        val (rId, cId, direct) = stateLock.withLock { Triple(roomId, callId, !disposed && mode == CallMode.P2P_MESH) }
        if (direct) signalSocket()?.sendCallIceFailed(rId, cId)
    }

    /**
     * Tells guests that our user is being asked about them, so that the missing answer is no
     * failure, and says it again while the question is open.
     */
    private fun sayAsking(peerIds: List<String>) {
        if (peerIds.isEmpty()) return
        for (id in peerIds) sendPlainSignal(id, CallSignalKind.ASKING)
        stateLock.withLock {
            if (disposed || askingJob?.isActive == true) return
            askingJob = scope.launch {
                while (true) {
                    delay(directLimits.askingAgainMs)
                    val held = stateLock.withLock {
                        if (heldGuests.isEmpty()) askingJob = null
                        heldGuests.toList()
                    }
                    if (held.isEmpty()) return@launch
                    for (id in held) sendPlainSignal(id, CallSignalKind.ASKING)
                }
            }
        }
    }

    /** Ends the call when none of its direct links works; one that works keeps it. */
    private fun endIfNoLinkWorks() {
        val mayEnd = stateLock.withLock { !disposed && mode == CallMode.P2P_MESH && heldGuests.isEmpty() }
        if (mayEnd) directLinks.whyOver()?.let { lost(it) }
    }

    /** What our links tell once the roster was applied: who left before we were connected? */
    private fun checkDepartures() {
        val here = stateLock.withLock { peersMeta.values.filterNot { isSelfPeer(it) }.map { it.peerKey }.toSet() }
        val left = directLinks.takeDeparture(here)
        if (here.isNotEmpty()) {
            stateLock.withLock { if (notice == DirectCallTexts.OTHER_LEFT) notice = "" }
        } else if (left == DirectLinks.Departure.BLOCKED) {
            lost(DirectCallTexts.CALL_BLOCKED) // the other side gave up on this link first
            return
        } else if (left == DirectLinks.Departure.NEVER_CONNECTED) {
            stateLock.withLock { notice = DirectCallTexts.OTHER_LEFT }
        }
        endIfNoLinkWorks()
    }

    /**
     * Runs one step of the call, then ends the call if it runs over the call server, but nothing
     * connects us to it or waits for an answer: shown as running, it would be silent for good.
     */
    private suspend fun <T> Mutex.withRelayCheck(step: suspend () -> T): T = withLock {
        try {
            step()
        } finally {
            val gone = stateLock.withLock {
                !disposed && mediaReady && mode == CallMode.SFU_LIVEKIT && !sfuConnected && heldRelay == null
            }
            if (gone) lost(DirectCallTexts.CALL_LOST)
        }
    }

    /** Ends the call here for good and says why. */
    private fun lost(why: String) {
        val (video, hideIp) = stateLock.withLock {
            if (disposed) return
            disposed = true
            videoEnabled to (hidesIpLocked() || relayOnly)
        }
        abortImmediately()
        val tell = onLost
        if (tell != null) {
            tell(video, hideIp, why)
        } else {
            teardownScope.launch {
                dispose()
                onEnded()
            }
        }
    }

    suspend fun switchCamera() = runBoundToCoordinator {
        if (stateLock.withLock { disposed }) return@runBoundToCoordinator
        media.switchCamera()
    }

    fun setSpeakerphone(enabled: Boolean) {
        if (stateLock.withLock { disposed }) return
        media.setSpeakerphoneEnabled(enabled)
    }

    suspend fun toggleProtectIp() = runBoundToCoordinator {
        val (enable, alreadyOnSfu) = stateLock.withLock {
            if (disposed || !sfuAvailable) return@runBoundToCoordinator
            if (hidesIpLocked()) {
                protectIp = false
                protectIpPending = false
                relayOnly = false
                false to (mode == CallMode.SFU_LIVEKIT)
            } else if (mode == CallMode.SFU_LIVEKIT) {
                protectIp = true
                protectIpPending = false
                relayOnly = true
                true to true
            } else {
                protectIp = false
                protectIpPending = true
                true to false
            }
        }
        clearProtectIpTimer()
        sendMediaUpdate()
        if (enable && !alreadyOnSfu) {
            scheduleProtectIpTimeout()
        }
        emit()
        if (enable && !alreadyOnSfu) return@runBoundToCoordinator
        transitionMutex.withRelayCheck {
            if (enable) {
                if (stateLock.withLock { hidesIpLocked() && pendingP2PStepDown != null }) refuseStepDownLocked()
            } else if (stateLock.withLock { !hidesIpLocked() && stepDownRefused.also { stepDownRefused = false } }) {
                rejoin?.let { recoverRoomLocked(it) } // the others went on without the call server
            } else {
                openSkippedLinksLocked()
            }
        }
    }

    private fun scheduleProtectIpTimeout() {
        clearProtectIpTimer()
        protectIpTimerJob = scope.launch {
            if (stateLock.withLock { !relayOnly || sfuAvailable }) delay(protectIpTimeoutMs)
            if (stateLock.withLock { relayOnly && protectIpPending && mode != CallMode.SFU_LIVEKIT }) {
                lost(DirectCallTexts.CALL_LOST)
                return@launch
            }
            val timedOut = stateLock.withLock {
                if (!disposed && protectIpPending && mode != CallMode.SFU_LIVEKIT) {
                    protectIpPending = false
                    notice = "Could not switch to relay — staying on direct connection."
                    true
                } else {
                    false
                }
            }
            if (timedOut) {
                sendMediaUpdate()
                emit()
                // On its own: a move that starts now stops this timer.
                scope.launch { transitionMutex.withRelayCheck { openSkippedLinksLocked() } }
            }
        }
    }

    /**
     * Immediately revokes call keys, closes signalling, cancels in-flight coordinator coroutines,
     * and stops local mic/camera capture without waiting on [transitionMutex].
     */
    fun abortImmediately() {
        val (keysToClose, sockToClose, stepDownToCancel) = stateLock.withLock {
            disposed = true
            heldRelay = null
            heldGuests.clear()
            unnamedSignals.clear()
            waitingVideo = null
            val sd = pendingP2PStepDown?.job
            pendingP2PStepDown = null
            val k = callKeys
            callKeys = null
            val s = roomSocket
            roomSocket = null
            Triple(k, s, sd)
        }
        stepDownToCancel?.cancel()
        stopStallWatch()
        clearProtectIpTimer()
        directLinks.close()
        eventQueue.close()
        runCatching { keysToClose?.close() }
        runCatching { sockToClose?.close() }
        runCatching { media.stopCaptureImmediately() }
        coordJob.cancel()
    }

    suspend fun dispose() {
        // Revoke capture and keys immediately before waiting for any in-flight transition,
        // and guarantee media.close() completes even if the caller coroutine is cancelled.
        abortImmediately()
        withContext(NonCancellable) {
            transitionMutex.withLock {
                disposeInternal()
            }
        }
    }

    private suspend fun disposeInternal() {
        abortImmediately()
        runCatching { media.close() }
        stateLock.withLock {
            sfuConnected = false
            relayE2EE = false
        }
    }

    private suspend fun relayOrHold(connect: suspend () -> Unit) {
        val canProceed = stateLock.withLock { mayDropE2EELocked() || sfuE2EELocked() }
        if (canProceed) {
            stateLock.withLock { heldRelay = null }
            connect()
        } else {
            stateLock.withLock { heldRelay = connect }
            emit()
        }
    }

    private suspend fun syncRelayE2EE() {
        // If a relay step was held only because of a guest, and all guests have left, proceed encrypted.
        val heldToRun = stateLock.withLock {
            val h = heldRelay
            if (h != null && sfuE2EELocked()) {
                heldRelay = null
                h
            } else {
                null
            }
        }
        if (heldToRun != null) {
            try {
                heldToRun()
            } catch (ce: CancellationException) {
                withContext(NonCancellable) { disconnectSfuInternal() }
                throw ce
            } catch (e: Throwable) {
                disconnectSfuInternal()
                stateLock.withLock { notice = "Relay handoff failed: ${e.message ?: "could not connect"}" }
            }
            return
        }

        val (needReconnect, access, wantE2EE, mayDrop) = stateLock.withLock {
            if (!sfuConnected || relayAccess == null || relayE2EE == sfuE2EELocked()) {
                Data4(false, null, false, false)
            } else {
                Data4(true, relayAccess, sfuE2EELocked(), mayDropE2EELocked())
            }
        }
        if (!needReconnect || access == null) return
        val reconnect: suspend () -> Unit = {
            val (stillMismatch, targetEpoch) = stateLock.withLock {
                (sfuConnected && relayE2EE != sfuE2EELocked()) to appliedSfuEpoch.coerceAtLeast(epoch)
            }
            if (stillMismatch) {
                connectSfuForCurrentCall(access.first, access.second, targetEpoch)
            }
        }
        if (!wantE2EE && !mayDrop) {
            stateLock.withLock {
                if (heldRelay == null) heldRelay = reconnect
            }
            return
        }
        stateLock.withLock { heldRelay = null }
        try {
            reconnect()
        } catch (ce: CancellationException) {
            withContext(NonCancellable) { disconnectSfuInternal() }
            throw ce
        } catch (_: Throwable) {
            disconnectSfuInternal()
        }
    }

    private suspend fun connectSfuForCurrentCall(
        url: String,
        token: String,
        targetEpoch: Int,
        preserveExistingOnFailure: Boolean = false,
    ) {
        val targetCallId = stateLock.withLock {
            if (disposed) return
            relayCall = callId
            callId
        }
        try {
            fun gone(): Boolean = stateLock.withLock { disposed || callId != targetCallId }
            if (!preserveExistingOnFailure) {
                disconnectSfuInternal()
                if (gone()) return
            }

            // Recheck roster RIGHT BEFORE building the SFU connection (security fix from KyMessages-Native #92).
            val retrySfu: suspend () -> Unit = {
                connectSfuForCurrentCall(url, token, targetEpoch, preserveExistingOnFailure = false)
            }
            val (a, v, mediaVer) = mediaToggleMutex.withLock {
                stateLock.withLock { Triple(audioEnabled, videoEnabled, mediaStateVersion) }
            }
            val (e2ee, mayDrop, selfId, ice, fanout, connId) = stateLock.withLock {
                Data6(
                    sfuE2EELocked(),
                    mayDropE2EELocked(),
                    myPeerId,
                    iceServers,
                    keyFanout,
                    ++nextSfuConnectionId,
                )
            }
            if (!e2ee && !mayDrop) {
                stateLock.withLock { heldRelay = retrySfu }
                emit()
                return
            }
            if (gone()) return
            onBeforeSfuConnect?.invoke()
            if (gone()) return

            media.connectSfu(
                url = url,
                token = token,
                myPeerId = selfId,
                iceServers = ice,
                e2ee = e2ee,
                keyFanout = if (e2ee) fanout else null,
                audioEnabled = a,
                videoEnabled = v,
                mediaVersion = mediaVer,
                onDisconnected = { reason ->
                    handleSfuDisconnected(connId, targetCallId, url, token, reason)
                },
            )
            if (gone()) {
                withContext(NonCancellable) { disconnectSfuInternal() }
                return
            }
            // Commit relay state and recheck roster AFTER connect in case a guest joined mid-handshake.
            val guestJoinedDuringConnect = stateLock.withLock {
                relayE2EE = e2ee
                relayAccess = url to token
                sfuConnected = true
                activeSfuConnectionId = connId
                if (targetEpoch > appliedSfuEpoch) appliedSfuEpoch = targetEpoch
                !sfuE2EELocked() && !mayDropE2EELocked() && e2ee
            }
            if (guestJoinedDuringConnect) {
                // Keep the encrypted SFU connection up and hold the downgrade for user consent.
                stateLock.withLock { heldRelay = retrySfu }
            }
            syncChangedMediaAfterTransition(appliedAudio = a, appliedVideo = v)
            emit()
        } finally {
            stateLock.withLock {
                if (relayCall == targetCallId) relayCall = ""
            }
        }
    }

    private fun handleSfuDisconnected(
        disconnectedConnId: Long,
        disconnectedCallId: String,
        disconnectedUrl: String,
        disconnectedToken: String,
        reason: String,
    ) {
        scope.launch {
            transitionMutex.withRelayCheck {
                val (shouldRecover, reconnectEpoch) = stateLock.withLock {
                    if (disposed ||
                        callId != disconnectedCallId ||
                        mode != CallMode.SFU_LIVEKIT ||
                        media.isSfuConnected() ||
                        activeSfuConnectionId != disconnectedConnId
                    ) {
                        false to 0
                    } else {
                        sfuConnected = false
                        activeSfuConnectionId = 0L
                        notice = "Relay connection lost — reconnecting…"
                        true to appliedSfuEpoch.coerceAtLeast(epoch)
                    }
                }
                if (!shouldRecover) return@withRelayCheck
                emit()
                val rejoinFn = rejoin
                if (rejoinFn != null) {
                    recoverRoomLocked(rejoinFn)
                } else {
                    try {
                        connectSfuForCurrentCall(
                            url = disconnectedUrl,
                            token = disconnectedToken,
                            targetEpoch = reconnectEpoch,
                            preserveExistingOnFailure = false,
                        )
                        stateLock.withLock {
                            if (!disposed && sfuConnected) {
                                notice = ""
                            }
                        }
                    } catch (ce: CancellationException) {
                        withContext(NonCancellable) { disconnectSfuInternal() }
                        throw ce
                    } catch (_: Throwable) {
                        disconnectSfuInternal() // so the call ends
                    }
                    if (!stateLock.withLock { disposed }) emit()
                }
            }
        }
    }

    private suspend fun syncChangedMediaAfterTransition(appliedAudio: Boolean, appliedVideo: Boolean) {
        mediaToggleMutex.withLock {
            val (gone, wantAudio, wantVideo, ver) = stateLock.withLock {
                Data4(disposed, audioEnabled, videoEnabled, mediaStateVersion)
            }
            if (gone) return@withLock
            if (wantAudio != appliedAudio) {
                applyAudioReconciliation(wantAudio, ver)
            }
            if (stateLock.withLock { disposed }) return@withLock
            if (wantVideo != appliedVideo) {
                applyVideoReconciliation(wantVideo, ver)
            }
        }
    }

    private suspend fun reapplyCurrentMediaState() {
        mediaToggleMutex.withLock {
            val (gone, wantAudio, wantVideo, ver) = stateLock.withLock {
                Data4(disposed, audioEnabled, videoEnabled, mediaStateVersion)
            }
            if (gone) return@withLock
            applyAudioReconciliation(wantAudio, ver)
            if (stateLock.withLock { disposed }) return@withLock
            applyVideoReconciliation(wantVideo, ver)
        }
    }

    private suspend fun applyAudioReconciliation(wantAudio: Boolean, mediaVer: Long) {
        try {
            media.setLocalAudioEnabled(wantAudio, mediaVer)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Throwable) {
            if (wantAudio) {
                stateLock.withLock {
                    if (!disposed) {
                        audioEnabled = false
                        mediaStateVersion++
                        notice = DirectCallTexts.notSent("microphone", e)
                    }
                }
                sendMediaUpdate()
            }
        }
    }

    private suspend fun applyVideoReconciliation(wantVideo: Boolean, mediaVer: Long) {
        try {
            media.setLocalVideoEnabled(wantVideo, mediaVer)
        } catch (ce: CancellationException) {
            throw ce
        } catch (e: Throwable) {
            if (wantVideo) {
                stateLock.withLock {
                    if (!disposed) {
                        videoEnabled = false
                        mediaStateVersion++
                        notice = DirectCallTexts.notSent("camera", e)
                    }
                }
                sendMediaUpdate()
            }
        }
    }

    private suspend fun disconnectSfuInternal() {
        val shouldDisconnect = stateLock.withLock {
            val c = sfuConnected || relayCall.isNotEmpty()
            sfuConnected = false
            relayE2EE = false
            activeSfuConnectionId = 0L
            c
        }
        if (shouldDisconnect) {
            runCatching { media.disconnectSfu() }
        }
    }

    private suspend fun reconcileP2PLinks(
        forceOfferPeerIds: Set<String> = emptySet(),
        staged: Boolean = false,
    ): Set<String> {
        val newlyHeld = ArrayList<String>()
        val (selfId, rId, cId, peersList, framedIds, unencIds, ice, fanout) = stateLock.withLock {
            if (disposed) return emptySet()
            val activeIds = peersMeta.keys
            heldGuests.retainAll { pid -> pid in activeIds && peersMeta[pid]?.isGuest == true }
            val framed = LinkedHashSet<String>()
            val unenc = LinkedHashSet<String>()
            for (p in peersMeta.values) {
                if (isSelfPeer(p)) continue
                val pid = p.peerKey
                if (skipDirectLocked(pid)) continue
                if (crypto != null && !p.isGuest) {
                    framed += pid
                } else if (mayDropE2EELocked()) {
                    unenc += pid
                } else if (heldGuests.add(pid)) {
                    newlyHeld += pid
                }
            }
            Data8(
                myPeerId, roomId, callId, peersMeta.values.toList(),
                framed, unenc, iceServers, keyFanout,
            )
        }
        if (stateLock.withLock { disposed }) return emptySet()
        sayAsking(newlyHeld)
        onBeforeReconcileMediaLock?.invoke()
        // Serialize track activation with local audio/video toggles so reconciliation can never
        // pass stale enabled flags after a completed mute or camera-off operation.
        mediaToggleMutex.withLock {
            val (gone, a, v) = stateLock.withLock { Triple(disposed, audioEnabled, videoEnabled) }
            if (gone) return emptySet()
            media.reconcileP2P(
                myPeerId = selfId,
                roomId = rId,
                callId = cId,
                peers = peersList,
                framedPeerIds = framedIds,
                unencryptedPeerIds = unencIds,
                forceOfferPeerIds = forceOfferPeerIds,
                iceServers = ice,
                keyFanout = fanout,
                audioEnabled = if (staged) false else a,
                videoEnabled = if (staged) false else v,
                staged = staged,
                sendSignal = { to, kind, data -> signalSocket()?.sendCallSignal(rId, cId, to, kind, data) },
                onIceFailed = { sendIceFailed() },
            )
        }
        if (!staged) checkDepartures()
        applyNamedSignals()
        return framedIds + unencIds
    }

    private fun syncPeersMeta(peers: List<CallPeer>) {
        val (departedPeers, keysToUpdate, membersMap, startJob) = stateLock.withLock {
            val incomingByPeer = peers.associateBy { it.peerKey }
            val departed = LinkedHashSet<String>()
            for ((pid, prev) in peersMeta) {
                if (isSelfPeer(prev)) continue
                val cur = incomingByPeer[pid]
                if (cur == null || cur.userId != prev.userId) {
                    departed += pid
                }
            }
            peersMeta.clear()
            for (p in peers) {
                peersMeta[p.peerKey] = p
            }
            if (crypto == null || keyFanout == null || disposed || callId.isEmpty()) {
                return@withLock Data4(departed, null, emptyMap<String, String>(), false)
            }
            var started = false
            if (callKeys?.callId != callId) {
                callKeys?.close()
                val cId = callId
                val rId = roomId
                val keys = CallKeys(
                    callId = cId,
                    roomId = rId,
                    crypto = crypto,
                    sink = keyFanout!!,
                    sendSignal = { peer, wire ->
                        signalSocket()?.sendCallSignal(rId, cId, peer, CallSignalKind.E2EE_KEY, wire.toJson())
                    },
                    onError = { err -> keyFailure(err) },
                    parentScope = scope,
                    onFatal = { err -> keyFatal(restart = false, err = err) },
                    onRestart = { keyFatal(restart = true, err = null) },
                    onEvent = { e -> recordKeyEvent(e) },
                )
                keys.answered = { peer -> synchronized(stallLock) { stall?.answered(peer) } }
                callKeys = keys
                started = true
            }
            val mems = LinkedHashMap<String, String>()
            for (p in peersMeta.values) {
                if (!isSelfPeer(p) && !p.isGuest) {
                    mems[p.peerKey] = p.userId
                }
            }
            Data4(departed, callKeys, mems, started)
        }
        if (departedPeers.isNotEmpty()) {
            // Immediately close departed peers' P2P connections (including consented guest links
            // that are not protected by call-key rotation) before any handshake proceeds.
            runCatching { media.revokeP2PPeersImmediately(departedPeers) }
        }
        if (keysToUpdate != null) {
            if (startJob) {
                startStallWatch(keysToUpdate)
                keysToUpdate.start()
            }
            // Stall recovery restarts stopped senders only when the member set changes (§5.7).
            synchronized(stallLock) {
                if (membersMap.keys != stallRoster) {
                    for (gone in stallRoster - membersMap.keys) stall?.forget(gone)
                    stallRoster = membersMap.keys.toSet()
                    stall?.roster()
                }
            }
            keysToUpdate.setMembers(membersMap)
        }
    }

    /** Polls the receive state every POLL_MS and sends paced recovery hellos (§1.2, §5.7). */
    private fun startStallWatch(keys: CallKeys) {
        synchronized(stallLock) {
            stallJob?.cancel()
            stallRoster = emptySet()
            stall = StallWatch(
                hello = { peer -> keys.recover(peer) },
                event = { e -> recordKeyEvent(e) },
                limits = stallLimits,
            )
            stallJob = scope.launch {
                while (true) {
                    delay(stallLimits.pollMs)
                    synchronized(stallLock) { stall?.tick(clockMs()) }
                }
            }
        }
    }

    private fun stopStallWatch() {
        synchronized(stallLock) {
            stallJob?.cancel()
            stallJob = null
            stall = null
            stallRoster = emptySet()
        }
    }

    private fun recordKeyEvent(e: CallKeyEvent) {
        stateLock.withLock {
            keyEvents.addLast(e)
            while (keyEvents.size > 256) keyEvents.removeFirst()
        }
    }

    /** Rotation v2 telemetry (§5.0): the most recent key events, never a key. */
    internal fun keyEventLog(): List<CallKeyEvent> = stateLock.withLock { keyEvents.toList() }

    /**
     * Our key can no longer be written where frames are encrypted (or would pass GEN_MAX): stop
     * media at once, then hand the call back to the manager to leave (and, on [restart], rejoin).
     */
    private fun keyFatal(restart: Boolean, err: Throwable?) {
        val message = if (restart) {
            "This call used every encryption key it can. Rejoining it."
        } else {
            val why = err?.message?.takeIf { it.isNotBlank() } ?: "our call key could not be set"
            "Encrypted call media stopped ($why), so the call ended. Join it again."
        }
        if (stateLock.withLock { disposed }) return
        abortImmediately()
        onKeyFailure(restart, message)
    }

    private fun keyFailure(err: Throwable) {
        val changed = stateLock.withLock {
            if (disposed) return
            val why = err.message?.takeIf { it.isNotBlank() } ?: "the call keys could not be exchanged"
            notice = if (why == CryptoEngine.OLD_CALL_CLIENT) {
                why
            } else {
                "Encrypted call media is not flowing: $why"
            }
            true
        }
        if (changed) emit()
    }

    private fun deriveEncryptionLocked(): CallEncryption {
        if (crypto == null) return CallEncryption.TRANSIT
        if (sfuConnected) return if (relayE2EE) CallEncryption.E2EE else CallEncryption.RELAY
        if (mode == CallMode.SFU_LIVEKIT) return if (sfuE2EELocked()) CallEncryption.E2EE else CallEncryption.RELAY
        if (hasGuestsLocked()) return CallEncryption.GUESTS
        if (!media.allActiveP2PLinksGuarded()) return CallEncryption.GUESTS
        return CallEncryption.E2EE
    }

    private fun sendMediaUpdate(): Boolean {
        val (rId, cId, a, v, s, p) = stateLock.withLock {
            Data6(
                roomId, callId, audioEnabled, videoEnabled || waitingVideo != null,
                screenShareEnabled, protectIp || protectIpPending,
            )
        }
        if (rId.isEmpty() || cId.isEmpty()) return false
        return signalSocket()?.sendCallMedia(rId, cId, a, v, s, p) == true
    }

    private fun clearProtectIpTimer() {
        protectIpTimerJob?.cancel()
        protectIpTimerJob = null
    }

    fun currentSnapshot(): CallSnapshot = stateLock.withLock { buildSnapshotLocked() }

    private fun buildSnapshotLocked(): CallSnapshot {
        val tiles = ArrayList<CallParticipantTile>(1 + peersMeta.size)
        tiles += CallParticipantTile(
            id = myPeerId,
            userId = localUserId,
            displayName = localDisplayName.ifBlank { "You" },
            isLocal = true,
            isGuest = isGuest,
            audio = audioEnabled,
            video = videoEnabled,
            screenShare = screenShareEnabled,
        )
        for (p in peersMeta.values) {
            if (isSelfPeer(p)) continue
            tiles += CallParticipantTile(
                id = p.peerKey,
                userId = p.userId,
                displayName = p.displayName.ifBlank { p.userId },
                isLocal = false,
                isGuest = p.isGuest,
                audio = p.audio,
                video = p.video,
                screenShare = p.screenShare,
                link = if (mode == CallMode.P2P_MESH) directLinks.state(p.peerKey) else null,
            )
        }
        val consent = when {
            mayDropE2EELocked() -> null
            heldRelay != null -> CallConsent.RELAY
            heldGuests.isNotEmpty() -> CallConsent.GUESTS
            else -> null
        }
        return CallSnapshot(
            callId = callId,
            roomId = roomId,
            myPeerId = myPeerId,
            mode = mode,
            sfuSticky = sfuSticky,
            sfuAvailable = sfuAvailable,
            migrating = migrating,
            migrationReason = migrationReason,
            audio = audioEnabled,
            video = videoEnabled,
            screenShare = screenShareEnabled,
            protectIp = protectIp,
            protectIpPending = protectIpPending,
            startedAtMs = startedAtMs,
            notice = notice,
            encryption = deriveEncryptionLocked(),
            consent = consent,
            tiles = tiles,
            unrostered = if (sfuConnected) {
                (sfuIdentities - peersMeta.keys - myPeerId).sorted()
            } else {
                emptyList()
            },
        )
    }

    private fun emit() {
        val snap = stateLock.withLock {
            if (disposed) return
            buildSnapshotLocked()
        }
        onChange(snap)
    }

    private companion object {
        /** Answers to a rejoin that say we have no seat, unlike an outage. */
        val SEAT_REFUSED = setOf(401, 403, 404, 409, 410)
        const val MAX_UNNAMED_SENDERS = 8
        const val MAX_UNNAMED_SIGNALS = 64
    }

    private data class Data4<A, B, C, D>(val a: A, val b: B, val c: C, val d: D)
    private data class Data5<A, B, C, D, E>(val a: A, val b: B, val c: C, val d: D, val e: E)
    private data class Data6<A, B, C, D, E, F>(val a: A, val b: B, val c: C, val d: D, val e: E, val f: F)
    private data class Data8<A, B, C, D, E, F, G, H>(
        val a: A, val b: B, val c: C, val d: D, val e: E,
        val f: F, val g: G, val h: H,
    )
}

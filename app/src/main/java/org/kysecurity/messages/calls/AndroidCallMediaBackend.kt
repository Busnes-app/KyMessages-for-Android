package org.kysecurity.messages.calls

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioDeviceInfo
import android.media.AudioManager
import androidx.core.content.ContextCompat
import io.livekit.android.ConnectOptions
import io.livekit.android.LiveKit
import io.livekit.android.LiveKitOverrides
import io.livekit.android.RoomOptions
import io.livekit.android.e2ee.E2EEOptions
import io.livekit.android.events.RoomEvent
import io.livekit.android.events.collect
import io.livekit.android.room.Room
import io.livekit.android.room.participant.LocalParticipant
import io.livekit.android.e2ee.E2EEState
import io.livekit.android.room.track.CameraPosition
import io.livekit.android.room.track.LocalAudioTrack
import io.livekit.android.room.track.LocalVideoTrack
import io.livekit.android.room.track.LocalVideoTrackOptions
import io.livekit.android.room.track.RemoteVideoTrack
import io.livekit.android.room.track.Track
import io.livekit.android.room.track.TrackPublication
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import livekit.org.webrtc.AudioSource
import livekit.org.webrtc.AudioTrack
import livekit.org.webrtc.Camera2Enumerator
import livekit.org.webrtc.CameraVideoCapturer
import livekit.org.webrtc.DataChannel
import livekit.org.webrtc.DefaultVideoDecoderFactory
import livekit.org.webrtc.DefaultVideoEncoderFactory
import livekit.org.webrtc.EglBase
import livekit.org.webrtc.FrameCryptor
import livekit.org.webrtc.FrameCryptorAlgorithm
import livekit.org.webrtc.FrameCryptorFactory
import livekit.org.webrtc.IceCandidate
import livekit.org.webrtc.MediaConstraints
import livekit.org.webrtc.MediaStream
import livekit.org.webrtc.MediaStreamTrack
import livekit.org.webrtc.PeerConnection
import livekit.org.webrtc.PeerConnectionFactory
import livekit.org.webrtc.RtpReceiver
import livekit.org.webrtc.RtpSender
import livekit.org.webrtc.RtpTransceiver
import livekit.org.webrtc.SdpObserver
import livekit.org.webrtc.SessionDescription
import livekit.org.webrtc.SurfaceTextureHelper
import livekit.org.webrtc.VideoSource
import livekit.org.webrtc.VideoTrack
import okhttp3.OkHttpClient
import org.json.JSONObject
import org.kysecurity.messages.core.calls.CallIceServer
import org.kysecurity.messages.core.calls.CallMediaBackend
import org.kysecurity.messages.core.calls.CallPeer
import org.kysecurity.messages.core.calls.CallSignalKind
import org.kysecurity.messages.core.calls.CallSocket
import org.kysecurity.messages.core.calls.DirectLinkEvent
import org.kysecurity.messages.core.calls.KeyFanout
import org.kysecurity.messages.core.calls.ReceiveTrackStates
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

data class CallVideoRenderState(
    val eglBaseContext: EglBase.Context,
    val localVideoTrack: VideoTrack? = null,
    val remoteVideoTracks: Map<String, VideoTrack> = emptyMap(),
    val remoteScreenTracks: Map<String, VideoTrack> = emptyMap(),
    val speakerphoneEnabled: Boolean = false,
    val usingFrontCamera: Boolean = true,
)

/**
 * Android WebRTC + LiveKit media backend implementing [CallMediaBackend]:
 *
 * - **SFU calls (`sfu_livekit`)**: `io.livekit:livekit-android` [Room] with [RawCallKeyProvider]
 *   and `Encryption.Type.GCM` for member-only E2EE calls (enabled before publishing; rotated send
 *   key indices synced to every local `FrameCryptor`), or unencrypted only when the coordinator
 *   verified explicit user guest consent.
 * - **P2P calls (`p2p_mesh`)**: direct `livekit.org.webrtc.PeerConnection` links with
 *   `FrameCryptorFactory` (`AES_GCM` + [RawCallKeyProvider]) attached to every sender and receiver
 *   before SDP negotiation and VP8-only video codec preferences on member links.
 */
class AndroidCallMediaBackend(
    private val appContext: Context,
    private val okHttpForLiveKitUrl: (String) -> OkHttpClient,
    private val allowLoopbackLiveKit: Boolean = false,
) : CallMediaBackend {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val mediaMutex = Mutex()
    // Serializes SFU connect/disconnect handshakes without holding mediaMutex across room.connect()
    // so local audio/video toggles remain responsive on the active P2P call during slow relay setup.
    private val sfuConnectMutex = Mutex()
    private val eglBase: EglBase = EglBase.create()
    private val audioManager = appContext.getSystemService(AudioManager::class.java)

    private val _renderState = MutableStateFlow(CallVideoRenderState(eglBaseContext = eglBase.eglBaseContext))
    val renderState: StateFlow<CallVideoRenderState> = _renderState.asStateFlow()

    // --- SFU state ---
    @Volatile
    private var sfuRoom: Room? = null
    @Volatile
    private var pendingSfuRoom: Room? = null
    @Volatile
    private var sfuRoomConnected: Boolean = false
    @Volatile
    private var sfuAudioDesired: Boolean = true
    @Volatile
    private var sfuVideoDesired: Boolean = false
    private var sfuAudioVersion: Long = -1L
    private var sfuVideoVersion: Long = -1L
    private var sfuEventsJob: Job? = null
    @Volatile
    private var sfuKeyProvider: RawCallKeyProvider? = null
    private var sfuFanout: KeyFanout? = null
    private var sfuOnDisconnected: ((String) -> Unit)? = null

    // Rotation v2: receive key state for stall recovery, and the SFU room's identities (Q4).
    @Volatile
    private var receiveKeyListener: ((String, String, Boolean) -> Unit)? = null
    @Volatile
    private var sfuParticipantsListener: ((Set<String>) -> Unit)? = null

    override fun setReceiveKeyListener(listener: ((peerId: String, trackId: String, failing: Boolean) -> Unit)?) {
        receiveKeyListener = listener
    }

    // Each remote track's receive state; a track that stops or goes stops counting (§5.7). SFU
    // tracks are "sfu:<publication sid>", P2P ones "p2p:<receiver id>".
    private val receiveTracks = ReceiveTrackStates { peer, track, failing -> receiveKeyListener?.invoke(peer, track, failing) }

    private fun sfuTrackId(publication: TrackPublication) = "sfu:${publication.sid}"
    private fun p2pTrackId(receiver: RtpReceiver) = "p2p:" + receiver.id().ifBlank { "receiver-${System.identityHashCode(receiver)}" }

    override fun setSfuParticipantsListener(listener: ((Set<String>) -> Unit)?) {
        sfuParticipantsListener = listener
    }

    private fun reportSfuParticipants(room: Room?) {
        val ids = room?.remoteParticipants?.values?.mapNotNull { it.identity?.value }?.toSet() ?: emptySet()
        runCatching { sfuParticipantsListener?.invoke(ids) }
    }

    // --- P2P state ---
    private var peerFactory: PeerConnectionFactory? = null
    @Volatile
    private var p2pKeyProvider: RawCallKeyProvider? = null
    private var p2pFanout: KeyFanout? = null
    private var p2pSelfPeerId: String = ""
    private var p2pAudioSource: AudioSource? = null
    @Volatile
    private var p2pAudioTrack: AudioTrack? = null
    private var p2pVideoSource: VideoSource? = null
    @Volatile
    private var p2pVideoTrack: VideoTrack? = null
    @Volatile
    private var p2pCapturer: CameraVideoCapturer? = null
    private var p2pSurfaceHelper: SurfaceTextureHelper? = null
    private var p2pAudioEnabled: Boolean = true
    private var p2pVideoEnabled: Boolean = false
    @Volatile
    private var p2pStaged: Boolean = false
    private var p2pSendSignal: ((toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit)? = null
    @Volatile
    private var p2pIceServers: List<CallIceServer> = emptyList()
    @Volatile
    private var p2pOnIceFailed: (() -> Unit)? = null
    private val nextLinkId = AtomicLong(0L)
    @Volatile
    private var linkListener: ((peerId: String, linkId: Long, event: DirectLinkEvent) -> Unit)? = null
    @Volatile
    private var mayAddVideo: () -> Boolean = { true }
    private var usingFrontCamera: Boolean = true
    private var speakerphoneEnabled: Boolean = false
    private var previousAudioMode: Int = AudioManager.MODE_NORMAL

    private enum class P2PIceStatus { CONNECTING, CONNECTED, DISCONNECTED, FAILED }

    private class P2PLink(
        val peerId: String,
        val id: Long,
        val pc: PeerConnection,
        val framed: Boolean,
        var configuredIceServers: List<CallIceServer> = emptyList(),
        val pendingCandidates: MutableList<IceCandidate> = ArrayList(),
        // Serializes senderCryptors/receiverCryptors creation, send-key index rotation, and disposal.
        val cryptorLock: Any = Any(),
        val senderCryptors: MutableMap<String, FrameCryptor> = LinkedHashMap(),
        val receiverCryptors: MutableMap<String, FrameCryptor> = LinkedHashMap(),
        @Volatile var disposed: Boolean = false,
        val negotiationMutex: Mutex = Mutex(),
        @Volatile var guarded: Boolean = false,
        var disconnectTimer: Job? = null,
        val iceStatus: MutableStateFlow<P2PIceStatus> = MutableStateFlow(P2PIceStatus.CONNECTING),
        val remoteAudioTracks: MutableList<AudioTrack> = CopyOnWriteArrayList(),
        val remoteVideoTracks: MutableList<VideoTrack> = CopyOnWriteArrayList(),
    )

    override fun setP2PLinkListener(listener: ((peerId: String, linkId: Long, event: DirectLinkEvent) -> Unit)?) {
        linkListener = listener
    }

    override fun setP2PVideoCheck(mayAdd: () -> Boolean) {
        mayAddVideo = mayAdd
    }

    private fun tell(link: P2PLink, event: DirectLinkEvent) {
        linkListener?.invoke(link.peerId, link.id, event)
    }

    private fun mapIceState(state: PeerConnection.IceConnectionState?): P2PIceStatus = when (state) {
        PeerConnection.IceConnectionState.CONNECTED,
        PeerConnection.IceConnectionState.COMPLETED,
        -> P2PIceStatus.CONNECTED
        PeerConnection.IceConnectionState.DISCONNECTED -> P2PIceStatus.DISCONNECTED
        PeerConnection.IceConnectionState.FAILED,
        PeerConnection.IceConnectionState.CLOSED,
        -> P2PIceStatus.FAILED
        else -> P2PIceStatus.CONNECTING
    }

    private val p2pLinks = ConcurrentHashMap<String, P2PLink>()
    private val revokedLinks = CopyOnWriteArrayList<P2PLink>()
    // Terminal stop latch set synchronously by stopCaptureImmediately()/close() so no in-flight
    // connect/reconcile/toggle coroutine can create, enable, or publish tracks after teardown.
    private val stopped = AtomicBoolean(false)

    init {
        configureCallAudioSession()
    }

    private fun configureCallAudioSession() {
        runCatching {
            audioManager?.let { am ->
                previousAudioMode = am.mode
                am.mode = AudioManager.MODE_IN_COMMUNICATION
            }
        }
    }

    private fun restoreAudioSession() {
        runCatching {
            audioManager?.let { am ->
                am.clearCommunicationDevice()
                am.mode = previousAudioMode
            }
        }
    }

    // =========================================================================
    // LiveKit SFU
    // =========================================================================

    override fun isSfuConnected(): Boolean = !stopped.get() && sfuRoom != null && sfuRoomConnected

    override suspend fun connectSfu(
        url: String,
        token: String,
        myPeerId: String,
        iceServers: List<CallIceServer>,
        e2ee: Boolean,
        keyFanout: KeyFanout?,
        audioEnabled: Boolean,
        videoEnabled: Boolean,
        mediaVersion: Long,
        onDisconnected: (reason: String) -> Unit,
    ) = sfuConnectMutex.withLock {
        val validatedUrl = CallSocket.validateLiveKitUrl(url, allowLoopbackLiveKit)
        val okHttp = okHttpForLiveKitUrl(validatedUrl)
        val lkIce = toWebRtcIceServers(iceServers)
        val connectOptions = ConnectOptions(
            autoSubscribe = true,
            iceServers = lkIce.ifEmpty { null },
        )

        // Prepare the candidate Room WITHOUT tearing down any existing working SFU room first,
        // so a failed replacement endpoint/token leaves the active relay uninterrupted.
        var room: Room? = null
        var keyProvider: RawCallKeyProvider? = null
        mediaMutex.withLock {
            if (stopped.get()) return@withLock

            // Reject stale snapshot media flags if a newer mute/camera-off completed concurrently.
            if (mediaVersion > sfuAudioVersion) {
                sfuAudioDesired = audioEnabled
                sfuAudioVersion = mediaVersion
            }
            if (mediaVersion > sfuVideoVersion) {
                sfuVideoDesired = videoEnabled
                sfuVideoVersion = mediaVersion
            }

            // Every LiveKit sender cryptor takes RawCallKeyProvider.SEND_SLOT when its track is
            // published, and rotation overwrites that slot: nothing moves a key index later.
            val kp = if (e2ee) RawCallKeyProvider(selfPeerId = myPeerId) else null
            val roomOptions = RoomOptions(
                adaptiveStream = false,
                dynacast = true,
                e2eeOptions = kp?.let { E2EEOptions(keyProvider = it) },
                videoTrackCaptureDefaults = LocalVideoTrackOptions(
                    position = if (usingFrontCamera) CameraPosition.FRONT else CameraPosition.BACK,
                ),
            )
            val overrides = LiveKitOverrides(
                okHttpClient = okHttp,
                eglBase = eglBase,
            )
            val createdRoom = LiveKit.create(appContext, roomOptions, overrides)
            if (stopped.get()) {
                runCatching { createdRoom.disconnect() }
                runCatching { createdRoom.release() }
                kp?.dispose()
                return@withLock
            }
            if (kp != null) {
                // Enable E2EE BEFORE connecting or publishing any track so no plaintext frame ever leaves.
                createdRoom.e2eeManager?.enableE2EE(true)
                keyFanout?.attach(kp)
            }
            room = createdRoom
            keyProvider = kp
            pendingSfuRoom = createdRoom
        }
        val activeRoom = room ?: return@withLock

        var swappedIn = false
        var releasedP2PCamera = false
        try {
            // Perform the network handshake OUTSIDE mediaMutex so local mute/camera controls
            // continue updating any active P2P or existing SFU tracks while the new relay connects.
            activeRoom.connect(validatedUrl, token, connectOptions)

            mediaMutex.withLock {
                pendingSfuRoom = null
                if (stopped.get()) {
                    if (keyProvider != null) {
                        keyFanout?.detach(keyProvider)
                        keyProvider.dispose()
                    }
                    runCatching { activeRoom.disconnect() }
                    runCatching { activeRoom.release() }
                    return@withLock
                }
                // Tear down any prior SFU room now that the replacement connection succeeded.
                val prevEvents = sfuEventsJob
                sfuEventsJob = null
                prevEvents?.cancel()
                val prevKp = sfuKeyProvider
                val prevFo = sfuFanout
                val prevRoom = sfuRoom
                sfuRoom = activeRoom
                sfuRoomConnected = true
                sfuKeyProvider = keyProvider
                sfuFanout = keyFanout
                sfuOnDisconnected = onDisconnected
                swappedIn = true
                if (prevKp != null) {
                    prevFo?.detach(prevKp)
                }
                if (prevRoom != null && prevRoom !== activeRoom) {
                    runCatching { prevRoom.disconnect() }
                    runCatching { prevRoom.release() }
                }
                prevKp?.dispose()
                reportSfuParticipants(activeRoom)

                sfuEventsJob = scope.launch {
                    activeRoom.events.collect { event ->
                        if (stopped.get()) return@collect
                        when (event) {
                            is RoomEvent.ParticipantConnected -> reportSfuParticipants(activeRoom)
                            is RoomEvent.ParticipantDisconnected -> {
                                event.participant.identity?.value?.let { id -> receiveTracks.peerGone(id) { it.startsWith("sfu:") } }
                                reportSfuParticipants(activeRoom)
                                syncSfuRenderTracks(activeRoom)
                            }
                            is RoomEvent.TrackE2EEStateEvent -> {
                                // A remote sender's frames that fail to open, or have no key yet,
                                // drive stall recovery; OK again ends it (rotation v2 §1.2).
                                val who = event.participant
                                val id = who.identity?.value
                                if (who !is LocalParticipant && id != null) {
                                    val failing = when (event.state) {
                                        E2EEState.DECRYPTION_FAILED, E2EEState.MISSING_KEY -> true
                                        E2EEState.OK -> false
                                        else -> null
                                    }
                                    if (failing != null) receiveTracks.state(id, sfuTrackId(event.publication), failing)
                                }
                            }
                            is RoomEvent.TrackSubscribed -> syncSfuRenderTracks(activeRoom)
                            // A track that stops or goes no longer counts towards a stall (§5.7).
                            is RoomEvent.TrackUnsubscribed -> {
                                event.participant.identity?.value?.let { receiveTracks.gone(it, sfuTrackId(event.publications)) }
                                syncSfuRenderTracks(activeRoom)
                            }
                            is RoomEvent.TrackUnpublished -> {
                                if (event.participant !is LocalParticipant) {
                                    event.participant.identity?.value?.let { receiveTracks.gone(it, sfuTrackId(event.publication)) }
                                }
                                syncSfuRenderTracks(activeRoom)
                            }
                            is RoomEvent.TrackMuted -> {
                                if (event.participant !is LocalParticipant) {
                                    event.participant.identity?.value?.let { receiveTracks.paused(it, sfuTrackId(event.publication)) }
                                }
                                syncSfuRenderTracks(activeRoom)
                            }
                            is RoomEvent.TrackUnmuted -> {
                                if (event.participant !is LocalParticipant) {
                                    event.participant.identity?.value?.let { receiveTracks.resumed(it, sfuTrackId(event.publication)) }
                                }
                                syncSfuRenderTracks(activeRoom)
                            }
                            is RoomEvent.TrackPublished -> syncSfuRenderTracks(activeRoom)
                            is RoomEvent.Disconnected -> {
                                var notifyCallback: ((String) -> Unit)? = null
                                mediaMutex.withLock {
                                    if (sfuRoom === activeRoom && !stopped.get()) {
                                        sfuRoomConnected = false
                                        notifyCallback = sfuOnDisconnected
                                        sfuOnDisconnected = null
                                        sfuEventsJob = null
                                        disconnectSfuLocked()
                                    }
                                }
                                notifyCallback?.invoke(
                                    event.error?.message?.takeIf { it.isNotBlank() } ?: event.reason.name,
                                )
                            }
                            else -> Unit
                        }
                    }
                }

                if (keyProvider != null) {
                    val mgr = activeRoom.e2eeManager
                        ?: throw IllegalStateException("LiveKit E2EEManager was not initialized for encrypted SFU call.")
                    if (!mgr.enabled) {
                        mgr.enableE2EE(true)
                    }
                }
                val wantAudio = sfuAudioDesired
                val wantVideo = sfuVideoDesired
                if (wantAudio && !stopped.get()) {
                    if (!hasPermission(Manifest.permission.RECORD_AUDIO)) {
                        throw IllegalStateException("Microphone permission is required.")
                    }
                    // Propagate microphone publication failure so the call does not appear unmuted
                    // while sending no audio.
                    publishMicrophone(activeRoom)
                }
                if (stopped.get() || sfuRoom !== activeRoom) {
                    if (sfuRoom === activeRoom) disconnectSfuLocked()
                    return@withLock
                }
                if (wantVideo && !stopped.get()) {
                    if (!hasPermission(Manifest.permission.CAMERA)) {
                        throw IllegalStateException("Camera permission is required.")
                    }
                    // Release any active P2P Camera2 capturer before LiveKit opens the same camera sensor.
                    if (p2pCapturer != null) {
                        releaseP2PCameraCapturerLocked()
                        releasedP2PCamera = true
                    }
                    if (stopped.get() || sfuRoom !== activeRoom) {
                        if (sfuRoom === activeRoom) disconnectSfuLocked()
                        return@withLock
                    }
                    publishCamera(activeRoom)
                }
                if (stopped.get() || sfuRoom !== activeRoom) {
                    if (sfuRoom === activeRoom) disconnectSfuLocked()
                    return@withLock
                }
                syncSfuRenderTracks(activeRoom)
                applyAudioRoute(speakerphoneEnabled)
            }
        } catch (e: Throwable) {
            withContext(NonCancellable) {
                mediaMutex.withLock {
                    if (pendingSfuRoom === activeRoom) {
                        pendingSfuRoom = null
                    }
                    if (swappedIn && sfuRoom === activeRoom) {
                        disconnectSfuLocked()
                    } else {
                        if (keyProvider != null) {
                            keyFanout?.detach(keyProvider)
                            keyProvider.dispose()
                        }
                        runCatching { activeRoom.disconnect() }
                        runCatching { activeRoom.release() }
                    }
                    if (!stopped.get() && releasedP2PCamera && p2pCapturer == null && p2pVideoEnabled && p2pVideoSource != null && hasPermission(Manifest.permission.CAMERA)) {
                        runCatching { restartP2PCameraCapturerLocked() }.onFailure {
                            p2pVideoEnabled = false
                            p2pVideoTrack?.setEnabled(false)
                        }
                    }
                }
            }
            throw e
        }
    }

    // LiveKit answers false, and does not throw, when it could not publish the track.
    private suspend fun publishCamera(room: Room) {
        check(room.localParticipant.setCameraEnabled(true)) { NOT_TAKEN }
    }

    private suspend fun publishMicrophone(room: Room) {
        check(room.localParticipant.setMicrophoneEnabled(true)) { NOT_TAKEN }
    }

    override suspend fun disconnectSfu() = mediaMutex.withLock {
        disconnectSfuLocked()
    }

    private fun disconnectSfuLocked() {
        sfuRoomConnected = false
        sfuOnDisconnected = null
        sfuEventsJob?.cancel()
        sfuEventsJob = null
        val kp = sfuKeyProvider
        sfuKeyProvider = null
        val fo = sfuFanout
        sfuFanout = null
        if (kp != null) {
            fo?.detach(kp)
        }
        val r = sfuRoom
        sfuRoom = null
        reportSfuParticipants(null)
        receiveTracks.allGone { it.startsWith("sfu:") }
        runCatching { r?.disconnect() }
        runCatching { r?.release() }
        kp?.dispose()
        // Reconcile P2P track states now that LiveKit has disconnected and released the camera sensor,
        // unless P2P is still staged awaiting activateStagedP2P() + reapplyCurrentMediaState().
        if (!p2pStaged) {
            p2pAudioTrack?.setEnabled(p2pAudioEnabled && !stopped.get())
            if (!stopped.get() && p2pLinks.isNotEmpty() && p2pVideoEnabled && hasPermission(Manifest.permission.CAMERA)) {
                val factory = peerFactory
                val restarted = runCatching {
                    if (p2pVideoTrack == null && factory != null) {
                        startP2PCameraLocked(factory)
                        p2pVideoTrack?.let { attachP2PTrackToMissingLinksLocked(it) }
                    } else if (p2pCapturer == null && p2pVideoSource != null) {
                        restartP2PCameraCapturerLocked()
                    }
                }.isSuccess
                if (restarted && p2pCapturer != null) {
                    p2pVideoTrack?.setEnabled(true)
                } else {
                    p2pVideoEnabled = false
                    p2pVideoTrack?.setEnabled(false)
                }
            } else {
                p2pVideoTrack?.setEnabled(false)
                releaseP2PCameraCapturerLocked()
            }
        }
        _renderState.update {
            if (stopped.get()) {
                it.copy(
                    localVideoTrack = null,
                    remoteVideoTracks = emptyMap(),
                    remoteScreenTracks = emptyMap(),
                )
            } else {
                it.copy(
                    localVideoTrack = p2pVideoTrack.takeIf { p2pVideoEnabled },
                    remoteVideoTracks = collectP2PRemoteTracks(),
                    remoteScreenTracks = collectP2PRemoteScreenTracks(),
                )
            }
        }
    }

    private fun syncSfuRenderTracks(room: Room) {
        if (stopped.get()) {
            _renderState.update {
                it.copy(
                    localVideoTrack = null,
                    remoteVideoTracks = emptyMap(),
                    remoteScreenTracks = emptyMap(),
                )
            }
            return
        }
        val localCam = room.localParticipant.videoTrackPublications
            .firstOrNull { (pub, _) -> pub.source == Track.Source.CAMERA && !pub.muted }
            ?.second as? LocalVideoTrack
        val remoteCam = LinkedHashMap<String, VideoTrack>()
        val remoteScreen = LinkedHashMap<String, VideoTrack>()
        for ((_, participant) in room.remoteParticipants) {
            val pid = participant.identity?.value ?: continue
            for ((pub, track) in participant.videoTrackPublications) {
                if (pub.muted) continue
                val rvt = track as? RemoteVideoTrack ?: continue
                if (pub.source == Track.Source.SCREEN_SHARE) {
                    remoteScreen[pid] = rvt.rtcTrack
                } else {
                    remoteCam[pid] = rvt.rtcTrack
                }
            }
        }
        _renderState.update {
            it.copy(
                localVideoTrack = localCam?.rtcTrack,
                remoteVideoTracks = remoteCam,
                remoteScreenTracks = remoteScreen,
            )
        }
    }

    // =========================================================================
    // P2P WebRTC with FrameCryptor
    // =========================================================================

    override suspend fun reconcileP2P(
        myPeerId: String,
        roomId: String,
        callId: String,
        peers: List<CallPeer>,
        framedPeerIds: Set<String>,
        unencryptedPeerIds: Set<String>,
        forceOfferPeerIds: Set<String>,
        iceServers: List<CallIceServer>,
        keyFanout: KeyFanout?,
        audioEnabled: Boolean,
        videoEnabled: Boolean,
        staged: Boolean,
        sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
        onIceFailed: () -> Unit,
    ) = mediaMutex.withLock {
        drainRevokedLinksLocked()
        if (stopped.get()) return@withLock
        p2pSelfPeerId = myPeerId
        p2pSendSignal = sendSignal
        p2pIceServers = iceServers
        p2pOnIceFailed = onIceFailed
        p2pStaged = staged
        val effectiveAudio = if (staged) false else audioEnabled
        val effectiveVideo = if (staged) false else videoEnabled
        // When activating P2P video directly (not staged while SFU owns the camera),
        // release any LiveKit SFU camera before opening the P2P Camera2 capturer.
        if (effectiveVideo) {
            sfuRoom?.let { activeSfu ->
                runCatching { activeSfu.localParticipant.setCameraEnabled(false) }
            }
        }
        if (stopped.get()) return@withLock
        ensurePeerFactoryLocked(myPeerId, keyFanout)
        ensureP2PLocalMediaLocked(effectiveAudio, effectiveVideo)
        if (stopped.get()) return@withLock
        p2pAudioEnabled = effectiveAudio
        p2pVideoEnabled = effectiveVideo

        val desired = framedPeerIds + unencryptedPeerIds
        for (existingPeer in p2pLinks.keys.toList()) {
            if (existingPeer !in desired) {
                closeP2PLinkLocked(existingPeer)
            }
        }

        val toOffer = ArrayList<P2PLink>()
        for (peer in peers) {
            val pid = peer.peerKey
            if (pid == myPeerId) continue
            val wantFramed = pid in framedPeerIds
            if (!wantFramed && pid !in unencryptedPeerIds) continue
            val prevLink = p2pLinks[pid]
            val link = ensureP2PLinkLocked(pid, wantFramed, iceServers, sendSignal, onIceFailed)
            val createdOrReplaced = link !== prevLink
            if ((createdOrReplaced && myPeerId < pid) || pid in forceOfferPeerIds) {
                toOffer += link
            }
        }
        for (link in toOffer) {
            scope.launch {
                renegotiateP2PLink(link, resendUnanswered = false, sendSignal = sendSignal)
            }
        }
        // Links made while there was no room for video get it now.
        if (p2pVideoEnabled) p2pVideoTrack?.let { attachP2PTrackToMissingLinksLocked(it) }
        updateP2PRenderState()
    }

    override suspend fun handleP2PSignal(
        fromPeerId: String,
        kind: CallSignalKind,
        payload: Any?,
        framed: Boolean,
        sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
    ) {
        if (stopped.get()) return
        val link = mediaMutex.withLock {
            if (stopped.get()) return
            val existing = p2pLinks[fromPeerId]
            if (existing != null && existing.framed == framed) {
                existing
            } else {
                // Create on demand for incoming offers before reconcileP2P runs using any preserved
                // ICE servers and failure callback; reconcileP2P will update or replace if needed.
                if (peerFactory == null) return
                ensureP2PLinkLocked(
                    peerId = fromPeerId,
                    framed = framed,
                    iceServers = p2pIceServers,
                    sendSignal = sendSignal,
                    onIceFailed = { p2pOnIceFailed?.invoke() },
                )
            }
        }
        link.negotiationMutex.withLock {
            try {
                when (kind) {
                    CallSignalKind.OFFER -> {
                        val obj = payload as? JSONObject ?: return@withLock
                        val sdp = obj.optString("sdp", "")
                        if (sdp.isEmpty()) return@withLock
                        if (link.pc.signalingState() != PeerConnection.SignalingState.STABLE) {
                            // Deterministic glare resolution: the polite peer (higher peerId) rolls
                            // back its local offer and accepts the incoming offer; the impolite peer
                            // (lower peerId) ignores the colliding offer so its own offer wins.
                            val polite = p2pSelfPeerId > fromPeerId
                            if (!polite) return@withLock
                            runCatching {
                                setLocalDescriptionSuspend(
                                    link.pc,
                                    SessionDescription(SessionDescription.Type.ROLLBACK, ""),
                                )
                            }
                        }
                        setRemoteDescriptionSuspend(link.pc, SessionDescription(SessionDescription.Type.OFFER, sdp))
                        // Guard every transceiver (including newly created remote ones) BEFORE creating the answer.
                        guardP2PLink(link)
                        flushP2PCandidates(link)
                        val answer = createAnswerSuspend(link.pc)
                        setLocalDescriptionSuspend(link.pc, answer)
                        sendSignal(
                            fromPeerId,
                            CallSignalKind.ANSWER,
                            JSONObject().put("type", "answer").put("sdp", answer.description),
                        )
                        tell(link, DirectLinkEvent.ANSWERED)
                    }
                    CallSignalKind.ANSWER -> {
                        if (link.pc.signalingState() == PeerConnection.SignalingState.HAVE_LOCAL_OFFER) {
                            val obj = payload as? JSONObject ?: return@withLock
                            val sdp = obj.optString("sdp", "")
                            if (sdp.isEmpty()) return@withLock
                            setRemoteDescriptionSuspend(link.pc, SessionDescription(SessionDescription.Type.ANSWER, sdp))
                            tell(link, DirectLinkEvent.ANSWERED)
                            flushP2PCandidates(link)
                        }
                    }
                    CallSignalKind.ICE -> {
                        val obj = payload as? JSONObject ?: return@withLock
                        val candStr = obj.optString("candidate", "")
                        if (candStr.isEmpty()) return@withLock
                        val sdpMid = obj.optString("sdpMid", "")
                        val mLine = obj.optInt("sdpMLineIndex", 0)
                        val cand = IceCandidate(sdpMid, mLine, candStr)
                        if (link.pc.remoteDescription != null) {
                            link.pc.addIceCandidate(cand)
                        } else {
                            link.pendingCandidates += cand
                        }
                    }
                    CallSignalKind.E2EE_KEY, CallSignalKind.LINK_FAILED, CallSignalKind.ASKING -> Unit
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: Throwable) {
                // Reject malformed peer SDP/ICE negotiation without crashing the process and
                // roll back any unstable local offer/answer state on the affected link.
                if (kind == CallSignalKind.OFFER || kind == CallSignalKind.ANSWER) {
                    if (link.pc.signalingState() != PeerConnection.SignalingState.STABLE) {
                        runCatching {
                            setLocalDescriptionSuspend(
                                link.pc,
                                SessionDescription(SessionDescription.Type.ROLLBACK, ""),
                            )
                        }
                    }
                }
            }
        }
    }

    override suspend fun resendUnansweredP2POffers(
        myPeerId: String,
        peers: List<CallPeer>,
        sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
    ) {
        val linksToResend = peers.mapNotNull { p ->
            val pid = p.peerKey
            if (pid != myPeerId && myPeerId < pid) p2pLinks[pid] else null
        }
        for (link in linksToResend) {
            renegotiateP2PLink(link, resendUnanswered = true, sendSignal = sendSignal)
        }
    }

    override suspend fun closeAllP2P() = mediaMutex.withLock {
        closeAllP2PLocked()
    }

    override fun allActiveP2PLinksGuarded(): Boolean =
        p2pLinks.values.all { it.framed && it.guarded }

    private fun ensurePeerFactoryLocked(myPeerId: String, keyFanout: KeyFanout?) {
        if (peerFactory == null) {
            if (webrtcInitialized.compareAndSet(false, true)) {
                PeerConnectionFactory.initialize(
                    PeerConnectionFactory.InitializationOptions.builder(appContext)
                        .createInitializationOptions(),
                )
            }
            peerFactory = PeerConnectionFactory.builder()
                .setVideoEncoderFactory(DefaultVideoEncoderFactory(eglBase.eglBaseContext, true, true))
                .setVideoDecoderFactory(DefaultVideoDecoderFactory(eglBase.eglBaseContext))
                .createPeerConnectionFactory()
        }
        if (keyFanout != null && p2pKeyProvider == null) {
            val kp = RawCallKeyProvider(selfPeerId = myPeerId)
            p2pKeyProvider = kp
            p2pFanout = keyFanout
            keyFanout.attach(kp)
        }
    }

    private fun ensureP2PLocalMediaLocked(audioEnabled: Boolean, videoEnabled: Boolean) {
        if (stopped.get()) return
        val factory = peerFactory ?: return
        if (audioEnabled && p2pAudioTrack == null && !hasPermission(Manifest.permission.RECORD_AUDIO)) {
            throw IllegalStateException("Microphone permission is required.")
        }
        if (p2pAudioTrack == null && hasPermission(Manifest.permission.RECORD_AUDIO)) {
            val src = factory.createAudioSource(MediaConstraints())
            val track = factory.createAudioTrack("kymessages-audio", src)
            track.setEnabled(audioEnabled && !stopped.get())
            p2pAudioSource = src
            p2pAudioTrack = track
            if (!stopped.get()) {
                attachP2PTrackToMissingLinksLocked(track)
            }
        } else {
            p2pAudioTrack?.setEnabled(audioEnabled && !stopped.get())
        }
        if (videoEnabled && !stopped.get()) {
            if (!hasPermission(Manifest.permission.CAMERA)) {
                throw IllegalStateException("Camera permission is required.")
            }
            if (p2pVideoTrack == null) {
                startP2PCameraLocked(factory)
            } else if (p2pCapturer == null && p2pVideoSource != null) {
                restartP2PCameraCapturerLocked()
            }
            p2pVideoTrack?.setEnabled(!stopped.get())
        } else {
            p2pVideoTrack?.setEnabled(false)
            releaseP2PCameraCapturerLocked()
        }
        applyAudioRoute(speakerphoneEnabled)
    }

    private fun startP2PCameraLocked(factory: PeerConnectionFactory) {
        if (stopped.get()) return
        val enumerator = Camera2Enumerator(appContext)
        val deviceName = enumerator.deviceNames.firstOrNull { name ->
            if (usingFrontCamera) enumerator.isFrontFacing(name) else enumerator.isBackFacing(name)
        } ?: enumerator.deviceNames.firstOrNull()
            ?: throw IllegalStateException("No camera device available.")
        val capturer = enumerator.createCapturer(deviceName, null)
            ?: throw IllegalStateException("Could not open camera capturer.")
        val helper = SurfaceTextureHelper.create("KyMessagesCapture", eglBase.eglBaseContext)
            ?: run {
                runCatching { capturer.dispose() }
                throw IllegalStateException("Could not create camera surface helper.")
            }
        var src: VideoSource? = null
        var track: VideoTrack? = null
        try {
            src = factory.createVideoSource(capturer.isScreencast)
            capturer.initialize(helper, appContext, src.capturerObserver)
            if (stopped.get()) {
                runCatching { capturer.dispose() }
                runCatching { helper.dispose() }
                runCatching { src.dispose() }
                return
            }
            capturer.startCapture(640, 480, 24)
            if (stopped.get()) {
                runCatching { capturer.stopCapture() }
                runCatching { capturer.dispose() }
                runCatching { helper.dispose() }
                runCatching { src.dispose() }
                return
            }
            track = factory.createVideoTrack("kymessages-video", src)
            track.setEnabled(true)
            p2pVideoSource = src
            p2pVideoTrack = track
            p2pCapturer = capturer
            p2pSurfaceHelper = helper
        } catch (t: Throwable) {
            runCatching { track?.dispose() }
            runCatching { capturer.stopCapture() }
            runCatching { capturer.dispose() }
            runCatching { helper.dispose() }
            runCatching { src?.dispose() }
            p2pCapturer = null
            p2pSurfaceHelper = null
            throw t
        }
    }

    private fun releaseP2PCameraCapturerLocked() {
        runCatching { p2pCapturer?.stopCapture() }
        runCatching { p2pCapturer?.dispose() }
        p2pCapturer = null
        runCatching { p2pSurfaceHelper?.dispose() }
        p2pSurfaceHelper = null
    }

    private fun restartP2PCameraCapturerLocked() {
        if (stopped.get() || p2pCapturer != null) return
        val src = p2pVideoSource ?: return
        val enumerator = Camera2Enumerator(appContext)
        val deviceName = enumerator.deviceNames.firstOrNull { name ->
            if (usingFrontCamera) enumerator.isFrontFacing(name) else enumerator.isBackFacing(name)
        } ?: enumerator.deviceNames.firstOrNull()
            ?: throw IllegalStateException("No camera device available.")
        val capturer = enumerator.createCapturer(deviceName, null)
            ?: throw IllegalStateException("Could not open camera capturer.")
        val helper = SurfaceTextureHelper.create("KyMessagesCapture", eglBase.eglBaseContext)
            ?: run {
                runCatching { capturer.dispose() }
                throw IllegalStateException("Could not create camera surface helper.")
            }
        try {
            capturer.initialize(helper, appContext, src.capturerObserver)
            if (stopped.get()) {
                runCatching { capturer.dispose() }
                runCatching { helper.dispose() }
                return
            }
            capturer.startCapture(640, 480, 24)
            if (stopped.get()) {
                runCatching { capturer.stopCapture() }
                runCatching { capturer.dispose() }
                runCatching { helper.dispose() }
                return
            }
            p2pCapturer = capturer
            p2pSurfaceHelper = helper
        } catch (t: Throwable) {
            runCatching { capturer.stopCapture() }
            runCatching { capturer.dispose() }
            runCatching { helper.dispose() }
            p2pCapturer = null
            p2pSurfaceHelper = null
            throw t
        }
    }

    private fun ensureP2PLinkLocked(
        peerId: String,
        framed: Boolean,
        iceServers: List<CallIceServer>,
        sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
        onIceFailed: () -> Unit,
    ): P2PLink {
        val existing = p2pLinks[peerId]
        if (existing != null && existing.framed == framed) {
            if (existing.configuredIceServers == iceServers || iceServers.isEmpty()) {
                return existing
            }
            val updatedConfig = PeerConnection.RTCConfiguration(toWebRtcIceServers(iceServers)).apply {
                sdpSemantics = PeerConnection.SdpSemantics.UNIFIED_PLAN
            }
            if (runCatching { existing.pc.setConfiguration(updatedConfig) }.getOrDefault(false)) {
                existing.configuredIceServers = iceServers
                return existing
            }
            closeP2PLinkLocked(peerId)
        } else if (existing != null) {
            closeP2PLinkLocked(peerId)
        }

        val factory = peerFactory ?: error("PeerConnectionFactory not initialized")
        val rtcIce = toWebRtcIceServers(iceServers)
        val config = PeerConnection.RTCConfiguration(rtcIce).apply {
            sdpSemantics = PeerConnection.SdpSemantics.UNIFIED_PLAN
        }

        lateinit var link: P2PLink
        val pc = factory.createPeerConnection(
            config,
            object : PeerConnection.Observer {
                override fun onIceCandidate(candidate: IceCandidate?) {
                    if (candidate == null) return
                    sendSignal(
                        peerId,
                        CallSignalKind.ICE,
                        JSONObject()
                            .put("candidate", candidate.sdp)
                            .put("sdpMid", candidate.sdpMid)
                            .put("sdpMLineIndex", candidate.sdpMLineIndex),
                    )
                }

                override fun onIceConnectionChange(newState: PeerConnection.IceConnectionState?) {
                    link.iceStatus.value = mapIceState(newState)
                    when (newState) {
                        PeerConnection.IceConnectionState.CONNECTED,
                        PeerConnection.IceConnectionState.COMPLETED,
                        -> {
                            link.disconnectTimer?.cancel()
                            link.disconnectTimer = null
                            tell(link, DirectLinkEvent.CONNECTED)
                        }
                        PeerConnection.IceConnectionState.FAILED -> tell(link, DirectLinkEvent.FAILED)
                        PeerConnection.IceConnectionState.DISCONNECTED -> {
                            if (link.disconnectTimer == null) {
                                link.disconnectTimer = scope.launch {
                                    delay(8_000L)
                                    if (p2pLinks[peerId] === link &&
                                        link.pc.iceConnectionState() == PeerConnection.IceConnectionState.DISCONNECTED
                                    ) {
                                        (p2pOnIceFailed ?: onIceFailed).invoke()
                                    }
                                }
                            }
                        }
                        else -> Unit
                    }
                }

                override fun onTrack(transceiver: RtpTransceiver?) {
                    val track = transceiver?.receiver?.track() ?: return
                    if (link.framed) {
                        runCatching { guardP2PLink(link) }.onFailure { return }
                    }
                    when (track) {
                        is AudioTrack -> {
                            val tid = track.id()
                            link.remoteAudioTracks.removeAll {
                                it.id() == tid || runCatching { it.state() == MediaStreamTrack.State.ENDED }.getOrDefault(false)
                            }
                            link.remoteAudioTracks.add(track)
                            // Keep candidate P2P audio muted while SFU is still the active transport.
                            runCatching { track.setEnabled(!p2pStaged && !stopped.get()) }
                        }
                        is VideoTrack -> {
                            val tid = track.id()
                            link.remoteVideoTracks.removeAll {
                                it.id() == tid || runCatching { it.state() == MediaStreamTrack.State.ENDED }.getOrDefault(false)
                            }
                            link.remoteVideoTracks.add(track)
                            updateP2PRenderState()
                        }
                    }
                }

                override fun onSignalingChange(s: PeerConnection.SignalingState?) = Unit
                override fun onIceConnectionReceivingChange(b: Boolean) = Unit
                override fun onIceGatheringChange(s: PeerConnection.IceGatheringState?) = Unit
                override fun onIceCandidatesRemoved(c: Array<out IceCandidate>?) = Unit
                override fun onAddStream(s: MediaStream?) = Unit
                override fun onRemoveStream(s: MediaStream?) = Unit
                override fun onDataChannel(dc: DataChannel?) = Unit
                override fun onRenegotiationNeeded() = Unit
                override fun onAddTrack(r: RtpReceiver?, streams: Array<out MediaStream>?) = Unit

                // A remote track that ended no longer counts towards a stall (§5.7).
                override fun onRemoveTrack(receiver: RtpReceiver?) {
                    if (receiver != null) runCatching { receiveTracks.gone(peerId, p2pTrackId(receiver)) }
                }
            },
        ) ?: error("Could not create PeerConnection for $peerId")

        link = P2PLink(peerId = peerId, id = nextLinkId.incrementAndGet(), pc = pc, framed = framed, configuredIceServers = iceServers)
        p2pLinks[peerId] = link
        tell(link, DirectLinkEvent.OPENED)

        p2pAudioTrack?.let { pc.addTrack(it, listOf("kymessages-stream")) }
        p2pVideoTrack?.takeIf { p2pVideoEnabled && mayAddVideo() }?.let { pc.addTrack(it, listOf("kymessages-stream")) }
        if (framed) {
            runCatching { guardP2PLink(link) }
        }
        return link
    }

    /**
     * Attaches `FrameCryptor` to every sender and receiver on a member P2P link and enforces VP8-only
     * video codec preferences (spec §7). Throws if any transceiver cannot be guarded so unencrypted
     * negotiation never proceeds.
     */
    private fun guardP2PLink(link: P2PLink) {
        if (!link.framed) return
        val factory = peerFactory ?: error("PeerConnectionFactory missing for FrameCryptor")
        val kp = p2pKeyProvider ?: error("RawCallKeyProvider missing for FrameCryptor")
        val vp8Codecs = factory.getRtpReceiverCapabilities(MediaStreamTrack.MediaType.MEDIA_TYPE_VIDEO)
            ?.codecs
            ?.filter { codec ->
                codec.mimeType.equals("video/VP8", ignoreCase = true) ||
                    codec.mimeType.equals("video/rtx", ignoreCase = true) ||
                    codec.mimeType.equals("video/red", ignoreCase = true) ||
                    codec.mimeType.equals("video/ulpfec", ignoreCase = true)
            }
            .orEmpty()
        val hasVp8 = vp8Codecs.any { it.mimeType.equals("video/VP8", ignoreCase = true) }

        synchronized(link.cryptorLock) {
            if (link.disposed) return
            link.guarded = false
            for (t in link.pc.transceivers) {
                if (t.isStopped) continue
                val sender = t.sender
                val receiver = t.receiver
                val senderKey = sender.id().ifBlank { "sender-${System.identityHashCode(sender)}" }
                if (t.mediaType == MediaStreamTrack.MediaType.MEDIA_TYPE_VIDEO && hasVp8 && senderKey !in link.senderCryptors) {
                    t.setCodecPreferences(vp8Codecs)
                }
                if (senderKey !in link.senderCryptors) {
                    val fc = FrameCryptorFactory.createFrameCryptorForRtpSender(
                        factory,
                        sender,
                        p2pSelfPeerId,
                        FrameCryptorAlgorithm.AES_GCM,
                        kp.rtcKeyProvider,
                    ) ?: error("Failed to create sender FrameCryptor")
                    // Same-slot rotation: set once, never moved.
                    fc.setKeyIndex(RawCallKeyProvider.SEND_SLOT)
                    fc.setEnabled(true)
                    link.senderCryptors[senderKey] = fc
                }
                val receiverKey = receiver.id().ifBlank { "receiver-${System.identityHashCode(receiver)}" }
                val trackId = p2pTrackId(receiver)
                if (receiverKey !in link.receiverCryptors) {
                    val fc = FrameCryptorFactory.createFrameCryptorForRtpReceiver(
                        factory,
                        receiver,
                        link.peerId,
                        FrameCryptorAlgorithm.AES_GCM,
                        kp.rtcKeyProvider,
                    ) ?: error("Failed to create receiver FrameCryptor")
                    val peer = link.peerId
                    fc.setObserver { _, state ->
                        // Rotation v2 §1.2: frames that do not open drive stall recovery.
                        val failing = when (state) {
                            FrameCryptor.FrameCryptionState.DECRYPTIONFAILED,
                            FrameCryptor.FrameCryptionState.MISSINGKEY,
                            -> true
                            FrameCryptor.FrameCryptionState.OK -> false
                            else -> null
                        }
                        if (failing != null) receiveTracks.state(peer, trackId, failing)
                    }
                    fc.setEnabled(true)
                    link.receiverCryptors[receiverKey] = fc
                }
            }
            link.guarded = true
        }
    }

    private suspend fun renegotiateP2PLink(
        link: P2PLink,
        resendUnanswered: Boolean,
        sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
    ) {
        if (stopped.get()) return
        link.negotiationMutex.withLock {
            if (stopped.get() || p2pLinks[link.peerId] !== link) return@withLock
            if (resendUnanswered &&
                shouldSkipResendOffer(link.pc.signalingState(), link.pc.remoteDescription != null)
            ) {
                return@withLock
            }
            try {
                guardP2PLink(link)
                val desc = if (resendUnanswered && link.pc.localDescription?.type == SessionDescription.Type.OFFER) {
                    link.pc.localDescription
                } else {
                    val offer = createOfferSuspend(link.pc)
                    setLocalDescriptionSuspend(link.pc, offer)
                    offer
                }
                if (desc != null) {
                    sendSignal(
                        link.peerId,
                        CallSignalKind.OFFER,
                        JSONObject().put("type", "offer").put("sdp", desc.description),
                    )
                }
            } catch (_: Throwable) {
                // A subsequent media update or ready notification will retry negotiation.
            }
        }
    }

    private fun flushP2PCandidates(link: P2PLink) {
        val pending = link.pendingCandidates.toList()
        link.pendingCandidates.clear()
        for (c in pending) {
            runCatching { link.pc.addIceCandidate(c) }
        }
    }

    private fun disposeP2PLinkLocked(link: P2PLink) {
        link.disconnectTimer?.cancel()
        link.disconnectTimer = null
        link.iceStatus.value = P2PIceStatus.FAILED
        synchronized(link.cryptorLock) {
            link.disposed = true
            for (fc in link.senderCryptors.values) runCatching { fc.dispose() }
            for (fc in link.receiverCryptors.values) {
                runCatching { fc.setObserver(null) }
                runCatching { fc.dispose() }
            }
            // A closed link's tracks no longer count towards a stall.
            receiveTracks.peerGone(link.peerId) { it.startsWith("p2p:") }
            link.senderCryptors.clear()
            link.receiverCryptors.clear()
        }
        runCatching { link.pc.close() }
        runCatching { link.pc.dispose() }
    }

    private fun closeP2PLinkLocked(peerId: String) {
        val link = p2pLinks.remove(peerId) ?: return
        tell(link, DirectLinkEvent.CLOSED)
        disposeP2PLinkLocked(link)
    }

    private fun drainRevokedLinksLocked() {
        val toDispose = ArrayList<P2PLink>()
        while (revokedLinks.isNotEmpty()) {
            val link = runCatching { revokedLinks.removeAt(0) }.getOrNull() ?: break
            toDispose += link
        }
        for (link in toDispose) {
            disposeP2PLinkLocked(link)
        }
    }

    private fun closeAllP2PLocked() {
        drainRevokedLinksLocked()
        for (pid in p2pLinks.keys.toList()) {
            closeP2PLinkLocked(pid)
        }
        val kp = p2pKeyProvider
        p2pKeyProvider = null
        val fo = p2pFanout
        p2pFanout = null
        if (kp != null) {
            fo?.detach(kp)
            kp.dispose()
        }
        runCatching { p2pCapturer?.stopCapture() }
        runCatching { p2pCapturer?.dispose() }
        p2pCapturer = null
        runCatching { p2pSurfaceHelper?.dispose() }
        p2pSurfaceHelper = null
        runCatching { p2pVideoTrack?.dispose() }
        p2pVideoTrack = null
        runCatching { p2pVideoSource?.dispose() }
        p2pVideoSource = null
        runCatching { p2pAudioTrack?.dispose() }
        p2pAudioTrack = null
        runCatching { p2pAudioSource?.dispose() }
        p2pAudioSource = null
        runCatching { peerFactory?.dispose() }
        peerFactory = null
        p2pIceServers = emptyList()
        p2pOnIceFailed = null
        p2pSendSignal = null
        p2pStaged = false
        updateP2PRenderState()
    }

    override suspend fun activateStagedP2P() = mediaMutex.withLock {
        if (stopped.get()) return@withLock
        p2pStaged = false
        for (link in p2pLinks.values) {
            for (audioTrack in link.remoteAudioTracks) {
                runCatching { audioTrack.setEnabled(true) }
            }
        }
        updateP2PRenderState()
    }

    private fun isLikelyScreenTrack(track: VideoTrack): Boolean {
        val id = track.id().lowercase()
        return id.contains("screen") || id.contains("display")
    }

    private fun splitP2PRemoteVideo(link: P2PLink): Pair<VideoTrack?, VideoTrack?> {
        val live = link.remoteVideoTracks.filter {
            runCatching { it.state() != MediaStreamTrack.State.ENDED }.getOrDefault(true)
        }
        if (live.isEmpty()) return null to null
        val explicitScreen = live.lastOrNull { isLikelyScreenTrack(it) }
        if (explicitScreen != null) {
            val cam = live.firstOrNull { it !== explicitScreen }
            return cam to explicitScreen
        }
        // When a P2P peer publishes two concurrent video tracks (camera + screen share added on
        // renegotiation), keep the first track as camera and expose the second as screen share.
        return if (live.size >= 2) live.first() to live.last() else live.first() to null
    }

    private fun collectP2PRemoteTracks(): Map<String, VideoTrack> {
        val out = LinkedHashMap<String, VideoTrack>()
        for ((pid, link) in p2pLinks) {
            splitP2PRemoteVideo(link).first?.let { out[pid] = it }
        }
        return out
    }

    private fun collectP2PRemoteScreenTracks(): Map<String, VideoTrack> {
        val out = LinkedHashMap<String, VideoTrack>()
        for ((pid, link) in p2pLinks) {
            splitP2PRemoteVideo(link).second?.let { out[pid] = it }
        }
        return out
    }

    private fun updateP2PRenderState() {
        if (stopped.get()) {
            _renderState.update {
                it.copy(
                    localVideoTrack = null,
                    remoteVideoTracks = emptyMap(),
                    remoteScreenTracks = emptyMap(),
                )
            }
            return
        }
        if (sfuRoom != null && sfuRoomConnected) return
        _renderState.update {
            it.copy(
                localVideoTrack = p2pVideoTrack.takeIf { p2pVideoEnabled },
                remoteVideoTracks = collectP2PRemoteTracks(),
                remoteScreenTracks = collectP2PRemoteScreenTracks(),
            )
        }
    }

    override fun stopCaptureImmediately() {
        // Latch terminal stopped state FIRST so any concurrent connect/reconcile/toggle refuses
        // to create, enable, or publish tracks; then immediately revoke send keys and stop capture.
        stopped.set(true)
        sfuRoomConnected = false
        runCatching { sfuEventsJob?.cancel() }
        runCatching { sfuKeyProvider?.suspendSend() }
        runCatching { p2pKeyProvider?.suspendSend() }
        runCatching { p2pAudioTrack?.setEnabled(false) }
        runCatching { p2pVideoTrack?.setEnabled(false) }
        runCatching { p2pCapturer?.stopCapture() }
        for (link in p2pLinks.values) {
            link.disconnectTimer?.cancel()
            link.disconnectTimer = null
            link.iceStatus.value = P2PIceStatus.FAILED
            runCatching { link.pc.close() }
        }
        pendingSfuRoom?.let { r ->
            runCatching { r.disconnect() }
        }
        sfuRoom?.let { r ->
            r.localParticipant.let { lp ->
                for ((_, track) in lp.audioTrackPublications) {
                    runCatching { (track as? LocalAudioTrack)?.rtcTrack?.setEnabled(false) }
                }
                for ((_, track) in lp.videoTrackPublications) {
                    runCatching { (track as? LocalVideoTrack)?.rtcTrack?.setEnabled(false) }
                }
            }
            runCatching { r.disconnect() }
        }
        _renderState.update {
            it.copy(
                localVideoTrack = null,
                remoteVideoTracks = emptyMap(),
                remoteScreenTracks = emptyMap(),
            )
        }
    }

    override fun revokeP2PPeersImmediately(peerIds: Set<String>) {
        if (peerIds.isEmpty()) return
        var changed = false
        for (pid in peerIds) {
            val link = p2pLinks.remove(pid) ?: continue
            tell(link, DirectLinkEvent.CLOSED)
            changed = true
            link.disconnectTimer?.cancel()
            link.disconnectTimer = null
            link.iceStatus.value = P2PIceStatus.FAILED
            runCatching { link.pc.close() }
            revokedLinks += link
        }
        if (changed) {
            updateP2PRenderState()
        }
    }

    override fun areP2PPeersConnected(peerIds: Set<String>): Boolean {
        if (peerIds.isEmpty()) return true
        if (stopped.get()) return false
        return peerIds.all { pid ->
            val link = p2pLinks[pid] ?: return false
            if (link.disposed) return false
            val live = mapIceState(runCatching { link.pc.iceConnectionState() }.getOrNull())
            link.iceStatus.value = live
            live == P2PIceStatus.CONNECTED
        }
    }

    override suspend fun awaitP2PConnected(peerIds: Set<String>, timeoutMs: Long): Boolean {
        if (peerIds.isEmpty()) return true
        val tracked = mediaMutex.withLock {
            if (stopped.get()) return false
            peerIds.map { pid ->
                val link = p2pLinks[pid] ?: return false
                if (link.disposed) return false
                link.iceStatus.value = mapIceState(runCatching { link.pc.iceConnectionState() }.getOrNull())
                pid to link
            }
        }
        val flows = tracked.map { (_, link) -> link.iceStatus }
        val outcome = withTimeoutOrNull(timeoutMs) {
            combine(flows) { states ->
                when {
                    states.any { it == P2PIceStatus.FAILED } -> false
                    states.all { it == P2PIceStatus.CONNECTED } -> true
                    else -> null
                }
            }.first { it != null }
        }
        if (outcome != true) return false
        // Revalidate under mediaMutex that every required link is still the live entry and connected.
        return mediaMutex.withLock {
            if (stopped.get()) return@withLock false
            tracked.all { (pid, link) ->
                p2pLinks[pid] === link &&
                    !link.disposed &&
                    mapIceState(runCatching { link.pc.iceConnectionState() }.getOrNull()) == P2PIceStatus.CONNECTED
            }
        }
    }

    // =========================================================================
    // Local controls (audio, video, camera switch, speaker)
    // =========================================================================

    override suspend fun setLocalAudioEnabled(enabled: Boolean, mediaVersion: Long) {
        mediaMutex.withLock {
            if (stopped.get()) return@withLock
            if (mediaVersion > 0L && mediaVersion < sfuAudioVersion) return@withLock
            if (enabled && !hasPermission(Manifest.permission.RECORD_AUDIO)) {
                throw IllegalStateException("Microphone permission is required.")
            }
            val room = sfuRoom.takeIf { sfuRoomConnected }
            if (room != null) {
                if (enabled) {
                    // Propagate enable/publish failures so toggleAudio() does not advertise an
                    // unmuted microphone when LiveKit failed to publish audio.
                    publishMicrophone(room)
                } else {
                    runCatching { room.localParticipant.setMicrophoneEnabled(false) }
                }
            } else if (enabled) {
                if (p2pAudioTrack == null) {
                    peerFactory?.let { factory ->
                        val src = factory.createAudioSource(MediaConstraints())
                        val track = factory.createAudioTrack("kymessages-audio", src)
                        p2pAudioSource = src
                        p2pAudioTrack = track
                    }
                }
                if (!stopped.get()) {
                    p2pAudioTrack?.let { track ->
                        track.setEnabled(true)
                        attachP2PTrackToMissingLinksLocked(track)
                    }
                }
            }
            sfuAudioDesired = enabled
            if (mediaVersion >= sfuAudioVersion) {
                sfuAudioVersion = mediaVersion
            }
            if (!p2pStaged) {
                p2pAudioEnabled = enabled
            }
            // Keep candidate P2P audio muted while SFU is still the active transport; otherwise
            // update any existing P2P audio track immediately (e.g. during P2P->SFU connect).
            p2pAudioTrack?.setEnabled(enabled && !p2pStaged)
        }
    }

    private fun attachP2PTrackToMissingLinksLocked(track: MediaStreamTrack) {
        if (stopped.get()) return
        val sendSig = p2pSendSignal
        for (link in p2pLinks.values) {
            if (track is VideoTrack && !mayAddVideo()) return // somebody joined meanwhile
            val hasSender = link.pc.senders.any { it.track()?.id() == track.id() }
            if (!hasSender) {
                link.pc.addTrack(track, listOf("kymessages-stream"))
                if (link.framed) runCatching { guardP2PLink(link) }
                if (sendSig != null) {
                    scope.launch { renegotiateP2PLink(link, resendUnanswered = false, sendSignal = sendSig) }
                }
            }
        }
    }

    override suspend fun setLocalVideoEnabled(enabled: Boolean, mediaVersion: Long) = mediaMutex.withLock {
        if (stopped.get()) return@withLock
        if (mediaVersion > 0L && mediaVersion < sfuVideoVersion) return@withLock
        if (enabled && !hasPermission(Manifest.permission.CAMERA)) {
            throw IllegalStateException("Camera permission is required.")
        }
        val room = sfuRoom.takeIf { sfuRoomConnected }
        if (room != null) {
            if (enabled) {
                var releasedP2PCamera = false
                if (p2pCapturer != null) {
                    releaseP2PCameraCapturerLocked()
                    releasedP2PCamera = true
                }
                try {
                    // Propagate enable/publish failures so toggleVideo() does not advertise an active
                    // camera when LiveKit failed to publish video.
                    publishCamera(room)
                } catch (t: Throwable) {
                    if (releasedP2PCamera && !stopped.get() && !p2pStaged && p2pVideoEnabled && p2pVideoSource != null && hasPermission(Manifest.permission.CAMERA)) {
                        runCatching { restartP2PCameraCapturerLocked() }
                    }
                    throw t
                }
            } else {
                runCatching { room.localParticipant.setCameraEnabled(false) }
            }
            sfuVideoDesired = enabled
            if (mediaVersion >= sfuVideoVersion) {
                sfuVideoVersion = mediaVersion
            }
            if (!p2pStaged) {
                p2pVideoEnabled = enabled
            }
            syncSfuRenderTracks(room)
            // When disabling video during an SFU↔P2P handoff, also disable the P2P track and
            // stop any P2P camera capturer immediately so P2P cannot leak frames after handoff.
            if (!enabled) {
                p2pVideoTrack?.setEnabled(false)
                releaseP2PCameraCapturerLocked()
            }
        } else {
            val factory = peerFactory
            if (enabled) {
                if (p2pVideoTrack == null && factory != null) {
                    startP2PCameraLocked(factory)
                } else if (p2pCapturer == null && p2pVideoSource != null) {
                    restartP2PCameraCapturerLocked()
                }
                if (factory != null && (p2pVideoTrack == null || p2pCapturer == null)) {
                    throw IllegalStateException("Could not start camera capture.")
                }
                // Opening the camera takes a while: somebody may have joined meanwhile. The caller
                // asks the same question right after this and says why the camera stays off.
                if (!mayAddVideo()) {
                    p2pVideoTrack?.setEnabled(false)
                    releaseP2PCameraCapturerLocked()
                    return@withLock
                }
                sfuVideoDesired = true
                if (mediaVersion >= sfuVideoVersion) {
                    sfuVideoVersion = mediaVersion
                }
                p2pVideoEnabled = true
                if (!stopped.get()) {
                    p2pVideoTrack?.let { track ->
                        track.setEnabled(true)
                        attachP2PTrackToMissingLinksLocked(track)
                    }
                }
            } else {
                sfuVideoDesired = false
                if (mediaVersion >= sfuVideoVersion) {
                    sfuVideoVersion = mediaVersion
                }
                p2pVideoEnabled = false
                p2pVideoTrack?.setEnabled(false)
                releaseP2PCameraCapturerLocked()
            }
            updateP2PRenderState()
        }
    }

    override suspend fun switchCamera() = mediaMutex.withLock {
        if (stopped.get()) return@withLock
        usingFrontCamera = !usingFrontCamera
        val room = sfuRoom.takeIf { sfuRoomConnected }
        if (room != null) {
            val cam = room.localParticipant.videoTrackPublications
                .firstOrNull { (pub, _) -> pub.source == Track.Source.CAMERA }
                ?.second as? LocalVideoTrack
            runCatching { cam?.switchCamera() }
        } else {
            runCatching { p2pCapturer?.switchCamera(null) }
        }
        _renderState.update { it.copy(usingFrontCamera = usingFrontCamera) }
    }

    override fun setSpeakerphoneEnabled(enabled: Boolean) {
        if (stopped.get()) return
        speakerphoneEnabled = enabled
        applyAudioRoute(enabled)
        _renderState.update { it.copy(speakerphoneEnabled = enabled) }
    }

    private fun applyAudioRoute(speaker: Boolean) {
        val am = audioManager ?: return
        runCatching {
            val devices = am.availableCommunicationDevices
            val target = if (speaker) {
                devices.firstOrNull { it.type == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER }
            } else {
                devices.firstOrNull {
                    it.type == AudioDeviceInfo.TYPE_BLUETOOTH_SCO ||
                        it.type == AudioDeviceInfo.TYPE_BLE_HEADSET ||
                        it.type == AudioDeviceInfo.TYPE_WIRED_HEADSET ||
                        it.type == AudioDeviceInfo.TYPE_USB_HEADSET
                } ?: devices.firstOrNull { it.type == AudioDeviceInfo.TYPE_BUILTIN_EARPIECE }
            }
            if (target != null) {
                am.setCommunicationDevice(target)
            } else if (!speaker) {
                am.clearCommunicationDevice()
            }
        }
    }

    override suspend fun close() {
        stopped.set(true)
        mediaMutex.withLock {
            disconnectSfuLocked()
            closeAllP2PLocked()
            restoreAudioSession()
            runCatching { eglBase.release() }
            scope.cancel()
        }
    }

    private fun hasPermission(permission: String): Boolean =
        ContextCompat.checkSelfPermission(appContext, permission) == PackageManager.PERMISSION_GRANTED

    private fun toWebRtcIceServers(servers: List<CallIceServer>): List<PeerConnection.IceServer> =
        servers.mapNotNull { srv ->
            if (srv.urls.isEmpty()) return@mapNotNull null
            val b = PeerConnection.IceServer.builder(srv.urls)
            if (!srv.username.isNullOrBlank()) b.setUsername(srv.username)
            if (!srv.credential.isNullOrBlank()) b.setPassword(srv.credential)
            b.createIceServer()
        }

    private suspend fun createOfferSuspend(pc: PeerConnection): SessionDescription =
        suspendCancellableCoroutine { cont ->
            pc.createOffer(
                object : SimpleSdpObserver() {
                    override fun onCreateSuccess(desc: SessionDescription?) {
                        if (desc != null && cont.isActive) cont.resume(desc)
                        else if (cont.isActive) cont.resumeWithException(IllegalStateException("Empty SDP offer"))
                    }

                    override fun onCreateFailure(err: String?) {
                        if (cont.isActive) cont.resumeWithException(IllegalStateException(err ?: "createOffer failed"))
                    }
                },
                MediaConstraints().apply {
                    mandatory.add(MediaConstraints.KeyValuePair("OfferToReceiveAudio", "true"))
                    mandatory.add(MediaConstraints.KeyValuePair("OfferToReceiveVideo", "true"))
                },
            )
        }

    private suspend fun createAnswerSuspend(pc: PeerConnection): SessionDescription =
        suspendCancellableCoroutine { cont ->
            pc.createAnswer(
                object : SimpleSdpObserver() {
                    override fun onCreateSuccess(desc: SessionDescription?) {
                        if (desc != null && cont.isActive) cont.resume(desc)
                        else if (cont.isActive) cont.resumeWithException(IllegalStateException("Empty SDP answer"))
                    }

                    override fun onCreateFailure(err: String?) {
                        if (cont.isActive) cont.resumeWithException(IllegalStateException(err ?: "createAnswer failed"))
                    }
                },
                MediaConstraints(),
            )
        }

    private suspend fun setLocalDescriptionSuspend(pc: PeerConnection, desc: SessionDescription) =
        suspendCancellableCoroutine<Unit> { cont ->
            pc.setLocalDescription(
                object : SimpleSdpObserver() {
                    override fun onSetSuccess() {
                        if (cont.isActive) cont.resume(Unit)
                    }

                    override fun onSetFailure(err: String?) {
                        if (cont.isActive) cont.resumeWithException(IllegalStateException(err ?: "setLocalDescription failed"))
                    }
                },
                desc,
            )
        }

    private suspend fun setRemoteDescriptionSuspend(pc: PeerConnection, desc: SessionDescription) =
        suspendCancellableCoroutine<Unit> { cont ->
            pc.setRemoteDescription(
                object : SimpleSdpObserver() {
                    override fun onSetSuccess() {
                        if (cont.isActive) cont.resume(Unit)
                    }

                    override fun onSetFailure(err: String?) {
                        if (cont.isActive) cont.resumeWithException(IllegalStateException(err ?: "setRemoteDescription failed"))
                    }
                },
                desc,
            )
        }

    private open class SimpleSdpObserver : SdpObserver {
        override fun onCreateSuccess(desc: SessionDescription?) = Unit
        override fun onSetSuccess() = Unit
        override fun onCreateFailure(err: String?) = Unit
        override fun onSetFailure(err: String?) = Unit
    }

    companion object {
        private val webrtcInitialized = AtomicBoolean(false)

        /**
         * Returns true when an unanswered-offer retransmit should be skipped: only when there is no
         * outstanding local offer (`signalingState != HAVE_LOCAL_OFFER`) and a remote description is
         * already negotiated. An outstanding mid-call renegotiation offer (e.g., enabling video
         * after an audio-only call) has `HAVE_LOCAL_OFFER` alongside the previous remote description
         * and MUST be resent.
         */
        private const val NOT_TAKEN = "the call server did not take it"

        internal fun shouldSkipResendOffer(
            signalingState: PeerConnection.SignalingState,
            hasRemoteDescription: Boolean,
        ): Boolean = signalingState != PeerConnection.SignalingState.HAVE_LOCAL_OFFER && hasRemoteDescription
    }
}

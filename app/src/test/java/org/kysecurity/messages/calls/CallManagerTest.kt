package org.kysecurity.messages.calls

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.calls.CallApiException
import org.kysecurity.messages.core.calls.CallCrypto
import org.kysecurity.messages.core.calls.CallIceServer
import org.kysecurity.messages.core.calls.CallJoinResponse
import org.kysecurity.messages.core.calls.CallMediaBackend
import org.kysecurity.messages.core.calls.CallMode
import org.kysecurity.messages.core.calls.CallPeer
import org.kysecurity.messages.core.calls.CallServerClient
import org.kysecurity.messages.core.calls.CallSignal
import org.kysecurity.messages.core.calls.CallSignalKind
import org.kysecurity.messages.core.calls.CallSignalTransport
import org.kysecurity.messages.core.calls.CallState
import org.kysecurity.messages.core.calls.CallStateResponse
import org.kysecurity.messages.core.calls.CallWireEvent
import org.kysecurity.messages.core.calls.DirectCallTexts
import org.kysecurity.messages.core.calls.DirectLinkEvent
import org.kysecurity.messages.core.calls.KeyFanout
import org.kysecurity.messages.core.crypto.CallKey
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class CallManagerTest {

    private fun testAccount() = StoredAccount(
        origin = "https://chat.example",
        pin = null,
        authMode = AuthMode.SESSION,
        userId = "alice",
        username = "alice",
        displayName = "Alice",
        role = "member",
        orgId = "org1",
        sessionToken = "tok",
        deviceName = "phone",
    )

    private class FakeCallCrypto : CallCrypto {
        override val deviceId: String = "DEV_ALICE_01"
        override fun seal(userId: String, deviceId: String, key: CallKey): String = "sealed"
        override fun open(fromUserId: String, sealed: String): CallKey =
            error("not needed in CallManagerTest")
    }

    private fun alicePeer() = CallPeer(
        peerId = "alice",
        userId = "alice",
        displayName = "Alice",
        isGuest = false,
        audio = true,
        video = false,
        screenShare = false,
        protectIp = false,
        joinedAtMs = 1L,
    )

    private class NoopTransport : CallSignalTransport {
        override fun sendCallSignal(roomId: String, callId: String, toPeerId: String, kind: CallSignalKind, data: Any?): Boolean = true
        override fun sendCallMedia(roomId: String, callId: String, audio: Boolean, video: Boolean, screenShare: Boolean, protectIp: Boolean): Boolean = true
        override fun sendCallIceFailed(roomId: String, callId: String): Boolean = true
        override fun sendCallMigrated(roomId: String, callId: String, epoch: Int?): Boolean = true
        override fun close() = Unit
    }

    private class FakeBackend(
        private val blockSfu: CompletableDeferred<Unit>? = null,
        private val sfuStarted: CompletableDeferred<Unit>? = null,
    ) : CallMediaBackend {
        val audioPublishedBeforeBlock = AtomicBoolean(false)
        val stopped = AtomicBoolean(false)
        val immediateStops = AtomicInteger(0)
        val closes = AtomicInteger(0)
        val publishedAfterStop = AtomicInteger(0)
        val sfuCancelled = AtomicInteger(0)
        val receivedSignals = CopyOnWriteArrayList<Pair<String, CallSignalKind>>()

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
        ) {
            if (stopped.get()) return
            if (audioEnabled) {
                audioPublishedBeforeBlock.set(true)
            }
            sfuStarted?.complete(Unit)
            try {
                blockSfu?.await()
            } catch (ce: CancellationException) {
                sfuCancelled.incrementAndGet()
                throw ce
            }
            if (stopped.get()) {
                publishedAfterStop.incrementAndGet()
            }
        }

        override suspend fun disconnectSfu() = Unit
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
        ) = Unit

        override suspend fun handleP2PSignal(
            fromPeerId: String,
            kind: CallSignalKind,
            payload: Any?,
            framed: Boolean,
            sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
        ) {
            receivedSignals += fromPeerId to kind
        }

        override suspend fun resendUnansweredP2POffers(
            myPeerId: String,
            peers: List<CallPeer>,
            sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
        ) = Unit

        override suspend fun closeAllP2P() = Unit
        override fun allActiveP2PLinksGuarded(): Boolean = true
        override suspend fun setLocalAudioEnabled(enabled: Boolean, mediaVersion: Long) = Unit
        override suspend fun setLocalVideoEnabled(enabled: Boolean, mediaVersion: Long) = Unit
        override suspend fun switchCamera() = Unit
        override fun setSpeakerphoneEnabled(enabled: Boolean) = Unit
        override fun stopCaptureImmediately() {
            stopped.set(true)
            immediateStops.incrementAndGet()
        }

        override suspend fun close() {
            stopped.set(true)
            closes.incrementAndGet()
        }
    }

    @Test
    fun leaveDuringBlockedSfuStartupStopsCaptureImmediatelyAndNeverPublishes() = runBlocking {
        val sfuStarted = CompletableDeferred<Unit>()
        val sfuBlock = CompletableDeferred<Unit>()
        val backend = FakeBackend(blockSfu = sfuBlock, sfuStarted = sfuStarted)
        val leftRooms = CopyOnWriteArrayList<String>()

        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String): CallStateResponse =
                CallStateResponse(call = null, sfuAvailable = true, iceServers = emptyList())

            override fun joinCall(
                roomId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse = CallJoinResponse(
                callWsPath = null,
                callId = "call_blocked_start",
                roomId = roomId,
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = true,
                iceServers = emptyList(),
                livekitUrl = "wss://livekit.example",
                livekitToken = "tok",
                livekitRoom = "r1",
                peers = listOf(alicePeer()),
            )

            override fun leaveCall(roomId: String) {
                leftRooms += roomId
            }

            override fun escalateCall(roomId: String, reason: String) = null
        }

        val manager = CallManager(
            appContext = null,
            account = testAccount(),
            callApi = fakeApi,
            callCrypto = FakeCallCrypto(),
            mediaBackendFactory = { backend },
            onForegroundService = { _, _ -> },
            sharedSocketOverride = NoopTransport(),
        )
        try {
            val startJob = launch(Dispatchers.Default) {
                manager.startOrJoinCall(roomId = "room_1", video = true, protectIp = true)
            }
            // Wait until startup holds opMutex and has entered SFU connect (audio begun, camera stalled).
            sfuStarted.await()
            assertTrue("Expected startup to have entered SFU connect", backend.audioPublishedBeforeBlock.get())

            // Press Leave BEFORE releasing sfuBlock.
            manager.leaveCall()

            // Capture must already be stopped and startup cancelled BEFORE sfuBlock is released.
            assertTrue("Expected immediate capture stop before startup released", backend.immediateStops.get() >= 1)
            assertTrue("Expected blocked SFU startup to be cancelled on Leave", backend.sfuCancelled.get() >= 1)
            assertEquals("No media may publish after Leave", 0, backend.publishedAfterStop.get())
            assertNull("Active call UI state must be cleared immediately", manager.activeCall.value)
            assertTrue("Expected server leaveCall for room_1", "room_1" in leftRooms)
            assertTrue("Expected media.close() to complete", backend.closes.get() >= 1)

            sfuBlock.complete(Unit)
            startJob.join()
            assertEquals("No media may publish after startup unwinds", 0, backend.publishedAfterStop.get())
            assertNull("Pending start must not reactivate the call", manager.activeCall.value)
        } finally {
            manager.close()
        }
    }

    @Test
    fun rapidLeaveThenStartNewCallDoesNotTearDownNewCall() = runBlocking {
        val backends = CopyOnWriteArrayList<FakeBackend>()
        val leaveRoom1Started = CompletableDeferred<Unit>()
        val leaveRoom1Release = CompletableDeferred<Unit>()
        val leftRooms = CopyOnWriteArrayList<String>()

        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String): CallStateResponse =
                CallStateResponse(call = null, sfuAvailable = false, iceServers = emptyList())

            override fun joinCall(
                roomId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse = CallJoinResponse(
                callWsPath = null,
                callId = "call_$roomId",
                roomId = roomId,
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(alicePeer()),
            )

            override fun leaveCall(roomId: String) {
                leftRooms += roomId
                if (roomId == "room_1") {
                    leaveRoom1Started.complete(Unit)
                    runBlocking { leaveRoom1Release.await() }
                }
            }

            override fun escalateCall(roomId: String, reason: String) = null
        }

        val manager = CallManager(
            appContext = null,
            account = testAccount(),
            callApi = fakeApi,
            callCrypto = FakeCallCrypto(),
            mediaBackendFactory = { FakeBackend().also { backends += it } },
            onForegroundService = { _, _ -> },
            sharedSocketOverride = NoopTransport(),
        )
        try {
            manager.startOrJoinCall(roomId = "room_1", video = false)
            assertEquals("room_1", manager.activeCall.value?.roomId)
            assertEquals(1, backends.size)
            val firstBackend = backends[0]

            // Hang up room_1 (server leave HTTP call blocks).
            val leaveJob = launch(Dispatchers.Default) {
                manager.leaveCall()
            }
            leaveRoom1Started.await()

            // Immediately start a new call in room_2 while room_1's leave request is still in flight.
            manager.startOrJoinCall(roomId = "room_2", video = false)
            assertEquals("room_2", manager.activeCall.value?.roomId)
            assertEquals(2, backends.size)
            val secondBackend = backends[1]

            // Now let room_1's delayed leave teardown finish and acquire opMutex.
            leaveRoom1Release.complete(Unit)
            leaveJob.join()
            delay(50)

            // room_1 was closed, but room_2 MUST remain untouched and active!
            assertTrue("First call backend should be closed", firstBackend.closes.get() >= 1)
            assertFalse("Second call backend must NOT be stopped by old teardown", secondBackend.stopped.get())
            assertEquals("Second call backend must NOT be closed by old teardown", 0, secondBackend.closes.get())
            assertNotNull("Second call must remain active", manager.activeCall.value)
            assertEquals("room_2", manager.activeCall.value?.roomId)
            assertFalse("Old teardown must NOT send leaveCall for room_2", "room_2" in leftRooms)
        } finally {
            manager.close()
        }
    }

    @Test
    fun cancelledJoinCallStillSendsServerLeave() = runBlocking {
        val joinEntered = CompletableDeferred<Unit>()
        val joinRelease = CompletableDeferred<Unit>()
        val leftRooms = CopyOnWriteArrayList<String>()

        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String): CallStateResponse =
                CallStateResponse(call = null, sfuAvailable = false, iceServers = emptyList())

            override fun joinCall(
                roomId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse {
                joinEntered.complete(Unit)
                runBlocking { joinRelease.await() }
                return CallJoinResponse(
                    callWsPath = null,
                    callId = "call_orphan",
                    roomId = roomId,
                    peerId = "alice",
                    mode = CallMode.P2P_MESH,
                    epoch = 1,
                    sfuSticky = false,
                    iceServers = emptyList(),
                    livekitUrl = null,
                    livekitToken = null,
                    livekitRoom = null,
                    peers = listOf(alicePeer()),
                )
            }

            override fun leaveCall(roomId: String) {
                leftRooms += roomId
            }

            override fun escalateCall(roomId: String, reason: String) = null
        }

        val manager = CallManager(
            appContext = null,
            account = testAccount(),
            callApi = fakeApi,
            callCrypto = FakeCallCrypto(),
            mediaBackendFactory = { FakeBackend() },
            onForegroundService = { _, _ -> },
            sharedSocketOverride = NoopTransport(),
        )
        try {
            val callerJob = launch(Dispatchers.Default) {
                manager.startOrJoinCall(roomId = "room_orphan", video = false)
            }
            joinEntered.await()
            // Cancel the caller coroutine (e.g., Activity recreation) while blocking joinCall is in flight.
            callerJob.cancel()
            joinRelease.complete(Unit)
            callerJob.join()

            assertTrue("Expected server leaveCall when joinCall completed on a cancelled caller", "room_orphan" in leftRooms)
            assertNull("No local call should remain active", manager.activeCall.value)
        } finally {
            manager.close()
        }
    }

    @Test
    fun rapidLeaveThenRejoinSameRoomSerializesJoinBehindServerLeave() = runBlocking {
        val backends = CopyOnWriteArrayList<FakeBackend>()
        val events = CopyOnWriteArrayList<String>()
        val leaveStarted = CompletableDeferred<Unit>()
        val leaveRelease = CompletableDeferred<Unit>()
        val joinCalls = AtomicInteger(0)

        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String): CallStateResponse =
                CallStateResponse(call = null, sfuAvailable = false, iceServers = emptyList())

            override fun joinCall(
                roomId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse {
                val n = joinCalls.incrementAndGet()
                events += "join:$roomId:$n"
                return CallJoinResponse(
                    callWsPath = null,
                    callId = "call_${roomId}_$n",
                    roomId = roomId,
                    peerId = "alice",
                    mode = CallMode.P2P_MESH,
                    epoch = 1,
                    sfuSticky = false,
                    iceServers = emptyList(),
                    livekitUrl = null,
                    livekitToken = null,
                    livekitRoom = null,
                    peers = listOf(alicePeer()),
                )
            }

            override fun leaveCall(roomId: String) {
                events += "leave:$roomId:start"
                leaveStarted.complete(Unit)
                runBlocking { leaveRelease.await() }
                events += "leave:$roomId:end"
            }

            override fun escalateCall(roomId: String, reason: String) = null
        }

        val manager = CallManager(
            appContext = null,
            account = testAccount(),
            callApi = fakeApi,
            callCrypto = FakeCallCrypto(),
            mediaBackendFactory = { FakeBackend().also { backends += it } },
            onForegroundService = { _, _ -> },
            sharedSocketOverride = NoopTransport(),
        )
        try {
            manager.startOrJoinCall(roomId = "room_same", video = false)
            assertEquals("call_room_same_1", manager.activeCall.value?.callId)

            // Leave room_same (server HTTP leave blocks).
            val leaveJob = launch(Dispatchers.Default) {
                manager.leaveCall()
            }
            leaveStarted.await()

            // Immediately rejoin the SAME room while the first leave HTTP request is still in flight.
            val rejoinJob = launch(Dispatchers.Default) {
                manager.startOrJoinCall(roomId = "room_same", video = false)
            }
            delay(50)
            // Rejoin MUST wait until the previous leave completes before issuing joinCall #2.
            assertEquals("Rejoin must not send joinCall before previous leave finishes", 1, joinCalls.get())

            leaveRelease.complete(Unit)
            leaveJob.join()
            rejoinJob.join()

            assertEquals(
                listOf("join:room_same:1", "leave:room_same:start", "leave:room_same:end", "join:room_same:2"),
                events.toList(),
            )
            assertEquals("call_room_same_2", manager.activeCall.value?.callId)
            assertEquals(2, backends.size)
            assertTrue("First call backend should be closed", backends[0].closes.get() >= 1)
            assertFalse("Replacement call backend must remain active", backends[1].stopped.get())
            assertEquals("Replacement call backend must not be closed", 0, backends[1].closes.get())
        } finally {
            manager.close()
        }
    }

    @Test
    fun shouldSkipResendOfferResendsUnansweredRenegotiationWithExistingRemoteDescription() {
        assertFalse(
            "Mid-call renegotiation offer (HAVE_LOCAL_OFFER with prior remoteDescription) must be resent",
            AndroidCallMediaBackend.shouldSkipResendOffer(
                livekit.org.webrtc.PeerConnection.SignalingState.HAVE_LOCAL_OFFER,
                hasRemoteDescription = true,
            ),
        )
        assertFalse(
            "Initial unanswered local offer must be resent",
            AndroidCallMediaBackend.shouldSkipResendOffer(
                livekit.org.webrtc.PeerConnection.SignalingState.HAVE_LOCAL_OFFER,
                hasRemoteDescription = false,
            ),
        )
        assertFalse(
            "Unnegotiated stable link with no remote description must send an offer",
            AndroidCallMediaBackend.shouldSkipResendOffer(
                livekit.org.webrtc.PeerConnection.SignalingState.STABLE,
                hasRemoteDescription = false,
            ),
        )
        assertTrue(
            "Completed stable negotiation with remote description should skip resend",
            AndroidCallMediaBackend.shouldSkipResendOffer(
                livekit.org.webrtc.PeerConnection.SignalingState.STABLE,
                hasRemoteDescription = true,
            ),
        )
        assertTrue(
            "Link answering a remote offer should skip resend",
            AndroidCallMediaBackend.shouldSkipResendOffer(
                livekit.org.webrtc.PeerConnection.SignalingState.HAVE_REMOTE_OFFER,
                hasRemoteDescription = true,
            ),
        )
    }

    @Test
    fun startupEventsDuringJoinAreBufferedAndReplayedToCoordinator() = runBlocking {
        val backendCreating = CompletableDeferred<Unit>()
        val backendRelease = CompletableDeferred<Unit>()
        val fakeBackend = FakeBackend()

        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String): CallStateResponse =
                CallStateResponse(call = null, sfuAvailable = false, iceServers = emptyList())

            override fun joinCall(
                roomId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse = CallJoinResponse(
                callWsPath = null,
                callId = "call_startup_buf",
                roomId = roomId,
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(alicePeer()),
            )

            override fun leaveCall(roomId: String) = Unit
            override fun escalateCall(roomId: String, reason: String) = null
        }

        val manager = CallManager(
            appContext = null,
            account = testAccount(),
            callApi = fakeApi,
            callCrypto = FakeCallCrypto(),
            mediaBackendFactory = {
                backendCreating.complete(Unit)
                runBlocking { backendRelease.await() }
                fakeBackend
            },
            sharedSocketOverride = NoopTransport(),
            onForegroundService = { _, _ -> },
        )
        try {
            val joinJob = launch(Dispatchers.Default) {
                manager.startOrJoinCall(roomId = "room_buf", video = false)
            }
            withTimeout(5_000L) { backendCreating.await() }

            val bobPeer = CallPeer(
                peerId = "bob",
                userId = "bob",
                displayName = "Bob",
                isGuest = false,
                audio = true,
                video = false,
                screenShare = false,
                protectIp = false,
                joinedAtMs = 2L,
            )

            // Deliver both a roster update (Bob joined) and Bob's SDP offer BEFORE coordinator exists.
            manager.dispatchSharedEventForTest(
                CallWireEvent.CallStateEvent(
                    roomId = "room_buf",
                    state = CallState(
                        callId = "call_startup_buf",
                        roomId = "room_buf",
                        active = true,
                        mode = CallMode.P2P_MESH,
                        epoch = 1,
                        sfuSticky = false,
                        sfuAvailable = false,
                        livekitUrl = null,
                        ended = false,
                        peers = listOf(alicePeer(), bobPeer),
                    ),
                ),
            )
            manager.dispatchSharedEventForTest(
                CallWireEvent.CallSignalEvent(
                    roomId = "room_buf",
                    signal = CallSignal(
                        callId = "call_startup_buf",
                        roomId = "room_buf",
                        fromPeerId = "bob",
                        toPeerId = "alice",
                        kind = CallSignalKind.OFFER,
                        payload = JSONObject().put("type", "offer").put("sdp", "v=0"),
                    ),
                ),
            )

            backendRelease.complete(Unit)
            joinJob.join()

            val deadline = System.currentTimeMillis() + 5_000L
            while (
                (manager.activeCall.value?.tiles?.none { tile -> tile.id == "bob" } != false ||
                    fakeBackend.receivedSignals.none { sig -> sig == ("bob" to CallSignalKind.OFFER) }) &&
                System.currentTimeMillis() < deadline
            ) {
                delay(15)
            }

            assertTrue(
                "Buffered CallState adding Bob must be replayed after coordinator startup",
                manager.activeCall.value?.tiles?.any { tile -> tile.id == "bob" } == true,
            )
            assertTrue(
                "Buffered SDP offer from Bob must be replayed after coordinator startup",
                ("bob" to CallSignalKind.OFFER) in fakeBackend.receivedSignals,
            )
        } finally {
            manager.close()
        }
    }

    @Test
    fun serverEndedCallDuringBlockedSfuStartupAbortsHandshakeAndEndsCall() = runBlocking {
        val blockSfu = CompletableDeferred<Unit>()
        val sfuStarted = CompletableDeferred<Unit>()
        val fakeBackend = FakeBackend(blockSfu = blockSfu, sfuStarted = sfuStarted)
        val foregroundEvents = CopyOnWriteArrayList<Boolean>()

        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String): CallStateResponse =
                CallStateResponse(call = null, sfuAvailable = true, iceServers = emptyList())

            override fun joinCall(
                roomId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse = CallJoinResponse(
                callWsPath = null,
                callId = "call_blocked_sfu",
                roomId = roomId,
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = true,
                iceServers = emptyList(),
                livekitUrl = "wss://lk.example",
                livekitToken = "tok_blocked",
                livekitRoom = "r1",
                peers = listOf(alicePeer()),
            )

            override fun leaveCall(roomId: String) = Unit
            override fun escalateCall(roomId: String, reason: String) = null
        }

        val manager = CallManager(
            appContext = null,
            account = testAccount(),
            callApi = fakeApi,
            callCrypto = FakeCallCrypto(),
            mediaBackendFactory = { fakeBackend },
            sharedSocketOverride = NoopTransport(),
            onForegroundService = { active, _ -> foregroundEvents += active },
        )
        try {
            val joinJob = launch(Dispatchers.Default) {
                manager.startOrJoinCall(roomId = "room_sfu_end", video = true)
            }
            withTimeout(5_000L) { sfuStarted.await() }
            assertEquals("call_blocked_sfu", manager.activeCall.value?.callId)

            // Server terminates the call while connectSfu() is still blocked.
            // Because startup events drain as soon as call identity is initialized, this must
            // reach CallSessionCoordinator.preValidateAndRevokeOnCallState() immediately and
            // cancel the stalled SFU handshake without waiting for blockSfu.
            manager.dispatchSharedEventForTest(
                CallWireEvent.CallStateEvent(
                    roomId = "room_sfu_end",
                    state = CallState(
                        callId = "call_blocked_sfu",
                        roomId = "room_sfu_end",
                        active = false,
                        mode = CallMode.SFU_LIVEKIT,
                        epoch = 1,
                        sfuSticky = true,
                        sfuAvailable = true,
                        livekitUrl = "wss://lk.example",
                        ended = true,
                        peers = emptyList(),
                    ),
                ),
            )

            withTimeout(5_000L) { joinJob.join() }

            assertTrue("Blocked SFU handshake must be cancelled on server call termination", fakeBackend.sfuCancelled.get() >= 1)
            assertTrue("Immediate capture stop must run on server call termination", fakeBackend.immediateStops.get() >= 1)
            assertTrue("Backend must be closed when startup terminates", fakeBackend.closes.get() >= 1)
            assertNull("Active call UI state must clear immediately", manager.activeCall.value)
            assertNull("Server-ended call must not surface a startup error banner", manager.callError.value)
            assertEquals("Foreground call service must stop", false, foregroundEvents.lastOrNull())
        } finally {
            blockSfu.complete(Unit)
            manager.close()
        }
    }

    @Test
    fun aTrailingDotSpellingOfTheAccountHostKeepsItsLeafPin() {
        val pin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val accountHost = org.kysecurity.messages.core.PairPayload.hostPort(java.net.URI("https://Chat.Example.Test"))?.first
        assertEquals("chat.example.test" to pin, CallManager.clientTarget("wss://chat.example.test./livekit", accountHost, pin, false))
        assertEquals("chat.example.test" to pin, CallManager.clientTarget("https://CHAT.example.test:443", accountHost, pin, false))
        // Another host never gets the account's pin.
        assertEquals("sfu.example.test" to null, CallManager.clientTarget("wss://sfu.example.test/rtc", accountHost, pin, false))
        // Invalid or denied hosts never connect.
        for (bad in listOf("wss://127.1/rtc", "wss://\uFF43hat.example.test/rtc")) {
            assertTrue(bad, runCatching { CallManager.clientTarget(bad, accountHost, pin, false) }.isFailure)
        }
        assertTrue(
            runCatching { CallManager.clientTarget("wss://chat.krotri.app./rtc", accountHost, pin, stagingEnabled = true) }
                .exceptionOrNull() is org.kysecurity.messages.core.DeniedOriginException,
        )
    }

    @Test
    fun callUrlsUseTheCanonicalHostAndRefuseAmbiguousOnes() {
        val socket = org.kysecurity.messages.core.calls.CallSocket
        assertEquals("wss://chat.example.test/api/v1/ws", socket.buildWebSocketUrl("https://Chat.Example.Test.", "/api/v1/ws", false))
        assertEquals("ws://[::1]:8080/api/v1/ws", socket.buildWebSocketUrl("http://[0:0:0:0:0:0:0:1]:8080", "/api/v1/ws", true))
        for (bad in listOf("wss://127.1/rtc", "wss://0x7f.0.0.1/rtc")) {
            assertTrue(bad, runCatching { socket.validateLiveKitUrl(bad, false) }.isFailure)
        }
    }

    @Test
    fun automaticKeyRestartPreservesMutedAudioAndHideIpPrivacySettings() = runBlocking {
        data class JoinRecord(val audio: Boolean, val video: Boolean, val protectIp: Boolean)
        val joins = CopyOnWriteArrayList<JoinRecord>()
        val secondJoinDone = CompletableDeferred<Unit>()
        val backends = CopyOnWriteArrayList<FakeBackend>()

        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String): CallStateResponse =
                CallStateResponse(call = null, iceServers = emptyList(), sfuAvailable = true)

            override fun joinCall(
                roomId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse {
                joins += JoinRecord(audio = audio, video = video, protectIp = protectIp)
                val callNum = joins.size
                return CallJoinResponse(
                    callWsPath = null,
                    callId = "call_restart_$callNum",
                    roomId = roomId,
                    peerId = "alice",
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = callNum,
                    sfuSticky = true,
                    iceServers = emptyList(),
                    livekitUrl = "wss://lk.example",
                    livekitToken = "tok_$callNum",
                    livekitRoom = roomId,
                    peers = listOf(alicePeer().copy(audio = audio, video = video, protectIp = protectIp)),
                )
            }

            override fun leaveCall(roomId: String) = Unit
            override fun escalateCall(roomId: String, reason: String) = null
        }

        val manager = CallManager(
            appContext = null,
            account = testAccount(),
            callApi = fakeApi,
            callCrypto = FakeCallCrypto(),
            mediaBackendFactory = {
                val started = if (backends.size == 1) secondJoinDone else null
                FakeBackend(sfuStarted = started).also { backends += it }
            },
            sharedSocketOverride = NoopTransport(),
            onForegroundService = { _, _ -> },
        )
        try {
            // Join initially unmuted with Hide IP off.
            manager.startOrJoinCall(roomId = "room_privacy_restart", video = false, protectIp = false)
            assertEquals(1, joins.size)
            assertTrue(joins[0].audio)
            assertFalse(joins[0].protectIp)

            // User mutes microphone and enables Hide IP mid-call.
            manager.toggleAudio()
            manager.toggleProtectIp()
            assertEquals(false, manager.activeCall.value?.audio)
            assertEquals(true, manager.activeCall.value?.protectIp)

            // GEN_MAX triggers automatic rejoin via onKeyFailure(restart = true).
            manager.triggerKeyFailureRestartForTest("room_privacy_restart")
            withTimeout(5_000L) { secondJoinDone.await() }

            // Wait briefly for startOrJoinCall to settle activeCall.
            withTimeout(5_000L) {
                while (manager.activeCall.value?.callId != "call_restart_2") {
                    delay(10L)
                }
            }

            assertEquals(2, joins.size)
            assertFalse("replacement join must stay muted", joins[1].audio)
            assertTrue("replacement join must retain Hide IP", joins[1].protectIp)
            assertEquals(2, backends.size)
            assertFalse(
                "replacement media backend must start muted without reopening mic",
                backends[1].audioPublishedBeforeBlock.get(),
            )
            assertEquals(false, manager.activeCall.value?.audio)
            assertEquals(true, manager.activeCall.value?.protectIp)
        } finally {
            manager.close()
        }
    }

    @Test
    fun switchingCallsDuringDelayedRecoveryLeaveCancelsAutomaticRejoin() = runBlocking {
        val joinedRooms = CopyOnWriteArrayList<String>()
        val leaveEntered = CompletableDeferred<Unit>()
        val releaseLeave = CompletableDeferred<Unit>()
        val callCount = AtomicInteger(0)

        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String): CallStateResponse =
                CallStateResponse(call = null, iceServers = emptyList(), sfuAvailable = true)

            override fun joinCall(
                roomId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse {
                joinedRooms += roomId
                val num = callCount.incrementAndGet()
                return CallJoinResponse(
                    callWsPath = null,
                    callId = "call_${roomId}_$num",
                    roomId = roomId,
                    peerId = "alice",
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = num,
                    sfuSticky = true,
                    iceServers = emptyList(),
                    livekitUrl = "wss://lk.example",
                    livekitToken = "tok_$num",
                    livekitRoom = roomId,
                    peers = listOf(alicePeer().copy(audio = audio, video = video, protectIp = protectIp)),
                )
            }

            override fun leaveCall(roomId: String) {
                if (roomId == "room_old") {
                    leaveEntered.complete(Unit)
                    runBlocking { releaseLeave.await() }
                }
            }

            override fun escalateCall(roomId: String, reason: String) = null
        }

        val manager = CallManager(
            appContext = null,
            account = testAccount(),
            callApi = fakeApi,
            callCrypto = FakeCallCrypto(),
            mediaBackendFactory = { FakeBackend() },
            sharedSocketOverride = NoopTransport(),
            onForegroundService = { _, _ -> },
        )
        try {
            // Join initial room.
            manager.startOrJoinCall(roomId = "room_old", video = true)
            assertEquals("room_old", manager.activeCall.value?.roomId)

            // Trigger automatic key-exhaustion recovery; its server leave blocks on releaseLeave.
            manager.triggerKeyFailureRestartForTest("room_old")
            withTimeout(5_000L) { leaveEntered.await() }

            // While recovery's server leave is still in flight, user switches to another room
            // with muted audio and Hide IP enabled.
            manager.startOrJoinCall(roomId = "room_new", video = false, protectIp = true, audio = false)
            assertEquals("room_new", manager.activeCall.value?.roomId)

            // Now complete the delayed server leave from room_old and give recovery time to settle.
            releaseLeave.complete(Unit)
            delay(150L)

            assertEquals("newer call must remain active", "room_new", manager.activeCall.value?.roomId)
            assertEquals("newer call audio state must stay untouched", false, manager.activeCall.value?.audio)
            assertEquals("newer call video state must stay untouched", false, manager.activeCall.value?.video)
            assertEquals("newer call Hide IP state must stay untouched", true, manager.activeCall.value?.protectIp)
            assertEquals(
                "previous room must never be rejoined after user switched calls",
                listOf("room_old", "room_new"),
                joinedRooms.toList(),
            )
        } finally {
            releaseLeave.complete(Unit)
            manager.close()
        }
    }

    @Test
    fun hangingUpDuringDelayedRecoveryLeaveCancelsAutomaticRejoin() = runBlocking {
        val joinedRooms = CopyOnWriteArrayList<String>()
        val leaveEntered = CompletableDeferred<Unit>()
        val releaseLeave = CompletableDeferred<Unit>()
        val callCount = AtomicInteger(0)

        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String): CallStateResponse =
                CallStateResponse(call = null, iceServers = emptyList(), sfuAvailable = true)

            override fun joinCall(
                roomId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse {
                joinedRooms += roomId
                val num = callCount.incrementAndGet()
                return CallJoinResponse(
                    callWsPath = null,
                    callId = "call_${roomId}_$num",
                    roomId = roomId,
                    peerId = "alice",
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = num,
                    sfuSticky = true,
                    iceServers = emptyList(),
                    livekitUrl = "wss://lk.example",
                    livekitToken = "tok_$num",
                    livekitRoom = roomId,
                    peers = listOf(alicePeer().copy(audio = audio, video = video, protectIp = protectIp)),
                )
            }

            override fun leaveCall(roomId: String) {
                if (roomId == "room_hangup") {
                    leaveEntered.complete(Unit)
                    runBlocking { releaseLeave.await() }
                }
            }

            override fun escalateCall(roomId: String, reason: String) = null
        }

        val manager = CallManager(
            appContext = null,
            account = testAccount(),
            callApi = fakeApi,
            callCrypto = FakeCallCrypto(),
            mediaBackendFactory = { FakeBackend() },
            sharedSocketOverride = NoopTransport(),
            onForegroundService = { _, _ -> },
        )
        try {
            manager.startOrJoinCall(roomId = "room_hangup", video = true)
            assertEquals("room_hangup", manager.activeCall.value?.roomId)

            manager.triggerKeyFailureRestartForTest("room_hangup")
            withTimeout(5_000L) { leaveEntered.await() }

            // User explicitly hangs up while recovery's server leave is still in flight.
            // Undispatched: the hang-up is registered before the server leave is released, however
            // busy the machine is.
            val userHangup = launch(Dispatchers.Default, CoroutineStart.UNDISPATCHED) { manager.leaveCall() }

            // Complete the delayed server leave and wait for both hang-up and recovery to settle.
            releaseLeave.complete(Unit)
            withTimeout(5_000L) { userHangup.join() }
            delay(150L)

            assertNull("no call may remain active after user hung up during recovery", manager.activeCall.value)
            assertEquals(
                "old room must never be rejoined after user hang-up",
                listOf("room_hangup"),
                joinedRooms.toList(),
            )
        } finally {
            releaseLeave.complete(Unit)
            manager.close()
        }
    }

    @Test
    fun telecomDisconnectDuringDelayedRingJoinCancelsAndLeavesSeat() = runBlocking {
        val joinEntered = CompletableDeferred<Unit>()
        val releaseJoin = CompletableDeferred<Unit>()
        val leftRooms = CopyOnWriteArrayList<String>()
        val fakeBackend = FakeBackend()

        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String): CallStateResponse =
                CallStateResponse(call = null, iceServers = emptyList(), sfuAvailable = true)

            override fun joinCall(
                roomId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse = error("expected joinCallForRing")

            override fun joinCallForRing(
                roomId: String,
                ringId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse {
                joinEntered.complete(Unit)
                runBlocking { releaseJoin.await() }
                return CallJoinResponse(
                    callWsPath = null,
                    callId = "call_ring_delayed",
                    roomId = roomId,
                    peerId = "alice",
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 1,
                    sfuSticky = true,
                    iceServers = emptyList(),
                    livekitUrl = "wss://lk.example",
                    livekitToken = "tok_delayed",
                    livekitRoom = roomId,
                    peers = listOf(alicePeer()),
                )
            }

            override fun leaveCall(roomId: String) {
                leftRooms += roomId
            }

            override fun escalateCall(roomId: String, reason: String) = null
        }

        val manager = CallManager(
            appContext = null,
            account = testAccount(),
            callApi = fakeApi,
            callCrypto = FakeCallCrypto(),
            mediaBackendFactory = { fakeBackend },
            sharedSocketOverride = NoopTransport(),
            onForegroundService = { _, _ -> },
        )
        try {
            val joinJob = launch(Dispatchers.Default) {
                manager.startOrJoinCall(
                    roomId = "room_telecom_cancel",
                    video = false,
                    ringId = "ring-delayed-1",
                )
            }
            withTimeout(5_000L) { joinEntered.await() }

            // User disconnects from Telecom while joinCallForRing is still in flight.
            val disconnectJob = launch(Dispatchers.Default) {
                manager.leaveCallIfInRoom("room_telecom_cancel")
            }
            delay(50L)
            releaseJoin.complete(Unit)

            withTimeout(5_000L) { joinJob.join() }
            withTimeout(5_000L) { disconnectJob.join() }

            assertNull("no call may remain active after Telecom disconnect during in-flight join", manager.activeCall.value)
            assertTrue("server seat must be left after delayed join completes", "room_telecom_cancel" in leftRooms)
            assertFalse("media must not start after disconnect", fakeBackend.audioPublishedBeforeBlock.get())
        } finally {
            releaseJoin.complete(Unit)
            manager.close()
        }
    }

    @Test
    fun answeredRingKeepsTelecomActiveUntilMediaEndsAndStopsCaptureOnHeadsetHangup() = runBlocking {
        val settled = CopyOnWriteArrayList<Pair<String, Boolean>>()
        val endedRings = CopyOnWriteArrayList<String>()
        val leftRooms = CopyOnWriteArrayList<String>()
        val fakeBackend = FakeBackend()

        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String): CallStateResponse =
                CallStateResponse(call = null, iceServers = emptyList(), sfuAvailable = true)

            override fun joinCall(
                roomId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse = error("expected joinCallForRing")

            override fun joinCallForRing(
                roomId: String,
                ringId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse = CallJoinResponse(
                callWsPath = null,
                callId = "call_answered_telecom",
                roomId = roomId,
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = true,
                iceServers = emptyList(),
                livekitUrl = "wss://lk.example",
                livekitToken = "tok_live",
                livekitRoom = roomId,
                peers = listOf(alicePeer()),
            )

            override fun leaveCall(roomId: String) {
                leftRooms += roomId
            }

            override fun escalateCall(roomId: String, reason: String) = null
        }

        val manager = CallManager(
            appContext = null,
            account = testAccount(),
            callApi = fakeApi,
            callCrypto = FakeCallCrypto(),
            mediaBackendFactory = { fakeBackend },
            sharedSocketOverride = NoopTransport(),
            onForegroundService = { _, _ -> },
        )
        try {
            manager.startOrJoinCall(
                roomId = "room_headset_hangup",
                video = false,
                ringId = "ring-live-hangup",
                onRingJoinSettled = { rid, joined -> settled += rid to joined },
                onRingCallEnded = { rid -> endedRings += rid },
            )

            assertEquals(listOf("ring-live-hangup" to true), settled.toList())
            assertTrue("Telecom must remain active while call is live", endedRings.isEmpty())
            assertEquals("room_headset_hangup", manager.activeCall.value?.roomId)

            // User hangs up via Bluetooth headset (Telecom disconnect -> leaveCallIfInRoom).
            manager.leaveCallIfInRoom("room_headset_hangup")

            assertNull("media call must end on headset hang-up", manager.activeCall.value)
            assertTrue("microphone capture must stop immediately", fakeBackend.immediateStops.get() >= 1)
            assertTrue("server seat must be left", "room_headset_hangup" in leftRooms)
            assertEquals(listOf("ring-live-hangup"), endedRings.toList())
        } finally {
            manager.close()
        }
    }

    @Test
    fun telecomHangupBeforeJoinStartsCancelsSubsequentRingJoinAndPreventsCapture() = runBlocking {
        val joinCalls = AtomicInteger(0)
        val settled = CopyOnWriteArrayList<Pair<String, Boolean>>()
        val fakeBackend = FakeBackend()

        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String): CallStateResponse =
                CallStateResponse(call = null, iceServers = emptyList(), sfuAvailable = true)

            override fun joinCall(
                roomId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse = error("expected joinCallForRing")

            override fun joinCallForRing(
                roomId: String,
                ringId: String,
                audio: Boolean,
                video: Boolean,
                screenShare: Boolean,
                protectIp: Boolean,
            ): CallJoinResponse {
                joinCalls.incrementAndGet()
                return CallJoinResponse(
                    callWsPath = null,
                    callId = "call_should_not_join",
                    roomId = roomId,
                    peerId = "alice",
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 1,
                    sfuSticky = true,
                    iceServers = emptyList(),
                    livekitUrl = "wss://lk.example",
                    livekitToken = "tok",
                    livekitRoom = roomId,
                    peers = listOf(alicePeer()),
                )
            }

            override fun leaveCall(roomId: String) = Unit
            override fun escalateCall(roomId: String, reason: String) = null
        }

        val manager = CallManager(
            appContext = null,
            account = testAccount(),
            callApi = fakeApi,
            callCrypto = FakeCallCrypto(),
            mediaBackendFactory = { fakeBackend },
            sharedSocketOverride = NoopTransport(),
            onForegroundService = { _, _ -> },
        )
        try {
            // Case 1: Telecom hang-up arrives in the gap BEFORE startOrJoinCall sets inFlightRoomId.
            manager.leaveCallIfInRoom("room_gap_1", ringId = "ring-gap-1")
            manager.startOrJoinCall(
                roomId = "room_gap_1",
                video = false,
                ringId = "ring-gap-1",
                isRingStillCurrent = { true },
                onRingJoinSettled = { rid, joined -> settled += rid to joined },
            )

            // Case 2: RingController currency check flips false before startOrJoinCall acquires lock.
            manager.startOrJoinCall(
                roomId = "room_gap_2",
                video = false,
                ringId = "ring-gap-2",
                isRingStillCurrent = { false },
                onRingJoinSettled = { rid, joined -> settled += rid to joined },
            )

            assertEquals("no join RPC may occur after Telecom hang-up", 0, joinCalls.get())
            assertNull("no call may become active", manager.activeCall.value)
            assertFalse("microphone capture must never start", fakeBackend.audioPublishedBeforeBlock.get())
            assertEquals(
                listOf("ring-gap-1" to false, "ring-gap-2" to false),
                settled.toList(),
            )
        } finally {
            manager.close()
        }
    }

    @Test
    fun aCallThatWasLostGivesItsSeatBackAsLostAndSaysWhy() = runBlocking {
        val left = CopyOnWriteArrayList<String>()
        val leaving = java.util.concurrent.CountDownLatch(1)
        lateinit var links: (String, Long, DirectLinkEvent) -> Unit
        val fake = FakeBackend()
        val backend = object : CallMediaBackend by fake {
            override fun setP2PLinkListener(listener: ((peerId: String, linkId: Long, event: DirectLinkEvent) -> Unit)?) {
                links = listener!!
            }
        }
        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String) = CallStateResponse(call = null, sfuAvailable = false, iceServers = emptyList())
            override fun joinCall(roomId: String, audio: Boolean, video: Boolean, screenShare: Boolean, protectIp: Boolean) =
                CallJoinResponse(
                    callWsPath = null, callId = "c1", roomId = roomId, peerId = "alice", mode = CallMode.P2P_MESH, epoch = 1,
                    sfuSticky = false, iceServers = emptyList(), livekitUrl = null, livekitToken = null, livekitRoom = null,
                    peers = listOf(alicePeer(), alicePeer().copy(peerId = "bob", userId = "bob", displayName = "Bob")),
                )
            override fun leaveCall(roomId: String) { left += "left $roomId" }
            override fun leaveLostCall(roomId: String) {
                leaving.await(10, java.util.concurrent.TimeUnit.SECONDS)
                left += "lost $roomId"
            }
            override fun escalateCall(roomId: String, reason: String) = null
        }
        val manager = CallManager(
            appContext = null, account = testAccount(), callApi = fakeApi, callCrypto = FakeCallCrypto(),
            mediaBackendFactory = { backend }, onForegroundService = { _, _ -> }, sharedSocketOverride = NoopTransport(),
        )
        try {
            manager.startOrJoinCall(roomId = "room_1", video = false)
            links("bob", 1, DirectLinkEvent.OPENED)
            links("bob", 1, DirectLinkEvent.CONNECTED)
            links("bob", 1, DirectLinkEvent.FAILED)
            val lost = withTimeout(15_000) { manager.lostCall.first { it != null } }!! // after the 5 s for a move
            assertEquals(CallManager.LostCall("room_1", false, false, DirectCallTexts.CALL_LOST), lost)
            assertEquals("the reason is there before the server heard of it", emptyList<String>(), left.toList())
            assertNull(manager.activeCall.value)
            val again = launch(Dispatchers.Default) { manager.startOrJoinCall(roomId = "room_1", video = false) }
            delay(300)
            assertNull("joining again waits for the old seat", manager.activeCall.value)
            leaving.countDown()
            again.join()
            assertEquals(listOf("lost room_1"), left.toList())
            assertEquals("room_1", manager.activeCall.value?.roomId)
            assertNull("a new call takes the old notice away", manager.lostCall.value)
        } finally {
            manager.close()
        }
    }

    /** Each way back into a call that runs in the manager; the screen's are in CallNoticesInstrumentedTest. */
    @Test
    fun everyWayBackIntoACallKeepsHideIpAsItWas() = runBlocking {
        for (way in listOf("join again", "key restart")) for (state in listOf("on", "pending", "off")) {
            val joins = CopyOnWriteArrayList<Boolean>()
            val refused = AtomicBoolean(false)
            val fakeApi = object : CallServerClient {
                override fun getCallState(roomId: String) = CallStateResponse(call = null, sfuAvailable = true, iceServers = emptyList())
                override fun joinCall(roomId: String, audio: Boolean, video: Boolean, screenShare: Boolean, protectIp: Boolean): CallJoinResponse {
                    if (refused.get()) throw CallApiException(409, null, "gone")
                    joins += protectIp
                    val relayed = state == "on"
                    return seat(roomId).copy(
                        callId = "c${joins.size}", mode = if (relayed) CallMode.SFU_LIVEKIT else CallMode.P2P_MESH, sfuAvailable = true,
                        livekitUrl = "wss://rtc.example.com".takeIf { relayed }, livekitToken = "t".takeIf { relayed },
                        peers = listOf(alicePeer(), alicePeer().copy(peerId = "bob", userId = "bob", displayName = "Bob")),
                    )
                }
                override fun leaveCall(roomId: String) = Unit
                override fun escalateCall(roomId: String, reason: String) = null
            }
            val manager = manager(fakeApi)
            try {
                manager.startOrJoinCall(roomId = "room_1", video = false, protectIp = state == "on")
                if (state == "pending") {
                    manager.toggleProtectIp()
                    assertTrue(manager.activeCall.value!!.protectIpPending)
                }
                if (way == "key restart") {
                    manager.triggerKeyFailureRestartForTest("room_1")
                } else {
                    refused.set(true)
                    val coordinator = CallManager::class.java.getDeclaredField("coordinator").apply { isAccessible = true }.get(manager)
                    (coordinator as org.kysecurity.messages.core.calls.CallSessionCoordinator).handleSharedSocketReconnect()
                    val lost = withTimeout(5_000) { manager.lostCall.first { it != null } }!!
                    refused.set(false)
                    manager.startOrJoinCall(roomId = lost.roomId, video = lost.video, protectIp = lost.protectIp)
                }
                withTimeout(5_000) { while (joins.size < 2) delay(10) }
                assertEquals("$way, $state", listOf(state == "on", state != "off"), joins.toList())
            } finally {
                manager.close()
            }
        }
    }

    @Test
    fun aCallServerThatCannotBeReachedAtTheStartIsALostCallAndLeavesOnce() = runBlocking {
        val left = CopyOnWriteArrayList<String>()
        val fake = FakeBackend()
        // Every IO thread is busy, so what is only launched there comes after the start has returned.
        val returned = CountDownLatch(1)
        val busy = CoroutineScope(Dispatchers.IO)
        val ioThreads = maxOf(64, Runtime.getRuntime().availableProcessors())
        val backend = object : CallMediaBackend by fake {
            override suspend fun connectSfu(
                url: String, token: String, myPeerId: String, iceServers: List<CallIceServer>, e2ee: Boolean,
                keyFanout: KeyFanout?, audioEnabled: Boolean, videoEnabled: Boolean, mediaVersion: Long,
                onDisconnected: (reason: String) -> Unit,
            ) {
                val taken = CountDownLatch(ioThreads)
                repeat(ioThreads) { busy.launch { taken.countDown(); returned.await(3, TimeUnit.SECONDS) } }
                taken.await(1, TimeUnit.SECONDS)
                throw IllegalStateException("no route")
            }
        }
        val fakeApi = object : CallServerClient {
            override fun getCallState(roomId: String) = CallStateResponse(call = null, sfuAvailable = false, iceServers = emptyList())
            override fun joinCall(roomId: String, audio: Boolean, video: Boolean, screenShare: Boolean, protectIp: Boolean) =
                CallJoinResponse(
                    callWsPath = null, callId = "c1", roomId = roomId, peerId = "alice", mode = CallMode.SFU_LIVEKIT, epoch = 1,
                    sfuSticky = false, iceServers = emptyList(), livekitUrl = "wss://rtc.example.com", livekitToken = "t",
                    livekitRoom = null, peers = listOf(alicePeer()),
                )
            override fun leaveCall(roomId: String) { left += "left $roomId" }
            override fun leaveLostCall(roomId: String) { left += "lost $roomId" }
            override fun escalateCall(roomId: String, reason: String) = null
        }
        val manager = CallManager(
            appContext = null, account = testAccount(), callApi = fakeApi, callCrypto = FakeCallCrypto(),
            mediaBackendFactory = { backend }, onForegroundService = { _, _ -> }, sharedSocketOverride = NoopTransport(),
        )
        try {
            manager.startOrJoinCall(roomId = "room_1", video = false, protectIp = true)
            assertEquals(CallManager.LostCall("room_1", false, true, DirectCallTexts.CALL_LOST), manager.lostCall.value)
            returned.countDown()
            withTimeout(5_000) { while (left.isEmpty()) delay(10) }
            delay(200)
            assertEquals(listOf("lost room_1"), left.toList())
            assertNull(manager.callError.value)
        } finally {
            returned.countDown()
            manager.close()
        }
    }

    /** A server whose joins end as [join] says; [left] gets every leave. */
    private class Server(val left: MutableList<String>, val join: (roomId: String) -> CallJoinResponse) : CallServerClient {
        override fun getCallState(roomId: String) = CallStateResponse(call = null, sfuAvailable = false, iceServers = emptyList())
        override fun joinCall(roomId: String, audio: Boolean, video: Boolean, screenShare: Boolean, protectIp: Boolean) = join(roomId)
        override fun leaveCall(roomId: String) { left += roomId }
        override fun leaveLostCall(roomId: String) { left += "lost $roomId" }
        override fun escalateCall(roomId: String, reason: String) = null
    }

    private fun seat(roomId: String) = CallJoinResponse(
        callWsPath = null, callId = "c1", roomId = roomId, peerId = "alice", mode = CallMode.P2P_MESH, epoch = 1,
        sfuSticky = false, iceServers = emptyList(), livekitUrl = null, livekitToken = null, livekitRoom = null,
        peers = listOf(alicePeer()),
    )

    private fun manager(
        server: CallServerClient,
        backend: FakeBackend = FakeBackend(),
        onForegroundService: (Boolean, Boolean) -> Unit = { _, _ -> },
    ) = CallManager(
        appContext = null, account = testAccount(), callApi = server, callCrypto = FakeCallCrypto(),
        mediaBackendFactory = { backend }, onForegroundService = onForegroundService, sharedSocketOverride = NoopTransport(),
    )

    @Test
    fun aRefusedJoinIsShownAndLeavesNothing() = runBlocking {
        for (status in listOf(400, 401, 403, 404, 409, 410, 426, 429, 500, 503)) {
            val left = CopyOnWriteArrayList<String>()
            val manager = manager(Server(left) { throw CallApiException(status, null, "refused $status") })
            try {
                manager.startOrJoinCall(roomId = "room_1", video = false)
                assertEquals("refused $status", manager.callError.value)
                assertTrue("$status: it may be this person's call on another device", left.isEmpty())
            } finally {
                manager.close()
            }
        }
    }

    @Test
    fun aJoinWithoutTheServersAnswerIsLeft() = runBlocking {
        val unknown = listOf(CallApiException(502, null, "no payload"), CallApiException(504, null, "late"), java.io.IOException("cut off"))
        for (error in unknown) {
            val left = CopyOnWriteArrayList<String>()
            val manager = manager(Server(left) { throw error })
            try {
                manager.startOrJoinCall(roomId = "room_1", video = false)
                assertEquals("$error", listOf("room_1"), left.toList())
            } finally {
                manager.close()
            }
        }
    }

    @Test
    fun aRefusedReturnEndsTheCallWithoutLeavingAnotherDevicesCall() = runBlocking {
        val left = CopyOnWriteArrayList<String>()
        val joins = AtomicInteger()
        val manager = manager(Server(left) { room -> if (joins.incrementAndGet() == 1) seat(room) else throw CallApiException(409, null, "gone") })
        try {
            manager.startOrJoinCall(roomId = "room_1", video = false)
            assertNotNull(manager.activeCall.value)
            val coordinator = CallManager::class.java.getDeclaredField("coordinator").apply { isAccessible = true }.get(manager)
            (coordinator as org.kysecurity.messages.core.calls.CallSessionCoordinator).handleSharedSocketReconnect()
            withTimeout(5_000) { manager.lostCall.first { it != null } }
            assertEquals(DirectCallTexts.CALL_LOST, manager.lostCall.value!!.why)
            assertNull(manager.activeCall.value)
            delay(200)
            assertTrue("$left", left.isEmpty())
        } finally {
            manager.close()
        }
    }

    @Test
    fun aServerThatCannotServeTheSessionEndsTheCallAtOnceAndSaysSo() = runBlocking {
        val backend = FakeBackend()
        val manager = manager(Server(CopyOnWriteArrayList(), ::seat), backend)
        try {
            manager.dispatchSharedEventForTest(CallWireEvent.Unavailable)
            assertNull("nothing to say without a call", manager.callError.value)
            manager.startOrJoinCall(roomId = "room_1", video = true)
            manager.dispatchSharedEventForTest(CallWireEvent.Unavailable)
            assertTrue("microphone and camera stop at once", backend.stopped.get())
            assertNull(manager.activeCall.value)
            withTimeout(5_000) { manager.callError.first { it != null } }
            assertEquals("The call ended because the service is temporarily unavailable.", manager.callError.value)
            manager.startOrJoinCall(roomId = "room_1", video = false)
            assertNotNull("a new call may start", manager.activeCall.value)
        } finally {
            manager.close()
        }
    }

    @Test
    fun theReasonDoesNotWaitForAServerThatDoesNotAnswer() = runBlocking {
        val answer = CountDownLatch(1)
        val server = object : CallServerClient by Server(CopyOnWriteArrayList(), ::seat) {
            override fun leaveCall(roomId: String) { answer.await(10, TimeUnit.SECONDS) }
        }
        val manager = manager(server)
        try {
            manager.startOrJoinCall(roomId = "room_1", video = false)
            manager.dispatchSharedEventForTest(CallWireEvent.Unavailable)
            assertEquals("The call ended because the service is temporarily unavailable.", manager.callError.value)
        } finally {
            answer.countDown()
            manager.close()
        }
    }

    @Test
    fun theServiceStartsAgainOnlyWhenTheCameraChanges() = runBlocking {
        val service = CopyOnWriteArrayList<String>()
        val manager = manager(Server(CopyOnWriteArrayList(), ::seat)) { active, camera -> service += "$active $camera" }
        try {
            manager.startOrJoinCall(roomId = "room_1", video = false)
            manager.toggleAudio()
            manager.toggleAudio()
            manager.toggleVideo()
            manager.toggleAudio()
            manager.toggleVideo()
            withTimeout(5_000) { while (service.size < 3) delay(10) }
            delay(100)
            assertEquals(listOf("true false", "true true", "true false"), service.toList())
            manager.leaveCall()
            service.clear()
            manager.startOrJoinCall(roomId = "room_1", video = false)
            assertEquals("the next call starts it again", "true false", service.last { it.startsWith("true") })
        } finally {
            manager.close()
        }
    }
}

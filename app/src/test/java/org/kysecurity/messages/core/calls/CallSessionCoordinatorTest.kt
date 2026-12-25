package org.kysecurity.messages.core.calls

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.kysecurity.messages.core.crypto.CallKey
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.E2eeId
import org.kysecurity.messages.core.crypto.IncompatibleCallClientException
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Verifies every merge-thread security boundary in [CallSessionCoordinator] and [CallSocket]:
 * - member-only SFU calls are E2EE and ask no consent (including Hide IP)
 * - guests on P2P or SFU relay are held behind explicit per-call consent
 * - last guest leaving reconnects encrypted automatically and clears consent
 * - incompatible v2 call keys surface [CryptoEngine.OLD_CALL_CLIENT]
 * - cleartext ws:// / http:// call URLs are rejected outside loopback test mode
 */
class CallSessionCoordinatorTest {

    private class RecordingMediaBackend : CallMediaBackend {
        val sfuConnects = CopyOnWriteArrayList<Boolean>() // e2ee flag for each connectSfu call
        val sfuEndpoints = CopyOnWriteArrayList<Pair<String, String>>() // (url, token) for each connectSfu call
        var sfuDisconnects = 0
        var sfuConnected = false
        var sfuAudioDesired = true
        var sfuVideoDesired = false
        var sfuAudioVersion = -1L
        var sfuVideoVersion = -1L
        val sfuPublishedMedia = CopyOnWriteArrayList<Pair<Boolean, Boolean>>() // effective (audio, video) published
        var p2pCloses = 0
        var p2pStagedActivations = 0
        val reconcileCalls = CopyOnWriteArrayList<Triple<Boolean, Boolean, Boolean>>() // (audio, video, staged)
        var throwOnNextSfuConnect: Throwable? = null
        var disconnectExistingOnSfuConnectError = false
        var liveConnectedP2PPeers: Set<String>? = null
        var lastFramedPeers: Set<String> = emptySet()
        var lastUnencryptedPeers: Set<String> = emptySet()
        var lastForceOfferPeers: Set<String> = emptySet()
        var p2pSignalsHandled = 0
        var guarded = true
        var immediateStops = 0
        var closes = 0
        var stopped = false
        var tracksActivatedAfterStop = 0
        var sfuCancelled = 0
        val revokedP2PPeers = CopyOnWriteArrayList<String>()
        var sfuParticipants: ((Set<String>) -> Unit)? = null

        override fun setSfuParticipantsListener(listener: ((Set<String>) -> Unit)?) {
            sfuParticipants = listener
        }
        var throwOnNextP2PSignal: Throwable? = null
        var throwOnNextReconcileP2P: Throwable? = null
        var sfuBlock: CompletableDeferred<Unit>? = null
        var sfuEntered: CompletableDeferred<Unit>? = null
        var p2pConnectEntered: CompletableDeferred<Set<String>>? = null
        var p2pConnectGate: CompletableDeferred<Boolean>? = null
        var p2pConnectHandler: (suspend (Set<String>, Long) -> Boolean)? = null
        var p2pSignalReceived: CompletableDeferred<Unit>? = null
        var lastSfuOnDisconnected: ((String) -> Unit)? = null
        var attachedFanout: KeyFanout? = null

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
            if (e2ee) assertNotNull("Encrypted SFU call must attach keyFanout", keyFanout)
            else assertNull("Unencrypted guest SFU call must not attach keyFanout", keyFanout)
            attachedFanout = keyFanout
            if (mediaVersion > sfuAudioVersion) {
                sfuAudioDesired = audioEnabled
                sfuAudioVersion = mediaVersion
            }
            if (mediaVersion > sfuVideoVersion) {
                sfuVideoDesired = videoEnabled
                sfuVideoVersion = mediaVersion
            }
            sfuEntered?.complete(Unit)
            try {
                sfuBlock?.await()
            } catch (ce: kotlinx.coroutines.CancellationException) {
                sfuCancelled++
                throw ce
            }
            val err = throwOnNextSfuConnect
            if (err != null) {
                throwOnNextSfuConnect = null
                if (disconnectExistingOnSfuConnectError) {
                    sfuConnected = false
                }
                throw err
            }
            val effectiveAudio = sfuAudioDesired
            val effectiveVideo = sfuVideoDesired
            if (stopped && (effectiveAudio || effectiveVideo)) {
                tracksActivatedAfterStop++
            }
            sfuPublishedMedia += effectiveAudio to effectiveVideo
            sfuConnected = true
            lastSfuOnDisconnected = onDisconnected
            sfuEndpoints += url to token
            sfuConnects += e2ee
        }

        fun simulateUnexpectedSfuDisconnect(reason: String = "SERVER_SHUTDOWN") {
            sfuConnected = false
            val cb = lastSfuOnDisconnected
            lastSfuOnDisconnected = null
            cb?.invoke(reason)
        }

        override suspend fun disconnectSfu() {
            sfuConnected = false
            sfuDisconnects++
        }

        override fun isSfuConnected(): Boolean = sfuConnected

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
        ) {
            val err = throwOnNextReconcileP2P
            if (err != null) {
                throwOnNextReconcileP2P = null
                throw err
            }
            reconcileCalls += Triple(audioEnabled, videoEnabled, staged)
            if (keyFanout != null) attachedFanout = keyFanout
            lastFramedPeers = framedPeerIds
            lastUnencryptedPeers = unencryptedPeerIds
            lastForceOfferPeers = forceOfferPeerIds
        }

        override suspend fun activateStagedP2P() {
            p2pStagedActivations++
        }

        override suspend fun handleP2PSignal(
            fromPeerId: String,
            kind: CallSignalKind,
            payload: Any?,
            framed: Boolean,
            sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
        ) {
            val err = throwOnNextP2PSignal
            if (err != null) {
                throwOnNextP2PSignal = null
                throw err
            }
            p2pSignalsHandled++
            p2pSignalReceived?.complete(Unit)
        }

        override suspend fun resendUnansweredP2POffers(
            myPeerId: String,
            peers: List<CallPeer>,
            sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
        ) {
            resentTo += peers.map { it.peerId }
        }

        val resentTo = CopyOnWriteArrayList<List<String>>()
        val audioUpdates = CopyOnWriteArrayList<Boolean>()
        val videoUpdates = CopyOnWriteArrayList<Boolean>()
        var toggleDelayMs = 0L
        var audioEntered: CompletableDeferred<Unit>? = null
        var audioBlock: CompletableDeferred<Unit>? = null
        var throwOnAudioEnable: Throwable? = null
        var throwOnVideoEnable: Throwable? = null

        override suspend fun closeAllP2P() {
            p2pCloses++
        }

        override suspend fun awaitP2PConnected(peerIds: Set<String>, timeoutMs: Long): Boolean {
            p2pConnectHandler?.let { return it(peerIds, timeoutMs) }
            p2pConnectEntered?.complete(peerIds)
            val gate = p2pConnectGate ?: return true
            return kotlinx.coroutines.withTimeoutOrNull(timeoutMs) { gate.await() } == true
        }

        override fun areP2PPeersConnected(peerIds: Set<String>): Boolean {
            val live = liveConnectedP2PPeers ?: return true
            return peerIds.all { it in live }
        }
        override fun allActiveP2PLinksGuarded(): Boolean = guarded
        override suspend fun setLocalAudioEnabled(enabled: Boolean, mediaVersion: Long) {
            audioEntered?.complete(Unit)
            audioBlock?.await()
            if (mediaVersion > 0L && mediaVersion < sfuAudioVersion) return
            if (enabled) throwOnAudioEnable?.let { throw it }
            if (toggleDelayMs > 0L) delay(toggleDelayMs)
            sfuAudioDesired = enabled
            if (mediaVersion >= sfuAudioVersion) sfuAudioVersion = mediaVersion
            audioUpdates += enabled
        }
        override suspend fun setLocalVideoEnabled(enabled: Boolean, mediaVersion: Long) {
            if (mediaVersion > 0L && mediaVersion < sfuVideoVersion) return
            if (enabled) throwOnVideoEnable?.let { throw it }
            if (toggleDelayMs > 0L) delay(toggleDelayMs)
            sfuVideoDesired = enabled
            if (mediaVersion >= sfuVideoVersion) sfuVideoVersion = mediaVersion
            videoUpdates += enabled
        }
        override suspend fun switchCamera() = Unit
        override fun setSpeakerphoneEnabled(enabled: Boolean) = Unit
        override fun stopCaptureImmediately() {
            stopped = true
            immediateStops++
        }
        override fun revokeP2PPeersImmediately(peerIds: Set<String>) {
            revokedP2PPeers.addAll(peerIds)
        }
        override suspend fun close() {
            stopped = true
            closes++
        }
    }

    private class FakeTransport : CallSignalTransport {
        val sentSignals = CopyOnWriteArrayList<Triple<String, CallSignalKind, Any?>>()
        var migratedEpochs = CopyOnWriteArrayList<Int?>()
        override fun sendCallSignal(roomId: String, callId: String, toPeerId: String, kind: CallSignalKind, data: Any?): Boolean {
            sentSignals += Triple(toPeerId, kind, data)
            return true
        }
        override fun sendCallMedia(roomId: String, callId: String, audio: Boolean, video: Boolean, screenShare: Boolean, protectIp: Boolean) = true
        override fun sendCallMigrated(roomId: String, callId: String, epoch: Int?): Boolean {
            migratedEpochs += epoch
            return true
        }
        override fun sendCallIceFailed(roomId: String, callId: String) = true
        override fun close() = Unit
    }

    private class FakeCallCrypto(
        override val deviceId: String = "DEV_ALICE_001",
        private val openError: Throwable? = null,
    ) : CallCrypto {
        override fun seal(userId: String, deviceId: String, key: CallKey): String =
            JSONObject()
                .put("room_id", key.roomId)
                .put("call_id", key.callId)
                .put("generation", key.generation)
                .put("key", key.key)
                .toString()

        override fun open(fromUserId: String, sealed: String): CallKey {
            openError?.let { throw it }
            val obj = JSONObject(sealed)
            return CallKey(
                roomId = obj.getString("room_id"),
                callId = obj.getString("call_id"),
                generation = obj.getInt("generation"),
                key = obj.getString("key"),
                gone = emptyList(),
            )
        }
    }

    private fun peer(id: String, name: String, guest: Boolean = false) = CallPeer(
        peerId = id,
        userId = id,
        displayName = name,
        isGuest = guest,
        audio = true,
        video = false,
        screenShare = false,
        protectIp = false,
        joinedAtMs = 1L,
    )

    @Test
    fun memberOnlySfuCallIsEncryptedAndAsksNoConsent() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        var latest: CallSnapshot? = null
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = { latest = it },
        )

        val join = CallJoinResponse(
            callWsPath = null,
            callId = "call_sfu_1",
            roomId = "room_1",
            peerId = "alice",
            mode = CallMode.SFU_LIVEKIT,
            epoch = 1,
            sfuSticky = false,
            iceServers = emptyList(),
            livekitUrl = "wss://rtc.example.com",
            livekitToken = "tok",
            livekitRoom = "lk_1",
            peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
        )
        coord.start(join, InitialCallMedia(audio = true, video = false, protectIp = true))

        assertEquals(listOf(true), media.sfuConnects)
        assertNull("Member-only SFU must not ask for consent", latest?.consent)
        assertEquals(CallEncryption.E2EE, latest?.encryption)
        assertTrue(latest?.protectIp == true)
        coord.dispose()
    }

    @Test
    fun anSfuParticipantWhoIsNotOnTheRosterIsFlagged() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        var latest: CallSnapshot? = null
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = { latest = it },
        )
        coord.start(
            CallJoinResponse(
                callWsPath = null,
                callId = "call_unrostered",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = "wss://rtc.example.com",
                livekitToken = "tok",
                livekitRoom = "lk_1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            ),
            InitialCallMedia(audio = true, video = false),
        )
        media.sfuParticipants!!.invoke(setOf("alice", "bob"))
        assertEquals(emptyList<String>(), latest?.unrostered)
        // Someone the roster does not name is connected to the call's media server (§6 Q4).
        media.sfuParticipants!!.invoke(setOf("alice", "bob", "mallory"))
        assertEquals(listOf("mallory"), latest?.unrostered)
        media.sfuParticipants!!.invoke(setOf("alice", "bob"))
        assertEquals(emptyList<String>(), latest?.unrostered)
        coord.dispose()
    }

    @Test
    fun aSendKeyThatCannotBeSetEndsTheCallAndHandsItBack() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val failures = CopyOnWriteArrayList<Pair<Boolean, String>>()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = false,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
            onKeyFailure = { restart, message -> failures += restart to message },
        )
        val peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("carol", "Carol"))
        coord.start(
            CallJoinResponse(
                callWsPath = null,
                callId = "call_key_fatal",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = peers,
            ),
            InitialCallMedia(audio = true, video = false),
        )
        var armed = false
        var sendKey: ByteArray? = null
        media.attachedFanout!!.attach(object : CallKeySink {
            override fun setSendKey(index: Int, rawCallKey: ByteArray) {
                check(!armed) { "the send key could not be set" }
                sendKey = rawCallKey
            }
            override fun suspendSend() = Unit
            override fun setPeerKey(peerId: String, index: Int, rawCallKey: ByteArray) = Unit
            override fun dropPeer(peerId: String) = Unit
        })
        val deadline = System.currentTimeMillis() + 5_000L
        while (sendKey == null && System.currentTimeMillis() < deadline) delay(10)
        assertNotNull(sendKey)
        armed = true
        coord.handleCallState(
            CallState(
                active = true,
                ended = false,
                callId = "call_key_fatal",
                roomId = "room_1",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                sfuAvailable = false,
                livekitUrl = null,
                peers = peers.take(2),
            ),
        )
        val end = System.currentTimeMillis() + 5_000L
        while (failures.isEmpty() && System.currentTimeMillis() < end) delay(10)
        assertEquals(1, failures.size)
        assertFalse("a key failure is not a GEN_MAX restart", failures.single().first)
        assertTrue(failures.single().second.contains("the send key could not be set"))
        assertTrue("media stops at once", media.immediateStops >= 1)
        coord.dispose()
    }

    @Test
    fun guestOnP2PAndSfuHoldsBehindConsentAndReencryptsWhenGuestLeaves() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        var latest: CallSnapshot? = null
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = { latest = it },
        )

        val join = CallJoinResponse(
            callWsPath = null,
            callId = "call_guest_1",
            roomId = "room_1",
            peerId = "alice",
            mode = CallMode.P2P_MESH,
            epoch = 1,
            sfuSticky = false,
            iceServers = emptyList(),
            livekitUrl = null,
            livekitToken = null,
            livekitRoom = null,
            peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("guest_1", "Pat", guest = true)),
        )
        coord.start(join, InitialCallMedia(audio = true, video = false))

        // Guest link must be held, member link framed.
        assertEquals(setOf("bob"), media.lastFramedPeers)
        assertEquals(emptySet<String>(), media.lastUnencryptedPeers)
        assertEquals(CallConsent.GUESTS, latest?.consent)
        assertEquals(CallEncryption.GUESTS, latest?.encryption)
        assertEquals(listOf("Pat"), latest?.guestNames)

        // Incoming offer from held guest must be dropped before consent.
        coord.handleSignalSync(CallSignal("call_guest_1", "room_1", "guest_1", "alice", CallSignalKind.OFFER, JSONObject().put("sdp", "v=0")))
        assertEquals(0, media.p2pSignalsHandled)

        // Escalation to SFU while guest is present holds behind RELAY consent (SFU NOT connected yet).
        coord.handleMigrateSync(
            CallMigratePayload(
                callId = "call_guest_1",
                roomId = "room_1",
                epoch = 2,
                targetMode = CallMode.SFU_LIVEKIT,
                reason = "protect_ip",
                livekitUrl = "wss://rtc.example.com",
                livekitToken = "tok",
                livekitRoom = "lk_1",
                iceServers = emptyList(),
                peers = join.peers,
            ),
        )
        assertTrue("SFU must not connect before user consent when guest is present", media.sfuConnects.isEmpty())
        assertEquals(CallConsent.RELAY, latest?.consent)

        // User explicitly consents -> connects unencrypted relay.
        coord.allowWithoutE2EE()
        assertEquals(listOf(false), media.sfuConnects)
        assertNull(latest?.consent)
        assertEquals(CallEncryption.RELAY, latest?.encryption)

        // Last guest leaves -> automatically reconnects encrypted SFU!
        coord.handleCallStateSync(
            CallState(
                callId = "call_guest_1",
                roomId = "room_1",
                active = true,
                mode = CallMode.SFU_LIVEKIT,
                epoch = 2,
                sfuSticky = false,
                sfuAvailable = true,
                livekitUrl = "wss://rtc.example.com",
                ended = false,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            ),
        )
        assertEquals(listOf(false, true), media.sfuConnects)
        assertEquals(CallEncryption.E2EE, latest?.encryption)
        assertNull(latest?.consent)

        coord.dispose()
    }

    @Test
    fun incompatibleV2ClientNoticeSurfacesWithoutSilentDowngrade() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        var latest: CallSnapshot? = null
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = false,
            crypto = FakeCallCrypto(openError = IncompatibleCallClientException()),
            media = media,
            sharedSocket = { transport },
            onChange = { latest = it },
        )

        val join = CallJoinResponse(
            callWsPath = null,
            callId = "call_v2_test",
            roomId = "room_1",
            peerId = "alice",
            mode = CallMode.P2P_MESH,
            epoch = 1,
            sfuSticky = false,
            iceServers = emptyList(),
            livekitUrl = null,
            livekitToken = null,
            livekitRoom = null,
            peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
        )
        coord.start(join, InitialCallMedia())
        coord.handleSignalSync(
            CallSignal(
                callId = "call_v2_test",
                roomId = "room_1",
                fromPeerId = "bob",
                toPeerId = "alice",
                kind = CallSignalKind.E2EE_KEY,
                payload = JSONObject().put("v", 1).put("t", "key").put("sealed", "v2-payload"),
            ),
        )

        assertEquals(CryptoEngine.OLD_CALL_CLIENT, latest?.notice)
        assertEquals(CallEncryption.E2EE, latest?.encryption)
        assertNull(latest?.consent)
        coord.dispose()
    }

    @Test
    fun secondDeviceOfSameAccountIsNotExcludedAsSelfPeer() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        var latest: CallSnapshot? = null
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = false,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = { latest = it },
        )

        val selfPeer = CallPeer(
            peerId = "peer_alice_phone",
            userId = "alice",
            displayName = "Alice",
            isGuest = false,
            audio = true,
            video = false,
            screenShare = false,
            protectIp = false,
            joinedAtMs = 1L,
        )
        val otherDevicePeer = CallPeer(
            peerId = "peer_alice_desktop",
            userId = "alice",
            displayName = "Alice",
            isGuest = false,
            audio = true,
            video = true,
            screenShare = false,
            protectIp = false,
            joinedAtMs = 2L,
        )
        val join = CallJoinResponse(
            callWsPath = null,
            callId = "call_multi_dev",
            roomId = "room_1",
            peerId = "peer_alice_phone",
            mode = CallMode.P2P_MESH,
            epoch = 1,
            sfuSticky = false,
            iceServers = emptyList(),
            livekitUrl = null,
            livekitToken = null,
            livekitRoom = null,
            peers = listOf(selfPeer, otherDevicePeer),
        )
        coord.start(join, InitialCallMedia(audio = true, video = false))

        assertEquals(2, latest?.tiles?.size)
        assertTrue(
            "Expected second device of same user in tiles, got ${latest?.tiles}",
            latest?.tiles?.any { !it.isLocal && it.id == "peer_alice_desktop" } == true,
        )
        assertTrue(
            "Expected P2P framed reconciliation for second device of same user",
            media.lastFramedPeers.contains("peer_alice_desktop"),
        )
        assertTrue(
            "Expected key-exchange device hello sent to second device of same user",
            transport.sentSignals.any { it.first == "peer_alice_desktop" && it.second == CallSignalKind.E2EE_KEY },
        )
        coord.dispose()
    }

    @Test
    fun socketAndLiveKitUrlValidationRefusesCleartextAndUserinfo() {
        assertEquals(
            "wss://chat.krotri.app/api/v1/ws",
            CallSocket.buildWebSocketUrl("https://chat.krotri.app", "/api/v1/ws", allowLoopbackHttp = false),
        )
        assertEquals(
            "wss://rtc.krotri.app",
            CallSocket.validateLiveKitUrl("wss://rtc.krotri.app", allowLoopbackHttp = false),
        )
        for (bad in listOf(
            "http://chat.krotri.app",
            "http://127.0.0.1:8080",
            "https://user:pass@chat.krotri.app",
        )) {
            try {
                CallSocket.buildWebSocketUrl(bad, "/api/v1/ws", allowLoopbackHttp = false)
                fail("Expected refusal for $bad")
            } catch (_: IllegalArgumentException) {
                // Expected.
            }
        }
        for (badLk in listOf("ws://rtc.krotri.app", "ws://127.0.0.1:7880", "wss://user:pass@rtc.krotri.app")) {
            try {
                CallSocket.validateLiveKitUrl(badLk, allowLoopbackHttp = false)
                fail("Expected refusal for $badLk")
            } catch (_: IllegalArgumentException) {
                // Expected.
            }
        }
        // Loopback allowed ONLY when explicit test flag is enabled.
        assertEquals(
            "ws://127.0.0.1:7880",
            CallSocket.validateLiveKitUrl("ws://127.0.0.1:7880", allowLoopbackHttp = true),
        )
        assertFalse(E2eeId.encodeBase64(ByteArray(32) { 1 }).isEmpty())
    }

    @Test
    fun disposeStopsCaptureAndRevokesKeysBeforeBlockedTransitionCompletes() = runBlocking {
        val media = RecordingMediaBackend()
        val sfuEntered = kotlinx.coroutines.CompletableDeferred<Unit>()
        val sfuRelease = kotlinx.coroutines.CompletableDeferred<Unit>()
        media.sfuEntered = sfuEntered
        media.sfuBlock = sfuRelease

        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )

        val join = CallJoinResponse(
            callWsPath = null,
            callId = "call_close_during_sfu",
            roomId = "room_1",
            peerId = "alice",
            mode = CallMode.SFU_LIVEKIT,
            epoch = 1,
            sfuSticky = true,
            iceServers = emptyList(),
            livekitUrl = "wss://rtc.example.com",
            livekitToken = "tok",
            livekitRoom = "lk_room",
            peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
        )

        // Start SFU join in background; it holds transitionMutex while blocked inside connectSfu.
        val startJob = launch(Dispatchers.Default) {
            coord.start(join, InitialCallMedia(audio = true, video = true))
        }
        sfuEntered.await()
        val probeCipher = CallFrameCipher()
        media.attachedFanout?.attach(probeCipher)

        // Dispose concurrently while transitionMutex is still held by startJob.
        val disposeJob = launch(Dispatchers.Default) {
            coord.dispose()
        }

        // Capture stop and key revocation must occur IMMEDIATELY before sfuRelease completes.
        val deadline = System.currentTimeMillis() + 5_000L
        while (media.immediateStops == 0 && System.currentTimeMillis() < deadline) {
            delay(10)
        }
        assertTrue(
            "Expected stopCaptureImmediately() before blocked SFU transition completed",
            media.immediateStops >= 1,
        )
        assertNull(
            "Expected send key revoked immediately before blocked SFU transition completed",
            probeCipher.encryptOutgoing(CallMediaKind.AUDIO, ByteArray(16) { 1 }),
        )

        sfuRelease.complete(Unit)
        startJob.join()
        disposeJob.join()
        assertTrue("Expected media.close() to complete after transition released", media.closes >= 1)
    }

    @Test
    fun disposeSurvivesCallerCancellationWhileTransitionBlocked() = runBlocking {
        val media = RecordingMediaBackend()
        val sfuEntered = CompletableDeferred<Unit>()
        val sfuRelease = CompletableDeferred<Unit>()
        media.sfuEntered = sfuEntered
        media.sfuBlock = sfuRelease

        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )

        val join = CallJoinResponse(
            callWsPath = null,
            callId = "call_cancel_dispose",
            roomId = "room_1",
            peerId = "alice",
            mode = CallMode.SFU_LIVEKIT,
            epoch = 1,
            sfuSticky = true,
            iceServers = emptyList(),
            livekitUrl = "wss://rtc.example.com",
            livekitToken = "tok",
            livekitRoom = "lk_room",
            peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
        )

        val startJob = launch(Dispatchers.Default) {
            coord.start(join, InitialCallMedia(audio = true, video = true))
        }
        sfuEntered.await()

        // Launch hang-up disposal, wait until immediate capture stop runs, then cancel the caller
        // (simulating Activity recreation) while transitionMutex is still held.
        val callerJob = launch(Dispatchers.Default) {
            coord.dispose()
        }
        val stopDeadline = System.currentTimeMillis() + 5_000L
        while (media.immediateStops == 0 && System.currentTimeMillis() < stopDeadline) {
            delay(10)
        }
        assertTrue("Expected immediate capture stop before caller cancellation", media.immediateStops >= 1)

        callerJob.cancel()
        sfuRelease.complete(Unit)
        startJob.join()
        callerJob.join()

        // Because dispose() runs its mutex-protected close in NonCancellable, media.close() must still run.
        val closeDeadline = System.currentTimeMillis() + 5_000L
        while (media.closes == 0 && System.currentTimeMillis() < closeDeadline) {
            delay(10)
        }
        assertTrue("Expected media.close() to complete despite caller cancellation", media.closes >= 1)
    }

    @Test
    fun malformedP2PSignalExceptionIsContainedAndSubsequentSignallingWorks() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val uncaught = CopyOnWriteArrayList<Throwable>()
        val parentScope = kotlinx.coroutines.CoroutineScope(
            kotlinx.coroutines.SupervisorJob() +
                Dispatchers.Default +
                kotlinx.coroutines.CoroutineExceptionHandler { _, t -> uncaught += t },
        )
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = false,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
            parentScope = parentScope,
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_bad_sdp",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))

            // First incoming signal triggers a WebRTC SDP negotiation exception.
            media.throwOnNextP2PSignal = IllegalStateException("Malformed SDP rejected by WebRTC")
            coord.handleSignal(
                CallSignal(
                    callId = "call_bad_sdp",
                    roomId = "room_1",
                    fromPeerId = "bob",
                    toPeerId = "alice",
                    kind = CallSignalKind.OFFER,
                    payload = JSONObject().put("sdp", "v=invalid"),
                ),
            )
            // Subsequent valid signal must still be delivered and handled cleanly.
            coord.handleSignal(
                CallSignal(
                    callId = "call_bad_sdp",
                    roomId = "room_1",
                    fromPeerId = "bob",
                    toPeerId = "alice",
                    kind = CallSignalKind.ICE,
                    payload = JSONObject().put("candidate", "candidate:1 1 udp 1 127.0.0.1 9 typ host"),
                ),
            )
            val deadline = System.currentTimeMillis() + 5_000L
            while (media.p2pSignalsHandled < 1 && System.currentTimeMillis() < deadline) {
                delay(15)
            }
            assertEquals("Expected subsequent valid signal to succeed after malformed SDP", 1, media.p2pSignalsHandled)
            assertTrue("No uncaught exception should escape handleSignal: $uncaught", uncaught.isEmpty())
        } finally {
            coord.dispose()
            parentScope.cancel()
        }
    }

    @Test
    fun protectIpRequestInP2PStartsTimeoutAndClearsPending() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        var latest: CallSnapshot? = null
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = { latest = it },
            protectIpTimeoutMs = 50L,
        )
        val join = CallJoinResponse(
            callWsPath = null,
            callId = "call_hideip_timeout",
            roomId = "room_1",
            peerId = "alice",
            mode = CallMode.P2P_MESH,
            epoch = 1,
            sfuSticky = false,
            iceServers = emptyList(),
            livekitUrl = null,
            livekitToken = null,
            livekitRoom = null,
            peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
        )
        coord.start(join, InitialCallMedia(audio = true, video = false))
        coord.toggleProtectIp()
        assertTrue(latest?.protectIpPending == true)
        val deadline = System.currentTimeMillis() + 5_000L
        while (latest?.protectIpPending == true && System.currentTimeMillis() < deadline) {
            delay(15)
        }
        assertFalse("Expected protectIpPending to clear after timeout", latest?.protectIpPending == true)
        assertTrue(
            "Expected timeout notice when relay migration never arrived, got '${latest?.notice}'",
            latest?.notice?.contains("Could not switch to relay") == true,
        )
        coord.dispose()
    }

    @Test
    fun abortDuringConsentedGuestRelayCancelsCallerOperationAndActivatesNoTracks() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        val join = CallJoinResponse(
            callWsPath = null,
            callId = "call_guest_abort",
            roomId = "room_1",
            peerId = "alice",
            mode = CallMode.SFU_LIVEKIT,
            epoch = 1,
            sfuSticky = false,
            iceServers = emptyList(),
            livekitUrl = "wss://livekit.example",
            livekitToken = "tok",
            livekitRoom = "r1",
            peers = listOf(peer("alice", "Alice"), peer("guest_1", "Guest", guest = true)),
        )
        coord.start(join, InitialCallMedia(audio = true, video = true))
        // Relay is held pending guest consent.
        assertEquals(CallConsent.RELAY, coord.currentSnapshot().consent)

        val sfuEntered = CompletableDeferred<Unit>()
        val sfuBlock = CompletableDeferred<Unit>()
        media.sfuEntered = sfuEntered
        media.sfuBlock = sfuBlock

        // Run allowWithoutE2EE() from an external caller coroutine (outside coordJob).
        val consentJob = launch(Dispatchers.Default) {
            coord.allowWithoutE2EE()
        }
        sfuEntered.await()

        // Abort/dispose while the consented guest relay handshake is still blocked.
        coord.dispose()
        consentJob.join()

        assertTrue("Expected immediate capture stop", media.immediateStops >= 1)
        assertTrue("Expected in-flight guest relay connectSfu to be cancelled on abort", media.sfuCancelled >= 1)
        assertEquals("No track may activate after abort", 0, media.tracksActivatedAfterStop)
        assertTrue("No SFU connection should complete after abort", media.sfuConnects.isEmpty())
        assertTrue("Expected media.close() to complete", media.closes >= 1)
    }

    @Test
    fun participantRemovalDuringBlockedSfuMigrationImmediatelyRevokesSendKeyAndP2PLink() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        val join = CallJoinResponse(
            callWsPath = null,
            callId = "call_mig_depart",
            roomId = "room_1",
            peerId = "alice",
            mode = CallMode.P2P_MESH,
            epoch = 1,
            sfuSticky = false,
            iceServers = emptyList(),
            livekitUrl = null,
            livekitToken = null,
            livekitRoom = null,
            peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("carol", "Carol")),
        )
        coord.start(join, InitialCallMedia(audio = true, video = false))

        var currentSendKey: ByteArray? = null
        var sendSuspends = 0
        val observerSink = object : CallKeySink {
            override fun setSendKey(index: Int, rawCallKey: ByteArray) {
                currentSendKey = rawCallKey.copyOf()
            }
            override fun suspendSend() {
                currentSendKey = null
                sendSuspends++
            }
            override fun setPeerKey(peerId: String, index: Int, rawCallKey: ByteArray) = Unit
            override fun dropPeer(peerId: String) = Unit
        }
        media.attachedFanout!!.attach(observerSink)
        val keyWaitDeadline = System.currentTimeMillis() + 5_000L
        while (currentSendKey == null && System.currentTimeMillis() < keyWaitDeadline) {
            delay(10)
        }
        assertNotNull("Expected active send key before migration", currentSendKey)

        val previousSendKey = currentSendKey!!.copyOf()

        // Start SFU migration and block it inside connectSfu (holding transitionMutex).
        val sfuEntered = CompletableDeferred<Unit>()
        val sfuBlock = CompletableDeferred<Unit>()
        media.sfuEntered = sfuEntered
        media.sfuBlock = sfuBlock
        coord.handleMigrate(
            CallMigratePayload(
                callId = "call_mig_depart",
                roomId = "room_1",
                targetMode = CallMode.SFU_LIVEKIT,
                epoch = 2,
                reason = "hide_ip",
                livekitUrl = "wss://livekit.example",
                livekitToken = "tok",
                livekitRoom = "r1",
                iceServers = emptyList(),
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("carol", "Carol")),
            ),
        )
        sfuEntered.await()

        // While SFU migration is still blocked, Bob leaves the call.
        coord.handleCallState(
            CallState(
                active = true,
                ended = false,
                callId = "call_mig_depart",
                roomId = "room_1",
                mode = CallMode.P2P_MESH,
                epoch = 2,
                sfuSticky = false,
                sfuAvailable = true,
                livekitUrl = null,
                peers = listOf(peer("alice", "Alice"), peer("carol", "Carol")),
            ),
        )

        // BEFORE releasing the blocked SFU migration, the previous send key MUST already be revoked
        // (suspended and/or rotated to a fresh key excluding Bob) and Bob's P2P link MUST be closed.
        assertTrue("Expected immediate suspendSend before migration completes", sendSuspends >= 1)
        val afterKey = currentSendKey
        assertTrue(
            "Previous send key must be unusable before migration completes",
            afterKey == null || !previousSendKey.contentEquals(afterKey),
        )
        assertTrue("Departed peer Bob must have its P2P link revoked immediately", "bob" in media.revokedP2PPeers)

        sfuBlock.complete(Unit)
        coord.dispose()
    }

    @Test
    fun callEndedDuringBlockedSfuMigrationImmediatelyAbortsAndCallsOnEnded() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val endedDeferred = CompletableDeferred<Unit>()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
            onEnded = { endedDeferred.complete(Unit) },
        )
        val join = CallJoinResponse(
            callWsPath = null,
            callId = "call_mig_end",
            roomId = "room_1",
            peerId = "alice",
            mode = CallMode.P2P_MESH,
            epoch = 1,
            sfuSticky = false,
            iceServers = emptyList(),
            livekitUrl = null,
            livekitToken = null,
            livekitRoom = null,
            peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
        )
        coord.start(join, InitialCallMedia(audio = true, video = false))

        val sfuEntered = CompletableDeferred<Unit>()
        val sfuBlock = CompletableDeferred<Unit>()
        media.sfuEntered = sfuEntered
        media.sfuBlock = sfuBlock
        coord.handleMigrate(
            CallMigratePayload(
                callId = "call_mig_end",
                roomId = "room_1",
                targetMode = CallMode.SFU_LIVEKIT,
                epoch = 2,
                reason = "hide_ip",
                livekitUrl = "wss://livekit.example",
                livekitToken = "tok",
                livekitRoom = "r1",
                iceServers = emptyList(),
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            ),
        )
        sfuEntered.await()

        // Call terminates while SFU migration is still blocked.
        coord.handleCallState(
            CallState(
                active = false,
                ended = true,
                callId = "call_mig_end",
                roomId = "room_1",
                mode = CallMode.P2P_MESH,
                epoch = 2,
                sfuSticky = false,
                sfuAvailable = true,
                livekitUrl = null,
                peers = emptyList(),
            ),
        )

        // Immediate abort must stop capture and cancel the blocked migration BEFORE sfuBlock completes.
        assertTrue("Expected immediate capture stop on call end", media.immediateStops >= 1)
        kotlinx.coroutines.withTimeout(5_000L) { endedDeferred.await() }
        assertTrue("Expected media.close() to complete on call end", media.closes >= 1)
        assertTrue("Expected blocked SFU connect to cancel on call end", media.sfuCancelled >= 1)
    }

    @Test
    fun rapidVideoAndAudioTogglesApplyToBackendInSnapshotOrder() = runBlocking {
        val media = RecordingMediaBackend().apply { toggleDelayMs = 10L }
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = false,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_toggle_order",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))

            val videoJobs = (1..6).map { launch(Dispatchers.Default) { coord.toggleVideo() } }
            val audioJobs = (1..6).map { launch(Dispatchers.Default) { coord.toggleAudio() } }
            videoJobs.forEach { it.join() }
            audioJobs.forEach { it.join() }

            assertEquals("Expected strict alternating video updates", listOf(true, false, true, false, true, false), media.videoUpdates)
            assertEquals("Expected strict alternating audio updates", listOf(false, true, false, true, false, true), media.audioUpdates)
            assertEquals("Final backend video state must match snapshot", coord.currentSnapshot().video, media.videoUpdates.last())
            assertEquals("Final backend audio state must match snapshot", coord.currentSnapshot().audio, media.audioUpdates.last())
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun reconnectRecoveryIntoSfuReconcilesPendingProtectIpAndClearsTimer() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            rejoin = { _, _, _, _ ->
                CallJoinResponse(
                    callWsPath = null,
                    callId = "call_recover_sfu",
                    roomId = "room_1",
                    peerId = "alice",
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 2,
                    sfuSticky = true,
                    iceServers = emptyList(),
                    livekitUrl = "wss://livekit.example",
                    livekitToken = "tok2",
                    livekitRoom = "r1",
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                )
            },
            onChange = {},
            protectIpTimeoutMs = 5_000L,
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_recover_sfu",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false, protectIp = true))
            assertTrue("Expected protectIpPending while waiting for relay", coord.currentSnapshot().protectIpPending)
            assertFalse("Expected protectIp false before SFU", coord.currentSnapshot().protectIp)

            coord.handleSharedSocketReconnect()

            val snap = coord.currentSnapshot()
            assertEquals(CallMode.SFU_LIVEKIT, snap.mode)
            assertTrue("Expected protectIp true after recovering into SFU", snap.protectIp)
            assertFalse("Expected protectIpPending cleared after recovering into SFU", snap.protectIpPending)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun toggleDuringInFlightSfuTransitionReappliesLatestMediaState() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_toggle_race",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))

            val sfuEntered = CompletableDeferred<Unit>()
            val sfuBlock = CompletableDeferred<Unit>()
            media.sfuEntered = sfuEntered
            media.sfuBlock = sfuBlock

            // Start SFU migration (captures audio=true, video=false).
            val migJob = launch(Dispatchers.Default) {
                coord.handleMigrateSync(
                    CallMigratePayload(
                        callId = "call_toggle_race",
                        roomId = "room_1",
                        targetMode = CallMode.SFU_LIVEKIT,
                        epoch = 2,
                        reason = "hide_ip",
                        livekitUrl = "wss://livekit.example",
                        livekitToken = "tok",
                        livekitRoom = "r1",
                        iceServers = emptyList(),
                        peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                    ),
                )
            }
            sfuEntered.await()

            // Toggle video ON and audio OFF while connectSfu is still in flight with stale flags.
            coord.toggleVideo()
            coord.toggleAudio()
            assertEquals(listOf(true), media.videoUpdates)
            assertEquals(listOf(false), media.audioUpdates)

            // Let connectSfu finish with its stale (audio=true, video=false); post-transition sync
            // must reapply the latest desired flags (audio=false, video=true).
            sfuBlock.complete(Unit)
            migJob.join()

            assertEquals("Expected backend video to be reapplied to true after SFU connect", true, media.videoUpdates.last())
            assertEquals("Expected backend audio to be reapplied to false after SFU connect", false, media.audioUpdates.last())
            assertTrue("Expected reapplied video update after SFU connect", media.videoUpdates.size >= 2)
            assertTrue("Expected reapplied audio update after SFU connect", media.audioUpdates.size >= 2)
            assertEquals(coord.currentSnapshot().video, media.videoUpdates.last())
            assertEquals(coord.currentSnapshot().audio, media.audioUpdates.last())
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun cancelledMuteCallerStillDisablesAudioAndMatchesSnapshot() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = false,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_mute_cancel",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            assertTrue(coord.currentSnapshot().audio)

            val audioEntered = CompletableDeferred<Unit>()
            val audioBlock = CompletableDeferred<Unit>()
            media.audioEntered = audioEntered
            media.audioBlock = audioBlock

            // Simulate UI caller starting mute while backend mutex is held.
            val muteCaller = launch(Dispatchers.Default) {
                coord.toggleAudio()
            }
            audioEntered.await()
            // Before backend disable completes, snapshot must still report audio enabled (not lied).
            assertTrue("Snapshot must not report muted before backend disable completes", coord.currentSnapshot().audio)

            // Activity recreation cancels the UI caller coroutine while backend mutex is still held.
            muteCaller.cancel()
            muteCaller.join()

            // Release the backend mutex: the coordinator-scoped mute must finish and commit snapshot.
            audioBlock.complete(Unit)
            val deadline = System.currentTimeMillis() + 5_000L
            while ((media.audioUpdates.isEmpty() || coord.currentSnapshot().audio) && System.currentTimeMillis() < deadline) {
                delay(10)
            }

            assertEquals("Expected backend audio disable to complete despite caller cancellation", listOf(false), media.audioUpdates)
            assertFalse("Expected snapshot audio to match disabled backend state", coord.currentSnapshot().audio)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun newerCallStateAdvancesEpochAndRejectsOlderDelayedMigration() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_epoch_check",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = true,
                iceServers = emptyList(),
                livekitUrl = "wss://livekit.example",
                livekitToken = "tok1",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            assertEquals(CallMode.SFU_LIVEKIT, coord.currentSnapshot().mode)

            // Accept a newer CallState at epoch 3.
            coord.handleCallStateSync(
                CallState(
                    callId = "call_epoch_check",
                    roomId = "room_1",
                    active = true,
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 3,
                    sfuSticky = true,
                    sfuAvailable = true,
                    livekitUrl = "wss://livekit.example",
                    ended = false,
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )

            // A delayed migration from obsolete epoch 2 must be rejected and NOT step down to P2P.
            val disconnectsBefore = media.sfuDisconnects
            coord.handleMigrateSync(
                CallMigratePayload(
                    callId = "call_epoch_check",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.P2P_MESH,
                    reason = "step_down",
                    livekitUrl = null,
                    livekitToken = null,
                    livekitRoom = null,
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )

            assertEquals("Obsolete epoch-2 migration must not change mode", CallMode.SFU_LIVEKIT, coord.currentSnapshot().mode)
            assertEquals("Obsolete migration must not disconnect SFU", disconnectsBefore, media.sfuDisconnects)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun muteAndVideoOffDuringSfuToP2PHandoffLeaveP2PTracksDisabledAfterSfuDisconnect() = runBlocking {
        val awaitEntered = CompletableDeferred<Unit>()
        val awaitRelease = CompletableDeferred<Boolean>()

        // Dual-transport fake verifying staged P2P tracks remain muted/off during SFU-to-P2P
        // handoff and stay disabled after cutover when muted/camera-off while SFU was active.
        val dualBackend = object : CallMediaBackend {
            var sfuActive = false
            var sfuAudio = false
            var sfuVideo = false
            var p2pAudio = false
            var p2pVideo = false
            var p2pStaged = false
            var p2pEverEnabledAudio = false
            var p2pEverEnabledVideo = false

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
                sfuActive = true
                sfuAudio = audioEnabled
                sfuVideo = videoEnabled
            }

            override suspend fun disconnectSfu() {
                sfuActive = false
                sfuAudio = false
                sfuVideo = false
            }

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
            ) {
                p2pStaged = staged
                p2pAudio = audioEnabled
                p2pVideo = videoEnabled
                if (audioEnabled) p2pEverEnabledAudio = true
                if (videoEnabled) p2pEverEnabledVideo = true
            }

            override suspend fun awaitP2PConnected(peerIds: Set<String>, timeoutMs: Long): Boolean {
                awaitEntered.complete(Unit)
                return awaitRelease.await()
            }

            override suspend fun activateStagedP2P() {
                p2pStaged = false
            }

            override suspend fun handleP2PSignal(
                fromPeerId: String,
                kind: CallSignalKind,
                payload: Any?,
                framed: Boolean,
                sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
            ) = Unit

            override suspend fun resendUnansweredP2POffers(
                myPeerId: String,
                peers: List<CallPeer>,
                sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
            ) = Unit

            override suspend fun closeAllP2P() {
                p2pStaged = false
                p2pAudio = false
                p2pVideo = false
            }

            override fun allActiveP2PLinksGuarded(): Boolean = true

            override suspend fun setLocalAudioEnabled(enabled: Boolean, mediaVersion: Long) {
                if (sfuActive) {
                    sfuAudio = enabled
                } else {
                    p2pAudio = enabled
                    if (enabled) p2pEverEnabledAudio = true
                }
            }

            override suspend fun setLocalVideoEnabled(enabled: Boolean, mediaVersion: Long) {
                if (sfuActive) {
                    sfuVideo = enabled
                } else {
                    p2pVideo = enabled
                    if (enabled) p2pEverEnabledVideo = true
                }
            }

            override suspend fun switchCamera() = Unit
            override fun setSpeakerphoneEnabled(enabled: Boolean) = Unit
            override suspend fun close() {
                disconnectSfu()
                closeAllP2P()
            }
        }

        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = dualBackend,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_handoff_mute",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = "wss://livekit.example",
                livekitToken = "tok1",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = true))
            assertTrue(dualBackend.sfuActive && dualBackend.sfuAudio && dualBackend.sfuVideo)

            val stepDownJob = launch(Dispatchers.Default) {
                coord.handleMigrateSync(
                    CallMigratePayload(
                        callId = "call_handoff_mute",
                        roomId = "room_1",
                        epoch = 2,
                        targetMode = CallMode.P2P_MESH,
                        reason = "step_down",
                        livekitUrl = null,
                        livekitToken = null,
                        livekitRoom = null,
                        iceServers = emptyList(),
                        peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                    ),
                )
            }
            awaitEntered.await()
            assertTrue("Candidate P2P must be staged during handoff", dualBackend.p2pStaged)
            assertFalse("Candidate P2P audio must stay muted while SFU is active", dualBackend.p2pAudio)
            assertFalse("Candidate P2P video must stay off while SFU owns camera", dualBackend.p2pVideo)

            // Mute audio and disable camera while SFU is still connected and P2P ICE is in flight.
            coord.toggleAudio()
            coord.toggleVideo()
            assertFalse(dualBackend.sfuAudio)
            assertFalse(dualBackend.sfuVideo)

            awaitRelease.complete(true)
            stepDownJob.join()

            assertFalse("SFU must be disconnected after step-down", dualBackend.sfuActive)
            assertFalse("P2P must be promoted from staged after step-down", dualBackend.p2pStaged)
            assertFalse("P2P audio track must be disabled after SFU disconnect", dualBackend.p2pAudio)
            assertFalse("P2P video track must be disabled after SFU disconnect", dualBackend.p2pVideo)
            assertFalse("P2P audio must never have been enabled during or after muted handoff", dualBackend.p2pEverEnabledAudio)
            assertFalse("P2P video must never have been enabled during or after video-off handoff", dualBackend.p2pEverEnabledVideo)
            assertFalse("Snapshot audio must be disabled", coord.currentSnapshot().audio)
            assertFalse("Snapshot video must be disabled", coord.currentSnapshot().video)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun sharedSocketSfuCallFollowsNewerEpochSfuReplacementMigration() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null, // shared socket
                callId = "call_sfu_replace",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = true,
                iceServers = emptyList(),
                livekitUrl = "wss://lk1.example",
                livekitToken = "tok1",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            assertEquals(listOf("wss://lk1.example" to "tok1"), media.sfuEndpoints.toList())

            // Same-epoch duplicate migration must be ignored.
            coord.handleMigrateSync(
                CallMigratePayload(
                    callId = "call_sfu_replace",
                    roomId = "room_1",
                    epoch = 1,
                    targetMode = CallMode.SFU_LIVEKIT,
                    reason = "duplicate",
                    livekitUrl = "wss://lk-dup.example",
                    livekitToken = "tok-dup",
                    livekitRoom = "r1",
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )
            assertEquals(listOf("wss://lk1.example" to "tok1"), media.sfuEndpoints.toList())

            // Newer-epoch SFU replacement on a shared socket must reconnect to the new endpoint.
            coord.handleMigrateSync(
                CallMigratePayload(
                    callId = "call_sfu_replace",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.SFU_LIVEKIT,
                    reason = "relay_replacement",
                    livekitUrl = "wss://lk2.example",
                    livekitToken = "tok2",
                    livekitRoom = "r2",
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )
            assertEquals(
                listOf("wss://lk1.example" to "tok1", "wss://lk2.example" to "tok2"),
                media.sfuEndpoints.toList(),
            )
            assertEquals(CallMode.SFU_LIVEKIT, coord.currentSnapshot().mode)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun callStateBeforeSfuReplacementMigrationStillAppliesReplacement() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_state_before_mig",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = true,
                iceServers = emptyList(),
                livekitUrl = "wss://lk1.example",
                livekitToken = "tok1",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            assertEquals(listOf("wss://lk1.example" to "tok1"), media.sfuEndpoints.toList())

            // Deliver newer CallState (epoch 2) BEFORE its SFU replacement migration (epoch 2).
            coord.handleCallStateSync(
                CallState(
                    callId = "call_state_before_mig",
                    roomId = "room_1",
                    active = true,
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 2,
                    sfuSticky = true,
                    sfuAvailable = true,
                    livekitUrl = "wss://lk2.example",
                    ended = false,
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )

            // The epoch-2 SFU replacement migration has not been applied yet and MUST reconnect to lk2.
            coord.handleMigrateSync(
                CallMigratePayload(
                    callId = "call_state_before_mig",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.SFU_LIVEKIT,
                    reason = "relay_replacement",
                    livekitUrl = "wss://lk2.example",
                    livekitToken = "tok2",
                    livekitRoom = "r2",
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )
            assertEquals(
                listOf("wss://lk1.example" to "tok1", "wss://lk2.example" to "tok2"),
                media.sfuEndpoints.toList(),
            )

            // A duplicate epoch-2 migration AFTER it was applied must be ignored.
            coord.handleMigrateSync(
                CallMigratePayload(
                    callId = "call_state_before_mig",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.SFU_LIVEKIT,
                    reason = "duplicate_after_apply",
                    livekitUrl = "wss://lk-dup.example",
                    livekitToken = "tok-dup",
                    livekitRoom = "r2",
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )
            assertEquals(
                listOf("wss://lk1.example" to "tok1", "wss://lk2.example" to "tok2"),
                media.sfuEndpoints.toList(),
            )
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun delayedTerminationForPreviousCallIdDoesNotAbortCurrentCall() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        var endedCount = 0
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = false,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
            onEnded = { endedCount++ },
        )
        try {
            val replacementJoin = CallJoinResponse(
                callWsPath = null, // shared socket
                callId = "call_new_2",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(replacementJoin, InitialCallMedia(audio = true, video = false))

            // Deliver a delayed termination event from the previous call in the same room.
            coord.handleCallStateSync(
                CallState(
                    callId = "call_old_1",
                    roomId = "room_1",
                    active = false,
                    mode = CallMode.P2P_MESH,
                    epoch = 5,
                    sfuSticky = false,
                    sfuAvailable = false,
                    livekitUrl = null,
                    ended = true,
                    peers = emptyList(),
                ),
            )

            assertEquals("Delayed termination for previous call must not end current call", 0, endedCount)
            assertEquals("Delayed termination for previous call must not stop capture", 0, media.immediateStops)
            assertEquals("Delayed termination for previous call must not close media", 0, media.closes)
            assertEquals("call_new_2", coord.currentSnapshot().callId)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun delayedMigrationForPreviousCallIdIsRejected() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val replacementJoin = CallJoinResponse(
                callWsPath = null, // shared socket
                callId = "call_new_2",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(replacementJoin, InitialCallMedia(audio = true, video = false))

            // Deliver a delayed SFU migration belonging to a previous call in the same room.
            coord.handleMigrateSync(
                CallMigratePayload(
                    callId = "call_old_1",
                    roomId = "room_1",
                    epoch = 5,
                    targetMode = CallMode.SFU_LIVEKIT,
                    reason = "escalating",
                    livekitUrl = "wss://lk-old.example",
                    livekitToken = "tok-old",
                    livekitRoom = "r-old",
                    iceServers = listOf(CallIceServer(listOf("turn:old.example"))),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )

            assertTrue("Stale migration for previous call must not connect SFU", media.sfuEndpoints.isEmpty())
            assertEquals("Active call must remain in P2P_MESH", CallMode.P2P_MESH, coord.currentSnapshot().mode)
            assertEquals("Active callId must remain unchanged", "call_new_2", coord.currentSnapshot().callId)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun delayedActiveCallStateForPreviousCallIdIsRejected() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = false,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val replacementJoin = CallJoinResponse(
                callWsPath = null, // shared socket
                callId = "call_new_2",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(replacementJoin, InitialCallMedia(audio = true, video = false))

            // Deliver a delayed ACTIVE CallState from the previous call in the same room.
            coord.handleCallStateSync(
                CallState(
                    callId = "call_old_1",
                    roomId = "room_1",
                    active = true,
                    mode = CallMode.P2P_MESH,
                    epoch = 5,
                    sfuSticky = true,
                    sfuAvailable = false,
                    livekitUrl = null,
                    ended = false,
                    peers = listOf(peer("alice", "Alice"), peer("charlie", "Charlie")),
                ),
            )

            val snap = coord.currentSnapshot()
            assertEquals("Delayed active state from previous call must not replace callId", "call_new_2", snap.callId)
            assertEquals("Delayed active state from previous call must not replace roster", setOf("alice", "bob"), snap.tiles.map { it.id }.toSet())

            // Subsequent signals for call_new_2 must still be accepted.
            coord.handleSignalSync(
                CallSignal(
                    callId = "call_new_2",
                    roomId = "room_1",
                    fromPeerId = "bob",
                    toPeerId = "alice",
                    kind = CallSignalKind.ICE,
                    payload = JSONObject().put("candidate", "candidate:1 1 udp 1 127.0.0.1 9 typ host"),
                ),
            )
            assertEquals("Signals for current call must still be processed", 1, media.p2pSignalsHandled)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun stepDownMigrationSynchronizesUpdatedRosterBeforeReconcilingP2P() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_mig_roster",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = "wss://lk1.example",
                livekitToken = "tok1",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            assertEquals(CallMode.SFU_LIVEKIT, coord.currentSnapshot().mode)

            // Step-down migration arrives BEFORE CallState with a new roster (Bob left, Carol joined).
            coord.handleMigrateSync(
                CallMigratePayload(
                    callId = "call_mig_roster",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.P2P_MESH,
                    reason = "step_down",
                    livekitUrl = null,
                    livekitToken = null,
                    livekitRoom = null,
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("carol", "Carol")),
                ),
            )

            assertEquals(CallMode.P2P_MESH, coord.currentSnapshot().mode)
            assertEquals("P2P reconciliation must use the migration's updated roster", setOf("carol"), media.lastFramedPeers)
            assertEquals("Snapshot must reflect the migration's updated roster", setOf("alice", "carol"), coord.currentSnapshot().tiles.map { it.id }.toSet())
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun aThirdPersonWhoIsReadyLeavesTheOthersInTheCall() = runBlocking {
        val media = RecordingMediaBackend()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = false,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { FakeTransport() },
            onChange = {},
        )
        try {
            coord.start(
                CallJoinResponse(
                    callWsPath = null,
                    callId = "call_ready",
                    roomId = "room_1",
                    peerId = "alice",
                    mode = CallMode.P2P_MESH,
                    epoch = 1,
                    sfuSticky = false,
                    iceServers = emptyList(),
                    livekitUrl = null,
                    livekitToken = null,
                    livekitRoom = null,
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("carol", "Carol")),
                ),
                InitialCallMedia(audio = true, video = false),
            )
            media.resentTo.clear()
            val keys = media.attachedFanout
            val links = media.reconcileCalls.size

            coord.handleMigrateSync(
                CallMigratePayload(
                    callId = "call_ready",
                    roomId = "room_1",
                    epoch = 1,
                    targetMode = CallMode.P2P_MESH,
                    reason = "peer_signaling_ready",
                    livekitUrl = null,
                    livekitToken = null,
                    livekitRoom = null,
                    iceServers = emptyList(),
                    peers = listOf(peer("carol", "Carol")),
                ),
            )

            assertEquals(setOf("alice", "bob", "carol"), coord.currentSnapshot().tiles.map { it.id }.toSet())
            assertTrue("Bob's link stays: ${media.revokedP2PPeers}", media.revokedP2PPeers.isEmpty())
            assertEquals("no link is touched", links, media.reconcileCalls.size)
            assertEquals(keys, media.attachedFanout)
            assertEquals(listOf(listOf("carol")), media.resentTo.toList())
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun queuedSameEpochRosterUpdatesApplyInStrictDeliveryOrder() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val rosterLock = Any()
        var recordRosters = false
        var lastRecordedRoster: Set<String> = emptySet()
        val observedRosterTransitions = mutableListOf<Set<String>>()
        val queueDrained = CompletableDeferred<Unit>()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = { snap ->
                val ids = snap.tiles.map { it.id }.toSet()
                synchronized(rosterLock) {
                    if (recordRosters && ids != lastRecordedRoster) {
                        observedRosterTransitions += ids
                        lastRecordedRoster = ids
                        if ("dave" in ids && !queueDrained.isCompleted) {
                            queueDrained.complete(Unit)
                        }
                    }
                }
            },
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_order_fifo",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))

            // Hold transitionMutex via a blocked SFU migration, then enqueue join(carol) followed
            // by leave(carol) within the same epoch. The FIFO event queue must apply them in order.
            val sfuEntered = CompletableDeferred<Unit>()
            val sfuBlock = CompletableDeferred<Unit>()
            media.sfuEntered = sfuEntered
            media.sfuBlock = sfuBlock
            val migJob = launch(Dispatchers.Default) {
                coord.handleMigrateSync(
                    CallMigratePayload(
                        callId = "call_order_fifo",
                        roomId = "room_1",
                        epoch = 1,
                        targetMode = CallMode.SFU_LIVEKIT,
                        reason = "hide_ip",
                        livekitUrl = "wss://lk.example",
                        livekitToken = "tok",
                        livekitRoom = "r1",
                        iceServers = emptyList(),
                        peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                    ),
                )
            }
            sfuEntered.await()

            synchronized(rosterLock) {
                lastRecordedRoster = setOf("alice", "bob")
                observedRosterTransitions.clear()
                recordRosters = true
            }

            // Enqueue multiple alternating same-epoch roster updates ending with Carol gone,
            // followed by an explicit sentinel peer ("dave") that was never in the initial roster
            // so awaiting the sentinel proves the entire queue drained in FIFO order.
            repeat(5) {
                coord.handleCallState(
                    CallState(
                        callId = "call_order_fifo",
                        roomId = "room_1",
                        active = true,
                        mode = CallMode.SFU_LIVEKIT,
                        epoch = 1,
                        sfuSticky = false,
                        sfuAvailable = true,
                        livekitUrl = "wss://lk.example",
                        ended = false,
                        peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("carol", "Carol")),
                    ),
                )
                coord.handleCallState(
                    CallState(
                        callId = "call_order_fifo",
                        roomId = "room_1",
                        active = true,
                        mode = CallMode.SFU_LIVEKIT,
                        epoch = 1,
                        sfuSticky = false,
                        sfuAvailable = true,
                        livekitUrl = "wss://lk.example",
                        ended = false,
                        peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                    ),
                )
            }
            coord.handleCallState(
                CallState(
                    callId = "call_order_fifo",
                    roomId = "room_1",
                    active = true,
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 1,
                    sfuSticky = false,
                    sfuAvailable = true,
                    livekitUrl = "wss://lk.example",
                    ended = false,
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("dave", "Dave")),
                ),
            )

            sfuBlock.complete(Unit)
            migJob.join()
            withTimeout(5_000L) { queueDrained.await() }

            val expectedSequence = List(5) {
                listOf(setOf("alice", "bob", "carol"), setOf("alice", "bob"))
            }.flatten() + listOf(setOf("alice", "bob", "dave"))
            val recorded = synchronized(rosterLock) { observedRosterTransitions.toList() }
            assertEquals(
                "Queued same-epoch roster updates must execute in exact FIFO order before sentinel",
                expectedSequence,
                recorded,
            )
            assertEquals(
                "Final roster after FIFO same-epoch updates must not restore departed Carol",
                setOf("alice", "bob", "dave"),
                coord.currentSnapshot().tiles.map { it.id }.toSet(),
            )
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun failedAudioOrVideoEnableDoesNotCommitStateAndSurfacesNotice() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = false,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_fail_enable",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = false, video = false))
            assertFalse(coord.currentSnapshot().audio)
            assertFalse(coord.currentSnapshot().video)

            media.throwOnAudioEnable = IllegalStateException("mic busy")
            coord.toggleAudio()
            assertFalse("Failed unmute must NOT commit audioEnabled=true", coord.currentSnapshot().audio)
            assertTrue(
                "Failed unmute must surface an actionable notice, got '${coord.currentSnapshot().notice}'",
                coord.currentSnapshot().notice.contains("mic busy"),
            )

            media.throwOnVideoEnable = IllegalStateException("camera busy")
            coord.toggleVideo()
            assertFalse("Failed camera enable must NOT commit videoEnabled=true", coord.currentSnapshot().video)
            assertTrue(
                "Failed camera enable must surface an actionable notice, got '${coord.currentSnapshot().notice}'",
                coord.currentSnapshot().notice.contains("camera busy"),
            )
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun sfuMigrationRemovingConsentedGuestImmediatelyRevokesGuestP2PLink() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_guest_depart_mig",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(
                    peer("alice", "Alice"),
                    peer("bob", "Bob"),
                    peer("guest_1", "Guest", guest = true),
                ),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            // User explicitly consents so guest_1 has an active unencrypted P2P link.
            coord.allowWithoutE2EE()
            assertTrue("Expected active guest P2P link", "guest_1" in media.lastUnencryptedPeers)

            // SFU migration arrives removing guest_1, and SFU handshake blocks.
            val sfuEntered = CompletableDeferred<Unit>()
            val sfuBlock = CompletableDeferred<Unit>()
            media.sfuEntered = sfuEntered
            media.sfuBlock = sfuBlock
            val migJob = launch(Dispatchers.Default) {
                coord.handleMigrateSync(
                    CallMigratePayload(
                        callId = "call_guest_depart_mig",
                        roomId = "room_1",
                        epoch = 2,
                        targetMode = CallMode.SFU_LIVEKIT,
                        reason = "escalating",
                        livekitUrl = "wss://lk.example",
                        livekitToken = "tok",
                        livekitRoom = "r1",
                        iceServers = emptyList(),
                        peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                    ),
                )
            }
            sfuEntered.await()

            // BEFORE the SFU handshake finishes, the departed guest's P2P link MUST already be revoked!
            assertTrue(
                "Removed consented guest P2P link must be closed immediately before SFU handshake completes",
                "guest_1" in media.revokedP2PPeers,
            )

            // Deliver the subsequent CallState while still blocked; then release SFU handshake.
            coord.handleCallState(
                CallState(
                    callId = "call_guest_depart_mig",
                    roomId = "room_1",
                    active = true,
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 2,
                    sfuSticky = true,
                    sfuAvailable = true,
                    livekitUrl = "wss://lk.example",
                    ended = false,
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )
            sfuBlock.complete(Unit)
            migJob.join()
            assertEquals(CallEncryption.E2EE, coord.currentSnapshot().encryption)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun recoverableEventFailureDoesNotKillEventQueueConsumer() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_queue_survive",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = "wss://lk.example",
                livekitToken = "tok",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = true))
            val disconnectsBefore = media.sfuDisconnects

            // Force reconcileP2P to throw during SFU-to-P2P step-down delivered via the event queue.
            media.throwOnNextReconcileP2P = IllegalStateException("camera busy on step-down")
            coord.handleMigrate(
                CallMigratePayload(
                    callId = "call_queue_survive",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.P2P_MESH,
                    reason = "step_down",
                    livekitUrl = null,
                    livekitToken = null,
                    livekitRoom = null,
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )

            // Deliver a subsequent CallState adding Carol; the consumer MUST still be alive to process it.
            coord.handleCallState(
                CallState(
                    callId = "call_queue_survive",
                    roomId = "room_1",
                    active = true,
                    mode = CallMode.P2P_MESH,
                    epoch = 2,
                    sfuSticky = false,
                    sfuAvailable = true,
                    livekitUrl = null,
                    ended = false,
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("carol", "Carol")),
                ),
            )

            val deadline = System.currentTimeMillis() + 5_000L
            while ("carol" !in coord.currentSnapshot().tiles.map { it.id } && System.currentTimeMillis() < deadline) {
                delay(15)
            }
            val snap = coord.currentSnapshot()
            assertTrue(
                "Subsequent CallState must still be processed after a recoverable event failure",
                "carol" in snap.tiles.map { it.id },
            )
            assertEquals(
                "Failed SFU-to-P2P step-down must keep mode on SFU_LIVEKIT",
                CallMode.SFU_LIVEKIT,
                snap.mode,
            )
            assertEquals(
                "Failed SFU-to-P2P step-down must not disconnect the active SFU",
                disconnectsBefore,
                media.sfuDisconnects,
            )
            assertTrue(
                "Failed SFU-to-P2P step-down must clean up any partial P2P links",
                media.p2pCloses >= 1,
            )
            assertTrue(
                "Recoverable step-down error should surface in notice, got '${snap.notice}'",
                snap.notice.contains("camera busy on step-down"),
            )
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun initialP2PVideoStartupFailurePropagatesAndDisposesResources() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = false,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            media.throwOnNextReconcileP2P = IllegalStateException("camera startCapture failed")
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_start_video_fail",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            val err = runCatching {
                coord.start(join, InitialCallMedia(audio = true, video = true))
            }.exceptionOrNull()
            assertNotNull("Expected P2P startup capture failure to propagate", err)
            assertTrue(
                "Expected original startup failure message, got '${err?.message}'",
                err?.message?.contains("camera startCapture failed") == true,
            )
            assertTrue("Expected media backend to be closed on startup failure", media.closes >= 1)
            assertTrue("Expected immediate capture stop on startup failure", media.immediateStops >= 1)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun sfuStepDownWaitsForP2PConnectivityAndAcceptsSignalsBeforeDisconnectingSfu() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val cutoverComplete = CompletableDeferred<Unit>()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = { snap ->
                if (snap.mode == CallMode.P2P_MESH && !snap.migrating && !cutoverComplete.isCompleted) {
                    cutoverComplete.complete(Unit)
                }
            },
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_mbb_success",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = "wss://lk.example",
                livekitToken = "tok",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = true))
            val disconnectsBefore = media.sfuDisconnects

            val connectEntered = CompletableDeferred<Set<String>>()
            val connectGate = CompletableDeferred<Boolean>()
            val signalReceived = CompletableDeferred<Unit>()
            media.p2pConnectEntered = connectEntered
            media.p2pConnectGate = connectGate
            media.p2pSignalReceived = signalReceived

            coord.handleMigrate(
                CallMigratePayload(
                    callId = "call_mbb_success",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.P2P_MESH,
                    reason = "step_down",
                    livekitUrl = null,
                    livekitToken = null,
                    livekitRoom = null,
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )

            val awaitedPeers = withTimeout(5_000L) { connectEntered.await() }
            assertEquals(setOf("bob"), awaitedPeers)
            assertEquals(
                "SFU must stay active while P2P ICE is still connecting",
                disconnectsBefore,
                media.sfuDisconnects,
            )
            assertEquals(CallMode.SFU_LIVEKIT, coord.currentSnapshot().mode)
            assertTrue(coord.currentSnapshot().migrating)

            // Incoming SDP/ICE signals MUST still be processed while awaiting P2P connectivity.
            coord.handleSignal(
                CallSignal(
                    callId = "call_mbb_success",
                    roomId = "room_1",
                    fromPeerId = "bob",
                    toPeerId = "alice",
                    kind = CallSignalKind.ANSWER,
                    payload = JSONObject().put("type", "answer").put("sdp", "v=0"),
                ),
            )
            withTimeout(5_000L) { signalReceived.await() }
            assertEquals(1, media.p2pSignalsHandled)

            // Now ICE connects: SFU should disconnect and mode should switch to P2P_MESH.
            connectGate.complete(true)
            withTimeout(5_000L) { cutoverComplete.await() }

            assertEquals(CallMode.P2P_MESH, coord.currentSnapshot().mode)
            assertFalse(coord.currentSnapshot().migrating)
            assertEquals(disconnectsBefore + 1, media.sfuDisconnects)
            assertTrue("Expected call_migrated for epoch 2", transport.migratedEpochs.contains(2))
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun sfuStepDownRetainsSfuWhenP2PConnectivityTimesOut() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val rollbackComplete = CompletableDeferred<Unit>()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            p2pStepDownTimeoutMs = 150L,
            onChange = { snap ->
                if (!snap.migrating && snap.notice.contains("staying on relay") && !rollbackComplete.isCompleted) {
                    rollbackComplete.complete(Unit)
                }
            },
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_mbb_timeout",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = "wss://lk.example",
                livekitToken = "tok",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = true))
            val disconnectsBefore = media.sfuDisconnects
            val videoUpdatesBefore = media.videoUpdates.size

            // Leave p2pConnectGate uncompleted so the 150 ms step-down timeout expires.
            media.p2pConnectGate = CompletableDeferred()

            coord.handleMigrate(
                CallMigratePayload(
                    callId = "call_mbb_timeout",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.P2P_MESH,
                    reason = "step_down",
                    livekitUrl = null,
                    livekitToken = null,
                    livekitRoom = null,
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )

            withTimeout(5_000L) { rollbackComplete.await() }
            val snap = coord.currentSnapshot()
            assertEquals("Timed-out step-down must keep call on SFU_LIVEKIT", CallMode.SFU_LIVEKIT, snap.mode)
            assertFalse(snap.migrating)
            assertEquals("Timed-out step-down must never disconnect the active SFU", disconnectsBefore, media.sfuDisconnects)
            assertTrue("Timed-out step-down must discard failed P2P links", media.p2pCloses >= 1)
            assertTrue("Timed-out step-down must restore SFU video state", media.videoUpdates.size > videoUpdatesBefore)
            assertTrue("Timed-out step-down must not send call_migrated", transport.migratedEpochs.isEmpty())
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun sfuStepDownReconcilesNewParticipantAndUpdatesBarrierBeforeCutover() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val cutoverComplete = CompletableDeferred<Unit>()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = { snap ->
                if (snap.mode == CallMode.P2P_MESH && !snap.migrating && !cutoverComplete.isCompleted) {
                    cutoverComplete.complete(Unit)
                }
            },
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_mbb_roster_change",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = "wss://lk.example",
                livekitToken = "tok",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            val disconnectsBefore = media.sfuDisconnects

            val firstBarrierEntered = CompletableDeferred<Set<String>>()
            val firstBarrierGate = CompletableDeferred<Boolean>()
            val updatedBarrierEntered = CompletableDeferred<Set<String>>()
            val updatedBarrierGate = CompletableDeferred<Boolean>()
            media.p2pConnectHandler = { peerIds, timeoutMs ->
                if (peerIds == setOf("bob")) {
                    firstBarrierEntered.complete(peerIds)
                    kotlinx.coroutines.withTimeoutOrNull(timeoutMs) { firstBarrierGate.await() } == true
                } else {
                    updatedBarrierEntered.complete(peerIds)
                    kotlinx.coroutines.withTimeoutOrNull(timeoutMs) { updatedBarrierGate.await() } == true
                }
            }

            coord.handleMigrate(
                CallMigratePayload(
                    callId = "call_mbb_roster_change",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.P2P_MESH,
                    reason = "step_down",
                    livekitUrl = null,
                    livekitToken = null,
                    livekitRoom = null,
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )
            assertEquals(setOf("bob"), withTimeout(5_000L) { firstBarrierEntered.await() })
            assertEquals(disconnectsBefore, media.sfuDisconnects)

            // Carol joins while the SFU-to-P2P step-down is still awaiting Bob's ICE.
            coord.handleCallState(
                CallState(
                    callId = "call_mbb_roster_change",
                    roomId = "room_1",
                    active = true,
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 2,
                    sfuSticky = false,
                    sfuAvailable = true,
                    livekitUrl = "wss://lk.example",
                    ended = false,
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("carol", "Carol")),
                ),
            )

            // P2P reconciliation must immediately include Carol and update the ICE connectivity barrier.
            val updatedPeers = withTimeout(5_000L) { updatedBarrierEntered.await() }
            assertEquals(setOf("bob", "carol"), updatedPeers)
            assertEquals(setOf("bob", "carol"), media.lastFramedPeers)

            // Completing the stale Bob-only barrier must NOT cut over while Carol is still connecting.
            firstBarrierGate.complete(true)
            assertEquals(CallMode.SFU_LIVEKIT, coord.currentSnapshot().mode)
            assertEquals(disconnectsBefore, media.sfuDisconnects)
            assertFalse(cutoverComplete.isCompleted)

            // Once both Bob and Carol connect, cutover commits cleanly and disconnects SFU.
            updatedBarrierGate.complete(true)
            withTimeout(5_000L) { cutoverComplete.await() }

            assertEquals(CallMode.P2P_MESH, coord.currentSnapshot().mode)
            assertEquals(setOf("bob", "carol"), media.lastFramedPeers)
            assertEquals(disconnectsBefore + 1, media.sfuDisconnects)
            assertTrue("Expected call_migrated for epoch 2", transport.migratedEpochs.contains(2))
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun sfuStepDownRevalidatesLiveP2PConnectivityBeforeCutover() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_mbb_drop_before_cutover",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = "wss://lk.example",
                livekitToken = "tok",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("carol", "Carol")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            val disconnectsBefore = media.sfuDisconnects

            // Simulate Bob dropping right as Carol connects so Bob is no longer live at cutover time.
            media.liveConnectedP2PPeers = setOf("carol")
            coord.handleMigrateSync(
                CallMigratePayload(
                    callId = "call_mbb_drop_before_cutover",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.P2P_MESH,
                    reason = "step_down",
                    livekitUrl = null,
                    livekitToken = null,
                    livekitRoom = null,
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("carol", "Carol")),
                ),
            )

            assertEquals(CallMode.SFU_LIVEKIT, coord.currentSnapshot().mode)
            assertEquals("Must not disconnect SFU when a required P2P peer dropped", disconnectsBefore, media.sfuDisconnects)
            assertTrue("Failed cutover must close partial P2P links", media.p2pCloses >= 1)
            assertTrue(coord.currentSnapshot().notice.contains("staying on relay"))
            assertTrue("Must not send call_migrated when cutover was aborted", transport.migratedEpochs.isEmpty())
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun failedSfuReplacementPreservesOrRestoresWorkingRelay() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_sfu_replace_fail",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = true,
                iceServers = emptyList(),
                livekitUrl = "wss://lk-old.example",
                livekitToken = "tok_old",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            val disconnectsBefore = media.sfuDisconnects
            assertTrue(media.isSfuConnected())

            // Case 1: replacement endpoint rejects its token before tearing down the existing room.
            media.disconnectExistingOnSfuConnectError = false
            media.throwOnNextSfuConnect = IllegalStateException("401 invalid token")
            coord.handleMigrateSync(
                CallMigratePayload(
                    callId = "call_sfu_replace_fail",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.SFU_LIVEKIT,
                    reason = "failover",
                    livekitUrl = "wss://lk-bad.example",
                    livekitToken = "tok_bad",
                    livekitRoom = "r2",
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )
            assertEquals("Existing working relay must not be disconnected on pre-swap failure", disconnectsBefore, media.sfuDisconnects)
            assertTrue("Existing working relay must remain connected", media.isSfuConnected())
            assertEquals(CallMode.SFU_LIVEKIT, coord.currentSnapshot().mode)
            assertTrue(coord.currentSnapshot().notice.contains("401 invalid token"))

            // Case 2: replacement fails AFTER disconnecting the old room -> coordinator explicitly
            // reconnects the previous working relay instead of leaving the call with no transport.
            media.disconnectExistingOnSfuConnectError = true
            media.throwOnNextSfuConnect = IllegalStateException("post-swap publish failure")
            coord.handleMigrateSync(
                CallMigratePayload(
                    callId = "call_sfu_replace_fail",
                    roomId = "room_1",
                    epoch = 3,
                    targetMode = CallMode.SFU_LIVEKIT,
                    reason = "failover",
                    livekitUrl = "wss://lk-bad2.example",
                    livekitToken = "tok_bad2",
                    livekitRoom = "r3",
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )
            assertTrue("Previous working relay must be reconnected after post-swap failure", media.isSfuConnected())
            assertEquals("wss://lk-old.example" to "tok_old", media.sfuEndpoints.last())
            assertEquals(CallMode.SFU_LIVEKIT, coord.currentSnapshot().mode)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun unexpectedSfuDisconnectTriggersCoordinatorRecovery() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val recovered = CompletableDeferred<Unit>()
        var rejoinCalls = 0
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            rejoin = { _, _, _, _ ->
                rejoinCalls++
                CallJoinResponse(
                    callWsPath = null,
                    callId = "call_sfu_drop_recover",
                    roomId = "room_1",
                    peerId = "alice",
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 2,
                    sfuSticky = true,
                    iceServers = emptyList(),
                    livekitUrl = "wss://lk-recovered.example",
                    livekitToken = "tok_recovered",
                    livekitRoom = "r2",
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                )
            },
            onChange = { snap ->
                if (rejoinCalls >= 1 && media.sfuEndpoints.lastOrNull() == ("wss://lk-recovered.example" to "tok_recovered") &&
                    snap.notice.isEmpty() && !recovered.isCompleted
                ) {
                    recovered.complete(Unit)
                }
            },
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_sfu_drop_recover",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = true,
                iceServers = emptyList(),
                livekitUrl = "wss://lk-initial.example",
                livekitToken = "tok_initial",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            assertTrue(media.isSfuConnected())

            // Simulate a terminal LiveKit room disconnect while the signalling socket stays healthy.
            media.simulateUnexpectedSfuDisconnect("SERVER_SHUTDOWN")

            withTimeout(5_000L) { recovered.await() }
            assertEquals(1, rejoinCalls)
            assertTrue("Recovered SFU must be connected", media.isSfuConnected())
            assertEquals("wss://lk-recovered.example" to "tok_recovered", media.sfuEndpoints.last())
            assertEquals(CallMode.SFU_LIVEKIT, coord.currentSnapshot().mode)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun p2pReconciliationNeverReenablesMutedAudioOrDisabledVideo() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = false,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_no_stale_reenable",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = true))

            // Pause P2P reconciliation deterministically right before track activation, complete
            // mute + camera-off, then resume reconciliation and verify neither track is re-enabled.
            val reconcilePaused = CompletableDeferred<Unit>()
            val reconcileResume = CompletableDeferred<Unit>()
            coord.onBeforeReconcileMediaLock = {
                reconcilePaused.complete(Unit)
                reconcileResume.await()
            }

            val stateJob = launch(Dispatchers.Default) {
                coord.handleCallStateSync(
                    CallState(
                        callId = "call_no_stale_reenable",
                        roomId = "room_1",
                        active = true,
                        mode = CallMode.P2P_MESH,
                        epoch = 1,
                        sfuSticky = false,
                        sfuAvailable = false,
                        livekitUrl = null,
                        ended = false,
                        peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("carol", "Carol")),
                    ),
                )
            }
            withTimeout(5_000L) { reconcilePaused.await() }

            coord.toggleAudio()
            coord.toggleVideo()
            assertFalse(coord.currentSnapshot().audio)
            assertFalse(coord.currentSnapshot().video)

            media.reconcileCalls.clear()
            media.audioUpdates.clear()
            media.videoUpdates.clear()
            reconcileResume.complete(Unit)
            stateJob.join()

            assertEquals(1, media.reconcileCalls.size)
            val (reconciledAudio, reconciledVideo, staged) = media.reconcileCalls.single()
            assertFalse("Reconciliation must never re-enable muted audio", reconciledAudio)
            assertFalse("Reconciliation must never re-enable disabled video", reconciledVideo)
            assertFalse(staged)
            assertTrue("No post-mute audio enable allowed", media.audioUpdates.none { it })
            assertTrue("No post-camera-off video enable allowed", media.videoUpdates.none { it })
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun stagedP2PStepDownGatesAudioAndCameraUntilCutover() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val cutoverComplete = CompletableDeferred<Unit>()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = { snap ->
                if (snap.mode == CallMode.P2P_MESH && !snap.migrating && !cutoverComplete.isCompleted) {
                    cutoverComplete.complete(Unit)
                }
            },
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_staged_stepdown",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = "wss://lk.example",
                livekitToken = "tok",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = true))
            val disconnectsBefore = media.sfuDisconnects
            media.reconcileCalls.clear()
            media.audioUpdates.clear()
            media.videoUpdates.clear()

            val firstEntered = CompletableDeferred<Set<String>>()
            val secondEntered = CompletableDeferred<Set<String>>()
            val secondGate = CompletableDeferred<Boolean>()
            media.p2pConnectHandler = { peerIds, timeoutMs ->
                if (peerIds == setOf("bob")) {
                    firstEntered.complete(peerIds)
                    kotlinx.coroutines.withTimeoutOrNull(timeoutMs) { CompletableDeferred<Boolean>().await() } == true
                } else {
                    secondEntered.complete(peerIds)
                    kotlinx.coroutines.withTimeoutOrNull(timeoutMs) { secondGate.await() } == true
                }
            }

            coord.handleMigrate(
                CallMigratePayload(
                    callId = "call_staged_stepdown",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.P2P_MESH,
                    reason = "step_down",
                    livekitUrl = null,
                    livekitToken = null,
                    livekitRoom = null,
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )
            assertEquals(setOf("bob"), withTimeout(5_000L) { firstEntered.await() })
            assertEquals(listOf(Triple(false, false, true)), media.reconcileCalls.toList())
            assertEquals(0, media.p2pStagedActivations)

            // Roster update during pending step-down must also keep P2P staged (audio/video off).
            coord.handleCallState(
                CallState(
                    callId = "call_staged_stepdown",
                    roomId = "room_1",
                    active = true,
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 2,
                    sfuSticky = false,
                    sfuAvailable = true,
                    livekitUrl = "wss://lk.example",
                    ended = false,
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("carol", "Carol")),
                ),
            )
            assertEquals(setOf("bob", "carol"), withTimeout(5_000L) { secondEntered.await() })
            assertEquals(
                listOf(Triple(false, false, true), Triple(false, false, true)),
                media.reconcileCalls.toList(),
            )
            assertEquals(disconnectsBefore, media.sfuDisconnects)
            assertEquals(0, media.p2pStagedActivations)

            // Complete ICE barrier: SFU disconnects, staged P2P activates, and local audio/video reapply.
            secondGate.complete(true)
            withTimeout(5_000L) { cutoverComplete.await() }

            assertEquals(CallMode.P2P_MESH, coord.currentSnapshot().mode)
            assertEquals(disconnectsBefore + 1, media.sfuDisconnects)
            assertEquals(1, media.p2pStagedActivations)
            assertEquals(true, media.audioUpdates.lastOrNull())
            assertEquals(true, media.videoUpdates.lastOrNull())
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun sfuReplacementNeverPublishesMutedAudioOrDisabledVideo() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_sfu_versioned_media",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = true,
                iceServers = emptyList(),
                livekitUrl = "wss://lk-1.example",
                livekitToken = "tok_1",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = true))
            assertEquals(listOf(true to true), media.sfuPublishedMedia.toList())
            media.sfuPublishedMedia.clear()

            // Pause SFU replacement right after connectSfuForCurrentCall snapshots (audio=true, video=true, ver),
            // complete both mute and camera-off, then resume replacement and verify neither track is published.
            val beforeConnectPaused = CompletableDeferred<Unit>()
            val beforeConnectResume = CompletableDeferred<Unit>()
            coord.onBeforeSfuConnect = {
                beforeConnectPaused.complete(Unit)
                beforeConnectResume.await()
            }

            val replaceJob = launch(Dispatchers.Default) {
                coord.handleMigrateSync(
                    CallMigratePayload(
                        callId = "call_sfu_versioned_media",
                        roomId = "room_1",
                        epoch = 2,
                        targetMode = CallMode.SFU_LIVEKIT,
                        reason = "failover",
                        livekitUrl = "wss://lk-2.example",
                        livekitToken = "tok_2",
                        livekitRoom = "r2",
                        iceServers = emptyList(),
                        peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                    ),
                )
            }
            withTimeout(5_000L) { beforeConnectPaused.await() }

            coord.toggleAudio()
            coord.toggleVideo()
            assertFalse(coord.currentSnapshot().audio)
            assertFalse(coord.currentSnapshot().video)
            media.audioUpdates.clear()
            media.videoUpdates.clear()

            beforeConnectResume.complete(Unit)
            replaceJob.join()

            assertEquals(
                "Replacement SFU must reject stale snapshot flags and publish neither mic nor camera",
                listOf(false to false),
                media.sfuPublishedMedia.toList(),
            )
            assertTrue("No post-mute audio enable allowed", media.audioUpdates.none { it })
            assertTrue("No post-camera-off video enable allowed", media.videoUpdates.none { it })
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun sharedSocketReconnectFailurePreservesWorkingSfuConnection() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        var rejoinAttempts = 0
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            rejoin = { _, _, _, _ ->
                rejoinAttempts++
                throw IllegalStateException("HTTP 503 temporary outage")
            },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_reconnect_keep_sfu",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = true,
                iceServers = emptyList(),
                livekitUrl = "wss://lk-healthy.example",
                livekitToken = "tok_healthy",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            val disconnectsBefore = media.sfuDisconnects
            assertTrue(media.isSfuConnected())

            coord.handleSharedSocketReconnect()

            assertEquals(1, rejoinAttempts)
            assertEquals("Transient rejoin failure must not disconnect healthy SFU", disconnectsBefore, media.sfuDisconnects)
            assertTrue("Healthy SFU must remain connected", media.isSfuConnected())
            assertEquals(CallMode.SFU_LIVEKIT, coord.currentSnapshot().mode)
            assertTrue(coord.currentSnapshot().notice.contains("keeping current connection"))
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun signallingReconnectAtNewerEpochWithUnchangedRelayStillRecoversOnSubsequentSfuDisconnect() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val recovered = CompletableDeferred<Unit>()
        var rejoinCalls = 0
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            rejoin = { _, _, _, _ ->
                rejoinCalls++
                if (rejoinCalls == 1) {
                    // Signalling reconnect returns UNCHANGED relay credentials at a newer epoch (epoch 2).
                    CallJoinResponse(
                        callWsPath = null,
                        callId = "call_same_relay_new_epoch",
                        roomId = "room_1",
                        peerId = "alice",
                        mode = CallMode.SFU_LIVEKIT,
                        epoch = 2,
                        sfuSticky = true,
                        iceServers = emptyList(),
                        livekitUrl = "wss://lk-same.example",
                        livekitToken = "tok_same",
                        livekitRoom = "r1",
                        peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                    )
                } else {
                    // Subsequent SFU disconnect recovery returns a fresh relay at epoch 3.
                    CallJoinResponse(
                        callWsPath = null,
                        callId = "call_same_relay_new_epoch",
                        roomId = "room_1",
                        peerId = "alice",
                        mode = CallMode.SFU_LIVEKIT,
                        epoch = 3,
                        sfuSticky = true,
                        iceServers = emptyList(),
                        livekitUrl = "wss://lk-recovered.example",
                        livekitToken = "tok_recovered",
                        livekitRoom = "r2",
                        peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                    )
                }
            },
            onChange = { snap ->
                if (rejoinCalls >= 2 &&
                    media.sfuEndpoints.lastOrNull() == ("wss://lk-recovered.example" to "tok_recovered") &&
                    snap.notice.isEmpty() &&
                    !recovered.isCompleted
                ) {
                    recovered.complete(Unit)
                }
            },
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_same_relay_new_epoch",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = true,
                iceServers = emptyList(),
                livekitUrl = "wss://lk-same.example",
                livekitToken = "tok_same",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            val disconnectsBefore = media.sfuDisconnects
            assertEquals(listOf("wss://lk-same.example" to "tok_same"), media.sfuEndpoints.toList())

            // Reconnect signalling with unchanged relay credentials at epoch 2 -> keeps live SFU intact.
            coord.handleSharedSocketReconnect()
            assertEquals(1, rejoinCalls)
            assertEquals("Retained relay must not be disconnected", disconnectsBefore, media.sfuDisconnects)
            assertEquals(1, media.sfuEndpoints.size)

            // Now the retained SFU connection drops unexpectedly -> recovery MUST still trigger!
            media.simulateUnexpectedSfuDisconnect("SERVER_SHUTDOWN")
            withTimeout(5_000L) { recovered.await() }

            assertEquals(2, rejoinCalls)
            assertTrue("Recovered SFU must be connected", media.isSfuConnected())
            assertEquals("wss://lk-recovered.example" to "tok_recovered", media.sfuEndpoints.last())
            assertEquals(CallMode.SFU_LIVEKIT, coord.currentSnapshot().mode)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun heldSfuMigrationProceedsEncryptedWithoutRestoringDepartedGuestWhenLastGuestLeaves() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_held_mig_guest_leaves",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))

            // SFU migration arrives with a guest in mig.peers; without consent it must be held.
            coord.handleMigrateSync(
                CallMigratePayload(
                    callId = "call_held_mig_guest_leaves",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.SFU_LIVEKIT,
                    reason = "escalating",
                    livekitUrl = "wss://lk.example",
                    livekitToken = "tok",
                    livekitRoom = "r1",
                    iceServers = emptyList(),
                    peers = listOf(
                        peer("alice", "Alice"),
                        peer("bob", "Bob"),
                        peer("guest_1", "Guest", guest = true),
                    ),
                ),
            )
            assertEquals(CallMode.P2P_MESH, coord.currentSnapshot().mode)
            assertEquals(CallConsent.RELAY, coord.currentSnapshot().consent)
            assertTrue("Expected SFU connection to be held before consent", media.sfuConnects.isEmpty())

            // Last guest leaves before the user gives consent -> held migration MUST retry
            // encrypted with the guest-free roster and MUST NOT restore guest_1.
            coord.handleCallStateSync(
                CallState(
                    callId = "call_held_mig_guest_leaves",
                    roomId = "room_1",
                    active = true,
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 3,
                    sfuSticky = true,
                    sfuAvailable = true,
                    livekitUrl = "wss://lk.example",
                    ended = false,
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )

            val snap = coord.currentSnapshot()
            assertEquals("Call must switch automatically to SFU once last guest leaves", CallMode.SFU_LIVEKIT, snap.mode)
            assertEquals("SFU must connect with E2EE enabled", listOf(true), media.sfuConnects.toList())
            assertEquals(CallEncryption.E2EE, snap.encryption)
            assertNull("Consent banner must clear once last guest left", snap.consent)
            assertEquals(
                "Departed guest must not be restored from held migration payload",
                setOf("alice", "bob"),
                snap.tiles.map { it.id }.toSet(),
            )
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun newerEpochSfuCallStateCancelsPendingP2PStepDown() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_obsolete_stepdown",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = "wss://lk.example",
                livekitToken = "tok",
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            val disconnectsBefore = media.sfuDisconnects

            val connectEntered = CompletableDeferred<Set<String>>()
            val connectGate = CompletableDeferred<Boolean>()
            media.p2pConnectEntered = connectEntered
            media.p2pConnectGate = connectGate

            coord.handleMigrate(
                CallMigratePayload(
                    callId = "call_obsolete_stepdown",
                    roomId = "room_1",
                    epoch = 2,
                    targetMode = CallMode.P2P_MESH,
                    reason = "step_down",
                    livekitUrl = null,
                    livekitToken = null,
                    livekitRoom = null,
                    iceServers = emptyList(),
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )
            assertEquals(setOf("bob"), withTimeout(5_000L) { connectEntered.await() })
            assertTrue(coord.currentSnapshot().migrating)

            // A newer epoch-3 SFU CallState arrives while the epoch-2 P2P handoff is awaiting ICE.
            coord.handleCallStateSync(
                CallState(
                    callId = "call_obsolete_stepdown",
                    roomId = "room_1",
                    active = true,
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 3,
                    sfuSticky = true,
                    sfuAvailable = true,
                    livekitUrl = "wss://lk.example",
                    ended = false,
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("carol", "Carol")),
                ),
            )

            // Completing the obsolete epoch-2 ICE gate must NOT disconnect SFU or send call_migrated.
            connectGate.complete(true)
            // Synchronize through transitionMutex with a no-op epoch-3 CallState instead of sleeping.
            coord.handleCallStateSync(
                CallState(
                    callId = "call_obsolete_stepdown",
                    roomId = "room_1",
                    active = true,
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 3,
                    sfuSticky = true,
                    sfuAvailable = true,
                    livekitUrl = "wss://lk.example",
                    ended = false,
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob"), peer("carol", "Carol")),
                ),
            )

            val snap = coord.currentSnapshot()
            assertEquals("Obsolete epoch-2 step-down must not leave SFU_LIVEKIT", CallMode.SFU_LIVEKIT, snap.mode)
            assertFalse("Migrating banner must clear after obsolete step-down is cancelled", snap.migrating)
            assertEquals("Obsolete step-down must never disconnect SFU", disconnectsBefore, media.sfuDisconnects)
            assertTrue("Obsolete step-down must close candidate P2P links", media.p2pCloses >= 1)
            assertTrue("Obsolete step-down must not send call_migrated for epoch 2", transport.migratedEpochs.isEmpty())
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun incompleteSfuJoinResponseFallsBackToP2PModeAndAcceptsSignals() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            // SFU join response missing livekitToken must fall back to P2P_MESH mode so
            // incoming SDP/ICE signals are accepted instead of discarded by applySignal().
            val incompleteJoin = CallJoinResponse(
                callWsPath = null,
                callId = "call_incomplete_sfu",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = "wss://lk.example",
                livekitToken = null,
                livekitRoom = "r1",
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(incompleteJoin, InitialCallMedia(audio = true, video = false, protectIp = false))
            assertEquals("Incomplete SFU join must switch mode to P2P_MESH", CallMode.P2P_MESH, coord.currentSnapshot().mode)
            assertEquals(setOf("bob"), media.lastFramedPeers)

            coord.handleSignalSync(
                CallSignal(
                    callId = "call_incomplete_sfu",
                    roomId = "room_1",
                    fromPeerId = "bob",
                    toPeerId = "alice",
                    kind = CallSignalKind.OFFER,
                    payload = JSONObject().put("type", "offer").put("sdp", "v=0"),
                ),
            )
            assertEquals("Incoming P2P SDP offer must be accepted after fallback", 1, media.p2pSignalsHandled)
        } finally {
            coord.dispose()
        }

        // When IP protection was requested, an incomplete SFU join must fail closed instead of falling back to P2P.
        val protectedMedia = RecordingMediaBackend()
        val protectedCoord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = protectedMedia,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val incompleteProtectedJoin = CallJoinResponse(
                callWsPath = null,
                callId = "call_incomplete_sfu_ip",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.SFU_LIVEKIT,
                epoch = 1,
                sfuSticky = true,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            val err = runCatching {
                protectedCoord.start(incompleteProtectedJoin, InitialCallMedia(audio = true, video = false, protectIp = true))
            }.exceptionOrNull()
            assertNotNull("IP-protected call with missing relay credentials must fail closed", err)
            assertTrue("No P2P peers may be reconciled when IP-protected relay credentials are missing", protectedMedia.lastFramedPeers.isEmpty())
        } finally {
            protectedCoord.dispose()
        }
    }

    @Test
    fun duplicateSfuMigrationDoesNotRevokeSubsequentlyJoinedPeer() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val crypto = FakeCallCrypto()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = crypto,
            media = media,
            sharedSocket = { transport },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_dup_sfu_mig",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))

            val epoch2SfuMig = CallMigratePayload(
                callId = "call_dup_sfu_mig",
                roomId = "room_1",
                epoch = 2,
                targetMode = CallMode.SFU_LIVEKIT,
                reason = "escalating",
                livekitUrl = "wss://lk.example",
                livekitToken = "tok_epoch2",
                livekitRoom = "r1",
                iceServers = emptyList(),
                peers = listOf(peer("alice", "Alice")),
            )
            coord.handleMigrateSync(epoch2SfuMig)
            assertEquals(CallMode.SFU_LIVEKIT, coord.currentSnapshot().mode)
            assertEquals(1, media.sfuConnects.size)

            val droppedPeers = CopyOnWriteArrayList<String>()
            var suspendCount = 0
            val sink = object : CallKeySink {
                override fun setSendKey(index: Int, rawCallKey: ByteArray) = Unit
                override fun suspendSend() {
                    suspendCount++
                }
                override fun setPeerKey(peerId: String, index: Int, rawCallKey: ByteArray) = Unit
                override fun dropPeer(peerId: String) {
                    droppedPeers += peerId
                }
            }
            val fanout = requireNotNull(media.attachedFanout) { "Expected KeyFanout attached on E2EE SFU call" }
            fanout.attach(sink)

            // Bob joins at epoch 2 after the SFU migration has already been applied.
            coord.handleCallStateSync(
                CallState(
                    callId = "call_dup_sfu_mig",
                    roomId = "room_1",
                    active = true,
                    mode = CallMode.SFU_LIVEKIT,
                    epoch = 2,
                    sfuSticky = true,
                    sfuAvailable = true,
                    livekitUrl = "wss://lk.example",
                    ended = false,
                    peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
                ),
            )
            assertEquals(setOf("alice", "bob"), coord.currentSnapshot().tiles.map { it.id }.toSet())

            val suspendsBefore = suspendCount
            val dropsBefore = droppedPeers.size
            val revokesBefore = media.revokedP2PPeers.size

            // Redeliver the already-applied epoch-2 SFU migration without Bob: prevalidation MUST
            // ignore the duplicate instead of revoking Bob's keys or P2P link.
            coord.handleMigrateSync(epoch2SfuMig)

            // Also verify an incomplete SFU migration (blank token) that applyMigration ignores
            // does not pre-revoke Bob.
            coord.handleMigrateSync(
                epoch2SfuMig.copy(
                    epoch = 3,
                    livekitToken = null,
                ),
            )

            assertEquals("Duplicate/incomplete SFU migration must not revoke Bob's P2P link", revokesBefore, media.revokedP2PPeers.size)
            assertEquals("Duplicate/incomplete SFU migration must not drop Bob's call key", dropsBefore, droppedPeers.size)
            assertEquals("Duplicate/incomplete SFU migration must not suspend local send key", suspendsBefore, suspendCount)
            assertEquals(
                "Bob must remain in the call roster after duplicate SFU migration",
                setOf("alice", "bob"),
                coord.currentSnapshot().tiles.map { it.id }.toSet(),
            )
            assertEquals("Duplicate SFU migration must not reconnect SFU", 1, media.sfuConnects.size)
        } finally {
            coord.dispose()
        }
    }

    @Test
    fun sharedSocketReconnectFailurePreservesWorkingP2PConnection() = runBlocking {
        val media = RecordingMediaBackend()
        val transport = FakeTransport()
        val coord = CallSessionCoordinator(
            localUserId = "alice",
            localDisplayName = "Alice",
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = FakeCallCrypto(),
            media = media,
            sharedSocket = { transport },
            rejoin = { _, _, _, _ -> throw IllegalStateException("HTTP 503 temporary outage") },
            onChange = {},
        )
        try {
            val join = CallJoinResponse(
                callWsPath = null,
                callId = "call_p2p_rejoin_fail",
                roomId = "room_1",
                peerId = "alice",
                mode = CallMode.P2P_MESH,
                epoch = 1,
                sfuSticky = false,
                iceServers = emptyList(),
                livekitUrl = null,
                livekitToken = null,
                livekitRoom = null,
                peers = listOf(peer("alice", "Alice"), peer("bob", "Bob")),
            )
            coord.start(join, InitialCallMedia(audio = true, video = false))
            assertEquals(CallMode.P2P_MESH, coord.currentSnapshot().mode)
            assertEquals(0, media.p2pCloses)

            // Transient REST rejoin failure during shared-socket reconnect must keep the
            // working P2P seat and connections alive instead of tearing them down.
            coord.handleSharedSocketReconnect()

            val snap = coord.currentSnapshot()
            assertEquals("Transient rejoin failure must not close working P2P links", 0, media.p2pCloses)
            assertEquals("Transient rejoin failure must not disconnect SFU", 0, media.sfuDisconnects)
            assertEquals("Working P2P mode must be preserved", CallMode.P2P_MESH, snap.mode)
            assertEquals(
                "Active P2P roster must remain intact",
                setOf("alice", "bob"),
                snap.tiles.map { it.id }.toSet(),
            )
            assertTrue(
                "Expected direct-connection preservation notice, got '${snap.notice}'",
                snap.notice.contains("keeping direct connection"),
            )
        } finally {
            coord.dispose()
        }
    }
}

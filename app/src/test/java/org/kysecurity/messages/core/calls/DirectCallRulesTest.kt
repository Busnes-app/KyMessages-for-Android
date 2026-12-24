package org.kysecurity.messages.core.calls

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.crypto.CallKey
import java.net.InetSocketAddress
import java.util.concurrent.CopyOnWriteArrayList

/** What a member's call does by the rules for direct calls (KyMessages-Native, `web/src/rtc/hybridCall.ts`). */
class DirectCallRulesTest {
    /** Direct links as the coordinator sees them; the test says what happens to each. */
    private class Links : CallMediaBackend {
        var listener: ((String, Long, DirectLinkEvent) -> Unit)? = null
        val open = LinkedHashMap<String, Long>()
        val video = CopyOnWriteArrayList<Boolean>()
        var onCameraOpen: suspend () -> Unit = {}
        var cameraError: Throwable? = null
        var sfuError: Throwable? = null
        var sfuBlock: CompletableDeferred<Unit>? = null
        var iceFailed: () -> Unit = {}
        var resends = 0
        @Volatile var sfu = false
        private var ids = 0L

        fun tell(peer: String, event: DirectLinkEvent) = listener!!.invoke(peer, open.getValue(peer), event)

        private fun close(peer: String) {
            val id = open.remove(peer) ?: return
            listener!!.invoke(peer, id, DirectLinkEvent.CLOSED)
        }

        override fun setP2PLinkListener(listener: ((peerId: String, linkId: Long, event: DirectLinkEvent) -> Unit)?) {
            this.listener = listener
        }

        override suspend fun connectSfu(
            url: String, token: String, myPeerId: String, iceServers: List<CallIceServer>, e2ee: Boolean,
            keyFanout: KeyFanout?, audioEnabled: Boolean, videoEnabled: Boolean, mediaVersion: Long,
            onDisconnected: (reason: String) -> Unit,
        ) {
            sfuBlock?.await()
            sfuError?.let { throw it }
            sfu = true
        }

        override suspend fun disconnectSfu() { sfu = false }
        override fun isSfuConnected() = sfu
        override suspend fun reconcileP2P(
            myPeerId: String, roomId: String, callId: String, peers: List<CallPeer>, framedPeerIds: Set<String>,
            unencryptedPeerIds: Set<String>, forceOfferPeerIds: Set<String>, iceServers: List<CallIceServer>,
            keyFanout: KeyFanout?, audioEnabled: Boolean, videoEnabled: Boolean, staged: Boolean,
            sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit, onIceFailed: () -> Unit,
        ) {
            iceFailed = onIceFailed
            val wanted = framedPeerIds + unencryptedPeerIds
            for (gone in open.keys - wanted) close(gone)
            for (peer in wanted - open.keys) {
                open[peer] = ++ids
                tell(peer, DirectLinkEvent.OPENED)
            }
        }

        override suspend fun handleP2PSignal(
            fromPeerId: String, kind: CallSignalKind, payload: Any?, framed: Boolean,
            sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
        ) = Unit

        override suspend fun resendUnansweredP2POffers(
            myPeerId: String, peers: List<CallPeer>,
            sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
        ) { resends++ }

        override suspend fun closeAllP2P() { for (peer in open.keys.toList()) close(peer) }
        override fun revokeP2PPeersImmediately(peerIds: Set<String>) { for (peer in peerIds) close(peer) }
        override fun allActiveP2PLinksGuarded() = true
        override suspend fun setLocalAudioEnabled(enabled: Boolean, mediaVersion: Long) = Unit
        override suspend fun setLocalVideoEnabled(enabled: Boolean, mediaVersion: Long) {
            if (enabled) {
                onCameraOpen()
                cameraError?.let { throw it }
            }
            video += enabled
        }
        override suspend fun switchCamera() = Unit
        override fun setSpeakerphoneEnabled(enabled: Boolean) = Unit
        override suspend fun close() = Unit
    }

    private class Wire : CallSignalTransport {
        val said = CopyOnWriteArrayList<String>()
        @Volatile var open = true
        override fun sendCallSignal(roomId: String, callId: String, toPeerId: String, kind: CallSignalKind, data: Any?): Boolean {
            if (kind == CallSignalKind.E2EE_KEY) return true
            said += "${kind.wireValue} to $toPeerId $data"
            return open
        }
        override fun sendCallMedia(roomId: String, callId: String, audio: Boolean, video: Boolean, screenShare: Boolean, protectIp: Boolean): Boolean {
            said += "video $video"
            return open
        }
        override fun sendCallMigrated(roomId: String, callId: String, epoch: Int?) = true
        override fun sendCallIceFailed(roomId: String, callId: String): Boolean { said += "ice_failed"; return open }
        override fun sendCallLinkFailed(roomId: String, callId: String, peerId: String): Boolean { said += "never worked $peerId"; return open }
        override fun close() = Unit
        fun media() = said.filter { it.startsWith("video") }
        fun asking() = said.count { it.startsWith("asking") }
    }

    private object Crypto : CallCrypto {
        override val deviceId = "DEV_ALICE_001"
        override fun seal(userId: String, deviceId: String, key: CallKey) = "sealed"
        override fun open(fromUserId: String, sealed: String): CallKey = error("not needed")
    }

    private val media = Links()
    private val wire = Wire()
    private val lost = CopyOnWriteArrayList<Pair<Boolean, String>>()
    @Volatile private var shown: CallSnapshot? = null
    @Volatile private var onShown: () -> Unit = {}
    private var coord: CallSessionCoordinator? = null
    private var server: HttpServer? = null

    @After
    fun end() {
        runBlocking { coord?.dispose() }
        server?.stop(0)
    }

    private fun person(id: String, guest: Boolean = false, video: Boolean = false) = CallPeer(
        peerId = id, userId = id, displayName = id, isGuest = guest, audio = true, video = video,
        screenShare = false, protectIp = false, joinedAtMs = 1L,
    )

    private fun seat(
        vararg others: CallPeer, max: Int = 0, relay: Boolean = false, myVideo: Boolean = false,
        mode: CallMode = CallMode.P2P_MESH,
    ) = CallJoinResponse(
        callWsPath = null, callId = "c1", roomId = "r1", peerId = "alice", mode = mode, epoch = 1,
        sfuSticky = false, iceServers = emptyList(),
        livekitUrl = "wss://rtc.example.com".takeIf { mode == CallMode.SFU_LIVEKIT },
        livekitToken = "t".takeIf { mode == CallMode.SFU_LIVEKIT }, livekitRoom = null,
        peers = listOf(person("alice", video = myVideo)) + others, sfuAvailable = relay, directMaxVideo = max,
    )

    private suspend fun start(
        join: CallJoinResponse,
        video: Boolean = false,
        limits: DirectCallLimits = DirectCallLimits(graceMs = 1),
        rejoin: (suspend (Boolean, Boolean, Boolean, Boolean) -> CallJoinResponse)? = null,
    ): CallSessionCoordinator {
        val c = CallSessionCoordinator(
            localUserId = "alice", localDisplayName = "Alice", isGuest = false, sfuAvailableInitial = false,
            crypto = Crypto, media = media, sharedSocket = { wire }, rejoin = rejoin,
            onChange = { onShown(); shown = it }, onLost = { hadVideo, why -> lost += hadVideo to why }, directLimits = limits,
        )
        coord = c
        c.start(join, InitialCallMedia(video = video))
        return c
    }

    private suspend fun CallSessionCoordinator.roster(vararg others: CallPeer, epoch: Int = 1) = handleCallStateSync(
        CallState(
            callId = "c1", roomId = "r1", active = true, mode = CallMode.P2P_MESH, epoch = epoch, sfuSticky = false,
            sfuAvailable = false, livekitUrl = null, ended = false, peers = listOf(person("alice")) + others,
        ),
    )

    private suspend fun CallSessionCoordinator.hear(kind: CallSignalKind, from: String) =
        handleSignalSync(CallSignal("c1", "r1", from, "alice", kind, JSONObject()))

    private suspend fun CallSessionCoordinator.migrate(reason: String, mode: CallMode, epoch: Int = 1, vararg others: CallPeer) =
        handleMigrateSync(
            CallMigratePayload(
                callId = "c1", roomId = "r1", epoch = epoch, targetMode = mode, reason = reason,
                livekitUrl = "wss://rtc.example.com".takeIf { mode == CallMode.SFU_LIVEKIT },
                livekitToken = "t".takeIf { mode == CallMode.SFU_LIVEKIT }, livekitRoom = null, iceServers = emptyList(),
                peers = if (others.isEmpty()) emptyList() else listOf(person("alice")) + others,
            ),
        )

    /** As the server sends it: it names only the person who is ready now. */
    private suspend fun CallSessionCoordinator.ready(newcomer: CallPeer) = handleMigrateSync(
        CallMigratePayload(
            callId = "c1", roomId = "r1", epoch = 1, targetMode = CallMode.P2P_MESH, reason = "peer_signaling_ready",
            livekitUrl = null, livekitToken = null, livekitRoom = null, iceServers = emptyList(), peers = listOf(newcomer),
        ),
    )

    private suspend fun until(what: String, check: () -> Boolean) = try {
        withTimeout(10_000) { while (!check()) delay(5) }
    } catch (e: kotlinx.coroutines.TimeoutCancellationException) {
        throw AssertionError("$what; said ${wire.said}, lost $lost, shown $shown", e)
    }

    // ---- links

    @Test
    fun theCallEndsWithTheReasonWhenItsOnlyLinkNeverConnects() = runBlocking {
        start(seat(person("bob")))
        media.tell("bob", DirectLinkEvent.ANSWERED)
        media.tell("bob", DirectLinkEvent.FAILED)
        until("the call ends") { lost.isNotEmpty() }
        assertEquals(listOf(false to DirectCallTexts.CALL_BLOCKED), lost)
        assertEquals(listOf("ice_failed", "link_failed to bob {}", "never worked bob"), wire.said)
    }

    @Test
    fun oneFailedLinkIsNamedAndTheCallGoesOn() = runBlocking {
        val c = start(seat(person("bob"), person("carol")))
        assertEquals(listOf(DirectLinkState.CONNECTING, DirectLinkState.CONNECTING), shown!!.tiles.drop(1).map { it.link })
        media.tell("carol", DirectLinkEvent.CONNECTED)
        media.tell("bob", DirectLinkEvent.FAILED)
        until("bob is named") { shown!!.unlinkedNames == listOf("bob") }
        c.roster(person("bob"), person("carol"))
        assertTrue(lost.isEmpty())
        assertNull(shown!!.tiles.single { it.id == "carol" }.link)
        // Carol was the only one we were connected with.
        c.roster(person("bob"))
        until("the call ends") { lost.isNotEmpty() }
    }

    @Test
    fun aLastPersonWhoLeavesTooSoonLeavesUsWaitingUnlessTheyReportedTheLink() = runBlocking {
        val c = start(seat(person("bob")))
        c.roster()
        assertEquals(DirectCallTexts.OTHER_LEFT, shown!!.notice)
        assertTrue(lost.isEmpty())
        c.roster(person("bob"))
        assertEquals("", shown!!.notice)
        c.hear(CallSignalKind.LINK_FAILED, "bob")
        assertTrue("only remembered", lost.isEmpty())
        c.roster()
        assertEquals(listOf(false to DirectCallTexts.CALL_BLOCKED), lost)
    }

    @Test
    fun linksWeClosedForTheCallServerSayNothingAboutWhoLeavesLater() = runBlocking {
        val c = start(seat(person("bob"), relay = true))
        c.migrate("ice_failed", CallMode.SFU_LIVEKIT, 2, person("bob"))
        assertEquals(CallMode.SFU_LIVEKIT, shown!!.mode)
        c.roster(epoch = 2) // bob was heard over the call server, and has left now
        c.migrate("within_p2p_budget", CallMode.P2P_MESH, 3)
        c.roster(epoch = 3)
        assertEquals(CallMode.P2P_MESH, shown!!.mode)
        assertEquals("", shown!!.notice)
    }

    @Test
    fun aLinkThatIsOnlyDisconnectedIsReportedToTheServerAlone() = runBlocking {
        start(seat(person("bob")))
        media.tell("bob", DirectLinkEvent.CONNECTED)
        media.iceFailed()
        delay(50) // longer than the grace after a failure
        assertEquals(listOf("ice_failed"), wire.said)
        assertTrue(lost.isEmpty())
    }

    // ---- the question about a guest

    @Test
    fun aGuestIsToldThatOurUserIsBeingAskedUntilTheyAnswered() = runBlocking {
        val c = start(seat(person("gast", guest = true)), limits = DirectCallLimits(askingAgainMs = 40))
        assertEquals("asking to gast {}", wire.said.first())
        assertTrue("no link before the answer", media.open.isEmpty())
        until("it is said again") { wire.asking() >= 3 }
        c.allowWithoutE2EE()
        assertEquals(setOf("gast"), media.open.keys)
        delay(60)
        val afterAnswer = wire.asking()
        delay(150)
        assertEquals("nothing more after the answer", afterAnswer, wire.asking())
    }

    @Test
    fun eachOfferAndReadySignalOfAGuestIsAnsweredWithAsking() = runBlocking {
        val c = start(seat(person("gast", guest = true)))
        assertEquals(1, wire.asking())
        c.hear(CallSignalKind.OFFER, "gast")
        assertEquals(2, wire.asking())
        c.hear(CallSignalKind.ICE, "gast")
        assertEquals(2, wire.asking())
        c.ready(person("gast", guest = true))
        assertEquals(3, wire.asking())
    }

    @Test
    fun aCallThatAsksAboutAGuestDoesNotEnd() = runBlocking {
        val c = start(seat(person("bob"), person("gast", guest = true)))
        media.tell("bob", DirectLinkEvent.FAILED)
        until("bob is named") { shown!!.unlinkedNames == listOf("bob") }
        c.roster(person("bob"), person("gast", guest = true))
        assertTrue(lost.isEmpty())
    }

    @Test
    fun aThirdPersonWhoIsReadyLeavesTheOtherLinksAlone() = runBlocking {
        val c = start(seat(person("bob")))
        media.tell("bob", DirectLinkEvent.CONNECTED)
        c.roster(person("bob"), person("carol"))
        val links = media.open.toMap()
        c.ready(person("carol"))
        assertEquals(links, media.open.toMap())
        assertEquals(listOf("alice", "bob", "carol"), shown!!.tiles.map { it.id })
        assertEquals(1, media.resends)
    }

    /** The manager's lock can be held by somebody who closes a link and waits for WebRTC's thread. */
    @Test
    fun aLinksThreadNeverWaitsForTheScreen() = runBlocking {
        start(seat(person("bob")))
        val busy = java.util.concurrent.CountDownLatch(1)
        onShown = { busy.await(5, java.util.concurrent.TimeUnit.SECONDS) }
        val webRtc = kotlin.concurrent.thread { media.tell("bob", DirectLinkEvent.CONNECTED) }
        webRtc.join(2_000)
        val waited = webRtc.isAlive
        busy.countDown()
        assertFalse("WebRTC's thread waits for the screen", waited)
        until("the link shows as working") { shown!!.tiles.last().link == null }
    }

    @Test
    fun aCallServerThatCannotBeReachedAtTheStartLosesTheCall() = runBlocking {
        media.sfuError = IllegalStateException("no route")
        start(seat(person("bob"), mode = CallMode.SFU_LIVEKIT), video = true)
        assertEquals(listOf(true to DirectCallTexts.CALL_LOST), lost)
    }

    // ---- room for video

    @Test
    fun aCameraWithoutRoomStaysOffAndSaysWhy() = runBlocking {
        val c = start(seat(person("bob"), person("carol"), max = 2))
        c.toggleVideo()
        assertEquals("Video works with up to 2 people. Continue with voice, or make the group smaller.", shown!!.notice)
        assertTrue("the camera was never opened", media.video.isEmpty())
        assertTrue(wire.media().isEmpty())
        c.roster(person("bob"))
        c.toggleVideo()
        assertTrue(shown!!.video)
        assertEquals("the refusal is over", "", shown!!.notice)
    }

    @Test
    fun withAGuestInTheCallACameraNeverWaitsForTheCallServer() = runBlocking {
        val c = start(seat(person("bob"), person("gast", guest = true), max = 2, relay = true))
        c.toggleVideo()
        assertEquals(DirectCallTexts.videoFull(2), shown!!.notice)
        assertTrue(wire.media().isEmpty())
    }

    @Test
    fun aCameraWaitsForTheCallServerAndStartsThere() = runBlocking {
        val c = start(seat(person("bob"), person("carol"), max = 2, relay = true))
        c.toggleVideo()
        assertEquals(DirectCallTexts.VIDEO_WAITS, shown!!.notice)
        assertEquals("asked for, not started", listOf("video true"), wire.media())
        assertFalse(shown!!.video)
        assertTrue(media.video.isEmpty())
        c.migrate("video_limit", CallMode.SFU_LIVEKIT, 2, person("bob"), person("carol"))
        assertTrue(shown!!.video)
        assertEquals(listOf(true), media.video.toList())
        assertEquals("", shown!!.notice)
    }

    @Test
    fun aCameraThatWaitsInVainStaysOffAndTheServerHearsIt() = runBlocking {
        val c = start(seat(person("bob"), person("carol"), max = 2, relay = true), limits = DirectCallLimits(videoMoveMs = 30))
        c.toggleVideo()
        until("it gives up") { shown!!.notice == DirectCallTexts.VIDEO_STAYS_OFF }
        assertEquals(listOf("video true", "video false"), wire.media())
        assertTrue(media.video.isEmpty())
    }

    @Test
    fun aMoveThatFailsLeavesTheWaitingCameraOff() = runBlocking {
        val c = start(seat(person("bob"), person("carol"), max = 2, relay = true))
        c.toggleVideo()
        media.sfuError = IllegalStateException("no route")
        c.migrate("video_limit", CallMode.SFU_LIVEKIT, 2, person("bob"), person("carol"))
        assertEquals(listOf("video true", "video false"), wire.media())
        assertFalse(shown!!.video)
        assertEquals(CallMode.P2P_MESH, shown!!.mode)
    }

    @Test
    fun aSecondPressOrAClosedSocketEndsTheWait() = runBlocking {
        val c = start(seat(person("bob"), person("carol"), max = 2, relay = true))
        c.toggleVideo()
        c.toggleVideo()
        assertEquals("", shown!!.notice)
        assertEquals(listOf("video true", "video false"), wire.media())
        wire.open = false
        c.toggleVideo()
        assertEquals(DirectCallTexts.VIDEO_STAYS_OFF, shown!!.notice)
        assertTrue(media.video.isEmpty())
    }

    @Test
    fun theServersRefusalTurnsARunningCameraOffAndTheCallStays() = runBlocking {
        val c = start(seat(person("bob"), max = 2))
        c.toggleVideo()
        assertTrue(shown!!.video)
        c.migrate("video_refused", CallMode.P2P_MESH)
        assertFalse(shown!!.video)
        assertEquals(DirectCallTexts.videoFull(2), shown!!.notice)
        assertEquals(listOf(true, false), media.video.toList())
        assertEquals(setOf("bob"), media.open.keys)
        assertTrue(lost.isEmpty())
    }

    @Test
    fun theServersRefusalEndsTheWaitForTheCallServer() = runBlocking {
        val c = start(seat(person("bob"), person("carol"), max = 2, relay = true))
        c.toggleVideo()
        c.migrate("video_refused", CallMode.P2P_MESH)
        assertEquals(DirectCallTexts.VIDEO_STAYS_OFF, shown!!.notice)
        assertEquals(listOf("video true", "video false"), wire.media())
    }

    @Test
    fun somebodyWhoJoinsWhileTheCameraOpensTakesItsRoom() = runBlocking {
        val c = start(seat(person("bob"), max = 2))
        media.onCameraOpen = {
            media.open["carol"] = 99
            media.tell("carol", DirectLinkEvent.OPENED) // their offer is here before the roster
        }
        c.toggleVideo()
        assertFalse(shown!!.video)
        assertEquals(DirectCallTexts.videoFull(2), shown!!.notice)
        assertEquals("on, then off again", listOf(true, false), media.video.toList())
        assertTrue(wire.media().isEmpty())
    }

    @Test
    fun aSeatWithoutTheCameraWeAskedForStartsWithVoice() = runBlocking {
        start(seat(person("bob"), person("carol"), max = 2, myVideo = false), video = true)
        assertFalse(shown!!.video)
        assertEquals(DirectCallTexts.videoFull(2), shown!!.notice)
        coord!!.dispose()
        start(seat(person("bob"), max = 2, myVideo = true), video = true)
        assertTrue(shown!!.video)
        coord!!.dispose()
        // Single-tenant servers have no limit: nothing is concluded from the seat.
        start(seat(person("bob"), max = 0, myVideo = false), video = true)
        assertTrue(shown!!.video)
    }

    @Test
    fun aCameraNobodyTakesGoesOffAgainAndTheServerHearsTheTruth() = runBlocking {
        val c = start(seat(person("bob")))
        media.cameraError = IllegalStateException("the call server did not take it")
        c.toggleVideo()
        assertEquals("Could not turn on the camera: the call server did not take it", shown!!.notice)
        assertFalse(shown!!.video)
        assertEquals(listOf(false), media.video.toList())
        assertEquals(listOf("video false"), wire.media())
    }

    // ---- losing the call

    @Test
    fun aRelayCallThatNothingConnectsAnyMoreEnds() = runBlocking {
        val c = start(seat(person("bob"), mode = CallMode.SFU_LIVEKIT, relay = true), video = true)
        // A guest comes and our user agrees, but the connection without encryption fails.
        media.sfuError = IllegalStateException("gone")
        c.roster(person("bob"), person("gast", guest = true))
        assertTrue("held for the answer", lost.isEmpty())
        c.allowWithoutE2EE()
        assertEquals(listOf(true to DirectCallTexts.CALL_LOST), lost)
    }

    @Test
    fun aSeatThatCannotBeTakenAgainEndsARelayCall() = runBlocking {
        val c = start(seat(person("bob"), mode = CallMode.SFU_LIVEKIT, relay = true), rejoin = { _, _, _, _ -> error("no server") })
        media.sfu = false
        c.handleSharedSocketReconnect()
        assertEquals(listOf(false to DirectCallTexts.CALL_LOST), lost)
    }

    // ---- what the server hears and says

    @Test
    fun joinSaysTheRulesAndALostCallKeepsItsPlace() {
        val bodies = CopyOnWriteArrayList<Pair<String, JSONObject>>()
        val http = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).also { server = it }
        http.createContext("/") { ex ->
            bodies += ex.requestURI.path.substringAfterLast('/') to JSONObject(ex.requestBody.readBytes().decodeToString())
            val reply = """{"call_id":"c1","room_id":"r1","peer_id":"p1","mode":"p2p_mesh","sfu_available":true,"direct_max_video":4,"peers":[]}"""
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, reply.length.toLong())
            ex.responseBody.use { it.write(reply.toByteArray()) }
        }
        http.start()
        val origin = "http://127.0.0.1:${http.address.port}"
        val api = HttpCallServerClient(AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true), origin, "tok")
        val seat = api.joinCall("r1")
        api.joinCallForRing("r1", "ring1")
        api.leaveCall("r1")
        api.leaveLostCall("r1")
        assertEquals(listOf("join", "join", "leave", "leave"), bodies.map { it.first })
        assertEquals(listOf(1, 1), bodies.take(2).map { it.second.getInt("direct_rules") })
        assertEquals(listOf(false, true), bodies.drop(2).map { it.second.getBoolean("lost") })
        assertEquals(4, seat.directMaxVideo)
        assertTrue(seat.sfuAvailable)
    }
}

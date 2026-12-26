package org.kysecurity.messages.core.calls

import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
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
        val linkedWithVideo = CopyOnWriteArrayList<Boolean>()
        val heard = CopyOnWriteArrayList<String>()
        var opened = 0
        var stagings = 0
        var onCameraOpen: suspend () -> Unit = {}
        var cameraError: Throwable? = null
        var sfuError: Throwable? = null
        var sfuBlock: CompletableDeferred<Unit>? = null
        var iceFailed: () -> Unit = {}
        var resends = 0
        var linksConnect: CompletableDeferred<Unit>? = null
        @Volatile var sfu = false
        val sfuConnects = CopyOnWriteArrayList<Boolean>()
        var videoCheck: () -> Boolean = { true }
        var stagedLinksWork = true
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
            sfuConnects += e2ee
            sfu = true
        }

        override fun setP2PVideoCheck(mayAdd: () -> Boolean) { videoCheck = mayAdd }

        override suspend fun disconnectSfu() { sfu = false }
        override suspend fun awaitP2PConnected(peerIds: Set<String>, timeoutMs: Long): Boolean {
            linksConnect?.await()
            return stagedLinksWork
        }
        override fun isSfuConnected() = sfu
        override suspend fun reconcileP2P(
            myPeerId: String, roomId: String, callId: String, peers: List<CallPeer>, framedPeerIds: Set<String>,
            unencryptedPeerIds: Set<String>, forceOfferPeerIds: Set<String>, iceServers: List<CallIceServer>,
            keyFanout: KeyFanout?, audioEnabled: Boolean, videoEnabled: Boolean, staged: Boolean,
            sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit, onIceFailed: () -> Unit,
        ) {
            iceFailed = onIceFailed
            linkedWithVideo += videoEnabled
            if (staged) stagings++
            val wanted = framedPeerIds + unencryptedPeerIds
            for (gone in open.keys - wanted) close(gone)
            for (peer in wanted - open.keys) {
                opened++
                open[peer] = ++ids
                tell(peer, DirectLinkEvent.OPENED)
            }
        }

        override suspend fun handleP2PSignal(
            fromPeerId: String, kind: CallSignalKind, payload: Any?, framed: Boolean,
            sendSignal: (toPeerId: String, kind: CallSignalKind, payload: Any?) -> Unit,
        ) {
            heard += "${kind.wireValue} from $fromPeerId ${if (framed) "encrypted" else "open"}"
            if (fromPeerId !in open) {
                open[fromPeerId] = ++ids
                tell(fromPeerId, DirectLinkEvent.OPENED)
            }
        }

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
        val hideIp = CopyOnWriteArrayList<Boolean>()
        override fun sendCallSignal(roomId: String, callId: String, toPeerId: String, kind: CallSignalKind, data: Any?): Boolean {
            if (kind == CallSignalKind.E2EE_KEY) return true
            said += "${kind.wireValue} to $toPeerId $data"
            return open
        }
        override fun sendCallMedia(roomId: String, callId: String, audio: Boolean, video: Boolean, screenShare: Boolean, protectIp: Boolean): Boolean {
            said += "video $video"
            hideIp += protectIp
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
    private val lostHiding = CopyOnWriteArrayList<Boolean>()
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
        hideIp: Boolean = false,
        hideIpMs: Long = 10_000L,
    ): CallSessionCoordinator {
        val c = CallSessionCoordinator(
            localUserId = "alice", localDisplayName = "Alice", isGuest = false, sfuAvailableInitial = false,
            crypto = Crypto, media = media, sharedSocket = { wire }, rejoin = rejoin,
            onChange = { onShown(); shown = it }, onLost = { hadVideo, hidIp, why -> lostHiding += hidIp; lost += hadVideo to why }, directLimits = limits,
            protectIpTimeoutMs = hideIpMs,
        )
        coord = c
        c.start(join, InitialCallMedia(video = video, protectIp = hideIp))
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

    @Test
    fun aRefusedReturnEndsTheCallAndAnOutageDoesNot() = runBlocking {
        for (status in listOf(401, 403, 404, 409, 410)) {
            lost.clear()
            val c = start(seat(person("bob")), rejoin = { _, _, _, _ -> throw CallApiException(status, null, "no") })
            media.tell("bob", DirectLinkEvent.CONNECTED)
            c.handleSharedSocketReconnect()
            assertEquals("$status", listOf(false to DirectCallTexts.CALL_LOST), lost)
            assertTrue("$status", c.seatRefused)
            c.dispose()
        }
        lost.clear()
        for (status in listOf(429, 500, 503)) {
            val c = start(seat(person("bob")), rejoin = { _, _, _, _ -> throw CallApiException(status, null, "later") })
            c.handleSharedSocketReconnect()
            assertTrue("$status", lost.isEmpty())
            assertEquals("$status", setOf("bob"), media.open.keys)
            assertFalse(c.seatRefused)
            c.dispose()
        }
    }

    @Test
    fun aRefusedReturnEndsACallOverTheCallServerToo() = runBlocking {
        val c = start(
            seat(person("bob"), mode = CallMode.SFU_LIVEKIT, relay = true),
            rejoin = { _, _, _, _ -> throw CallApiException(404, null, "Room not found") },
        )
        c.handleSharedSocketReconnect()
        assertEquals(listOf(false to DirectCallTexts.CALL_LOST), lost)
    }

    @Test
    fun aCameraRefusedAtTheReturnIsOffBeforeTheNewLinks() = runBlocking {
        val c = start(
            seat(person("bob"), max = 2, myVideo = true), video = true,
            rejoin = { _, _, _, _ -> seat(person("bob"), person("carol"), max = 2).copy(peerId = "alice2", peers = listOf(person("alice2"), person("bob"), person("carol"))) },
        )
        assertEquals(listOf(true), media.linkedWithVideo.toList())
        c.handleSharedSocketReconnect()
        assertEquals(setOf("bob", "carol"), media.open.keys)
        assertEquals("the new links start without the camera", listOf(true, false), media.linkedWithVideo.toList())
        assertEquals(listOf(false), media.video.toList())
        assertEquals(DirectCallTexts.videoFull(2), shown!!.notice)
    }

    // ---- signals of somebody the roster doesn't name yet

    @Test
    fun aGuestsOfferBeforeTheRosterWaitsForTheRosterAndForOurAnswer() = runBlocking {
        val c = start(seat(person("bob")))
        c.hear(CallSignalKind.OFFER, "gast")
        c.hear(CallSignalKind.ICE, "gast")
        assertEquals("no link to an unknown person", setOf("bob"), media.open.keys)
        assertTrue(media.heard.isEmpty())
        assertEquals("nobody is asked about them yet", 0, wire.asking())

        c.roster(person("bob"), person("gast", guest = true))
        assertEquals(CallConsent.GUESTS, shown!!.consent)
        assertEquals("no link before the answer", setOf("bob"), media.open.keys)
        assertTrue(media.heard.isEmpty())
        assertTrue(wire.asking() > 0)

        c.allowWithoutE2EE()
        assertEquals(setOf("bob", "gast"), media.open.keys)
    }

    @Test
    fun aMembersOfferBeforeTheRosterIsHandledEncryptedAndInItsOrder() = runBlocking {
        val c = start(seat(person("bob")))
        c.hear(CallSignalKind.OFFER, "carol")
        c.hear(CallSignalKind.ICE, "carol")
        assertTrue(media.heard.isEmpty())
        c.roster(person("bob"), person("carol"))
        assertEquals(listOf("offer from carol encrypted", "ice from carol encrypted"), media.heard.toList())
        c.roster(person("bob"), person("carol"))
        assertEquals("only once", 2, media.heard.size)
    }

    /** After "Continue without encryption", a guest's offer must not be taken for a member's. */
    @Test
    fun anUnknownOfferWaitsAlsoOnceOurUserAgreedToGuests() = runBlocking {
        val c = start(seat(person("gast", guest = true)))
        c.allowWithoutE2EE()
        c.hear(CallSignalKind.OFFER, "gast2")
        assertTrue(media.heard.isEmpty())
        c.roster(person("gast", guest = true), person("gast2", guest = true))
        assertEquals(listOf("offer from gast2 open"), media.heard.toList())
    }

    @Test
    fun onlySoManyUnknownSignalsWait() = runBlocking {
        val c = start(seat(person("bob")))
        repeat(200) { c.hear(CallSignalKind.ICE, "carol") }
        repeat(8) { c.hear(CallSignalKind.OFFER, "x$it") } // the ninth sender takes the first one's room
        c.roster(person("bob"), person("carol"), person("x7"))
        assertEquals(listOf("offer from x7 encrypted"), media.heard.toList())
        repeat(200) { c.hear(CallSignalKind.ICE, "dora") }
        c.roster(person("bob"), person("dora"))
        assertEquals(64, media.heard.count { it.startsWith("ice from dora") })
    }

    // ---- Hide IP

    @Test
    fun aCallThatHidesTheAddressNeverOpensALinkAndEndsWithoutACallServer() = runBlocking {
        start(seat(person("bob"), relay = true), hideIp = true, hideIpMs = 50)
        assertTrue(shown!!.protectIpPending)
        until("the call ends") { lost.isNotEmpty() }
        assertEquals(listOf(false to DirectCallTexts.CALL_LOST), lost)
        assertEquals("joining again keeps Hide IP", listOf(true), lostHiding)
        assertEquals(0, media.opened)
    }

    @Test
    fun aCallThatHidesTheAddressEndsAtOnceWhereNoCallServerExists() = runBlocking {
        start(seat(person("bob")), hideIp = true)
        until("the call ends") { lost.isNotEmpty() }
        assertEquals("joining again keeps Hide IP", listOf(true), lostHiding)
        assertEquals(0, media.opened)
    }

    @Test
    fun aCallThatHidesTheAddressStartsOverTheCallServerWhenItComes() = runBlocking {
        val c = start(seat(person("bob"), relay = true), hideIp = true, hideIpMs = 300)
        c.hear(CallSignalKind.OFFER, "bob")
        assertTrue(media.heard.isEmpty())
        c.migrate("protect_ip", CallMode.SFU_LIVEKIT, 2, person("bob"))
        assertTrue(shown!!.protectIp)
        delay(500)
        assertTrue(lost.isEmpty())
        assertEquals(0, media.opened)
    }

    @Test
    fun aStepToDirectLinksIsRefusedWhileTheAddressIsHidden() = runBlocking {
        val c = start(seat(person("bob"), mode = CallMode.SFU_LIVEKIT, relay = true), hideIp = true, hideIpMs = 300)
        c.migrate("within_p2p_budget", CallMode.P2P_MESH, 2, person("bob"))
        c.hear(CallSignalKind.OFFER, "bob")
        assertEquals("the server hears it again", listOf(true), wire.hideIp.toList())
        assertEquals(CallMode.SFU_LIVEKIT, shown!!.mode)
        c.migrate("protect_ip", CallMode.SFU_LIVEKIT, 3, person("bob"))
        delay(500)
        assertTrue("the call came back to the call server", lost.isEmpty())

        c.migrate("within_p2p_budget", CallMode.P2P_MESH, 4, person("bob"))
        until("the call ends") { lost.isNotEmpty() }
        assertEquals(0, media.opened)
        assertEquals(0, media.stagings)
        assertTrue(media.heard.isEmpty())
    }

    @Test
    fun hidingTheAddressStopsAStepToDirectLinksThatHasBegun() = runBlocking {
        val c = start(seat(person("bob"), mode = CallMode.SFU_LIVEKIT, relay = true), hideIpMs = 50)
        media.linksConnect = CompletableDeferred()
        val step = async { c.migrate("within_p2p_budget", CallMode.P2P_MESH, 2, person("bob")) }
        until("the links are prepared") { media.stagings == 1 }
        c.toggleProtectIp()
        assertTrue(media.open.isEmpty())
        media.linksConnect!!.complete(Unit)
        step.await()
        until("the call ends") { lost.isNotEmpty() }
        assertTrue(media.open.isEmpty())
        assertEquals(CallMode.SFU_LIVEKIT, shown!!.mode)
    }

    @Test
    fun showingTheAddressAgainFollowsTheOthersToDirectLinks() = runBlocking {
        val c = start(
            seat(person("bob"), mode = CallMode.SFU_LIVEKIT, relay = true), hideIp = true,
            rejoin = { _, _, _, hide -> seat(person("bob"), relay = true).copy(epoch = 2).also { assertFalse(hide) } },
        )
        c.migrate("within_p2p_budget", CallMode.P2P_MESH, 2, person("bob"))
        c.toggleProtectIp()
        assertEquals(CallMode.P2P_MESH, shown!!.mode)
        assertEquals(setOf("bob"), media.open.keys)
        assertTrue(lost.isEmpty())
    }

    @Test
    fun aReturnWhileTheAddressIsHiddenOpensNoLinks() = runBlocking {
        val c = start(
            seat(person("bob"), mode = CallMode.SFU_LIVEKIT, relay = true), hideIp = true, hideIpMs = 50,
            rejoin = { _, _, _, _ -> seat(person("bob"), relay = true) },
        )
        c.handleSharedSocketReconnect()
        until("the call ends") { lost.isNotEmpty() }
        assertEquals(0, media.opened)
    }

    @Test
    fun afterARefusedStepAReturnThatFailsEndsTheCall() = runBlocking {
        val c = start(
            seat(person("bob"), mode = CallMode.SFU_LIVEKIT, relay = true), hideIp = true,
            rejoin = { _, _, _, _ -> error("no server") },
        )
        c.migrate("within_p2p_budget", CallMode.P2P_MESH, 2, person("bob"))
        c.handleSharedSocketReconnect()
        assertEquals("the others are no longer on the call server", listOf(false to DirectCallTexts.CALL_LOST), lost)
    }

    @Test
    fun aRequestDuringADirectCallKeepsItsLinksAndOpensNoMore() = runBlocking {
        val c = start(seat(person("bob"), relay = true), hideIpMs = 300)
        media.tell("bob", DirectLinkEvent.CONNECTED)
        c.toggleProtectIp()
        c.roster(person("bob"), person("carol"))
        c.hear(CallSignalKind.OFFER, "carol")
        assertEquals(setOf("bob"), media.open.keys)
        assertTrue(media.heard.isEmpty())
        until("the request ends") { !shown!!.protectIpPending }
        until("carol's link opens after the notice") { media.open.keys == setOf("bob", "carol") }
        assertTrue(lost.isEmpty())
        assertEquals("the server hears the truth", listOf(true, false), wire.hideIp.toList())
    }

    @Test
    fun aRequestTakenBackOpensTheLinksThatWereLeftOut() = runBlocking {
        val c = start(seat(person("bob"), relay = true))
        c.toggleProtectIp()
        c.roster(person("bob"), person("carol"))
        assertEquals(setOf("bob"), media.open.keys)
        c.toggleProtectIp()
        assertEquals(setOf("bob", "carol"), media.open.keys)
    }

    @Test
    fun aLostCallSaysWhetherTheAddressWasHidden() = runBlocking {
        for (state in listOf("on", "pending", "off")) {
            lost.clear()
            lostHiding.clear()
            val mode = if (state == "on") CallMode.SFU_LIVEKIT else CallMode.P2P_MESH
            val c = start(
                seat(person("bob"), mode = mode, relay = true), hideIp = state == "on",
                rejoin = { _, _, _, _ -> throw CallApiException(409, null, "gone") },
            )
            if (state == "pending") c.toggleProtectIp()
            c.handleSharedSocketReconnect()
            assertEquals(state, listOf(state != "off"), lostHiding)
            c.dispose()
        }
    }

    // ---- what was agreed to for one call

    private fun guestSeat(mode: CallMode, call: String = "c1") =
        seat(person("gast", guest = true), mode = mode, relay = true).copy(callId = call)

    @Test
    fun anUnencryptedConnectionEndsWithItsCallAndIsAskedAboutAgain() = runBlocking {
        var next = "c1"
        val c = start(guestSeat(CallMode.SFU_LIVEKIT), rejoin = { _, _, _, _ -> guestSeat(CallMode.SFU_LIVEKIT, next) })
        assertEquals(CallConsent.RELAY, shown!!.consent)
        c.allowWithoutE2EE()
        assertEquals(listOf(false), media.sfuConnects)

        c.handleSharedSocketReconnect()
        assertEquals("the same call goes on as it was", listOf(false), media.sfuConnects)
        assertTrue(media.sfu)
        assertNull(shown!!.consent)

        next = "c2"
        c.handleSharedSocketReconnect()
        assertFalse("nothing goes on into the new call", media.sfu)
        assertEquals(CallConsent.RELAY, shown!!.consent)
        assertTrue(lost.isEmpty())
        c.allowWithoutE2EE()
        assertEquals(listOf(false, false), media.sfuConnects)
        assertNull(shown!!.consent)
    }

    @Test
    fun directLinksEndWithTheirCallToo() = runBlocking {
        val c = start(guestSeat(CallMode.P2P_MESH), rejoin = { _, _, _, _ -> guestSeat(CallMode.SFU_LIVEKIT, "c2") })
        c.allowWithoutE2EE()
        assertEquals(setOf("gast"), media.open.keys)
        c.handleSharedSocketReconnect()
        assertTrue("the guest is asked about again", media.open.isEmpty())
        assertEquals(CallConsent.RELAY, shown!!.consent)
        assertTrue(media.sfuConnects.isEmpty())
    }

    @Test
    fun aCallServerNoLongerOfferedIsNotAskedAboutOrOpened() = runBlocking {
        val c = start(guestSeat(CallMode.P2P_MESH), rejoin = { _, _, _, _ -> guestSeat(CallMode.P2P_MESH) })
        c.migrate("ice_failed", CallMode.SFU_LIVEKIT, 1)
        assertEquals(CallConsent.RELAY, shown!!.consent)
        c.handleSharedSocketReconnect()
        assertEquals(CallConsent.GUESTS, shown!!.consent)
        c.allowWithoutE2EE()
        assertTrue(media.sfuConnects.isEmpty())
        assertEquals(setOf("gast"), media.open.keys)
    }

    // ---- moves

    @Test
    fun somebodyWhoIsReadyMovesNobody() = runBlocking {
        val direct = start(guestSeat(CallMode.P2P_MESH))
        direct.migrate("ice_failed", CallMode.SFU_LIVEKIT, 1)
        direct.ready(person("gast", guest = true))
        assertEquals("the question about the call server stays", CallConsent.RELAY, shown!!.consent)
        direct.dispose()

        val relayed = start(seat(person("bob"), mode = CallMode.SFU_LIVEKIT, relay = true))
        relayed.ready(person("bob"))
        assertEquals(CallMode.SFU_LIVEKIT, shown!!.mode)
        assertEquals(0, media.stagings)
        assertTrue(media.sfu)
    }

    @Test
    fun aStepToDirectLinksThatFailsLeavesTheQuestionAboutTheCallServer() = runBlocking {
        val c = start(seat(person("bob"), mode = CallMode.SFU_LIVEKIT, relay = true))
        c.roster(person("bob"), person("gast", guest = true))
        assertEquals(CallConsent.RELAY, shown!!.consent)
        media.stagedLinksWork = false
        c.migrate("within_p2p_budget", CallMode.P2P_MESH, 2, person("bob"), person("gast", guest = true))
        until("the step has failed") { !shown!!.migrating }
        assertEquals(CallMode.SFU_LIVEKIT, shown!!.mode)
        assertEquals(CallConsent.RELAY, shown!!.consent)
    }

    @Test
    fun aModeWeDoNotKnowIsNeverTakenForDirectLinks() {
        fun frame(target: String) = CallSocket.parseServerFrame(
            """{"t":"call.migrate","room":"r1","d":{"call_id":"c1","room_id":"r1","epoch":2$target}}""",
        )
        assertNull(frame(""))
        assertNull(frame(""","target_mode":"sfu_new""""))
        assertEquals(CallMode.P2P_MESH, (frame(""","target_mode":"p2p_mesh"""") as CallWireEvent.CallMigrateEvent).migrate.targetMode)
        for (mode in listOf("", ""","mode":"sfu_new"""")) {
            val answer = JSONObject("""{"call_id":"c1","room_id":"r1","peer_id":"alice"$mode}""")
            assertEquals(502, assertThrows(CallApiException::class.java) { CallJsonParser.parseJoinResponse(answer) }.statusCode)
        }
    }

    // ---- whose signals

    @Test
    fun onlySignalsForUsInThisRoomCount() = runBlocking {
        val c = start(seat(person("bob")))
        suspend fun hear(room: String, to: String) = c.handleSignalSync(CallSignal("c1", room, "bob", to, CallSignalKind.ICE, JSONObject()))
        hear("r2", "alice")
        hear("r1", "carol")
        assertTrue("${media.heard}", media.heard.isEmpty())
        hear("r1", "alice")
        hear("r1", "")
        assertEquals(2, media.heard.size)

        fun frame(room: String) = CallSocket.parseServerFrame(
            """{"t":"call.signal","room":"$room","d":{"call_id":"c1","from_peer_id":"bob","kind":"ice","data":{}}}""",
        )
        assertNull(frame(""))
        assertEquals("r1", (frame("r1") as CallWireEvent.CallSignalEvent).signal.roomId)
    }

    @Test
    fun aLinksCameraAsksWhetherThereIsRoom() = runBlocking {
        val c = start(seat(person("bob"), max = 2))
        assertTrue(media.videoCheck())
        c.roster(person("bob"), person("carol"))
        assertFalse(media.videoCheck())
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

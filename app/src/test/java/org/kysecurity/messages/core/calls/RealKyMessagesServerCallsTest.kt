package org.kysecurity.messages.core.calls

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.LoginOutcome
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.chat.ChatEngine
import org.kysecurity.messages.core.chat.HttpChatServerClient
import org.kysecurity.messages.core.chat.InMemoryChatStorage
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.HttpKeyServerClient
import org.kysecurity.messages.core.crypto.InMemoryCryptoStorage
import java.io.File
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Real-server end-to-end call interop tests against a live `KyMessages-Native` server binary
 * (and optional real `livekit-server` + Playwright PWA browser) when `KYMESSAGES_SERVER_BIN` is set.
 *
 * Always launches the throwaway server with `PUSH_RELAY_URL=` and `APNS_RELAY_URL=` empty.
 */
class RealKyMessagesServerCallsTest {

    private class CipherMediaBackend(val cipher: CallFrameCipher = CallFrameCipher()) : CallMediaBackend {
        val lastSfuUrl = AtomicReference<String?>(null)
        val lastSfuToken = AtomicReference<String?>(null)
        val lastSfuE2EE = AtomicReference<Boolean?>(null)
        val receivedPeerKeys = java.util.concurrent.ConcurrentHashMap<String, Pair<Int, ByteArray>>()
        val sentLocalKey = AtomicReference<Pair<Int, ByteArray>?>(null)
        private val recordingSink = object : CallKeySink {
            override fun setSendKey(index: Int, rawCallKey: ByteArray) {
                sentLocalKey.set(index to rawCallKey.copyOf())
                cipher.setSendKey(index, rawCallKey)
            }
            override fun suspendSend() {
                sentLocalKey.set(null)
                cipher.suspendSend()
            }
            override fun setPeerKey(peerId: String, index: Int, rawCallKey: ByteArray) {
                receivedPeerKeys[peerId] = index to rawCallKey.copyOf()
                cipher.setPeerKey(peerId, index, rawCallKey)
            }
            override fun dropPeer(peerId: String) {
                receivedPeerKeys.remove(peerId)
                cipher.dropPeer(peerId)
            }
        }
        private var attachedFanout: KeyFanout? = null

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
            lastSfuUrl.set(url)
            lastSfuToken.set(token)
            lastSfuE2EE.set(e2ee)
            if (e2ee && keyFanout != null && attachedFanout !== keyFanout) {
                keyFanout.attach(recordingSink)
                attachedFanout = keyFanout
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
        ) {
            if (keyFanout != null && attachedFanout !== keyFanout) {
                keyFanout.attach(recordingSink)
                attachedFanout = keyFanout
            }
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

        override suspend fun closeAllP2P() = Unit
        override fun allActiveP2PLinksGuarded(): Boolean = true
        override suspend fun setLocalAudioEnabled(enabled: Boolean, mediaVersion: Long) = Unit
        override suspend fun setLocalVideoEnabled(enabled: Boolean, mediaVersion: Long) = Unit
        override suspend fun switchCamera() = Unit
        override fun setSpeakerphoneEnabled(enabled: Boolean) = Unit
        override suspend fun close() {
            attachedFanout?.detach(recordingSink)
            attachedFanout = null
        }
    }

    @Test
    fun androidClientsExchangeCallKeysAndEscalateToSfuOnRealServer() = runBlocking {
        val binPath = System.getenv("KYMESSAGES_SERVER_BIN")?.takeIf { it.isNotBlank() }
        assumeTrue("Set KYMESSAGES_SERVER_BIN to run real KyMessages-Native call test", binPath != null)
        val binFile = File(binPath!!)
        assertTrue("KYMESSAGES_SERVER_BIN does not exist: $binPath", binFile.isFile && binFile.canExecute())

        val port = ServerSocket(0).use { it.localPort }
        val dataDir = Files.createTempDirectory("kymessages-calls-test").toFile()
        val origin = "http://127.0.0.1:$port"
        val initPw = "TestAdminPassword-2026!"
        val nextPw = "RotatedAdminPassword-2026!"
        val bobPw = "BobCallPassword-2026!"
        val livekitUrl = System.getenv("KY_TEST_LIVEKIT_URL")?.takeIf { it.isNotBlank() } ?: "ws://127.0.0.1:7880"

        val baseEnv = mapOf(
            "KY_HOST" to "127.0.0.1",
            "KY_PORT" to port.toString(),
            "KY_APP_URL" to origin,
            "KY_ENV" to "development",
            "KY_DATA_DIR" to dataDir.absolutePath,
            "KY_PUSH_ENABLED" to "false",
            "PUSH_RELAY_URL" to "",
            "APNS_RELAY_URL" to "",
            "KY_LIVEKIT_URL" to livekitUrl,
            "KY_LIVEKIT_API_KEY" to "browserkey",
            "KY_LIVEKIT_API_SECRET" to "browser-livekit-fixture-secret-0123456789",
        )
        // Seed two local accounts with `init-admin` (the exact flow KyMessages-Native's browser suite uses).
        for ((username, password) in listOf("admin" to initPw, "bobcall" to bobPw)) {
            val seedPb = ProcessBuilder(binFile.absolutePath, "init-admin", "-username", username)
                .redirectErrorStream(true)
            seedPb.environment().putAll(baseEnv)
            val seedProc = seedPb.start()
            seedProc.outputStream.use { it.write("$password\n".toByteArray(Charsets.UTF_8)) }
            val seedOut = seedProc.inputStream.bufferedReader().readText()
            assertEquals("init-admin failed for $username: $seedOut", 0, seedProc.waitFor())
        }

        val pb = ProcessBuilder(binFile.absolutePath).redirectErrorStream(true)
        pb.environment().putAll(baseEnv)

        val proc = pb.start()
        val authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val okHttp = OkHttpClient.Builder().build()
        var sockA: CallSocket? = null
        var sockB: CallSocket? = null
        var coordA: CallSessionCoordinator? = null
        var coordB: CallSessionCoordinator? = null
        try {
            waitForServer(authApi, origin, proc)

            // Sign in as admin (Alice) and rotate initial password.
            val initSess = (authApi.loginWithPassword(origin, "admin", initPw.toCharArray()) as LoginOutcome.Authenticated).session
            val (pwCode, _) = authApi.sendAuthenticatedJson(
                origin = origin,
                path = "/api/auth/change-password",
                method = "POST",
                sessionToken = initSess.sessionToken,
                body = JSONObject().put("current_password", initPw).put("new_password", nextPw).toString(),
            )
            val aliceSess = if (pwCode in 200..299) {
                (authApi.loginWithPassword(origin, "admin", nextPw.toCharArray()) as LoginOutcome.Authenticated).session
            } else {
                initSess
            }

            // Sign in as seeded second member (Bob) and rotate initial password.
            val bobInit = (authApi.loginWithPassword(origin, "bobcall", bobPw.toCharArray()) as LoginOutcome.Authenticated).session
            val bobPw2 = "BobCallPassword2-2026!"
            val (bobChangeCode, _) = authApi.sendAuthenticatedJson(
                origin = origin,
                path = "/api/auth/change-password",
                method = "POST",
                sessionToken = bobInit.sessionToken,
                body = JSONObject().put("current_password", bobPw).put("new_password", bobPw2).toString(),
            )
            val bobSess = if (bobChangeCode in 200..299) {
                (authApi.loginWithPassword(origin, "bobcall", bobPw2.toCharArray()) as LoginOutcome.Authenticated).session
            } else {
                bobInit
            }

            val aliceCrypto = CryptoEngine.open(
                aliceSess.user.id,
                HttpKeyServerClient(authApi, origin, aliceSess.sessionToken, aliceSess.pin),
                InMemoryCryptoStorage(),
            ).also { it.setupIdentity() }
            val bobCrypto = CryptoEngine.open(
                bobSess.user.id,
                HttpKeyServerClient(authApi, origin, bobSess.sessionToken, bobSess.pin),
                InMemoryCryptoStorage(),
            ).also { it.setupIdentity() }

            val aliceChat = ChatEngine(
                aliceSess.user.id,
                HttpChatServerClient(authApi, origin, aliceSess.sessionToken, aliceSess.pin),
                aliceCrypto,
                InMemoryChatStorage(),
            )
            val room = aliceChat.createChannel(
                name = "calls-e2ee-test",
                topic = "Call interop",
                memberIds = listOf(bobSess.user.id),
            )

            val aliceCallApi = HttpCallServerClient(authApi, origin, aliceSess.sessionToken, aliceSess.pin)
            val bobCallApi = HttpCallServerClient(authApi, origin, bobSess.sessionToken, bobSess.pin)
            val mediaA = CipherMediaBackend()
            val mediaB = CipherMediaBackend()
            val snapA = AtomicReference<CallSnapshot?>(null)
            val snapB = AtomicReference<CallSnapshot?>(null)

            val helloA = CountDownLatch(1)
            val helloB = CountDownLatch(1)
            sockA = CallSocket(
                client = okHttp,
                origin = origin,
                sessionToken = aliceSess.sessionToken,
                allowLoopbackHttp = true,
                onEvent = { ev ->
                    when (ev) {
                        is CallWireEvent.Hello -> helloA.countDown()
                        is CallWireEvent.CallStateEvent -> coordA?.handleCallState(ev.state)
                        is CallWireEvent.CallSignalEvent -> coordA?.handleSignal(ev.signal)
                        is CallWireEvent.CallMigrateEvent -> coordA?.handleMigrate(ev.migrate)
                        else -> Unit
                    }
                },
            ).also { it.connect() }
            sockB = CallSocket(
                client = okHttp,
                origin = origin,
                sessionToken = bobSess.sessionToken,
                allowLoopbackHttp = true,
                onEvent = { ev ->
                    when (ev) {
                        is CallWireEvent.Hello -> helloB.countDown()
                        is CallWireEvent.CallStateEvent -> coordB?.handleCallState(ev.state)
                        is CallWireEvent.CallSignalEvent -> coordB?.handleSignal(ev.signal)
                        is CallWireEvent.CallMigrateEvent -> coordB?.handleMigrate(ev.migrate)
                        else -> Unit
                    }
                },
            ).also { it.connect() }
            assertTrue("Alice WS hello timeout", helloA.await(10, TimeUnit.SECONDS))
            assertTrue("Bob WS hello timeout", helloB.await(10, TimeUnit.SECONDS))

            coordA = CallSessionCoordinator(
                localUserId = aliceSess.user.id,
                localDisplayName = "Admin",
                isGuest = false,
                sfuAvailableInitial = true,
                crypto = CryptoEngineCallCrypto(aliceCrypto),
                media = mediaA,
                sharedSocket = { sockA },
                onChange = { snapA.set(it) },
            )
            coordB = CallSessionCoordinator(
                localUserId = bobSess.user.id,
                localDisplayName = "Bob Call",
                isGuest = false,
                sfuAvailableInitial = true,
                crypto = CryptoEngineCallCrypto(bobCrypto),
                media = mediaB,
                sharedSocket = { sockB },
                onChange = { snapB.set(it) },
            )

            // Both join the room call via real REST API.
            val joinA = aliceCallApi.joinCall(room.id, audio = true, video = false)
            coordA.start(joinA, InitialCallMedia(audio = true, video = false))
            val joinB = bobCallApi.joinCall(room.id, audio = true, video = false)
            coordB.start(joinB, InitialCallMedia(audio = true, video = false))

            val peerA = joinA.peerId.ifBlank { aliceSess.user.id }
            val peerB = joinB.peerId.ifBlank { bobSess.user.id }
            val audioSample = ByteArray(48) { (it * 5 + 1).toByte() }

            // Wait for real Olm + X-Wing kymessages.call_key.v3 exchange over /api/v1/ws.
            var exchanged = false
            for (attempt in 0 until 40) {
                val sealedFromA = mediaA.cipher.encryptOutgoing(CallMediaKind.AUDIO, audioSample)
                val sealedFromB = mediaB.cipher.encryptOutgoing(CallMediaKind.AUDIO, audioSample)
                if (sealedFromA != null && sealedFromB != null) {
                    val decAtB = mediaB.cipher.decryptIncoming(peerA, CallMediaKind.AUDIO, sealedFromA)
                    val decAtA = mediaA.cipher.decryptIncoming(peerB, CallMediaKind.AUDIO, sealedFromB)
                    if (decAtB != null && decAtA != null) {
                        assertArrayEquals(audioSample, decAtB)
                        assertArrayEquals(audioSample, decAtA)
                        exchanged = true
                        break
                    }
                }
                delay(200)
            }
            assertTrue(
                "Expected bidirectional kymessages.call_key.v3 exchange over real server WS (A notice=${snapA.get()?.notice}, B notice=${snapB.get()?.notice})",
                exchanged,
            )
            assertEquals(CallEncryption.E2EE, snapA.get()?.encryption)
            assertEquals(CallEncryption.E2EE, snapB.get()?.encryption)
            assertNull(snapA.get()?.consent)
            assertNull(snapB.get()?.consent)

            // Escalate member-only call to LiveKit SFU -> must stay E2EE with zero consent prompt!
            aliceCallApi.escalateCall(room.id, "manual")
            var migrated = false
            for (attempt in 0 until 30) {
                if (mediaA.lastSfuToken.get() != null && mediaB.lastSfuToken.get() != null) {
                    migrated = true
                    break
                }
                delay(200)
            }
            assertTrue("Expected both clients to migrate to SFU", migrated)
            assertEquals(true, mediaA.lastSfuE2EE.get())
            assertEquals(true, mediaB.lastSfuE2EE.get())
            assertEquals(CallEncryption.E2EE, snapA.get()?.encryption)
            assertEquals(CallEncryption.E2EE, snapB.get()?.encryption)

            // Leave cleanly.
            aliceCallApi.leaveCall(room.id)
            bobCallApi.leaveCall(room.id)
        } finally {
            coordA?.dispose()
            coordB?.dispose()
            sockA?.close()
            sockB?.close()
            okHttp.dispatcher.executorService.shutdown()
            okHttp.connectionPool.evictAll()
            proc.destroyForcibly()
            proc.waitFor()
            dataDir.deleteRecursively()
        }
    }

    @Test
    fun androidClientInteroperatesWithRealPwaInBrowserAgainstRealServer() = runBlocking {
        val origin = System.getenv("KY_INTEROP_ORIGIN")?.takeIf { it.isNotBlank() }
        val roomId = System.getenv("KY_INTEROP_ROOM_ID")?.takeIf { it.isNotBlank() }
        val username = System.getenv("KY_INTEROP_ANDROID_USER")?.takeIf { it.isNotBlank() }
        val password = System.getenv("KY_INTEROP_ANDROID_PASS")?.takeIf { it.isNotBlank() }
        val expectedWebUserId = System.getenv("KY_INTEROP_WEB_USER_ID")?.takeIf { it.isNotBlank() }
        val readyFile = System.getenv("KY_INTEROP_READY_FILE")?.takeIf { it.isNotBlank() }
        assumeTrue("Set KY_INTEROP_* env vars to run live Android <-> PWA call interop test", origin != null && roomId != null && username != null && password != null && expectedWebUserId != null)

        val authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val okHttp = OkHttpClient.Builder().build()
        var sock: CallSocket? = null
        var coord: CallSessionCoordinator? = null
        try {
            val session = (authApi.loginWithPassword(origin!!, username!!, password!!.toCharArray()) as LoginOutcome.Authenticated).session
            val crypto = CryptoEngine.open(
                session.user.id,
                HttpKeyServerClient(authApi, origin, session.sessionToken, session.pin),
                InMemoryCryptoStorage(),
            ).also { it.setupIdentity() }

            val callApi = HttpCallServerClient(authApi, origin, session.sessionToken, session.pin)
            val media = CipherMediaBackend()
            val latestSnap = AtomicReference<CallSnapshot?>(null)
            val hello = CountDownLatch(1)

            sock = CallSocket(
                client = okHttp,
                origin = origin,
                sessionToken = session.sessionToken,
                allowLoopbackHttp = true,
                onEvent = { ev ->
                    when (ev) {
                        is CallWireEvent.Hello -> hello.countDown()
                        is CallWireEvent.CallStateEvent -> coord?.handleCallState(ev.state)
                        is CallWireEvent.CallSignalEvent -> coord?.handleSignal(ev.signal)
                        is CallWireEvent.CallMigrateEvent -> coord?.handleMigrate(ev.migrate)
                        else -> Unit
                    }
                },
            ).also { it.connect() }
            assertTrue("Android WS hello timeout", hello.await(15, TimeUnit.SECONDS))

            coord = CallSessionCoordinator(
                localUserId = session.user.id,
                localDisplayName = session.user.displayName,
                isGuest = false,
                sfuAvailableInitial = true,
                crypto = CryptoEngineCallCrypto(crypto),
                media = media,
                sharedSocket = { sock },
                onChange = { latestSnap.set(it) },
            )

            // Wait for the PWA peer to be in the room call, then join.
            var joined = false
            var webPeerId = expectedWebUserId!!
            val joinResp = callApi.joinCall(roomId!!, audio = true, video = false, protectIp = false)
            coord.start(joinResp, InitialCallMedia(audio = true, video = false, protectIp = false))
            joined = true

            // Wait up to 30 seconds for the real PWA in Chromium to exchange kymessages.call_key.v3
            // with Android over /api/v1/ws and prove Android decrypted the PWA's real 32-byte call key!
            val sampleAudio = ByteArray(40) { (it * 3 + 9).toByte() }
            var receivedWebKey: Pair<Int, ByteArray>? = null
            for (attempt in 0 until 150) {
                val snap = latestSnap.get()
                val webTile = snap?.tiles?.firstOrNull { !it.isLocal && it.userId == expectedWebUserId }
                if (webTile != null) webPeerId = webTile.id
                val webKey = media.receivedPeerKeys[webPeerId]
                val localKey = media.sentLocalKey.get()
                if (webKey != null && localKey != null && snap != null && snap.notice.isBlank()) {
                    receivedWebKey = webKey
                    break
                }
                delay(200)
            }
            assertTrue("Android client failed to join room call", joined)
            assertNotNull(
                "Android did not receive a verified kymessages.call_key.v3 from PWA peer $webPeerId (notice=${latestSnap.get()?.notice})",
                receivedWebKey,
            )
            assertEquals(CallFrameFormat.KEY_BYTES, receivedWebKey!!.second.size)

            // Prove bidirectional frame encryption/decryption using the live exchanged call keys.
            val pwaDerived = CallFrameFormat.deriveFrameKey(receivedWebKey.second)
            val pwaSealed = CallFrameFormat.sealFrame(pwaDerived, receivedWebKey.first, sampleAudio, 1)
            val androidOpened = media.cipher.decryptIncoming(webPeerId, CallMediaKind.AUDIO, pwaSealed)
            assertArrayEquals("Android failed to decrypt frame under PWA's exchanged call key", sampleAudio, androidOpened)

            val androidSealed = media.cipher.encryptOutgoing(CallMediaKind.AUDIO, sampleAudio)
            assertNotNull("Android failed to seal outgoing audio frame", androidSealed)
            val localKey = media.sentLocalKey.get()!!
            val androidDerived = CallFrameFormat.deriveFrameKey(localKey.second)
            val reopened = CallFrameFormat.openFrame(
                keyForIndex = { idx -> if (idx == Math.floorMod(localKey.first, CallFrameFormat.KEY_RING)) androidDerived else null },
                frame = androidSealed!!,
                clearBytes = 1,
            )
            assertArrayEquals("Android outgoing frame did not open under LiveKit FrameCryptor format", sampleAudio, reopened)

            // If live SFU is enabled, escalate the member-only call to LiveKit SFU and confirm it stays E2EE!
            if (System.getenv("KY_INTEROP_ESCALATE_SFU") == "1") {
                callApi.escalateCall(roomId, "interop_sfu_check")
                var escalated = false
                for (attempt in 0 until 50) {
                    if (media.lastSfuToken.get() != null && media.lastSfuE2EE.get() == true) {
                        escalated = true
                        break
                    }
                    delay(200)
                }
                assertTrue("Expected live Android <-> PWA call to escalate to E2EE LiveKit SFU", escalated)
            }

            assertEquals("", latestSnap.get()?.notice.orEmpty())
            assertEquals(CallEncryption.E2EE, latestSnap.get()?.encryption)
            assertNull(latestSnap.get()?.consent)
            if (readyFile != null) {
                File(readyFile).writeText("OK\n")
            }
            // Keep the call active briefly so the PWA can verify both directions before leave.
            delay(1_000)
            callApi.leaveCall(roomId)
        } finally {
            coord?.dispose()
            sock?.close()
            okHttp.dispatcher.executorService.shutdown()
            okHttp.connectionPool.evictAll()
        }
    }

    private fun waitForServer(authApi: AuthApi, origin: String, proc: Process) {
        val deadline = System.currentTimeMillis() + 20_000L
        var lastErr: Exception? = null
        while (System.currentTimeMillis() < deadline) {
            if (!proc.isAlive) {
                throw IllegalStateException("KyMessages-Native exited early (${proc.exitValue()})")
            }
            try {
                authApi.fetchSettings(origin)
                return
            } catch (e: Exception) {
                lastErr = e
                Thread.sleep(150)
            }
        }
        throw IllegalStateException("Timed out waiting for KyMessages-Native at $origin", lastErr)
    }
}

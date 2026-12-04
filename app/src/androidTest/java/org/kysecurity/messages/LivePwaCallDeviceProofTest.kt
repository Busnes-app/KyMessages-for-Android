package org.kysecurity.messages

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.calls.AndroidCallMediaBackend
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.CertFloor
import org.kysecurity.messages.core.LoginOutcome
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.calls.CallEncryption
import org.kysecurity.messages.core.calls.CallMode
import org.kysecurity.messages.core.calls.CallSessionCoordinator
import org.kysecurity.messages.core.calls.CallSnapshot
import org.kysecurity.messages.core.calls.CallSocket
import org.kysecurity.messages.core.calls.CallWireEvent
import org.kysecurity.messages.core.calls.CryptoEngineCallCrypto
import org.kysecurity.messages.core.calls.HttpCallServerClient
import org.kysecurity.messages.core.calls.InitialCallMedia
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.HttpKeyServerClient
import org.kysecurity.messages.core.crypto.InMemoryCryptoStorage

/**
 * Physical-device end-to-end proof that the real Android app call stack
 * ([AndroidCallMediaBackend], LiveKit `Room` + [org.kysecurity.messages.calls.RawCallKeyProvider]
 * + native WebRTC C++ `FrameCryptor`, [CallSessionCoordinator], [CallSocket], and native
 * `libkymessages_crypto.so` [CryptoEngine]) connects to a real `KyMessages-Native` server and
 * `livekit-server` SFU over TLS and interoperates end-to-end encrypted with the real PWA running
 * in Chromium.
 *
 * Skipped unless invoked with instrumentation arguments `interopOrigin`, `interopRoomId`,
 * `interopUser`, `interopPass`, and `interopCertPin`.
 */
@RunWith(AndroidJUnit4::class)
class LivePwaCallDeviceProofTest {

    private fun pinnedSsl(expectedSha256Hex: String): Pair<SSLSocketFactory, X509TrustManager> {
        val want = expectedSha256Hex.lowercase()
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = Unit
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                CertFloor.check(chain.toList())
                val digest = MessageDigest.getInstance("SHA-256").digest(chain[0].encoded)
                val hex = digest.joinToString("") { "%02x".format(it) }
                if (hex != want) {
                    throw CertificateException("Test TLS pin mismatch: got $hex, expected $want")
                }
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(tm), null)
        return ctx.socketFactory to tm
    }

    @Test
    fun androidDeviceInteroperatesWithRealPwaOverLiveKitSfu() = runBlocking {
        val args = InstrumentationRegistry.getArguments()
        val origin = args.getString("interopOrigin")?.trim()?.trimEnd('/')
        val roomId = args.getString("interopRoomId")?.trim()
        val username = args.getString("interopUser")?.trim() ?: "androidbob"
        val password = args.getString("interopPass")?.trim()
        val certPin = args.getString("interopCertPin")?.trim()

        assumeTrue(
            "Pass -e interopOrigin/interopRoomId/interopPass/interopCertPin to run live device proof",
            !origin.isNullOrBlank() && !roomId.isNullOrBlank() && !password.isNullOrBlank() && !certPin.isNullOrBlank(),
        )

        val ctx = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext
        val (sf, tm) = pinnedSsl(certPin!!)
        val tls = Tls { conn, _ ->
            conn.sslSocketFactory = sf
            conn.hostnameVerifier = HostnameVerifier { host, _ -> host == "127.0.0.1" }
        }
        val okHttp = OkHttpClient.Builder()
            .sslSocketFactory(sf, tm)
            .hostnameVerifier { host, _ -> host == "127.0.0.1" }
            .followRedirects(false)
            .followSslRedirects(false)
            .build()

        val authApi = AuthApi(tls = tls)
        val login = authApi.loginWithPassword(origin!!, username, password!!.toCharArray())
        assertTrue("Expected Authenticated login on device, got $login", login is LoginOutcome.Authenticated)
        val session = (login as LoginOutcome.Authenticated).session

        val keyServer = HttpKeyServerClient(authApi, origin, session.sessionToken, session.pin)
        val crypto = CryptoEngine.open(session.user.id, keyServer, InMemoryCryptoStorage())
        crypto.setupIdentity()

        val media = AndroidCallMediaBackend(
            appContext = ctx,
            okHttpForLiveKitUrl = { okHttp },
            allowLoopbackLiveKit = false,
        )
        val callApi = HttpCallServerClient(authApi, origin, session.sessionToken, session.pin)
        val latest = AtomicReference<CallSnapshot?>(null)
        val helloLatch = CountDownLatch(1)
        var coordRef: CallSessionCoordinator? = null

        val socket = CallSocket(
            client = okHttp,
            origin = origin,
            sessionToken = session.sessionToken,
            onEvent = { ev ->
                when (ev) {
                    is CallWireEvent.Hello -> helloLatch.countDown()
                    is CallWireEvent.CallStateEvent -> coordRef?.handleCallState(ev.state)
                    is CallWireEvent.CallSignalEvent -> coordRef?.handleSignal(ev.signal)
                    is CallWireEvent.CallMigrateEvent -> coordRef?.handleMigrate(ev.migrate)
                    else -> Unit
                }
            },
        )
        val coord = CallSessionCoordinator(
            localUserId = session.user.id,
            localDisplayName = session.user.displayName.ifBlank { username },
            isGuest = false,
            sfuAvailableInitial = true,
            crypto = CryptoEngineCallCrypto(crypto),
            media = media,
            sharedSocket = { socket },
            onChange = { latest.set(it) },
        )
        coordRef = coord

        try {
            socket.connect()
            assertTrue("WebSocket hello timed out on device", helloLatch.await(15, TimeUnit.SECONDS))

            val join = callApi.joinCall(roomId!!, audio = true, video = true)
            coord.start(join, InitialCallMedia(audio = true, video = true))

            // Wait for peer roster + v3 key exchange with the PWA.
            val peerDeadline = System.currentTimeMillis() + 20_000L
            while (System.currentTimeMillis() < peerDeadline) {
                val snap = latest.get()
                if (snap != null && snap.tiles.size >= 2) break
                delay(150)
            }
            val joinedSnap = latest.get()
            assertNotNull("Expected active CallSnapshot on device", joinedSnap)
            assertTrue(
                "Expected >= 2 tiles on device, got ${joinedSnap!!.tiles}",
                joinedSnap.tiles.size >= 2,
            )
            assertEquals(CallEncryption.E2EE, joinedSnap.encryption)
            assertNull("Unexpected guest consent prompt", joinedSnap.consent)
            assertTrue("Unexpected incompatibility notice: ${joinedSnap.notice}", joinedSnap.notice.isBlank())

            // Escalate to the real LiveKit SFU so the physical phone runs LiveKit Room +
            // E2EEOptions(RawCallKeyProvider) + native WebRTC C++ FrameCryptor against Chromium PWA.
            callApi.escalateCall(roomId, "manual")

            val sfuDeadline = System.currentTimeMillis() + 30_000L
            var sawRemoteTrack = false
            while (System.currentTimeMillis() < sfuDeadline) {
                val snap = latest.get()
                val render = media.renderState.value
                if (render.remoteVideoTracks.isNotEmpty()) {
                    sawRemoteTrack = true
                }
                if (snap != null && snap.mode == CallMode.SFU_LIVEKIT &&
                    snap.encryption == CallEncryption.E2EE && sawRemoteTrack
                ) {
                    break
                }
                delay(200)
            }

            // Keep the live encrypted call active briefly so the PWA also decodes Android frames.
            delay(3_000L)

            val sfuSnap = latest.get()!!
            assertEquals("Expected SFU mode after escalation", CallMode.SFU_LIVEKIT, sfuSnap.mode)
            assertEquals("Expected E2EE after LiveKit SFU connect", CallEncryption.E2EE, sfuSnap.encryption)
            assertNull("Unexpected consent prompt in member-only SFU call", sfuSnap.consent)
            assertTrue("Unexpected call notice: ${sfuSnap.notice}", sfuSnap.notice.isBlank())
            assertTrue(
                "Expected Android LiveKit Room to subscribe to the PWA's real video track (render=${media.renderState.value})",
                sawRemoteTrack,
            )
        } finally {
            runCatching { callApi.leaveCall(roomId!!) }
            coord.dispose()
            socket.close()
        }
    }
}

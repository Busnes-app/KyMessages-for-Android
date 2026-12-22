package org.kysecurity.messages.core

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.SignInController
import org.kysecurity.messages.core.calls.CallEncryption
import org.kysecurity.messages.core.calls.CallMode
import org.kysecurity.messages.core.chat.DecryptState
import org.kysecurity.messages.core.chat.DemoChatSession
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount
import java.net.InetSocketAddress
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicInteger

class ReviewPairingTest {
    private lateinit var server: HttpServer
    private lateinit var localOrigin: String
    private lateinit var scope: CoroutineScope

    private val demoPairUrl = "https://id.demo.krotri.app/review/pair"
    private val demoChatOrigin = "https://chat.demo.krotri.app"
    private val validReviewCode = "KR-7F3A9-2K4M8-5N6P7-8Q9R2"
    private val validSecret = "0123456789abcdef0123456789abcdef0123456789abcdef"

    @Before
    fun setUp() {
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply { start() }
        localOrigin = "http://127.0.0.1:${server.address.port}"
    }

    @After
    fun tearDown() {
        scope.cancel()
        server.stop(0)
    }

    private fun qrJsonFor(host: String, secret: String = validSecret): String = JSONObject()
        .put("action", "ky_pair")
        .put("app_name", "Krotri Chat")
        .put("app_url", host)
        .put("secret", secret)
        .put("expires", 1_900_000_000L)
        .toString()

    private fun pairLinkFor(host: String, secret: String = validSecret): String =
        "kymessages://pair?host=${URLEncoder.encode(host, "UTF-8")}&secret=$secret"

    @Test
    fun reviewCodeRequiresAtLeast100BitsOfCrockfordBase32() {
        assertEquals(validReviewCode, ReviewCode.normalize("kr-7f3a9 2k4m8-5n6p7 8q9r2"))
        assertEquals(validReviewCode, ReviewCode.normalize("  KR-7F3A92K4M85N6P78Q9R2  "))
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9R")) // 19 symbols (< 100 bits)
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9RI"))
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9RL"))
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9RO"))
        assertNull(ReviewCode.normalize("KR-7F3A9-2K4M8-5N6P7-8Q9RU"))
        assertNull(ReviewCode.normalize("not-a-code"))
    }

    @Test
    fun reviewCodeRoutesOnlyToDemoEndpointAndRedactsToString() {
        val route = ManualPairRouter.route(validReviewCode.lowercase(), demoPairUrl, demoChatOrigin)
        assertTrue(route is ManualPairRoute.Review)
        val rev = route as ManualPairRoute.Review
        assertEquals(validReviewCode, rev.code)
        assertEquals(demoPairUrl, rev.endpoint)
        assertEquals(demoChatOrigin, rev.expectedOrigin)
        assertFalse(rev.toString().contains(validReviewCode))
        assertFalse(rev.toString().contains("7F3A9"))
    }

    @Test
    fun malformedReviewCodeFailsClosedLocally() {
        for (raw in listOf("KR-", "KR-SHORT", "KR-7F3A9-2K4M8-5N6P7-8Q9R", "KR-7F3A9-2K4M8-5N6P7-8Q9RO")) {
            assertEquals(
                ManualPairRoute.Rejected(ManualPairRejection.MALFORMED_REVIEW_CODE),
                ManualPairRouter.route(raw, demoPairUrl, demoChatOrigin),
            )
        }
    }

    @Test
    fun kyFlavorHasEmptyReviewConfigAndRefusesReviewCodes() {
        val krotri = BuildConfig.BRAND_PROFILE == "krotri"
        if (krotri) {
            assertEquals(demoPairUrl, BuildConfig.REVIEW_PAIR_URL)
            assertEquals(demoChatOrigin, BuildConfig.REVIEW_APP_ORIGIN)
        } else {
            assertEquals("", BuildConfig.REVIEW_PAIR_URL)
            assertEquals("", BuildConfig.REVIEW_APP_ORIGIN)
            assertEquals(
                ManualPairRoute.Rejected(ManualPairRejection.REVIEW_UNAVAILABLE),
                ManualPairRouter.route(validReviewCode, BuildConfig.REVIEW_PAIR_URL, BuildConfig.REVIEW_APP_ORIGIN),
            )
        }
        assertEquals(
            ManualPairRoute.Rejected(ManualPairRejection.REVIEW_UNAVAILABLE),
            ManualPairRouter.route(validReviewCode, "", ""),
        )
    }

    @Test
    fun normalPairingNeverRoutesToDemoOrigin() {
        val normal = ManualPairRouter.route(pairLinkFor("https://chat.krotri.app"), demoPairUrl, demoChatOrigin)
        assertTrue(normal is ManualPairRoute.Normal)
        assertEquals("https://chat.krotri.app", (normal as ManualPairRoute.Normal).payload.origin)

        val demoLink = ManualPairRouter.route(pairLinkFor(demoChatOrigin), demoPairUrl, demoChatOrigin)
        assertEquals(
            ManualPairRoute.Rejected(ManualPairRejection.DEMO_ORIGIN_REQUIRES_REVIEW_CODE),
            demoLink,
        )

        val demoQr = ManualPairRouter.route(qrJsonFor(demoChatOrigin), demoPairUrl, demoChatOrigin)
        assertEquals(
            ManualPairRoute.Rejected(ManualPairRejection.DEMO_ORIGIN_REQUIRES_REVIEW_CODE),
            demoQr,
        )
    }

    @Test
    fun exchangePostsOnlyToReviewEndpointAndVerifiesReturnedOriginAndPayload() {
        var seenPath: String? = null
        var seenBody: JSONObject? = null
        server.createContext("/review/pair") { ex: HttpExchange ->
            seenPath = ex.requestURI.rawPath
            seenBody = JSONObject(String(ex.requestBody.readBytes(), StandardCharsets.UTF_8))
            val resp = JSONObject()
                .put("app", "kymessages")
                .put("origin", localOrigin)
                .put("payload", qrJsonFor(localOrigin))
                .put("deepLink", pairLinkFor(localOrigin))
                .toString()
                .toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(200, resp.size.toLong())
            ex.responseBody.use { it.write(resp) }
        }

        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val route = ManualPairRouter.route(
            raw = validReviewCode,
            reviewPairUrl = "$localOrigin/review/pair",
            reviewAppOrigin = localOrigin,
            allowLoopbackHttp = true,
        ) as ManualPairRoute.Review

        val result = ReviewPairing.exchange(route, api, allowLoopbackHttp = true)
        assertTrue(result is ReviewExchangeResult.Ready)
        assertEquals("/review/pair", seenPath)
        assertEquals(validReviewCode, seenBody?.optString("code"))
        assertEquals("kymessages", seenBody?.optString("app"))
        assertEquals(localOrigin, (result as ReviewExchangeResult.Ready).payload.origin)
        assertEquals(validSecret, result.payload.secret)
    }

    @Test
    fun parseResponseRefusesOtherOriginsAndInvalidPayloads() {
        val badCases = listOf(
            // Top-level origin points elsewhere
            JSONObject().put("origin", "https://evil.example").put("payload", qrJsonFor(demoChatOrigin)),
            // Payload app_url points elsewhere
            JSONObject().put("origin", demoChatOrigin).put("payload", qrJsonFor("https://chat.krotri.app")),
            // DeepLink points elsewhere
            JSONObject()
                .put("origin", demoChatOrigin)
                .put("payload", qrJsonFor(demoChatOrigin))
                .put("deepLink", pairLinkFor("https://evil.example")),
            // Missing payload
            JSONObject().put("origin", demoChatOrigin).put("payload", ""),
            // Invalid payload
            JSONObject().put("origin", demoChatOrigin).put("payload", "not-a-pair-payload"),
        )
        badCases.forEachIndexed { idx, json ->
            val res = ReviewPairing.parseResponse(json, demoChatOrigin)
            assertTrue("bad case #$idx must be refused: $res", res is ReviewExchangeResult.Failed)
        }
    }

    @Test
    fun exchangeMapsOnlyInvalidCodeStatusesToInvalidCode() {
        var nextStatus = 404
        server.createContext("/review/pair-status") { ex: HttpExchange ->
            val bytes = """{"error":"nope"}""".toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(nextStatus, bytes.size.toLong())
            ex.responseBody.use { it.write(bytes) }
        }
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val route = ManualPairRoute.Review(
            code = validReviewCode,
            endpoint = "$localOrigin/review/pair-status",
            expectedOrigin = localOrigin,
        )

        for (code in listOf(400, 404, 410, 422)) {
            nextStatus = code
            assertEquals(
                "HTTP $code should report INVALID_CODE",
                ReviewExchangeResult.Failed(ReviewFailure.INVALID_CODE),
                ReviewPairing.exchange(route, api, allowLoopbackHttp = true),
            )
        }
        for (code in listOf(401, 403, 408, 429, 500, 503)) {
            nextStatus = code
            assertEquals(
                "HTTP $code should report UNREACHABLE",
                ReviewExchangeResult.Failed(ReviewFailure.UNREACHABLE),
                ReviewPairing.exchange(route, api, allowLoopbackHttp = true),
            )
        }
    }

    @Test
    fun controllerPairsReviewCodeEndToEndAndMalformedCodeMakesZeroRequests() {
        val hits = AtomicInteger(0)
        server.createContext("/review/pair") { ex ->
            hits.incrementAndGet()
            val resp = JSONObject()
                .put("app", "kymessages")
                .put("origin", localOrigin)
                .put("payload", qrJsonFor(localOrigin))
                .toString()
                .toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.set("Content-Type", "application/json")
            ex.sendResponseHeaders(200, resp.size.toLong())
            ex.responseBody.use { it.write(resp) }
        }
        server.createContext("/api/devices/pair/verify") { ex ->
            val resp = """{"paired":true,"session_token":"tok-rev-1","device_name":"ReviewPhone"}"""
                .toByteArray(StandardCharsets.UTF_8)
            ex.sendResponseHeaders(200, resp.size.toLong())
            ex.responseBody.use { it.write(resp) }
        }
        server.createContext("/api/auth/me") { ex ->
            val resp = JSONObject()
                .put("authenticated", true)
                .put(
                    "user",
                    JSONObject()
                        .put("id", "u-rev")
                        .put("username", "review")
                        .put("display_name", "Review User")
                        .put("role", "user"),
                )
                .toString()
                .toByteArray(StandardCharsets.UTF_8)
            ex.responseHeaders.set("Content-Type", "application/json")
            ex.sendResponseHeaders(200, resp.size.toLong())
            ex.responseBody.use { it.write(resp) }
        }

        var persisted: StoredAccount? = null
        val controller = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { persisted },
            saveSession = { persisted = it },
            clearSession = { persisted = null },
            reviewPairUrl = "$localOrigin/review/pair",
            reviewAppOrigin = localOrigin,
            allowLoopbackReviewHttp = true,
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )

        // Malformed KR- code must fail closed locally without hitting the server.
        controller.submitManualPairing("KR-SHORT", "ReviewPhone")
        assertEquals(0, hits.get())
        assertNull(controller.account.value)
        assertNotNull(controller.error.value)

        // Valid KR- code exchanges and completes pairing.
        controller.submitManualPairing(validReviewCode, "ReviewPhone")
        assertEquals(1, hits.get())
        assertNull(controller.error.value)
        val active = controller.account.value
        assertNotNull(active)
        assertEquals(AuthMode.PAIRED_DEVICE, active!!.authMode)
        assertEquals(localOrigin, active.origin)
        assertEquals("review", active.username)
        assertEquals(active, persisted)
    }

    @Test
    fun demoModeStaysStrictlyInMemoryAndSupportsChatSearchAndCallPreview() {
        var saved = false
        var cleared = false
        var demoCleared = false
        val controller = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { null },
            saveSession = { saved = true },
            clearSession = { cleared = true },
            clearDemoState = { demoCleared = true },
            ioDispatcher = Dispatchers.Unconfined,
            scope = scope,
        )

        controller.enterDemo()
        assertEquals(AuthMode.DEMO, controller.account.value?.authMode)
        assertFalse(saved)
        assertFalse(cleared)

        val session = DemoChatSession("Krotri Chat")
        val rooms = session.cachedRooms()
        assertTrue(rooms.size >= 4)
        assertTrue(session.searchOnDevice("checklist").isNotEmpty())

        val sent = session.sendTextMessage(rooms.first().id, "Offline demo message", null)
        assertEquals(DecryptState.DECRYPTED, sent.state)
        assertTrue(session.cachedMessages(rooms.first().id).any { it.id == sent.id })

        session.deleteMessage(rooms.first().id, sent.id)
        assertEquals(
            DecryptState.DELETED,
            session.cachedMessages(rooms.first().id).first { it.id == sent.id }.state,
        )

        val created = session.createChannel("design-review")
        assertTrue(session.cachedRooms().any { it.id == created.id })

        val call = session.startDemoCall(rooms.first().id, video = false)
        assertEquals(CallMode.P2P_MESH, call.mode)
        assertEquals(CallEncryption.E2EE, call.encryption)
        assertEquals(2, call.tiles.size)

        demoCleared = false
        controller.signOut()
        assertNull(controller.account.value)
        assertTrue(demoCleared)
        assertFalse(saved)
        assertFalse(cleared)
    }
}

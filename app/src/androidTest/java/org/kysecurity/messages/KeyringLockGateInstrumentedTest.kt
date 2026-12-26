package org.kysecurity.messages

import android.app.Activity
import android.app.Application
import android.app.KeyguardManager
import android.app.job.JobScheduler
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.chat.CachedMessage
import org.kysecurity.messages.core.chat.ChatSnapshot
import org.kysecurity.messages.core.chat.RoomSummary
import org.kysecurity.messages.core.crypto.E2eeId
import org.kysecurity.messages.core.crypto.HybridSig
import org.kysecurity.messages.core.crypto.XWing
import org.kysecurity.messages.core.keyring.AppLinkPreflightResult
import org.kysecurity.messages.core.keyring.BrowserAllowList
import org.kysecurity.messages.core.keyring.BrowserSelection
import org.kysecurity.messages.core.keyring.CanonicalTranscript
import org.kysecurity.messages.core.keyring.KeyringBinding
import org.kysecurity.messages.core.keyring.KeyringProtocol
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.PendingNativeFlow
import org.kysecurity.messages.core.keyring.lifecycle.KeyringAccount
import org.kysecurity.messages.core.keyring.lifecycle.KeyringAdvert
import org.kysecurity.messages.core.keyring.lifecycle.SignInRequest
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.messages.core.keyring.lifecycle.SealedSubkey
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyLoadStart
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyOpenResult
import org.kysecurity.messages.core.keyring.lifecycle.SubkeySealRequest
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyVault
import org.kysecurity.messages.storage.AndroidChatStorage
import org.kysecurity.messages.storage.AndroidCryptoStorage
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.KeyringSubkeyStore
import org.kysecurity.messages.storage.StoredAccount
import org.kysecurity.messages.notifications.UnreadPollScheduler
import org.kysecurity.messages.notifications.UpdatedReceiver
import java.io.BufferedReader
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Instrumented UI + network-isolation + Keystore concurrency proof on Android (spec #422 §4):
 * - Proves hosted keyring accounts render ONLY the fail-closed lock screen (zero chat/room/search
 *   plaintext, zero `ChatEngine` creation, zero E2EE or chat network traffic against a fail-on-call
 *   transport) across cancelled D1 auth, missing subkey, and `Locked`/unverified states.
 * - Proves the self-hosted (`hostedKeyring = false`) path remains unchanged and opens `AppShell`.
 * - Proves the real `KeyringSubkeyStore` leaves no file or Keystore alias behind when a wipe
 *   races a pending device-lock prompt, and that a stale prompt never deletes a newer cache.
 * - Proves the real verification context reaches Ready only through the lifecycle, with the
 *   engine published at Ready and no chat traffic before it.
 */
@RunWith(AndroidJUnit4::class)
class KeyringLockGateInstrumentedTest {
    private lateinit var app: KyMessagesApp
    private var harnessBackup: KyMessagesApp.TestHarnessBackup? = null
    private var httpsServer: LoopbackHttpsServer? = null
    private var serverThread: Thread? = null
    private val serverRunning = AtomicBoolean(false)
    private val forbiddenApiHits = CopyOnWriteArrayList<String>()
    private val meHits = java.util.concurrent.atomic.AtomicInteger()
    @Volatile
    private var bootstrapResponseJson: String = """{"rooms":[]}"""
    @Volatile
    private var keyMasterResponseJson: String? = null
    @Volatile
    private var accessEnded = false
    private lateinit var testOrigin: String
    @Volatile
    private var nativeKeyringPk: String = ""
    private val nativeState = "native-state-forged-test"

    @Before
    fun setUp() {
        app = ApplicationProvider.getApplicationContext()
        forbiddenApiHits.clear()
        bootstrapResponseJson = """{"rooms":[]}"""
        keyMasterResponseJson = null
        accessEnded = false
        val srv = LoopbackHttpsServer.bind()
        httpsServer = srv
        val ss = srv.serverSocket
        testOrigin = srv.origin
        serverRunning.set(true)
        serverThread = Thread {
            while (serverRunning.get()) {
                try {
                    val sock = ss.accept()
                    sock.use { s ->
                        val reader = BufferedReader(InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8))
                        val reqLine = reader.readLine() ?: return@use
                        val method = reqLine.split(' ').getOrElse(0) { "GET" }
                        val path = reqLine.split(' ').getOrElse(1) { "" }
                        var contentLength = 0
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            if (line.lowercase().startsWith("content-length:")) {
                                contentLength = line.substringAfter(':').trim().toIntOrNull() ?: 0
                            }
                        }
                        var reqBody = ""
                        if (contentLength > 0) {
                            val buf = CharArray(contentLength)
                            var off = 0
                            while (off < contentLength) {
                                val n = reader.read(buf, off, contentLength - off)
                                if (n <= 0) break
                                off += n
                            }
                            reqBody = String(buf, 0, off)
                        }
                        val (status, respJson) = when {
                            accessEnded && path != "/api/settings" ->
                                401 to """{"code":"device_revoked","error":"Device revoked"}"""
                            path == "/api/sso/kyidentity/native/start" -> {
                                val req = JSONObject(reqBody)
                                nativeKeyringPk = req.getString("keyring_pk")
                                val authUrl = "$testOrigin/oauth/authorize?response_type=code&client_id=kymessages" +
                                    "&keyring_pk=$nativeKeyringPk&code_challenge=${req.getString("code_challenge")}" +
                                    "&code_challenge_method=S256" +
                                    "&redirect_uri=${java.net.URLEncoder.encode("$testOrigin/auth/android/callback", "UTF-8")}" +
                                    "&state=$nativeState"
                                200 to JSONObject().put("authorize_url", authUrl).put("state", nativeState).toString()
                            }
                            path == "/api/sso/kyidentity/native/exchange" -> 200 to JSONObject()
                                .put("token", "tok-native-gate")
                                .put("user_id", "u-gate")
                                .put("org_id", "org-1")
                                .put("handoff_expected", true)
                                .toString()
                            path == "/api/auth/sso/keyring-binding" -> 200 to nativeBinding().let { b ->
                                JSONObject()
                                    .put("handoff_expected", true)
                                    .put("issuer", b.issuer)
                                    .put("org_id", b.orgId)
                                    .put("user_id", b.userId)
                                    .put("client_id", b.clientId)
                                    .put("redirect_uri", b.redirectUri)
                                    .put("code", b.code)
                                    .put("nonce", b.nonce)
                                    .put("keyring_pk", b.keyringPk)
                                    .toString()
                            }
                            path == "/api/settings" -> 200 to """{"app_name":"Self-hosted","sign_in_mode":"password","sso_enabled":false}"""
                            path.startsWith("/api/auth/me") -> 200.also { meHits.incrementAndGet() } to JSONObject()
                                .put("authenticated", true)
                                .put(
                                    "user",
                                    JSONObject()
                                        .put("id", "u-gate")
                                        .put("username", "alice")
                                        .put("display_name", "Alice")
                                        .put("role", "user")
                                        .put("org_id", "org-1"),
                                )
                                .toString()
                            path.startsWith("/api/v1/bootstrap") -> {
                                forbiddenApiHits.add(reqLine)
                                200 to bootstrapResponseJson
                            }
                            path == "/api/v1/keys/master" && method == "GET" && keyMasterResponseJson != null -> {
                                200 to keyMasterResponseJson!!
                            }
                            path.startsWith("/api/v1/keys/") && keyMasterResponseJson != null -> {
                                when {
                                    path == "/api/v1/keys/master" && method == "PUT" -> {
                                        val putObj = JSONObject(reqBody)
                                        val nextVer = putObj.optLong("expected_version", 0L) + 1L
                                        val storedMaster = JSONObject()
                                            .put("version", nextVer)
                                            .put("master_key", putObj.getString("master_key"))
                                            .put("self_signature", putObj.getString("self_signature"))
                                            .put("backup_generation", nextVer)
                                            .put("backup_key", putObj.getJSONObject("backup_key"))
                                            .put("recovery", putObj.getJSONObject("recovery"))
                                        keyMasterResponseJson = JSONObject()
                                            .put("tenant_id", "t-1")
                                            .put("master", storedMaster)
                                            .toString()
                                        200 to """{"version":$nextVer}"""
                                    }
                                    path == "/api/v1/keys/devices/list/reserve" -> 200 to """{"epoch":1,"expires_in_ms":60000}"""
                                    path == "/api/v1/keys/devices/list" -> 200 to """{"epoch":1}"""
                                    path == "/api/v1/keys/pins" -> 200 to """{"counter":1}"""
                                    path == "/api/v1/keys/upload" -> 200 to """{"one_time_key_count":50,"has_fallback_key":true}"""
                                    path.startsWith("/api/v1/keys/backup") -> 200 to """{"entries":[],"has_more":false}"""
                                    else -> 200 to """{}"""
                                }
                            }
                            path.startsWith("/api/v1/keys/") ||
                                path.startsWith("/api/v1/rooms") ||
                                path.startsWith("/api/v1/to-device") ||
                                path.startsWith("/api/v1/ws") -> {
                                forbiddenApiHits.add(reqLine)
                                500 to """{"error":"forbidden chat/e2ee network call while locked"}"""
                            }
                            else -> 200 to "{}"
                        }
                        val bytes = respJson.toByteArray(StandardCharsets.UTF_8)
                        val out = s.getOutputStream()
                        val headers = "HTTP/1.1 $status OK\r\nContent-Type: application/json\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n"
                        out.write(headers.toByteArray(StandardCharsets.US_ASCII))
                        out.write(bytes)
                        out.flush()
                    }
                } catch (_: Exception) {
                }
            }
        }.apply { start() }
    }

    @After
    fun tearDown() {
        serverRunning.set(false)
        httpsServer?.close()
        httpsServer = null
        serverThread?.join(1_000)
        harnessBackup?.let { app.restoreTestHarness(it) }
        harnessBackup = null
        AndroidChatStorage.wipe(app, testOrigin, "u-gate")
        AndroidCryptoStorage.wipe(app, testOrigin, "u-gate")
    }

    private fun seedLocalPlaintextCache(roomName: String, messageBody: String) {
        val snap = ChatSnapshot()
        snap.rooms["room-1"] = RoomSummary(
            id = "room-1",
            kind = "channel",
            name = roomName,
            topic = "topic",
            isPrivate = true,
            lastSeq = 1L,
            lastReadSeq = 0L,
            unreadCount = 1,
            closed = false,
        )
        snap.messagesByRoom["room-1"] = linkedMapOf(
            "msg-1" to CachedMessage(
                id = "msg-1",
                roomId = "room-1",
                seq = 1L,
                senderId = "u-2",
                senderName = "Bob",
                body = messageBody,
            ),
        )
        AndroidChatStorage(app, testOrigin, "u-gate").apply {
            load()
            save(snap)
        }
    }

    private fun hostedAccount(unverifiedBuild: Boolean = false) = StoredAccount(
        origin = testOrigin,
        pin = null,
        authMode = AuthMode.SESSION,
        userId = "u-gate",
        username = "alice",
        displayName = "Alice",
        role = "user",
        orgId = "org-1",
        sessionToken = "tok-hosted-gate",
        deviceName = "TestDevice",
        hostedKeyring = true,
        keyringUnverifiedBuild = unverifiedBuild,
        keyringIssuer = testOrigin,
        keyringOrgId = "kyid-org-1",
        keyringSubject = "kyid-sub-1",
        keyringClientId = "kymessages",
        keyringState = "ready",
        keyringVerified = testPhoneTime(),
    )

    private fun installHarness(account: StoredAccount, vault: SubkeyVault) {
        val api = AuthApi(tls = httpsServer!!.tls)
        val backup = app.installTestHarness(testAuthApi = api, testVault = vault, restored = account, testCallbackHosts = setOf("127.0.0.1"))
        if (harnessBackup == null) harnessBackup = backup
    }

    /** A vault whose cached subkey always opens to [open]; nothing is ever saved. */
    private open class StaticVault(
        private val start: SubkeyLoadStart,
        private val hasCached: Boolean,
    ) : SubkeyVault {
        val pending = AtomicReference<PendingNativeFlow?>(null)
        override fun reconcile() = Unit
        override fun hasCachedSubkey() = hasCached
        override fun beginLoad(account: KeyringAccount) = start
        override fun beginSeal(scope: KeyringSubkeyScope): SubkeySealRequest = error("no saves in this test")
        override fun commit(sealed: SealedSubkey) = error("no saves in this test")
        override fun discard(ownerId: String) = Unit
        override fun wipe(): Boolean = true
        override fun savePendingFlow(flow: PendingNativeFlow) = pending.set(flow)
        override fun loadPendingFlow(nowMs: Long): PendingNativeFlow? = pending.get()
        override fun clearPendingFlow() = pending.set(null)
    }

    private fun assertLockScreenWithZeroPlaintextAndZeroTraffic(
        account: StoredAccount,
        expectedText: String,
        secretRoom: String,
        secretMessage: String,
    ) {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val texts = awaitComposeTexts(scenario, requiredText = expectedText)
            assertTrue("Expected '$expectedText' on lock screen; saw $texts", texts.any { it.contains(expectedText) })
            assertTrue("Expected Settings button on lock screen; saw $texts", texts.any { it.contains("Settings") })
            assertTrue("Expected Sign out button on lock screen; saw $texts", texts.any { it.contains("Sign out") })
            assertFalse("Secret room name leaked while locked: $texts", texts.any { it.contains(secretRoom) })
            assertFalse("Secret message plaintext leaked while locked: $texts", texts.any { it.contains(secretMessage) })
            assertNull("ChatEngine must NOT be constructed while locked", app.peekChatEngine(account))

            // Background unread poll must also stay fail-closed while locked.
            // It only asks whether the account still has access, and stays scheduled for that.
            // An update has it scheduled again; no other intent does.
            val jobs = app.getSystemService(JobScheduler::class.java)
            val instrumentation = InstrumentationRegistry.getInstrumentation()
            UnreadPollScheduler.cancel(app)
            instrumentation.runOnMainSync { UpdatedReceiver().onReceive(app, Intent("other")) }
            assertNull(jobs.getPendingJob(UnreadPollScheduler.JOB_ID))
            instrumentation.runOnMainSync {
                UpdatedReceiver().onReceive(app, Intent(Intent.ACTION_MY_PACKAGE_REPLACED))
            }
            assertNotNull(jobs.getPendingJob(UnreadPollScheduler.JOB_ID))
            val asked = meHits.get()
            val pollDone = CompletableDeferred<Unit>()
            app.launchBackgroundUnreadPoll { pollDone.complete(Unit) }
            runBlocking { withTimeout(10_000) { pollDone.await() } }
            assertTrue("the account's access is checked while locked", meHits.get() > asked)
            assertNotNull(jobs.getPendingJob(UnreadPollScheduler.JOB_ID))
            assertNull("Background poll must NOT construct ChatEngine while locked", app.peekChatEngine(account))

            // Give any errant LaunchedEffect a short settle window before asserting zero network traffic.
            Thread.sleep(300)
            assertEquals(
                "Zero E2EE or chat network traffic allowed while keyring is locked",
                emptyList<String>(),
                forbiddenApiHits.toList(),
            )
        }
    }

    @Test
    fun hostedCancelledDeviceAuthRendersLockScreenWithZeroPlaintextAndZeroNetworkTraffic() {
        val secretRoom = "SECRET_ROOM_CANCELLED_AUTH"
        val secretMsg = "SECRET_PLAINTEXT_CANCELLED_AUTH"
        seedLocalPlaintextCache(secretRoom, secretMsg)
        val account = hostedAccount()
        installHarness(account, StaticVault(SubkeyLoadStart.AuthenticationRequired, hasCached = true))

        assertLockScreenWithZeroPlaintextAndZeroTraffic(
            account = account,
            expectedText = "Unlock with device lock",
            secretRoom = secretRoom,
            secretMessage = secretMsg,
        )
    }

    @Test
    fun hostedMissingSubkeyRendersLockScreenWithZeroPlaintextAndZeroNetworkTraffic() {
        val secretRoom = "SECRET_ROOM_MISSING_SUBKEY"
        val secretMsg = "SECRET_PLAINTEXT_MISSING_SUBKEY"
        seedLocalPlaintextCache(secretRoom, secretMsg)
        val account = hostedAccount()
        installHarness(account, StaticVault(SubkeyLoadStart.Missing, hasCached = false))

        assertLockScreenWithZeroPlaintextAndZeroTraffic(
            account = account,
            expectedText = "Encryption keys locked",
            secretRoom = secretRoom,
            secretMessage = secretMsg,
        )
    }

    @Test
    fun hostedLockedAndUnverifiedBuildRenderLockScreenWithZeroPlaintextAndZeroNetworkTraffic() {
        val secretRoom = "SECRET_ROOM_UNVERIFIED_LOCKED"
        val secretMsg = "SECRET_PLAINTEXT_UNVERIFIED_LOCKED"
        seedLocalPlaintextCache(secretRoom, secretMsg)
        val account = hostedAccount(unverifiedBuild = true)
        installHarness(account, StaticVault(SubkeyLoadStart.Missing, hasCached = false))

        assertLockScreenWithZeroPlaintextAndZeroTraffic(
            account = account,
            expectedText = "Automatic key unlock unavailable",
            secretRoom = secretRoom,
            secretMessage = secretMsg,
        )
    }

    @Test
    fun selfHostedNonKeyringAccountEntersAppShellUnchanged() {
        val selfHostedRoom = "SELF_HOSTED_VISIBLE_ROOM"
        seedLocalPlaintextCache(selfHostedRoom, "SELF_HOSTED_PLAINTEXT_OK")
        bootstrapResponseJson = """{"rooms":[{"id":"room-1","kind":"channel","name":"$selfHostedRoom","topic":"topic","is_private":true,"last_seq":1,"last_read_seq":0,"unread_count":1,"closed":false}]}"""
        val selfHosted = StoredAccount(
            origin = testOrigin,
            pin = null,
            authMode = AuthMode.SESSION,
            userId = "u-gate",
            username = "alice",
            displayName = "Alice",
            role = "user",
            orgId = "",
            sessionToken = "tok-self-hosted",
            deviceName = "TestDevice",
            hostedKeyring = false,
        )
        installHarness(selfHosted, StaticVault(SubkeyLoadStart.Missing, hasCached = false))

        // Owner decision (10 Dec): an unclassified session gets no engine until /api/settings is read once.
        assertNull("no engine before classification", app.peekChatEngine(selfHosted))

        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val texts = awaitComposeTexts(scenario, requiredText = selfHostedRoom, timeoutMs = 20_000L)
            val classified = app.signInController.account.value
            assertTrue(
                "Self-hosted account must open AppShell and show cached room; saw $texts (account=$classified)",
                texts.any { it.contains(selfHostedRoom) },
            )
            assertFalse("Self-hosted account must not show keyring lock screen", texts.any { it.contains("Encryption keys locked") })
            assertTrue("the session is classified as self-hosted", classified?.keyringClassified == true && !classified.hostedKeyring)
            assertNull("the stale unclassified account still gets nothing", app.peekChatEngine(selfHosted))
            assertNotNull("once classified, the self-hosted engine opens as before", app.peekChatEngine(classified!!))
        }
    }

    @Test
    fun anOpenRoomClosesWhenTheAccessEndsAndTheSignInScreenSaysWhatWasDeleted() {
        val room = "ENDED_ACCESS_ROOM"
        val message = "ENDED_ACCESS_PLAINTEXT"
        seedLocalPlaintextCache(room, message)
        bootstrapResponseJson = """{"rooms":[{"id":"room-1","kind":"channel","name":"$room","topic":"topic","is_private":true,"last_seq":1,"last_read_seq":0,"unread_count":1,"closed":false}]}"""
        val account = StoredAccount(
            origin = testOrigin,
            pin = null,
            authMode = AuthMode.SESSION,
            userId = "u-gate",
            username = "alice",
            displayName = "Alice",
            role = "user",
            orgId = "",
            sessionToken = "tok-ending",
            deviceName = "TestDevice",
            hostedKeyring = false,
        )
        installHarness(account, StaticVault(SubkeyLoadStart.Missing, hasCached = false))
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            assertTrue(awaitComposeTexts(scenario, requiredText = room, timeoutMs = 20_000L).any { it.contains(room) })
            scenario.onActivity { activity -> clickText(activity, room) }
            val open = awaitComposeTexts(scenario, requiredText = message, timeoutMs = 20_000L)
            assertTrue("the room must be open; saw $open", open.any { it.contains(message) })
            assertTrue(AndroidChatStorage.hasStoredData(app.filesDir, testOrigin, "u-gate"))

            accessEnded = true
            app.signInController.validateRestoredSession()

            val notice = app.getString(R.string.signin_account_ended)
            val after = awaitComposeTexts(scenario, requiredText = notice, timeoutMs = 20_000L)
            assertTrue("the sign-in screen must say what happened; saw $after", after.any { it == notice })
            assertFalse("nothing of the account stays on the screen: $after", after.any { it.contains(room) || it.contains(message) })
            assertFalse(AndroidChatStorage.hasStoredData(app.filesDir, testOrigin, "u-gate"))
            assertFalse(AndroidCryptoStorage.hasStoredData(app.filesDir, testOrigin, "u-gate"))

            // The next account opens on its own first screen, without the old notice.
            accessEnded = false
            val demo = app.signInController
            scenario.onActivity { demo.enterDemo() }
            val next = awaitComposeTexts(scenario, requiredText = "product-design", timeoutMs = 20_000L)
            assertTrue("the next account opens its chats; saw $next", next.any { it.contains("product-design") })
            assertFalse(app.accountEndedNotice.value)
        }
    }

    @Test
    fun demoModeOpensOfflineAndNeverGetsARealEngine() {
        // Store-reviewer path: the offline demo renders from its local session, with no settings
        // check, and a DEMO account can't be used to get a real engine past the classification gate.
        val demo = StoredAccount(
            origin = org.kysecurity.messages.core.chat.DemoChat.DEMO_ORIGIN,
            pin = null,
            authMode = AuthMode.DEMO,
            userId = org.kysecurity.messages.core.chat.DemoChat.DEMO_USER_ID,
            username = "demo",
            displayName = "Demo",
            role = "user",
            orgId = "",
            sessionToken = "",
            deviceName = "TestDevice",
        )
        installHarness(demo, StaticVault(SubkeyLoadStart.Missing, hasCached = false))
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val texts = awaitComposeTexts(scenario, requiredText = "product-design", timeoutMs = 20_000L)
            assertTrue("the demo must open offline; saw $texts", texts.any { it.contains("product-design") })
            assertFalse(texts.any { it.contains("Checking whether this server needs keyring sign-in") })
            assertNull("a demo account never gets a real engine", app.peekChatEngine(demo))
            assertTrue(runCatching { app.chatEngineFor(demo) }.isFailure)
            assertEquals("the demo makes no server calls", emptyList<String>(), forbiddenApiHits.toList())
        }
    }

    @Test
    fun realKeyringSubkeyStoreWipeDuringSuspendedLoadAndSaveLeavesNoArtifacts() = runBlocking {
        val km = app.getSystemService(KeyguardManager::class.java)
        assertFalse(
            "Test device/emulator must be unlocked (deviceLocked=0) for Android Keystore tests",
            km?.isDeviceLocked == true,
        )
        val scope = KeyringSubkeyScope(
            issuer = "https://id.staging.krotri.app",
            orgId = "org-race",
            userId = "sub-race",
            clientId = "kymessages",
            keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f",
            keyVersion = 1,
        )
        val subkey = ByteArray(32) { (0xA0 + it).toByte() }

        // 1) Wipe while a save's D1 prompt is open: the save's own alias goes too, and discarding
        //    the stale result (what the lifecycle does) leaves zero files and zero aliases.
        val savePromptEntered = CompletableDeferred<Unit>()
        val releaseSavePrompt = CompletableDeferred<Unit>()
        val saveStore = KeyringSubkeyStore(
            context = app,
            requireDeviceLockProvider = { true },
            authenticateCipher = { _, _, input ->
                savePromptEntered.complete(Unit)
                releaseSavePrompt.await()
                ByteArray(12) { 1 } to ByteArray(input.size + 16) { 2 }
            },
        )
        saveStore.wipe()
        val request = saveStore.beginSeal(scope)
        val saveJob = launch(Dispatchers.IO) { runCatching { request.seal(subkey) } }
        withTimeout(5_000) { savePromptEntered.await() }
        saveStore.wipe()
        releaseSavePrompt.complete(Unit)
        withTimeout(5_000) { saveJob.join() }
        saveStore.discard(request.ownerId)
        assertFalse(saveStore.hasCachedSubkey())
        assertEquals(emptyList<String>(), keyringArtifacts(app))

        // 2) Wipe while an unlock's D1 prompt is open: the cache is gone whatever the prompt returns.
        val loadPromptEntered = CompletableDeferred<Unit>()
        val releaseLoadPrompt = CompletableDeferred<Unit>()
        var requireLockNow = false
        val loadStore = KeyringSubkeyStore(
            context = app,
            requireDeviceLockProvider = { requireLockNow },
            authenticateCipher = { _, _, _ ->
                loadPromptEntered.complete(Unit)
                releaseLoadPrompt.await()
                null to subkey.copyOf()
            },
        )
        loadStore.saveForTest(scope, subkey)
        assertTrue(loadStore.hasCachedSubkey())
        requireLockNow = true
        val start = loadStore.beginLoad(scope.account())
        assertTrue("expected Ready, got $start", start is SubkeyLoadStart.Ready)
        val loadJob = launch(Dispatchers.IO) { (start as SubkeyLoadStart.Ready).request.open() }
        withTimeout(5_000) { loadPromptEntered.await() }
        loadStore.wipe()
        releaseLoadPrompt.complete(Unit)
        withTimeout(5_000) { loadJob.join() }
        assertFalse(loadStore.hasCachedSubkey())
        assertEquals(emptyList<String>(), keyringArtifacts(app))
    }

    @Test
    fun hostedUnlockVerifiesInAFencedContextAndPublishesTheEngineOnlyAtReady() = runBlocking {
        val account = hostedAccount()
        val scope = KeyringSubkeyScope(
            issuer = testOrigin,
            orgId = "kyid-org-1",
            userId = "kyid-sub-1",
            clientId = "kymessages",
            keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f",
            keyVersion = 1,
        )
        val subkey = ByteArray(32) { (0x44 + it).toByte() }
        val openGate = CompletableDeferred<Unit>()
        val vault = StaticVault(
            SubkeyLoadStart.Ready {
                openGate.await()
                SubkeyOpenResult.Loaded(scope, subkey.copyOf())
            },
            hasCached = true,
        )

        // 1) Failure path: server holds a genuine pre-keyring legacy recovery-key identity.
        val legacyMasterSeed = E2eeId.masterSeed(HybridSig.generate())
        val legacyBackupSeed = XWing.generate().seed
        val legacyMasterPriv = E2eeId.masterFromSeed(legacyMasterSeed)
        val legacyMasterPub = legacyMasterPriv.publicKey
        val legacyBackupPub = XWing.fromSeed(legacyBackupSeed).publicKey.bytes
        val legacySelfSig = legacyMasterPriv.sign(
            E2eeId.DOMAIN_MASTER,
            E2eeId.masterSelfMessage("t-1", account.userId, legacyMasterPub),
        )
        val legacyBackupSig = legacyMasterPriv.sign(
            E2eeId.DOMAIN_BACKUP_KEY,
            E2eeId.backupKeyMessage("t-1", account.userId, 1L, legacyBackupPub),
        )
        val legacyRecoverySecret = ByteArray(32) { (0x99 + it).toByte() }
        val legacyWrappedMaster = E2eeId.encodeBase64(
            E2eeId.wrapRecovery(legacyRecoverySecret, "master-key", "t-1", account.userId, legacyMasterSeed),
        )
        val legacyWrappedBackup = E2eeId.encodeBase64(
            E2eeId.wrapRecovery(legacyRecoverySecret, "backup-key", "t-1", account.userId, legacyBackupSeed),
        )
        keyMasterResponseJson = JSONObject()
            .put("tenant_id", "t-1")
            .put(
                "master",
                JSONObject()
                    .put("version", 1)
                    .put("master_key", E2eeId.encodeBase64(legacyMasterPub.bytes))
                    .put("self_signature", E2eeId.encodeBase64(legacySelfSig))
                    .put("backup_generation", 1)
                    .put(
                        "backup_key",
                        JSONObject()
                            .put("public_key", E2eeId.encodeBase64(legacyBackupPub))
                            .put("signature", E2eeId.encodeBase64(legacyBackupSig)),
                    )
                    .put(
                        "recovery",
                        JSONObject()
                            .put("wrapped_master_key", legacyWrappedMaster)
                            .put("wrapped_backup_key", legacyWrappedBackup),
                    ),
            )
            .toString()

        installHarness(account, vault)
        // Hard structural gate: no engine exists before Ready, and chatEngineFor never builds one.
        assertTrue(runCatching { app.chatEngineFor(account) }.exceptionOrNull() is IllegalStateException)
        assertFalse(app.hasAnyCachedChatEngineForTest())

        openGate.complete(Unit)
        app.keyring.unlock()
        val legacy = app.keyring.awaitState { it is KeyringUiState.Locked || it is KeyringUiState.Ready }
        assertEquals(
            "Pre-keyring legacy envelope must fail closed; got $legacy",
            KeyringLifecycle.LEGACY_KEY_ERROR_CODE,
            (legacy as? KeyringUiState.Locked)?.errorCode,
        )
        assertFalse("Failed verification must NOT publish ChatEngine", app.hasAnyCachedChatEngineForTest())
        assertNull(app.peekChatEngine(account))

        // 2) Success path: provisioning runs in the fenced context; the engine appears only at Ready.
        keyMasterResponseJson = """{"tenant_id":"t-1","master":null}"""
        val gate2 = CompletableDeferred<Unit>()
        val vault2 = StaticVault(
            SubkeyLoadStart.Ready {
                gate2.await()
                SubkeyOpenResult.Loaded(scope, subkey.copyOf())
            },
            hasCached = true,
        )
        installHarness(account, vault2)
        app.keyring.unlock()
        app.keyring.awaitState { it == KeyringUiState.Unlocking }
        assertFalse("no engine while unlocking", app.hasAnyCachedChatEngineForTest())
        gate2.complete(Unit)
        // A first identity is made only after the person said that they are new.
        val question = withTimeout(10_000) { app.firstUseQuestion.pending.filterNotNull().first() }
        assertEquals(account.username, question.account)
        assertFalse("no engine before the answer", app.hasAnyCachedChatEngineForTest())
        question.answer(usedBefore = false)
        val ready = app.keyring.awaitState { it is KeyringUiState.Ready || it is KeyringUiState.Locked }
        assertTrue("expected Ready; got $ready", ready is KeyringUiState.Ready)
        // The engine is published right after the state, never before it.
        val engine = withTimeoutOrNull(5_000) {
            while (app.peekChatEngine(account) == null) delay(10)
            app.peekChatEngine(account)
        }
        assertNotNull("the lifecycle publishes the engine at Ready", engine)
        assertEquals(
            "unlock must never issue chat/bootstrap/room/ws requests",
            emptyList<String>(),
            forbiddenApiHits.toList(),
        )
        app.clearChatEngine()
    }

    @Test
    fun staleSavePromptCompletingAfterNewerSavePreservesNewerCache() = runBlocking {
        val km = app.getSystemService(KeyguardManager::class.java)
        assertFalse(
            "Test device/emulator must be unlocked (deviceLocked=0) for Android Keystore tests",
            km?.isDeviceLocked == true,
        )
        val scope1 = KeyringSubkeyScope(
            issuer = "https://id.staging.krotri.app",
            orgId = "org-gen-1",
            userId = "sub-gen-1",
            clientId = "kymessages",
            keyringVersion = "11111111-1111-4111-8111-111111111111",
            keyVersion = 1,
        )
        val subkey1 = ByteArray(32) { (0x10 + it).toByte() }
        val scope2 = KeyringSubkeyScope(
            issuer = "https://id.staging.krotri.app",
            orgId = "org-gen-2",
            userId = "sub-gen-2",
            clientId = "kymessages",
            keyringVersion = "22222222-2222-4222-8222-222222222222",
            keyVersion = 2,
        )
        val subkey2 = ByteArray(32) { (0x80 + it).toByte() }

        // Part A: stale Save #1 finishes its suspended D1 prompt AFTER Save #2 committed.
        val save1Entered = CompletableDeferred<Unit>()
        val releaseSave1 = CompletableDeferred<Unit>()
        var requireLockForNextCall = true
        val store = KeyringSubkeyStore(
            context = app,
            requireDeviceLockProvider = { requireLockForNextCall },
            authenticateCipher = { _, _, input ->
                save1Entered.complete(Unit)
                releaseSave1.await()
                ByteArray(12) { 7 } to ByteArray(input.size + 16) { 9 }
            },
        )
        store.wipe()
        try {
            val stale = store.beginSeal(scope1)
            val staleSaveJob = launch(Dispatchers.IO) { runCatching { stale.seal(subkey1) } }
            withTimeout(5_000) { save1Entered.await() }

            // Newer Save #2 completes and commits its own owned files + Keystore alias.
            requireLockForNextCall = false
            store.saveForTest(scope2, subkey2)
            val activeFileAfterSave2 = store.activeSubkeyFileForTest()
            assertNotNull(activeFileAfterSave2)
            assertTrue(activeFileAfterSave2!!.exists())

            // The stale prompt finishes; the lifecycle discards its result, deleting only its own save.
            releaseSave1.complete(Unit)
            withTimeout(5_000) { staleSaveJob.join() }
            store.discard(stale.ownerId)

            assertTrue("Newer cache must survive stale save completion", store.hasCachedSubkey())
            assertEquals(activeFileAfterSave2, store.activeSubkeyFileForTest())
            val loadedAfterStaleCommit = store.loadForTest(scope2.account())
            assertTrue("Expected newer cache to decrypt cleanly; got $loadedAfterStaleCommit", loadedAfterStaleCommit is SubkeyOpenResult.Loaded)
            assertEquals(scope2, (loadedAfterStaleCommit as SubkeyOpenResult.Loaded).scope)
            assertArrayEquals(subkey2, loadedAfterStaleCommit.subkey)
            loadedAfterStaleCommit.subkey.fill(0)

            // Part B: stale Save #3's D1 prompt is declined/fails AFTER Save #2 is already active.
            val failEntered = CompletableDeferred<Unit>()
            val releaseFail = CompletableDeferred<Unit>()
            val failingStore = KeyringSubkeyStore(
                context = app,
                requireDeviceLockProvider = { true },
                authenticateCipher = { _, _, _ ->
                    failEntered.complete(Unit)
                    releaseFail.await()
                    null
                },
            )
            val declined = failingStore.beginSeal(scope1)
            val failedSaveJob = launch(Dispatchers.IO) { runCatching { declined.seal(subkey1) } }
            withTimeout(5_000) { failEntered.await() }
            releaseFail.complete(Unit)
            withTimeout(5_000) { failedSaveJob.join() }
            failingStore.discard(declined.ownerId)

            val loadedAfterDeclined = store.loadForTest(scope2.account())
            assertTrue("Declined stale prompt must NOT delete active cache; got $loadedAfterDeclined", loadedAfterDeclined is SubkeyOpenResult.Loaded)
            assertArrayEquals(subkey2, (loadedAfterDeclined as SubkeyOpenResult.Loaded).subkey)
            loadedAfterDeclined.subkey.fill(0)
        } finally {
            store.wipe()
        }
    }

    private fun nativeBinding() = KeyringBinding(
        handoffExpected = true,
        issuer = testOrigin,
        orgId = "kyid-org-1",
        userId = "kyid-sub-1",
        clientId = "kymessages",
        redirectUri = "$testOrigin/auth/android/callback",
        code = "gate-code-1",
        nonce = "gate-nonce-1",
        keyringPk = nativeKeyringPk,
    )

    @Test
    fun forgedCallbackIntentNeitherForegroundsTheAppNorKillsARealSignIn(): Unit = runBlocking {
        val port = RecordingPort()
        val vault = KeyringSubkeyStore(app, requireDeviceLockProvider = { false })
        vault.wipe()
        harnessBackup = app.installTestHarness(
            testAuthApi = AuthApi(tls = httpsServer!!.tls),
            testVault = vault,
            restored = null,
            testPort = port,
            testCallbackHosts = setOf("127.0.0.1"),
        )
        val chrome = BrowserAllowList.findByPackage("com.android.chrome")!!
        assertTrue(
            app.keyring.beginSignIn(
                SignInRequest(
                    origin = testOrigin,
                    advert = KeyringAdvert(hostedMode = true, issuer = testOrigin, clientId = "kymessages"),
                    preflight = AppLinkPreflightResult.Verified,
                    browsers = BrowserSelection.Direct(chrome),
                    launcher = { _, _ -> true },
                ),
            ),
        )
        app.keyring.awaitState { it is KeyringUiState.AwaitingBrowser }

        // A local app fires a forged, wrong-state callback at the exported activity.
        val mainResumes = java.util.concurrent.atomic.AtomicInteger(0)
        val callbackDestroyed = CountDownLatch(1)
        val watcher = object : Application.ActivityLifecycleCallbacks {
            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
            override fun onActivityStarted(activity: Activity) = Unit
            override fun onActivityResumed(activity: Activity) {
                if (activity is MainActivity) mainResumes.incrementAndGet()
            }
            override fun onActivityPaused(activity: Activity) = Unit
            override fun onActivityStopped(activity: Activity) = Unit
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
            override fun onActivityDestroyed(activity: Activity) {
                if (activity is KeyringCallbackActivity) callbackDestroyed.countDown()
            }
        }
        app.registerActivityLifecycleCallbacks(watcher)
        try {
            app.startActivity(
                Intent(app, KeyringCallbackActivity::class.java).apply {
                    action = Intent.ACTION_VIEW
                    data = Uri.parse("$testOrigin/auth/android/callback?code=evil&state=forged#kh=x&kh_pk=xwing:1&kh_kv=1&kh_rv=rv1")
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                },
            )
            assertTrue("callback activity must finish", callbackDestroyed.await(10, TimeUnit.SECONDS))
            Thread.sleep(500)
        } finally {
            app.unregisterActivityLifecycleCallbacks(watcher)
        }
        assertEquals("a forged callback must not bring MainActivity forward", 0, mainResumes.get())
        assertTrue("the real sign-in is still waiting", app.keyring.state.value is KeyringUiState.AwaitingBrowser)
        assertNotNull("its seed is intact", vault.loadPendingFlow(System.currentTimeMillis()))

        // The legitimate callback still completes.
        val subkey = ByteArray(32) { (0x5C + it).toByte() }
        val (info, aad) = CanonicalTranscript.handoffTranscript(nativeBinding(), 1, "26142ca4-a93c-4dc3-b314-dad35b7fb82f")
        val sealed = XWing.seal(XWing.parsePublicKey(KeyringProtocol.decodeStrictBase64UrlNoPad(nativeKeyringPk)!!), info, aad, subkey)
        val real = "$testOrigin/auth/android/callback?code=gate-code-1&state=$nativeState" +
            "#kh=${KeyringProtocol.encodeBase64UrlNoPad(sealed)}&kh_pk=xwing:1&kh_kv=1&kh_rv=26142ca4-a93c-4dc3-b314-dad35b7fb82f"
        assertTrue(app.keyring.deliverCallback(real).await())
        val done = app.keyring.awaitState { it is KeyringUiState.Ready || it is KeyringUiState.Locked }
        assertEquals(KeyringUiState.Ready(2), done)
        assertEquals("tok-native-gate", port.persisted?.token)
        assertTrue(vault.wipe())
    }

    @Test
    fun callbackActivityClearsFragmentOnWrongStateAndIdleIntentsWithoutWipingPendingSeed() {
        val pendingVault = StaticVault(SubkeyLoadStart.Missing, hasCached = false)
        installHarness(hostedAccount(), pendingVault)

        val mainResumes = java.util.concurrent.atomic.AtomicInteger(0)

        /**
         * Launches the callback activity and returns its Intent data as seen right after onCreate.
         * Waits until that instance is destroyed: it finishes only after the lifecycle's verdict,
         * and a second launch into a live singleTask instance would arrive as onNewIntent instead.
         */
        fun launchAndCaptureIntentData(uri: String): String? {
            val postCreatedLatch = CountDownLatch(1)
            val destroyedLatch = CountDownLatch(1)
            val observedData = AtomicReference<String?>("UNSET")
            val callbacks = object : Application.ActivityLifecycleCallbacks {
                override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) = Unit
                override fun onActivityPostCreated(activity: Activity, savedInstanceState: Bundle?) {
                    if (activity is KeyringCallbackActivity) {
                        observedData.set(activity.intent?.dataString)
                        postCreatedLatch.countDown()
                    }
                }
                override fun onActivityStarted(activity: Activity) = Unit
                override fun onActivityResumed(activity: Activity) {
                    if (activity is MainActivity) mainResumes.incrementAndGet()
                }
                override fun onActivityPaused(activity: Activity) = Unit
                override fun onActivityStopped(activity: Activity) = Unit
                override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
                override fun onActivityDestroyed(activity: Activity) {
                    if (activity is KeyringCallbackActivity) destroyedLatch.countDown()
                }
            }
            app.registerActivityLifecycleCallbacks(callbacks)
            try {
                val intent = Intent(app, KeyringCallbackActivity::class.java).apply {
                    action = Intent.ACTION_VIEW
                    data = Uri.parse(uri)
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                app.startActivity(intent)
                assertTrue("KeyringCallbackActivity did not finish onCreate", postCreatedLatch.await(10, TimeUnit.SECONDS))
                assertTrue("a rejected callback must finish the activity", destroyedLatch.await(10, TimeUnit.SECONDS))
                return observedData.get()
            } finally {
                app.unregisterActivityLifecycleCallbacks(callbacks)
            }
        }

        // 1) Idle state (no pending flow): #kh= MUST be scrubbed before early return.
        val idleData = launchAndCaptureIntentData(
            "https://chat.krotri.app/auth/android/callback?code=c1&state=idle-state#kh=secret_idle_frag&kh_pk=xwing:1&kh_kv=1&kh_rv=rv1",
        )
        assertNull("Idle KeyringCallbackActivity intent.data must be scrubbed before early return; saw $idleData", idleData)

        // 2) Live pending flow + wrong state: #kh= MUST be scrubbed AND live pending seed MUST stay intact.
        val liveFlow = PendingNativeFlow(
            origin = testOrigin,
            pin = null,
            expectedIssuer = testOrigin,
            expectedClientId = "kymessages",
            redirectUri = "$testOrigin/auth/android/callback",
            state = "live-expected-state-42",
            keyringPk = "pk-placeholder",
            seed = ByteArray(32) { 0x5A },
            codeVerifier = "verifier-42",
            codeChallenge = "challenge-42",
            expiresAtMs = System.currentTimeMillis() + 600_000L,
            fresh = false,
        )
        pendingVault.savePendingFlow(liveFlow)
        val wrongStateData = launchAndCaptureIntentData(
            "https://chat.krotri.app/auth/android/callback?code=c2&state=forged-wrong-state#kh=secret_wrong_frag&kh_pk=xwing:1&kh_kv=1&kh_rv=rv1",
        )
        assertNull("Wrong-state KeyringCallbackActivity intent.data must be scrubbed before early return; saw $wrongStateData", wrongStateData)
        // Let the lifecycle process the callback, then check the seed is still live.
        Thread.sleep(500)
        assertEquals(
            "Wrong-state callback must NOT wipe the live pending seed",
            "live-expected-state-42",
            pendingVault.loadPendingFlow(System.currentTimeMillis())?.state,
        )
        assertTrue(pendingVault.loadPendingFlow(System.currentTimeMillis())!!.seed.all { it == 0x5A.toByte() })
        assertEquals("a rejected callback must not bring MainActivity forward", 0, mainResumes.get())
    }

    private fun awaitComposeTexts(
        scenario: ActivityScenario<MainActivity>,
        requiredText: String,
        timeoutMs: Long = 10_000L,
    ): List<String> {
        val deadline = System.currentTimeMillis() + timeoutMs
        var last = emptyList<String>()
        while (System.currentTimeMillis() < deadline) {
            scenario.onActivity { activity ->
                last = collectComposeTexts(activity)
            }
            if (last.any { it.contains(requiredText) }) return last
            Thread.sleep(100)
        }
        return last
    }

    /** Presses the innermost button or row that shows [text]. */
    private fun clickText(activity: Activity, text: String) {
        val nodes = allViews(activity.window.decorView).filterIsInstance<ViewRootForTest>()
            .flatMap { allSemantics(it.semanticsOwner.unmergedRootSemanticsNode) }
        val target = nodes.last { node ->
            node.config.getOrNull(SemanticsActions.OnClick) != null && allSemantics(node).any { n ->
                n.config.getOrNull(SemanticsProperties.Text)?.any { it.text.contains(text) } == true
            }
        }
        target.config[SemanticsActions.OnClick].action!!.invoke()
    }

    private fun collectComposeTexts(activity: Activity): List<String> {
        val roots = allViews(activity.window.decorView).filterIsInstance<ViewRootForTest>()
        return roots.flatMap { root ->
            allSemantics(root.semanticsOwner.unmergedRootSemanticsNode).flatMap { node ->
                val texts = node.config.getOrNull(SemanticsProperties.Text)?.map { it.text }.orEmpty()
                val desc = node.config.getOrNull(SemanticsProperties.ContentDescription).orEmpty()
                texts + desc
            }
        }
    }

    private fun allViews(view: View): List<View> =
        listOf(view) + ((view as? ViewGroup)?.let { g -> (0 until g.childCount).flatMap { allViews(g.getChildAt(it)) } } ?: emptyList())

    private fun allSemantics(node: SemanticsNode): List<SemanticsNode> =
        listOf(node) + node.children.flatMap { allSemantics(it) }
}

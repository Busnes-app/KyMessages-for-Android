package org.kysecurity.messages

import android.app.Activity
import android.app.KeyguardManager
import android.view.View
import android.view.ViewGroup
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.chat.CachedMessage
import org.kysecurity.messages.core.chat.ChatSnapshot
import org.kysecurity.messages.core.chat.RoomSummary
import org.kysecurity.messages.core.keyring.KeyringHandoffCoordinator
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.KeyringVault
import org.kysecurity.messages.core.keyring.PendingNativeFlow
import org.kysecurity.messages.core.keyring.SubkeyLoadResult
import org.kysecurity.messages.storage.AndroidChatStorage
import org.kysecurity.messages.storage.AndroidCryptoStorage
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.KeyringSubkeyStore
import org.kysecurity.messages.storage.StoredAccount
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Instrumented UI + network-isolation + Keystore concurrency proof on Android (spec #422 §4):
 * - Proves hosted keyring accounts render ONLY the fail-closed lock screen (zero chat/room/search
 *   plaintext, zero `ChatEngine` creation, zero E2EE or chat network traffic against a fail-on-call
 *   transport) across cancelled D1 auth, missing subkey, and `Locked`/unverified states.
 * - Proves the self-hosted (`hostedKeyring = false`) path remains unchanged and opens `AppShell`.
 * - Proves real `KeyringSubkeyStore` serializes `wipeSubkey` against suspended `loadSubkey` and
 *   `saveSubkey` with zero deadlock and zero stale cache artifacts.
 */
@RunWith(AndroidJUnit4::class)
class KeyringLockGateInstrumentedTest {
    private lateinit var app: KyMessagesApp
    private var harnessBackup: KyMessagesApp.TestHarnessBackup? = null
    private var serverSocket: ServerSocket? = null
    private var serverThread: Thread? = null
    private val serverRunning = AtomicBoolean(false)
    private val forbiddenApiHits = CopyOnWriteArrayList<String>()
    @Volatile
    private var bootstrapResponseJson: String = """{"rooms":[]}"""
    private lateinit var testOrigin: String

    @Before
    fun setUp() {
        app = ApplicationProvider.getApplicationContext()
        forbiddenApiHits.clear()
        bootstrapResponseJson = """{"rooms":[]}"""
        val ss = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        serverSocket = ss
        testOrigin = "http://127.0.0.1:${ss.localPort}"
        serverRunning.set(true)
        serverThread = Thread {
            while (serverRunning.get()) {
                try {
                    val sock = ss.accept()
                    sock.use { s ->
                        val reader = BufferedReader(InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8))
                        val reqLine = reader.readLine() ?: return@use
                        val path = reqLine.split(' ').getOrElse(1) { "" }
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                        }
                        val (status, respJson) = when {
                            path.startsWith("/api/auth/me") -> 200 to JSONObject()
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
        runCatching { serverSocket?.close() }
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
        AndroidChatStorage(app, testOrigin, "u-gate").save(snap)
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
    )

    private fun installHarness(
        account: StoredAccount,
        vault: KeyringVault,
    ) {
        val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
            allowLoopbackHttp = true,
            onCommitSession = {},
            onUnlockCrypto = { _, _, _ -> error("onUnlockCrypto must not run when locked") },
        )
        val ctrl = SignInController(
            authApi = api,
            loadSession = { account },
            saveSession = {},
            clearSession = {},
            ioDispatcher = Dispatchers.IO,
        )
        harnessBackup = app.installTestHarness(
            testAuthApi = api,
            testVault = vault,
            testCoordinator = coord,
            testSignInController = ctrl,
        )
    }

    private fun staticVault(loadResult: SubkeyLoadResult, hasCached: Boolean): KeyringVault = object : KeyringVault {
        override suspend fun saveSubkey(scope: KeyringSubkeyScope, subkey: ByteArray) = Unit
        override suspend fun loadSubkey(
            expectedIssuer: String,
            expectedOrgId: String,
            expectedUserId: String,
            expectedClientId: String,
        ): SubkeyLoadResult = loadResult
        override fun hasCachedSubkey(): Boolean = hasCached
        override fun wipeSubkey() = Unit
        override fun savePendingFlow(flow: PendingNativeFlow) = Unit
        override fun loadPendingFlow(nowMs: Long): PendingNativeFlow? = null
        override fun clearPendingFlow() = Unit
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
            val pollDone = CompletableDeferred<Unit>()
            app.launchBackgroundUnreadPoll { pollDone.complete(Unit) }
            runBlocking { withTimeout(3_000) { pollDone.await() } }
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
        installHarness(account, staticVault(SubkeyLoadResult.AuthenticationRequired, hasCached = true))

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
        installHarness(account, staticVault(SubkeyLoadResult.Missing, hasCached = false))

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
        installHarness(account, staticVault(SubkeyLoadResult.Missing, hasCached = false))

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
        installHarness(selfHosted, staticVault(SubkeyLoadResult.Missing, hasCached = false))

        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val texts = awaitComposeTexts(scenario, requiredText = selfHostedRoom)
            assertTrue("Self-hosted account must open AppShell and show cached room; saw $texts", texts.any { it.contains(selfHostedRoom) })
            assertFalse("Self-hosted account must not show keyring lock screen", texts.any { it.contains("Encryption keys locked") })
            assertNotNull("Self-hosted account must construct ChatEngine as before", app.peekChatEngine(selfHosted))
        }
    }

    @Test
    fun realKeyringSubkeyStoreWipeDuringSuspendedLoadAndSaveLeavesNoArtifacts() = runBlocking {
        val km = app.getSystemService(KeyguardManager::class.java)
        if (km?.isDeviceLocked == true) {
            return@runBlocking
        }
        val scope = KeyringSubkeyScope(
            issuer = "https://id.staging.krotri.app",
            orgId = "org-race",
            userId = "sub-race",
            clientId = "kymessages",
            keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f",
            keyVersion = 1,
        )
        val subkey = ByteArray(32) { (0xA0 + it).toByte() }

        // 1) Wipe during suspended saveSubkey (D1 CryptoObject prompt): no deadlock, zero cache artifacts.
        val savePromptEntered = CompletableDeferred<Unit>()
        val releaseSavePrompt = CompletableDeferred<Unit>()
        val saveStore = KeyringSubkeyStore(
            context = app,
            requireDeviceLockProvider = { true },
            authenticateCipher = { _, _, input ->
                savePromptEntered.complete(Unit)
                releaseSavePrompt.await()
                // Return synthetic IV + ciphertext bytes to prove subkeyGeneration fence blocks disk write.
                ByteArray(12) { 1 } to ByteArray(input.size + 16) { 2 }
            },
        )
        saveStore.wipeSubkey()
        val saveJob = launch(Dispatchers.IO) {
            runCatching { saveStore.saveSubkey(scope, subkey) }
        }
        withTimeout(5_000) { savePromptEntered.await() }
        // Concurrent wipe on another thread must NOT deadlock and must bump subkeyGeneration.
        saveStore.wipeSubkey()
        releaseSavePrompt.complete(Unit)
        withTimeout(5_000) { saveJob.join() }
        assertFalse("Stale saveSubkey resumed after wipe must leave zero cache files", saveStore.hasCachedSubkey())

        // 2) Wipe during suspended loadSubkey: no deadlock, returns Missing (never Loaded), zero artifacts.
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
        loadStore.wipeSubkey()
        // Save without D1 first so real encrypted files exist on disk, then switch provider to true for load prompt.
        loadStore.saveSubkey(scope, subkey)
        assertTrue(loadStore.hasCachedSubkey())
        requireLockNow = true

        var loadResult: SubkeyLoadResult? = null
        val loadJob = launch(Dispatchers.IO) {
            loadResult = loadStore.loadSubkey(scope.issuer, scope.orgId, scope.userId, scope.clientId)
        }
        withTimeout(5_000) { loadPromptEntered.await() }
        loadStore.wipeSubkey()
        releaseLoadPrompt.complete(Unit)
        withTimeout(5_000) { loadJob.join() }
        assertEquals(
            "Suspended loadSubkey invalidated by concurrent wipe must return Missing (never Loaded)",
            SubkeyLoadResult.Missing,
            loadResult,
        )
        assertFalse(loadStore.hasCachedSubkey())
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

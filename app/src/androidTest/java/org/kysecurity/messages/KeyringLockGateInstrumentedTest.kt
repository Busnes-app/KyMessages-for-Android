package org.kysecurity.messages

import android.app.Activity
import android.app.Application
import android.app.KeyguardManager
import android.content.Intent
import android.net.Uri
import android.os.Bundle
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
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.core.AccountProfile
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.SignedInSession
import org.kysecurity.messages.core.chat.CachedMessage
import org.kysecurity.messages.core.chat.ChatSnapshot
import org.kysecurity.messages.core.chat.RoomSummary
import org.kysecurity.messages.core.crypto.E2eeId
import org.kysecurity.messages.core.crypto.HybridSig
import org.kysecurity.messages.core.crypto.LegacyKeyIdentityException
import org.kysecurity.messages.core.crypto.XWing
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
 * - Proves real `KeyringSubkeyStore` serializes `wipeSubkey` against suspended `loadSubkey` and
 *   `saveSubkey` with zero deadlock and zero stale cache artifacts.
 */
@RunWith(AndroidJUnit4::class)
class KeyringLockGateInstrumentedTest {
    private lateinit var app: KyMessagesApp
    private var harnessBackup: KyMessagesApp.TestHarnessBackup? = null
    private var httpsServer: LoopbackHttpsServer? = null
    private var serverThread: Thread? = null
    private val serverRunning = AtomicBoolean(false)
    private val forbiddenApiHits = CopyOnWriteArrayList<String>()
    @Volatile
    private var bootstrapResponseJson: String = """{"rooms":[]}"""
    @Volatile
    private var keyMasterResponseJson: String? = null
    private lateinit var testOrigin: String

    @Before
    fun setUp() {
        app = ApplicationProvider.getApplicationContext()
        forbiddenApiHits.clear()
        bootstrapResponseJson = """{"rooms":[]}"""
        keyMasterResponseJson = null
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
        val api = AuthApi(tls = httpsServer!!.tls)
        val coord = KeyringHandoffCoordinator(
            authApi = api,
            vault = vault,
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
            val texts = awaitComposeTexts(scenario, requiredText = selfHostedRoom, timeoutMs = 20_000L)
            assertTrue(
                "Self-hosted account must open AppShell and show cached room; saw $texts (engine=${app.peekChatEngine(selfHosted) != null})",
                texts.any { it.contains(selfHostedRoom) },
            )
            assertFalse("Self-hosted account must not show keyring lock screen", texts.any { it.contains("Encryption keys locked") })
            assertNotNull("Self-hosted account must construct ChatEngine as before", app.peekChatEngine(selfHosted))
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

    @Test
    fun verifyOrProvisionHostedCryptoNeverBuildsChatEngineBeforeReady() {
        val account = hostedAccount()
        installHarness(account, staticVault(SubkeyLoadResult.Missing, hasCached = false))

        // Hard structural gate: chatEngineFor MUST refuse before KeyringUiState.Ready.
        val refused = runCatching { app.chatEngineFor(account) }.exceptionOrNull()
        assertTrue(
            "chatEngineFor must throw IllegalStateException before Ready; got $refused",
            refused is IllegalStateException,
        )
        assertFalse("No ChatEngine may be cached before Ready", app.hasAnyCachedChatEngineForTest())
        assertNull(app.peekChatEngine(account))

        val session = SignedInSession(
            origin = testOrigin,
            pin = null,
            sessionToken = account.sessionToken,
            user = AccountProfile(
                id = account.userId,
                username = account.username,
                displayName = account.displayName,
                role = account.role,
                orgId = account.orgId,
                keyringState = "ready",
            ),
            deviceName = account.deviceName,
            paired = false,
        )
        val scope = KeyringSubkeyScope(
            issuer = testOrigin,
            orgId = "kyid-org-1",
            userId = "kyid-sub-1",
            clientId = "kymessages",
            keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f",
            keyVersion = 1,
        )
        val subkey = ByteArray(32) { (0x44 + it).toByte() }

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

        val legacyErr = runCatching { app.verifyOrProvisionHostedCrypto(session, scope, subkey) }.exceptionOrNull()
        assertTrue(
            "Pre-keyring legacy envelope must fail closed with LegacyKeyIdentityException; got $legacyErr",
            legacyErr is LegacyKeyIdentityException,
        )
        assertFalse("Failed crypto verification must NOT cache ChatEngine", app.hasAnyCachedChatEngineForTest())
        assertNull(app.peekChatEngine(account))

        // 2) Success path: fresh hosted keyring provisioning inside verifyOrProvisionHostedCrypto
        //    must STILL leave cachedEngineEntry == null until coordinator reaches Ready.
        keyMasterResponseJson = """{"tenant_id":"t-1","master":null}"""
        val restored = app.verifyOrProvisionHostedCrypto(session, scope, subkey)
        assertEquals(0, restored)
        assertFalse(
            "Temporary crypto unlock context must close without publishing ChatEngine before Ready",
            app.hasAnyCachedChatEngineForTest(),
        )
        assertNull(app.peekChatEngine(account))
        assertEquals(
            "verifyOrProvisionHostedCrypto must never issue chat/bootstrap/room/ws requests",
            emptyList<String>(),
            forbiddenApiHits.toList(),
        )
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
        store.wipeSubkey()
        try {
            val staleSaveJob = launch(Dispatchers.IO) {
                runCatching { store.saveSubkey(scope1, subkey1) }
            }
            withTimeout(5_000) { save1Entered.await() }

            // Newer Save #2 completes and commits its own owned files + Keystore alias.
            requireLockForNextCall = false
            store.saveSubkey(scope2, subkey2)
            val activeFileAfterSave2 = store.activeSubkeyFileForTest()
            assertNotNull(activeFileAfterSave2)
            assertTrue(activeFileAfterSave2!!.exists())

            // Now resume stale Save #1: cleanup MUST delete only Save #1's generation!
            releaseSave1.complete(Unit)
            withTimeout(5_000) { staleSaveJob.join() }

            assertTrue("Newer cache must survive stale save completion", store.hasCachedSubkey())
            assertEquals(activeFileAfterSave2, store.activeSubkeyFileForTest())
            val loadedAfterStaleCommit = store.loadSubkey(scope2.issuer, scope2.orgId, scope2.userId, scope2.clientId)
            assertTrue("Expected newer cache to decrypt cleanly; got $loadedAfterStaleCommit", loadedAfterStaleCommit is SubkeyLoadResult.Loaded)
            assertEquals(scope2, (loadedAfterStaleCommit as SubkeyLoadResult.Loaded).scope)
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
            val failedSaveJob = launch(Dispatchers.IO) {
                runCatching { failingStore.saveSubkey(scope1, subkey1) }
            }
            withTimeout(5_000) { failEntered.await() }
            releaseFail.complete(Unit)
            withTimeout(5_000) { failedSaveJob.join() }

            val loadedAfterDeclined = store.loadSubkey(scope2.issuer, scope2.orgId, scope2.userId, scope2.clientId)
            assertTrue("Declined stale prompt must NOT delete active cache; got $loadedAfterDeclined", loadedAfterDeclined is SubkeyLoadResult.Loaded)
            assertArrayEquals(subkey2, (loadedAfterDeclined as SubkeyLoadResult.Loaded).subkey)
            loadedAfterDeclined.subkey.fill(0)
        } finally {
            store.wipeSubkey()
        }
    }

    @Test
    fun callbackActivityClearsFragmentOnWrongStateAndIdleIntentsWithoutWipingPendingSeed() {
        val storedPending = AtomicReference<PendingNativeFlow?>(null)
        val pendingVault = object : KeyringVault {
            override suspend fun saveSubkey(scope: KeyringSubkeyScope, subkey: ByteArray) = Unit
            override suspend fun loadSubkey(
                expectedIssuer: String,
                expectedOrgId: String,
                expectedUserId: String,
                expectedClientId: String,
            ): SubkeyLoadResult = SubkeyLoadResult.Missing
            override fun hasCachedSubkey(): Boolean = false
            override fun wipeSubkey() = Unit
            override fun savePendingFlow(flow: PendingNativeFlow) {
                storedPending.set(flow)
            }
            override fun loadPendingFlow(nowMs: Long): PendingNativeFlow? = storedPending.get()
            override fun clearPendingFlow() {
                storedPending.set(null)
            }
        }
        installHarness(hostedAccount(), pendingVault)

        fun launchAndCaptureIntentData(uri: String): String? {
            val postCreatedLatch = CountDownLatch(1)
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
                override fun onActivityResumed(activity: Activity) = Unit
                override fun onActivityPaused(activity: Activity) = Unit
                override fun onActivityStopped(activity: Activity) = Unit
                override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) = Unit
                override fun onActivityDestroyed(activity: Activity) = Unit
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
        assertEquals(
            "Wrong-state callback must NOT wipe the live pending seed",
            "live-expected-state-42",
            pendingVault.loadPendingFlow(System.currentTimeMillis())?.state,
        )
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

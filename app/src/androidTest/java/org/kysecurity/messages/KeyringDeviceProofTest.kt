package org.kysecurity.messages

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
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
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.KeyringServerConfig
import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.SignInMode
import org.kysecurity.messages.core.crypto.XWing
import org.kysecurity.messages.core.keyring.AllowedBrowser
import org.kysecurity.messages.core.keyring.AppLinkPreflightResult
import org.kysecurity.messages.core.keyring.BrowserAllowList
import org.kysecurity.messages.core.keyring.BrowserSelection
import org.kysecurity.messages.core.keyring.CanonicalTranscript
import org.kysecurity.messages.core.keyring.KeyringBinding
import org.kysecurity.messages.core.keyring.KeyringProtocol
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.lifecycle.SignInRequest
import org.kysecurity.messages.core.keyring.lifecycle.VerifyOutcome
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyLoadStart
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyOpenResult
import org.kysecurity.messages.core.keyring.toAdvert
import org.kysecurity.messages.keyring.AndroidAppLinkPreflight
import org.kysecurity.messages.keyring.CustomTabsBrowserResolver
import org.kysecurity.messages.storage.KeyringSubkeyStore
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Hardware device proof on Moto G Play 2024 (Android 14 / API 34) exercising:
 * 1. Real Android Keystore (`KeyringSubkeyStore`: `noBackupFilesDir`, StrongBox/TEE,
 *    `setUnlockedDeviceRequired(true)`, canonical JSON AAD, scope mismatch wipe).
 * 2. Real installed Chrome & Firefox cert-pinned Custom Tabs discovery (`CustomTabsBrowserResolver`)
 *    plus spoofed-cert refusal.
 * 3. Real `DomainVerificationManager` pre-flight (`AndroidAppLinkPreflight`) on API 34.
 * 4. End-to-end native keyring lifecycle flow against a loopback fake server on device
 *    (state-mismatch DoS guard, X-Wing BouncyCastle 1.87 open, Keystore save, expired vs revoked).
 *    Note: this test injects the callback directly (replacing Custom Tabs launch with `{ true }`)
 *    and does NOT prove live Chrome/Firefox `#kh=` fragment preservation or OS App Link dispatch;
 *    those real-browser staging tests remain blocked until `https://chat.staging.krotri.app/.well-known/assetlinks.json`
 *    is served by staging.
 */
@RunWith(AndroidJUnit4::class)
class KeyringDeviceProofTest {
    private lateinit var context: Context
    private lateinit var store: KeyringSubkeyStore

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        store = KeyringSubkeyStore(context, requireDeviceLockProvider = { false })
        store.wipe()
        store.clearPendingFlow()
    }

    @After
    fun tearDown() {
        store.wipe()
        store.clearPendingFlow()
    }

    @Test
    fun keystoreSubkeyStoreRoundTripsInNoBackupFilesDirAndWipesOnScopeMismatch() = runBlocking {
        val scope = KeyringSubkeyScope(
            issuer = "https://id.staging.krotri.app",
            orgId = "org-device-1",
            userId = "sub-device-1",
            clientId = "kymessages",
            keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f",
            keyVersion = 1,
        )
        val subkey = ByteArray(32) { (0x50 + it).toByte() }
        store.saveForTest(scope, subkey)

        val expectedFile = store.activeSubkeyFileForTest()
        assertNotNull("active owned subkey file must be recorded", expectedFile)
        assertEquals(
            "subkey file must live in noBackupFilesDir",
            context.noBackupFilesDir.canonicalPath,
            expectedFile!!.parentFile?.canonicalPath,
        )
        assertTrue("subkey file must live in noBackupFilesDir", expectedFile.exists())
        val leakedInFilesDir = context.filesDir.listFiles()?.filter { it.name.startsWith("keyring-subkey") }.orEmpty()
        assertTrue("subkey files must NOT live in filesDir; found $leakedInFilesDir", leakedInFilesDir.isEmpty())

        val loaded = store.loadForTest(scope.account())
        assertTrue("expected Loaded, got $loaded", loaded is SubkeyOpenResult.Loaded)
        val ok = loaded as SubkeyOpenResult.Loaded
        assertArrayEquals(subkey, ok.subkey)
        assertEquals(scope, ok.scope)
        ok.subkey.fill(0)

        // A scope mismatch fails closed: the lifecycle wipes the real cache and never unlocks.
        assertEquals(SubkeyLoadStart.ScopeMismatch, store.beginLoad(scope.account().copy(subject = "different-sub")))
        val port = RecordingPort()
        // A declared callback host: an undeclared one is locked as unsupported before the vault is read.
        val lc = deviceLifecycle(AuthApi(tls = org.kysecurity.messages.core.Tls { _, _ -> }), store, port, hostedSession("https://127.0.0.1", "tok", scope.copy(userId = "different-sub")))
        lc.unlock()
        val locked = lc.awaitState { it is KeyringUiState.Locked }
        assertTrue(locked is KeyringUiState.Locked)
        assertFalse("scope mismatch must wipe cached subkey file", expectedFile.exists())
        assertFalse(store.hasCachedSubkey())
        assertEquals(emptyList<String>(), keyringArtifacts(context))
        assertNull(port.verifiedSubkey)
    }

    @Test
    fun pendingSignInCleanupLeavesNothingLoadableEvenWhenADeleteFails() {
        fun flow() = org.kysecurity.messages.core.keyring.PendingNativeFlow(
            origin = "https://chat.example.test",
            pin = null,
            expectedIssuer = "https://id.example.test",
            expectedClientId = "kymessages",
            redirectUri = "https://chat.example.test/auth/android/callback",
            state = "cleanup-state",
            keyringPk = "pk",
            seed = ByteArray(32) { 0x6B },
            codeVerifier = "verifier",
            codeChallenge = "challenge",
            expiresAtMs = System.currentTimeMillis() + 600_000L,
        )
        val now = { System.currentTimeMillis() }

        // A clear that works leaves nothing to load.
        for (after in listOf(false, true)) {
            store.savePendingFlow(flow().copy(afterRemoval = after))
            assertEquals(after, store.loadPendingFlow(now())!!.afterRemoval)
        }
        store.clearPendingFlow()
        assertNull(store.loadPendingFlow(now()))

        // A clear whose delete fails says so, and the leftover can't be opened.
        store.savePendingFlow(flow())
        val dir = context.noBackupFilesDir
        assertTrue(dir.setWritable(false))
        try {
            assertTrue(
                "a failed delete must be reported",
                runCatching { store.clearPendingFlow() }.exceptionOrNull() is java.io.IOException,
            )
            assertNull("the leftover must not load", store.loadPendingFlow(now()))
        } finally {
            dir.setWritable(true)
            store.clearPendingFlow()
        }
        assertNull(store.loadPendingFlow(now()))
    }

    @Test
    fun anAbandonedPendingSignInStaysUnloadableAcrossARestart() {
        val flow = org.kysecurity.messages.core.keyring.PendingNativeFlow(
            origin = "https://chat.example.test",
            pin = null,
            expectedIssuer = "https://id.example.test",
            expectedClientId = "kymessages",
            redirectUri = "https://chat.example.test/auth/android/callback",
            state = "abandoned-state",
            keyringPk = "pk",
            seed = ByteArray(32) { 0x7C },
            codeVerifier = "verifier",
            codeChallenge = "challenge",
            expiresAtMs = System.currentTimeMillis() + 600_000L,
        )
        val now = { System.currentTimeMillis() }
        // Both the file delete and the Keystore delete fail.
        val realKeys = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val brokenKeystore = object : KeyringSubkeyStore.PendingKeys {
            override fun delete(alias: String) = Unit
            override fun aliases(): List<String> =
                realKeys.aliases().toList().filter { it.startsWith(KeyringSubkeyStore.PENDING_SEED_KEY_ALIAS) }
        }
        val failing = KeyringSubkeyStore(context, requireDeviceLockProvider = { false }, pendingKeys = brokenKeystore)
        failing.savePendingFlow(flow)
        assertNotNull(failing.loadPendingFlow(now()))
        val dir = context.noBackupFilesDir
        assertTrue(dir.setWritable(false))
        try {
            assertTrue(runCatching { failing.clearPendingFlow() }.exceptionOrNull() is java.io.IOException)
        } finally {
            dir.setWritable(true)
        }
        assertTrue("the leftover file and key are both still there", File(dir, KeyringSubkeyStore.PENDING_SEED_FILENAME).exists())

        // "Restart": a fresh store must still never load the abandoned flow.
        val restarted = KeyringSubkeyStore(context, requireDeviceLockProvider = { false })
        assertNull("an abandoned flow is never reloaded after a restart", restarted.loadPendingFlow(now()))
        restarted.clearPendingFlow()
        assertTrue("a working cleanup removes every pending-seed key", brokenKeystore.aliases().isEmpty())
    }

    @Test
    fun installedChromeAndFirefoxMatchPinnedSigningCertificates() {
        val verified = CustomTabsBrowserResolver.installedVerifiedBrowsers(context)
        assertTrue(
            "Expected at least one cert-pinned Custom Tabs browser (Chrome/Firefox) on device; got $verified",
            verified.isNotEmpty(),
        )
        // Verify that a spoofed cert for an installed package is strictly rejected.
        val installedPkg = verified.first().packageName
        val spoofed = listOf(
            AllowedBrowser(
                packageName = installedPkg,
                displayName = "Spoofed",
                certSha256s = setOf("00".repeat(32)),
                playStoreUrl = "https://example.invalid",
                fdroidOrWebUrl = "https://example.invalid",
            ),
        )
        val rejected = CustomTabsBrowserResolver.installedVerifiedBrowsers(context, entries = spoofed)
        assertTrue("Spoofed signing certificate must be rejected", rejected.isEmpty())
    }

    @Test
    fun appLinkPreflightReportsUnverifiedOnDebugSignedBuildAndBuildsSettingsIntent() {
        val result = AndroidAppLinkPreflight.check(context, "chat.krotri.app")
        assertTrue(
            "Debug-signed APK must not pass DOMAIN_STATE_VERIFIED for production chat.krotri.app; got $result",
            result is AppLinkPreflightResult.UnverifiedBuild,
        )
        val settingsIntent = AndroidAppLinkPreflight.openByDefaultSettingsIntent(context.packageName)
        assertEquals("android.settings.APP_OPEN_BY_DEFAULT_SETTINGS", settingsIntent.action)
        assertEquals(Uri.parse("package:${context.packageName}"), settingsIntent.data)
    }

    @Test
    fun endToEndLifecycleFlowAgainstLoopbackFakeServerOnDevice() = runBlocking {
        val subkey = ByteArray(32) { (0x31 + it).toByte() }
        val keyringVersion = "9c4c2f90-7b1a-4d1e-8f5a-0b2c3d4e5f6a"
        val nonce = "device-nonce-77"
        var lastPk = ""
        val state = "device-state-1"
        val running = AtomicBoolean(true)
        val httpsServer = LoopbackHttpsServer.bind()
        val ss = httpsServer.serverSocket
        val origin = httpsServer.origin

        val serverRevoked = java.util.concurrent.atomic.AtomicBoolean(false)
        val serverThread = Thread {
            while (running.get()) {
                val sock = try {
                    ss.accept()
                } catch (_: Exception) {
                    break
                }
                try {
                    sock.use { s ->
                        val reader = BufferedReader(InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8))
                        val reqLine = reader.readLine() ?: return@use
                        val path = reqLine.split(" ").getOrNull(1)?.substringBefore('?') ?: "/"
                        var contentLength = 0
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            if (line.lowercase().startsWith("content-length:")) {
                                contentLength = line.substringAfter(':').trim().toIntOrNull() ?: 0
                            }
                        }
                        val bodyChars = CharArray(contentLength)
                        var off = 0
                        while (off < contentLength) {
                            val n = reader.read(bodyChars, off, contentLength - off)
                            if (n <= 0) break
                            off += n
                        }
                        val body = String(bodyChars, 0, off)
                        val (statusLine, respJson) = when (path) {
                            "/api/sso/kyidentity/native/start" -> {
                                val req = JSONObject(body)
                                lastPk = req.getString("keyring_pk")
                                val authUrl = "$origin/oauth/authorize?response_type=code&client_id=kymessages" +
                                    "&keyring_pk=$lastPk" +
                                    "&code_challenge=${req.getString("code_challenge")}" +
                                    "&code_challenge_method=S256" +
                                    "&redirect_uri=${URLEncoder.encode("$origin/auth/android/callback", "UTF-8")}" +
                                    "&state=$state"
                                "HTTP/1.1 200 OK" to JSONObject().put("authorize_url", authUrl).put("state", state).toString()
                            }
                            "/api/sso/kyidentity/native/exchange" -> "HTTP/1.1 200 OK" to JSONObject()
                                .put("token", "device-bearer-tok")
                                .put("user_id", "u-dev-1")
                                .put("org_id", "org-dev-1")
                                .put("handoff_expected", true)
                                .toString()
                            "/api/auth/me" -> if (serverRevoked.get()) {
                                "HTTP/1.1 401 Unauthorized" to """{"code":"session_revoked","error":"revoked"}"""
                            } else {
                                "HTTP/1.1 200 OK" to JSONObject()
                                    .put("authenticated", true)
                                    .put("keyring", "ready")
                                    .put(
                                        "user",
                                        JSONObject()
                                            .put("id", "u-dev-1")
                                            .put("username", "alice")
                                            .put("display_name", "Alice")
                                            .put("role", "user")
                                            .put("org_id", "org-dev-1"),
                                    )
                                    .toString()
                            }
                            "/api/v1/suite/apps" -> if (serverRevoked.get()) {
                                "HTTP/1.1 401 Unauthorized" to """{"code":"session_revoked","error":"revoked"}"""
                            } else {
                                "HTTP/1.1 200 OK" to """{"apps":[]}"""
                            }
                            "/api/auth/sso/keyring-binding" -> "HTTP/1.1 200 OK" to JSONObject()
                                .put("handoff_expected", true)
                                .put("issuer", origin)
                                .put("org_id", "kyid-org-dev")
                                .put("user_id", "kyid-sub-dev")
                                .put("client_id", "kymessages")
                                .put("redirect_uri", "$origin/auth/android/callback")
                                .put("code", "dev-code-1")
                                .put("nonce", nonce)
                                .put("keyring_pk", lastPk)
                                .toString()
                            else -> "HTTP/1.1 404 Not Found" to """{"error":"not found"}"""
                        }
                        val respBytes = respJson.toByteArray(StandardCharsets.UTF_8)
                        val out = s.getOutputStream()
                        val headers = "$statusLine\r\nContent-Type: application/json\r\nContent-Length: ${respBytes.size}\r\nConnection: close\r\n\r\n"
                        out.write(headers.toByteArray(StandardCharsets.US_ASCII))
                        out.write(respBytes)
                        out.flush()
                    }
                } catch (_: Exception) {
                }
            }
        }
        serverThread.start()

        try {
            val api = AuthApi(tls = httpsServer.tls)
            val port = RecordingPort()
            val lc = deviceLifecycle(api, store, port)
            val settings = ServerSettings(
                origin = origin,
                appName = "Device Test",
                ssoEnabled = true,
                captchaProvider = "none",
                signInMode = SignInMode.HOSTED,
                keyring = KeyringServerConfig(origin, "kymessages", "$origin/auth/android/callback"),
            )
            val chrome = BrowserAllowList.findByPackage("com.android.chrome")!!
            assertTrue(
                lc.beginSignIn(
                    SignInRequest(
                        origin = origin,
                        advert = settings.toAdvert(),
                        preflight = AppLinkPreflightResult.Verified,
                        browsers = BrowserSelection.Direct(chrome),
                        launcher = { _, _ -> true },
                    ),
                ),
            )
            val km = context.getSystemService(KeyguardManager::class.java)
            assertFalse(
                "Test device/emulator must be unlocked (deviceLocked=0) for Android Keystore tests",
                km?.isDeviceLocked == true,
            )
            val awaiting = lc.awaitState { it !is KeyringUiState.Starting && it !is KeyringUiState.Idle }
            assertTrue("Expected AwaitingBrowser on unlocked device; got $awaiting", awaiting is KeyringUiState.AwaitingBrowser)

            // Forged intent with wrong state MUST be ignored without wiping live pending seed.
            val forged = "$origin/auth/android/callback?code=bad&state=wrong#kh=bad&kh_pk=xwing:1&kh_kv=1&kh_rv=$keyringVersion"
            lc.deliverCallback(forged)
            kotlinx.coroutines.delay(200)
            assertTrue(lc.state.value is KeyringUiState.AwaitingBrowser)
            assertNotNull(store.loadPendingFlow(System.currentTimeMillis()))

            // Seal real X-Wing packet to the device's ephemeral public key and deliver callback.
            val binding = KeyringBinding(
                handoffExpected = true,
                issuer = origin,
                orgId = "kyid-org-dev",
                userId = "kyid-sub-dev",
                clientId = "kymessages",
                redirectUri = "$origin/auth/android/callback",
                code = "dev-code-1",
                nonce = nonce,
                keyringPk = lastPk,
            )
            val (info, aad) = CanonicalTranscript.handoffTranscript(binding, 1, keyringVersion)
            val sealed = XWing.seal(XWing.parsePublicKey(KeyringProtocol.decodeStrictBase64UrlNoPad(lastPk)!!), info, aad, subkey)
            val realCallback = "$origin/auth/android/callback?code=dev-code-1&state=$state#kh=${KeyringProtocol.encodeBase64UrlNoPad(sealed)}&kh_pk=xwing:1&kh_kv=1&kh_rv=$keyringVersion"

            // Also verify fragment stripping semantics on an Intent before delivery.
            val incomingIntent = Intent(Intent.ACTION_VIEW, Uri.parse(realCallback))
            val rawUri = incomingIntent.dataString
            incomingIntent.data = null
            assertNull("Intent.data must be stripped immediately", incomingIntent.data)

            lc.deliverCallback(rawUri)
            assertEquals(KeyringUiState.Ready(2), lc.awaitState { it is KeyringUiState.Ready || it is KeyringUiState.Locked })
            assertArrayEquals(subkey, port.verifiedSubkey)
            assertTrue(store.hasCachedSubkey())
            assertNull("the seed is single-use", store.loadPendingFlow(System.currentTimeMillis()))

            // Expired pauses and keeps the Keystore subkey; a confirmed two-endpoint revocation wipes it.
            val expired = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                401,
                "application/json",
                """{"code":"session_expired","error":"expired"}""",
            )!!
            val revoked = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                401,
                "application/json",
                """{"code":"session_revoked","error":"revoked"}""",
            )!!
            lc.onRejection(origin, "device-bearer-tok", expired, "/api/v1/rooms")
            awaitTrue { port.persisted?.reauthRequired == true }
            assertTrue(store.hasCachedSubkey())
            serverRevoked.set(true)
            lc.onRejection(origin, "device-bearer-tok", revoked, "/api/v1/rooms")
            // Confirmed via /api/v1/suite/apps returning 401 session_revoked -> full Tier 1 wipe.
            awaitTrue { port.wipedStores == 1 }
            assertNull(port.persisted)
            assertFalse(store.hasCachedSubkey())
            assertEquals(emptyList<String>(), keyringArtifacts(context))
        } finally {
            running.set(false)
            runCatching { ss.close() }
            serverThread.join(1_000)
        }
    }

    @Test
    fun deviceLockKeyringEndToEndEndsInReadyOrLockedWithoutCrashOrWipe() = runBlocking {
        val sealCryptoObjectAccepted = AtomicBoolean(false)
        val deviceLockStore = KeyringSubkeyStore(
            context = context,
            requireDeviceLockProvider = { true },
            authenticateCipher = { cipher, _, _ ->
                // Prove Android platform BiometricPrompt.CryptoObject accepts the timeout-0 Keystore cipher.
                assertNotNull(BiometricPrompt.CryptoObject(cipher).cipher)
                sealCryptoObjectAccepted.set(true)
                // Simulate user cancelling or headless environment with no biometric tap.
                null
            },
        )
        deviceLockStore.wipe()
        deviceLockStore.clearPendingFlow()

        val subkey = ByteArray(32) { (0x61 + it).toByte() }
        val keyringVersion = "4d2e9b11-1111-4222-8333-abcdef123456"
        val nonce = "device-lock-nonce-99"
        var lastPk = ""
        val state = "device-lock-state-1"
        val running = AtomicBoolean(true)
        val httpsServer = LoopbackHttpsServer.bind()
        val ss = httpsServer.serverSocket
        val origin = httpsServer.origin

        val serverThread = Thread {
            while (running.get()) {
                val sock = try {
                    ss.accept()
                } catch (_: Exception) {
                    break
                }
                try {
                    sock.use { s ->
                        val reader = BufferedReader(InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8))
                        val reqLine = reader.readLine() ?: return@use
                        val path = reqLine.split(" ").getOrNull(1) ?: "/"
                        var contentLength = 0
                        while (true) {
                            val line = reader.readLine() ?: break
                            if (line.isEmpty()) break
                            if (line.lowercase().startsWith("content-length:")) {
                                contentLength = line.substringAfter(':').trim().toIntOrNull() ?: 0
                            }
                        }
                        val bodyChars = CharArray(contentLength)
                        var off = 0
                        while (off < contentLength) {
                            val n = reader.read(bodyChars, off, contentLength - off)
                            if (n <= 0) break
                            off += n
                        }
                        val body = String(bodyChars, 0, off)
                        val respJson = when (path) {
                            "/api/sso/kyidentity/native/start" -> {
                                val req = JSONObject(body)
                                lastPk = req.getString("keyring_pk")
                                val authUrl = "$origin/oauth/authorize?response_type=code&client_id=kymessages" +
                                    "&keyring_pk=$lastPk" +
                                    "&code_challenge=${req.getString("code_challenge")}" +
                                    "&code_challenge_method=S256" +
                                    "&redirect_uri=${URLEncoder.encode("$origin/auth/android/callback", "UTF-8")}" +
                                    "&state=$state"
                                JSONObject().put("authorize_url", authUrl).put("state", state).toString()
                            }
                            "/api/sso/kyidentity/native/exchange" -> JSONObject()
                                .put("token", "device-lock-bearer-tok")
                                .put("user_id", "u-lock-1")
                                .put("org_id", "org-lock-1")
                                .put("handoff_expected", true)
                                .toString()
                            "/api/auth/me" -> JSONObject()
                                .put("authenticated", true)
                                .put("keyring", "ready")
                                .put(
                                    "user",
                                    JSONObject()
                                        .put("id", "u-lock-1")
                                        .put("username", "alice")
                                        .put("display_name", "Alice")
                                        .put("role", "user")
                                        .put("org_id", "org-lock-1"),
                                )
                                .toString()
                            "/api/auth/sso/keyring-binding" -> JSONObject()
                                .put("handoff_expected", true)
                                .put("issuer", origin)
                                .put("org_id", "kyid-org-lock")
                                .put("user_id", "kyid-sub-lock")
                                .put("client_id", "kymessages")
                                .put("redirect_uri", "$origin/auth/android/callback")
                                .put("code", "lock-code-1")
                                .put("nonce", nonce)
                                .put("keyring_pk", lastPk)
                                .toString()
                            else -> """{"error":"not found"}"""
                        }
                        val respBytes = respJson.toByteArray(StandardCharsets.UTF_8)
                        val out = s.getOutputStream()
                        val headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${respBytes.size}\r\nConnection: close\r\n\r\n"
                        out.write(headers.toByteArray(StandardCharsets.US_ASCII))
                        out.write(respBytes)
                        out.flush()
                    }
                } catch (_: Exception) {
                }
            }
        }
        serverThread.start()

        try {
            val api = AuthApi(tls = httpsServer.tls)
            val lc = deviceLifecycle(api, deviceLockStore, RecordingPort(VerifyOutcome.Verified(1)))
            val settings = ServerSettings(
                origin = origin,
                appName = "Device Lock Test",
                ssoEnabled = true,
                captchaProvider = "none",
                signInMode = SignInMode.HOSTED,
                keyring = KeyringServerConfig(origin, "kymessages", "$origin/auth/android/callback"),
            )
            val chrome = BrowserAllowList.findByPackage("com.android.chrome")!!
            assertTrue(
                lc.beginSignIn(
                    SignInRequest(
                        origin = origin,
                        advert = settings.toAdvert(),
                        preflight = AppLinkPreflightResult.Verified,
                        browsers = BrowserSelection.Direct(chrome),
                        launcher = { _, _ -> true },
                    ),
                ),
            )
            val km = context.getSystemService(KeyguardManager::class.java)
            assertFalse(
                "Test device/emulator must be unlocked (deviceLocked=0) for Android Keystore tests",
                km?.isDeviceLocked == true,
            )
            val awaiting = lc.awaitState { it !is KeyringUiState.Starting && it !is KeyringUiState.Idle }
            assertTrue("Expected AwaitingBrowser on unlocked device; got $awaiting", awaiting is KeyringUiState.AwaitingBrowser)

            val binding = KeyringBinding(
                handoffExpected = true,
                issuer = origin,
                orgId = "kyid-org-lock",
                userId = "kyid-sub-lock",
                clientId = "kymessages",
                redirectUri = "$origin/auth/android/callback",
                code = "lock-code-1",
                nonce = nonce,
                keyringPk = lastPk,
            )
            val (info, aad) = CanonicalTranscript.handoffTranscript(binding, 1, keyringVersion)
            val sealed = XWing.seal(XWing.parsePublicKey(KeyringProtocol.decodeStrictBase64UrlNoPad(lastPk)!!), info, aad, subkey)
            val realCallback = "$origin/auth/android/callback?code=lock-code-1&state=$state#kh=${KeyringProtocol.encodeBase64UrlNoPad(sealed)}&kh_pk=xwing:1&kh_kv=1&kh_rv=$keyringVersion"

            lc.deliverCallback(realCallback)
            val terminal = lc.awaitState { it is KeyringUiState.Ready || it is KeyringUiState.Locked }
            assertTrue(
                "Test device/emulator must have a screen lock configured (isDeviceSecure=true) to exercise D1 CryptoObject",
                km?.isDeviceSecure == true,
            )
            assertTrue(
                "D1 CryptoObject flow must end cleanly in Locked(requiresDeviceAuth=true) without crashing or sticking; got $terminal",
                terminal is KeyringUiState.Locked && terminal.requiresDeviceAuth,
            )
            assertTrue(
                "D1 seal must initialize a real timeout-0 Keystore cipher accepted by BiometricPrompt.CryptoObject",
                sealCryptoObjectAccepted.get(),
            )
            assertEquals("a declined save leaves nothing behind", emptyList<String>(), keyringArtifacts(context))

            // A cached subkey whose D1 prompt is declined on unlock stays cached.
            deviceLockStore.wipe()
            val plainStore = KeyringSubkeyStore(context, requireDeviceLockProvider = { false })
            val testScope = KeyringSubkeyScope(
                issuer = origin,
                orgId = "kyid-org-lock",
                userId = "kyid-sub-lock",
                clientId = "kymessages",
                keyringVersion = keyringVersion,
                keyVersion = 1,
            )
            plainStore.saveForTest(testScope, subkey)
            assertTrue(plainStore.hasCachedSubkey())

            val loadCryptoObjectAccepted = AtomicBoolean(false)
            val lockedLoadStore = KeyringSubkeyStore(
                context = context,
                requireDeviceLockProvider = { true },
                authenticateCipher = { cipher, _, _ ->
                    assertNotNull(BiometricPrompt.CryptoObject(cipher).cipher)
                    loadCryptoObjectAccepted.set(true)
                    null
                },
            )
            val loadLc = deviceLifecycle(api, lockedLoadStore, RecordingPort(), hostedSession(origin, "device-lock-bearer-tok", testScope))
            loadLc.unlock()
            val nextState = loadLc.awaitState { it is KeyringUiState.Locked || it is KeyringUiState.Ready }
            assertTrue(
                "unlock under declined D1 CryptoObject must end Locked(requiresDeviceAuth=true); got $nextState",
                nextState is KeyringUiState.Locked && nextState.requiresDeviceAuth,
            )
            assertTrue(loadCryptoObjectAccepted.get())
            assertTrue("unlock under D1 must NOT wipe cached subkey", lockedLoadStore.hasCachedSubkey())
        } finally {
            running.set(false)
            runCatching { ss.close() }
            serverThread.join(1_000)
            deviceLockStore.wipe()
            deviceLockStore.clearPendingFlow()
        }
    }

    @Test
    fun cancelledBiometricPromptDoesNotWipeCachedSubkey() = runBlocking {
        val scope = KeyringSubkeyScope(
            issuer = "https://id.staging.krotri.app",
            orgId = "org-cancel-1",
            userId = "sub-cancel-1",
            clientId = "kymessages",
            keyringVersion = "26142ca4-a93c-4dc3-b314-dad35b7fb82f",
            keyVersion = 1,
        )
        val subkey = ByteArray(32) { (0x70 + it).toByte() }
        store.saveForTest(scope, subkey)
        assertTrue(store.hasCachedSubkey())

        val entered = CompletableDeferred<Unit>()
        val gate = CompletableDeferred<Unit>()
        val cancellingStore = KeyringSubkeyStore(
            context = context,
            requireDeviceLockProvider = { true },
            authenticateCipher = { _, _, _ ->
                entered.complete(Unit)
                gate.await()
                null
            },
        )
        val start = cancellingStore.beginLoad(scope.account())
        assertTrue("expected Ready, got $start", start is SubkeyLoadStart.Ready)
        val job = launch(Dispatchers.Default) { (start as SubkeyLoadStart.Ready).request.open() }
        withTimeout(5_000) { entered.await() }
        job.cancel()
        job.join()

        assertTrue(job.isCancelled)
        assertTrue(
            "Cancelling the coroutine while BiometricPrompt is pending must NOT wipe the cached subkey",
            cancellingStore.hasCachedSubkey(),
        )
        val reloaded = store.loadForTest(scope.account())
        assertTrue("Cached subkey must still decrypt cleanly after prompt cancellation; got $reloaded", reloaded is SubkeyOpenResult.Loaded)
        assertArrayEquals(subkey, (reloaded as SubkeyOpenResult.Loaded).subkey)
        reloaded.subkey.fill(0)
    }
}

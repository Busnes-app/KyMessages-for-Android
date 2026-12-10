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
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.crypto.XWing
import org.kysecurity.messages.core.keyring.AllowedBrowser
import org.kysecurity.messages.core.keyring.AppLinkPreflightResult
import org.kysecurity.messages.core.keyring.BrowserAllowList
import org.kysecurity.messages.core.keyring.BrowserSelection
import org.kysecurity.messages.core.keyring.CanonicalTranscript
import org.kysecurity.messages.core.keyring.KeyringBinding
import org.kysecurity.messages.core.keyring.KeyringHandoffCoordinator
import org.kysecurity.messages.core.keyring.KeyringProtocol
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.SubkeyLoadResult
import org.kysecurity.messages.keyring.AndroidAppLinkPreflight
import org.kysecurity.messages.keyring.CustomTabsBrowserResolver
import org.kysecurity.messages.storage.KeyringSubkeyStore
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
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
 * 4. End-to-end native keyring coordinator flow against a loopback fake server on device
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
        store.wipeSubkey()
        store.clearPendingFlow()
    }

    @After
    fun tearDown() {
        store.wipeSubkey()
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
        store.saveSubkey(scope, subkey)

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

        val loaded = store.loadSubkey(scope.issuer, scope.orgId, scope.userId, scope.clientId)
        assertTrue("expected Loaded, got $loaded", loaded is SubkeyLoadResult.Loaded)
        val ok = loaded as SubkeyLoadResult.Loaded
        assertArrayEquals(subkey, ok.subkey)
        assertEquals(scope, ok.scope)
        ok.subkey.fill(0)

        // Scope mismatch MUST fail closed and delete the file!
        val mismatch = store.loadSubkey(scope.issuer, scope.orgId, "different-sub", scope.clientId)
        assertEquals(SubkeyLoadResult.ScopeMismatch, mismatch)
        assertFalse("scope mismatch must wipe cached subkey file", expectedFile.exists())
        assertFalse(store.hasCachedSubkey())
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
    fun endToEndCoordinatorFlowAgainstLoopbackFakeServerOnDevice() = runBlocking {
        val subkey = ByteArray(32) { (0x31 + it).toByte() }
        val keyringVersion = "9c4c2f90-7b1a-4d1e-8f5a-0b2c3d4e5f6a"
        val nonce = "device-nonce-77"
        var lastPk = ""
        val state = "device-state-1"
        val running = AtomicBoolean(true)
        val ss = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val origin = "http://127.0.0.1:${ss.localPort}"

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
                                .put("token", "device-bearer-tok")
                                .put("user_id", "u-dev-1")
                                .put("org_id", "org-dev-1")
                                .put("handoff_expected", true)
                                .toString()
                            "/api/auth/me" -> JSONObject()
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
                            "/api/auth/sso/keyring-binding" -> JSONObject()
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
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            var unlockedBytes: ByteArray? = null
            val coord = KeyringHandoffCoordinator(
                authApi = api,
                vault = store,
                allowLoopbackHttp = true,
                onCommitSession = {},
                onUnlockCrypto = { _, _, key ->
                    unlockedBytes = key.copyOf()
                    2
                },
            )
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
                coord.beginSignIn(
                    origin = origin,
                    settings = settings,
                    preflightResult = AppLinkPreflightResult.Verified,
                    browserSelection = BrowserSelection.Direct(chrome),
                    onLaunchBrowser = { _, _ -> true },
                ),
            )
            withTimeout(5_000) {
                while (coord.state.value is KeyringUiState.Starting || coord.state.value is KeyringUiState.Idle) {
                    kotlinx.coroutines.delay(15)
                }
            }
            val km = context.getSystemService(KeyguardManager::class.java)
            if (km?.isDeviceLocked == true && coord.state.value is KeyringUiState.Locked) {
                // Hardware Keystore2 setUnlockedDeviceRequired(true) refused pending-seed seal while
                // the phone is at its lock screen; coordinator transitioned cleanly to Locked with no crash.
                return@runBlocking
            }
            assertTrue(
                "Expected AwaitingBrowser on unlocked device; got ${coord.state.value}",
                coord.state.value is KeyringUiState.AwaitingBrowser,
            )

            // Forged intent with wrong state MUST be ignored without wiping live pending seed.
            val forged = "$origin/auth/android/callback?code=bad&state=wrong#kh=bad&kh_pk=xwing:1&kh_kv=1&kh_rv=$keyringVersion"
            assertFalse(coord.matchesActiveState(forged))
            coord.deliverCallback(forged)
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
            assertTrue(coord.matchesActiveState(incomingIntent.dataString))
            val rawUri = incomingIntent.dataString
            incomingIntent.data = null
            assertNull("Intent.data must be stripped immediately", incomingIntent.data)

            coord.deliverCallback(rawUri)
            withTimeout(5_000) {
                while (coord.state.value !is KeyringUiState.Ready) {
                    kotlinx.coroutines.delay(15)
                }
            }
            assertEquals(KeyringUiState.Ready(2), coord.state.value)
            assertArrayEquals(subkey, unlockedBytes)
            assertTrue(store.hasCachedSubkey())

            // Expired keeps Keystore subkey; revoked wipes Keystore subkey.
            coord.onSessionExpired()
            assertTrue(store.hasCachedSubkey())
            coord.onSessionRevoked()
            assertFalse(store.hasCachedSubkey())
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
        deviceLockStore.wipeSubkey()
        deviceLockStore.clearPendingFlow()

        val subkey = ByteArray(32) { (0x61 + it).toByte() }
        val keyringVersion = "4d2e9b11-1111-4222-8333-abcdef123456"
        val nonce = "device-lock-nonce-99"
        var lastPk = ""
        val state = "device-lock-state-1"
        val running = AtomicBoolean(true)
        val ss = ServerSocket(0, 16, InetAddress.getByName("127.0.0.1"))
        val origin = "http://127.0.0.1:${ss.localPort}"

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
            val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val coord = KeyringHandoffCoordinator(
                authApi = api,
                vault = deviceLockStore,
                allowLoopbackHttp = true,
                onCommitSession = {},
                onUnlockCrypto = { _, _, _ -> 1 },
            )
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
                coord.beginSignIn(
                    origin = origin,
                    settings = settings,
                    preflightResult = AppLinkPreflightResult.Verified,
                    browserSelection = BrowserSelection.Direct(chrome),
                    onLaunchBrowser = { _, _ -> true },
                ),
            )
            withTimeout(5_000) {
                while (coord.state.value is KeyringUiState.Starting || coord.state.value is KeyringUiState.Idle) {
                    kotlinx.coroutines.delay(15)
                }
            }
            val km = context.getSystemService(KeyguardManager::class.java)
            if (km?.isDeviceLocked == true && coord.state.value is KeyringUiState.Locked) {
                // Hardware Keystore2 setUnlockedDeviceRequired(true) refused pending-seed seal while
                // the phone is at its lock screen; coordinator transitioned cleanly to Locked with no crash.
                return@runBlocking
            }
            assertTrue(
                "Expected AwaitingBrowser on unlocked device; got ${coord.state.value}",
                coord.state.value is KeyringUiState.AwaitingBrowser,
            )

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

            coord.deliverCallback(realCallback)
            withTimeout(5_000) {
                while (coord.state.value is KeyringUiState.Exchanging || coord.state.value is KeyringUiState.AwaitingBrowser) {
                    kotlinx.coroutines.delay(15)
                }
            }
            val terminal = coord.state.value
            if (km?.isDeviceSecure == true) {
                assertTrue(
                    "D1 CryptoObject flow must end cleanly in Locked(requiresDeviceAuth=true) without crashing or sticking in Exchanging; got $terminal",
                    terminal is KeyringUiState.Locked && terminal.requiresDeviceAuth,
                )
                assertTrue(
                    "D1 saveSubkey must initialize a real timeout-0 Keystore cipher accepted by BiometricPrompt.CryptoObject",
                    sealCryptoObjectAccepted.get(),
                )
            } else {
                assertTrue(
                    "D1 flow on device without lock screen must fail closed cleanly to Locked; got $terminal",
                    terminal is KeyringUiState.Locked,
                )
            }

            // Also prove that when a cached subkey exists on disk and D1 CryptoObject auth is
            // declined on unlockFromCache, the coordinator returns Locked(requiresDeviceAuth=true)
            // and NEVER wipes the cached subkey.
            deviceLockStore.wipeSubkey()
            val plainStore = KeyringSubkeyStore(context, requireDeviceLockProvider = { false })
            val testScope = KeyringSubkeyScope(
                issuer = origin,
                orgId = "kyid-org-lock",
                userId = "kyid-sub-lock",
                clientId = "kymessages",
                keyringVersion = keyringVersion,
                keyVersion = 1,
            )
            plainStore.saveSubkey(testScope, subkey)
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
            val loadCoord = KeyringHandoffCoordinator(
                authApi = api,
                vault = lockedLoadStore,
                allowLoopbackHttp = true,
                onCommitSession = {},
                onUnlockCrypto = { _, _, _ -> 1 },
            )
            val session = org.kysecurity.messages.core.SignedInSession(
                origin = origin,
                pin = null,
                sessionToken = "device-lock-bearer-tok",
                user = org.kysecurity.messages.core.AccountProfile("u-lock-1", "alice", "Alice", "user", "org-lock-1"),
                deviceName = "Android",
                paired = false,
            )
            val nextState = loadCoord.unlockFromCache(
                session = session,
                issuer = origin,
                orgId = "kyid-org-lock",
                subject = "kyid-sub-lock",
                clientId = "kymessages",
                unverifiedBuild = false,
            )
            assertTrue(
                "unlockFromCache under declined D1 CryptoObject must return Locked(requiresDeviceAuth=true); got $nextState",
                nextState is KeyringUiState.Locked && nextState.requiresDeviceAuth,
            )
            assertTrue(loadCryptoObjectAccepted.get())
            assertTrue("unlockFromCache under D1 must NOT wipe cached subkey", lockedLoadStore.hasCachedSubkey())
        } finally {
            running.set(false)
            runCatching { ss.close() }
            serverThread.join(1_000)
            deviceLockStore.wipeSubkey()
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
        store.saveSubkey(scope, subkey)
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
        val job = launch(Dispatchers.Default) {
            cancellingStore.loadSubkey(scope.issuer, scope.orgId, scope.userId, scope.clientId)
        }
        withTimeout(5_000) { entered.await() }
        job.cancel()
        job.join()

        assertTrue(job.isCancelled)
        assertTrue(
            "Cancelling the coroutine while BiometricPrompt is pending must NOT wipe the cached subkey",
            cancellingStore.hasCachedSubkey(),
        )
        val reloaded = store.loadSubkey(scope.issuer, scope.orgId, scope.userId, scope.clientId)
        assertTrue("Cached subkey must still decrypt cleanly after prompt cancellation; got $reloaded", reloaded is SubkeyLoadResult.Loaded)
        assertArrayEquals(subkey, (reloaded as SubkeyLoadResult.Loaded).subkey)
        reloaded.subkey.fill(0)
    }
}

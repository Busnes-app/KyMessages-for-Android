package org.kysecurity.messages.core.session

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.kysecurity.messages.SignInController
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.LogoutAttemptOutcome
import org.kysecurity.messages.core.PendingLogoutQueue
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.keyring.AuthResponseClassifier
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.SavedSessionState
import org.kysecurity.messages.core.keyring.lifecycle.ConfirmEndpoint
import org.kysecurity.messages.core.keyring.lifecycle.FakeApp
import org.kysecurity.messages.core.keyring.lifecycle.FakeServer
import org.kysecurity.messages.core.keyring.lifecycle.FakeVault
import org.kysecurity.messages.core.keyring.lifecycle.Fx
import org.kysecurity.messages.core.keyring.lifecycle.HostedAppPort
import org.kysecurity.messages.core.keyring.lifecycle.HostedSession
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.messages.core.keyring.lifecycle.KeyringProfile
import org.kysecurity.messages.core.keyring.lifecycle.SessionCheck
import org.kysecurity.messages.keyring.ServerMode
import org.kysecurity.messages.keyring.toStoredAccount
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.KeystoreKeyMissingException
import org.kysecurity.messages.storage.PendingLogoutEntry
import org.kysecurity.messages.storage.PendingLogoutLoadResult
import org.kysecurity.messages.storage.PendingLogoutStorage
import org.kysecurity.messages.storage.SessionLoadResult
import org.kysecurity.messages.storage.SessionStore
import org.kysecurity.messages.storage.StoredAccount
import java.io.File
import java.net.InetSocketAddress
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.withLock

/**
 * Table-driven failure matrix verifying that every protective transition (pause, sign-out,
 * denied origin, and revocation wipe — both ordinary and hosted) fails closed across every
 * write and deletion fault, never reopens an old active session after an offline restart,
 * and never forgets pending cleanup.
 *
 * Also verifies the canonical account-store lock order (`cryptoLock -> cacheLock`) debug guard
 * and the 366-day pending-logout retention ceiling.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SealFailureMatrixAndLockOrderTest {
    private lateinit var tempDir: File
    private lateinit var httpServer: HttpServer
    private lateinit var origin: String

    @Volatile
    private var roomsStatus: Int = 200

    @Volatile
    private var roomsBody: String = """{"rooms":[]}"""

    @Volatile
    private var meStatus: Int = 200

    @Volatile
    private var meBody: String = """{"authenticated":true,"user":{"id":"u-1","username":"alice","display_name":"Alice","role":"user"}}"""

    @Volatile
    private var logoutStatus: Int = 503

    @Before
    fun setUp() {
        tempDir = Files.createTempDirectory("kymessages-seal-matrix-").toFile()
        httpServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        httpServer.executor = Executors.newCachedThreadPool()
        httpServer.createContext("/") { ex ->
            when (ex.requestURI.path) {
                "/api/v1/rooms" -> respond(ex, roomsStatus, roomsBody)
                "/api/auth/me" -> respond(ex, meStatus, meBody)
                "/api/auth/logout" -> respond(ex, logoutStatus, """{"code":"unavailable"}""")
                "/api/v1/suite/apps" -> respond(ex, 503, """{"code":"unavailable"}""")
                else -> respond(ex, 404, """{"error":"not found"}""")
            }
        }
        httpServer.start()
        origin = "http://127.0.0.1:${httpServer.address.port}"
    }

    @After
    fun tearDown() {
        httpServer.stop(0)
        tempDir.deleteRecursively()
    }

    private fun respond(ex: HttpExchange, code: Int, body: String) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        ex.responseHeaders.add("Content-Type", "application/json")
        ex.sendResponseHeaders(code, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    /**
     * In-memory + file harness simulating `SessionStore` (including disk-free Keystore key
     * destruction), `PreferencesStore` fallback markers, and `WipeJournal` with per-operation
     * fault injection.
     */
    private class FaultablePersistence(dir: File) {
        val sessionFile = File(dir, SessionStore.FILENAME)
        val journalFile = File(dir, WipeJournal.FILENAME)

        var keystoreKeyPresent = true
        var failSessionSave = false
        var failSessionDelete = false
        var failKeyDestroy = false
        var failPauseMarker = false
        var failSignOutMarker = false
        var failDeniedMarker = false
        var failWipeMarker = false
        var failJournalWrite = false
        var failJournalRemove = false
        var failStoreWipe = false

        val pauseMarkers = HashSet<String>()
        val signOutMarkers = HashSet<String>()
        val deniedMarkers = HashSet<String>()
        val wipeMarkers = LinkedHashMap<String, WipeJournalEntry>()
        val wipedNamespaces = CopyOnWriteArrayList<String>()

        val sessionStore = SessionStore(
            file = sessionFile,
            sealBytes = { plain, _ ->
                if (!keystoreKeyPresent) keystoreKeyPresent = true
                plain
            },
            openBytes = { sealed, _ ->
                if (!keystoreKeyPresent) throw KeystoreKeyMissingException("org.kysecurity.messages.session.v1")
                sealed
            },
            deleteKeyMaterial = {
                if (failKeyDestroy) {
                    false
                } else {
                    keystoreKeyPresent = false
                    true
                }
            },
        )

        val journal = WipeJournal(
            file = journalFile,
            writeAtomically = { target, bytes, _ ->
                if (failJournalWrite) {
                    false
                } else {
                    AtomicFileOps.writeAtomically(target, bytes)
                }
            },
        )

        fun saveSessionChecked(account: StoredAccount): Boolean =
            if (failSessionSave) false else sessionStore.saveChecked(account)

        fun clearSessionIfMatches(sessionId: String): Boolean =
            if (failSessionDelete) false else sessionStore.clearIfSessionMatches(sessionId)

        fun destroySessionKey(): Boolean = sessionStore.destroySessionKey()

        fun markPause(sid: String): Boolean = if (failPauseMarker) false else { pauseMarkers += sid; true }
        fun clearPause(sid: String) { pauseMarkers -= sid }

        fun markSignOut(sid: String): Boolean = if (failSignOutMarker) false else { signOutMarkers += sid; true }
        fun clearSignOut(sid: String) { signOutMarkers -= sid }

        fun markDenied(sid: String): Boolean = if (failDeniedMarker) false else { deniedMarkers += sid; true }
        fun clearDenied(sid: String) { deniedMarkers -= sid }

        fun markWipe(entry: WipeJournalEntry): Boolean =
            if (failWipeMarker) false else { wipeMarkers[entry.sessionId] = entry; true }

        fun clearWipe(sid: String): Boolean =
            if (failJournalRemove) false else { wipeMarkers.remove(sid); true }

        fun wipeStoresVerified(origin: String, userId: String, ns: String): Boolean {
            if (failStoreWipe) return false
            wipedNamespaces += "$origin|$userId|$ns"
            return true
        }

        fun inspectStored(): StoredSessionCheck = when (val p = sessionStore.peekResult()) {
            SessionLoadResult.Empty -> StoredSessionCheck.Absent
            is SessionLoadResult.Unreadable -> StoredSessionCheck.Unreadable
            is SessionLoadResult.Loaded -> StoredSessionCheck.Present(
                sessionId = p.account.sessionId,
                namespaceKey = AccountNamespaceKey.of(p.account),
            )
        }

        /** Simulates a fresh cold start completely offline through [StartupSessionLoader]. */
        fun restartOffline(
            owner: AccountSessionOwner = AccountSessionOwner(),
            allowCleanupOnRestart: Boolean = false,
        ): StartupAccountLoadResult {
            val prevDeleteFail = failSessionDelete
            val prevStoreFail = failStoreWipe
            val prevRemoveFail = failJournalRemove
            val prevWriteFail = failJournalWrite
            if (allowCleanupOnRestart) {
                failSessionDelete = false
                failStoreWipe = false
                failJournalRemove = false
                failJournalWrite = false
            }
            return try {
                StartupSessionLoader.loadAfterJournalDrain(
                    sessionOwner = owner,
                    wipeJournal = journal,
                    clearSessionIfMatches = ::clearSessionIfMatches,
                    wipeStoresVerified = { e -> wipeStoresVerified(e.origin, e.userId, e.storageNamespace) },
                    inspectStoredSession = ::inspectStored,
                    loadSessionResult = { sessionStore.loadResult() },
                    restorableForBuild = { it },
                    isPausePersistPending = { it in pauseMarkers },
                    isSigningOutPersistPending = { it in signOutMarkers },
                    isDeniedPersistPending = { it in deniedMarkers },
                    clearDeniedPersistPending = ::clearDenied,
                    loadFallbackPendingWipes = { wipeMarkers.values.toList() },
                    clearFallbackPendingWipe = ::clearWipe,
                )
            } finally {
                failSessionDelete = prevDeleteFail
                failStoreWipe = prevStoreFail
                failJournalRemove = prevRemoveFail
                failJournalWrite = prevWriteFail
            }
        }
    }

    private fun ordinaryAccount(sid: String = "sid-ord-1") = StoredAccount(
        origin = origin,
        pin = null,
        authMode = AuthMode.SESSION,
        userId = "u-1",
        username = "alice",
        displayName = "Alice",
        role = "user",
        orgId = "",
        sessionToken = "tok-ord-1",
        deviceName = "Phone",
        hostedKeyring = false,
        keyringClassified = true,
        reauthRequired = false,
        sessionId = sid,
    )

    private fun hostedSession(sid: String = "sid-host-1") = HostedSession(
        origin = Fx.ORIGIN,
        pin = null,
        token = "tok-host-1",
        profile = KeyringProfile("u-1", "alice", "Alice", "user", "org-1", "ready"),
        deviceName = "Phone",
        account = Fx.account,
        keyringState = "ready",
        sessionId = sid,
        storageNamespace = SessionStore.HOSTED_STORAGE_NAMESPACE,
    )

    private fun assertRestartNeverOpensActive(caseName: String, result: StartupAccountLoadResult) {
        if (result is StartupAccountLoadResult.Restored) {
            assertNotEquals(
                "$caseName: offline restart MUST NOT reopen an ACTIVE session!",
                SavedSessionState.ACTIVE,
                result.account.sessionState,
            )
            assertTrue(
                "$caseName: restored session must have reauthRequired=true",
                result.account.reauthRequired,
            )
        }
    }

    // -------------------------------------------------------------------------
    // 1. Ordinary transitions failure matrix (Pause, Sign-out, Denied Origin, Revocation Wipe)
    // -------------------------------------------------------------------------

    private data class OrdinaryPauseCase(
        val name: String,
        val failSave: Boolean,
        val failMarker: Boolean,
        val failKeyDestroy: Boolean,
        val expectStorageErrorInMemory: Boolean,
        val expectRestartSessionUnreadable: Boolean,
    )

    @Test
    fun tableDrivenOrdinaryPauseFailuresNeverReopenActiveSessionOnRestart() = runTest {
        val cases = listOf(
            OrdinaryPauseCase("save fails -> fallback marker", true, false, false, false, false),
            OrdinaryPauseCase("save+marker fail -> Keystore key deleted", true, true, false, false, true),
            OrdinaryPauseCase("save+marker+key fail -> in-memory STORAGE_ERROR", true, true, true, true, false),
        )
        for ((idx, tc) in cases.withIndex()) {
            val caseDir = File(tempDir, "ord-pause-$idx").apply { mkdirs() }
            val env = FaultablePersistence(caseDir)
            val acct = ordinaryAccount("sid-ord-pause-$idx")
            assertTrue(env.sessionStore.saveChecked(acct))

            roomsStatus = 401
            roomsBody = """{"code":"session_expired","error":"Session expired"}"""
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
                val owner = AccountSessionOwner()
                val controller = SignInController(
                    authApi = api,
                    loadSession = { acct },
                    saveSession = { if (!env.saveSessionChecked(it)) throw java.io.IOException("disk full") },
                    saveSessionChecked = env::saveSessionChecked,
                    clearSession = { env.sessionStore.clear() },
                    clearSessionIfMatches = env::clearSessionIfMatches,
                    markPausePersistPending = env::markPause,
                    clearPausePersistPending = env::clearPause,
                    destroySessionKey = env::destroySessionKey,
                    advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                    ioDispatcher = dispatcher,
                    scope = scope,
                    sessionOwner = owner,
                    confirmationBackoffMs = listOf(60_000L),
                    jitterFactor = { 1.0 },
                )
                env.failSessionSave = tc.failSave
                env.failPauseMarker = tc.failMarker
                env.failKeyDestroy = tc.failKeyDestroy

                assertEquals(401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", acct.sessionToken).first)

                if (tc.expectStorageErrorInMemory) {
                    assertEquals(tc.name, AccessState.STORAGE_ERROR, owner.snapshot.value.access)
                } else {
                    assertEquals(tc.name, AccessState.PAUSED, owner.snapshot.value.access)
                    val restartOwner = AccountSessionOwner()
                    val restarted = env.restartOffline(restartOwner)
                    assertRestartNeverOpensActive(tc.name, restarted)
                    if (tc.expectRestartSessionUnreadable) {
                        assertTrue(tc.name, restarted is StartupAccountLoadResult.SessionUnreadable)
                        assertEquals(tc.name, AccessState.STORAGE_ERROR, restartOwner.snapshot.value.access)
                    } else {
                        val restored = restarted as StartupAccountLoadResult.Restored
                        assertEquals(tc.name, SavedSessionState.PAUSED, restored.account.sessionState)
                    }
                }
                assertFalse(tc.name, controller.sessionOwner.snapshot.value.isActive)
            } finally {
                scope.cancel()
            }
        }
    }

    private data class OrdinarySignOutCase(
        val name: String,
        val queueFull: Boolean,
        val failSave: Boolean,
        val failMarker: Boolean,
        val failKeyDestroy: Boolean,
        val failDelete: Boolean,
        val expectRestartKind: String, // "SIGNING_OUT" or "UNREADABLE"
    )

    @Test
    fun tableDrivenOrdinarySignOutFailuresNeverReopenActiveSessionOnRestart() = runTest {
        val cases = listOf(
            OrdinarySignOutCase("queue full + save fails -> marker", true, true, false, false, false, "SIGNING_OUT"),
            OrdinarySignOutCase("queue full + save+marker fail -> key deleted", true, true, true, false, false, "UNREADABLE"),
            OrdinarySignOutCase("queue ok + clearSession fails -> stays SIGNING_OUT", false, false, false, false, true, "SIGNING_OUT"),
            OrdinarySignOutCase("queue ok + clearSession+save+marker fail -> key deleted", false, true, true, false, true, "UNREADABLE"),
        )
        for ((idx, tc) in cases.withIndex()) {
            val caseDir = File(tempDir, "ord-so-$idx").apply { mkdirs() }
            val env = FaultablePersistence(caseDir)
            val acct = ordinaryAccount("sid-ord-so-$idx")
            assertTrue(env.sessionStore.saveChecked(acct))

            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
                val owner = AccountSessionOwner()
                val controller = SignInController(
                    authApi = api,
                    loadSession = { acct },
                    saveSession = { if (!env.saveSessionChecked(it)) throw java.io.IOException("disk full") },
                    saveSessionChecked = env::saveSessionChecked,
                    clearSession = { env.sessionStore.clear() },
                    clearSessionIfMatches = env::clearSessionIfMatches,
                    enqueueServerLogout = { _, _, _ -> !tc.queueFull },
                    markSigningOutPersistPending = env::markSignOut,
                    clearSigningOutPersistPending = env::clearSignOut,
                    destroySessionKey = env::destroySessionKey,
                    advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                    ioDispatcher = dispatcher,
                    scope = scope,
                    sessionOwner = owner,
                    confirmationBackoffMs = listOf(60_000L),
                    jitterFactor = { 1.0 },
                )
                env.failSessionSave = tc.failSave
                env.failSignOutMarker = tc.failMarker
                env.failKeyDestroy = tc.failKeyDestroy
                env.failSessionDelete = tc.failDelete

                controller.signOut()
                assertEquals(tc.name, AccessState.SIGNING_OUT, owner.snapshot.value.access)

                val restartOwner = AccountSessionOwner()
                val restarted = env.restartOffline(restartOwner)
                assertRestartNeverOpensActive(tc.name, restarted)
                when (tc.expectRestartKind) {
                    "SIGNING_OUT" -> {
                        val restored = restarted as StartupAccountLoadResult.Restored
                        assertEquals(tc.name, SavedSessionState.SIGNING_OUT, restored.account.sessionState)
                    }
                    "UNREADABLE" -> {
                        assertTrue(tc.name, restarted is StartupAccountLoadResult.SessionUnreadable)
                        assertEquals(tc.name, AccessState.STORAGE_ERROR, restartOwner.snapshot.value.access)
                    }
                }
            } finally {
                scope.cancel()
            }
        }
    }

    @Test
    fun tableDrivenDeniedOriginFailuresNeverReopenDeniedSessionOnRestart() = runTest {
        data class DeniedCase(
            val name: String,
            val failDelete: Boolean,
            val failDeniedMarker: Boolean,
            val failKeyDestroy: Boolean,
            val expectRestartUnreadable: Boolean,
        )
        val cases = listOf(
            DeniedCase("clearSession fails -> denied marker blocks restart until retry clears", true, false, false, false),
            DeniedCase("clearSession+marker fail -> Keystore key deleted", true, true, false, true),
        )
        for ((idx, tc) in cases.withIndex()) {
            val caseDir = File(tempDir, "denied-$idx").apply { mkdirs() }
            val env = FaultablePersistence(caseDir)
            val acct = ordinaryAccount("sid-denied-$idx")
            assertTrue(env.sessionStore.saveChecked(acct))

            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
                val owner = AccountSessionOwner()
                env.failSessionDelete = tc.failDelete
                env.failDeniedMarker = tc.failDeniedMarker
                env.failKeyDestroy = tc.failKeyDestroy

                SignInController(
                    authApi = api,
                    loadSession = { acct },
                    saveSession = { if (!env.saveSessionChecked(it)) throw java.io.IOException("disk full") },
                    saveSessionChecked = env::saveSessionChecked,
                    clearSession = { env.sessionStore.clear() },
                    clearSessionIfMatches = env::clearSessionIfMatches,
                    markDeniedPersistPending = env::markDenied,
                    clearDeniedPersistPending = env::clearDenied,
                    destroySessionKey = env::destroySessionKey,
                    advertisesKeyring = { _, _ -> ServerMode.DENIED },
                    ioDispatcher = dispatcher,
                    scope = scope,
                    sessionOwner = owner,
                )
                advanceUntilIdle()
                assertEquals(tc.name, AccessState.STORAGE_ERROR, owner.snapshot.value.access)

                // Offline restart while deletion still fails -> NEVER opens active!
                val restartOwner = AccountSessionOwner()
                val restarted = env.restartOffline(restartOwner, allowCleanupOnRestart = false)
                assertRestartNeverOpensActive(tc.name, restarted)
                if (tc.expectRestartUnreadable) {
                    assertTrue(tc.name, restarted is StartupAccountLoadResult.SessionUnreadable)
                } else {
                    assertTrue(tc.name, restarted is StartupAccountLoadResult.UnverifiedWipe)
                    // Once storage recovers on a later restart, denied marker completes cleanup to Empty!
                    val recovered = env.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = true)
                    assertEquals(tc.name, StartupAccountLoadResult.Empty, recovered)
                    assertFalse(env.sessionFile.exists())
                }
            } finally {
                scope.cancel()
            }
        }
    }

    @Test
    fun tableDrivenOrdinaryWipeJournalFailuresKeepJournalAndSealUntilVerified() = runBlocking {
        data class WipeCase(
            val name: String,
            val failJournalWrite: Boolean = false,
            val failWipeMarker: Boolean = false,
            val failSessionDelete: Boolean = false,
            val failStoreWipe: Boolean = false,
            val failRemoveAfterWipe: Boolean = false,
            val expectRestartUnreadable: Boolean = false,
        )
        val cases = listOf(
            WipeCase("recordIntended fails -> fallback wipe marker drains on restart", failJournalWrite = true),
            WipeCase("recordIntended + wipe marker fail -> Keystore key deleted", failJournalWrite = true, failWipeMarker = true, expectRestartUnreadable = true),
            WipeCase("clearSessionIfMatches fails -> journal entry stays & blocks restart", failSessionDelete = true),
            WipeCase("wipeStoresVerified fails -> journal entry stays & blocks restart", failStoreWipe = true),
            WipeCase("removeEntry fails -> journal entry stays & blocks restart", failRemoveAfterWipe = true),
        )
        for ((idx, tc) in cases.withIndex()) {
            val caseDir = File(tempDir, "ord-wipe-$idx").apply { mkdirs() }
            val env = FaultablePersistence(caseDir)
            val acct = ordinaryAccount("sid-ord-wipe-$idx")
            assertTrue(env.sessionStore.saveChecked(acct))

            val owner = AccountSessionOwner()
            owner.publishSession(acct, AccessState.ACTIVE)
            val entry = WipeJournalEntry(
                sessionId = acct.sessionId,
                origin = acct.origin,
                userId = acct.userId,
                storageNamespace = acct.storageNamespace,
                hostedKeyring = false,
                stage = WipeStage.INTENDED,
                reason = "confirmed_revocation",
                createdAtMs = 1_000L,
            )

            env.failJournalWrite = tc.failJournalWrite
            env.failWipeMarker = tc.failWipeMarker
            env.failSessionDelete = tc.failSessionDelete
            env.failStoreWipe = tc.failStoreWipe

            val done = WipeJournalExecutor.executeJournaledWipe(
                owner = owner,
                journal = env.journal,
                entry = entry,
                teardownOutsideGate = {},
                clearSessionIfMatches = env::clearSessionIfMatches,
                wipeStoresVerified = { e ->
                    val ok = env.wipeStoresVerified(e.origin, e.userId, e.storageNamespace)
                    if (tc.failRemoveAfterWipe) env.failJournalWrite = true
                    ok
                },
                inspectStoredSession = env::inspectStored,
                markWipePersistPending = env::markWipe,
                clearWipePersistPending = env::clearWipe,
                destroySessionKey = env::destroySessionKey,
            )
            assertFalse("${tc.name}: wipe MUST report false on failure", done)
            assertEquals(tc.name, AccessState.STORAGE_ERROR, owner.snapshot.value.access)

            // Offline restart while failure persists -> NEVER reopens active!
            val restartWhileFailing = env.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = false)
            assertRestartNeverOpensActive(tc.name, restartWhileFailing)
            if (tc.expectRestartUnreadable) {
                assertTrue(tc.name, restartWhileFailing is StartupAccountLoadResult.SessionUnreadable)
            } else {
                // Once storage recovers on restart, pending cleanup finishes and is NOT forgotten!
                val recovered = env.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = true)
                assertEquals(tc.name, StartupAccountLoadResult.Empty, recovered)
                assertFalse(tc.name, env.sessionFile.exists())
                assertTrue(tc.name, env.wipedNamespaces.isNotEmpty())
            }
        }
    }

    // -------------------------------------------------------------------------
    // 2. Hosted KeyringLifecycle failure matrix (Pause, Sign-out, Revocation Wipe)
    // -------------------------------------------------------------------------

    @Test
    fun tableDrivenHostedFailuresSealAndNeverFinishPrematurely() = runTest {
        data class HostedCase(
            val name: String,
            val action: String, // "PAUSE", "SIGNOUT", "REVOKE"
            val queueFull: Boolean = false,
            val serverLogoutOk: Boolean = true,
            val failPersist: Boolean = false,
            val failMarker: Boolean = false,
            val failRecordWipe: Boolean = false,
            val failSessionDelete: Boolean = false,
            val failStoreWipe: Boolean = false,
            val failJournalRemove: Boolean = false,
            val expectRestartUnreadable: Boolean = false,
        )
        val cases = listOf(
            HostedCase("hosted pause: save fails -> fallback marker", action = "PAUSE", failPersist = true),
            HostedCase("hosted pause: save+marker fail -> Keystore key deleted", action = "PAUSE", failPersist = true, failMarker = true, expectRestartUnreadable = true),
            HostedCase("hosted sign-out: queue full + HTTP 503 logout returns false -> stays SIGNING_OUT", action = "SIGNOUT", queueFull = true, serverLogoutOk = false),
            HostedCase("hosted sign-out: recordWipeCommitted fails -> fallback marker, stays sealed", action = "SIGNOUT", failRecordWipe = true),
            HostedCase("hosted sign-out: recordWipeCommitted+marker fail, session save ok -> stays SIGNING_OUT on restart", action = "SIGNOUT", failRecordWipe = true, failMarker = true),
            HostedCase("hosted sign-out: recordWipeCommitted+marker+session save fail -> Keystore key deleted", action = "SIGNOUT", failRecordWipe = true, failMarker = true, failPersist = true, expectRestartUnreadable = true),
            HostedCase("hosted sign-out: clearSessionIfMatches fails -> stays SIGNING_OUT, journal stays", action = "SIGNOUT", failSessionDelete = true),
            HostedCase("hosted sign-out: wipeLocalStoresVerified fails -> stays sealed, journal stays", action = "SIGNOUT", failStoreWipe = true),
            HostedCase("hosted sign-out: removeWipeJournalEntry fails -> stays sealed, journal stays", action = "SIGNOUT", failJournalRemove = true),
            HostedCase("hosted revoke: recordWipeCommitted fails -> fallback marker, stays sealed", action = "REVOKE", failRecordWipe = true),
            HostedCase("hosted revoke: recordWipeCommitted+marker fail -> Keystore key deleted", action = "REVOKE", failRecordWipe = true, failMarker = true, expectRestartUnreadable = true),
            HostedCase("hosted revoke: clearSessionIfMatches fails -> stays sealed, journal stays", action = "REVOKE", failSessionDelete = true),
            HostedCase("hosted revoke: wipeLocalStoresVerified fails -> stays sealed, journal stays", action = "REVOKE", failStoreWipe = true),
            HostedCase("hosted revoke: removeWipeJournalEntry fails -> stays sealed, journal stays", action = "REVOKE", failJournalRemove = true),
        )

        for ((idx, tc) in cases.withIndex()) {
            val caseDir = File(tempDir, "hosted-$idx").apply { mkdirs() }
            val env = FaultablePersistence(caseDir)
            val sess = hostedSession("sid-host-$idx")
            assertTrue(env.sessionStore.saveChecked(sess.toStoredAccount()))

            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val server = FakeServer().apply {
                    profileResult = sess.profile
                    logoutResult = tc.serverLogoutOk
                    check = SessionCheck.REVOKED
                }
                val vault = FakeVault().apply { seed(Fx.scope, Fx.subkey) }
                val baseApp = FakeApp().apply { persisted = sess }
                val storageErrors = CopyOnWriteArrayList<String>()

                val port = object : HostedAppPort by baseApp {
                    override fun persistSessionChecked(session: HostedSession): Boolean =
                        env.saveSessionChecked(session.toStoredAccount())

                    override fun clearSessionIfMatches(sessionId: String): Boolean =
                        env.clearSessionIfMatches(sessionId)

                    override fun markPausePersistPending(sessionId: String): Boolean = env.markPause(sessionId)
                    override fun clearPausePersistPending(sessionId: String) = env.clearPause(sessionId)

                    override fun markSigningOutPersistPending(sessionId: String): Boolean = env.markSignOut(sessionId)
                    override fun clearSigningOutPersistPending(sessionId: String) = env.clearSignOut(sessionId)

                    override fun markWipePersistPending(session: HostedSession): Boolean =
                        env.markWipe(
                            WipeJournalEntry(
                                sessionId = session.sessionId,
                                origin = session.origin,
                                userId = session.profile.id,
                                storageNamespace = session.storageNamespace,
                                hostedKeyring = true,
                                stage = WipeStage.COMMITTED,
                                reason = "hosted_wipe",
                                createdAtMs = 1_000L,
                            ),
                        )

                    override fun clearWipePersistPending(sessionId: String): Boolean = env.clearWipe(sessionId)
                    override fun destroySessionKey(): Boolean = env.destroySessionKey()
                    override fun publishStorageError(session: HostedSession, reason: String) {
                        storageErrors += reason
                    }

                    override fun recordWipeCommitted(session: HostedSession): Boolean {
                        if (tc.failRecordWipe) return false
                        val entry = WipeJournalEntry(
                            sessionId = session.sessionId,
                            origin = session.origin,
                            userId = session.profile.id,
                            storageNamespace = session.storageNamespace,
                            hostedKeyring = true,
                            stage = WipeStage.INTENDED,
                            reason = "hosted_wipe",
                            createdAtMs = 1_000L,
                        )
                        return env.journal.recordIntended(entry) && env.journal.promoteToCommitted(session.sessionId)
                    }

                    override fun wipeLocalStoresVerified(session: HostedSession): Boolean =
                        env.wipeStoresVerified(session.origin, session.profile.id, session.storageNamespace)

                    override fun removeWipeJournalEntry(sessionId: String): Boolean =
                        if (tc.failJournalRemove) false else env.journal.removeEntry(sessionId)

                    override fun enqueueServerLogoutResult(
                        origin: String,
                        pin: String?,
                        token: String,
                    ): HostedAppPort.LogoutEnqueueResult =
                        if (tc.queueFull) HostedAppPort.LogoutEnqueueResult.QUEUE_FULL else HostedAppPort.LogoutEnqueueResult.QUEUED
                }

                val lc = KeyringLifecycle(
                    server = server,
                    vault = vault,
                    app = port,
                    restored = sess,
                    scope = scope,
                    actorDispatcher = dispatcher,
                    workDispatcher = dispatcher,
                    callbackHosts = setOf("chat.example.test"),
                    confirmationBackoffMs = listOf(60_000L),
                    jitterFactor = { 1.0 },
                )
                lc.unlock()
                advanceUntilIdle()
                assertTrue(tc.name, lc.state.value is KeyringUiState.Ready)

                // Inject the fault for this matrix row.
                env.failSessionSave = tc.failPersist
                env.failPauseMarker = tc.failMarker
                env.failSignOutMarker = tc.failMarker
                env.failWipeMarker = tc.failMarker
                env.failSessionDelete = tc.failSessionDelete
                env.failStoreWipe = tc.failStoreWipe
                env.failJournalRemove = tc.failJournalRemove

                val pauseRejection = AuthResponseClassifier.verifyHttpError(
                    401,
                    "application/json",
                    """{"code":"session_expired","error":"Session expired"}""",
                )!!
                val revokeRejection = AuthResponseClassifier.verifyHttpError(
                    401,
                    "application/json",
                    """{"code":"session_revoked","error":"revoked"}""",
                )!!

                when (tc.action) {
                    "PAUSE" -> {
                        lc.onRejection(
                            origin = sess.origin,
                            token = sess.token,
                            rejection = pauseRejection,
                            path = "/api/v1/rooms",
                        )
                        testScheduler.runCurrent()
                        assertTrue(tc.name, lc.state.value is KeyringUiState.Locked)
                    }
                    "SIGNOUT" -> {
                        lc.signOut()
                        testScheduler.runCurrent()
                        assertNotEquals("${tc.name}: MUST NOT transition to Idle on failure!", KeyringUiState.Idle, lc.state.value)
                        assertTrue(tc.name, lc.state.value is KeyringUiState.Locked)
                    }
                    "REVOKE" -> {
                        // Two distinct endpoints confirm revocation -> wipeRevoked().
                        lc.onRejection(
                            origin = sess.origin,
                            token = sess.token,
                            rejection = revokeRejection,
                            path = "/api/v1/rooms",
                        )
                        testScheduler.runCurrent()
                        lc.onRejection(
                            origin = sess.origin,
                            token = sess.token,
                            rejection = revokeRejection,
                            path = ConfirmEndpoint.SUITE_APPS.path,
                        )
                        testScheduler.runCurrent()
                        assertNotEquals("${tc.name}: MUST NOT transition to Idle on failure!", KeyringUiState.Idle, lc.state.value)
                        val locked = lc.state.value as KeyringUiState.Locked
                        assertEquals(tc.name, KeyringLifecycle.STORAGE_ERROR_CODE, locked.errorCode)
                        assertTrue(tc.name, storageErrors.isNotEmpty())
                    }
                }

                // Offline restart while failure persists -> NEVER reopens an ACTIVE session!
                val restarted = env.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = false)
                assertRestartNeverOpensActive(tc.name, restarted)
                if (tc.expectRestartUnreadable) {
                    assertTrue(tc.name, restarted is StartupAccountLoadResult.SessionUnreadable)
                }
                if (tc.action == "REVOKE" && !tc.expectRestartUnreadable) {
                    // Once storage recovers, offline restart finishes the pending journal/fallback wipe!
                    val recovered = env.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = true)
                    assertEquals(tc.name, StartupAccountLoadResult.Empty, recovered)
                    assertFalse(tc.name, env.sessionFile.exists())
                }
            } finally {
                scope.cancel()
            }
        }
    }

    // -------------------------------------------------------------------------
    // 3. Canonical account-store lock order guard (`cryptoLock -> cacheLock`)
    // -------------------------------------------------------------------------

    @Test
    fun accountStoreLocksEnforceCryptoBeforeCacheAndCatchInversionInDebug() {
        val locks = AccountStoreLocks(enforceDebugChecks = true)

        // Canonical order: cryptoLock -> cacheLock succeeds.
        val canonicalRan = locks.withCryptoThenCache {
            assertTrue(locks.cryptoLock.isHeldByCurrentThread)
            assertTrue(locks.cacheLock.isHeldByCurrentThread)
            true
        }
        assertTrue(canonicalRan)

        // Inverted order: acquiring cryptoLock while holding cacheLock throws immediately.
        locks.cacheLock.withLock {
            try {
                locks.assertCanAcquireCryptoLock()
                fail("Expected IllegalStateException on cacheLock -> cryptoLock inversion")
            } catch (e: IllegalStateException) {
                assertTrue(e.message.orEmpty().contains("Lock-order inversion"))
            }
        }

        // Concurrent readers/wipers on separate threads complete cleanly without deadlock.
        val done = AtomicBoolean(false)
        val t1 = Thread {
            repeat(50) {
                locks.withCryptoThenCache { Thread.yield() }
            }
        }
        val t2 = Thread {
            repeat(50) {
                locks.assertCanAcquireCryptoLock()
                locks.cryptoLock.withLock { Thread.yield() }
                locks.cacheLock.withLock { Thread.yield() }
            }
            done.set(true)
        }
        t1.start()
        t2.start()
        t1.join(5_000L)
        t2.join(5_000L)
        assertFalse("t1 must finish without deadlock", t1.isAlive)
        assertFalse("t2 must finish without deadlock", t2.isAlive)
        assertTrue(done.get())
    }

    // -------------------------------------------------------------------------
    // 4. PendingLogoutQueue 366-day retention ceiling (covers 365 d MaxSingleTenantSessionTTL)
    // -------------------------------------------------------------------------

    @Test
    fun pendingLogoutQueueRetainsEntriesBeyond90DaysUpToServer365DayHardCeiling() = runTest {
        val storage = object : PendingLogoutStorage {
            var entries: List<PendingLogoutEntry> = emptyList()
            override fun loadResult(): PendingLogoutLoadResult =
                if (entries.isEmpty()) PendingLogoutLoadResult.Empty else PendingLogoutLoadResult.Entries(entries)

            override fun saveAllChecked(entries: List<PendingLogoutEntry>): Boolean {
                this.entries = entries.toList()
                return true
            }
        }
        val queuedAt = 1_700_000_000_000L
        storage.entries = listOf(PendingLogoutEntry("https://chat.example.test", null, "tok-long-lived", queuedAt))

        var attempts = 0
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            // At 120 days (previously dropped at 90 d), self-hosted sessions up to 365 d may still be valid!
            val dayMs = 24L * 60 * 60 * 1000
            val queue = PendingLogoutQueue(
                storage = storage,
                sendLogout = {
                    attempts++
                    LogoutAttemptOutcome.CONFIRMED
                },
                scope = scope,
                dispatcher = dispatcher,
                clockMs = { queuedAt + 120L * dayMs },
                jitterFactor = { 1.0 },
            )
            queue.flush()
            advanceUntilIdle()
            assertEquals("120-day-old entry must still be sent to server", 1, attempts)
            assertTrue(storage.entries.isEmpty())
            assertTrue(
                "MAX_TOKEN_AGE_MS must exceed 365-day MaxSingleTenantSessionTTL",
                PendingLogoutQueue.MAX_TOKEN_AGE_MS > 365L * dayMs,
            )
        } finally {
            scope.cancel()
        }
    }
}

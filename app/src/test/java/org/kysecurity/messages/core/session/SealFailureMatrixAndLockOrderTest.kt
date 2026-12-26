package org.kysecurity.messages.core.session

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.kysecurity.messages.HostedSessionOwner
import org.kysecurity.messages.SignInController
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.AuthenticatedRejection
import org.kysecurity.messages.core.LogoutAttemptOutcome
import org.kysecurity.messages.core.PendingLogoutQueue
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.keyring.AppLinkPreflightResult
import org.kysecurity.messages.core.keyring.AuthResponseClassifier
import org.kysecurity.messages.core.keyring.BrowserSelection
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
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
import org.kysecurity.messages.core.keyring.lifecycle.SignInRequest
import org.kysecurity.messages.keyring.ServerMode
import org.kysecurity.messages.keyring.toHostedSession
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
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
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

    @Volatile
    private var suiteAppsStatus: Int = 503

    @Volatile
    private var suiteAppsBody: String = """{"code":"unavailable"}"""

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
                "/api/v1/suite/apps" -> respond(ex, suiteAppsStatus, suiteAppsBody)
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

        /** The device is locked, or the Keystore doesn't answer: nothing can be read, and nothing is known. */
        var keystoreAway = false

        /** The session that is open in the app, if any. */
        var openAccount: () -> StoredAccount? = { null }
        var failSessionSave = false

        /** Fails only once the session is sealed, as a full disk does. */
        var failSessionMove = false
        private var keyNumber = 0
        private val keyOf = HashMap<String, Int>()
        var failSessionDelete = false
        var failKeyDestroy = false
        var failPauseMarker = false
        var failClearPauseMarker = false
        var failSignOutMarker = false
        var failClearSignOutMarker = false
        var failDeniedMarker = false
        var failClearDeniedMarker = false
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
                if (!keystoreKeyPresent) {
                    keystoreKeyPresent = true
                    keyNumber++
                }
                keyOf[String(plain)] = keyNumber
                plain
            },
            openBytes = { sealed, _ ->
                if (keystoreAway) throw java.io.IOException("Keystore is away")
                if (!keystoreKeyPresent) throw KeystoreKeyMissingException("org.kysecurity.messages.session.v1")
                // Sealed with a key that was destroyed since: the present one doesn't fit.
                if (keyOf[String(sealed)] != keyNumber) throw javax.crypto.AEADBadTagException()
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
            isKeyGone = { !keystoreAway && !keystoreKeyPresent },
            moveFile = { from, to ->
                if (failSessionMove) throw java.io.IOException("disk full")
                AtomicFileOps.moveReplacing(from, to)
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
            if (failSessionDelete) false else sessionStore.clearIfOwnedBy(sessionId, openAccount()?.sessionId)

        fun destroySessionKey(): Boolean = sessionStore.destroySessionKey()

        fun markPause(sid: String): Boolean = if (failPauseMarker) false else { pauseMarkers += sid; true }
        fun clearPause(sid: String): Boolean = if (failClearPauseMarker) false else { pauseMarkers -= sid; true }

        fun markSignOut(sid: String): Boolean = if (failSignOutMarker) false else { signOutMarkers += sid; true }
        fun clearSignOut(sid: String): Boolean = if (failClearSignOutMarker) false else { signOutMarkers -= sid; true }

        fun markDenied(sid: String): Boolean = if (failDeniedMarker) false else { deniedMarkers += sid; true }
        fun clearDenied(sid: String): Boolean = if (failClearDeniedMarker) false else { deniedMarkers -= sid; true }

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
            is SessionLoadResult.Unreadable ->
                if (sessionStore.savedSessionKeyIsGone()) {
                    StoredSessionCheck.KeyGone(openAccount()?.let(::present))
                } else {
                    StoredSessionCheck.Unreadable
                }
            is SessionLoadResult.Loaded -> present(p.account)
        }

        private fun present(account: StoredAccount) =
            StoredSessionCheck.Present(sessionId = account.sessionId, namespaceKey = AccountNamespaceKey.of(account))

        /** Simulates a fresh cold start completely offline through [StartupSessionLoader]. */
        fun restartOffline(
            owner: AccountSessionOwner = AccountSessionOwner(),
            allowCleanupOnRestart: Boolean = false,
        ): StartupAccountLoadResult {
            val prevDeleteFail = failSessionDelete
            val prevStoreFail = failStoreWipe
            val prevRemoveFail = failJournalRemove
            val prevWriteFail = failJournalWrite
            val prevClearPause = failClearPauseMarker
            val prevClearSignOut = failClearSignOutMarker
            val prevClearDenied = failClearDeniedMarker
            if (allowCleanupOnRestart) {
                failSessionDelete = false
                failStoreWipe = false
                failJournalRemove = false
                failJournalWrite = false
                failClearPauseMarker = false
                failClearSignOutMarker = false
                failClearDeniedMarker = false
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
                    clearPausePersistPending = ::clearPause,
                    clearSigningOutPersistPending = ::clearSignOut,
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
                failClearPauseMarker = prevClearPause
                failClearSignOutMarker = prevClearSignOut
                failClearDeniedMarker = prevClearDenied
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
        verified = Fx.at(Fx.START_MS),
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
                    discardSessionWithoutKey = env.sessionStore::clearChecked,
                    wipeJournal = env.journal,
                    markWipePersistPending = env::markWipe,
                    wipeOrdinaryLocalStoresVerified = { env.wipeStoresVerified(it.origin, it.userId, it.storageNamespace) },
                    wipeJournalEntryStoresVerified = { env.wipeStoresVerified(it.origin, it.userId, it.storageNamespace) },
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

                // An ordinary sign-out keeps the messages and keys on the phone, whatever could be saved.
                env.failSessionSave = false
                env.failSessionDelete = false
                testScheduler.advanceTimeBy(60_001)
                testScheduler.runCurrent()
                env.restartOffline(allowCleanupOnRestart = true)
                assertTrue(tc.name, env.wipedNamespaces.isEmpty())
                assertTrue(tc.name, owner.unrecordedWipes().isEmpty())
                assertTrue(tc.name, env.wipeMarkers.isEmpty() && env.journal.committedEntries().isEmpty())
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
            val expectWipedAtOnce: Boolean = false,
        )
        val cases = listOf(
            WipeCase("recordIntended fails -> fallback wipe marker drains on restart", failJournalWrite = true),
            WipeCase("recordIntended + wipe marker fail -> Keystore key and stores deleted at once", failJournalWrite = true, failWipeMarker = true, expectWipedAtOnce = true),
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
                discardSessionWithoutKey = env.sessionStore::clearChecked,
            )
            assertFalse("${tc.name}: wipe MUST report false on failure", done)
            // Only this account's stores.
            if (tc.expectWipedAtOnce) assertEquals(tc.name, listOf("${acct.origin}|${acct.userId}|"), env.wipedNamespaces.toList())
            assertEquals(tc.name, AccessState.STORAGE_ERROR, owner.snapshot.value.access)

            // Offline restart while failure persists -> NEVER reopens active!
            val restartWhileFailing = env.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = false)
            assertRestartNeverOpensActive(tc.name, restartWhileFailing)
            // Once storage recovers on restart, pending cleanup finishes and is NOT forgotten!
            val recovered = env.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = true)
            assertEquals(tc.name, StartupAccountLoadResult.Empty, recovered)
            assertFalse(tc.name, env.sessionFile.exists())
            assertTrue(tc.name, env.wipedNamespaces.isNotEmpty())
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
            val failKeyDestroy: Boolean = false,
            /** Nothing could be recorded, but the deletion itself worked. */
            val expectDone: Boolean = false,
            /** Nothing could be recorded and the deletion failed too. */
            val expectKept: Boolean = false,
        )
        val cases = listOf(
            HostedCase("hosted pause: save fails -> fallback marker", action = "PAUSE", failPersist = true),
            HostedCase("hosted pause: save+marker fail -> Keystore key deleted", action = "PAUSE", failPersist = true, failMarker = true, expectRestartUnreadable = true),
            HostedCase("hosted sign-out: queue full + HTTP 503 logout returns false -> stays SIGNING_OUT", action = "SIGNOUT", queueFull = true, serverLogoutOk = false),
            HostedCase("hosted sign-out: recordWipeCommitted fails -> fallback marker, stays sealed", action = "SIGNOUT", failRecordWipe = true),
            HostedCase("hosted sign-out: nothing recorded, session save ok -> deleted at once", action = "SIGNOUT", failRecordWipe = true, failMarker = true, expectDone = true),
            HostedCase("hosted sign-out: nothing recorded or saved -> deleted at once", action = "SIGNOUT", failRecordWipe = true, failMarker = true, failPersist = true, expectDone = true),
            HostedCase("hosted sign-out: nothing recorded, key stays -> stays SIGNING_OUT", action = "SIGNOUT", failRecordWipe = true, failMarker = true, failKeyDestroy = true, expectKept = true),
            HostedCase("hosted sign-out: nothing recorded, stores stay -> stays SIGNING_OUT", action = "SIGNOUT", failRecordWipe = true, failMarker = true, failStoreWipe = true, expectKept = true),
            HostedCase("hosted sign-out: clearSessionIfMatches fails -> stays SIGNING_OUT, journal stays", action = "SIGNOUT", failSessionDelete = true),
            HostedCase("hosted sign-out: wipeLocalStoresVerified fails -> stays sealed, journal stays", action = "SIGNOUT", failStoreWipe = true),
            HostedCase("hosted sign-out: removeWipeJournalEntry fails -> stays sealed, journal stays", action = "SIGNOUT", failJournalRemove = true),
            HostedCase("hosted revoke: recordWipeCommitted fails -> fallback marker, stays sealed", action = "REVOKE", failRecordWipe = true),
            HostedCase("hosted revoke: nothing recorded -> deleted at once", action = "REVOKE", failRecordWipe = true, failMarker = true, expectDone = true),
            HostedCase("hosted revoke: nothing recorded, stores stay -> kept", action = "REVOKE", failRecordWipe = true, failMarker = true, failStoreWipe = true, expectKept = true),
            HostedCase("hosted revoke: nothing recorded, session file stays -> kept", action = "REVOKE", failRecordWipe = true, failMarker = true, failSessionDelete = true, expectRestartUnreadable = true, expectKept = true),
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
                val kept = CopyOnWriteArrayList<String>()

                val port = object : HostedAppPort by baseApp {
                    override fun keepUnrecordedWipe(session: HostedSession, accessEnded: Boolean) {
                        kept += session.sessionId
                    }

                    override fun clearSessionChecked(): Boolean =
                        !env.failSessionDelete && env.sessionStore.clearChecked()

                    override fun persistSessionChecked(session: HostedSession): Boolean =
                        env.saveSessionChecked(session.toStoredAccount())

                    override fun clearSessionIfMatches(sessionId: String): Boolean =
                        env.clearSessionIfMatches(sessionId)

                    override fun markPausePersistPending(sessionId: String): Boolean = env.markPause(sessionId)
                    override fun clearPausePersistPending(sessionId: String): Boolean = env.clearPause(sessionId)

                    override fun markSigningOutPersistPending(sessionId: String): Boolean = env.markSignOut(sessionId)
                    override fun clearSigningOutPersistPending(sessionId: String): Boolean = env.clearSignOut(sessionId)

                    override fun markWipePersistPending(session: HostedSession, accessEnded: Boolean): Boolean =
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

                    override fun recordWipeCommitted(session: HostedSession, accessEnded: Boolean): Boolean {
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
                    clock = { Fx.at(Fx.START_MS) },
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
                env.failKeyDestroy = tc.failKeyDestroy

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
                        if (!tc.expectDone) {
                            assertNotEquals("${tc.name}: MUST NOT transition to Idle on failure!", KeyringUiState.Idle, lc.state.value)
                            assertTrue(tc.name, lc.state.value is KeyringUiState.Locked)
                        }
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
                assertEquals(tc.name, if (tc.expectKept) listOf(sess.sessionId) else emptyList<String>(), kept.toList())
                if (tc.expectDone) {
                    if (tc.action == "SIGNOUT") assertEquals(tc.name, KeyringUiState.Idle, lc.state.value)
                    assertEquals(tc.name, listOf("${sess.origin}|u-1|${sess.storageNamespace}"), env.wipedNamespaces.toList())
                    assertFalse(tc.name, env.sessionFile.exists())
                    assertNull(tc.name, vault.active)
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
        val firstDone = AtomicBoolean(false)
        val done = AtomicBoolean(false)
        val t1 = Thread {
            repeat(50) {
                locks.withCryptoThenCache { Thread.yield() }
            }
            firstDone.set(true)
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
        assertTrue(firstDone.get())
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

    // -------------------------------------------------------------------------
    // 5. Leftover fallback marker recovery across restart (wipe, sign-out, pause)
    // -------------------------------------------------------------------------

    @Test
    fun leftoverFallbackMarkerClearedOnRestartAndAllowsNewSignInForWipeSignOutAndPause() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            // A. Wipe: clearing wipe_pending marker fails once -> wipe stays incomplete, marker remains;
            // restart finishes wipe, clears marker, and a new sign-in for the same namespace succeeds!
            val wipeDir = File(tempDir, "leftover-wipe").apply { mkdirs() }
            val wipeEnv = FaultablePersistence(wipeDir)
            val wipeAcct = ordinaryAccount("sid-leftover-wipe")
            assertTrue(wipeEnv.sessionStore.saveChecked(wipeAcct))
            val wipeEntry = WipeJournalEntry(
                sessionId = wipeAcct.sessionId,
                origin = wipeAcct.origin,
                userId = wipeAcct.userId,
                storageNamespace = wipeAcct.storageNamespace,
                hostedKeyring = false,
                stage = WipeStage.INTENDED,
                reason = "confirmed_revocation",
                createdAtMs = 1_000L,
            )
            assertTrue(wipeEnv.markWipe(wipeEntry.copy(stage = WipeStage.COMMITTED)))
            val wipeOwner = AccountSessionOwner()
            wipeOwner.publishSession(wipeAcct, AccessState.ACTIVE)
            wipeEnv.failJournalRemove = true // clearWipePersistPending fails once!
            val firstWipeOk = WipeJournalExecutor.executeJournaledWipe(
                owner = wipeOwner,
                journal = wipeEnv.journal,
                entry = wipeEntry,
                teardownOutsideGate = {},
                clearSessionIfMatches = wipeEnv::clearSessionIfMatches,
                wipeStoresVerified = { e -> wipeEnv.wipeStoresVerified(e.origin, e.userId, e.storageNamespace) },
                inspectStoredSession = wipeEnv::inspectStored,
                markWipePersistPending = wipeEnv::markWipe,
                clearWipePersistPending = wipeEnv::clearWipe,
                destroySessionKey = wipeEnv::destroySessionKey,
            )
            assertFalse("leftover wipe marker keeps wipe incomplete", firstWipeOk)
            assertTrue("wipe marker remains until cleared", wipeAcct.sessionId in wipeEnv.wipeMarkers)

            // Restart with storage healthy -> drains wipe, clears marker, and namespace is clean for new sign-in!
            val afterWipeRestart = wipeEnv.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = true)
            assertEquals(StartupAccountLoadResult.Empty, afterWipeRestart)
            assertTrue("leftover wipe marker cleared on restart", wipeEnv.wipeMarkers.isEmpty())
            assertTrue(
                WipeJournalExecutor.ensureNamespaceCleanBeforeSignIn(
                    journal = wipeEnv.journal,
                    key = AccountNamespaceKey.of(wipeAcct),
                    wipeStoresVerified = { true },
                    inspectStoredSession = wipeEnv::inspectStored,
                    clearSessionIfMatches = wipeEnv::clearSessionIfMatches,
                    loadFallbackPendingWipes = { wipeEnv.wipeMarkers.values.toList() },
                    clearFallbackPendingWipe = wipeEnv::clearWipe,
                ),
            )
            val newSignInAfterWipe = wipeAcct.copy(sessionId = "sid-new-after-wipe", sessionToken = "tok-new")
            assertTrue(wipeEnv.sessionStore.saveChecked(newSignInAfterWipe))
            val restoredNew = wipeEnv.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = true)
            assertTrue(restoredNew is StartupAccountLoadResult.Restored)
            assertEquals(SavedSessionState.ACTIVE, (restoredNew as StartupAccountLoadResult.Restored).account.sessionState)

            // B. Sign-out: clearing signing_out_pending marker fails once when SIGNING_OUT persists ->
            // stays signingOutPersistPending; restart clears redundant marker, finishes sign-out, and allows new sign-in!
            val soDir = File(tempDir, "leftover-signout").apply { mkdirs() }
            val soEnv = FaultablePersistence(soDir)
            val soAcct = ordinaryAccount("sid-leftover-so")
            assertTrue(soEnv.sessionStore.saveChecked(soAcct))
            assertTrue(soEnv.markSignOut(soAcct.sessionId))
            soEnv.failClearSignOutMarker = true
            val apiSo = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val soOwner = AccountSessionOwner()
            val soController = SignInController(
                authApi = apiSo,
                loadSession = { soAcct },
                saveSession = { if (!soEnv.saveSessionChecked(it)) throw java.io.IOException("disk full") },
                saveSessionChecked = soEnv::saveSessionChecked,
                clearSession = { soEnv.sessionStore.clear() },
                clearSessionIfMatches = soEnv::clearSessionIfMatches,
                enqueueServerLogout = { _, _, _ -> true },
                markSigningOutPersistPending = soEnv::markSignOut,
                clearSigningOutPersistPending = soEnv::clearSignOut,
                markPausePersistPending = soEnv::markPause,
                clearPausePersistPending = soEnv::clearPause,
                destroySessionKey = soEnv::destroySessionKey,
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = soOwner,
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            soController.signOut()
            assertEquals("stays SIGNING_OUT while marker clear fails", AccessState.SIGNING_OUT, soOwner.snapshot.value.access)
            assertTrue(soAcct.sessionId in soEnv.signOutMarkers)

            // Restart with storage healthy -> redundant marker clears, sign-out completes cleanly!
            soEnv.failClearSignOutMarker = false
            val soRestarted = soEnv.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = true)
            assertTrue(soRestarted is StartupAccountLoadResult.Empty || soRestarted is StartupAccountLoadResult.Restored)
            if (soRestarted is StartupAccountLoadResult.Restored) {
                assertEquals(SavedSessionState.SIGNING_OUT, soRestarted.account.sessionState)
                assertFalse("redundant sign-out marker cleared on startup", soAcct.sessionId in soEnv.signOutMarkers)
                val recoveredOwner = AccountSessionOwner()
                SignInController(
                    authApi = apiSo,
                    loadSession = { soRestarted.account },
                    saveSession = { soEnv.saveSessionChecked(it) },
                    saveSessionChecked = soEnv::saveSessionChecked,
                    clearSession = { soEnv.sessionStore.clear() },
                    clearSessionIfMatches = soEnv::clearSessionIfMatches,
                    enqueueServerLogout = { _, _, _ -> true },
                    clearSigningOutPersistPending = soEnv::clearSignOut,
                    clearPausePersistPending = soEnv::clearPause,
                    advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                    ioDispatcher = dispatcher,
                    scope = scope,
                    sessionOwner = recoveredOwner,
                )
                advanceUntilIdle()
                assertEquals(AccessState.NONE, recoveredOwner.snapshot.value.access)
            }
            val newAfterSo = soAcct.copy(sessionId = "sid-new-after-so", sessionToken = "tok-new-so")
            assertTrue(soEnv.sessionStore.saveChecked(newAfterSo))
            val reopenedAfterSo = soEnv.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = true) as StartupAccountLoadResult.Restored
            assertEquals(SavedSessionState.ACTIVE, reopenedAfterSo.account.sessionState)

            // C. Pause: clearing pause_pending marker fails once when PAUSED persists ->
            // stays pausePersistPending; restart clears redundant marker and resume works cleanly!
            val pauseDir = File(tempDir, "leftover-pause").apply { mkdirs() }
            val pauseEnv = FaultablePersistence(pauseDir)
            val pauseAcct = ordinaryAccount("sid-leftover-pause")
            assertTrue(pauseEnv.sessionStore.saveChecked(pauseAcct))
            assertTrue(pauseEnv.markPause(pauseAcct.sessionId))
            pauseEnv.failClearPauseMarker = true
            roomsStatus = 401
            roomsBody = """{"code":"session_expired","error":"Session expired"}"""
            val apiPause = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
            val pauseOwner = AccountSessionOwner()
            SignInController(
                authApi = apiPause,
                loadSession = { pauseAcct },
                saveSession = { pauseEnv.saveSessionChecked(it) },
                saveSessionChecked = pauseEnv::saveSessionChecked,
                clearSession = { pauseEnv.sessionStore.clear() },
                clearSessionIfMatches = pauseEnv::clearSessionIfMatches,
                markPausePersistPending = pauseEnv::markPause,
                clearPausePersistPending = pauseEnv::clearPause,
                destroySessionKey = pauseEnv::destroySessionKey,
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = pauseOwner,
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            assertEquals(401, apiPause.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", pauseAcct.sessionToken).first)
            assertEquals(AccessState.PAUSED, pauseOwner.snapshot.value.access)
            assertTrue("pausePersistPending stays armed when marker clear fails", pauseOwner.snapshot.value.pausePersistPending)
            assertTrue(pauseAcct.sessionId in pauseEnv.pauseMarkers)

            // Restart with storage healthy -> restores PAUSED AND clears the redundant pause marker!
            pauseEnv.failClearPauseMarker = false
            val pauseRestarted = pauseEnv.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = true) as StartupAccountLoadResult.Restored
            assertEquals(SavedSessionState.PAUSED, pauseRestarted.account.sessionState)
            assertFalse("redundant pause marker cleared on restart", pauseAcct.sessionId in pauseEnv.pauseMarkers)
            // Valid /api/auth/me now resumes cleanly to ACTIVE without staying locked out!
            meStatus = 200
            val resumeOwner = AccountSessionOwner()
            SignInController(
                authApi = apiPause,
                loadSession = { pauseRestarted.account },
                saveSession = { pauseEnv.saveSessionChecked(it) },
                saveSessionChecked = pauseEnv::saveSessionChecked,
                clearSession = { pauseEnv.sessionStore.clear() },
                clearSessionIfMatches = pauseEnv::clearSessionIfMatches,
                clearPausePersistPending = pauseEnv::clearPause,
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = scope,
                sessionOwner = resumeOwner,
            )
            advanceUntilIdle()
            assertEquals(AccessState.ACTIVE, resumeOwner.snapshot.value.access)
            val reopenedActive = pauseEnv.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = true) as StartupAccountLoadResult.Restored
            assertEquals(SavedSessionState.ACTIVE, reopenedActive.account.sessionState)
        } finally {
            scope.cancel()
        }
    }

    // -------------------------------------------------------------------------
    // 6. Crash-before-action durability tests (INTENDED confirmed wipe,
    //    failed legacy migration save, hosted sign-out crash after queue accept)
    // -------------------------------------------------------------------------

    @Test
    fun crashAtConfirmedIntendedWipeResolvesOnRestartWhileUnconfirmedIntendedDoesNotWipe() {
        val dir = File(tempDir, "intended-crash").apply { mkdirs() }
        val env = FaultablePersistence(dir)
        val acct = ordinaryAccount("sid-intended-confirmed")
        assertTrue(env.sessionStore.saveChecked(acct))

        // 1. Plain unconfirmed INTENDED entry -> dropped cleanly on startup without deleting stores or session!
        assertTrue(
            env.journal.recordIntended(
                WipeJournalEntry(
                    sessionId = acct.sessionId,
                    origin = acct.origin,
                    userId = acct.userId,
                    storageNamespace = acct.storageNamespace,
                    hostedKeyring = false,
                    stage = WipeStage.INTENDED,
                    reason = "unconfirmed_draft",
                    createdAtMs = 1_000L,
                    confirmed = false,
                ),
            ),
        )
        val unconfirmedRestart = env.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = true)
        assertTrue("unconfirmed INTENDED must not delete session", unconfirmedRestart is StartupAccountLoadResult.Restored)
        assertTrue("unconfirmed INTENDED must not wipe stores", env.wipedNamespaces.isEmpty())
        assertTrue(env.sessionFile.exists())

        // 2. Confirmed INTENDED entry (process death BEFORE promoteToCommitted / teardown):
        // offline restart MUST resolve the wipe, delete session + stores, and NEVER restore!
        assertTrue(
            env.journal.recordIntended(
                WipeJournalEntry(
                    sessionId = acct.sessionId,
                    origin = acct.origin,
                    userId = acct.userId,
                    storageNamespace = acct.storageNamespace,
                    hostedKeyring = false,
                    stage = WipeStage.INTENDED,
                    reason = "confirmed_revocation",
                    createdAtMs = 2_000L,
                    confirmed = true,
                ),
            ),
        )
        val confirmedRestart = env.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = true)
        assertEquals("confirmed INTENDED resolved to Empty on restart", StartupAccountLoadResult.Empty, confirmedRestart)
        assertFalse("revoked session file deleted", env.sessionFile.exists())
        assertTrue("revoked account stores wiped", env.wipedNamespaces.isNotEmpty())
        assertTrue("journal drained cleanly", env.journal.committedEntries().isEmpty())
    }

    @Test
    fun failedLegacyMigrationSaveSealsStartupAndNeverDropsWipeJournalAsStale() {
        val dir = File(tempDir, "legacy-migration-fail").apply { mkdirs() }
        val sessionFile = File(dir, SessionStore.FILENAME)
        val journalFile = File(dir, WipeJournal.FILENAME)
        // Legacy pre-update session file with NO sessionId on disk.
        sessionFile.writeText(
            """{"origin":"$origin","authMode":"SESSION","userId":"u-1","username":"alice","displayName":"Alice","role":"user","sessionToken":"tok-legacy","hostedKeyring":false}""",
        )
        var failMigrationWrite = true
        val store = SessionStore(
            file = sessionFile,
            sealBytes = { p, _ ->
                if (failMigrationWrite) throw java.io.IOException("disk full") else p
            },
            openBytes = { s, _ -> s },
            mintSessionId = { "sid-migrated-1" },
        )
        val journal = WipeJournal(journalFile)
        val owner = AccountSessionOwner()
        val inspect: () -> StoredSessionCheck = {
            when (val peeked = store.peekResult()) {
                SessionLoadResult.Empty -> StoredSessionCheck.Absent
                is SessionLoadResult.Unreadable -> StoredSessionCheck.Unreadable
                is SessionLoadResult.Loaded -> StoredSessionCheck.Present(peeked.account.sessionId, AccountNamespaceKey.of(peeked.account))
            }
        }

        // 1. Migration write fails -> startup stays sealed in STORAGE_ERROR (MigrationSaveFailed), NEVER publishes!
        val firstLoad = StartupSessionLoader.loadAfterJournalDrain(
            sessionOwner = owner,
            wipeJournal = journal,
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            wipeStoresVerified = { true },
            inspectStoredSession = inspect,
            loadSessionResult = { store.loadResult() },
            restorableForBuild = { it },
            isPausePersistPending = { false },
            isSigningOutPersistPending = { false },
        )
        assertTrue("failed migration save MUST return MigrationSaveFailed", firstLoad is StartupAccountLoadResult.MigrationSaveFailed)
        assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)

        // 2. Even if a confirmed wipe entry exists in WipeJournal while the blank-ID legacy file is on disk,
        // blank saved sessionId is NEVER treated as a newer replacement session (wipe entry is NOT dropped)!
        assertTrue(
            journal.recordIntended(
                WipeJournalEntry(
                    sessionId = "sid-migrated-1",
                    origin = origin,
                    userId = "u-1",
                    storageNamespace = "",
                    hostedKeyring = false,
                    stage = WipeStage.COMMITTED,
                    reason = "confirmed_revocation",
                    createdAtMs = 1_000L,
                    confirmed = true,
                ),
            ),
        )
        assertTrue(journal.promoteToCommitted("sid-migrated-1"))
        val wipeCalls = java.util.concurrent.atomic.AtomicInteger(0)
        val restartWithBlankId = StartupSessionLoader.loadAfterJournalDrain(
            sessionOwner = AccountSessionOwner(),
            wipeJournal = journal,
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            wipeStoresVerified = { wipeCalls.incrementAndGet(); true },
            inspectStoredSession = inspect,
            loadSessionResult = { store.loadResult() },
            restorableForBuild = { it },
            isPausePersistPending = { false },
            isSigningOutPersistPending = { false },
        )
        assertTrue("session stays sealed with UnverifiedWipe", restartWithBlankId is StartupAccountLoadResult.UnverifiedWipe)
        assertEquals("wipe journal entry MUST NOT be dropped as stale", 1, journal.committedEntries().size)
        assertEquals("no stores deleted while legacy session ID is unresolved", 0, wipeCalls.get())

        // 3. Once disk space returns and migration save succeeds -> sessionId matches, wipe completes & verifies!
        failMigrationWrite = false
        val migrated = store.loadResult() as SessionLoadResult.Loaded
        assertTrue(migrated.persisted)
        assertEquals("sid-migrated-1", migrated.account.sessionId)
        val finalRestart = StartupSessionLoader.loadAfterJournalDrain(
            sessionOwner = AccountSessionOwner(),
            wipeJournal = journal,
            clearSessionIfMatches = { store.clearIfSessionMatches(it) },
            wipeStoresVerified = { wipeCalls.incrementAndGet(); true },
            inspectStoredSession = inspect,
            loadSessionResult = { store.loadResult() },
            restorableForBuild = { it },
            isPausePersistPending = { false },
            isSigningOutPersistPending = { false },
        )
        assertEquals(StartupAccountLoadResult.Empty, finalRestart)
        assertEquals(1, wipeCalls.get())
        assertTrue(journal.committedEntries().isEmpty())
    }

    @Test
    fun hostedSignOutSealsSigningOutBeforeQueueingLogoutSoCrashAfterQueueAcceptNeverReopensActive() = runTest {
        val dir = File(tempDir, "hosted-so-crash-after-queue").apply { mkdirs() }
        val env = FaultablePersistence(dir)
        val sess = hostedSession("sid-host-crash-queue")
        assertTrue(env.sessionStore.saveChecked(sess.toStoredAccount()))

        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val server = FakeServer().apply { profileResult = sess.profile }
            val vault = FakeVault().apply { seed(Fx.scope, Fx.subkey) }
            val baseApp = FakeApp().apply { persisted = sess }
            var stateOnDiskAtEnqueue: SavedSessionState? = null
            val crashAfterQueue = RuntimeException("simulated process death immediately after queue accept")

            val port = object : HostedAppPort by baseApp {
                override fun persistSessionChecked(session: HostedSession): Boolean =
                    env.saveSessionChecked(session.toStoredAccount())

                override fun markSigningOutPersistPending(sessionId: String): Boolean = env.markSignOut(sessionId)
                override fun clearSigningOutPersistPending(sessionId: String): Boolean = env.clearSignOut(sessionId)
                override fun destroySessionKey(): Boolean = env.destroySessionKey()

                override fun enqueueServerLogoutResult(
                    origin: String,
                    pin: String?,
                    token: String,
                ): HostedAppPort.LogoutEnqueueResult {
                    // Inspect disk AT THE EXACT MOMENT the logout queue accepts!
                    stateOnDiskAtEnqueue = (env.sessionStore.peekResult() as? SessionLoadResult.Loaded)?.account?.sessionState
                    // Simulate immediate process death before completeLocalSignOutWipe can run.
                    throw crashAfterQueue
                }
            }

            val lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = vault,
                app = port,
                restored = sess,
                scope = scope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf("chat.example.test"),
            )
            lc.unlock()
            advanceUntilIdle()
            assertTrue(lc.state.value is KeyringUiState.Ready)

            lc.signOut()
            runCatching { testScheduler.runCurrent() }

            assertEquals(
                "SIGNING_OUT MUST already be durably saved BEFORE logout is queued",
                SavedSessionState.SIGNING_OUT,
                stateOnDiskAtEnqueue,
            )

            // Offline restart after the crash right after queueing -> restores SIGNING_OUT, NEVER ACTIVE!
            val restarted = env.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = false)
            assertRestartNeverOpensActive("hosted sign-out crash after queue accept", restarted)
            assertTrue(restarted is StartupAccountLoadResult.Restored)
            assertEquals(SavedSessionState.SIGNING_OUT, (restarted as StartupAccountLoadResult.Restored).account.sessionState)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun hostedSignOutStopsBeforeQueueingOrSendingLogoutWhenAllDurableSealsFailAndRetriesOnceSealSucceeds() = runTest {
        val sess = hostedSession("sid-host-seal-fail")
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        try {
            val server = FakeServer().apply { profileResult = sess.profile }
            val vault = FakeVault().apply { seed(Fx.scope, Fx.subkey) }
            val baseApp = FakeApp().apply { persisted = sess }
            var allowSeal = false
            val enqueueCalls = AtomicInteger(0)
            val storageErrors = AtomicInteger(0)

            val port = object : HostedAppPort by baseApp {
                override fun persistSessionChecked(session: HostedSession): Boolean {
                    if (!allowSeal) return false
                    baseApp.persisted = session
                    return true
                }

                override fun markSigningOutPersistPending(sessionId: String): Boolean = allowSeal
                override fun destroySessionKey(): Boolean = allowSeal
                override fun publishStorageError(session: HostedSession, reason: String) {
                    storageErrors.incrementAndGet()
                }

                override fun enqueueServerLogoutResult(
                    origin: String,
                    pin: String?,
                    token: String,
                ): HostedAppPort.LogoutEnqueueResult {
                    enqueueCalls.incrementAndGet()
                    return HostedAppPort.LogoutEnqueueResult.QUEUED
                }
            }

            val lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = vault,
                app = port,
                restored = sess,
                scope = scope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf("chat.example.test"),
            )
            lc.unlock()
            advanceUntilIdle()
            assertTrue(lc.state.value is KeyringUiState.Ready)

            // All three seal methods fail: must stay locked in SIGNING_OUT and NOT queue or send logout.
            lc.signOut()
            testScheduler.runCurrent() // not advanceUntilIdle: it goes on trying
            assertTrue(lc.state.value is KeyringUiState.Locked)
            assertEquals(KeyringLifecycle.SIGNING_OUT_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
            assertEquals("storage error must be published when all seals fail", 1, storageErrors.get())
            assertEquals("must NOT enqueue server logout when all durable seals fail", 0, enqueueCalls.get())
            assertEquals("must NOT send direct server logout when all durable seals fail", 0, server.logouts.size)

            // Once a durable seal succeeds, retrying sign-out queues logout and completes the wipe.
            allowSeal = true
            lc.unlock()
            advanceUntilIdle()
            assertEquals(1, enqueueCalls.get())
            assertEquals(KeyringUiState.Idle, lc.state.value)
            assertNull(baseApp.persisted)
            assertFalse(vault.hasCachedSubkey())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun staleHostedAdoptionIsRejectedAfterSignOutAndAfterDirectLifecycleGuard() = runBlocking {
        val dir = File(tempDir, "stale-adoption").apply { mkdirs() }
        val env = FaultablePersistence(dir)
        val owner = AccountSessionOwner()
        val ordinaryAcct = ordinaryAccount("sid-ordinary-adopt")
        assertTrue(env.sessionStore.saveChecked(ordinaryAcct))

        val scope = CoroutineScope(Dispatchers.Default + SupervisorJob())
        try {
            val modeCheckStarted = CountDownLatch(1)
            val releaseModeCheck = CountDownLatch(1)
            val server = FakeServer()
            val vault = FakeVault()
            val hostedApp = FakeApp()
            val lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = vault,
                app = hostedApp,
                restored = null,
                scope = scope,
                actorDispatcher = Dispatchers.Default.limitedParallelism(1),
                workDispatcher = Dispatchers.IO,
                callbackHosts = setOf("chat.example.test"),
            )
            val hostedOwner = object : HostedSessionOwner {
                override fun onRejection(rejection: AuthenticatedRejection) = Unit
                override fun signOut() = lc.signOut()
                override fun adopt(account: StoredAccount) = adopt(account, { true }, {})
                override fun adopt(account: StoredAccount, canCommit: () -> Boolean, onRefused: (reason: String?) -> Unit) {
                    if (!canCommit()) return onRefused(null)
                    lc.adoptSession(account.toHostedSession(), onRefused, canCommit)
                }
            }
            val controller = SignInController(
                authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                loadSession = { (env.sessionStore.loadResult() as? SessionLoadResult.Loaded)?.account },
                saveSession = { acct -> assertTrue(env.sessionStore.saveChecked(acct)) },
                clearSession = { env.sessionStore.clear() },
                enqueueServerLogout = { _, _, _ -> true },
                hosted = hostedOwner,
                advertisesKeyring = { _, _ ->
                    modeCheckStarted.countDown()
                    assertTrue(releaseModeCheck.await(5, TimeUnit.SECONDS))
                    ServerMode.KEYRING
                },
                sessionOwner = owner,
                saveSessionChecked = { acct -> env.sessionStore.saveChecked(acct) },
                clearSessionIfMatches = { sid -> env.sessionStore.clearIfSessionMatches(sid) },
                scope = scope,
                ioDispatcher = Dispatchers.IO,
            )

            // Wait until the startup mode check is in flight.
            assertTrue("mode check must start", modeCheckStarted.await(5, TimeUnit.SECONDS))

            // Sign out and clear the ordinary session while the mode check is still in flight.
            controller.signOut()
            val deadline = System.currentTimeMillis() + 5_000L
            while (owner.snapshot.value.access != AccessState.NONE && System.currentTimeMillis() < deadline) {
                Thread.sleep(10L)
            }
            assertNull("saved session must be absent after sign-out", (env.sessionStore.peekResult() as? SessionLoadResult.Loaded))
            assertNull("live account must be null after sign-out", controller.account.value)
            assertEquals(AccessState.NONE, owner.snapshot.value.access)

            // Release the stale mode check returning KEYRING: adoption MUST be rejected.
            releaseModeCheck.countDown()
            controller.awaitChecks()
            // Barrier event through KeyringLifecycle's serial actor so any queued Adopt would have run.
            lc.deliverCallback("https://chat.example.test/auth/native/callback?state=barrier").await()

            assertNull("stale adoption must not re-persist session", hostedApp.persisted)
            assertNull("stale adoption must not restore saved ordinary session", (env.sessionStore.peekResult() as? SessionLoadResult.Loaded))
            assertNull("live controller account must remain absent", controller.account.value)
            assertNull("sessionOwner account must remain absent", owner.snapshot.value.account)
            assertEquals(KeyringUiState.Idle, lc.state.value)

            // Direct lifecycle guard check: Event.Adopt with stale canCommit() == false is also ignored.
            lc.adoptSession(hostedSession("sid-direct-stale"), canCommit = { false })
            lc.deliverCallback("https://chat.example.test/auth/native/callback?state=nope").await()
            assertNull("direct stale adoptSession must not persist session", hostedApp.persisted)
            assertEquals(KeyringUiState.Idle, lc.state.value)
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun startupDrainOfOlderHostedWipePreservesCurrentHostedAccountsVaultSubkey() {
        val dir = File(tempDir, "preserve-other-hosted-vault").apply { mkdirs() }
        val env = FaultablePersistence(dir)
        val owner = AccountSessionOwner()

        val accountB = StoredAccount(
            origin = "https://chat.example.test",
            pin = null,
            authMode = AuthMode.SESSION,
            userId = "user-b",
            username = "bob",
            displayName = "Bob",
            role = "member",
            orgId = "org-b",
            sessionToken = "tok-b",
            deviceName = "Pixel",
            hostedKeyring = true,
            keyringIssuer = "https://id.example.test",
            keyringOrgId = "org-b",
            keyringSubject = "sub-b",
            keyringClientId = "kymessages",
            sessionId = "sid-b",
            storageNamespace = "hosted",
            sessionState = SavedSessionState.ACTIVE,
        )
        assertTrue(env.sessionStore.saveChecked(accountB))

        // Shared hosted vault holds Account B's cached subkey.
        val scopeB = KeyringSubkeyScope(
            issuer = "https://id.example.test",
            orgId = "org-b",
            userId = "sub-b",
            clientId = "kymessages",
            keyringVersion = "1",
            keyVersion = 1,
        )
        val subkeyB = ByteArray(32) { (it + 7).toByte() }
        val vault = FakeVault().apply { seed(scopeB, subkeyB) }

        // Pending committed wipe for older hosted Account A.
        val entryA = WipeJournalEntry(
            sessionId = "sid-a",
            origin = "https://chat.example.test",
            userId = "user-a",
            storageNamespace = "hosted",
            hostedKeyring = true,
            stage = WipeStage.INTENDED,
            reason = "hosted_wipe",
            createdAtMs = 1L,
            confirmed = true,
            keyringSubject = "sub-a",
            keyringOrgId = "org-a",
        )
        assertTrue(env.journal.recordIntended(entryA))
        assertTrue(env.journal.promoteToCommitted("sid-a"))

        val wipedNamespaces = mutableListOf<AccountNamespaceKey>()
        val result = StartupSessionLoader.loadAfterJournalDrain(
            sessionOwner = owner,
            wipeJournal = env.journal,
            clearSessionIfMatches = { sid -> env.sessionStore.clearIfSessionMatches(sid) },
            wipeStoresVerified = { entry ->
                val stored = when (val p = env.sessionStore.peekResult()) {
                    SessionLoadResult.Empty -> StoredSessionCheck.Absent
                    is SessionLoadResult.Unreadable -> StoredSessionCheck.Unreadable
                    is SessionLoadResult.Loaded -> StoredSessionCheck.Present(
                        sessionId = p.account.sessionId,
                        namespaceKey = AccountNamespaceKey.of(p.account),
                        hostedKeyring = p.account.hostedKeyring,
                        keyringSubject = p.account.keyringSubject.ifBlank { null },
                        keyringOrgId = p.account.keyringOrgId.ifBlank { null },
                    )
                }
                if (WipeJournalExecutor.shouldWipeHostedVault(entry, stored)) {
                    vault.wipe()
                }
                wipedNamespaces.add(entry.namespaceKey)
                true
            },
            inspectStoredSession = {
                when (val p = env.sessionStore.peekResult()) {
                    SessionLoadResult.Empty -> StoredSessionCheck.Absent
                    is SessionLoadResult.Unreadable -> StoredSessionCheck.Unreadable
                    is SessionLoadResult.Loaded -> StoredSessionCheck.Present(
                        sessionId = p.account.sessionId,
                        namespaceKey = AccountNamespaceKey.of(p.account),
                        hostedKeyring = p.account.hostedKeyring,
                        keyringSubject = p.account.keyringSubject.ifBlank { null },
                        keyringOrgId = p.account.keyringOrgId.ifBlank { null },
                    )
                }
            },
            loadSessionResult = { env.sessionStore.loadResult() },
            restorableForBuild = { it },
            isPausePersistPending = { false },
            isSigningOutPersistPending = { false },
        )

        assertTrue("Account B must be restored", result is StartupAccountLoadResult.Restored)
        assertEquals("sid-b", (result as StartupAccountLoadResult.Restored).account.sessionId)
        assertEquals(listOf(entryA.namespaceKey), wipedNamespaces)
        assertTrue("Account A's wipe entry must be removed", env.journal.committedEntries().isEmpty())
        assertTrue("Account B's cached subkey in the shared vault MUST be preserved", vault.hasCachedSubkey())
    }

    @Test
    fun journalWipeSkipsStoreDeletionAndPreservesReplacementSessionWhenClearFails() {
        val dir = File(tempDir, "wipe-skips-replacement").apply { mkdirs() }
        val env = FaultablePersistence(dir)

        val oldAccount = ordinaryAccount("sid-old")
        val replacementAccount = oldAccount.copy(sessionId = "sid-new", sessionToken = "tok-new")
        assertTrue(env.sessionStore.saveChecked(oldAccount))

        val entry = WipeJournalEntry(
            sessionId = "sid-old",
            origin = oldAccount.origin,
            userId = oldAccount.userId,
            storageNamespace = oldAccount.storageNamespace,
            hostedKeyring = false,
            stage = WipeStage.INTENDED,
            reason = "confirmed_revocation",
            createdAtMs = 1L,
            confirmed = true,
        )
        assertTrue(env.journal.recordIntended(entry))
        assertTrue(env.journal.promoteToCommitted("sid-old"))

        val wipeCalls = AtomicInteger(0)
        val drain = WipeJournalExecutor.drainOnStartup(
            journal = env.journal,
            clearSessionIfMatches = { sid -> env.sessionStore.clearIfSessionMatches(sid) },
            wipeStoresVerified = {
                wipeCalls.incrementAndGet()
                true
            },
            inspectStoredSession = {
                when (val p = env.sessionStore.peekResult()) {
                    SessionLoadResult.Empty -> StoredSessionCheck.Absent
                    is SessionLoadResult.Unreadable -> StoredSessionCheck.Unreadable
                    is SessionLoadResult.Loaded -> StoredSessionCheck.Present(
                        sessionId = p.account.sessionId,
                        namespaceKey = AccountNamespaceKey.of(p.account),
                    )
                }
            },
            afterInspectForTest = {
                // Simulate a replacement session saved right after inspection!
                assertTrue(env.sessionStore.saveChecked(replacementAccount))
            },
        )

        assertTrue(drain is WipeDrainResult.Completed)
        assertTrue((drain as WipeDrainResult.Completed).remainingCommitted.isEmpty())
        assertEquals(
            "wipeStoresVerified MUST NOT run when clearSessionIfMatches fails because a replacement session is present",
            0,
            wipeCalls.get(),
        )
        val loaded = env.sessionStore.peekResult() as SessionLoadResult.Loaded
        assertEquals("sid-new", loaded.account.sessionId)
        assertTrue(env.journal.committedEntries().isEmpty())
    }

    @Test
    fun replacementSignInSerializesWithJournalWipeUnderSharedLocks() = runBlocking {
        val dir = File(tempDir, "serialize-replacement-wipe").apply { mkdirs() }
        val env = FaultablePersistence(dir)
        val owner = AccountSessionOwner()

        val oldAccount = ordinaryAccount("sid-old-serial")
        val replacementAccount = oldAccount.copy(sessionId = "sid-new-serial", sessionToken = "tok-new")
        assertTrue(env.sessionStore.saveChecked(oldAccount))
        owner.publishSession(oldAccount, AccessState.ACTIVE)

        val entry = WipeJournalEntry(
            sessionId = "sid-old-serial",
            origin = oldAccount.origin,
            userId = oldAccount.userId,
            storageNamespace = oldAccount.storageNamespace,
            hostedKeyring = false,
            stage = WipeStage.INTENDED,
            reason = "confirmed_revocation",
            createdAtMs = 1L,
            confirmed = true,
        )

        val wipePausedAfterInspect = CompletableDeferred<Unit>()
        val resumeWipe = CompletableDeferred<Unit>()
        val events = java.util.Collections.synchronizedList(mutableListOf<String>())
        var replacementStoresIntact = false

        val wipeJob = launch(Dispatchers.Default) {
            WipeJournalExecutor.executeJournaledWipe(
                owner = owner,
                journal = env.journal,
                entry = entry,
                teardownOutsideGate = {},
                clearSessionIfMatches = { sid -> env.sessionStore.clearIfSessionMatches(sid) },
                wipeStoresVerified = {
                    events.add("wipe-stores-old")
                    true
                },
                inspectStoredSession = {
                    when (val p = env.sessionStore.peekResult()) {
                        SessionLoadResult.Empty -> StoredSessionCheck.Absent
                        is SessionLoadResult.Unreadable -> StoredSessionCheck.Unreadable
                        is SessionLoadResult.Loaded -> StoredSessionCheck.Present(
                            sessionId = p.account.sessionId,
                            namespaceKey = AccountNamespaceKey.of(p.account),
                        )
                    }
                },
                afterInspectForTest = {
                    wipePausedAfterInspect.complete(Unit)
                    runBlocking { resumeWipe.await() }
                },
            )
        }

        wipePausedAfterInspect.await()

        // Concurrent replacement sign-in attempts to commit under the same transitionMutex + persistenceLock.
        val hadToWait = CompletableDeferred<Boolean>()
        val signInJob = launch(Dispatchers.Default) {
            val free = owner.transitionMutex.tryLock()
            hadToWait.complete(!free)
            if (!free) owner.transitionMutex.lock()
            try {
                synchronized(owner.persistenceLock) {
                    events.add("commit-replacement")
                    assertTrue(env.sessionStore.saveChecked(replacementAccount))
                    owner.publishSession(replacementAccount, AccessState.ACTIVE)
                    replacementStoresIntact = true
                }
            } finally {
                owner.transitionMutex.unlock()
            }
        }

        assertTrue("the wipe holds the lock when the sign-in reaches it", hadToWait.await())
        assertFalse("replacement sign-in must wait for the in-flight journal wipe", replacementStoresIntact)

        resumeWipe.complete(Unit)
        wipeJob.join()
        signInJob.join()

        assertEquals(listOf("wipe-stores-old", "commit-replacement"), events)
        assertTrue(replacementStoresIntact)
        val persisted = env.sessionStore.peekResult() as SessionLoadResult.Loaded
        assertEquals("sid-new-serial", persisted.account.sessionId)
        assertEquals("sid-new-serial", owner.snapshot.value.sessionId)
    }

    @Test
    fun restoredPausedOrdinarySessionWithPendingMarkerResumesWithKeyringClassifiedWhenOrdinary() = runTest {
        val dir = File(tempDir, "resume-paused-marker-ordinary").apply { mkdirs() }
        val env = FaultablePersistence(dir)
        val owner = AccountSessionOwner()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            suiteAppsStatus = 200
            suiteAppsBody = """{"apps":[]}"""
            meStatus = 200
            meBody = """{"authenticated":true,"user":{"id":"u-1","username":"alice","display_name":"Alice","role":"user"}}"""

            val restoredPaused = ordinaryAccount("sid-paused-ord").copy(
                reauthRequired = true,
                pendingRevocationEndpoint = "/api/v1/rooms",
                sessionState = SavedSessionState.PAUSED,
                keyringClassified = false,
            )
            assertTrue(env.sessionStore.saveChecked(restoredPaused))

            // Simulate /api/settings returning UNKNOWN on initial startup check, then ORDINARY
            // when tryResumeOrdinaryFromMe runs after /api/v1/suite/apps + /api/auth/me succeed.
            val modeCalls = AtomicInteger(0)
            val controller = SignInController(
                authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                loadSession = { restoredPaused },
                saveSession = { env.sessionStore.save(it) },
                clearSession = { env.sessionStore.clear() },
                advertisesKeyring = { _, _ ->
                    if (modeCalls.incrementAndGet() == 1) ServerMode.UNKNOWN else ServerMode.ORDINARY
                },
                ioDispatcher = dispatcher,
                scope = testScope,
                confirmationBackoffMs = listOf(10L),
                jitterFactor = { 1.0 },
                sessionOwner = owner,
                wipeJournal = env.journal,
                saveSessionChecked = { env.sessionStore.saveChecked(it) },
                clearSessionIfMatches = { env.sessionStore.clearIfSessionMatches(it) },
            )

            controller.validateRestoredSession()
            advanceUntilIdle()

            val snap = owner.snapshot.value
            assertEquals("session must resume to ACTIVE", AccessState.ACTIVE, snap.access)
            assertTrue(
                "resumed session must have keyringClassified=true so chats open without restart",
                snap.account?.keyringClassified == true,
            )
            assertNull(snap.account?.pendingRevocationEndpoint)
            assertFalse(snap.account?.reauthRequired ?: true)
            assertTrue("resumed session must be active and classified", snap.isActive && snap.account?.keyringClassified == true)
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun restoredPausedOrdinarySessionWithPendingMarkerHandsOverWhenServerNowRequiresKeyring() = runTest {
        val dir = File(tempDir, "resume-paused-marker-keyring").apply { mkdirs() }
        val env = FaultablePersistence(dir)
        val owner = AccountSessionOwner()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            suiteAppsStatus = 200
            suiteAppsBody = """{"apps":[]}"""
            meStatus = 200
            meBody = """{"authenticated":true,"user":{"id":"u-1","username":"alice","display_name":"Alice","role":"user"}}"""

            val restoredPaused = ordinaryAccount("sid-paused-kr").copy(
                reauthRequired = true,
                pendingRevocationEndpoint = "/api/v1/rooms",
                sessionState = SavedSessionState.PAUSED,
                keyringClassified = false,
            )
            assertTrue(env.sessionStore.saveChecked(restoredPaused))

            val modeCalls = AtomicInteger(0)
            val adopted = mutableListOf<StoredAccount>()
            val wipes = AtomicInteger(0)
            val fakeHosted = object : HostedSessionOwner {
                override fun onRejection(rejection: AuthenticatedRejection) = Unit
                override fun signOut() = Unit
                override fun adopt(account: StoredAccount) {
                    adopted += account
                }
            }

            val controller = SignInController(
                authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                loadSession = { restoredPaused },
                saveSession = { env.sessionStore.save(it) },
                clearSession = { env.sessionStore.clear() },
                wipeOrdinaryLocalStores = { wipes.incrementAndGet() },
                hosted = fakeHosted,
                advertisesKeyring = { _, _ ->
                    if (modeCalls.incrementAndGet() == 1) ServerMode.UNKNOWN else ServerMode.KEYRING
                },
                ioDispatcher = dispatcher,
                scope = testScope,
                confirmationBackoffMs = listOf(10L),
                jitterFactor = { 1.0 },
                sessionOwner = owner,
                wipeJournal = env.journal,
                saveSessionChecked = { env.sessionStore.saveChecked(it) },
                clearSessionIfMatches = { env.sessionStore.clearIfSessionMatches(it) },
            )

            controller.validateRestoredSession()
            advanceUntilIdle()

            assertFalse("ordinary engine must remain refused when server now requires keyring", owner.snapshot.value.isActive && owner.snapshot.value.account?.keyringClassified == true)
            assertEquals("session must be handed over to hosted lifecycle", 1, adopted.size)
            assertTrue(adopted.single().hostedKeyring)
            assertEquals("ordinary stores must NOT be deleted on mode switch", 0, wipes.get())
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun hostedSignOutQueueFullRetriesViaActorThreadAndCompletesWhenServerAccepts() = runBlocking {
        val actorExec = Executors.newSingleThreadExecutor { r -> Thread(r, "keyring-actor-test") }
        val workExec = Executors.newSingleThreadExecutor { r -> Thread(r, "keyring-work-test") }
        val actorDispatcher = actorExec.asCoroutineDispatcher()
        val workDispatcher = workExec.asCoroutineDispatcher()
        val testScope = CoroutineScope(SupervisorJob() + actorDispatcher)
        try {
            val enqueueThreads = CopyOnWriteArrayList<String>()
            val logoutAttempts = AtomicInteger(0)
            val server = object : FakeServer() {
                override suspend fun logout(origin: String, token: String, pin: String?): Boolean {
                    return logoutAttempts.incrementAndGet() >= 2
                }
            }
            val vault = FakeVault().apply { seed() }
            val app = object : FakeApp() {
                override fun enqueueServerLogoutResult(
                    origin: String,
                    pin: String?,
                    token: String,
                ): HostedAppPort.LogoutEnqueueResult {
                    enqueueThreads += Thread.currentThread().name
                    return HostedAppPort.LogoutEnqueueResult.QUEUE_FULL
                }
            }
            val restored = Fx.session("tok-qfull-1").copy(sessionId = "sid-qfull-actor")
            val lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = vault,
                app = app,
                restored = restored,
                scope = testScope,
                actorDispatcher = actorDispatcher,
                workDispatcher = workDispatcher,
                callbackHosts = setOf(KeyringOriginPolicy.hostOf(Fx.ORIGIN)!!),
                confirmationBackoffMs = listOf(10L, 10L),
                jitterFactor = { 1.0 },
            )

            lc.signOut()

            val deadline = System.currentTimeMillis() + 5_000L
            while (System.currentTimeMillis() < deadline &&
                (logoutAttempts.get() < 2 || lc.state.value != KeyringUiState.Idle)
            ) {
                Thread.sleep(20L)
            }
            assertEquals(KeyringUiState.Idle, lc.state.value)
            assertTrue("expected at least 2 direct logout attempts", logoutAttempts.get() >= 2)
            assertTrue("expected enqueueServerLogoutResult to be called", enqueueThreads.isNotEmpty())
            assertTrue(
                "every enqueueServerLogoutResult call must run on the serial actor thread, saw $enqueueThreads",
                enqueueThreads.all { it.startsWith("keyring-actor-test") },
            )
        } finally {
            testScope.cancel()
            actorDispatcher.close()
            workDispatcher.close()
            actorExec.shutdownNow()
            workExec.shutdownNow()
        }
    }

    @Test
    fun hostedConfirmSameUserRejectsUnverifiedRevocationCodeAndKeepsMarker() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val server = object : FakeServer() {
                override suspend fun checkSession(
                    origin: String,
                    token: String,
                    pin: String?,
                    endpoint: ConfirmEndpoint,
                ): SessionCheck = SessionCheck.VALID

                override suspend fun profile(origin: String, token: String, pin: String?): KeyringProfile {
                    // Simulate a non-API-format 401/403 where an error code string appeared
                    // without a verified API rejection classification.
                    throw org.kysecurity.messages.core.keyring.lifecycle.KeyringServerException(
                        statusCode = 401,
                        message = "proxy error",
                        errorCode = "session_revoked",
                        verifiedRejection = null,
                    )
                }
            }
            val vault = FakeVault().apply { seed() }
            val app = FakeApp()
            val restored = Fx.session("tok-unverified-1").copy(sessionId = "sid-unverified-second")
            val lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = vault,
                app = app,
                restored = restored,
                scope = testScope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf(KeyringOriginPolicy.hostOf(Fx.ORIGIN)!!),
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )

            // First endpoint returns a verified revocation code.
            val verifiedRevoked = AuthResponseClassifier.verifyHttpError(
                statusCode = 401,
                contentType = "application/json",
                body = """{"code":"session_revoked","error":"revoked"}""",
            )!!
            lc.onRejection(restored.origin, restored.token, verifiedRevoked, "/api/v1/rooms")
            testScheduler.runCurrent()

            // Must NOT wipe: cached subkey and local stores remain intact, marker persists.
            assertTrue("cached subkey must remain intact on unverified second answer", vault.hasCachedSubkey())
            assertEquals("no local store wipe on unverified second answer", 0, app.wipedStores.size)
            assertEquals("/api/v1/rooms", app.persisted?.pendingRevocationEndpoint)
            assertEquals(SavedSessionState.PAUSED, app.persisted?.sessionState)
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun startupDrainKeepsJournalEntryPendingWhenHostedVaultDeletionFails() {
        val dir = File(tempDir, "startup-vault-wipe-fails").apply { mkdirs() }
        val env = FaultablePersistence(dir)
        val owner = AccountSessionOwner()

        val vault = FakeVault().apply {
            seed()
            wipeFails = true
        }
        val entry = WipeJournalEntry(
            sessionId = "sid-vault-fail",
            origin = "https://chat.example.test",
            userId = "u-hosted",
            storageNamespace = "hosted",
            hostedKeyring = true,
            stage = WipeStage.INTENDED,
            reason = "hosted_wipe",
            createdAtMs = 1L,
            confirmed = true,
            keyringSubject = Fx.scope.userId,
            keyringOrgId = Fx.scope.orgId,
        )
        assertTrue(env.journal.recordIntended(entry))
        assertTrue(env.journal.promoteToCommitted("sid-vault-fail"))

        val wipeCallback: (WipeJournalEntry) -> Boolean = { e ->
            val vaultOk = if (e.hostedKeyring) {
                if (WipeJournalExecutor.shouldWipeHostedVault(e, StoredSessionCheck.Absent)) {
                    vault.wipe()
                } else {
                    true
                }
            } else {
                true
            }
            val storesOk = true
            vaultOk && storesOk
        }

        // First startup drain: vault.wipe() fails -> callback returns false -> entry stays pending & namespace sealed!
        val firstResult = StartupSessionLoader.loadAfterJournalDrain(
            sessionOwner = owner,
            wipeJournal = env.journal,
            clearSessionIfMatches = { sid -> env.sessionStore.clearIfSessionMatches(sid) },
            wipeStoresVerified = wipeCallback,
            inspectStoredSession = { StoredSessionCheck.Absent },
            loadSessionResult = { env.sessionStore.loadResult() },
            restorableForBuild = { it },
            isPausePersistPending = { false },
            isSigningOutPersistPending = { false },
        )
        assertTrue(firstResult is StartupAccountLoadResult.Empty)
        assertEquals("namespace must remain sealed while vault deletion fails", entry.namespaceKey, owner.snapshot.value.unverifiedWipeSealedAccount)
        assertEquals("journal entry must stay pending", 1, env.journal.committedEntries().size)
        assertTrue("vault still holds subkey", vault.hasCachedSubkey())
        assertFalse(
            "re-sign-in for the same namespace must remain blocked until vault deletion succeeds",
            WipeJournalExecutor.ensureNamespaceCleanBeforeSignIn(env.journal, entry.namespaceKey, wipeCallback),
        )

        // Retry after vault deletion recovers: vault AND stores gone -> journal entry removed!
        vault.wipeFails = false
        val secondResult = StartupSessionLoader.loadAfterJournalDrain(
            sessionOwner = owner,
            wipeJournal = env.journal,
            clearSessionIfMatches = { sid -> env.sessionStore.clearIfSessionMatches(sid) },
            wipeStoresVerified = wipeCallback,
            inspectStoredSession = { StoredSessionCheck.Absent },
            loadSessionResult = { env.sessionStore.loadResult() },
            restorableForBuild = { it },
            isPausePersistPending = { false },
            isSigningOutPersistPending = { false },
        )
        assertTrue(secondResult is StartupAccountLoadResult.Empty)
        assertNull("sealed namespace clears once vault AND stores are gone", owner.snapshot.value.unverifiedWipeSealedAccount)
        assertTrue("journal entry removed once vault AND stores are verified gone", env.journal.committedEntries().isEmpty())
        assertFalse(vault.hasCachedSubkey())
    }

    @Test
    fun hostedSignInStaysLockedWithRetryWhenPendingWipeCleanupFailsAndNeverOpensStores() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val server = FakeServer()
            val vault = FakeVault()
            val cleanupReady = AtomicBoolean(false)
            val app = FakeApp().apply {
                ensureNamespaceClean = { cleanupReady.get() }
            }
            val lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = vault,
                app = app,
                restored = null,
                scope = testScope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf(KeyringOriginPolicy.hostOf(Fx.ORIGIN)!!),
            )

            fun signInReq(isRetry: Boolean = false) = SignInRequest(
                origin = Fx.ORIGIN,
                advert = Fx.advert,
                preflight = AppLinkPreflightResult.Verified,
                browsers = BrowserSelection.Direct(Fx.chrome),
                isRetry = isRetry,
                launcher = { _, _ -> true },
            )

            // 1. Pending wipe cleanup fails -> sign-in stays locked with retry, never calls verify() or commits!
            assertTrue(lc.beginSignIn(signInReq()))
            advanceUntilIdle()
            val cb1 = server.callback()
            assertTrue(lc.deliverCallback(cb1).await())
            advanceUntilIdle()

            val locked = lc.state.value as? KeyringUiState.Locked
            assertTrue("expected Locked state on failed pending-wipe cleanup, got ${lc.state.value}", locked != null)
            assertEquals(KeyringLifecycle.STORAGE_ERROR_CODE, locked!!.errorCode)
            assertTrue("must offer retry", locked.allowRetry)
            assertEquals("must NEVER open stores via verify() while pending wipe failed", 0, app.verifyCalls)
            assertNull("must NEVER commit session while pending wipe failed", app.persisted)
            assertFalse("must NEVER commit subkey while pending wipe failed", vault.hasCachedSubkey())
            assertTrue("ensureNamespaceCleanBeforeSignIn must have been called", app.ensureNamespaceCleanCalls >= 1)

            // 2. Once pending wipe cleanup succeeds, retry sign-in succeeds and reaches Ready!
            cleanupReady.set(true)
            assertTrue(lc.beginSignIn(signInReq(isRetry = true)))
            advanceUntilIdle()
            val cb2 = server.callback()
            assertTrue(lc.deliverCallback(cb2).await())
            advanceUntilIdle()

            assertTrue("expected Ready after pending wipe cleanup succeeds, got ${lc.state.value}", lc.state.value is KeyringUiState.Ready)
            assertEquals(1, app.verifyCalls)
            assertEquals(Fx.profile.id, app.persisted?.profile?.id)
            assertTrue(vault.hasCachedSubkey())
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun aRefusedProfileRefreshStaysPausedUntilTheNextOneSucceeds() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val firstRefreshStarted = CompletableDeferred<Unit>()
            val releaseFirstRefresh = CompletableDeferred<Unit>()
            val profileCallNum = AtomicInteger(0)
            val server = object : FakeServer() {
                override suspend fun profile(origin: String, token: String, pin: String?): KeyringProfile {
                    return if (profileCallNum.incrementAndGet() == 1) {
                        firstRefreshStarted.complete(Unit)
                        releaseFirstRefresh.await()
                        val unauth = AuthResponseClassifier.verifyMe200(
                            contentType = "application/json",
                            body = """{"authenticated":false}""",
                        )!!
                        throw org.kysecurity.messages.core.keyring.lifecycle.KeyringServerException(
                            statusCode = 401,
                            message = "unauthenticated",
                            verifiedRejection = unauth,
                        )
                    } else {
                        Fx.profile
                    }
                }
            }
            val vault = FakeVault().apply { seed() }
            val app = FakeApp()
            val restoredPaused = Fx.session("tok-refresh-race").copy(
                sessionId = "sid-refresh-race",
                reauthRequired = true,
                sessionState = SavedSessionState.PAUSED,
            )
            val lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = vault,
                app = app,
                restored = restoredPaused,
                scope = testScope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf(KeyringOriginPolicy.hostOf(Fx.ORIGIN)!!),
            )

            // Init starts refresh #1 (paused), which stalls on releaseFirstRefresh.
            testScheduler.runCurrent()
            firstRefreshStarted.await()

            // A second one shares the first, so an older refusal can no longer follow a newer success.
            lc.refreshProfile()
            testScheduler.runCurrent()
            assertEquals(1, profileCallNum.get())
            releaseFirstRefresh.complete(Unit)
            testScheduler.runCurrent()
            assertTrue("refused, got ${lc.state.value}", lc.state.value is KeyringUiState.Locked)

            lc.refreshProfile()
            advanceUntilIdle()
            assertTrue("expected Ready after the next refresh succeeded, got ${lc.state.value}", lc.state.value is KeyringUiState.Ready)
            assertFalse(app.persisted?.reauthRequired ?: true)
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun aRefusalOfAReplacedRefreshDoesNotSpoilTheNewerOnesAnswer() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val refusal = AuthResponseClassifier.verifyHttpError(401, "application/json", """{"code":"session_expired","error":"expired"}""")!!
            val answers = List(2) { CompletableDeferred<Unit>() }
            val asked = AtomicInteger(0)
            val server = object : FakeServer() {
                override suspend fun profile(origin: String, token: String, pin: String?): KeyringProfile {
                    val n = asked.getAndIncrement()
                    // The request goes on when it is replaced, as a real one does.
                    kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) { answers.getOrNull(n)?.await() }
                    if (n == 0) throw org.kysecurity.messages.core.keyring.lifecycle.KeyringServerException(
                        statusCode = 401,
                        message = "refused",
                        errorCode = refusal.errorCode,
                        classification = refusal.classification,
                        verifiedRejection = refusal,
                    )
                    return Fx.profile
                }
            }
            val app = FakeApp()
            val lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = FakeVault().apply { seed() },
                app = app,
                restored = Fx.session("tok-0").copy(
                    sessionId = "sid-replaced",
                    reauthRequired = true,
                    sessionState = SavedSessionState.PAUSED,
                ),
                scope = testScope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf(KeyringOriginPolicy.hostOf(Fx.ORIGIN)!!),
            )
            testScheduler.runCurrent()
            assertEquals(1, asked.get())
            // Refused elsewhere, so the first refresh can't open the session any more and is replaced.
            lc.onRejection(Fx.ORIGIN, "tok-0", refusal, "/api/v1/rooms")
            lc.refreshProfile()
            testScheduler.runCurrent()
            assertEquals(2, asked.get())

            answers[0].complete(Unit)
            testScheduler.runCurrent()
            assertTrue("refused, got ${lc.state.value}", lc.state.value is KeyringUiState.Locked)
            answers[1].complete(Unit)
            testScheduler.runCurrent()
            assertTrue("the newer answer counts, got ${lc.state.value}", lc.state.value is KeyringUiState.Ready)
            assertEquals(2, asked.get())
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun profileRefreshRefusalStillPausesWhenAskedForTwice() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val firstRefreshStarted = CompletableDeferred<Unit>()
            val releaseFirstRefresh = CompletableDeferred<Unit>()
            val profileCallNum = AtomicInteger(0)
            val server = object : FakeServer() {
                override suspend fun profile(origin: String, token: String, pin: String?): KeyringProfile {
                    return when (profileCallNum.incrementAndGet()) {
                        1 -> {
                            firstRefreshStarted.complete(Unit)
                            releaseFirstRefresh.await()
                            val unauth = AuthResponseClassifier.verifyMe200(
                                contentType = "application/json",
                                body = """{"authenticated":false}""",
                            )!!
                            throw org.kysecurity.messages.core.keyring.lifecycle.KeyringServerException(
                                statusCode = 401,
                                message = "unauthenticated",
                                verifiedRejection = unauth,
                            )
                        }
                        else -> throw java.io.IOException("network offline")
                    }
                }
            }
            val vault = FakeVault().apply { seed() }
            val app = FakeApp()
            val restored = Fx.session("tok-refusal-wins").copy(sessionId = "sid-refusal-wins")
            val lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = vault,
                app = app,
                restored = restored,
                scope = testScope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf(KeyringOriginPolicy.hostOf(Fx.ORIGIN)!!),
            )
            lc.unlock()
            advanceUntilIdle()
            assertTrue("expected Ready initially", lc.state.value is KeyringUiState.Ready)

            // Refresh #1 starts and is held back before returning authenticated:false.
            lc.refreshProfile()
            testScheduler.runCurrent()
            firstRefreshStarted.await()

            // Refresh #2 shares it instead of replacing it.
            lc.refreshProfile()
            testScheduler.runCurrent()
            assertEquals(1, profileCallNum.get())
            assertTrue("waiting must not pause by itself", lc.state.value is KeyringUiState.Ready)

            // Release refresh #1's verified authenticated:false -> confirmed refusal MUST win and pause!
            releaseFirstRefresh.complete(Unit)
            advanceUntilIdle()
            val locked = lc.state.value as? KeyringUiState.Locked
            assertTrue("expected Locked after refresh #1 refusal released, got ${lc.state.value}", locked != null)
            assertEquals(KeyringLifecycle.REAUTH_REQUIRED_ERROR_CODE, locked!!.errorCode)
            assertTrue(app.persisted?.reauthRequired == true)
            assertTrue("subkey preserved on pause", vault.hasCachedSubkey())
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun olderProfileSuccessAfterNewerRefusalDoesNotResumeActiveOrAlreadyPausedSession() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            // Sub-case A: session starts ACTIVE -> refresh #1 valid held back -> another request refused (bumps epoch + records refusal) -> #1 released -> stays PAUSED.
            run {
                val firstRefreshStarted = CompletableDeferred<Unit>()
                val releaseFirstRefresh = CompletableDeferred<Unit>()
                val profileCallNum = AtomicInteger(0)
                val server = object : FakeServer() {
                    override suspend fun profile(origin: String, token: String, pin: String?): KeyringProfile {
                        return if (profileCallNum.incrementAndGet() == 1) {
                            firstRefreshStarted.complete(Unit)
                            releaseFirstRefresh.await()
                            Fx.profile
                        } else {
                            val unauth = AuthResponseClassifier.verifyMe200(
                                contentType = "application/json",
                                body = """{"authenticated":false}""",
                            )!!
                            throw org.kysecurity.messages.core.keyring.lifecycle.KeyringServerException(
                                statusCode = 401,
                                message = "unauthenticated",
                                verifiedRejection = unauth,
                            )
                        }
                    }
                }
                val vault = FakeVault().apply { seed() }
                val app = FakeApp()
                val restored = Fx.session("tok-mirror-active").copy(sessionId = "sid-mirror-active")
                val lc = KeyringLifecycle(
                    clock = { Fx.at(Fx.START_MS) },
                    server = server,
                    vault = vault,
                    app = app,
                    restored = restored,
                    scope = testScope,
                    actorDispatcher = dispatcher,
                    workDispatcher = dispatcher,
                    callbackHosts = setOf(KeyringOriginPolicy.hostOf(Fx.ORIGIN)!!),
                )
                lc.unlock()
                advanceUntilIdle()
                assertTrue(lc.state.value is KeyringUiState.Ready)

                lc.refreshProfile()
                testScheduler.runCurrent()
                firstRefreshStarted.await()

                // Another request, sent after it, is refused.
                lc.onRejection(
                    origin = Fx.ORIGIN,
                    token = "tok-mirror-active",
                    rejection = AuthResponseClassifier.verifyMe200("application/json", """{"authenticated":false}""")!!,
                    path = "/api/v1/rooms",
                )
                testScheduler.runCurrent()
                assertTrue("newer refusal must pause active session", lc.state.value is KeyringUiState.Locked)

                releaseFirstRefresh.complete(Unit)
                advanceUntilIdle()
                assertTrue("older valid profile must not resume paused session", lc.state.value is KeyringUiState.Locked)
                assertTrue(app.persisted?.reauthRequired == true)
            }

            // Sub-case B: session starts ALREADY PAUSED (so the refusal does not bump epoch) ->
            // refresh #1 valid held back -> another request refused -> #1 released -> MUST stay PAUSED!
            run {
                val firstRefreshStarted = CompletableDeferred<Unit>()
                val releaseFirstRefresh = CompletableDeferred<Unit>()
                val profileCallNum = AtomicInteger(0)
                val server = object : FakeServer() {
                    override suspend fun profile(origin: String, token: String, pin: String?): KeyringProfile {
                        return if (profileCallNum.incrementAndGet() == 1) {
                            firstRefreshStarted.complete(Unit)
                            releaseFirstRefresh.await()
                            Fx.profile
                        } else {
                            val unauth = AuthResponseClassifier.verifyMe200(
                                contentType = "application/json",
                                body = """{"authenticated":false}""",
                            )!!
                            throw org.kysecurity.messages.core.keyring.lifecycle.KeyringServerException(
                                statusCode = 401,
                                message = "unauthenticated",
                                verifiedRejection = unauth,
                            )
                        }
                    }
                }
                val vault = FakeVault().apply { seed() }
                val app = FakeApp()
                val restoredPaused = Fx.session("tok-mirror-paused").copy(
                    sessionId = "sid-mirror-paused",
                    reauthRequired = true,
                    sessionState = SavedSessionState.PAUSED,
                )
                val lc = KeyringLifecycle(
                    clock = { Fx.at(Fx.START_MS) },
                    server = server,
                    vault = vault,
                    app = app,
                    restored = restoredPaused,
                    scope = testScope,
                    actorDispatcher = dispatcher,
                    workDispatcher = dispatcher,
                    callbackHosts = setOf(KeyringOriginPolicy.hostOf(Fx.ORIGIN)!!),
                )
                // Init fires refresh #1 (valid, held back).
                testScheduler.runCurrent()
                firstRefreshStarted.await()

                // Another request, sent after it, is refused while already PAUSED.
                lc.onRejection(
                    origin = Fx.ORIGIN,
                    token = "tok-mirror-paused",
                    rejection = AuthResponseClassifier.verifyMe200("application/json", """{"authenticated":false}""")!!,
                    path = "/api/v1/rooms",
                )
                testScheduler.runCurrent()
                assertTrue(lc.state.value is KeyringUiState.Locked)

                // Release older refresh #1's valid 200 profile -> MUST NOT resume over newer refusal!
                releaseFirstRefresh.complete(Unit)
                advanceUntilIdle()
                assertTrue(
                    "older valid profile must not resume already-paused session after newer refusal, got ${lc.state.value}",
                    lc.state.value is KeyringUiState.Locked,
                )
                assertTrue(app.persisted?.reauthRequired != false)
            }
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun staleSessionIdInClearSessionIfMatchesNeverTearsDownLiveAccountOrDrafts() {
        val dir = File(tempDir, "stale-clear-guarded").apply { mkdirs() }
        val env = FaultablePersistence(dir)
        val liveAcct = ordinaryAccount("sid-live")
        assertTrue(env.sessionStore.saveChecked(liveAcct))

        var teardownCount = 0
        var draftsIntact = true
        val staleCleared = StartupSessionLoader.clearSessionIfMatchesGuarded(
            sessionId = "sid-stale-journal",
            peekStoredSession = { env.sessionStore.peekResult() },
            liveSessionId = { "sid-live" },
            clearFileIfMatches = { env.sessionStore.clearIfSessionMatches(it) },
            onMatchedCleared = {
                teardownCount++
                draftsIntact = false
            },
        )
        assertFalse("stale sessionId must not clear live session", staleCleared)
        assertEquals("stale sessionId must NEVER run teardown", 0, teardownCount)
        assertTrue("live account drafts must remain intact", draftsIntact)
        assertEquals("sid-live", (env.sessionStore.peekResult() as SessionLoadResult.Loaded).account.sessionId)

        // Matching sessionId clears the file AND then runs teardown.
        val matchCleared = StartupSessionLoader.clearSessionIfMatchesGuarded(
            sessionId = "sid-live",
            peekStoredSession = { env.sessionStore.peekResult() },
            liveSessionId = { "sid-live" },
            clearFileIfMatches = { env.sessionStore.clearIfSessionMatches(it) },
            onMatchedCleared = {
                teardownCount++
                draftsIntact = false
            },
        )
        assertTrue(matchCleared)
        assertEquals(1, teardownCount)
        assertFalse(draftsIntact)
        assertTrue(env.sessionStore.peekResult() is SessionLoadResult.Empty)
    }

    @Test
    fun vaultOnlyWipeFailureStaysSealedUntilRetrySucceedsAndThenRestoresWithoutDeletingStores() = runTest {
        val dir = File(tempDir, "vault-only-wipe-retry").apply { mkdirs() }
        val env = FaultablePersistence(dir)
        val owner = AccountSessionOwner()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val hostedAcct = ordinaryAccount("sid-vault-only").copy(
                hostedKeyring = true,
                storageNamespace = "hosted",
                keyringSubject = Fx.scope.userId,
                keyringOrgId = Fx.scope.orgId,
                keyringVerified = Fx.at(Fx.START_MS),
            )
            assertTrue(env.sessionStore.saveChecked(hostedAcct))
            val vaultPending = AtomicBoolean(false)
            val vault = FakeVault().apply {
                seed()
                wipeFails = true
            }
            val app = object : FakeApp() {
                override fun markVaultWipePending(): Boolean {
                    vaultPending.set(true)
                    return true
                }

                override fun publishStorageError(session: HostedSession, reason: String) {
                    owner.publishStorageError(
                        reason = reason,
                        sealedAccount = AccountNamespaceKey.of(session.origin, session.profile.id, session.storageNamespace),
                    )
                }
            }
            val restored = hostedAcct.toHostedSession()
            val lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = FakeServer(),
                vault = vault,
                app = app,
                restored = restored,
                scope = testScope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf(KeyringOriginPolicy.hostOf(restored.origin)!!),
            )

            // Trigger vault-only wipe failure via device-lock policy change (no WipeJournal entry!).
            lc.changeDeviceLockPolicy { }
            advanceUntilIdle()
            assertTrue("vault wipe failure must mark pending vault wipe", vaultPending.get())
            assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)
            assertTrue("no wipe journal entry needed for vault-only wipe", env.journal.committedEntries().isEmpty())
            assertTrue("local chat/crypto stores must NOT be wiped", app.wipedStores.isEmpty())

            // 1. User taps Retry while vault.wipe() still fails -> stays sealed in STORAGE_ERROR.
            val restoredAccounts = mutableListOf<StoredAccount>()
            val retry1 = StartupSessionLoader.retryRecovery(
                sessionOwner = owner,
                wipeJournal = env.journal,
                clearSessionIfMatches = { env.sessionStore.clearIfSessionMatches(it) },
                wipeStoresVerified = { true },
                inspectStoredSession = { StoredSessionCheck.Absent },
                loadSessionResult = { env.sessionStore.loadResult() },
                restorableForBuild = { it },
                isPausePersistPending = { false },
                isSigningOutPersistPending = { false },
                isVaultWipePending = { vaultPending.get() },
                wipeHostedVaultVerified = { vault.wipe() },
                clearVaultWipePending = { vaultPending.set(false); true },
                onSignedOut = {},
                onRestored = { restoredAccounts += it },
            )
            assertTrue("Retry must stay sealed while vault.wipe() still fails, got $retry1", retry1 is StartupAccountLoadResult.UnverifiedWipe)
            assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)
            assertTrue(restoredAccounts.isEmpty())

            // 2. Vault deletion recovers -> Retry wipes vault, clears pending flag, restores hosted session!
            vault.wipeFails = false
            val retry2 = StartupSessionLoader.retryRecovery(
                sessionOwner = owner,
                wipeJournal = env.journal,
                clearSessionIfMatches = { env.sessionStore.clearIfSessionMatches(it) },
                wipeStoresVerified = { true },
                inspectStoredSession = { StoredSessionCheck.Absent },
                loadSessionResult = { env.sessionStore.loadResult() },
                restorableForBuild = { it },
                isPausePersistPending = { false },
                isSigningOutPersistPending = { false },
                isVaultWipePending = { vaultPending.get() },
                wipeHostedVaultVerified = { vault.wipe() },
                clearVaultWipePending = { vaultPending.set(false); true },
                onSignedOut = {},
                onRestored = {
                    restoredAccounts += it
                    owner.publishSession(it, AccessState.CLASSIFYING)
                },
            )
            assertTrue("Retry must restore hosted session once vault wipe succeeds, got $retry2", retry2 is StartupAccountLoadResult.Restored)
            assertFalse("vault must now be cleanly wiped", vault.hasCachedSubkey())
            assertFalse("pending vault wipe flag must be cleared", vaultPending.get())
            assertEquals("STORAGE_ERROR must clear on recovery", AccessState.CLASSIFYING, owner.snapshot.value.access)
            assertEquals(listOf("sid-vault-only"), restoredAccounts.map { it.sessionId })
            assertTrue("local stores remain untouched", app.wipedStores.isEmpty())
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun failedPolicyVaultWipeWithoutSessionDrainsBeforeSignInAndPreservesNewKeyAcrossRestart() = runTest {
        val dir = File(tempDir, "policy-wipe-no-session").apply { mkdirs() }
        val env = FaultablePersistence(dir)
        val owner = AccountSessionOwner()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val oldKey = ByteArray(32) { 0x11 }
            val newKey = ByteArray(32) { 0x22 }
            val vaultPending = AtomicBoolean(false)
            val server = FakeServer()
            val vault = FakeVault().apply {
                seed(subkey = oldKey)
                wipeFails = true
            }
            val app = object : FakeApp() {
                override fun markVaultWipePending(): Boolean {
                    vaultPending.set(true)
                    return true
                }

                override fun publishStorageError(session: HostedSession, reason: String) {
                    owner.publishStorageError(
                        reason = reason,
                        sealedAccount = AccountNamespaceKey.of(session.origin, session.profile.id, session.storageNamespace),
                    )
                }

                override fun ensureNamespaceCleanBeforeSignIn(session: HostedSession): Boolean {
                    val nsKey = AccountNamespaceKey.of(session.origin, session.profile.id, session.storageNamespace)
                    val ok = StartupSessionLoader.drainPendingVaultWipe(
                        isVaultWipePending = { vaultPending.get() },
                        wipeHostedVaultVerified = { vault.wipe() },
                        clearVaultWipePending = { vaultPending.set(false); true },
                    )
                    if (!ok) owner.publishStorageError(reason = KeyringLifecycle.STORAGE_ERROR_REASON, sealedAccount = nsKey)
                    return ok
                }
            }
            val lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = vault,
                app = app,
                restored = null,
                scope = testScope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf(KeyringOriginPolicy.hostOf(Fx.ORIGIN)!!),
            )
            fun req(isRetry: Boolean = false) = SignInRequest(
                origin = Fx.ORIGIN,
                advert = Fx.advert,
                preflight = AppLinkPreflightResult.Verified,
                browsers = BrowserSelection.Direct(Fx.chrome),
                isRetry = isRetry,
                launcher = { _, _ -> true },
            )

            // 1. Policy wipe fails with no active session -> marker set.
            lc.changeDeviceLockPolicy { }
            advanceUntilIdle()
            assertTrue(vaultPending.get())

            // 2. Sign-in while old vault still cannot be wiped -> stays locked with STORAGE_ERROR.
            assertTrue(lc.beginSignIn(req()))
            advanceUntilIdle()
            assertTrue(lc.deliverCallback(server.callback(newKey)).await())
            advanceUntilIdle()
            assertEquals(KeyringLifecycle.STORAGE_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
            assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)
            assertEquals(0, app.verifyCalls)

            // 3. Vault wipe succeeds -> sign-in drains old vault, clears marker, seals new key.
            vault.wipeFails = false
            assertTrue(lc.beginSignIn(req(isRetry = true)))
            advanceUntilIdle()
            assertTrue(lc.deliverCallback(server.callback(newKey)).await())
            advanceUntilIdle()
            assertTrue(lc.state.value is KeyringUiState.Ready)
            assertFalse("marker cleared before sealing new key", vaultPending.get())
            assertTrue(vault.activeSubkey()!!.contentEquals(newKey))
            assertTrue(env.sessionStore.saveChecked(app.persisted!!.toStoredAccount()))

            // 4. Restart: new key is still cached and NOT wiped.
            val reloaded = StartupSessionLoader.loadAfterJournalDrain(
                sessionOwner = AccountSessionOwner(),
                wipeJournal = env.journal,
                clearSessionIfMatches = { env.sessionStore.clearIfSessionMatches(it) },
                wipeStoresVerified = { true },
                inspectStoredSession = { StoredSessionCheck.Absent },
                loadSessionResult = { env.sessionStore.loadResult() },
                restorableForBuild = { it },
                isPausePersistPending = { false },
                isSigningOutPersistPending = { false },
                isVaultWipePending = { vaultPending.get() },
                wipeHostedVaultVerified = { vault.wipe() },
                clearVaultWipePending = { vaultPending.set(false); true },
            )
            assertTrue(reloaded is StartupAccountLoadResult.Restored)
            assertTrue("new key survives restart intact", vault.hasCachedSubkey())
            assertTrue(vault.activeSubkey()!!.contentEquals(newKey))
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun coldStartRestoredSigningOutDefersInitUntilHostFieldsAssigned() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            lateinit var lc: KeyringLifecycle
            lateinit var hostController: String
            var persistCalls = 0
            val app = object : FakeApp() {
                override fun persistSessionChecked(session: HostedSession): Boolean {
                    persistCalls++
                    // Mirror KyMessagesApp.hostedPort reading both lateinit fields.
                    check(hostController.isNotEmpty() && lc.state.value.toString().isNotEmpty())
                    return super.persistSessionChecked(session)
                }
            }
            val vault = FakeVault().apply { seed() }
            val signingOut = Fx.session("tok-cold-signout").copy(
                sessionId = "sid-cold-signout",
                sessionState = SavedSessionState.SIGNING_OUT,
                reauthRequired = true,
            )
            lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = FakeServer(),
                vault = vault,
                app = app,
                restored = signingOut,
                scope = testScope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf(KeyringOriginPolicy.hostOf(Fx.ORIGIN)!!),
                autoStart = false,
            )
            advanceUntilIdle()
            assertEquals("Init must not run before start()", 0, persistCalls)

            hostController = "assigned"
            lc.start()
            advanceUntilIdle()
            assertTrue("persistSessionChecked ran safely after assignment", persistCalls >= 1)
            assertEquals(KeyringUiState.Idle, lc.state.value)
            assertFalse(vault.hasCachedSubkey())
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun hostedWipeNamespacesIncludePreSwitchOrdinaryNamespace() {
        assertEquals(listOf("hosted", ""), WipeJournalExecutor.namespacesToWipeFor("hosted", hostedKeyring = true))
        assertEquals(listOf(""), WipeJournalExecutor.namespacesToWipeFor("", hostedKeyring = true))
        assertEquals(listOf(""), WipeJournalExecutor.namespacesToWipeFor("", hostedKeyring = false))
    }

    @Test
    fun ordinarySignOutStopsOnFailedSealAndRetriesBeforeQueueingOrRemoving() = runTest {
        val dir = File(tempDir, "ord-signout-seal-failed").apply { mkdirs() }
        val env = FaultablePersistence(dir)
        val owner = AccountSessionOwner()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val acct = ordinaryAccount("sid-seal-fail").copy(keyringClassified = true)
            assertTrue(env.sessionStore.saveChecked(acct))

            var destroyKeyOk = false
            var enqueueCalls = 0
            env.failSessionSave = true
            env.failSignOutMarker = true
            env.failSessionDelete = true

            val controller = SignInController(
                authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                loadSession = { acct },
                saveSession = { if (!env.saveSessionChecked(it)) throw java.io.IOException("disk full") },
                saveSessionChecked = env::saveSessionChecked,
                clearSession = { env.sessionStore.clear() },
                clearSessionIfMatches = env::clearSessionIfMatches,
                enqueueServerLogout = { _, _, _ -> enqueueCalls++; true },
                markSigningOutPersistPending = env::markSignOut,
                clearSigningOutPersistPending = env::clearSignOut,
                destroySessionKey = { if (destroyKeyOk) env.destroySessionKey() else false },
                advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                ioDispatcher = dispatcher,
                scope = testScope,
                sessionOwner = owner,
                confirmationBackoffMs = listOf(60_000L),
                jitterFactor = { 1.0 },
            )
            owner.publishSession(acct, AccessState.ACTIVE)

            // 1. All three seal operations + deletion fail: stays in STORAGE_ERROR, error visible, logout NOT queued!
            controller.signOut()
            assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)
            assertEquals(SignInController.SIGN_OUT_PENDING_REASON, controller.error.value)
            assertEquals("must NOT queue server logout before durable seal succeeds", 0, enqueueCalls)

            // 2. Retry while seal still fails -> remains in STORAGE_ERROR with logout still unqueued.
            controller.retryPendingSignOut()
            testScheduler.runCurrent()
            assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)
            assertEquals(0, enqueueCalls)

            // 3. Once a durable seal (key destruction or marker) succeeds while deletion STILL fails:
            //    sign-out advances to SIGNING_OUT, queues logout, and a restart CANNOT reopen active!
            destroyKeyOk = true
            controller.retryPendingSignOut()
            testScheduler.runCurrent()
            assertEquals(AccessState.SIGNING_OUT, owner.snapshot.value.access)
            assertEquals(1, enqueueCalls)

            val restart = env.restartOffline(AccountSessionOwner(), allowCleanupOnRestart = false)
            assertTrue(
                "restarted session must be unreadable/sealed and never reopen as active, got $restart",
                restart is StartupAccountLoadResult.SessionUnreadable,
            )
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun anotherIssuersAccountDeletesNothingAndOpensOnlyAfterASignOut() = runTest {
        val dir = File(tempDir, "hosted-switch-diff-issuer").apply { mkdirs() }
        val env = FaultablePersistence(dir)
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val oldSession = Fx.session("tok-issuer-a").copy(
                sessionId = "sid-issuer-a",
                storageNamespace = "hosted",
                account = org.kysecurity.messages.core.keyring.lifecycle.KeyringAccount(
                    issuer = "https://id-old.example.test",
                    orgId = "org-old",
                    subject = "sub-old",
                    clientId = Fx.CLIENT,
                ),
            )
            assertTrue(env.sessionStore.saveChecked(oldSession.toStoredAccount()))

            val events = mutableListOf<String>()
            var oldStoresPresent = true
            val app = object : FakeApp() {
                override fun persistSession(session: HostedSession) {
                    events += "persist:${session.sessionId}"
                    assertTrue(env.sessionStore.saveChecked(session.toStoredAccount()))
                    super.persistSession(session)
                }

                override fun clearSessionIfMatches(sessionId: String): Boolean {
                    events += "clear:$sessionId"
                    return env.sessionStore.clearIfSessionMatches(sessionId)
                }

                override fun wipeLocalStoresVerified(session: HostedSession): Boolean {
                    val peeked = env.sessionStore.peekResult()
                    val storedSid = (peeked as? SessionLoadResult.Loaded)?.account?.sessionId
                    events += "wipe:${session.sessionId}:stored=$storedSid"
                    // Mirror KyMessagesApp.hostedPort: refuses to wipe if a newer sessionId is already stored!
                    if (storedSid != null && storedSid != session.sessionId) {
                        return true
                    }
                    oldStoresPresent = false
                    return super.wipeLocalStoresVerified(session)
                }

                override fun recordWipeCommitted(session: HostedSession, accessEnded: Boolean): Boolean {
                    val entry = WipeJournalEntry(
                        sessionId = session.sessionId,
                        origin = session.origin,
                        userId = session.profile.id,
                        storageNamespace = session.storageNamespace,
                        hostedKeyring = true,
                        stage = WipeStage.INTENDED,
                        reason = "hosted_switch",
                        createdAtMs = 1L,
                        confirmed = true,
                    )
                    return env.journal.recordIntended(entry) && env.journal.promoteToCommitted(session.sessionId)
                }

                override fun removeWipeJournalEntry(sessionId: String): Boolean = env.journal.removeEntry(sessionId)
            }
            val server = FakeServer()
            val vault = FakeVault().apply { seed() }
            val lc = KeyringLifecycle(
                clock = { Fx.at(Fx.START_MS) },
                server = server,
                vault = vault,
                app = app,
                restored = oldSession,
                scope = testScope,
                actorDispatcher = dispatcher,
                workDispatcher = dispatcher,
                callbackHosts = setOf(KeyringOriginPolicy.hostOf(Fx.ORIGIN)!!),
            )

            // Sign in with SAME origin and SAME chat userId ("chat-u1") but DIFFERENT issuer (Fx.ISSUER).
            val req = SignInRequest(
                origin = Fx.ORIGIN,
                advert = Fx.advert,
                preflight = AppLinkPreflightResult.Verified,
                browsers = BrowserSelection.Direct(Fx.chrome),
                launcher = { _, _ -> true },
            )
            assertTrue(lc.beginSignIn(req))
            advanceUntilIdle()
            assertTrue(lc.deliverCallback(server.callback()).await())
            advanceUntilIdle()

            assertEquals(KeyringLifecycle.ANOTHER_ACCOUNT_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
            assertTrue("the account on this phone keeps everything", oldStoresPresent)
            assertEquals("sid-issuer-a", (env.sessionStore.peekResult() as SessionLoadResult.Loaded).account.sessionId)
            assertTrue("nothing was deleted or replaced; events=$events", events.isEmpty())

            lc.signOut()
            advanceUntilIdle()
            assertTrue(lc.beginSignIn(req))
            advanceUntilIdle()
            assertTrue(lc.deliverCallback(server.callback()).await())
            advanceUntilIdle()

            assertTrue("expected Ready for new issuer account, got ${lc.state.value}", lc.state.value is KeyringUiState.Ready)
            assertFalse("old issuer's stores MUST be deleted before new session becomes Ready", oldStoresPresent)
            assertTrue("journal cleaned up after verified wipe", env.journal.committedEntries().isEmpty())
            val wipeIdx = events.indexOfFirst { it.startsWith("wipe:sid-issuer-a:") }
            val persistIdx = events.indexOfFirst { it.startsWith("persist:") && it != "persist:sid-issuer-a" }
            assertTrue("old wipe must happen BEFORE persisting replacement session; events=$events", wipeIdx in 0 until persistIdx)
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun sessionStorePrefersNewerValidBaseOverBackupAndRecoversBackupOverDamagedBase() {
        val dir = File(tempDir, "session-bak-order").apply { mkdirs() }
        val file = File(dir, SessionStore.FILENAME)
        val bakFile = File("${file.path}.bak")
        val store = SessionStore(
            file = file,
            sealBytes = { p, _ -> p },
            openBytes = { s, _ -> s },
        )

        val older = ordinaryAccount("sid-older")
        val newer = ordinaryAccount("sid-newer")
        assertTrue(store.saveChecked(older))
        val olderBytes = file.readBytes()

        // 1. Damaged base + valid .bak -> .bak wins.
        bakFile.writeBytes(olderBytes)
        file.writeBytes("""{"authMode":"PASS""".toByteArray(StandardCharsets.UTF_8))
        val recovered = store.peekResult() as SessionLoadResult.Loaded
        assertEquals("sid-older", recovered.account.sessionId)
        assertFalse(bakFile.exists())

        // 2. Newer valid base + leftover older .bak -> newer valid base wins (no rollback).
        assertTrue(store.saveChecked(newer))
        bakFile.writeBytes(olderBytes)
        val current = store.peekResult() as SessionLoadResult.Loaded
        assertEquals("sid-newer", current.account.sessionId)
        assertFalse(bakFile.exists())
    }

    @Test
    fun aSessionCountsAsSavedOnlyOnceTheNewFileIsInPlace() {
        val dir = File(tempDir, "session-move").apply { mkdirs() }
        val file = File(dir, SessionStore.FILENAME)
        var moveFails = false
        val store = SessionStore(
            file = file,
            sealBytes = { p, _ -> p },
            openBytes = { s, _ -> s },
            moveFile = { from, to -> if (moveFails) throw java.io.IOException("not moved") else AtomicFileOps.moveReplacing(from, to) },
        )
        assertTrue(store.saveChecked(ordinaryAccount("sid-older")))
        moveFails = true
        assertFalse(store.saveChecked(ordinaryAccount("sid-newer")))
        assertTrue(runCatching { store.save(ordinaryAccount("sid-newer")) }.isFailure)
        assertEquals("sid-older", store.load()?.sessionId)
        assertEquals(listOf(SessionStore.FILENAME), dir.list()?.toList())

        // What an interrupted save left goes with the next save, and with the session.
        moveFails = false
        val leftovers = listOf(".tmp", ".new", ".bak").map { File(file.path + it) }
        leftovers.forEach { it.writeText("old") }
        assertTrue(store.saveChecked(ordinaryAccount("sid-newer")))
        assertEquals(listOf(SessionStore.FILENAME), dir.list()?.toList())
        leftovers.forEach { it.writeText("old") }
        assertTrue(store.clearIfSessionMatches("sid-newer"))
        assertEquals(emptyList<String>(), dir.list()?.toList())
        File("${file.path}.tmp").writeText("old")
        assertTrue(store.clearIfSessionMatches("sid-newer"))
        assertEquals(emptyList<String>(), dir.list()?.toList())
        // One that can't be deleted is reported.
        File("${file.path}.tmp").apply { mkdirs() }.resolve("x").writeText("x")
        assertFalse(store.clearChecked())
    }

    @Test
    fun aWipeOfTheEncryptionStoreTakesAnUnfinishedSaveAlong() {
        val dir = File(tempDir, "e2ee").apply { mkdirs() }
        val prefix = org.kysecurity.messages.storage.AndroidCryptoStorage.filePrefix("https://chat.example.test", "u-1", "hosted")
        for (name in listOf("state", "picklekey")) for (end in listOf("", ".tmp", ".new", ".bak")) {
            File(dir, "$prefix.$name.sealed$end").writeText("x")
        }
        assertTrue(
            org.kysecurity.messages.storage.AndroidCryptoStorage.wipeVerifiedAt(
                tempDir, "https://chat.example.test", "u-1", "hosted", deleteKeyAlias = {}, hasKeyAlias = { false },
            ),
        )
        assertEquals(emptyList<String>(), dir.list()?.toList())
    }

    // -------------------------------------------------------------------------
    // A sign-out of which nothing could be written survives recovery in the same process
    // -------------------------------------------------------------------------

    private fun FaultablePersistence.failEverySeal(fail: Boolean) {
        failSessionSave = fail
        failSignOutMarker = fail
        failKeyDestroy = fail
    }

    private fun FaultablePersistence.recover(
        owner: AccountSessionOwner,
        onSignedOut: () -> Unit = {},
        onRestored: (StoredAccount) -> Unit,
    ) =
        StartupSessionLoader.retryRecovery(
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
            onSignedOut = onSignedOut,
            onRestored = onRestored,
        )

    // -------------------------------------------------------------------------
    // An account never outlives its session
    // -------------------------------------------------------------------------

    @Test
    fun aRemovedAccountIsGoneAtOnceAlsoWhenItsFirstCleanupFails() = runTest {
        for (case in listOf("journal", "no journal", "denied")) {
            val env = FaultablePersistence(File(tempDir, "ended-$case").apply { mkdirs() })
            val owner = AccountSessionOwner()
            val dispatcher = StandardTestDispatcher(testScheduler)
            val testScope = CoroutineScope(SupervisorJob() + dispatcher)
            var mode = ServerMode.ORDINARY
            roomsStatus = 200
            try {
                val acct = ordinaryAccount("sid-ended")
                assertTrue(case, env.sessionStore.saveChecked(acct))
                val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
                if (case == "denied") mode = ServerMode.DENIED
                env.failSessionDelete = case != "journal"
                env.failStoreWipe = true
                val controller = SignInController(
                    authApi = api,
                    loadSession = { acct },
                    saveSession = { env.saveSessionChecked(it) },
                    saveSessionChecked = env::saveSessionChecked,
                    clearSession = { env.sessionStore.clear() },
                    clearSessionIfMatches = env::clearSessionIfMatches,
                    wipeOrdinaryLocalStoresVerified = { env.wipeStoresVerified(it.origin, it.userId, it.storageNamespace) },
                    markDeniedPersistPending = env::markDenied,
                    clearDeniedPersistPending = env::clearDenied,
                    markWipePersistPending = env::markWipe,
                    clearWipePersistPending = env::clearWipe,
                    inspectStoredSession = env::inspectStored,
                    advertisesKeyring = { _, _ -> mode },
                    ioDispatcher = dispatcher,
                    scope = testScope,
                    sessionOwner = owner,
                    wipeJournal = env.journal.takeIf { case == "journal" },
                )
                advanceUntilIdle()
                if (case != "denied") {
                    assertEquals(case, AccessState.ACTIVE, owner.snapshot.value.access)
                    roomsStatus = 401
                    roomsBody = """{"code":"session_revoked","error":"revoked"}"""
                    suiteAppsStatus = 401
                    suiteAppsBody = roomsBody
                    assertEquals(case, 401, api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", acct.sessionToken).first)
                    advanceUntilIdle()
                }
                assertEquals(case, AccessState.STORAGE_ERROR, owner.snapshot.value.access)
                assertNull(case, controller.account.value)

                // "Retry" on the recovery screen: first it fails again, then it works.
                env.recover(owner) { fail("$case: nothing may come back") }
                assertEquals(case, AccessState.STORAGE_ERROR, owner.snapshot.value.access)
                env.failSessionDelete = false
                env.failStoreWipe = false
                env.recover(owner) { fail("$case: nothing may come back") }
                assertEquals(case, AccessState.NONE, owner.snapshot.value.access)
                assertNull(case, controller.account.value)
                assertEquals(case, SessionLoadResult.Empty, env.sessionStore.peekResult())
            } finally {
                testScope.cancel()
            }
        }
    }

    /** Whoever still holds the old account, also the keyring lifecycle, starts over before NONE is published. */
    @Test
    fun aRecoveryThatEndsWithNobodySignedInSaysSoFirst() {
        val env = FaultablePersistence(File(tempDir, "signed-out").apply { mkdirs() })
        val owner = AccountSessionOwner()
        val seen = mutableListOf<AccessState>()
        val note = { seen += owner.snapshot.value.access; Unit }

        env.recover(owner, onSignedOut = note) { fail("nothing is saved") }
        assertEquals("nothing to recover from", emptyList<AccessState>(), seen)

        owner.publishStorageError("cleanup")
        env.recover(owner, onSignedOut = note) { fail("nothing is saved") }
        assertEquals(listOf(AccessState.STORAGE_ERROR), seen)
        assertEquals(AccessState.NONE, owner.snapshot.value.access)

        // A pause that could not be saved took the key along: "Sign in again" sets the file aside.
        assertTrue(env.sessionStore.saveChecked(ordinaryAccount("sid-paused")))
        assertTrue(env.destroySessionKey())
        owner.publishStorageError("pause")
        StartupSessionLoader.recoverForSignIn(
            sessionOwner = owner,
            wipeJournal = env.journal,
            setSessionAside = { env.sessionStore.setAsideCorrupt() != null },
            onSignedOut = { assertFalse(Thread.holdsLock(owner.persistenceLock)); note() },
        ) { env.recover(owner, onSignedOut = note) { fail("it cannot be opened") } }
        assertEquals(listOf(AccessState.STORAGE_ERROR, AccessState.STORAGE_ERROR), seen)
        assertEquals(AccessState.NONE, owner.snapshot.value.access)

        // A session that opens again replaces the controller itself.
        val back = ordinaryAccount("sid-back")
        assertTrue(env.sessionStore.saveChecked(back))
        owner.publishStorageError("locked")
        var restored: StoredAccount? = null
        env.recover(owner, onSignedOut = note) { restored = it }
        assertEquals("sid-back", restored?.sessionId)
        assertEquals(2, seen.size)
    }

    @Test
    fun recoveryRestoresAnUnsavedOrdinarySignOutOnlyAsSigningOut() = runTest {
        val env = FaultablePersistence(File(tempDir, "ord-pending").apply { mkdirs() })
        val owner = AccountSessionOwner()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        val queued = mutableListOf<String>()
        val seen = mutableListOf<AccessState>()
        fun controller(restored: StoredAccount) = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { restored },
            saveSession = { if (!env.saveSessionChecked(it)) throw java.io.IOException("disk full") },
            saveSessionChecked = env::saveSessionChecked,
            clearSession = { env.sessionStore.clear() },
            clearSessionIfMatches = env::clearSessionIfMatches,
            enqueueServerLogout = { _, _, token -> queued += token; true },
            markSigningOutPersistPending = env::markSignOut,
            clearSigningOutPersistPending = env::clearSignOut,
            destroySessionKey = env::destroySessionKey,
            advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
            ioDispatcher = dispatcher,
            scope = testScope,
            sessionOwner = owner,
            confirmationBackoffMs = listOf(60_000L),
            jitterFactor = { 1.0 },
        )
        try {
            val acct = ordinaryAccount("sid-pending")
            assertTrue(env.sessionStore.saveChecked(acct))
            val first = controller(acct)
            owner.publishSession(acct, AccessState.ACTIVE)
            env.failEverySeal(true)
            first.signOut()
            assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)

            // Retry, unlock or resume: the file is readable and still says active.
            assertEquals(SavedSessionState.ACTIVE, (env.sessionStore.peekResult() as SessionLoadResult.Loaded).account.sessionState)
            var restored: StoredAccount? = null
            env.recover(owner) { restored = it }
            assertEquals(SavedSessionState.SIGNING_OUT, restored!!.sessionState)
            controller(restored!!)
            seen += owner.snapshot.value.access
            testScheduler.runCurrent()
            seen += owner.snapshot.value.access
            assertEquals("nothing is sent before it is saved", emptyList<String>(), queued)
            assertTrue(owner.isSignOutPending("sid-pending"))

            env.failEverySeal(false)
            testScheduler.advanceTimeBy(60_001)
            testScheduler.runCurrent()
            assertEquals(listOf(AccessState.SIGNING_OUT, AccessState.SIGNING_OUT), seen)
            assertEquals(listOf("tok-ord-1"), queued)
            assertEquals(AccessState.NONE, owner.snapshot.value.access)
            assertEquals(SessionLoadResult.Empty, env.sessionStore.peekResult())
            assertFalse(owner.hasPendingSignOut())

            // The first controller's own retry must not write the old session again, also not in a later error.
            owner.publishStorageError("another problem")
            first.retryPendingSignOut()
            testScheduler.advanceTimeBy(120_000)
            testScheduler.runCurrent()
            assertEquals(SessionLoadResult.Empty, env.sessionStore.peekResult())
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun aSecondSignOutGoesOnWithTheOneThatCouldNotBeSaved() = runTest {
        // How the person or the app leaves the screen that still owes a sign-out.
        val ways = mapOf<String, (SignInController) -> Unit>(
            "sign out again" to { it.signOut() },
            "demo" to {
                it.enterDemo()
                it.signOut()
            },
            "keyring lifecycle without a session" to { it.publishHostedAccount(null) },
        )
        for ((idx, way) in ways.entries.withIndex()) {
            val env = FaultablePersistence(File(tempDir, "ord-twice-$idx").apply { mkdirs() })
            val owner = AccountSessionOwner()
            val dispatcher = StandardTestDispatcher(testScheduler)
            val testScope = CoroutineScope(SupervisorJob() + dispatcher)
            val queued = mutableListOf<String>()
            var hostedSignOuts = 0
            try {
                val acct = ordinaryAccount("sid-twice")
                assertTrue(env.sessionStore.saveChecked(acct))
                val controller = SignInController(
                    authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                    loadSession = { acct },
                    saveSession = { if (!env.saveSessionChecked(it)) throw java.io.IOException("disk full") },
                    saveSessionChecked = env::saveSessionChecked,
                    clearSession = { env.sessionStore.clear() },
                    clearSessionIfMatches = env::clearSessionIfMatches,
                    enqueueServerLogout = { _, _, token -> queued += token; true },
                    markSigningOutPersistPending = env::markSignOut,
                    clearSigningOutPersistPending = env::clearSignOut,
                    destroySessionKey = env::destroySessionKey,
                    advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
                    hosted = object : org.kysecurity.messages.HostedSessionOwner {
                        override fun onRejection(rejection: AuthenticatedRejection) = Unit
                        override fun signOut() { hostedSignOuts++ }
                        override fun adopt(account: StoredAccount) = Unit
                    },
                    ioDispatcher = dispatcher,
                    scope = testScope,
                    sessionOwner = owner,
                    confirmationBackoffMs = listOf(60_000L),
                    jitterFactor = { 1.0 },
                )
                owner.publishSession(acct, AccessState.ACTIVE)
                env.failEverySeal(true)
                controller.signOut()

                repeat(2) {
                    way.value(controller)
                    testScheduler.runCurrent()
                    assertEquals(way.key, AccessState.STORAGE_ERROR, owner.snapshot.value.access)
                    assertTrue(way.key, owner.isSignOutPending("sid-twice"))
                    assertEquals(way.key, SignInController.SIGN_OUT_PENDING_REASON, controller.error.value)
                    assertNull(way.key, controller.account.value)
                    assertTrue("${way.key}: the saved session stays", env.sessionStore.peekResult() is SessionLoadResult.Loaded)
                }
                assertEquals(way.key, emptyList<String>(), queued)
                assertEquals("${way.key}: not the keyring's sign-out", 0, hostedSignOuts)

                env.failEverySeal(false)
                controller.signOut()
                testScheduler.runCurrent()
                assertEquals(way.key, listOf("tok-ord-1"), queued)
                assertEquals(way.key, AccessState.NONE, owner.snapshot.value.access)
                assertEquals(way.key, SessionLoadResult.Empty, env.sessionStore.peekResult())
                assertFalse(way.key, owner.hasPendingSignOut())
            } finally {
                testScope.cancel()
            }
        }
    }

    @Test
    fun recoveryWithoutASavedSessionStillFinishesTheSignOut() {
        val env = FaultablePersistence(File(tempDir, "ord-pending-empty").apply { mkdirs() })
        val owner = AccountSessionOwner()
        val signingOut = ordinaryAccount("sid-pending").copy(sessionState = SavedSessionState.SIGNING_OUT, reauthRequired = true)
        owner.recordPendingSignOut(signingOut.sessionId, signingOut)
        owner.publishStorageError("not saved")

        var restored: StoredAccount? = null
        env.recover(owner) { restored = it }

        assertEquals(signingOut, restored)
        assertTrue(owner.isSignOutPending("sid-pending"))
        assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)
    }

    /** An ordinary sign-out keeps the stores; a confirmed removal must delete them whichever ends first. */
    @Test
    fun aSignOutThatEndsFirstNeverCancelsAConfirmedWipe() = runBlocking {
        for (moment in listOf("before the entry", "after the entry")) {
            for (storesFail in listOf(false, true)) {
                val case = "$moment, stores fail: $storesFail"
                val env = FaultablePersistence(File(tempDir, "ord-race-${case.hashCode()}").apply { mkdirs() })
                val acct = ordinaryAccount("sid-race")
                assertTrue(env.sessionStore.saveChecked(acct))
                val owner = AccountSessionOwner()
                owner.publishSession(acct, AccessState.PAUSED)
                fun signOutEnds() {
                    owner.publishSigningOut(acct.sessionId, acct)
                    assertTrue(env.clearSessionIfMatches(acct.sessionId))
                    owner.finishToNone(acct.sessionId)
                }
                if (moment == "before the entry") signOutEnds()
                env.failStoreWipe = storesFail
                val done = env.confirmedWipe(owner, acct) { if (moment == "after the entry") signOutEnds() }

                assertEquals(case, !storesFail, done)
                assertEquals(case, AccessState.NONE, owner.snapshot.value.access)
                assertEquals(case, storesFail, env.journal.hasCommittedEntryFor(AccountNamespaceKey.of(acct)))
                if (storesFail) {
                    assertFalse("$case: no sign-in before the stores are gone", env.cleanBeforeSignIn(acct))
                    env.failStoreWipe = false
                    assertTrue(case, env.cleanBeforeSignIn(acct))
                }
                assertEquals(case, listOf("${acct.origin}|${acct.userId}|"), env.wipedNamespaces.toList())
                assertFalse(case, env.journal.hasCommittedEntryFor(AccountNamespaceKey.of(acct)))
            }
        }
    }

    @Test
    fun aLateConfirmedWipeLeavesAnotherSessionAlone() = runBlocking {
        val other = ordinaryAccount("sid-new")
        for (now in listOf(other, other.copy(userId = "u-2"))) {
            for (journalFails in listOf(false, true)) {
                val case = "${now.userId}, journal fails: $journalFails"
                val env = FaultablePersistence(File(tempDir, "ord-late-${case.hashCode()}").apply { mkdirs() })
                assertTrue(env.sessionStore.saveChecked(now))
                val owner = AccountSessionOwner()
                owner.publishSession(now, AccessState.ACTIVE)
                env.failJournalWrite = journalFails
                env.failWipeMarker = journalFails
                val before = owner.snapshot.value

                val done = env.confirmedWipe(owner, ordinaryAccount("sid-old"), teardown = { fail("$case: it is open") })

                assertTrue(case, done)
                assertEquals(case, before, owner.snapshot.value)
                assertEquals(case, now.sessionId, (env.sessionStore.peekResult() as SessionLoadResult.Loaded).account.sessionId)
                // The same account signed in again owns the stores; another one doesn't use them.
                val wiped = if (now.userId == "u-1") emptyList() else listOf("$origin|u-1|")
                assertEquals(case, wiped, env.wipedNamespaces.toList())
            }
        }
    }

    @Test
    fun aConfirmedWipeAlsoEndsAnUnsavedSignOutOfItsSession() = runBlocking {
        val env = FaultablePersistence(File(tempDir, "ord-wipe-pending").apply { mkdirs() })
        val acct = ordinaryAccount("sid-both")
        assertTrue(env.sessionStore.saveChecked(acct))
        val owner = AccountSessionOwner()
        owner.publishSession(acct, AccessState.PAUSED)
        val done = env.confirmedWipe(owner, acct) {
            owner.recordPendingSignOut(acct.sessionId)
            owner.publishSigningOut(acct.sessionId, acct)
        }
        assertTrue(done)
        assertEquals(AccessState.NONE, owner.snapshot.value.access)
        assertFalse("or no sign-in would ever be allowed again", owner.hasUnfinishedSignOut())
    }

    @Test
    fun aConfirmedWipeThatCannotBeRecordedDeletesAtOnce() = runBlocking {
        for (failsAt in listOf("intended", "committed")) {
            val env = FaultablePersistence(File(tempDir, "ord-unrecorded-$failsAt").apply { mkdirs() })
            val acct = ordinaryAccount("sid-gone")
            assertTrue(env.sessionStore.saveChecked(acct))
            val owner = AccountSessionOwner()
            owner.publishSession(acct, AccessState.ACTIVE)
            env.failWipeMarker = true
            env.failJournalWrite = failsAt == "intended"
            var closed = false

            val done = env.confirmedWipe(
                owner,
                acct,
                teardown = { closed = true },
                storesTried = {
                    assertTrue("$failsAt: closed before anything is deleted", closed)
                    assertEquals(failsAt, AccessState.WIPING, owner.snapshot.value.access)
                },
                afterIntended = { env.failJournalWrite = true },
            )

            assertFalse(failsAt, done)
            assertEquals(failsAt, AccessState.STORAGE_ERROR, owner.snapshot.value.access)
            assertEquals(failsAt, listOf("$origin|u-1|"), env.wipedNamespaces.toList())
            assertFalse(failsAt, env.sessionFile.exists())
            assertTrue(failsAt, owner.unrecordedWipes().isEmpty())

            env.failJournalWrite = false
            assertEquals(failsAt, StartupAccountLoadResult.Empty, env.recover(owner) { fail("$failsAt: opened again") })
            assertEquals(failsAt, AccessState.NONE, owner.snapshot.value.access)
            assertTrue(failsAt, env.journal.committedEntries().isEmpty())
        }
    }

    @Test
    fun aConfirmedWipeThatCanNeitherBeRecordedNorFinishedIsFinishedByTheNextRecovery() = runBlocking {
        val env = FaultablePersistence(File(tempDir, "ord-kept").apply { mkdirs() })
        val acct = ordinaryAccount("sid-gone")
        assertTrue(env.sessionStore.saveChecked(acct))
        val owner = AccountSessionOwner()
        owner.publishSession(acct, AccessState.PAUSED)
        env.failJournalWrite = true
        env.failWipeMarker = true
        env.failStoreWipe = true

        assertFalse(env.confirmedWipe(owner, acct))
        assertEquals(listOf("sid-gone"), owner.unrecordedWipes().map { it.sessionId })

        // Fails again: nobody is signed out, nothing is forgotten.
        env.recover(owner) { fail("opened again") }
        assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)
        assertEquals(1, owner.unrecordedWipes().size)

        // Works without a record too.
        env.failStoreWipe = false
        assertEquals(StartupAccountLoadResult.Empty, env.recover(owner) { fail("opened again") })
        assertEquals(AccessState.NONE, owner.snapshot.value.access)
        assertEquals(listOf("$origin|u-1|"), env.wipedNamespaces.toList())
        assertTrue(owner.unrecordedWipes().isEmpty())
    }

    @Test
    fun aKeptRemovalNeverTouchesTheStoresOfANewerSessionOfTheSameAccount() = runBlocking {
        for (way in listOf("recovery", "unlock", "sign-in")) {
            val env = FaultablePersistence(File(tempDir, "ord-kept-$way").apply { mkdirs() })
            val acct = ordinaryAccount("sid-gone")
            assertTrue(env.sessionStore.saveChecked(acct))
            val owner = AccountSessionOwner()
            owner.publishSession(acct, AccessState.PAUSED)
            env.failJournalWrite = true
            env.failWipeMarker = true
            env.failStoreWipe = true
            assertFalse(way, env.confirmedWipe(owner, acct))
            assertEquals(way, 1, owner.unrecordedWipes().size)

            env.failStoreWipe = false
            val newer = ordinaryAccount("sid-new")
            assertTrue(way, env.sessionStore.saveChecked(newer))
            if (way == "unlock") owner.publishSession(newer, AccessState.ACTIVE)
            if (way == "sign-in") {
                val clean = WipeJournalExecutor.ensureNamespaceCleanBeforeSignIn(
                    journal = env.journal,
                    key = AccountNamespaceKey.of(newer),
                    wipeStoresVerified = { e -> env.wipeStoresVerified(e.origin, e.userId, e.storageNamespace) },
                    inspectStoredSession = env::inspectStored,
                    clearSessionIfMatches = env::clearSessionIfMatches,
                    loadFallbackPendingWipes = owner::unrecordedWipes,
                    clearFallbackPendingWipe = { sid -> owner.forgetUnrecordedWipe(sid); true },
                )
                assertTrue(way, clean)
            } else {
                env.recover(owner) { assertEquals(way, "sid-new", it.sessionId) }
            }

            assertTrue(way, env.wipedNamespaces.isEmpty())
            assertEquals(way, "sid-new", (env.sessionStore.peekResult() as SessionLoadResult.Loaded).account.sessionId)
            assertTrue(way, owner.unrecordedWipes().isEmpty())
        }
    }

    @Test
    fun aConfirmedWipeWithoutARecordIsKeptWhileTheKeyStays() = runBlocking {
        val env = FaultablePersistence(File(tempDir, "ord-key-stays").apply { mkdirs() })
        val acct = ordinaryAccount("sid-gone")
        assertTrue(env.sessionStore.saveChecked(acct))
        val owner = AccountSessionOwner()
        owner.publishSession(acct, AccessState.PAUSED)
        env.failJournalWrite = true
        env.failWipeMarker = true
        env.failKeyDestroy = true

        assertFalse(env.confirmedWipe(owner, acct))

        assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)
        assertTrue(env.wipedNamespaces.isEmpty())
        assertTrue("the next start asks the server again", env.sessionStore.peekResult() is SessionLoadResult.Loaded)
        assertEquals("and without one, the next recovery finishes it", listOf("sid-gone"), owner.unrecordedWipes().map { it.sessionId })
    }

    /** What can fail while an account is closed, one bit each. */
    private enum class Fault(val set: FaultablePersistence.(Boolean) -> Unit) {
        SESSION_SAVE({ failSessionMove = it }),
        SESSION_DELETE({ failSessionDelete = it }),
        KEY_DESTROY({ failKeyDestroy = it }),
        STATE_MARKER({
            failPauseMarker = it
            failSignOutMarker = it
        }),
        WIPE_MARKER({ failWipeMarker = it }),
        JOURNAL_WRITE({ failJournalWrite = it }),
        STORES({ failStoreWipe = it }),
    }

    private fun everySetOfFaults(): List<Set<Fault>> =
        (0 until (1 shl Fault.entries.size)).map { bits -> Fault.entries.filter { bits and (1 shl it.ordinal) != 0 }.toSet() }

    private fun FaultablePersistence.failOnly(faults: Set<Fault>) = Fault.entries.forEach { it.set(this, it in faults) }

    private fun FaultablePersistence.remembers(owner: AccountSessionOwner, sessionId: String): Boolean =
        ((journal.loadResult() as WipeJournalLoadResult.Loaded).entries.filter { it.mustResolveOnStartup } + wipeMarkers.values + owner.unrecordedWipes())
            .any { it.sessionId == sessionId }

    /** A pause of which only the key's destruction worked: the file stays, and nobody can read it. */
    private fun FaultablePersistence.pauseByDestroyingTheKey(acct: StoredAccount) {
        failOnly(setOf(Fault.SESSION_SAVE, Fault.STATE_MARKER))
        val sealed = org.kysecurity.messages.core.keyring.SessionSeal.sealBeforeChange(
            intent = org.kysecurity.messages.core.keyring.SealIntent.PAUSE,
            persistPrimary = { saveSessionChecked(acct) },
            persistFallbackMarker = { markPause(acct.sessionId) },
            destroySessionKey = ::destroySessionKey,
        )
        assertEquals(org.kysecurity.messages.core.keyring.SealOutcome.SealedByKeyDestruction, sealed)
        assertTrue(sessionStore.savedSessionKeyIsGone())
    }

    /** Every cell: the stores are gone, or something still remembers that they must go. */
    @Test
    fun everyOrdinaryRemovalEndsWithTheStoresGoneOrRemembered() = runBlocking {
        var cell = 0
        for (before in listOf("open", "paused", "paused without its key", "signed out")) {
            for (faults in everySetOfFaults()) {
                val case = "$before, $faults"
                val env = FaultablePersistence(File(tempDir, "ord-cell-${cell++}").apply { mkdirs() })
                val acct = ordinaryAccount("sid-cell")
                val stores = "$origin|u-1|"
                assertTrue(env.sessionStore.saveChecked(acct))
                val owner = AccountSessionOwner()
                env.openAccount = { owner.snapshot.value.account }
                owner.publishSession(acct, if (before == "open") AccessState.ACTIVE else AccessState.PAUSED)
                if (before == "paused without its key") {
                    env.pauseByDestroyingTheKey(acct)
                }
                if (before == "signed out") {
                    owner.publishSigningOut(acct.sessionId, acct)
                    assertTrue(case, env.clearSessionIfMatches(acct.sessionId))
                    owner.finishToNone(acct.sessionId)
                    assertTrue("$case: a sign-out keeps them", env.wipedNamespaces.isEmpty())
                }
                env.failOnly(faults)

                val done = env.confirmedWipe(owner, acct)

                assertTrue(case, stores in env.wipedNamespaces || env.remembers(owner, acct.sessionId))
                if (done) assertTrue(case, stores in env.wipedNamespaces)
                if (Fault.STORES in faults) assertTrue(case, env.remembers(owner, acct.sessionId))
                if (env.cleanBeforeSignIn(acct, owner)) assertTrue("$case: no sign-in to it before", stores in env.wipedNamespaces)
                // The storage still fails.
                env.recover(owner) { fail("$case: opened again") }
                assertTrue(case, stores in env.wipedNamespaces || env.remembers(owner, acct.sessionId))
                // It works again.
                env.failOnly(emptySet())
                env.recover(owner) { fail("$case: opened again") }
                assertTrue(case, stores in env.wipedNamespaces)
                assertFalse(case, env.remembers(owner, acct.sessionId))
                assertEquals(case, SessionLoadResult.Empty, env.sessionStore.peekResult())
                assertEquals(case, AccessState.NONE, owner.snapshot.value.access)
                assertTrue(case, env.cleanBeforeSignIn(acct, owner))
            }
        }
    }

    /** The same for a hosted account, whose own sign-out deletes its stores too. */
    @Test
    fun everyHostedRemovalEndsWithTheStoresGoneOrRemembered() = runTest(timeout = 5.minutes) { // 640 cells with real files
        var cell = 0
        for ((action, keyless) in listOf("revoked" to false, "revoked" to true, "signed out" to false, "signed out" to true, "signed out, then revoked" to false)) {
            for (faults in everySetOfFaults()) {
                val case = "$action, keyless: $keyless, $faults"
                val env = FaultablePersistence(File(tempDir, "host-cell-${cell++}").apply { mkdirs() })
                val owner = AccountSessionOwner()
                val dispatcher = StandardTestDispatcher(testScheduler)
                val scope = CoroutineScope(dispatcher + SupervisorJob())
                try {
                    val sess = hostedSession("sid-cell")
                    val acct = sess.toStoredAccount()
                    val stores = "${sess.origin}|u-1|${sess.storageNamespace}"
                    assertTrue(env.sessionStore.saveChecked(acct))
                    owner.publishSession(acct, AccessState.ACTIVE)
                    env.openAccount = { owner.snapshot.value.account }
                    val lc = KeyringLifecycle(
                        server = FakeServer().apply {
                            profileResult = sess.profile
                            check = SessionCheck.REVOKED
                        },
                        vault = FakeVault().apply { seed(Fx.scope, Fx.subkey) },
                        app = env.hostedPort(owner, FakeApp().apply { persisted = sess }),
                        restored = sess, scope = scope, actorDispatcher = dispatcher, workDispatcher = dispatcher,
                        callbackHosts = setOf("chat.example.test"), confirmationBackoffMs = listOf(60_000L), jitterFactor = { 1.0 }, clock = { Fx.at(Fx.START_MS) },
                    )
                    lc.unlock()
                    testScheduler.runCurrent()
                    assertTrue(case, lc.state.value is KeyringUiState.Ready)
                    if (keyless) env.pauseByDestroyingTheKey(acct)
                    env.failOnly(faults)

                    if (action != "revoked") {
                        lc.signOut()
                        testScheduler.runCurrent()
                    }
                    if (action != "signed out") {
                        val revoked = AuthResponseClassifier.verifyHttpError(
                            401, "application/json", """{"code":"session_revoked","error":"revoked"}""",
                        )!!
                        for (path in listOf("/api/v1/rooms", ConfirmEndpoint.SUITE_APPS.path)) {
                            lc.onRejection(origin = sess.origin, token = sess.token, rejection = revoked, path = path)
                            testScheduler.runCurrent()
                        }
                    }

                    // An own sign-out that couldn't be saved is remembered as such, and asks for the removal again.
                    fun safe() = stores in env.wipedNamespaces || env.remembers(owner, sess.sessionId) || owner.hasUnfinishedSignOut()
                    assertTrue(case, safe())
                    if (Fault.STORES in faults) assertFalse(case, stores in env.wipedNamespaces)
                    fun recover() {
                        env.recover(owner) { restored -> assertEquals(case, SavedSessionState.SIGNING_OUT, restored.sessionState) }
                        testScheduler.advanceTimeBy(60_001)
                        testScheduler.runCurrent()
                    }
                    recover() // the storage still fails
                    assertTrue(case, safe())
                    env.failOnly(emptySet())
                    recover()
                    assertTrue(case, stores in env.wipedNamespaces)
                    assertFalse(case, env.remembers(owner, sess.sessionId))
                    assertEquals(case, SessionLoadResult.Empty, env.sessionStore.peekResult())
                } finally {
                    scope.cancel()
                }
            }
        }
    }

    private val pauseFaults = listOf(Fault.SESSION_SAVE, Fault.STATE_MARKER, Fault.KEY_DESTROY)

    private fun everySetOfPauseFaults(): List<Set<Fault>> =
        (0 until (1 shl pauseFaults.size)).map { bits -> pauseFaults.filterIndexed { i, _ -> bits and (1 shl i) != 0 }.toSet() }

    /** What the next recovery makes of a pause: closed, and with the marker unless only the key's destruction worked. */
    private fun assertPauseRestored(case: String, result: StartupAccountLoadResult, faults: Set<Fault>, pending: String?): StoredAccount? {
        if (Fault.SESSION_SAVE in faults && Fault.STATE_MARKER in faults && Fault.KEY_DESTROY !in faults) {
            assertTrue(case, result is StartupAccountLoadResult.SessionUnreadable)
            return null
        }
        val account = (result as StartupAccountLoadResult.Restored).account
        assertEquals(case, SavedSessionState.PAUSED, account.sessionState)
        assertTrue(case, account.reauthRequired)
        assertEquals(case, pending, account.pendingRevocationEndpoint)
        return account
    }

    private fun FaultablePersistence.pauseController(owner: AccountSessionOwner, api: AuthApi, restored: StoredAccount, scope: CoroutineScope, io: kotlinx.coroutines.CoroutineDispatcher) =
        SignInController(
            authApi = api,
            loadSession = { restored },
            saveSession = { check(saveSessionChecked(it)) },
            saveSessionChecked = ::saveSessionChecked,
            clearSession = { sessionStore.clear() },
            clearSessionIfMatches = ::clearSessionIfMatches,
            markPausePersistPending = ::markPause,
            clearPausePersistPending = ::clearPause,
            markSigningOutPersistPending = ::markSignOut,
            clearSigningOutPersistPending = ::clearSignOut,
            destroySessionKey = ::destroySessionKey,
            inspectStoredSession = ::inspectStored,
            enqueueServerLogout = { _, _, _ -> true },
            advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
            ioDispatcher = io,
            scope = scope,
            sessionOwner = owner,
            confirmationBackoffMs = listOf(60_000L),
            jitterFactor = { 1.0 },
        )

    /** Every cell: no recovery opens the session again before the server's answer, whatever could be saved. */
    @Test
    fun everyOrdinaryPauseHoldsWhateverCouldBeSaved() = runTest(timeout = 5.minutes) {
        var cell = 0
        for (code in listOf("session_expired", "session_revoked")) for (faults in everySetOfPauseFaults()) {
            val case = "$code, $faults"
            val pending = "/api/v1/rooms".takeIf { code == "session_revoked" }
            val env = FaultablePersistence(File(tempDir, "ord-pause-cell-${cell++}").apply { mkdirs() })
            val owner = AccountSessionOwner()
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            meStatus = 503
            suiteAppsStatus = 503
            roomsStatus = 401
            roomsBody = """{"code":"$code","error":"no"}"""
            try {
                val acct = ordinaryAccount("sid-cell")
                assertTrue(env.sessionStore.saveChecked(acct))
                val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
                fun refuse() = api.sendAuthenticatedJson(origin, "/api/v1/rooms", "GET", acct.sessionToken)
                val first = env.pauseController(owner, api, acct, scope, dispatcher)
                testScheduler.runCurrent()
                assertTrue(case, owner.snapshot.value.isActive)
                env.failOnly(faults)
                refuse()
                assertFalse(case, owner.snapshot.value.isActive)

                // Recovery while the storage still fails, as on Retry or an unlock.
                if (owner.snapshot.value.access != AccessState.STORAGE_ERROR) owner.publishStorageError("retry")
                var restored = assertPauseRestored(case, env.recover(owner) {}, faults, pending)
                first.retire()
                if (restored == null) continue
                val second = env.pauseController(owner, api, restored, scope, dispatcher)
                testScheduler.runCurrent()
                assertEquals(case, AccessState.PAUSED, owner.snapshot.value.access)
                refuse() // the same answer again changes nothing
                assertEquals(case, AccessState.PAUSED, owner.snapshot.value.access)
                testScheduler.advanceTimeBy(60_001)
                testScheduler.runCurrent()
                assertEquals(case, AccessState.PAUSED, owner.snapshot.value.access)

                env.failOnly(emptySet())
                refuse() // nothing about the pause is new, but now it is saved
                assertNull(case, owner.unsavedPause("sid-cell"))
                restored = assertPauseRestored(case, env.restartOffline(), emptySet(), pending)
                assertEquals(case, SavedSessionState.PAUSED, (env.sessionStore.peekResult() as SessionLoadResult.Loaded).account.sessionState)

                // Only the server ends it, also in the memory.
                second.retire()
                owner.keepUnsavedPause(restored!!)
                meStatus = 200
                suiteAppsStatus = 200
                suiteAppsBody = """{"apps":[]}"""
                env.pauseController(owner, api, owner.snapshot.value.account!!, scope, dispatcher)
                testScheduler.runCurrent()
                assertTrue(case, owner.snapshot.value.isActive)
                assertNull(case, owner.unsavedPause("sid-cell"))
                assertEquals(
                    case, SavedSessionState.ACTIVE,
                    (env.restartOffline(owner) as StartupAccountLoadResult.Restored).account.sessionState,
                )
            } finally {
                scope.cancel()
            }
        }
    }

    @Test
    fun everyHostedPauseHoldsWhateverCouldBeSaved() = runTest(timeout = 5.minutes) {
        var cell = 0
        for (code in listOf("session_expired", "session_revoked")) for (faults in everySetOfPauseFaults()) {
            val case = "$code, $faults"
            val pending = "/api/v1/rooms".takeIf { code == "session_revoked" }
            val env = FaultablePersistence(File(tempDir, "host-pause-cell-${cell++}").apply { mkdirs() })
            val owner = AccountSessionOwner()
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            val vault = FakeVault().apply { seed(Fx.scope, Fx.subkey) }
            val sess = hostedSession("sid-cell")
            val server = FakeServer().apply {
                profileResult = sess.profile
                check = SessionCheck.TRANSIENT_ERROR
            }
            fun lifecycle(restored: HostedSession) = KeyringLifecycle(
                server = server, vault = vault, app = env.hostedPort(owner, FakeApp().apply { persisted = restored }),
                restored = restored, scope = scope, actorDispatcher = dispatcher, workDispatcher = dispatcher,
                callbackHosts = setOf("chat.example.test"), confirmationBackoffMs = listOf(60_000L), jitterFactor = { 1.0 }, clock = { Fx.at(Fx.START_MS) },
            )
            try {
                assertTrue(env.sessionStore.saveChecked(sess.toStoredAccount()))
                owner.publishSession(sess.toStoredAccount(), AccessState.ACTIVE)
                val refusal = AuthResponseClassifier.verifyHttpError(401, "application/json", """{"code":"$code","error":"no"}""")!!
                fun KeyringLifecycle.refuse() {
                    onRejection(origin = sess.origin, token = sess.token, rejection = refusal, path = "/api/v1/rooms")
                    testScheduler.runCurrent()
                }
                val first = lifecycle(sess)
                first.unlock()
                testScheduler.runCurrent()
                assertTrue(case, first.state.value is KeyringUiState.Ready)
                server.profileError = java.io.IOException("offline")
                env.failOnly(faults)
                first.refuse()
                assertFalse(case, first.state.value is KeyringUiState.Ready)

                if (owner.snapshot.value.access != AccessState.STORAGE_ERROR) owner.publishStorageError("retry")
                val restored = assertPauseRestored(case, env.recover(owner) {}, faults, pending)
                first.retire()
                if (restored == null) continue
                val second = lifecycle(restored.toHostedSession())
                testScheduler.runCurrent()
                second.unlock()
                testScheduler.runCurrent()
                assertTrue(case, second.state.value is KeyringUiState.Locked)
                second.refuse() // a pause that is already known is not a new storage error
                assertNotEquals(case, KeyringLifecycle.STORAGE_ERROR_CODE, (second.state.value as KeyringUiState.Locked).errorCode)

                env.failOnly(emptySet())
                second.refuse() // nothing about the pause is new, but now it is saved
                assertNull(case, owner.unsavedPause("sid-cell"))
                assertPauseRestored(case, env.restartOffline(), emptySet(), pending)

                // Only the server ends it, also in the memory.
                owner.keepUnsavedPause(restored)
                server.profileError = null
                server.check = SessionCheck.VALID
                second.refreshProfile()
                testScheduler.advanceTimeBy(60_001)
                testScheduler.runCurrent()
                assertTrue("$case: ${second.state.value}", second.state.value is KeyringUiState.Ready)
                assertNull(case, owner.unsavedPause("sid-cell"))
                assertEquals(
                    case, SavedSessionState.ACTIVE,
                    (env.restartOffline(owner) as StartupAccountLoadResult.Restored).account.sessionState,
                )
            } finally {
                scope.cancel()
            }
        }
    }

    /** The controller saves what either kind of account could not, and never over anything newer. */
    @Test
    fun anUnsavedPauseIsSavedLaterButNeverOverSomethingNewer() = runTest {
        for (case in listOf("saved", "signed out", "another session", "gone")) {
            val env = FaultablePersistence(File(tempDir, "later-$case").apply { mkdirs() })
            val owner = AccountSessionOwner()
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            meStatus = 503
            try {
                val acct = ordinaryAccount("sid-later")
                val paused = acct.copy(
                    sessionState = SavedSessionState.PAUSED, reauthRequired = true, pendingRevocationEndpoint = "/api/v1/rooms",
                )
                assertTrue(env.sessionStore.saveChecked(acct))
                val api = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true)
                val controller = env.pauseController(owner, api, acct, scope, dispatcher)
                testScheduler.runCurrent()
                owner.publishStorageError("full")
                owner.keepUnsavedPause(paused)
                env.failOnly(setOf(Fault.SESSION_SAVE, Fault.STATE_MARKER, Fault.KEY_DESTROY))
                controller.schedulePausePersistRetry()
                testScheduler.advanceTimeBy(180_001)
                testScheduler.runCurrent()
                assertEquals(case, paused, owner.unsavedPause("sid-later"))

                env.failOnly(emptySet())
                when (case) {
                    "signed out" -> {
                        assertTrue(env.sessionStore.saveChecked(acct.copy(sessionState = SavedSessionState.SIGNING_OUT, reauthRequired = true)))
                        owner.recordPendingSignOut("sid-later")
                        owner.keepUnsavedPause(paused) // one that comes too late
                    }
                    "another session" -> assertTrue(env.sessionStore.saveChecked(ordinaryAccount("sid-new")))
                    "gone" -> assertTrue(env.sessionStore.clearChecked())
                }
                testScheduler.advanceTimeBy(60_001)
                testScheduler.runCurrent()
                assertNull(case, owner.unsavedPause("sid-later"))
                val stored = (env.sessionStore.peekResult() as? SessionLoadResult.Loaded)?.account
                assertEquals(
                    case,
                    when (case) {
                        "saved" -> "sid-later" to SavedSessionState.PAUSED
                        "signed out" -> "sid-later" to SavedSessionState.SIGNING_OUT
                        "another session" -> "sid-new" to SavedSessionState.ACTIVE
                        else -> null
                    },
                    stored?.let { it.sessionId to it.sessionState },
                )
                if (case == "saved") assertEquals("/api/v1/rooms", stored!!.pendingRevocationEndpoint)
            } finally {
                scope.cancel()
            }
        }
    }

    /** A pause that only a recovery knew of, as when the list of removals was lost, holds for the next one too. */
    @Test
    fun aPauseThatOnlyOneRecoveryKnewOfHoldsForTheNext() {
        val env = FaultablePersistence(File(tempDir, "recovery-pause").apply { mkdirs() })
        val owner = AccountSessionOwner()
        assertTrue(env.sessionStore.saveChecked(ordinaryAccount("sid-known")))
        env.pauseMarkers += "sid-known"
        owner.publishStorageError("retry")
        assertPauseRestored("first", env.recover(owner) {}, emptySet(), null)
        env.pauseMarkers.clear()
        owner.publishStorageError("retry")
        assertPauseRestored("second", env.recover(owner) {}, emptySet(), null)
    }

    /** The same for a session of a server this app may not use. */
    @Test
    fun everyDeniedSessionStaysClosedWhateverCouldBeSaved() = runTest {
        for (bits in 0 until 8) {
            val env = FaultablePersistence(File(tempDir, "denied-cell-$bits").apply { mkdirs() })
            val owner = AccountSessionOwner()
            val dispatcher = StandardTestDispatcher(testScheduler)
            val scope = CoroutineScope(dispatcher + SupervisorJob())
            try {
                val acct = ordinaryAccount("sid-denied")
                assertTrue(env.sessionStore.saveChecked(acct))
                env.failSessionDelete = bits and 1 != 0
                env.failDeniedMarker = bits and 2 != 0
                env.failKeyDestroy = bits and 4 != 0
                SignInController(
                    authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                    loadSession = { acct },
                    saveSession = { check(env.saveSessionChecked(it)) },
                    clearSession = { env.sessionStore.clear() },
                    clearSessionIfMatches = env::clearSessionIfMatches,
                    markDeniedPersistPending = env::markDenied,
                    clearDeniedPersistPending = env::clearDenied,
                    destroySessionKey = env::destroySessionKey,
                    advertisesKeyring = { _, _ -> ServerMode.DENIED },
                    ioDispatcher = dispatcher, scope = scope, sessionOwner = owner,
                )
                testScheduler.runCurrent()
                val restored = mutableListOf<StoredAccount>()
                repeat(2) { env.recover(owner) { restored += it } }
                env.failSessionDelete = false
                env.failDeniedMarker = false
                env.failKeyDestroy = false
                val last = env.recover(owner) { restored += it }
                assertEquals("$bits", emptyList<StoredAccount>(), restored)
                assertTrue("$bits $last", last is StartupAccountLoadResult.Empty || last is StartupAccountLoadResult.SessionUnreadable)
                assertFalse("$bits", owner.isDenialUnsaved("sid-denied"))
            } finally {
                scope.cancel()
            }
        }
    }

    private fun FaultablePersistence.hostedPort(owner: AccountSessionOwner, base: FakeApp): HostedAppPort = object : HostedAppPort by base {
        private fun entryOf(session: HostedSession, stage: WipeStage) = WipeJournalEntry(
            sessionId = session.sessionId, origin = session.origin, userId = session.profile.id,
            storageNamespace = session.storageNamespace, hostedKeyring = true, stage = stage,
            reason = "hosted_wipe", createdAtMs = 1_000L, confirmed = true,
        )

        override fun persistSessionChecked(session: HostedSession) = saveSessionChecked(session.toStoredAccount())
        override fun clearSessionChecked() = !failSessionDelete && sessionStore.clearChecked()
        override fun clearSessionIfMatches(sessionId: String) = this@hostedPort.clearSessionIfMatches(sessionId)
        override fun markPausePersistPending(sessionId: String) = markPause(sessionId)
        override fun clearPausePersistPending(sessionId: String) = clearPause(sessionId)
        override fun markSigningOutPersistPending(sessionId: String) = markSignOut(sessionId)
        override fun clearSigningOutPersistPending(sessionId: String) = clearSignOut(sessionId)
        override fun recordPendingSignOut(sessionId: String) = owner.recordPendingSignOut(sessionId)
        override fun clearPendingSignOut(sessionId: String) = owner.clearPendingSignOut(sessionId)
        override fun keepUnsavedPause(session: HostedSession) = owner.keepUnsavedPause(session.toStoredAccount())
        override fun forgetUnsavedPause(sessionId: String) = owner.forgetUnsavedPause(sessionId)
        override fun isPauseUnsaved(sessionId: String) = owner.unsavedPause(sessionId) != null
        override fun markWipePersistPending(session: HostedSession, accessEnded: Boolean) = markWipe(entryOf(session, WipeStage.COMMITTED))
        override fun clearWipePersistPending(sessionId: String) =
            clearWipe(sessionId).also { if (it) owner.forgetUnrecordedWipe(sessionId) }
        override fun keepUnrecordedWipe(session: HostedSession, accessEnded: Boolean) = owner.keepUnrecordedWipe(entryOf(session, WipeStage.COMMITTED))
        override fun destroySessionKey() = this@hostedPort.destroySessionKey()
        override fun publishStorageError(session: HostedSession, reason: String) {
            owner.publishStorageError(reason)
        }
        override fun recordWipeCommitted(session: HostedSession, accessEnded: Boolean) =
            journal.recordIntended(entryOf(session, WipeStage.INTENDED)) && journal.promoteToCommitted(session.sessionId)
        override fun removeWipeJournalEntry(sessionId: String) = journal.removeEntry(sessionId)
        override fun wipeLocalStoresVerified(session: HostedSession) =
            inspectStored().forRemovalOf(session.sessionId) !is StoredSessionCheck.Unreadable &&
                wipeStoresVerified(session.origin, session.profile.id, session.storageNamespace)
        override fun enqueueServerLogoutResult(origin: String, pin: String?, token: String) =
            HostedAppPort.LogoutEnqueueResult.QUEUED
    }

    /** A new key can't open the old file, so a save never leaves both behind: nobody could tell why it can't be read. */
    @Test
    fun aSaveNeverMakesANewKeyBesideAFileThatLostItsOwn() {
        for (deleteFails in listOf(false, true)) {
            val dir = File(tempDir, "new-key-$deleteFails").apply { mkdirs() }
            val file = File(dir, SessionStore.FILENAME)
            var key: Int? = 1
            var lastKey = 1
            val store = SessionStore(
                file = file,
                sealBytes = { p, _ -> p.also { if (key == null) key = ++lastKey } },
                openBytes = { s, _ -> if (key == 1) s else throw javax.crypto.AEADBadTagException() },
                isKeyGone = { key == null },
                moveFile = { from, to -> if (lastKey > 1) throw java.io.IOException("disk full") else AtomicFileOps.moveReplacing(from, to) },
            )
            assertTrue(store.saveChecked(ordinaryAccount("sid-older")))
            key = null
            if (deleteFails) File("${file.path}.tmp").apply { mkdirs() }.resolve("x").writeText("x")

            assertFalse(store.saveChecked(ordinaryAccount("sid-newer")))

            assertFalse(file.exists())
            assertEquals("no new key before the old file is gone", if (deleteFails) null else 2, key)
        }
    }

    /** Nothing is known while the Keystore is away, so nothing is deleted, also if the key is gone in truth. */
    @Test
    fun aKeystoreThatIsAwayNeverCountsAsAKeyThatIsGone() = runBlocking {
        for (keyless in listOf(false, true)) {
            val env = FaultablePersistence(File(tempDir, "away-$keyless").apply { mkdirs() })
            val acct = ordinaryAccount("sid-away")
            assertTrue(env.sessionStore.saveChecked(acct))
            val owner = AccountSessionOwner()
            owner.publishSession(acct, AccessState.PAUSED)
            if (keyless) env.pauseByDestroyingTheKey(acct)
            env.failOnly(emptySet())
            env.keystoreAway = true

            assertEquals(StoredSessionCheck.Unreadable, env.inspectStored())
            assertFalse(env.confirmedWipe(owner, acct))
            env.recover(owner) { fail("opened again") }
            assertFalse(env.cleanBeforeSignIn(acct))
            assertTrue(env.wipedNamespaces.isEmpty())
            assertTrue(env.sessionFile.exists())

            env.keystoreAway = false
            env.recover(owner) { fail("opened again") }
            assertEquals(listOf("$origin|u-1|"), env.wipedNamespaces.toList())
            assertFalse(env.sessionFile.exists())
        }
    }

    /** A file without its key belongs to the session that is open, and only that one's removal takes it along. */
    @Test
    fun aFileWithoutItsKeyIsLeftToTheSessionThatIsOpen() = runBlocking {
        for (open in listOf(ordinaryAccount("sid-new"), ordinaryAccount("sid-new").copy(userId = "u-2"))) {
            val env = FaultablePersistence(File(tempDir, "open-${open.userId}").apply { mkdirs() })
            assertTrue(env.sessionStore.saveChecked(open))
            val owner = AccountSessionOwner()
            owner.publishSession(open, AccessState.PAUSED)
            env.openAccount = { owner.snapshot.value.account }
            env.pauseByDestroyingTheKey(open)
            env.failOnly(emptySet())

            assertTrue(env.confirmedWipe(owner, ordinaryAccount("sid-old")))

            assertTrue(env.sessionFile.exists())
            assertEquals(AccessState.PAUSED, owner.snapshot.value.access)
            assertEquals(if (open.userId == "u-1") emptyList() else listOf("$origin|u-1|"), env.wipedNamespaces.toList())
            // Nor does the removed session's own late clean-up touch the file.
            env.clearSessionIfMatches("sid-old")
            assertTrue(env.sessionFile.exists())
            // Its own sign-out can delete the file, and keeps the stores.
            assertTrue(env.clearSessionIfMatches("sid-new"))
            assertFalse(env.sessionFile.exists())
        }
    }

    private suspend fun FaultablePersistence.confirmedWipe(
        owner: AccountSessionOwner,
        acct: StoredAccount,
        teardown: () -> Unit = {},
        storesTried: () -> Unit = {},
        afterIntended: () -> Unit = {},
    ): Boolean = WipeJournalExecutor.executeJournaledWipe(
        owner = owner,
        journal = journal,
        entry = WipeJournalEntry(
            sessionId = acct.sessionId,
            origin = acct.origin,
            userId = acct.userId,
            storageNamespace = acct.storageNamespace,
            hostedKeyring = false,
            stage = WipeStage.INTENDED,
            reason = "confirmed_revocation",
            createdAtMs = 1_000L,
            confirmed = true,
        ),
        teardownOutsideGate = { teardown() },
        clearSessionIfMatches = ::clearSessionIfMatches,
        wipeStoresVerified = { e -> wipeStoresVerified(e.origin, e.userId, e.storageNamespace).also { storesTried() } },
        inspectStoredSession = ::inspectStored,
        markWipePersistPending = ::markWipe,
        clearWipePersistPending = ::clearWipe,
        destroySessionKey = ::destroySessionKey,
        discardSessionWithoutKey = { !failSessionDelete && sessionStore.clearChecked() },
        afterStageForTest = { if (it == WipeStage.INTENDED) afterIntended() },
    )

    private fun FaultablePersistence.cleanBeforeSignIn(acct: StoredAccount, owner: AccountSessionOwner? = null) =
        WipeJournalExecutor.ensureNamespaceCleanBeforeSignIn(
            journal = journal,
            key = AccountNamespaceKey.of(acct),
            wipeStoresVerified = { e -> wipeStoresVerified(e.origin, e.userId, e.storageNamespace) },
            inspectStoredSession = ::inspectStored,
            clearSessionIfMatches = ::clearSessionIfMatches,
            loadFallbackPendingWipes = { wipeMarkers.values.toList() + owner?.unrecordedWipes().orEmpty() },
            clearFallbackPendingWipe = { sid -> clearWipe(sid).also { if (it) owner?.forgetUnrecordedWipe(sid) } },
        )

    @Test
    fun aRetiredControllerLeavesItsUnsavedSignOutToTheNextOne() = runTest {
        val env = FaultablePersistence(File(tempDir, "ord-retired").apply { mkdirs() })
        val owner = AccountSessionOwner()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        val queued = mutableListOf<String>()
        val seen = mutableListOf<AccessState>()
        fun controller(restored: StoredAccount) = SignInController(
            authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
            loadSession = { restored },
            saveSession = { if (!env.saveSessionChecked(it)) throw java.io.IOException("disk full") },
            saveSessionChecked = env::saveSessionChecked,
            clearSession = { env.sessionStore.clear() },
            clearSessionIfMatches = env::clearSessionIfMatches,
            enqueueServerLogout = { _, _, token -> queued += token; true },
            markSigningOutPersistPending = env::markSignOut,
            clearSigningOutPersistPending = env::clearSignOut,
            destroySessionKey = env::destroySessionKey,
            advertisesKeyring = { _, _ -> ServerMode.ORDINARY },
            ioDispatcher = dispatcher,
            scope = testScope,
            sessionOwner = owner,
            confirmationBackoffMs = listOf(60_000L),
            jitterFactor = { 1.0 },
        )
        try {
            val acct = ordinaryAccount("sid-pending")
            assertTrue(env.sessionStore.saveChecked(acct))
            val first = controller(acct)
            owner.publishSession(acct, AccessState.ACTIVE)
            env.failEverySeal(true)
            first.signOut()
            assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)

            // Retry, unlock or resume: the file is readable and still says active.
            assertEquals(SavedSessionState.ACTIVE, (env.sessionStore.peekResult() as SessionLoadResult.Loaded).account.sessionState)
            var restored: StoredAccount? = null
            env.recover(owner) { restored = it }
            assertEquals(SavedSessionState.SIGNING_OUT, restored!!.sessionState)
            // Retired, as the app does before it builds the next one: nothing of it runs or writes any more.
            first.retire()
            env.failEverySeal(false)
            testScheduler.advanceTimeBy(120_000)
            testScheduler.runCurrent()
            first.signOut()
            first.retryPendingSignOut()
            testScheduler.runCurrent()
            assertEquals(emptyList<String>(), queued)
            assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)
            assertTrue(owner.isSignOutPending("sid-pending"))
            assertEquals(SavedSessionState.ACTIVE, (env.sessionStore.peekResult() as SessionLoadResult.Loaded).account.sessionState)

            env.failEverySeal(true)
            controller(restored!!)
            seen += owner.snapshot.value.access
            testScheduler.runCurrent()
            seen += owner.snapshot.value.access
            assertEquals("nothing is sent before it is saved", emptyList<String>(), queued)
            assertTrue(owner.isSignOutPending("sid-pending"))

            env.failEverySeal(false)
            testScheduler.advanceTimeBy(60_001)
            testScheduler.runCurrent()
            assertEquals(listOf(AccessState.SIGNING_OUT, AccessState.SIGNING_OUT), seen)
            assertEquals(listOf("tok-ord-1"), queued)
            assertEquals(AccessState.NONE, owner.snapshot.value.access)
            assertEquals(SessionLoadResult.Empty, env.sessionStore.peekResult())
            assertFalse(owner.hasPendingSignOut())

            // The first controller's own retry must not write the old session again, also not in a later error.
            owner.publishStorageError("another problem")
            first.retryPendingSignOut()
            testScheduler.advanceTimeBy(120_000)
            testScheduler.runCurrent()
            assertEquals(SessionLoadResult.Empty, env.sessionStore.peekResult())
        } finally {
            testScope.cancel()
        }
    }

    @Test
    fun recoveryRestoresAnUnsavedHostedSignOutOnlyAsSigningOut() = runTest {
        val env = FaultablePersistence(File(tempDir, "host-pending").apply { mkdirs() })
        val owner = AccountSessionOwner()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(dispatcher + SupervisorJob())
        val vault = FakeVault().apply { seed(Fx.scope, Fx.subkey) }
        val base = FakeApp()
        val queued = mutableListOf<String>()
        val port = object : HostedAppPort by base {
            override fun persistSessionChecked(session: HostedSession) = env.saveSessionChecked(session.toStoredAccount())
            override fun clearSessionIfMatches(sessionId: String) = env.clearSessionIfMatches(sessionId)
            override fun markSigningOutPersistPending(sessionId: String) = env.markSignOut(sessionId)
            override fun clearSigningOutPersistPending(sessionId: String) = env.clearSignOut(sessionId)
            override fun destroySessionKey() = env.destroySessionKey()
            override fun recordPendingSignOut(sessionId: String) = owner.recordPendingSignOut(sessionId)
            override fun clearPendingSignOut(sessionId: String) = owner.clearPendingSignOut(sessionId)
            override fun publishStorageError(session: HostedSession, reason: String) {
                owner.publishStorageError(reason)
            }
            override fun enqueueServerLogoutResult(origin: String, pin: String?, token: String): HostedAppPort.LogoutEnqueueResult {
                queued += token
                return HostedAppPort.LogoutEnqueueResult.QUEUED
            }
        }
        fun lifecycle(restored: HostedSession) = KeyringLifecycle(
            server = FakeServer(), vault = vault, app = port, restored = restored, scope = scope,
            actorDispatcher = dispatcher, workDispatcher = dispatcher, callbackHosts = setOf("chat.example.test"),
            confirmationBackoffMs = listOf(60_000L), jitterFactor = { 1.0 },
            clock = { Fx.at(Fx.START_MS) },
        )
        try {
            val sess = hostedSession("sid-host-pending")
            assertTrue(env.sessionStore.saveChecked(sess.toStoredAccount()))
            val first = lifecycle(sess)
            first.unlock()
            testScheduler.runCurrent()
            assertTrue(first.state.value is KeyringUiState.Ready)
            env.failEverySeal(true)
            first.signOut()
            testScheduler.runCurrent()
            assertEquals(AccessState.STORAGE_ERROR, owner.snapshot.value.access)

            var restored: StoredAccount? = null
            env.recover(owner) { restored = it }
            assertEquals(SavedSessionState.SIGNING_OUT, restored!!.sessionState)
            first.retire()
            val published = base.publishCount
            val second = lifecycle(restored!!.toHostedSession())
            second.unlock()
            testScheduler.runCurrent()
            assertTrue(second.state.value is KeyringUiState.Locked)
            assertEquals(emptyList<String>(), queued)

            env.failEverySeal(false)
            testScheduler.advanceTimeBy(60_001)
            testScheduler.runCurrent()
            assertEquals(KeyringUiState.Idle, second.state.value)
            assertEquals("never opened again", published, base.publishCount)
            assertEquals(listOf("tok-host-1"), queued)
            assertFalse(vault.hasCachedSubkey())
            assertEquals(SessionLoadResult.Empty, env.sessionStore.peekResult())
            assertFalse(owner.hasPendingSignOut())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun anOrdinarySignOutRightAfterTheHandoverGoesToTheKeyringLifecycle() = runTest {
        val env = FaultablePersistence(File(tempDir, "handover").apply { mkdirs() })
        val owner = AccountSessionOwner()
        val dispatcher = StandardTestDispatcher(testScheduler)
        val testScope = CoroutineScope(SupervisorJob() + dispatcher)
        try {
            val acct = ordinaryAccount("sid-handover")
            var hostedSignOuts = 0
            val controller = SignInController(
                authApi = AuthApi(tls = Tls { _, _ -> }, allowLoopbackHttp = true),
                loadSession = { acct },
                saveSession = { env.saveSessionChecked(it) },
                saveSessionChecked = env::saveSessionChecked,
                clearSession = { env.sessionStore.clear() },
                clearSessionIfMatches = env::clearSessionIfMatches,
                hosted = object : HostedSessionOwner {
                    override fun onRejection(rejection: AuthenticatedRejection) = Unit
                    override fun signOut() {
                        hostedSignOuts++
                    }
                    override fun adopt(account: StoredAccount) = Unit
                },
                ioDispatcher = dispatcher,
                scope = testScope,
                sessionOwner = owner,
            )
            // The adoption has published, the controller's own copy is still the ordinary one.
            val adopted = acct.copy(hostedKeyring = true)
            assertTrue(env.sessionStore.saveChecked(adopted))
            owner.publishSession(adopted, AccessState.CLASSIFYING)
            controller.signOut()
            assertEquals(1, hostedSignOuts)
            assertEquals(AccessState.CLASSIFYING, owner.snapshot.value.access)
            assertEquals(SavedSessionState.ACTIVE, (env.sessionStore.peekResult() as SessionLoadResult.Loaded).account.sessionState)
        } finally {
            testScope.cancel()
        }
    }
}

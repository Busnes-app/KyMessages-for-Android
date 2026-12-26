package org.kysecurity.messages.core.keyring.lifecycle

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.keyring.AppLinkPreflightResult
import org.kysecurity.messages.core.keyring.AuthResponseClassifier
import org.kysecurity.messages.core.keyring.BrowserSelection
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.KeyringUserAuthRequiredException
import org.kysecurity.messages.core.keyring.SavedSessionState

/**
 * Deterministic tests of [KeyringLifecycle] on a virtual-time dispatcher. Every long operation
 * is a fake that waits on a gate, so each race below runs in one exact order.
 *
 * Invariants (see the class doc on [KeyringLifecycle]):
 * 1 nothing published before Ready, 2 wipes are final, 3 rejections only escalate,
 * 4 the vault commits only the current save.
 */
@OptIn(ExperimentalCoroutinesApi::class)
class KeyringLifecycleTest {
    private val server = FakeServer()
    private val vault = FakeVault()
    private val app = FakeApp()
    private var nowMs = Fx.START_MS

    /** Set to move the wall clock and the running clock apart, or to restart the phone. */
    private var phone: PhoneTime? = null
    private val launched = mutableListOf<String>()
    private val scopes = mutableListOf<CoroutineScope>()

    @After
    fun tearDown() = scopes.forEach { it.cancel() }

    private fun TestScope.lifecycle(
        restored: HostedSession? = null,
        staging: Boolean = false,
        jitterFactor: () -> Double = { 1.0 },
    ): KeyringLifecycle {
        val d = StandardTestDispatcher(testScheduler)
        // Not backgroundScope: advanceUntilIdle() skips background work, and the actor must run.
        val actorScope = CoroutineScope(d + SupervisorJob()).also { scopes += it }
        return KeyringLifecycle(
            server = server,
            vault = vault,
            app = app,
            restored = restored,
            scope = actorScope,
            actorDispatcher = d,
            workDispatcher = d,
            callbackHosts = setOf("chat.example.test"),
            sessionPaths = setOf("/api/auth/me"),
            stagingEnabled = staging,
            clock = { phone ?: Fx.at(nowMs) },
            jitterFactor = jitterFactor,
        ).also { advanceUntilIdle() }
    }

    private fun request(
        origin: String = Fx.ORIGIN,
        advert: KeyringAdvert? = Fx.advert,
        preflight: AppLinkPreflightResult = AppLinkPreflightResult.Verified,
        fresh: Boolean = false,
        isRetry: Boolean = false,
        launch: Boolean = true,
    ) = SignInRequest(
        origin = origin,
        advert = advert,
        preflight = preflight,
        browsers = BrowserSelection.Direct(Fx.chrome),
        fresh = fresh,
        isRetry = isRetry,
        launcher = { pkg, _ ->
            launched += pkg
            launch
        },
    )

    /** Starts sign-in, lands in the browser, then delivers KyIdentity's callback. */
    private fun TestScope.signIn(lc: KeyringLifecycle, fresh: Boolean = false) {
        assertTrue(lc.beginSignIn(request(fresh = fresh)))
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.AwaitingBrowser)
        lc.deliverCallback(server.callback())
        advanceUntilIdle()
    }

    private fun KeyringLifecycle.reject(token: String, status: Int, code: String?, path: String = "/api/v1/rooms") {
        val body = when {
            code != null -> """{"code":"$code","error":"rejected"}"""
            status == 401 -> """{"error":"Authentication required"}"""
            status == 403 -> """{"error":"Organization is suspended or inactive"}"""
            else -> """{"error":"rejected"}"""
        }
        val verified = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
            statusCode = status,
            contentType = "application/json",
            body = body,
        ) ?: return
        onRejection(Fx.ORIGIN, token, verified, path)
    }

    // ---- Invariant 1: nothing published before Ready ----

    @Test
    fun signInPublishesOnlyAtReadyAndClosesTheVerificationFence() = runTest {
        app.verifyGate = CompletableDeferred()
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request()))
        advanceUntilIdle()
        assertEquals(0, app.publishCount)
        lc.deliverCallback(server.callback())
        advanceUntilIdle()

        assertEquals(KeyringUiState.Unlocking, lc.state.value)
        assertEquals("no engine before Ready", 0, app.publishCount)
        assertNull("no session before Ready", app.persisted)
        assertTrue(app.lastFence!!.isOpen)
        assertTrue("subkey not cached before verification", vault.commits.isEmpty())

        app.verifyGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals(1, app.publishCount)
        assertFalse("verification context closed at Ready", app.lastFence!!.isOpen)
        assertArrayEquals(Fx.subkey, vault.activeSubkey())
        assertEquals("tok-new-1", app.persisted!!.token)
    }

    @Test
    fun cacheUnlockPublishesOnlyAfterVerificationAndLeavingReadyUnpublishes() = runTest {
        vault.seed()
        app.verifyGate = CompletableDeferred()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Unlocking, lc.state.value)
        assertEquals(0, app.publishCount)

        app.verifyGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals(1, app.publishCount)
        assertArrayEquals(Fx.subkey, app.verifiedSubkeys.single())

        lc.reject("tok-0", 401, "session_expired")
        advanceUntilIdle()
        assertNull("leaving Ready unpublishes", app.published)
        assertEquals(1, app.unpublishCount)
    }

    @Test
    fun failedVerificationNeverPublishesOrCachesAndClosesTheFence() = runTest {
        app.outcome = VerifyOutcome.Failed("key server unreachable")
        val lc = lifecycle()
        signIn(lc)
        val locked = lc.state.value as KeyringUiState.Locked
        assertTrue(locked.reason.contains("unreachable"))
        assertEquals(0, app.publishCount)
        assertNull(app.persisted)
        assertTrue(vault.commits.isEmpty())
        assertEquals("the save's own key is discarded", 1, vault.discarded.size)
        assertFalse(app.lastFence!!.isOpen)
    }

    // ---- Invariant 2: wipes are final ----

    @Test
    fun revocationDuringVerificationLeavesNothingPersisted() = runTest {
        // r4 High 2: a verification context must not re-persist E2EE state after a confirmed wipe.
        vault.seed()
        app.store += "old-state"
        app.verifyGate = CompletableDeferred()
        server.check = SessionCheck.REVOKED
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        assertEquals(listOf("old-state", "opened:chat-u1"), app.store)

        lc.reject("tok-0", 401, "session_revoked")
        advanceUntilIdle()
        assertEquals(listOf("chat-u1"), app.wipedStores)
        assertTrue(app.store.isEmpty())

        app.verifyGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals("the late write was refused", 1, app.fencedWritesRefused)
        assertTrue("nothing re-persisted after the wipe", app.store.isEmpty())
        assertNull(vault.active)
        assertNull(app.persisted)
        assertEquals(0, app.publishCount)
        assertTrue(lc.state.value !is KeyringUiState.Ready)
    }

    @Test
    fun revocationDuringSaveDiscardsTheSaveAndCommitsNothing() = runTest {
        vault.seed()
        server.check = SessionCheck.REVOKED
        val gate = CompletableDeferred<Unit>().also { vault.sealGates += it }
        val lc = lifecycle(restored = Fx.session("tok-0"))
        signIn(lc) // re-auth while the old session is still current
        assertEquals(KeyringUiState.Unlocking, lc.state.value)

        lc.reject("tok-0", 401, "session_revoked")
        advanceUntilIdle()
        gate.complete(Unit)
        advanceUntilIdle()

        assertNull("no subkey survives", vault.active)
        assertEquals(listOf("save-2"), vault.discarded)
        assertTrue(vault.commits.isEmpty())
        assertNull("no session survives", app.persisted)
        assertEquals(0, app.publishCount)
        assertTrue(app.store.isEmpty())
    }

    @Test
    fun revocationJustBeforeTheCommitEventDropsTheCommit() = runTest {
        // r4 Medium: a stale session commit must not survive the fence.
        vault.seed()
        server.check = SessionCheck.REVOKED
        val gate = CompletableDeferred<Unit>().also { vault.sealGates += it }
        val lc = lifecycle(restored = Fx.session("tok-0"))
        signIn(lc)
        // Both land in the same tick; the rejection is queued before the commit event exists.
        lc.reject("tok-0", 401, "session_revoked")
        gate.complete(Unit)
        advanceUntilIdle()

        assertNull(vault.active)
        assertNull(app.persisted)
        assertEquals(0, app.publishCount)
        assertTrue(lc.state.value !is KeyringUiState.Ready)
    }

    @Test
    fun revocationJustAfterTheCommitWipesTheNewSession() = runTest {
        server.check = SessionCheck.REVOKED
        val lc = lifecycle()
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)

        lc.reject("tok-new-1", 401, "session_revoked")
        advanceUntilIdle()
        assertNull(vault.active)
        assertNull(app.persisted)
        assertNull(app.published)
        assertTrue(app.store.isEmpty())
        assertEquals(listOf("chat-u1"), app.wipedStores)
    }

    @Test
    fun signOutDuringUnlockWipesEverythingAndTheUnlockCannotFinish() = runTest {
        vault.seed()
        vault.openGate = CompletableDeferred()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()

        lc.signOut()
        advanceUntilIdle()
        assertNull(vault.active)
        assertNull(app.persisted)
        assertEquals(listOf("tok-0"), server.logouts)

        vault.openGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals("stale unlock never verifies", 0, app.verifyCalls)
        assertEquals(KeyringUiState.Idle, lc.state.value)
    }

    @Test
    fun staleSignInCompletionLeavesTheNewerVerificationRunning() = runTest {
        val first = CompletableDeferred<Unit>().also { app.verifyGates += it }
        val second = CompletableDeferred<Unit>().also { app.verifyGates += it }
        val lc = lifecycle()
        signIn(lc)
        signIn(lc) // retry while the first verification still runs
        assertEquals(KeyringUiState.Unlocking, lc.state.value)

        first.complete(Unit)
        advanceUntilIdle()
        assertEquals("the stale completion must not touch the newer attempt", KeyringUiState.Unlocking, lc.state.value)
        assertTrue("the newer fence stays open", app.fences[1].isOpen)
        assertFalse("the stale fence is closed", app.fences[0].isOpen)

        second.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertFalse(app.fences[1].isOpen)
    }

    @Test
    fun staleUnlockCompletionLeavesTheNewerSignInRunning() = runTest {
        vault.seed()
        val unlockGate = CompletableDeferred<Unit>().also { app.verifyGates += it }
        val signInGate = CompletableDeferred<Unit>().also { app.verifyGates += it }
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        signIn(lc) // user re-authenticates while the cache unlock still verifies

        unlockGate.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Unlocking, lc.state.value)
        assertTrue(app.fences[1].isOpen)

        signInGate.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun callbackDuringAnAutoUnlockLeavesOneTrackedVerificationAndSignOutStopsBoth() = runTest {
        // Process died while the browser was open: the pending flow survives on disk.
        val beforeDeath = lifecycle()
        assertTrue(beforeDeath.beginSignIn(request()))
        advanceUntilIdle()
        assertNotNull(vault.pending)

        // Relaunch: the restored session auto-unlocks from the cache while the user finishes in the browser.
        vault.seed()
        val unlockGate = CompletableDeferred<Unit>().also { app.verifyGates += it }
        val signInGate = CompletableDeferred<Unit>().also { app.verifyGates += it }
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        lc.deliverCallback(server.callback())
        advanceUntilIdle()
        assertEquals(2, app.verifyCalls)
        assertFalse("the callback supersedes the unlock", app.fences[0].isOpen)

        // The superseded unlock finishing must not disturb the sign-in.
        unlockGate.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Unlocking, lc.state.value)
        assertTrue(app.fences[1].isOpen)

        lc.signOut()
        advanceUntilIdle()
        assertTrue("every verification fence is closed", app.fences.none { it.isOpen })

        signInGate.complete(Unit)
        advanceUntilIdle()
        assertEquals("both late writes are refused", 2, app.fencedWritesRefused)
        assertTrue("nothing re-persisted after the wipe", app.store.isEmpty())
        assertNull(vault.active)
        assertNull(app.persisted)
        assertEquals(0, app.publishCount)
    }

    @Test
    fun signOutQueuesTheSessionStillBeingVerifiedToo() = runTest {
        for (signedInBefore in listOf(true, false)) for (full in listOf(false, true)) {
            val app = FakeApp().apply { verifyGate = CompletableDeferred() }
            val queued = mutableListOf<String>()
            var queuedAtWipe: List<String>? = null
            val port = object : HostedAppPort by app {
                override fun enqueueServerLogoutResult(origin: String, pin: String?, token: String): HostedAppPort.LogoutEnqueueResult {
                    if (full && token != "tok-0") return HostedAppPort.LogoutEnqueueResult.QUEUE_FULL
                    if (token !in queued) queued += token
                    return HostedAppPort.LogoutEnqueueResult.QUEUED
                }
                override fun recordWipeCommitted(session: HostedSession, accessEnded: Boolean): Boolean {
                    if (queuedAtWipe == null) queuedAtWipe = queued.toList()
                    return app.recordWipeCommitted(session)
                }
            }
            val server = FakeServer()
            val d = StandardTestDispatcher(testScheduler)
            val lc = KeyringLifecycle(
                server = server, vault = FakeVault(), app = port, restored = if (signedInBefore) Fx.session("tok-0") else null,
                scope = CoroutineScope(d + SupervisorJob()).also { scopes += it },
                actorDispatcher = d, workDispatcher = d, callbackHosts = setOf("chat.example.test"),
                sessionPaths = setOf("/api/auth/me"), clock = { Fx.at(nowMs) }, jitterFactor = { 1.0 },
            )
            assertTrue(lc.beginSignIn(request()))
            advanceUntilIdle()
            lc.deliverCallback(server.callback())
            advanceUntilIdle()
            assertEquals(KeyringUiState.Unlocking, lc.state.value)

            lc.signOut()
            advanceUntilIdle()
            val case = "signed in before: $signedInBefore, queue full: $full"
            val old = if (signedInBefore) listOf("tok-0") else emptyList()
            // The check is still held, so nothing else has ended the new session yet.
            assertEquals(case, if (full) old else old + "tok-new-1", queuedAtWipe)
            assertEquals(case, KeyringUiState.Idle, lc.state.value)
            if (full) assertEquals(case, listOf("tok-new-1"), server.logouts)

            // Ending it a second time changes nothing.
            app.verifyGate!!.complete(Unit)
            advanceUntilIdle()
            assertEquals(case, KeyringUiState.Idle, lc.state.value)
            assertNull(case, app.persisted)
            assertEquals(case, if (full) old else old + "tok-new-1", queued)
        }
    }

    @Test
    fun signOutCancelsAReplacementSignInEvenAfterARevocation() = runTest {
        // Revoked, then a new sign-in starts, then sign-out, then the old sign-in completes.
        vault.seed()
        server.check = SessionCheck.REVOKED
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_revoked")
        advanceUntilIdle()
        app.wipedStores.clear()

        app.verifyGate = CompletableDeferred()
        signIn(lc)
        assertEquals(KeyringUiState.Unlocking, lc.state.value)

        lc.signOut()
        advanceUntilIdle()
        app.verifyGate!!.complete(Unit)
        advanceUntilIdle()

        assertEquals(KeyringUiState.Idle, lc.state.value)
        assertNull("nothing persisted", app.persisted)
        assertNull("no subkey", vault.active)
        assertTrue("no commit", vault.commits.isEmpty())
        assertEquals(0, app.publishCount)
        assertTrue("stores wiped", app.store.isEmpty())
        assertTrue(app.wipedStores.isNotEmpty())
        assertTrue("the replacement's server session is logged out", "tok-new-1" in server.logouts)
    }

    @Test
    fun callbackVerdictIsFalseForAForgedCallbackAndTrueForTheRealOne() = runTest {
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request()))
        advanceUntilIdle()
        val forged = lc.deliverCallback("${Fx.ORIGIN}/auth/android/callback?code=evil&state=wrong#kh=bad&kh_pk=xwing:1&kh_kv=1&kh_rv=${Fx.KEYRING_VERSION}")
        advanceUntilIdle()
        assertFalse("a forged callback must not bring the app forward", forged.await())
        assertNotNull("and must leave the pending sign-in alone", vault.pending)
        assertTrue(lc.state.value is KeyringUiState.AwaitingBrowser)

        val real = lc.deliverCallback(server.callback())
        advanceUntilIdle()
        assertTrue(real.await())
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun supersededOrFailedSignInsLogOutTheirServerSession() = runTest {
        val first = CompletableDeferred<Unit>().also { app.verifyGates += it }
        val lc = lifecycle()
        signIn(lc)
        signIn(lc) // supersedes the first, which already minted tok-new-1
        first.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals("only the superseded session is logged out", listOf("tok-new-1"), server.logouts)

        // A verification that fails also ends its server session.
        app.outcome = VerifyOutcome.LegacyKey
        signIn(lc)
        assertTrue("tok-new-3" in server.logouts)

        // So does an exchange that fails after the server minted a session.
        server.bindingHandoffExpected = false
        signIn(lc)
        assertTrue("tok-new-4" in server.logouts)
    }

    @Test
    fun publishFailureLocksAndUnpublishesInsteadOfStayingReady() = runTest {
        app.publishError = IllegalStateException("could not schedule background work")
        val lc = lifecycle()
        signIn(lc)
        val locked = lc.state.value as KeyringUiState.Locked
        assertTrue(locked.allowRetry)
        assertTrue(locked.reason.contains("could not schedule"))
        assertNull("the engine is closed again", app.published)

        app.publishError = null
        lc.unlock() // retry from the cache saved before the failure
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertTrue(app.backgroundRunning)
    }

    @Test
    fun callbackThatFailsStillAnswersItsVerdict() = runTest {
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request()))
        advanceUntilIdle()
        vault.clearPendingError = java.io.IOException("disk gone")
        val verdict = lc.deliverCallback(server.callback())
        advanceUntilIdle()
        assertTrue("the caller must never wait forever", verdict.isCompleted)
        assertFalse(verdict.getCompleted())
        assertTrue(lc.state.value is KeyringUiState.Locked)
    }

    @Test
    fun customKeyringServerSessionStaysLockedWithAClearMessage() = runTest {
        // A QR-paired custom server advertising keyring mode: this build can't take its callback.
        val custom = Fx.session("tok-c").copy(origin = "https://chat.custom.example", account = null)
        val lc = lifecycle(restored = custom)
        lc.unlock()
        advanceUntilIdle()
        val locked = lc.state.value as KeyringUiState.Locked
        assertEquals(KeyringLifecycle.UNSUPPORTED_SERVER, locked.reason)
        assertFalse(locked.allowRetry)
        assertEquals(0, app.publishCount)
        assertEquals(0, app.verifyCalls)
    }

    @Test
    fun callbackWhoseCleanupFailsStillWipesTheSeed() = runTest {
        // The flow comes from disk after a restart, so the test can see the copy the lifecycle owns.
        val beforeDeath = lifecycle()
        assertTrue(beforeDeath.beginSignIn(request()))
        advanceUntilIdle()
        val lc = lifecycle()
        vault.clearPendingError = java.io.IOException("disk gone")
        val verdict = lc.deliverCallback(server.callback())
        advanceUntilIdle()
        assertFalse(verdict.await())
        val owned = vault.loadedFlows.last()
        assertTrue("the seed is wiped even though the clear failed", owned.seed.all { it == 0.toByte() })

        // Its copy is still on disk. Even once the disk recovers, this process never loads it again.
        vault.clearPendingError = null
        assertNotNull(vault.pending)
        val tokens = server.tokenCount
        assertFalse(lc.deliverCallback(server.callback()).also { advanceUntilIdle() }.await())
        assertEquals("no second exchange from the abandoned flow", tokens, server.tokenCount)
    }

    @Test
    fun linkHandlingDisabledKeepsTheRequestedFreshness() = runTest {
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request(fresh = true, preflight = AppLinkPreflightResult.LinkHandlingDisabled("chat.example.test", "pkg"))))
        advanceUntilIdle()
        val disabled = lc.state.value as KeyringUiState.LinkHandlingDisabled
        assertTrue(disabled.fresh)

        // The retry both screens offer passes it back.
        assertTrue(lc.beginSignIn(request(origin = disabled.origin, advert = null, fresh = disabled.fresh, isRetry = true)))
        advanceUntilIdle()
        assertTrue(server.lastFresh)
    }

    // ---- Every epoch bump leaves a retryable state ----

    @Test
    fun policyChangeDuringUnlockEndsRetryable() = runTest {
        vault.seed()
        app.verifyGate = CompletableDeferred()
        var applied = false
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Unlocking, lc.state.value)

        lc.changeDeviceLockPolicy { applied = true }
        advanceUntilIdle()
        assertTrue(applied)
        assertNull(vault.active)
        val locked = lc.state.value as KeyringUiState.Locked
        assertTrue(locked.allowRetry)

        app.verifyGate!!.complete(Unit)
        advanceUntilIdle()
        assertTrue("the dropped unlock changes nothing", lc.state.value is KeyringUiState.Locked)
        assertEquals(0, app.publishCount)

        lc.unlock() // retry runs: the cache is gone, so it asks for sign-in
        advanceUntilIdle()
        assertTrue((lc.state.value as KeyringUiState.Locked).reason.contains("Sign in again"))
    }

    @Test
    fun policyChangeDuringAPromptOrSignInEndsRetryable() = runTest {
        // While the cache unlock's device-lock prompt is open.
        vault.seed()
        vault.openGate = CompletableDeferred()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        lc.changeDeviceLockPolicy {}
        advanceUntilIdle()
        assertTrue((lc.state.value as KeyringUiState.Locked).allowRetry)
        vault.openGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(0, app.verifyCalls)

        // During sign-in verification, then a retry succeeds.
        app.verifyGate = CompletableDeferred()
        signIn(lc)
        assertEquals(KeyringUiState.Unlocking, lc.state.value)
        lc.changeDeviceLockPolicy {}
        advanceUntilIdle()
        assertTrue((lc.state.value as KeyringUiState.Locked).allowRetry)
        app.verifyGate!!.complete(Unit)
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertNull(app.persisted)

        app.verifyGate = null
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun engineIsInvisibleUntilReadyAndBackgroundWorkStartsOnlyAfter() = runTest {
        val lc = lifecycle()
        app.stateProbe = { lc.state.value }
        // A concurrent observer: whenever the state reads Ready, the engine must already exist,
        // and before Ready nothing may run in the background.
        val seen = mutableListOf<Pair<KeyringUiState, Boolean>>()
        val observer = launch { lc.state.collect { seen += it to app.backgroundRunning; assertTrue(it !is KeyringUiState.Ready || app.published != null) } }
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals("the engine is prepared before Ready", listOf<KeyringUiState?>(KeyringUiState.Unlocking), app.prepareStates)
        assertEquals("background work starts only after Ready", listOf<KeyringUiState?>(KeyringUiState.Ready(2)), app.publishStates)
        assertTrue(seen.filter { it.first !is KeyringUiState.Ready }.none { it.second })
        observer.cancel()
    }

    @Test
    fun policyChangeFromReadyStopsTheAppAndLocks() = runTest {
        val lc = lifecycle()
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertTrue(app.backgroundRunning)

        lc.changeDeviceLockPolicy {}
        advanceUntilIdle()
        val locked = lc.state.value as KeyringUiState.Locked
        assertTrue(locked.allowRetry)
        assertNull("engine closed", app.published)
        assertFalse("sync and polling stopped", app.backgroundRunning)
        assertNull("cache wiped", vault.active)
        assertNotNull("the session stays; only the key needs a new sign-in", app.persisted)
    }

    @Test
    fun signOutAfterPauseStillWipesEverything() = runTest {
        for (code in listOf("session_expired", null)) {
            vault.seed()
            app.store += "drafts"
            app.wipedStores.clear()
            server.check = SessionCheck.UNAUTHENTICATED
            val lc = lifecycle(restored = Fx.session("tok-$code"))
            lc.reject("tok-$code", 401, code)
            advanceUntilIdle()
            assertTrue("pause keeps session marked reauthRequired", app.persisted?.reauthRequired == true)
            assertNotNull("pause keeps subkey", vault.active)

            lc.signOut()
            advanceUntilIdle()
            assertNull("sign-out after $code wipes the subkey", vault.active)
            assertEquals("sign-out after $code wipes the stores", listOf("chat-u1"), app.wipedStores)
            assertTrue(app.store.isEmpty())
            assertNull(app.persisted)
            assertEquals(KeyringUiState.Idle, lc.state.value)
        }
    }

    @Test
    fun customServerAdvertisingKeyringGetsAClearMessageNotADeadEnd() = runTest {
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request(origin = "https://chat.custom.example")))
        advanceUntilIdle()
        val locked = lc.state.value as KeyringUiState.Locked
        assertTrue(locked.reason.contains("can't use keyring sign-in"))
        assertFalse(locked.allowRetry)
        assertEquals(0, server.startCount)

        // A custom server that does not advertise keyring mode is simply not a keyring server.
        assertFalse(lc.beginSignIn(request(origin = "https://plain.custom.example", advert = KeyringAdvert(false, "", ""))))
    }

    @Test
    fun browserInstallRequiredKeepsWhatARetryNeeds() = runTest {
        val lc = lifecycle()
        val req = request(fresh = true)
        assertTrue(
            lc.beginSignIn(
                SignInRequest(
                    origin = req.origin,
                    advert = req.advert,
                    preflight = req.preflight,
                    browsers = BrowserSelection.InstallRequired(emptyList()),
                    fresh = true,
                    launcher = req.launcher,
                ),
            ),
        )
        advanceUntilIdle()
        val waiting = lc.state.value as KeyringUiState.BrowserInstallRequired
        assertEquals(Fx.ORIGIN, waiting.origin)
        assertTrue(waiting.fresh)

        // After installing one, the retry starts a fresh sign-in at the same server.
        assertTrue(lc.beginSignIn(request(origin = waiting.origin, advert = null, fresh = waiting.fresh, isRetry = true)))
        advanceUntilIdle()
        assertTrue((lc.state.value as KeyringUiState.AwaitingBrowser).fresh)
    }

    // ---- Invariant 3: pause without data loss; wipe only on two-endpoint confirmed revocation ----

    @Test
    fun plain401AndExpiredPauseWithoutWipingKeysOrStores() = runTest {
        vault.seed()
        app.store += "drafts"
        server.check = SessionCheck.UNAUTHENTICATED
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_expired")
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertTrue(app.persisted?.reauthRequired == true)
        assertNotNull("expired keeps the subkey", vault.active)
        assertTrue("expired keeps local stores", app.wipedStores.isEmpty())

        lc.reject("tok-0", 401, null)
        advanceUntilIdle()
        assertNotNull("plain 401 keeps the subkey locked in place", vault.active)
        assertTrue("plain 401 keeps local stores", app.wipedStores.isEmpty())
        assertEquals(listOf("drafts"), app.store)
    }

    @Test
    fun plain401ProbesAndWipesOnlyWhenTwoDistinctEndpointsConfirmRevocation() = runTest {
        vault.seed()
        app.store += "drafts"
        server.checkHandler = { ep ->
            when (ep) {
                ConfirmEndpoint.SUITE_APPS -> SessionCheck.REVOKED
                ConfirmEndpoint.ME -> SessionCheck.REVOKED
            }
        }
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, null, path = "/api/v1/rooms")
        advanceUntilIdle()
        assertEquals(listOf(ConfirmEndpoint.SUITE_APPS, ConfirmEndpoint.ME), server.checkedEndpoints)
        assertNull("confirmed two-endpoint revocation wipes subkey", vault.active)
        assertNull(app.persisted)
        assertEquals(listOf("chat-u1"), app.wipedStores)
        assertTrue(app.store.isEmpty())
    }

    @Test
    fun theNoteOfAPauseThatCouldNotBeSavedGoesWithThePause() = runTest {
        // A pending revocation resumes through its second check, an expired session through the profile.
        for (code in listOf("session_revoked", "session_expired")) {
            vault.seed()
            val markers = mutableSetOf<String>()
            app.pauseMarkers = markers
            server.check = SessionCheck.VALID
            server.checkGate = CompletableDeferred()
            val lc = lifecycle(restored = Fx.session("tok-0").copy(sessionId = "sid-1"))
            app.persistError = java.io.IOException("storage full")
            lc.reject("tok-0", 401, code)
            runCurrent()
            assertEquals(code, setOf("sid-1"), markers)

            if (code == "session_expired") {
                lc.refreshProfile() // while the open session can't be saved, the note stays
                advanceUntilIdle()
                assertEquals(setOf("sid-1"), markers)
                lc.reject("tok-0", 401, code)
                runCurrent()
            }
            app.persistError = null
            server.checkGate!!.complete(Unit)
            lc.refreshProfile()
            advanceUntilIdle()
            assertEquals(code, false, app.persisted?.reauthRequired)
            assertTrue("$code: the next start would pause again", markers.isEmpty())
        }
    }

    @Test
    fun revokedThenAmbiguousAnswerKeepsMarkerAndOnlySameUserValidClearsIt() = runTest {
        for (secondAnswer in listOf(SessionCheck.UNAUTHENTICATED, SessionCheck.EXPIRED, SessionCheck.TRANSIENT_ERROR)) {
            vault.seed()
            app.store.clear()
            app.store += "drafts"
            app.wipedStores.clear()
            server.checkedEndpoints.clear()
            server.check = secondAnswer
            val lc = lifecycle(restored = Fx.session("tok-$secondAnswer"))
            lc.reject("tok-$secondAnswer", 401, "session_revoked", path = "/api/v1/rooms")
            runCurrent()
            assertEquals(listOf(ConfirmEndpoint.SUITE_APPS), server.checkedEndpoints)
            assertNotNull("unconfirmed revocation ($secondAnswer) keeps subkey", vault.active)
            assertTrue("unconfirmed revocation ($secondAnswer) keeps stores", app.wipedStores.isEmpty())
            assertEquals(listOf("drafts"), app.store)
            assertEquals(
                "ambiguous second answer ($secondAnswer) must keep pendingRevocationEndpoint",
                "/api/v1/rooms",
                app.persisted?.pendingRevocationEndpoint,
            )
            assertTrue(app.persisted?.reauthRequired == true)
            scopes.removeAt(scopes.lastIndex).cancel()
        }

        // Valid second endpoint for a DIFFERENT user must NOT clear the revocation marker.
        vault.seed()
        app.store.clear()
        app.store += "drafts"
        app.wipedStores.clear()
        server.checkedEndpoints.clear()
        server.check = SessionCheck.VALID
        server.profileError = null
        server.profileResult = Fx.profile.copy(id = "different-user")
        val lcMismatch = lifecycle(restored = Fx.session("tok-mismatch"))
        lcMismatch.reject("tok-mismatch", 401, "session_revoked", path = "/api/v1/rooms")
        runCurrent()
        assertEquals("/api/v1/rooms", app.persisted?.pendingRevocationEndpoint)
        assertTrue(app.persisted?.reauthRequired == true)
        assertTrue(lcMismatch.state.value is KeyringUiState.Locked)
        scopes.removeAt(scopes.lastIndex).cancel()

        // Valid second endpoint + /api/auth/me confirming the EXACT same user clears the marker and resumes.
        vault.seed()
        app.store.clear()
        app.store += "drafts"
        app.wipedStores.clear()
        server.checkedEndpoints.clear()
        server.check = SessionCheck.VALID
        server.profileResult = Fx.profile
        val lcSame = lifecycle(restored = Fx.session("tok-same"))
        lcSame.reject("tok-same", 401, "session_revoked", path = "/api/v1/rooms")
        advanceUntilIdle()
        assertNull("confirmed same-user valid clears pendingRevocationEndpoint", app.persisted?.pendingRevocationEndpoint)
        assertFalse(app.persisted!!.reauthRequired)
        assertEquals(KeyringUiState.Ready(2), lcSame.state.value)
    }

    @Test
    fun routeBlockedWithPlain401ThenUnblockedLaterWipesWithJitteredBackoff() = runTest {
        vault.seed()
        app.store += "drafts"
        var calls = 0
        val callTimes = mutableListOf<Long>()
        val jitters = ArrayDeque(listOf(0.8, 1.25))
        server.checkHandler = { ep ->
            assertEquals(ConfirmEndpoint.SUITE_APPS, ep)
            calls++
            callTimes += testScheduler.currentTime
            when (calls) {
                1 -> SessionCheck.UNAUTHENTICATED // route blocked / ambiguous 401
                2 -> SessionCheck.TRANSIENT_ERROR // still blocked
                else -> SessionCheck.REVOKED // route unblocked later -> confirmed revocation
            }
        }
        val lc = lifecycle(
            restored = Fx.session("tok-blocked"),
            jitterFactor = { jitters.removeFirstOrNull() ?: 1.0 },
        )
        lc.reject("tok-blocked", 401, "session_revoked", path = "/api/v1/rooms")
        runCurrent()
        assertEquals(1, calls)
        assertEquals("/api/v1/rooms", app.persisted?.pendingRevocationEndpoint)
        assertNotNull(vault.active)

        // First jittered delay = 1000 * 0.8 = 800ms
        advanceTimeBy(800L)
        runCurrent()
        assertEquals(2, calls)
        assertEquals("/api/v1/rooms", app.persisted?.pendingRevocationEndpoint)
        assertNotNull(vault.active)

        // Second jittered delay = 2000 * 1.25 = 2500ms -> unblocks and wipes!
        advanceTimeBy(2_500L)
        runCurrent()
        assertEquals(3, calls)
        assertEquals(listOf(0L, 800L, 3_300L), callTimes)
        assertNull(vault.active)
        assertNull(app.persisted)
        assertEquals(listOf("chat-u1"), app.wipedStores)
    }

    @Test
    fun anOrdinaryRouteNeverConfirmsARevocationWhateverCameFirst() = runTest {
        for ((first, second) in listOf(
            "/api/v1/rooms" to ConfirmEndpoint.SUITE_APPS,
            ConfirmEndpoint.SUITE_APPS.path to ConfirmEndpoint.ME,
            ConfirmEndpoint.ME.path to ConfirmEndpoint.SUITE_APPS,
        )) {
            val vault = FakeVault().apply { seed() }
            val app = FakeApp()
            val server = FakeServer().apply { check = SessionCheck.TRANSIENT_ERROR }
            val d = StandardTestDispatcher(testScheduler)
            val lc = KeyringLifecycle(
                server = server, vault = vault, app = app, restored = Fx.session("tok-0"),
                scope = CoroutineScope(d + SupervisorJob()).also { scopes += it },
                actorDispatcher = d, workDispatcher = d, callbackHosts = setOf("chat.example.test"),
                sessionPaths = setOf("/api/auth/me"), clock = { Fx.at(nowMs) }, jitterFactor = { 1.0 },
            )
            advanceUntilIdle()
            lc.reject("tok-0", 401, "session_revoked", path = first)
            for (route in listOf("/api/v1/rooms", "/api/v1/wakes/w1/claim", "/api/v1/wakes/w2/claim", "/api/v1/ws")) {
                lc.reject("tok-0", 401, "session_revoked", path = route)
                runCurrent()
            }
            assertTrue("$first: nothing erased", app.wipedStores.isEmpty() && vault.active != null)
            assertEquals(first, app.persisted?.pendingRevocationEndpoint)
            assertEquals("$first: only the other endpoint is asked", setOf(second), server.checkedEndpoints.toSet())

            server.check = SessionCheck.REVOKED
            advanceUntilIdle()
            assertEquals("$first: confirmed", listOf("chat-u1"), app.wipedStores)
        }
    }

    @Test
    fun aSignOutWhoseCleanUpFailsStillEndsTheSignInBeingChecked() = runAndStop {
        app.verifyGate = CompletableDeferred()
        val lc = lifecycle()
        signIn(lc)
        assertEquals(KeyringUiState.Unlocking, lc.state.value)
        val before = lc.currentRingSession().second

        vault.wipeFails = true
        lc.signOut()
        runCurrent()
        assertTrue("a new epoch", lc.currentRingSession().second > before)
        app.verifyGate!!.complete(Unit)
        runCurrent()
        assertTrue("the sign-in stays ended", lc.state.value is KeyringUiState.Locked)
        assertEquals(0, app.publishCount)

        vault.wipeFails = false
        advanceUntilIdle()
        assertEquals(KeyringUiState.Idle, lc.state.value)
        assertNull(app.persisted)
    }

    @Test
    fun revokedOnSuiteAppsConfirmsAgainstMeNotSuiteAppsAgain() = runTest {
        vault.seed()
        app.store += "drafts"
        server.check = SessionCheck.REVOKED
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_revoked", path = "/api/v1/suite/apps")
        advanceUntilIdle()
        assertEquals(listOf(ConfirmEndpoint.ME), server.checkedEndpoints)
        assertNull(vault.active)
        assertEquals(listOf("chat-u1"), app.wipedStores)
    }

    @Test
    fun revokedThenTimeoutRetriesWithGrowingBackoffAndWipesOnceConfirmed() = runTest {
        vault.seed()
        app.store += "drafts"
        var calls = 0
        val callTimes = mutableListOf<Long>()
        server.checkHandler = { ep ->
            assertEquals(ConfirmEndpoint.SUITE_APPS, ep)
            calls++
            callTimes += testScheduler.currentTime
            if (calls < 3) SessionCheck.TRANSIENT_ERROR else SessionCheck.REVOKED
        }
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "device_revoked", path = "/api/auth/me")
        runCurrent()
        assertEquals(1, calls)
        assertNotNull("transient second endpoint keeps subkey until confirmed", vault.active)
        assertTrue(app.wipedStores.isEmpty())
        assertEquals("/api/auth/me", app.persisted?.pendingRevocationEndpoint)

        advanceTimeBy(999L)
        runCurrent()
        assertEquals(1, calls)

        advanceTimeBy(1L)
        runCurrent()
        assertEquals(2, calls)
        assertNotNull(vault.active)

        advanceTimeBy(1_999L)
        runCurrent()
        assertEquals(2, calls)

        advanceTimeBy(1L)
        runCurrent()
        assertEquals(3, calls)
        assertEquals(listOf(0L, 1_000L, 3_000L), callTimes)
        assertNull("confirmed on retry wipes subkey", vault.active)
        assertNull(app.persisted)
        assertEquals(listOf("chat-u1"), app.wipedStores)
        assertTrue(app.store.isEmpty())
    }

    @Test
    fun pendingRevocationSurvivesProcessDeathAndWipesOnNextStart() = runTest {
        vault.seed()
        app.store += "drafts"
        server.check = SessionCheck.TRANSIENT_ERROR
        val firstProcess = lifecycle(restored = Fx.session("tok-0"))
        firstProcess.reject("tok-0", 401, "session_revoked", path = "/api/v1/rooms")
        runCurrent()
        val persistedBeforeCrash = app.persisted!!
        assertTrue(persistedBeforeCrash.reauthRequired)
        assertEquals("/api/v1/rooms", persistedBeforeCrash.pendingRevocationEndpoint)
        assertNotNull(vault.active)
        assertTrue(app.wipedStores.isEmpty())

        // Simulate process death by cancelling the first lifecycle's scope before restarting.
        scopes.removeAt(scopes.lastIndex).cancel()
        server.checkedEndpoints.clear()
        server.check = SessionCheck.REVOKED
        val restarted = lifecycle(restored = persistedBeforeCrash)
        advanceUntilIdle()
        assertEquals(listOf(ConfirmEndpoint.SUITE_APPS), server.checkedEndpoints)
        assertNull(vault.active)
        assertNull(app.persisted)
        assertEquals(listOf("chat-u1"), app.wipedStores)
        assertEquals(KeyringUiState.Idle, restarted.state.value)
    }

    @Test
    fun explicitSignOutWipesLocalStateImmediatelyAndQueuesDurableServerLogout() = runTest {
        vault.seed()
        app.store += "drafts"
        val lc = lifecycle(restored = Fx.session("tok-signout"))
        lc.unlock()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)

        lc.signOut()
        advanceUntilIdle()
        assertNull("local subkey wiped immediately", vault.active)
        assertNull("local session wiped immediately", app.persisted)
        assertNull("engine closed immediately", app.published)
        assertEquals(listOf("chat-u1"), app.wipedStores)
        assertEquals(KeyringUiState.Idle, lc.state.value)
        assertEquals(listOf("tok-signout"), app.enqueuedLogouts)
    }

    /** Android stopped the app while the browser was open; the old session then pauses at the next start. */
    @Test
    fun aPauseKeepsTheSignInThatWaitsInTheBrowser() = runTest {
        val old = lifecycle(restored = Fx.session("tok-old"))
        assertTrue(old.beginSignIn(request()))
        advanceUntilIdle()
        assertTrue(old.state.value is KeyringUiState.AwaitingBrowser)

        val lc = lifecycle(restored = Fx.session("tok-old"))
        lc.reject("tok-old", 401, "session_expired")
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.Locked)

        val verdict = lc.deliverCallback(server.callback())
        advanceUntilIdle()
        assertTrue("the browser's answer was refused", verdict.await())
        assertTrue("${lc.state.value}", lc.state.value is KeyringUiState.Ready)
        assertNull("used once", vault.pending)
    }

    @Test
    fun processDeathWhilePausedStaysLockedUntilHealthySameUserAnswer() = runTest {
        vault.seed()
        app.store += "drafts"
        server.profileError = Exception("still down")
        val paused = Fx.session("tok-0").copy(reauthRequired = true)
        val lc = lifecycle(restored = paused)
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertEquals(0, app.publishCount)

        // Direct unlock while paused must stay locked and never publish the engine.
        lc.unlock()
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertEquals(0, app.publishCount)
        assertNotNull(vault.active)
        assertEquals(listOf("drafts"), app.store)
    }

    @Test
    fun outagePauseAutomaticallyResumesForSameUserAndRefusesDifferentUser() = runTest {
        vault.seed()
        app.store += "drafts"
        server.check = SessionCheck.UNAUTHENTICATED
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)

        // Outage plain 401 pauses without deleting keys or stores.
        lc.reject("tok-0", 401, null, path = "/api/v1/rooms")
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertNull(app.published)
        assertNotNull(vault.active)
        assertTrue(app.wipedStores.isEmpty())
        assertTrue(app.persisted?.reauthRequired == true)

        // A 200 profile for a DIFFERENT user must NOT resume.
        server.profileResult = Fx.profile.copy(id = "other-user")
        lc.refreshProfile()
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertTrue(app.persisted?.reauthRequired == true)
        assertNull(app.published)

        // Once the server returns 200 for the SAME user, the app clears reauthRequired and resumes.
        server.profileResult = Fx.profile
        lc.refreshProfile()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertFalse(app.persisted!!.reauthRequired)
        assertNotNull(app.published)
        assertNotNull(vault.active)
        assertTrue(app.wipedStores.isEmpty())
    }

    @Test
    fun flappingServerPausesAndResumesRepeatedlyWithoutDataLoss() = runTest {
        vault.seed()
        app.store += "drafts"
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)

        repeat(3) {
            server.check = SessionCheck.TRANSIENT_ERROR
            lc.reject("tok-0", 401, null, path = "/api/v1/rooms")
            advanceUntilIdle()
            assertTrue(lc.state.value is KeyringUiState.Locked)
            assertNotNull(vault.active)
            assertTrue(app.wipedStores.isEmpty())

            server.profileResult = Fx.profile
            lc.onHostActivityResumed()
            advanceUntilIdle()
            assertEquals(KeyringUiState.Ready(2), lc.state.value)
            assertFalse(app.persisted!!.reauthRequired)
        }
        assertNotNull(vault.active)
        assertTrue(app.wipedStores.isEmpty())
    }

    @Test
    fun slowProbeDoesNotDelayConfirmedRevocationFromSecondEndpoint() = runTest {
        vault.seed()
        app.store += "drafts"
        server.check = SessionCheck.VALID
        server.checkGate = CompletableDeferred()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, null, path = "/api/v1/rooms")
        advanceUntilIdle()
        assertNotNull("plain 401 keeps subkey while probing", vault.active)

        // Two distinct endpoints explicitly report revocation while the first probe is still blocked.
        lc.reject("tok-0", 401, "session_revoked", path = "/api/v1/rooms")
        lc.reject("tok-0", 401, "session_revoked", path = "/api/auth/me")
        advanceUntilIdle()
        assertEquals(listOf("chat-u1"), app.wipedStores)

        server.checkGate!!.complete(Unit)
        advanceUntilIdle()
        assertTrue(app.store.isEmpty())
        assertNull(app.persisted)
        assertNull(vault.active)
    }

    @Test
    fun routeOnly403AndStepUp403DoNotClassifyAsRejectionsWhileSession403Pauses() = runTest {
        vault.seed()
        server.check = SessionCheck.VALID
        val lc = lifecycle(restored = Fx.session("tok-0"))
        // Route-level 403 and 403 reauthentication_required are rejected at the type boundary by
        // AuthResponseClassifier.verifyHttpError and never reach KeyringLifecycle.onRejection.
        assertNull(
            org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                403,
                "application/json",
                """{"error":"Forbidden","code":"no_shared_room"}""",
            ),
        )
        assertNull(
            org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                403,
                "application/json",
                """{"code":"reauthentication_required","error":"step up"}""",
            ),
        )
        assertNotNull(vault.active)
        assertEquals(0, app.clears)
        assertFalse(app.persisted?.reauthRequired == true)

        // Definite session-level 403 pauses without deleting keys or stores.
        server.check = SessionCheck.UNAUTHENTICATED
        val orgSuspended = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
            403,
            "application/json",
            """{"error":"Organization is suspended or inactive"}""",
        )!!
        lc.onRejection(Fx.ORIGIN, "tok-0", orgSuspended, "/api/auth/me")
        advanceUntilIdle()
        assertTrue("a definite session 403 pauses without wiping subkey", app.persisted?.reauthRequired == true)
        assertNotNull(vault.active)
        assertTrue(app.wipedStores.isEmpty())
    }

    @Test
    fun passwordChangeRequired403PausesWithoutWipingSubkeyOrStores() = runTest {
        vault.seed()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        val pwChange = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
            403,
            "application/json",
            """{"code":"password_change_required","error":"Password change required"}""",
        )!!
        lc.onRejection(Fx.ORIGIN, "tok-0", pwChange, "/api/v1/rooms/r1")
        advanceUntilIdle()
        assertTrue(app.persisted?.reauthRequired == true)
        assertNotNull("session pause keeps subkey", vault.active)
        assertTrue(app.wipedStores.isEmpty())
    }

    private fun refusal(status: Int, body: String): KeyringServerException {
        val verified = AuthResponseClassifier.verifyHttpError(status, "application/json", body)!!
        return KeyringServerException(
            statusCode = status,
            message = "refused",
            errorCode = verified.errorCode,
            classification = verified.classification,
            verifiedRejection = verified,
        )
    }

    /** Ends the endless recheck with the test, which would otherwise wait for it in virtual time. */
    private fun runSuspended(body: suspend TestScope.() -> Unit) = runTest {
        try {
            body()
        } finally {
            scopes.forEach { it.cancel() }
        }
    }

    private val orgInactive get() = refusal(403, """{"code":"org_not_active","error":"Organization is suspended or inactive"}""")

    @Test
    fun aSuspendedOrganizationKeepsEverythingAndOpensAgainByItself() = runSuspended {
        vault.seed()
        app.store += "drafts"
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)

        server.profileError = orgInactive
        lc.reject("tok-0", 403, "org_not_active")
        runCurrent()
        val locked = lc.state.value as KeyringUiState.Locked
        assertEquals(KeyringLifecycle.ORG_INACTIVE_REASON, locked.reason)
        assertEquals("org_not_active", locked.errorCode)
        assertFalse("a sign-in would be refused too", locked.allowRetry)
        assertEquals("org_not_active", app.persisted!!.pauseReason)
        assertNull(app.published)

        // Suspended for a day: asked now and then, and nothing is lost.
        val before = server.profileCalls
        advanceTimeBy(24 * 3_600_000L)
        runCurrent()
        val asked = server.profileCalls - before
        assertTrue("asked $asked times in a day", asked in 90..110)
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertNotNull(vault.active)
        assertTrue("drafts" in app.store)
        assertTrue(app.wipedStores.isEmpty())
        assertEquals("a suspension is no revocation", 0, server.checkCalls)

        // Offline is not an answer: it keeps asking.
        server.profileError = Exception("offline")
        advanceTimeBy(3_600_000L)
        runCurrent()
        assertTrue(lc.state.value is KeyringUiState.Locked)

        server.profileError = null
        advanceTimeBy(900_001L)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertFalse(app.persisted!!.reauthRequired)
        assertNull(app.persisted!!.pauseReason)
        val afterResume = server.profileCalls
        advanceTimeBy(3_600_000L)
        assertEquals("no more checks once open", afterResume, server.profileCalls)
    }

    /** What the background job does. It must not end before the second endpoint answered and the wipe is done. */
    @Test
    fun aBackgroundCheckErasesADisabledAccountThatIsPausedOrLocked() = runSuspended {
        for (pausedBefore in listOf("org_not_active", "session_expired", null)) {
            vault.seed()
            app.wipedStores.clear()
            server.profileError = null
            val lc = lifecycle(restored = Fx.session("tok-0"))
            if (pausedBefore != null) {
                server.profileError = refusal(if (pausedBefore == "org_not_active") 403 else 401, """{"code":"$pausedBefore","error":"refused"}""")
                server.check = SessionCheck.UNAUTHENTICATED
                lc.reject("tok-0", if (pausedBefore == "org_not_active") 403 else 401, pausedBefore)
                runCurrent()
                assertEquals(pausedBefore, app.persisted!!.pauseReason)
            }
            assertTrue(app.wipedStores.isEmpty())

            server.profileError = refusal(401, """{"code":"device_revoked","error":"Revoked"}""")
            server.check = SessionCheck.REVOKED
            server.checkGate = CompletableDeferred()
            val job = launch { lc.checkAccess() }
            runCurrent()
            assertTrue("$pausedBefore: waits for the second endpoint", job.isActive)
            assertTrue(app.wipedStores.isEmpty())
            server.checkGate!!.complete(Unit)
            runCurrent()
            assertTrue("$pausedBefore: done", job.isCompleted)
            assertEquals("$pausedBefore", listOf("chat-u1"), app.wipedStores)
            server.checkGate = null
        }
    }

    @Test
    fun aBackgroundCheckKeepsEverythingWithoutAConfirmedEnd() = runSuspended {
        vault.seed()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        for (answer in listOf(orgInactive, refusal(401, """{"code":"session_expired","error":"Session expired"}"""), Exception("offline"))) {
            server.profileError = answer
            val asked = server.profileCalls
            val job = launch { lc.checkAccess() }
            runCurrent()
            assertTrue("$answer", job.isCompleted)
            assertTrue("$answer", server.profileCalls > asked)
            assertNotNull(vault.active)
            assertTrue(app.wipedStores.isEmpty())
        }
    }

    /** The next try of a confirmation may be minutes away, and a sleeping process never gets there. */
    @Test
    fun aBackgroundCheckAsksAtOnceForAConfirmationThatWaits() = runSuspended {
        vault.seed()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        server.check = SessionCheck.TRANSIENT_ERROR
        lc.reject("tok-0", 401, "device_revoked")
        runCurrent()
        val asked = server.checkCalls
        launch { lc.checkAccess() }.also { runCurrent() }.let { assertTrue("doesn't wait for the next try", it.isCompleted) }
        assertEquals(asked + 1, server.checkCalls)
        assertTrue(app.wipedStores.isEmpty())

        server.check = SessionCheck.REVOKED
        launch { lc.checkAccess() }
        runCurrent()
        assertEquals(listOf("chat-u1"), app.wipedStores)
    }

    @Test
    fun aSuspendedOrganizationIsStillRecheckedAfterARestartOffline() = runSuspended {
        vault.seed()
        server.profileError = Exception("offline")
        val scope = CoroutineScope(StandardTestDispatcher(testScheduler) + SupervisorJob()).also { scopes += it }
        val lc = KeyringLifecycle(
            clock = { Fx.at(Fx.START_MS) },
            server = server,
            vault = vault,
            app = app,
            restored = Fx.session("tok-0").copy(
                reauthRequired = true,
                sessionState = org.kysecurity.messages.core.keyring.SavedSessionState.PAUSED,
                pauseReason = "org_not_active",
            ),
            scope = scope,
            actorDispatcher = StandardTestDispatcher(testScheduler),
            workDispatcher = StandardTestDispatcher(testScheduler),
            callbackHosts = setOf("chat.example.test"),
            jitterFactor = { 1.0 },
        )
        runCurrent()
        assertEquals(KeyringLifecycle.ORG_INACTIVE_REASON, (lc.state.value as KeyringUiState.Locked).reason)

        server.profileError = null
        advanceTimeBy(30_001L)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun aDeletedOrganizationOrEndedSessionReplacesTheSuspension() = runSuspended {
        vault.seed()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        server.profileError = orgInactive
        lc.reject("tok-0", 403, "org_not_active")
        runCurrent()
        assertEquals("org_not_active", (lc.state.value as KeyringUiState.Locked).errorCode)

        // The session ended while suspended: signing in again is the way back, so say that.
        server.profileError = refusal(401, """{"code":"session_expired","error":"Session expired"}""")
        advanceTimeBy(30_001L)
        advanceUntilIdle()
        val locked = lc.state.value as KeyringUiState.Locked
        assertEquals(KeyringLifecycle.PAUSED_REAUTH_REASON, locked.reason)
        assertTrue(locked.allowRetry)

        // Back to suspended, then both endpoints confirm the end: wiped as usual.
        lc.reject("tok-0", 403, "org_not_active")
        runCurrent()
        assertNotNull(vault.active)
        server.profileError = refusal(401, """{"code":"session_revoked","error":"Revoked"}""")
        server.check = SessionCheck.REVOKED
        advanceTimeBy(30_001L)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Idle, lc.state.value)
        assertEquals(1, app.wipedStores.size)
    }

    @Test
    fun tapsAndTheTimerShareOneSlowProfileRequest() = runSuspended {
        vault.seed()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        server.profileError = orgInactive
        lc.reject("tok-0", 403, "org_not_active")
        runCurrent()
        val before = server.profileCalls
        val slow = CompletableDeferred<Unit>()
        server.profileGate = slow
        repeat(10) {
            lc.refreshProfile()
            runCurrent()
        }
        advanceTimeBy(24 * 3_600_000L) // the timer ticks many times meanwhile
        runCurrent()
        assertEquals(before + 1, server.profileCalls)

        server.profileError = null
        slow.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals(before + 1, server.profileCalls)
    }

    @Test
    fun aGoodAnswerSentBeforeANewerRefusalDoesNotEndThePause() = runSuspended {
        vault.seed()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        server.profileError = orgInactive
        lc.reject("tok-0", 403, "org_not_active")
        runCurrent()
        server.profileError = null
        val slow = CompletableDeferred<Unit>()
        server.profileGate = slow
        lc.refreshProfile()
        runCurrent()
        lc.reject("tok-0", 401, "session_expired") // while the request is on its way
        runCurrent()
        slow.complete(Unit)
        runCurrent()
        assertEquals(KeyringLifecycle.PAUSED_REAUTH_REASON, (lc.state.value as KeyringUiState.Locked).reason)
        assertEquals(SavedSessionState.PAUSED, app.persisted?.sessionState)
    }

    @Test
    fun aRequestFromBeforeAPauseDoesNotStandInForOneAfterIt() = runSuspended {
        vault.seed()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        server.profileGate = CompletableDeferred() // never answers
        lc.refreshProfile()
        runCurrent()
        lc.reject("tok-0", 403, "org_not_active")
        runCurrent()
        server.profileGate = null
        lc.refreshProfile()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun aConfirmationUnderWayIsNotReplacedByAValidProfile() = runSuspended {
        vault.seed()
        val asking = CompletableDeferred<Unit>()
        server.checkGate = asking
        server.check = SessionCheck.TRANSIENT_ERROR
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_revoked")
        runCurrent()
        assertEquals(1, server.checkCalls)
        repeat(10) {
            lc.refreshProfile()
            lc.onHostActivityResumed()
            runCurrent()
        }
        assertEquals("the confirmation under way goes on", 1, server.checkCalls)

        // It ends without an answer; a tap then doesn't wait for the next try.
        asking.complete(Unit)
        runCurrent()
        lc.refreshProfile()
        runCurrent()
        assertEquals(2, server.checkCalls)
        assertTrue(lc.state.value is KeyringUiState.Locked)
        server.check = SessionCheck.REVOKED
        lc.refreshProfile()
        runCurrent()
        assertEquals(KeyringUiState.Idle, lc.state.value)
    }

    @Test
    fun aRefusalDuringAConfirmationOutlivesItsValidAnswer() = runSuspended {
        vault.seed()
        val asking = CompletableDeferred<Unit>()
        server.checkGate = asking
        server.check = SessionCheck.VALID
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_revoked")
        runCurrent()
        lc.reject("tok-0", 401, "session_expired") // of another request, while the check is under way
        runCurrent()
        asking.complete(Unit)
        runCurrent()
        assertTrue("the check may be the older one", lc.state.value is KeyringUiState.Locked)
        assertNotNull(app.persisted!!.pendingRevocationEndpoint)

        advanceTimeBy(60_000L) // the next one was sent after it
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun aRefusalWhileTheSameUserIsCheckedOutlivesThatCheckToo() = runSuspended {
        vault.seed()
        val asking = CompletableDeferred<Unit>()
        server.profileGate = asking
        server.check = SessionCheck.VALID
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_revoked")
        runCurrent()
        assertEquals(1, server.profileCalls)
        lc.reject("tok-0", 403, "org_not_active")
        runCurrent()
        asking.complete(Unit)
        runCurrent()
        assertTrue(lc.state.value is KeyringUiState.Locked)
        advanceTimeBy(60_000L)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun aRefusedProfileRequestFromBeforeAPauseSaysNothingAboutIt() = runSuspended {
        vault.seed()
        val slow = CompletableDeferred<Unit>()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        server.profileGate = slow
        lc.refreshProfile()
        runCurrent()
        lc.reject("tok-0", 403, "org_not_active")
        runCurrent()
        server.profileError = refusal(401, """{"code":"session_revoked","error":"Revoked"}""")
        slow.complete(Unit)
        runCurrent()
        assertNull(app.persisted!!.pendingRevocationEndpoint)
        assertEquals("org_not_active", app.persisted!!.pauseReason)
        assertEquals(0, server.checkCalls)
    }

    @Test
    fun aProbeThatFindsTheOrganizationSuspendedKeepsAskingAndOpensAgain() = runSuspended {
        vault.seed()
        server.check = SessionCheck.ORG_NOT_ACTIVE
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, null)
        runCurrent()
        assertEquals("org_not_active", app.persisted!!.pauseReason)
        advanceTimeBy(60_000L)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun aSuspensionNeverHidesARevocationThatWaitsForItsSecondAnswer() = runSuspended {
        vault.seed()
        server.check = SessionCheck.UNAUTHENTICATED
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_revoked")
        runCurrent()
        lc.reject("tok-0", 403, "org_not_active")
        runCurrent()
        assertEquals(KeyringLifecycle.PAUSED_REAUTH_REASON, (lc.state.value as KeyringUiState.Locked).reason)
        assertNotNull(app.persisted!!.pendingRevocationEndpoint)
        assertEquals("session_revoked", app.persisted!!.pauseReason)

        server.check = SessionCheck.REVOKED
        advanceTimeBy(60_000L)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Idle, lc.state.value)
    }

    private fun assertWaiting(lc: KeyringLifecycle, why: String) {
        assertEquals(why, KeyringLifecycle.UNCONFIRMED_ERROR_CODE, (lc.state.value as? KeyringUiState.Locked)?.errorCode)
        assertNull("$why: nothing is published", app.published)
        assertNotNull(vault.active)
        assertTrue("drafts" in app.store)
        assertTrue(app.wipedStores.isEmpty())
    }

    @Test
    fun only24HoursOfThePhonesRunningClockCloseAccess() = runSuspended {
        vault.seed()
        app.store += "drafts"
        server.profileError = Exception("offline")
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        val start = Fx.at(Fx.START_MS)
        val days = 5 * KeyringLifecycle.CONFIRM_LIMIT_MS
        for (wall in listOf(start.wallMs + days, start.wallMs - days)) {
            phone = start.copy(wallMs = wall, elapsedMs = start.elapsedMs + KeyringLifecycle.CONFIRM_LIMIT_MS - 1)
            lc.checkWhenDue()
            advanceUntilIdle()
            assertEquals(KeyringUiState.Ready(2), lc.state.value)
        }

        // Set back by a day, the wall clock says no time has passed.
        phone = start.copy(elapsedMs = start.elapsedMs + KeyringLifecycle.CONFIRM_LIMIT_MS)
        lc.onHostActivityResumed()
        runCurrent()
        assertWaiting(lc, "a day without the server")
        scopes.forEach { it.cancel() } // the app's old process, with its recheck
        val relaunch = lifecycle(restored = Fx.session("tok-0"))
        relaunch.unlock()
        runCurrent()
        assertWaiting(relaunch, "a new start of the app")

        // Back online it opens by itself.
        server.profileError = null
        advanceTimeBy(30_001L)
        runCurrent()
        assertEquals(KeyringUiState.Ready(2), relaunch.state.value)
        assertEquals(phone, app.persisted!!.verified)
    }

    @Test
    fun aRestartedPhoneOpensOnlyOnceTheServerConfirms() = runSuspended {
        vault.seed()
        app.store += "drafts"
        server.profileError = Exception("offline")
        val confirmed = Fx.at(Fx.START_MS)
        // A minute later by either clock: only the count of starts tells.
        phone = confirmed.copy(wallMs = confirmed.wallMs + 60_000, elapsedMs = confirmed.elapsedMs + 60_000, boot = confirmed.boot + 1)
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        runCurrent()
        assertWaiting(lc, "restarted")
        assertEquals(0, app.publishCount)
        assertNull("no confirmation is made up", app.persisted)

        server.profileError = null
        lc.refreshProfile()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals("counted from this start of the phone on", phone, app.persisted!!.verified)
        val asked = server.profileCalls
        advanceTimeBy(3_600_000L)
        assertEquals("no more checks once open", asked, server.profileCalls)
    }

    /** Moves the running clock without letting any timer run, as while the phone sleeps. */
    private fun sleepADay() {
        nowMs += KeyringLifecycle.CONFIRM_LIMIT_MS
    }

    @Test
    fun aPhoneThatSleptADayIsClosedBeforeAnyTimerRuns() = runSuspended {
        vault.seed()
        app.store += "drafts"
        server.profileError = Exception("offline")
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        assertTrue(lc.isConfirmed())
        assertEquals(KeyringLifecycle.CONFIRM_EVERY_MS, lc.nextCheckMs())
        assertEquals("an open screen doesn't rely on one long timer", KeyringLifecycle.CLOCK_READ_EVERY_MS, lc.nextClockReadMs())
        nowMs += KeyringLifecycle.CONFIRM_LIMIT_MS - 5
        assertEquals(5L, lc.nextClockReadMs())
        assertEquals("woken at the limit, not up to 15 minutes later", 5L, lc.nextCheckMs())
        assertEquals("a notification ends at the limit too", 5L, lc.confirmedForMs())
        nowMs -= KeyringLifecycle.CONFIRM_LIMIT_MS - 5

        assertEquals(KeyringLifecycle.CONFIRM_LIMIT_MS, lc.confirmedForMs())

        sleepADay()
        assertEquals(0L, lc.confirmedForMs())
        assertEquals("nothing has run yet", KeyringUiState.Ready(2), lc.state.value)
        assertFalse(lc.isConfirmed())
        runCurrent()
        assertWaiting(lc, "asking was enough to close it")
    }

    @Test
    fun theClockIsReadInSmallStepsWhileASessionIsOpen() = runSuspended {
        vault.seed()
        app.store += "drafts"
        server.profileError = Exception("offline")
        val lc = lifecycle(restored = Fx.session("tok-0"))
        val clockScope = CoroutineScope(StandardTestDispatcher(testScheduler) + SupervisorJob()).also { scopes += it }
        clockScope.launch { lc.watchClock() }
        lc.unlock()
        runCurrent()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        val before = server.profileCalls
        advanceTimeBy(600_000L)
        runCurrent()
        assertEquals("reading asks nobody", before, server.profileCalls)

        sleepADay()
        advanceTimeBy(KeyringLifecycle.CLOCK_READ_EVERY_MS + 1)
        runCurrent()
        assertWaiting(lc, "woken after a day, no screen open")

        // It goes on for the next time.
        server.profileError = null
        advanceTimeBy(60_000L)
        runCurrent()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        server.profileError = Exception("offline")
        sleepADay()
        advanceTimeBy(KeyringLifecycle.CLOCK_READ_EVERY_MS + 1)
        runCurrent()
        assertWaiting(lc, "the second day")
    }

    @Test
    fun manyReadsAfterTheLimitCloseTheSessionOnce() = runSuspended {
        vault.seed()
        server.profileError = Exception("offline")
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        scopes.forEach { it.cancel() } // nothing takes the events, so they can be counted
        advanceUntilIdle()
        sleepADay()
        @Suppress("UNCHECKED_CAST")
        val inbox = KeyringLifecycle::class.java.getDeclaredField("inbox").apply { isAccessible = true }
            .get(lc) as kotlinx.coroutines.channels.Channel<Any>
        // Cancelled receivers don't close it.
        repeat(100) { assertFalse(lc.isConfirmed()) }
        assertEquals(1, generateSequence { inbox.tryReceive().getOrNull() }.count())
    }

    @Test
    fun aSecondEndpointsRevocationCountsAlsoWhenItWasAskedBeforeThePause() = runSuspended {
        vault.seed()
        server.check = SessionCheck.TRANSIENT_ERROR
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        val slow = CompletableDeferred<Unit>()
        server.profileGate = slow
        lc.refreshProfile()
        runCurrent()
        lc.reject("tok-0", 401, "session_revoked")
        runCurrent()
        assertTrue("one endpoint only pauses", lc.state.value is KeyringUiState.Locked)
        assertNotNull(vault.active)

        server.profileError = refusal(401, """{"code":"session_revoked","error":"revoked"}""")
        slow.complete(Unit)
        runCurrent()
        assertEquals(KeyringUiState.Idle, lc.state.value)
        assertNull(vault.active)
    }

    @Test
    fun readingTheConfirmationNeverAsksTheServer() = runSuspended {
        vault.seed()
        app.store += "drafts"
        server.profileError = Exception("offline")
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        sleepADay()
        val before = server.profileCalls
        // Each failed request is over before the next read, so nothing else holds them back.
        repeat(100) {
            assertFalse(lc.isConfirmed())
            runCurrent()
        }
        assertWaiting(lc, "read 100 times")
        assertEquals("asked once, when it closed", before + 1, server.profileCalls)

        for ((i, wait) in AuthResponseClassifier.ORG_RECHECK_BACKOFF_MS.withIndex()) {
            advanceTimeBy(wait - 1)
            repeat(100) {
                assertFalse(lc.isConfirmed())
                runCurrent()
            }
            assertEquals("not before its wait is over", before + 1 + i, server.profileCalls)
            advanceTimeBy(1)
            runCurrent()
            assertEquals(before + 2 + i, server.profileCalls)
        }

        // Back online the recheck opens it, without any read.
        server.profileError = null
        advanceTimeBy(AuthResponseClassifier.ORG_RECHECK_BACKOFF_MS.last())
        runCurrent()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertTrue(lc.isConfirmed())
    }

    @Test
    fun aSignInFromBeforeTheAppRestartedOutlivesTheClosing() = runSuspended {
        vault.seed()
        val held = Fx.session("tok-0").copy(verified = Fx.at(nowMs - KeyringLifecycle.CONFIRM_LIMIT_MS + 300_000L))
        val firstProcess = lifecycle(restored = held)
        firstProcess.beginSignIn(request())
        advanceUntilIdle()
        assertTrue(firstProcess.state.value.toString(), firstProcess.state.value is KeyringUiState.AwaitingBrowser)
        scopes.removeAt(scopes.lastIndex).cancel()

        val lc = lifecycle(restored = held)
        server.profileError = Exception("offline")
        lc.unlock()
        runCurrent()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        nowMs += 300_001L
        assertFalse(lc.isConfirmed())
        runCurrent()
        assertEquals(KeyringLifecycle.UNCONFIRMED_REASON, (lc.state.value as KeyringUiState.Locked).reason)

        server.profileError = null
        lc.deliverCallback(server.callback())
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertNotEquals("the new session is the one in use", "tok-0", app.persisted?.token)
    }

    @Test
    fun onlyASignInStartedAfterThePhoneWasTakenOffVerifiesItAgain() = runTest {
        for (offAtTheStart in listOf(true, false)) {
            vault.seed()
            app.verifiedAgain.clear()
            app.takenOff = offAtTheStart
            val held = Fx.session("tok-0").copy(verified = Fx.at(nowMs))
            val firstProcess = lifecycle(restored = held)
            firstProcess.beginSignIn(request())
            advanceUntilIdle()
            assertTrue(firstProcess.state.value.toString(), firstProcess.state.value is KeyringUiState.AwaitingBrowser)
            scopes.removeAt(scopes.lastIndex).cancel()

            app.takenOff = true
            val lc = lifecycle(restored = held)
            lc.unlock()
            advanceUntilIdle()
            assertEquals("a key still held is not enough", listOf(false), app.verifiedAgain)
            lc.deliverCallback(server.callback())
            advanceUntilIdle()
            assertEquals(listOf(false, offAtTheStart), app.verifiedAgain)
            scopes.removeAt(scopes.lastIndex).cancel()
        }
    }

    @Test
    fun anUnlockUnderWayEndsWhenTheTimeIsOver() = runSuspended {
        for (noticed in listOf(true, false)) {
            vault.seed()
            app.store += "drafts"
            server.profileError = Exception("offline")
            val open = CompletableDeferred<Unit>()
            app.verifyGate = open
            val lc = lifecycle(restored = Fx.session("tok-0").copy(verified = Fx.at(nowMs)))
            lc.unlock()
            runCurrent()
            assertEquals(KeyringUiState.Unlocking, lc.state.value)
            sleepADay()
            app.prepareStates.clear()
            if (noticed) {
                lc.checkWhenDue()
                runCurrent()
                assertWaiting(lc, "noticed while unlocking")
                assertFalse("its writes are refused", app.lastFence!!.isOpen)
            }
            open.complete(Unit)
            runCurrent()
            assertWaiting(lc, "noticed: $noticed")
            assertEquals("no engine is opened for it", emptyList<Any>(), app.prepareStates)
            assertEquals("never open to background work", emptyList<Any>(), app.publishStates)

            app.verifyGate = null
            server.profileError = null
            advanceTimeBy(30_001L)
            runCurrent()
            assertEquals(KeyringUiState.Ready(2), lc.state.value)
            app.publishStates.clear()
            app.unpublish()
            scopes.forEach { it.cancel() }
        }
    }

    @Test
    fun aSignInIsNotEndedByTheOldSessionsTime() = runSuspended {
        vault.seed()
        server.profileError = Exception("offline")
        val lc = lifecycle(restored = Fx.session("tok-0"))
        app.verifyGate = CompletableDeferred()
        lc.beginSignIn(request())
        runCurrent()
        nowMs += 60_000
        lc.deliverCallback(server.callback())
        runCurrent()
        assertEquals(KeyringUiState.Unlocking, lc.state.value)
        phone = Fx.at(nowMs).copy(elapsedMs = Fx.at(Fx.START_MS + KeyringLifecycle.CONFIRM_LIMIT_MS).elapsedMs)
        lc.checkWhenDue()
        runCurrent()
        assertEquals("the sign-in was ended", KeyringUiState.Unlocking, lc.state.value)
        app.verifyGate!!.complete(Unit)
        runCurrent()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals("counted from the exchange, not from when it was saved", Fx.at(nowMs), app.persisted!!.verified)
    }

    @Test
    fun anAnswerCountsFromWhenTheServerWasAsked() = runSuspended {
        vault.seed()
        // The first is an ordinary renewal, the second ends a pause, the third a revocation nobody confirmed.
        for (refused in listOf(null, "org_not_active", "session_revoked")) {
            server.profileError = null
            server.check = SessionCheck.VALID
            val lc = lifecycle(restored = Fx.session("tok-0").copy(verified = Fx.at(nowMs)))
            lc.unlock()
            runCurrent()
            val slow = CompletableDeferred<Unit>()
            server.profileGate = slow
            nowMs += KeyringLifecycle.CONFIRM_EVERY_MS
            if (refused != null) lc.reject("tok-0", if (refused == "session_revoked") 401 else 403, refused)
            runCurrent()
            if (refused != "session_revoked") lc.refreshProfile()
            runCurrent()
            val asked = Fx.at(nowMs)
            nowMs += 3_600_000L // the phone sleeps before it reads the answer
            slow.complete(Unit)
            runCurrent()
            assertEquals("$refused", KeyringUiState.Ready(2), lc.state.value)
            assertEquals("$refused", asked, app.persisted!!.verified)
            server.profileGate = null
            app.unpublish()
            scopes.forEach { it.cancel() }
        }
    }

    @Test
    fun aSessionSavedByAnOlderVersionOpensAfterOneCheck() = runSuspended {
        vault.seed()
        app.store += "drafts"
        server.profileGate = CompletableDeferred()
        val lc = lifecycle(restored = Fx.session("tok-0").copy(verified = null))
        lc.unlock()
        runCurrent()
        assertWaiting(lc, "never confirmed")
        assertEquals(1, server.profileCalls)
        server.profileGate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals(1, server.profileCalls)
        assertTrue("drafts" in app.store)
    }

    @Test
    fun aRefusalReplacesTheWaitForAConfirmation() = runSuspended {
        vault.seed()
        app.store += "drafts"
        server.profileError = Exception("offline")
        val lc = lifecycle(restored = Fx.session("tok-0").copy(verified = null))
        lc.unlock()
        runCurrent()
        assertWaiting(lc, "never confirmed")
        server.profileError = refusal(401, """{"code":"session_expired","error":"Session expired"}""")
        advanceTimeBy(30_001L)
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.PAUSED_REAUTH_REASON, (lc.state.value as KeyringUiState.Locked).reason)
        assertTrue(app.wipedStores.isEmpty())
    }

    @Test
    fun useRenewsTheConfirmationWithoutTouchingOpenScreens() = runTest {
        vault.seed()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        val opened = app.publishCount
        nowMs += KeyringLifecycle.CONFIRM_EVERY_MS - 1
        lc.checkWhenDue()
        advanceUntilIdle()
        assertEquals("confirmed a moment ago", 0, server.profileCalls)
        nowMs += 1
        lc.checkWhenDue()
        advanceUntilIdle()
        assertEquals(1, server.profileCalls)
        assertEquals(Fx.at(nowMs), app.confirmations.single().verified)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals(opened, app.publishCount)
    }

    /** An open session whose last confirmation is just old enough to ask again. */
    private suspend fun TestScope.dueSession(): KeyringLifecycle {
        vault.seed()
        app.store += "drafts"
        val lc = lifecycle(restored = Fx.session("tok-0").copy(verified = Fx.at(nowMs)))
        lc.unlock()
        advanceUntilIdle()
        assertFalse("confirmed a moment ago", lc.isCheckDue())
        nowMs += KeyringLifecycle.CONFIRM_EVERY_MS
        assertTrue(lc.isCheckDue())
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        return lc
    }

    @Test
    fun aScreenWaitsForTheAnswerThatIsDue() = runSuspended {
        val lc = dueSession()
        val asking = CompletableDeferred<Unit>()
        server.profileGate = asking
        val screen = launch { lc.awaitDueCheck() }
        advanceTimeBy(KeyringLifecycle.SCREEN_WAIT_MS - 1)
        assertTrue("still asking", screen.isActive)
        asking.complete(Unit)
        runCurrent()
        assertTrue(screen.isCompleted)
        assertFalse(lc.isCheckDue())
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun withoutAnAnswerAScreenWaitsThreeSecondsAndTheSessionStaysOpen() = runSuspended {
        val lc = dueSession()
        server.profileGate = CompletableDeferred() // never answers
        val screen = launch { lc.awaitDueCheck() }
        advanceTimeBy(KeyringLifecycle.SCREEN_WAIT_MS - 1)
        assertTrue(screen.isActive)
        advanceTimeBy(2)
        assertTrue(screen.isCompleted)
        assertEquals("inside the limit the phone works offline", KeyringUiState.Ready(2), lc.state.value)
        assertTrue("the next return asks again", lc.isCheckDue())
        assertTrue("drafts" in app.store)
    }

    @Test
    fun whenTheWaitEndsARefusalHasAlreadyClosedTheSession() {
        for (body in listOf(
            401 to """{"code":"session_revoked","error":"Session revoked"}""",
            401 to """{"code":"session_expired","error":"Session expired"}""",
            403 to """{"code":"org_not_active","error":"Organization is suspended or inactive"}""",
        )) {
            runSuspended {
                val lc = dueSession()
                server.profileError = refusal(body.first, body.second)
                // Only one endpoint has said so; the other one never answers.
                server.checkGate = CompletableDeferred()
                val screen = launch { lc.awaitDueCheck() }
                advanceTimeBy(KeyringLifecycle.SCREEN_WAIT_MS + 1)
                assertTrue(body.second, screen.isCompleted)
                assertTrue(body.second, lc.state.value is KeyringUiState.Locked)
                assertTrue("one answer deletes nothing", app.wipedStores.isEmpty())
                server.profileError = null
                server.checkGate = null
                app.unpublish()
            }
        }
    }

    @Test
    fun rejectionForASupersededSessionIsIgnored() = runTest {
        server.check = SessionCheck.REVOKED
        val lc = lifecycle(restored = Fx.session("tok-0"))
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)

        lc.reject("tok-0", 401, "session_revoked")
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertNotNull(vault.active)
        assertEquals("tok-new-1", app.persisted!!.token)
        assertTrue(app.wipedStores.isEmpty())
    }

    @Test
    fun rejectionForATokenTheLifecycleDoesNotOwnIsIgnored() = runTest {
        // Invariant 6: self-hosted tokens reach the lifecycle too, and must change nothing.
        vault.seed()
        val lc = lifecycle()
        val selfRevoked = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
            401,
            "application/json",
            """{"code":"session_revoked","error":"revoked"}""",
        )!!
        lc.onRejection("https://self.hosted.test", "self-tok", selfRevoked, "/api/v1/rooms")
        advanceUntilIdle()
        assertNotNull(vault.active)
        assertEquals(0, app.clears)
        assertTrue(app.wipedStores.isEmpty())
        assertEquals(0, server.checkCalls)
    }

    @Test
    fun staleProfileRefreshFromBeforeRejectionCannotResurrectPausedSession() = runTest {
        vault.seed()
        server.profileGate = CompletableDeferred()
        server.profileResult = Fx.profile.copy(displayName = "Alice Renamed")
        server.check = SessionCheck.UNAUTHENTICATED
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.refreshProfile()
        advanceUntilIdle()
        lc.reject("tok-0", 401, null)
        advanceUntilIdle()
        assertTrue(app.persisted?.reauthRequired == true)

        // Complete the stale pre-rejection profile response: epoch changed, so it must be dropped.
        server.profileGate!!.complete(Unit)
        advanceUntilIdle()
        assertTrue("stale profile response must not clear pause", app.persisted?.reauthRequired == true)
        assertTrue(lc.state.value is KeyringUiState.Locked)

        server.check = SessionCheck.REVOKED
        lc.reject("tok-0", 401, "session_revoked")
        advanceUntilIdle()
        assertEquals("confirmed revocation still wipes", listOf("chat-u1"), app.wipedStores)
    }

    @Test
    fun profileRefreshUpdatesTheLiveSession() = runTest {
        server.profileResult = Fx.profile.copy(displayName = "Alice Renamed")
        server.check = SessionCheck.REVOKED
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.refreshProfile()
        advanceUntilIdle()
        assertEquals("Alice Renamed", app.persisted!!.profile.displayName)
        lc.reject("tok-0", 401, "session_revoked")
        advanceUntilIdle()
        assertNull(app.persisted)
    }

    // ---- Invariant 4: the vault commits only the current save ----

    @Test
    fun stalePromptFinishingAfterANewerSaveNeverTouchesTheNewerCache() = runTest {
        val firstPrompt = CompletableDeferred<Unit>().also { vault.sealGates += it }
        val lc = lifecycle()
        signIn(lc)
        assertEquals(KeyringUiState.Unlocking, lc.state.value)

        signIn(lc) // user retries; the first prompt is still open
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals(listOf("save-2"), vault.commits)

        firstPrompt.complete(Unit)
        advanceUntilIdle()
        assertEquals("save-2", vault.active!!.ownerId)
        assertEquals(listOf("save-1"), vault.discarded)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    // ---- Sign-in protocol and fail-closed paths (ported from the coordinator suite) ----

    @Test
    fun forgedCallbackIsIgnoredWithoutTouchingTheSeed() = runTest {
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request()))
        advanceUntilIdle()
        val seed = vault.pending!!.seed.copyOf()
        lc.deliverCallback("${Fx.ORIGIN}/auth/android/callback?code=evil&state=wrong#kh=bad&kh_pk=xwing:1&kh_kv=1&kh_rv=${Fx.KEYRING_VERSION}")
        lc.deliverCallback("${Fx.ORIGIN}/auth/android/callback?code=c&state=${server.lastState}&bad=%zz#kh=abc")
        lc.deliverCallback("${Fx.ORIGIN}/auth/android/callback?code=c&state=wrong#kh=%zz&kh_pk=xwing:1&kh_kv=1&kh_rv=${Fx.KEYRING_VERSION}")
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.AwaitingBrowser)
        assertArrayEquals(seed, vault.pending!!.seed)

        lc.deliverCallback("${Fx.ORIGIN}/auth/android/callback?code=c&state=${server.lastState}#kh=%zz&kh_pk=xwing:1&kh_kv=1&kh_rv=${Fx.KEYRING_VERSION}")
        advanceUntilIdle()
        assertTrue((lc.state.value as KeyringUiState.Locked).reason.contains("Malformed", ignoreCase = true))
        assertNull("a matching callback consumes the seed", vault.pending)
    }

    @Test
    fun resumingWithoutACallbackWipesTheSeedAndOffersTryAgain() = runTest {
        val lc = lifecycle()
        lc.beginSignIn(request())
        advanceUntilIdle()
        assertNotNull(vault.pending)
        lc.onHostActivityResumed()
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.NoCallback)
        assertNull(vault.pending)
    }

    @Test
    fun stepUpRetriesFreshOnceAndNeverLoops() = runTest {
        app.outcome = VerifyOutcome.StepUp
        val lc = lifecycle()
        signIn(lc)
        assertFalse(server.lastFresh)
        assertEquals(KeyringUiState.StepUpRequired(Fx.ORIGIN), lc.state.value)
        signIn(lc, fresh = true)
        assertTrue(server.lastFresh)
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertNull(app.persisted)
    }

    @Test
    fun preflightFailuresNeverCallStart() = runTest {
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request(preflight = AppLinkPreflightResult.LinkHandlingDisabled("chat.example.test", "pkg"))))
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.LinkHandlingDisabled)
        assertTrue(lc.beginSignIn(request(preflight = AppLinkPreflightResult.UnverifiedBuild("chat.example.test"))))
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.UnverifiedBuild)
        assertEquals(0, server.startCount)
        assertTrue(launched.isEmpty())
    }

    @Test
    fun codeExpiredInvalidatedKeyAndUnverifiedBuildFailClosedWithoutRegenerating() = runTest {
        server.exchangeError = KeyringServerException(400, "authorization code expired", "code_expired")
        val lc = lifecycle(restored = Fx.session("tok-0").copy(account = Fx.account))
        signIn(lc)
        val locked = lc.state.value as KeyringUiState.Locked
        assertTrue(locked.reason.contains("expired", ignoreCase = true))
        assertTrue(locked.allowRetry)

        vault.seed()
        vault.openResult = SubkeyOpenResult.Invalidated
        lc.unlock()
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertNull("an invalidated key is deleted, never regenerated", vault.active)
        assertEquals(0, app.verifyCalls)

        val unverified = lifecycle(restored = Fx.session("tok-u").copy(unverifiedBuild = true))
        unverified.unlock()
        advanceUntilIdle()
        val u = unverified.state.value as KeyringUiState.Locked
        assertTrue(u.isUnverifiedBuild)
        assertFalse(u.allowRetry)
    }

    @Test
    fun declinedDeviceLockNeverWipesAndRetriesCleanly() = runTest {
        vault.sealError = KeyringUserAuthRequiredException("Device unlock required")
        val lc = lifecycle()
        signIn(lc)
        val authLocked = lc.state.value as KeyringUiState.Locked
        assertTrue(authLocked.requiresDeviceAuth)
        assertEquals(Fx.ORIGIN, authLocked.origin)
        assertNull(app.persisted)

        vault.sealError = null
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)

        // A declined prompt while unlocking from the cache keeps the cache.
        val wipes = vault.wipes
        vault.openResult = SubkeyOpenResult.AuthenticationRequired
        app.published = null // process restart
        val relaunch = lifecycle(restored = app.persisted)
        relaunch.unlock()
        advanceUntilIdle()
        assertTrue((relaunch.state.value as KeyringUiState.Locked).requiresDeviceAuth)
        assertEquals(wipes, vault.wipes)
        assertNotNull(vault.active)

        vault.openResult = null
        relaunch.unlock()
        advanceUntilIdle()
        assertEquals(KeyringUiState.Ready(2), relaunch.state.value)
    }

    @Test
    fun saveAndPersistFailuresLockInsteadOfSticking() = runTest {
        vault.sealError = IllegalStateException("Keystore unavailable")
        val lc = lifecycle()
        signIn(lc)
        assertTrue((lc.state.value as KeyringUiState.Locked).reason.contains("Keystore unavailable"))

        vault.sealError = null
        app.persistError = IllegalStateException("SessionStore write failed")
        signIn(lc)
        val locked = lc.state.value as KeyringUiState.Locked
        assertEquals(KeyringLifecycle.SESSION_NOT_SAVED_REASON, locked.reason)
        assertEquals(0, app.publishCount)
    }

    @Test
    fun retriesKeepThePortAndRefetchSettingsForUnpinnedOrigins() = runTest {
        val withPort = "https://chat.example.test:8443"
        val lc = lifecycle()
        assertTrue(lc.beginSignIn(request(origin = withPort, preflight = AppLinkPreflightResult.LinkHandlingDisabled("chat.example.test", "pkg"))))
        advanceUntilIdle()
        assertEquals(withPort, (lc.state.value as KeyringUiState.LinkHandlingDisabled).origin)

        // Retry without settings reuses the remembered advert.
        assertTrue(lc.beginSignIn(request(origin = withPort, advert = null, isRetry = true)))
        advanceUntilIdle()
        assertEquals(withPort, (lc.state.value as KeyringUiState.AwaitingBrowser).origin)
        assertEquals(0, server.advertCalls)

        // A cold lifecycle has nothing remembered: a retry refetches; a first attempt does not start.
        val cold = lifecycle()
        assertFalse(cold.beginSignIn(request(origin = withPort, advert = null)))
        assertTrue(cold.beginSignIn(request(origin = withPort, advert = null, fresh = true, isRetry = true)))
        advanceUntilIdle()
        assertTrue((cold.state.value as KeyringUiState.AwaitingBrowser).fresh)
        assertEquals(1, server.advertCalls)
        assertTrue(server.lastFresh)
    }

    @Test
    fun handoffNotExpectedOrIncompleteScopeFailsClosed() = runTest {
        server.handoffExpected = false
        val lc = lifecycle()
        signIn(lc)
        assertEquals(KeyringLifecycle.USE_BROWSER, (lc.state.value as KeyringUiState.Locked).reason)

        server.handoffExpected = true
        server.bindingHandoffExpected = false
        signIn(lc)
        assertEquals(KeyringLifecycle.USE_BROWSER, (lc.state.value as KeyringUiState.Locked).reason)

        server.bindingHandoffExpected = true
        server.bindingOrg = ""
        signIn(lc)
        assertTrue(lc.state.value is KeyringUiState.Locked)

        assertEquals(0, app.verifyCalls)
        assertNull(app.persisted)
        assertTrue(vault.commits.isEmpty())
    }

    @Test
    fun selfHostedServerNeverEntersTheLifecycle() = runTest {
        val lc = lifecycle()
        val handled = lc.beginSignIn(request(advert = KeyringAdvert(hostedMode = false, issuer = "", clientId = "")))
        advanceUntilIdle()
        assertFalse(handled)
        assertEquals(KeyringUiState.Idle, lc.state.value)
        assertEquals(0, server.startCount)
        assertNull(vault.pending)
    }

    @Test
    fun legacyIdentityFailsClosedOnSignInAndCacheUnlock() = runTest {
        app.outcome = VerifyOutcome.LegacyKey
        val lc = lifecycle()
        signIn(lc)
        val signInLocked = lc.state.value as KeyringUiState.Locked
        assertEquals(KeyringLifecycle.LEGACY_KEY_ERROR_CODE, signInLocked.errorCode)
        assertFalse(signInLocked.allowRetry)
        assertNull(app.persisted)
        assertNull(vault.active)

        vault.seed()
        val relaunch = lifecycle(restored = Fx.session("tok-legacy"))
        relaunch.unlock()
        advanceUntilIdle()
        val cacheLocked = relaunch.state.value as KeyringUiState.Locked
        assertEquals(KeyringLifecycle.LEGACY_KEY_ERROR_CODE, cacheLocked.errorCode)
        assertEquals(0, app.publishCount)
    }

    @Test
    fun stagingBuildRejectsProductionAndNeverCallsStart() = runTest {
        val lc = lifecycle(staging = true)
        assertTrue(lc.beginSignIn(request(origin = KeyringOriginPolicy.PROD_CHAT_ORIGIN)))
        advanceUntilIdle()
        val locked = lc.state.value as KeyringUiState.Locked
        assertFalse(locked.allowRetry)
        assertTrue(locked.reason.contains("Staging"))
        assertEquals(0, server.startCount)
    }

    @Test
    fun anotherAccountIsRefusedUntilTheOneOnThisPhoneSignsOut() = runTest {
        val mine = Fx.session("tok-0", userId = "someone-else").copy(sessionId = "sid-0")
        app.persisted = mine
        val lc = lifecycle(restored = mine)
        signIn(lc)
        assertEquals(KeyringLifecycle.ANOTHER_ACCOUNT_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
        assertEquals("nothing was saved", mine, app.persisted)
        assertTrue("nothing was deleted", app.wipedStores.isEmpty())
        assertTrue("its key was never cached", vault.commits.isEmpty())
        assertEquals("its access ends again", listOf("tok-new-1"), server.logouts)

        lc.signOut()
        advanceUntilIdle()
        assertEquals(listOf("someone-else"), app.wipedStores)
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
    }

    @Test
    fun interruptedUnlockLocksInsteadOfSpinning() = runTest {
        vault.seed()
        vault.loadStart = SubkeyLoadStart.Ready { throw kotlinx.coroutines.CancellationException("prompt torn down") }
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.unlock()
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.Locked)
        assertNotNull("cancellation never wipes", vault.active)
    }

    // ---- The engine ends before anything it could write to is deleted ----

    /** Notes whether the engine was still published at each deletion, and which ones happened. */
    private class WipeOrder(val base: FakeApp) : HostedAppPort by base {
        val openAt = mutableListOf<String>()
        val removed = mutableListOf<String>()
        var closeFails = false
        private fun at(step: String) {
            if (base.published != null) openAt += step
        }
        override fun unpublish() {
            if (closeFails) error("still writing")
            base.unpublish()
        }
        override fun clearSessionIfMatches(sessionId: String): Boolean = true.also { at("session"); base.clearSession() }
        override fun wipeLocalStoresVerified(session: HostedSession): Boolean = true.also { at("stores"); base.wipeLocalStores(session) }
        override fun removeWipeJournalEntry(sessionId: String): Boolean = true.also { at("journal"); removed += sessionId }
        override fun enqueueServerLogoutResult(origin: String, pin: String?, token: String) = HostedAppPort.LogoutEnqueueResult.QUEUED
    }

    private fun TestScope.readyWith(port: HostedAppPort, session: HostedSession): KeyringLifecycle {
        vault.seed()
        val d = StandardTestDispatcher(testScheduler)
        val lc = KeyringLifecycle(
            server = server, vault = vault, app = port, restored = session,
            scope = CoroutineScope(d + SupervisorJob()).also { scopes += it },
            actorDispatcher = d, workDispatcher = d, callbackHosts = setOf("chat.example.test"),
            sessionPaths = setOf("/api/auth/me"), clock = { Fx.at(nowMs) }, jitterFactor = { 1.0 },
        )
        lc.unlock()
        advanceUntilIdle()
        assertTrue(lc.state.value is KeyringUiState.Ready)
        return lc
    }

    @Test
    fun theEngineEndsBeforeASignOutARevocationOrAnotherAccountDeletesItsStores() = runTest {
        val mine = Fx.session("tok-1").copy(sessionId = "sid-1")
        val ways = mapOf<String, (KeyringLifecycle) -> Unit>(
            "sign-out" to { it.signOut() },
            "revocation" to {
                server.check = SessionCheck.REVOKED
                it.reject("tok-1", 401, "session_revoked")
            },
            "another account" to { it.adoptSession(Fx.session("tok-2", userId = "chat-u2").copy(sessionId = "sid-2")) },
        )
        for ((name, act) in ways) {
            val port = WipeOrder(FakeApp())
            val lc = readyWith(port, mine)
            act(lc)
            advanceUntilIdle()
            assertEquals("$name: open while deleting", emptyList<String>(), port.openAt)
            assertEquals(name, listOf("sid-1"), port.removed)
            assertEquals(name, listOf("chat-u1"), port.base.wipedStores)
            // Only an access that ended is told: the others came from the person holding the phone.
            assertEquals(name, listOf(name == "revocation"), port.base.wipesForEndedAccess)
            assertEquals(name, if (name == "revocation") 1 else 0, port.base.erasedNotices)
            lc.retire()
        }
    }

    @Test
    fun aWipeIsNotFinishedWhileTheEngineCannotBeClosed() = runTest {
        for (revoked in listOf(false, true)) {
            val port = WipeOrder(FakeApp()).apply { closeFails = true }
            val lc = readyWith(port, Fx.session("tok-1").copy(sessionId = "sid-1"))
            if (revoked) {
                server.check = SessionCheck.REVOKED
                lc.reject("tok-1", 401, "session_revoked")
            } else {
                lc.signOut()
            }
            testScheduler.runCurrent()
            assertEquals("revoked=$revoked", emptyList<String>(), port.removed)
            assertEquals("nothing is called deleted yet", 0, port.base.erasedNotices)
            assertEquals("revoked=$revoked ${lc.state.value}", KeyringLifecycle.STORAGE_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
            lc.retire()
        }
    }

    @Test
    fun adoptionChecksOnceMoreUnderTheLockThatASignOutTakes() = runTest {
        var signedOut = false
        val port = object : HostedAppPort by app {
            override fun <T> withPersistenceLock(block: () -> T): T {
                signedOut = true // it got the lock first
                return block()
            }
        }
        val d = StandardTestDispatcher(testScheduler)
        val lc = KeyringLifecycle(
            server = server, vault = vault, app = port, restored = null,
            scope = CoroutineScope(d + SupervisorJob()).also { scopes += it },
            actorDispatcher = d, workDispatcher = d, callbackHosts = setOf("chat.example.test"),
            clock = { Fx.at(nowMs) },
        )
        lc.adoptSession(Fx.session("tok-1")) { !signedOut }
        advanceUntilIdle()
        assertTrue(signedOut)
        assertNull(app.persisted)
        assertNull(lc.currentRingSession().first)
        assertEquals(KeyringUiState.Idle, lc.state.value)
    }

    @Test
    fun aReplacedLifecycleWritesNothingMore() = runTest {
        var attempts = 0
        val port = object : HostedAppPort by app {
            override fun persistSessionChecked(session: HostedSession): Boolean = false.also { attempts++ }
        }
        val lc = readyWith(port, Fx.session("tok-1").copy(sessionId = "sid-1"))
        lc.signOut()
        testScheduler.runCurrent()
        assertEquals(1, attempts)
        testScheduler.advanceTimeBy(1_001)
        testScheduler.runCurrent()
        assertEquals("it tries again by itself", 2, attempts)
        lc.retire()
        lc.signOut()
        testScheduler.advanceTimeBy(60_000) // bounded: without retire() it would go on forever
        testScheduler.runCurrent()
        scopes.forEach { it.cancel() }
        assertEquals(2, attempts)
    }

    @Test
    fun aReplacedLifecycleTellsTheCallerThatItsSessionWasNotTakenOver() = runTest {
        val lc = readyWith(app, Fx.session("tok-1"))
        lc.retire()
        val saved = app.persisted
        val refusals = mutableListOf<String?>()
        lc.adoptSession(Fx.session("tok-2"), onRefused = { refusals += it })
        advanceUntilIdle()
        assertEquals("the caller ends the new session on the server", listOf<String?>(null), refusals)
        assertEquals(saved, app.persisted)
    }

    @Test
    fun aSignInNeverReplacesASessionThatIsSigningOutOrWasNotOpened() = runTest {
        val unopened = org.kysecurity.messages.core.session.StartupSessionLoader.SESSION_UNREADABLE_REASON
        for ((atTheLock, reason) in listOf(
            false to KeyringLifecycle.SIGN_OUT_PENDING_REASON,
            true to KeyringLifecycle.SIGN_OUT_PENDING_REASON,
            false to unopened,
            true to unopened,
        )) {
            val vault = FakeVault().apply { seed(subkey = ByteArray(32) { 0x11 }) }
            val cached = vault.active
            val app = FakeApp()
            var isBlocked = !atTheLock
            val port = object : HostedAppPort by app {
                override fun newSessionRefusal() = if (isBlocked) reason else null
                override fun <T> withPersistenceLock(block: () -> T): T {
                    isBlocked = true // it got the lock first
                    return block()
                }
            }
            val d = StandardTestDispatcher(testScheduler)
            val lc = KeyringLifecycle(
                server = server, vault = vault, app = port, restored = null,
                scope = CoroutineScope(d + SupervisorJob()).also { scopes += it },
                actorDispatcher = d, workDispatcher = d, callbackHosts = setOf("chat.example.test"),
                clock = { Fx.at(nowMs) },
            )
            val before = server.logouts.size
            signIn(lc)
            assertTrue("$atTheLock", isBlocked)
            assertNull("$atTheLock", app.persisted)
            // Refused before anything is replaced: the cached key stays. At the lock the new one is there already.
            assertEquals("$atTheLock: no key of a session that is not saved", if (atTheLock) null else cached, vault.active)
            assertEquals("$atTheLock: the new session is ended", before + 1, server.logouts.size)
            val state = lc.state.value as KeyringUiState.Locked
            assertEquals("$atTheLock", reason, state.reason)
            lc.retire()
        }
    }

    @Test
    fun aRefusedAdoptionIsReportedOnceAndAnAcceptedOneNever() = runTest {
        for (refusedAt in listOf("never", "start", "lock")) {
            val app = FakeApp()
            var accepted = refusedAt != "start"
            val port = object : HostedAppPort by app {
                override fun <T> withPersistenceLock(block: () -> T): T {
                    if (refusedAt == "lock") accepted = false
                    return block()
                }
            }
            val d = StandardTestDispatcher(testScheduler)
            val lc = KeyringLifecycle(
                server = server, vault = vault, app = port, restored = null,
                scope = CoroutineScope(d + SupervisorJob()).also { scopes += it },
                actorDispatcher = d, workDispatcher = d, callbackHosts = setOf("chat.example.test"),
                clock = { Fx.at(nowMs) },
            )
            var refused = 0
            lc.adoptSession(Fx.session("tok-1"), onRefused = { refused++ }) { accepted }
            advanceUntilIdle()
            assertEquals(refusedAt, if (refusedAt == "never") 0 else 1, refused)
            assertEquals(refusedAt, refusedAt == "never", app.persisted != null)
            lc.retire()
        }
    }

    @Test
    fun aSessionThatCannotBeSavedIsNotAdoptedAndTheCallerHearsWhy() = runTest {
        app.persistError = java.io.IOException("storage full")
        val lc = lifecycleWith(app)
        val reasons = mutableListOf<String?>()
        lc.adoptSession(Fx.session("tok-1"), onRefused = { reasons += it }) { true }
        advanceUntilIdle()
        assertEquals(listOf<String?>(KeyringLifecycle.SESSION_NOT_SAVED_REASON), reasons)
        assertNull(app.persisted)
        assertNull(lc.currentRingSession().first)
        assertEquals(KeyringLifecycle.SESSION_NOT_SAVED_REASON, (lc.state.value as KeyringUiState.Locked).reason)
    }

    @Test
    fun aBrowserSignInThatCannotBeSavedLeavesNoKeyAndEndsItsSession() = runTest {
        app.persistError = java.io.IOException("storage full")
        val lc = lifecycleWith(app)
        val before = server.logouts.size
        signIn(lc)
        assertNull(app.persisted)
        assertNull("no key of a session that is not saved", vault.active)
        assertEquals("the new session is ended", before + 1, server.logouts.size)
        assertEquals(KeyringLifecycle.SESSION_NOT_SAVED_REASON, (lc.state.value as KeyringUiState.Locked).reason)
        // With space again, the next sign-in works.
        app.persistError = null
        signIn(lc)
        assertTrue(app.persisted != null)
    }

    @Test
    fun anAdoptionStoppedByACleanupIsReportedOnce() = runTest {
        // An earlier account's data can't be deleted.
        app.ensureNamespaceClean = { false }
        val lc = lifecycleWith(app)
        val reasons = mutableListOf<String?>()
        lc.adoptSession(Fx.session("tok-1"), onRefused = { reasons += it }) { true }
        advanceUntilIdle()
        assertEquals(1, reasons.size)
        assertNotNull(reasons.single())
        assertEquals(reasons.single(), (lc.state.value as KeyringUiState.Locked).reason)
        assertNull(app.persisted)

        // The account still held can't be deleted.
        val held = FakeApp()
        val port = object : HostedAppPort by held {
            override fun wipeLocalStoresVerified(session: HostedSession) = false
        }
        val second = lifecycleWith(port)
        second.adoptSession(Fx.session("tok-1").copy(sessionId = "sid-1")) { true }
        advanceUntilIdle()
        assertEquals("tok-1", held.persisted?.token)
        reasons.clear()
        val other = Fx.session("tok-2").let { it.copy(sessionId = "sid-2", profile = it.profile.copy(id = "u-other")) }
        second.adoptSession(other, onRefused = { reasons += it }) { true }
        advanceUntilIdle()
        assertEquals(1, reasons.size)
        assertNotNull(reasons.single())
        assertNotEquals("tok-2", held.persisted?.token)
        assertTrue("the lifecycle ends no session it was only offered", "tok-2" !in held.enqueuedLogouts)
    }

    @Test
    fun anAdoptionStillWaitingWhenTheLifecycleIsReplacedIsReportedOnce() = runTest {
        val lc = lifecycleWith(app)
        advanceUntilIdle()
        val reasons = mutableListOf<String?>()
        lc.adoptSession(Fx.session("tok-1"), onRefused = { reasons += it }) { true }
        lc.retire()
        assertTrue(reasons.isEmpty())
        lc.adoptSession(Fx.session("tok-2"), onRefused = { reasons += it }) { true }
        advanceUntilIdle()
        assertEquals(listOf<String?>(null, null), reasons)
        assertNull(app.persisted)
    }

    @Test
    fun anAdoptionThatFailsHalfwayIsReportedOnce() = runTest {
        app.ensureNamespaceClean = { throw IllegalStateException("broken") }
        val lc = lifecycleWith(app)
        val reasons = mutableListOf<String?>()
        lc.adoptSession(Fx.session("tok-1"), onRefused = { reasons += it; throw IllegalStateException("caller fails too") }) { true }
        advanceUntilIdle()
        assertEquals(listOf<String?>("broken"), reasons)
        assertNull(app.persisted)
    }

    @Test
    fun aLogoutHandedBackAfterTheLifecycleWasReplacedIsStillQueued() = runTest {
        val lc = lifecycleWith(app)
        advanceUntilIdle()
        val gate = CompletableDeferred<Unit>()
        server.logoutGate = gate
        server.logoutResult = false
        server.handoffExpected = false
        signIn(lc)
        assertTrue(app.enqueuedLogouts.isEmpty())
        lc.retire()
        gate.complete(Unit)
        advanceUntilIdle()
        assertEquals(1, app.enqueuedLogouts.size)
    }

    private fun TestScope.lifecycleWith(port: HostedAppPort, restored: HostedSession? = null): KeyringLifecycle {
        val d = StandardTestDispatcher(testScheduler)
        return KeyringLifecycle(
            server = server, vault = vault, app = port, restored = restored,
            scope = CoroutineScope(d + SupervisorJob()).also { scopes += it },
            actorDispatcher = d, workDispatcher = d, callbackHosts = setOf("chat.example.test"),
            clock = { Fx.at(nowMs) },
        )
    }

    @Test
    fun anAdoptionWhileSigningOutIsRefused() = runTest {
        val port = object : HostedAppPort by app {
            override fun persistSessionChecked(session: HostedSession): Boolean = false
        }
        val lc = readyWith(port, Fx.session("tok-1").copy(sessionId = "sid-1"))
        lc.signOut()
        testScheduler.runCurrent()
        var refused = 0
        lc.adoptSession(Fx.session("tok-2").copy(sessionId = "sid-2"), onRefused = { refused++ }) { true }
        testScheduler.runCurrent()
        lc.retire() // first: the sign-out keeps retrying, and a failed check would never end
        assertEquals(1, refused)
        assertNotEquals("tok-2", app.persisted?.token)
    }

    // ---- A session that arrives paused ----

    private fun pausedOrdinary(marker: String?) = Fx.session("tok-1").copy(
        sessionId = "sid-1",
        account = null,
        reauthRequired = true,
        pendingRevocationEndpoint = marker,
        sessionState = SavedSessionState.PAUSED,
    )

    @Test
    fun anAdoptedPauseAsksTheOtherEndpointAndEndsOnlyWithItsAnswer() = runTest {
        for (answer in listOf(SessionCheck.REVOKED, SessionCheck.VALID)) {
            val port = FakeApp()
            server.checkedEndpoints.clear()
            server.check = SessionCheck.TRANSIENT_ERROR
            val profilesBefore = server.profileCalls
            val lc = lifecycleWith(port)
            lc.adoptSession(pausedOrdinary(ConfirmEndpoint.ME.path)) { true }
            runCurrent()
            assertEquals(listOf(ConfirmEndpoint.SUITE_APPS), server.checkedEndpoints)
            assertEquals(ConfirmEndpoint.ME.path, port.persisted?.pendingRevocationEndpoint)
            assertEquals(SavedSessionState.PAUSED, port.persisted?.sessionState)
            assertEquals(true, port.persisted?.reauthRequired)
            assertEquals(KeyringLifecycle.REAUTH_REQUIRED_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
            lc.unlock()
            runCurrent()
            assertEquals("no unlock while paused", KeyringLifecycle.REAUTH_REQUIRED_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
            assertEquals(profilesBefore, server.profileCalls)
            assertTrue(port.wipedStores.isEmpty())

            server.check = answer
            advanceUntilIdle()
            if (answer == SessionCheck.REVOKED) {
                assertEquals(listOf("chat-u1"), port.wipedStores)
                assertNull(port.persisted)
            } else {
                assertTrue(port.wipedStores.isEmpty())
                assertEquals(SavedSessionState.ACTIVE, port.persisted?.sessionState)
                assertNull(port.persisted?.pendingRevocationEndpoint)
                assertEquals(false, port.persisted?.reauthRequired)
            }
            lc.retire()
        }
    }

    @Test
    fun anAdoptedPauseWithoutAMarkerStaysUntilTheServerKnowsTheUser() = runTest {
        server.profileError = java.io.IOException("offline")
        val lc = lifecycleWith(app)
        lc.adoptSession(pausedOrdinary(null)) { true }
        advanceUntilIdle()
        assertEquals(SavedSessionState.PAUSED, app.persisted?.sessionState)
        assertEquals(KeyringLifecycle.REAUTH_REQUIRED_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
        assertEquals("the server was asked", 1, server.profileCalls)

        server.profileError = null
        lc.refreshProfile()
        advanceUntilIdle()
        assertEquals(SavedSessionState.ACTIVE, app.persisted?.sessionState)
        assertEquals(false, app.persisted?.reauthRequired)
        assertTrue(app.wipedStores.isEmpty())
    }

    @Test
    fun anAdoptedSignOutIsFinished() = runTest {
        val lc = lifecycleWith(app)
        lc.adoptSession(Fx.session("tok-1").copy(sessionId = "sid-1", sessionState = SavedSessionState.SIGNING_OUT)) { true }
        advanceUntilIdle()
        assertNull(app.persisted)
        assertEquals(listOf("chat-u1"), app.wipedStores)
        assertEquals(KeyringUiState.Idle, lc.state.value)
    }

    // ---- Another account takes the place of the one signed in ----

    /** Keeps the journal and the marker of a wipe of the key alone, the way the app does. */
    private class Records(val base: FakeApp) : HostedAppPort by base {
        val journal = linkedSetOf<String>()
        var isVaultWipePending = false
        var cleanChecks = 0
        var cleanUntil = Int.MAX_VALUE
        val keyAtRemoval = mutableListOf<Boolean>()
        var hasKey: () -> Boolean = { false }
        var sessionStays = false
        var storesStay = false
        /** The record is written, but its writer reports a failure. */
        var recordingFails = false
        override fun recordWipeCommitted(session: HostedSession, accessEnded: Boolean): Boolean = journal.add(session.sessionId).let { !recordingFails }
        override fun isWipeRecorded(session: HostedSession): Boolean = session.sessionId in journal
        override fun removeWipeJournalEntry(sessionId: String): Boolean {
            if (journal.remove(sessionId)) keyAtRemoval += hasKey()
            return true
        }
        override fun markVaultWipePending(): Boolean = true.also { isVaultWipePending = true }
        override fun ensureNamespaceCleanBeforeSignIn(session: HostedSession): Boolean = cleanChecks++ < cleanUntil
        override fun clearSessionIfMatches(sessionId: String): Boolean {
            if (!sessionStays) base.clearSession()
            return !sessionStays
        }
        override fun wipeLocalStoresVerified(session: HostedSession): Boolean {
            if (!storesStay) base.wipeLocalStores(session)
            return !storesStay
        }
    }

    /** The same user ID and stores as the next sign-in, but of another organisation. */
    private val sameStores = Fx.session("tok-0").copy(
        sessionId = "sid-0",
        account = Fx.account.copy(orgId = "kyid-org-1"),
        storageNamespace = KeyringLifecycle.HOSTED_STORAGE_NAMESPACE,
    )
    private val otherUser = Fx.session("tok-0", userId = "chat-u0").copy(
        sessionId = "sid-0",
        account = Fx.account.copy(subject = "kyid-sub-0"),
        storageNamespace = KeyringLifecycle.HOSTED_STORAGE_NAMESPACE,
    )

    private fun TestScope.replacing(previous: HostedSession, set: (FakeApp, Records) -> Unit = { _, _ -> }): Triple<KeyringLifecycle, FakeApp, Records> {
        vault.commitError = null
        vault.wipeFails = false
        vault.seed()
        val held = FakeApp()
        val port = Records(held)
        port.hasKey = { vault.hasCachedSubkey() }
        val d = StandardTestDispatcher(testScheduler)
        val lc = KeyringLifecycle(
            server = server, vault = vault, app = port, restored = previous,
            scope = CoroutineScope(d + SupervisorJob()).also { scopes += it },
            actorDispatcher = d, workDispatcher = d, callbackHosts = setOf("chat.example.test"), clock = { Fx.at(nowMs) },
        )
        advanceUntilIdle()
        set(held, port)
        return Triple(lc, held, port)
    }

    /** [previous] lost its access, and nothing of it could be deleted yet. The next sign-in finds it so. */
    private fun TestScope.replacingUnfinished(
        previous: HostedSession,
        set: (FakeApp, Records) -> Unit = { _, _ -> },
    ): Triple<KeyringLifecycle, FakeApp, Records> {
        val made = replacing(previous)
        val (lc, held, port) = made
        port.sessionStays = true
        vault.wipeFails = true
        server.check = SessionCheck.REVOKED
        lc.reject("tok-0", 401, "session_revoked")
        advanceUntilIdle()
        assertEquals(KeyringLifecycle.STORAGE_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
        assertEquals(setOf("sid-0"), port.journal)
        server.check = SessionCheck.VALID
        port.sessionStays = false
        vault.wipeFails = false
        set(held, port)
        return made
    }

    @Test
    fun aReplacedAccountsKeyGoesBeforeItsStoresAreUsedAgain() = runTest {
        val (lc, held, port) = replacingUnfinished(sameStores) { app, _ -> app.outcome = VerifyOutcome.Failed("offline") }
        signIn(lc)
        assertEquals("offline", (lc.state.value as KeyringUiState.Locked).reason)
        assertFalse(vault.hasCachedSubkey())
        assertEquals(false, lc.hasCachedSubkey.value)
        assertEquals(listOf("chat-u1"), held.wipedStores)
        assertNull(held.persisted)
        assertEquals("the entry goes only after the key", listOf(false), port.keyAtRemoval)
        assertTrue(port.journal.isEmpty())
    }

    @Test
    fun aReplacedAccountsKeyThatCannotBeDeletedStaysRecorded() = runTest {
        val (lc, held, port) = replacingUnfinished(sameStores) { _, _ -> vault.wipeFails = true }
        val logouts = server.logouts.size
        signIn(lc)
        assertEquals(KeyringLifecycle.STORAGE_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
        assertEquals(setOf("sid-0"), port.journal)
        assertEquals("nothing was opened for the new account", 0, held.verifyCalls)
        assertNull(held.persisted)
        assertEquals(logouts + 1, server.logouts.size)

        // Once it can be deleted, the next sign-in does that and works.
        vault.wipeFails = false
        signIn(lc)
        assertTrue(lc.state.value is KeyringUiState.Ready)
        assertTrue(port.journal.isEmpty())
    }

    @Test
    fun anAdoptionTakesTheReplacedAccountsKeyAlong() = runTest {
        val next = Fx.session("tok-2").copy(sessionId = "sid-2", account = null)
        for (fails in listOf(false, true)) {
            val (lc, held, port) = replacing(otherUser) { _, _ -> vault.wipeFails = fails }
            val refusals = mutableListOf<String?>()
            lc.adoptSession(next, onRefused = { refusals += it }) { true }
            advanceUntilIdle()
            assertEquals(fails, vault.hasCachedSubkey())
            if (fails) {
                assertEquals(setOf("sid-0"), port.journal)
                assertEquals(listOf<String?>(KeyringLifecycle.STORAGE_ERROR_REASON), refusals)
                assertNull(held.persisted)
            } else {
                assertTrue(port.journal.isEmpty())
                assertEquals("tok-2", held.persisted?.token)
            }
        }
    }

    @Test
    fun aSignInOfAnotherUserThatFailsItsCheckLeavesTheFirstAccountWhole() = runTest {
        val (lc, held, port) = replacing(otherUser) { app, _ -> app.outcome = VerifyOutcome.Failed("offline") }
        signIn(lc)
        assertTrue(vault.hasCachedSubkey())
        assertArrayEquals(Fx.subkey, vault.activeSubkey())
        assertTrue(held.wipedStores.isEmpty())
        assertTrue(port.journal.isEmpty())
        assertEquals(0, held.clears)
    }

    @Test
    fun aSavedSignInOfAnotherUserEndsTheRecordOfTheFirst() = runTest {
        val (lc, held, port) = replacingUnfinished(otherUser)
        signIn(lc)
        assertTrue(lc.state.value is KeyringUiState.Ready)
        assertEquals(listOf("chat-u0"), held.wipedStores)
        assertEquals("tok-new-${server.tokenCount}", held.persisted?.token)
        assertTrue(vault.hasCachedSubkey())
        assertEquals("only once the new key is in place", listOf(true), port.keyAtRemoval)
        assertTrue(port.journal.isEmpty())
        assertFalse(port.isVaultWipePending)
    }

    @Test
    fun noWayOutOfAnUnsavedSignInLeavesAKeyThatNothingRemembers() = runTest {
        val ways = mapOf<String, (FakeApp, Records) -> Unit>(
            "session not saved" to { app, _ -> app.persistError = java.io.IOException("storage full") },
            "key not saved" to { _, _ -> vault.commitError = java.io.IOException("storage full") },
            "stores not clean" to { _, port -> port.cleanUntil = 1 },
        )
        for ((way, set) in ways) for (fails in listOf(false, true)) {
            val name = "$way, wipe fails=$fails"
            val (lc, held, port) = replacingUnfinished(otherUser) { app, port ->
                set(app, port)
                vault.wipeFails = fails
            }
            val logouts = server.logouts.size
            signIn(lc)
            assertNull(name, held.persisted)
            assertEquals(name, fails, vault.hasCachedSubkey())
            assertEquals(name, fails, port.isVaultWipePending)
            assertEquals(name, if (fails) setOf("sid-0") else emptySet<String>(), port.journal)
            assertEquals("$name: the new session is ended once", logouts + 1, server.logouts.size)
            assertNull(name, lc.currentRingSession().first)
            val locked = lc.state.value as KeyringUiState.Locked
            if (fails) assertEquals(name, KeyringLifecycle.STORAGE_ERROR_CODE, locked.errorCode)
        }
    }

    @Test
    fun anAccountWhoseRemovalIsRecordedNeverOpensAgain() = runAndStop {
        val stops = linkedMapOf<String, (Records) -> Unit>(
            "session stays" to { it.sessionStays = true },
            "stores stay" to { it.storesStay = true },
            "recording reported a failure" to { it.recordingFails = true },
            "key stays" to { vault.wipeFails = true },
        )
        for ((stop, set) in stops) for (previous in listOf(otherUser, sameStores)) for (withMarker in listOf(true, false)) {
            val name = "$stop, ${previous.profile.id}, marker: $withMarker"
            server.check = SessionCheck.TRANSIENT_ERROR
            server.profileError = java.io.IOException("offline")
            val (lc, held, port) = replacing(previous)
            lc.reject("tok-0", 401, if (withMarker) "session_revoked" else "session_expired")
            runCurrent()
            assertEquals(name, SavedSessionState.PAUSED, held.persisted?.sessionState)

            set(port)
            server.profileError = null
            server.profileResult = Fx.profile
            lc.adoptSession(Fx.session("tok-2").copy(sessionId = "sid-2")) { true }
            runCurrent()
            assertEquals(name, KeyringLifecycle.STORAGE_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
            assertEquals(name, setOf("sid-0"), port.journal)
            val saves = held.persistCount

            // Now the server finds the old session good, on both endpoints.
            server.check = SessionCheck.VALID
            server.profileResult = Fx.profile.copy(id = previous.profile.id)
            advanceTimeBy(120_000L)
            lc.onHostActivityResumed()
            runCurrent()
            lc.triggerSessionCheck()
            runCurrent()
            lc.unlock()
            runCurrent()
            assertEquals(name, KeyringLifecycle.STORAGE_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
            assertEquals("$name: saved again", saves, held.persistCount)
            assertEquals(name, 0, held.publishCount)
            assertEquals(name, setOf("sid-0"), port.journal)

            // The next sign-in finishes the removal.
            port.sessionStays = false
            port.storesStay = false
            port.recordingFails = false
            vault.wipeFails = false
            server.profileResult = Fx.profile
            openBrowser(lc)
            lc.deliverCallback(server.callback())
            runCurrent()
            assertTrue(name, lc.state.value is KeyringUiState.Ready)
            assertTrue(name, port.journal.isEmpty())
            lc.retire()
        }
    }

    @Test
    fun anAccountWhoseRemovalCouldNotBeRecordedStaysPaused() = runAndStop {
        server.check = SessionCheck.TRANSIENT_ERROR
        val held = FakeApp()
        val port = object : HostedAppPort by Records(held) {
            override fun recordWipeCommitted(session: HostedSession, accessEnded: Boolean) = false
        }
        vault.seed()
        server.profileError = java.io.IOException("offline")
        val lc = lifecycleWith(port, restored = otherUser)
        lc.reject("tok-0", 401, "session_expired")
        runCurrent()
        server.profileError = null
        lc.adoptSession(Fx.session("tok-2").copy(sessionId = "sid-2")) { true }
        runCurrent()
        assertEquals(KeyringLifecycle.STORAGE_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
        assertTrue(held.wipedStores.isEmpty())

        server.profileResult = Fx.profile.copy(id = otherUser.profile.id)
        lc.onHostActivityResumed()
        runCurrent()
        assertEquals("nothing is recorded, so a good answer ends the pause", SavedSessionState.ACTIVE, held.persisted?.sessionState)
    }

    // ---- A pause goes on being asked about, whatever else is started ----

    @Test
    fun aProbeThatAnswersLateLeavesTheNewerOneInPlace() = runAndStop {
        vault.seed()
        val answers = List(3) { CompletableDeferred<SessionCheck>() }
        var asked = 0
        server.checkHandler = { answers[asked++].await() }
        server.profileError = java.io.IOException("offline")
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, null)
        runCurrent()
        assertEquals(1, asked)

        server.profileError = null
        lc.onHostActivityResumed() // a good answer ends the pause
        runCurrent()
        assertEquals(SavedSessionState.ACTIVE, app.persisted?.sessionState)
        lc.reject("tok-0", 401, null)
        runCurrent()
        assertEquals(2, asked)

        answers[0].complete(SessionCheck.TRANSIENT_ERROR)
        runCurrent()
        lc.reject("tok-0", 401, null)
        runCurrent()
        assertEquals("the second probe is still under way", 2, asked)

        answers[1].complete(SessionCheck.TRANSIENT_ERROR)
        runCurrent()
        lc.reject("tok-0", 401, null)
        runCurrent()
        assertEquals("nothing is under way any more", 3, asked)
    }

    /** A check that gets no answer is repeated for ever, and [runTest] would wait for its end. */
    private fun runAndStop(body: suspend TestScope.() -> Unit) = runTest {
        try {
            body()
        } finally {
            scopes.forEach { it.cancel() }
        }
    }

    /** Paused with the first of two answers; the second endpoint can't tell yet. */
    private fun TestScope.waitingForTheSecondAnswer(): KeyringLifecycle {
        vault.seed()
        server.check = SessionCheck.TRANSIENT_ERROR
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_revoked")
        runCurrent()
        assertEquals("/api/v1/rooms", app.persisted?.pendingRevocationEndpoint)
        return lc
    }

    private fun TestScope.openBrowser(lc: KeyringLifecycle) {
        assertTrue(lc.beginSignIn(request()))
        runCurrent()
        assertTrue(lc.state.value is KeyringUiState.AwaitingBrowser)
    }

    private fun assertWiped(name: String) {
        assertNull(name, vault.active)
        assertNull(name, app.persisted)
        assertEquals(name, listOf("chat-u1"), app.wipedStores)
    }

    @Test
    fun everyWayOutOfASignInAsksTheSecondEndpointAgainAtOnce() = runAndStop {
        val refusedByServer = KeyringServerException(410, "expired", errorCode = "code_expired")
        val ways = linkedMapOf<String, TestScope.(KeyringLifecycle) -> Unit>(
            "no callback" to { it.onHostActivityResumed() },
            "dismissed" to { it.resetToIdle() },
            "device lock setting" to { it.changeDeviceLockPolicy { } },
            "refused" to { it.deliverCallback("${Fx.ORIGIN}/auth/android/callback?error=access_denied&state=${server.lastState}") },
            "failed" to { server.exchangeError = refusedByServer; it.deliverCallback(server.callback()) },
            "check of the key failed" to { app.outcome = VerifyOutcome.Failed("offline"); it.deliverCallback(server.callback()) },
            "unsupported server" to { it.beginSignIn(request(origin = "https://other.example.test")) },
            "no browser opened" to { it.resetToIdle(); it.beginSignIn(request(launch = false)) },
        )
        for ((way, leave) in ways) {
            app.wipedStores.clear()
            server.exchangeError = null
            app.outcome = VerifyOutcome.Verified(2)
            val lc = waitingForTheSecondAnswer()
            openBrowser(lc)
            server.check = SessionCheck.REVOKED
            runCurrent()
            assertTrue("$way: not asked again yet", app.wipedStores.isEmpty())

            leave(lc)
            runCurrent() // without any time passing, so this isn't the next retry
            assertWiped(way)
            lc.retire()
        }
    }

    @Test
    fun aRevocationDuringASignInDeletesFirstAndEndsTheSignIn() = runAndStop {
        for (sameUser in listOf(true, false)) for (step in listOf("browser", "exchange", "verification")) {
            // Another user is refused before that step.
            if (!sameUser && step == "verification") continue
            val name = "$step, same user: $sameUser"
            app.wipedStores.clear()
            app.store.clear()
            server.logouts.clear()
            server.profileResult = if (sameUser) Fx.profile else Fx.profile.copy(id = "chat-u2")
            val lc = waitingForTheSecondAnswer()
            val gate = CompletableDeferred<Unit>()
            openBrowser(lc)
            if (step == "exchange") server.profileGate = gate
            if (step == "verification") app.verifyGate = gate
            if (step != "browser") lc.deliverCallback(server.callback())
            runCurrent()

            server.check = SessionCheck.REVOKED
            advanceTimeBy(30_000L)
            runCurrent()
            assertWiped(name)
            val locked = lc.state.value as KeyringUiState.Locked
            assertEquals(name, KeyringLifecycle.PREVIOUS_SESSION_ENDED_REASON, locked.reason)
            assertNull(name, vault.pending)
            assertTrue(name, app.fences.none { it.isOpen })

            if (step == "browser") assertFalse(name, lc.deliverCallback(server.callback()).also { runCurrent() }.await())
            gate.complete(Unit)
            runCurrent()
            assertWiped(name)
            assertTrue("$name: nothing is written after the deletion", app.store.none { it.startsWith("identity") })
            assertEquals(name, 0, app.publishCount)
            assertEquals(
                "$name: the new session ends on the server too",
                if (step == "browser") emptyList() else listOf("tok-new-${server.tokenCount}"),
                server.logouts,
            )
            server.profileGate = null
            app.verifyGate = null
            lc.retire()
        }
    }

    @Test
    fun aValidAnswerFromBeforeOrDuringASignInOpensNothing() = runAndStop {
        val lc = waitingForTheSecondAnswer()
        server.checkGate = CompletableDeferred()
        advanceTimeBy(1_000L)
        runCurrent()
        val asked = server.checkCalls
        openBrowser(lc)
        server.check = SessionCheck.VALID
        server.checkGate!!.complete(Unit)
        advanceTimeBy(60_000L)
        runCurrent()
        assertTrue("asked again meanwhile", server.checkCalls > asked)
        assertEquals("a good answer goes no further during the sign-in", 0, server.profileCalls)
        assertTrue(lc.state.value is KeyringUiState.AwaitingBrowser)
        assertEquals(SavedSessionState.PAUSED, app.persisted?.sessionState)
        assertEquals("/api/v1/rooms", app.persisted?.pendingRevocationEndpoint)

        lc.onHostActivityResumed()
        advanceUntilIdle()
        assertEquals("a new answer opens it", SavedSessionState.ACTIVE, app.persisted?.sessionState)
        assertNull(app.persisted?.pendingRevocationEndpoint)
        assertTrue(app.wipedStores.isEmpty())
    }

    @Test
    fun theSameUserCheckIsRepeatedAfterASignInToo() = runAndStop {
        val lc = waitingForTheSecondAnswer()
        server.check = SessionCheck.VALID
        server.profileGate = CompletableDeferred()
        advanceTimeBy(1_000L)
        runCurrent()
        assertEquals("the user is being checked", 1, server.profileCalls)
        openBrowser(lc)
        server.profileGate!!.complete(Unit)
        runCurrent()
        assertEquals(SavedSessionState.PAUSED, app.persisted?.sessionState)

        lc.resetToIdle()
        advanceUntilIdle()
        assertEquals(SavedSessionState.ACTIVE, app.persisted?.sessionState)
    }

    @Test
    fun aRevocationFromTheUserCheckCountsDuringASignIn() = runAndStop {
        val lc = waitingForTheSecondAnswer()
        server.check = SessionCheck.VALID
        server.profileGate = CompletableDeferred()
        advanceTimeBy(1_000L)
        runCurrent()
        openBrowser(lc)
        val verified = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
            statusCode = 401, contentType = "application/json", body = """{"code":"session_revoked"}""",
        )
        server.profileError = KeyringServerException(401, "revoked", verifiedRejection = verified)
        server.profileGate!!.complete(Unit)
        runCurrent()
        assertWiped("the profile endpoint is the second one")
    }

    @Test
    fun theFirstRevocationFromAProbeCountsDuringASignIn() = runAndStop {
        vault.seed()
        server.checkGate = CompletableDeferred()
        server.check = SessionCheck.REVOKED
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, null)
        runCurrent()
        assertEquals(1, server.checkCalls)
        openBrowser(lc)
        server.checkHandler = { ep -> if (ep == ConfirmEndpoint.SUITE_APPS) SessionCheck.REVOKED else SessionCheck.TRANSIENT_ERROR }
        server.checkGate!!.complete(Unit)
        runCurrent()
        assertEquals("one answer only pauses", ConfirmEndpoint.SUITE_APPS.path, app.persisted?.pendingRevocationEndpoint)
        assertNotNull(vault.active)
        assertEquals(ConfirmEndpoint.ME, server.checkedEndpoints.last())

        server.checkHandler = null
        advanceTimeBy(1_000L)
        runCurrent()
        assertWiped("the other endpoint confirmed it")
    }

    @Test
    fun aPauseWithoutARevocationIsAskedAboutAgainAfterASignIn() = runAndStop {
        vault.seed()
        server.profileError = java.io.IOException("offline")
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_expired")
        runCurrent()
        openBrowser(lc)
        server.profileError = null
        lc.refreshProfile()
        runCurrent()
        assertEquals("not under a sign-in", SavedSessionState.PAUSED, app.persisted?.sessionState)
        assertTrue(lc.state.value is KeyringUiState.AwaitingBrowser)

        lc.onHostActivityResumed()
        runCurrent()
        assertEquals(SavedSessionState.ACTIVE, app.persisted?.sessionState)
        assertTrue(lc.state.value is KeyringUiState.Ready)
    }

    @Test
    fun askingAgainKeepsTheReasonTheSignInEndedWith() = runAndStop {
        vault.seed()
        val verified = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
            statusCode = 401, contentType = "application/json", body = """{"code":"session_expired"}""",
        )
        server.profileError = KeyringServerException(401, "expired", verifiedRejection = verified)
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_expired")
        runCurrent()
        openBrowser(lc)
        server.exchangeError = KeyringServerException(503, "The server is full.")
        lc.deliverCallback(server.callback())
        val asked = server.profileCalls
        runCurrent()
        assertEquals("asked once", asked + 1, server.profileCalls)
        assertEquals("The server is full.", (lc.state.value as KeyringUiState.Locked).reason)
        assertEquals(SavedSessionState.PAUSED, app.persisted?.sessionState)
    }

    @Test
    fun anErrorInsideTheLifecycleDelaysTheNextCheckInsteadOfLosingIt() = runAndStop {
        for (marker in listOf(true, false)) {
            app.wipedStores.clear()
            val lc = if (marker) {
                waitingForTheSecondAnswer()
            } else {
                vault.seed()
                server.profileError = java.io.IOException("offline")
                lifecycle(restored = Fx.session("tok-0")).also {
                    it.reject("tok-0", 401, "session_expired")
                    runCurrent()
                }
            }
            openBrowser(lc)
            val calls = server.checkCalls + server.profileCalls
            server.check = SessionCheck.VALID
            server.profileError = null
            vault.clearPendingError = java.io.IOException("storage")
            lc.deliverCallback(server.callback())
            runCurrent()
            assertEquals("not at once: it could fail in the same way", calls, server.checkCalls + server.profileCalls)
            assertEquals(SavedSessionState.PAUSED, app.persisted?.sessionState)
            vault.clearPendingError = null
            advanceUntilIdle()
            assertEquals("marker: $marker", SavedSessionState.ACTIVE, app.persisted?.sessionState)
            lc.retire()
        }
    }

    @Test
    fun anErrorWhilePlanningTheNextCheckDoesNotEndTheChecks() = runAndStop {
        vault.seed()
        server.check = SessionCheck.TRANSIENT_ERROR
        var planned = 0
        val lc = lifecycle(restored = Fx.session("tok-0"), jitterFactor = { if (planned++ == 0) error("no clock") else 1.0 })
        lc.reject("tok-0", 401, "session_revoked")
        runCurrent()
        assertEquals(2, planned)
        server.check = SessionCheck.REVOKED
        advanceTimeBy(5_000L)
        runCurrent()
        assertWiped("asked again after the error")
    }

    @Test
    fun aSignInThatEndsInAStorageErrorOpensNothing() = runAndStop {
        vault.seed()
        server.profileError = java.io.IOException("offline")
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_expired")
        runCurrent()
        openBrowser(lc)
        server.profileError = null
        app.ensureNamespaceClean = { false }
        lc.deliverCallback(server.callback())
        advanceTimeBy(60_000L)
        runCurrent()
        assertEquals(KeyringLifecycle.STORAGE_ERROR_CODE, (lc.state.value as KeyringUiState.Locked).errorCode)
        assertEquals(SavedSessionState.PAUSED, app.persisted?.sessionState)
        assertEquals(0, app.publishCount)
    }

    @Test
    fun oneEndpointThatSaysRevokedTwiceIsStillOnlyOne() = runAndStop {
        vault.seed()
        val late = CompletableDeferred<Unit>()
        var me = 0
        server.checkHandler = { ep ->
            when {
                ep == ConfirmEndpoint.SUITE_APPS -> SessionCheck.TRANSIENT_ERROR
                me++ == 0 -> kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) {
                    late.await()
                    SessionCheck.REVOKED
                }
                else -> SessionCheck.VALID
            }
        }
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_revoked", path = ConfirmEndpoint.SUITE_APPS.path)
        runCurrent()
        lc.reject("tok-0", 401, "session_revoked", path = ConfirmEndpoint.SUITE_APPS.path) // a check from before this one no longer counts as asking
        lc.onHostActivityResumed() // asks again; this answer is good and ends the pause
        runCurrent()
        assertEquals(SavedSessionState.ACTIVE, app.persisted?.sessionState)

        lc.reject("tok-0", 401, "session_revoked", path = ConfirmEndpoint.ME.path)
        runCurrent()
        late.complete(Unit)
        runCurrent()
        assertTrue(app.wipedStores.isEmpty())
        assertNotNull(vault.active)
        assertEquals(ConfirmEndpoint.ME.path, app.persisted?.pendingRevocationEndpoint)
    }

    @Test
    fun aReplacedCheckThatFindsTheRevocationStillCounts() = runAndStop {
        vault.seed()
        val late = CompletableDeferred<Unit>()
        var asked = 0
        server.checkHandler = {
            if (asked++ == 0) {
                kotlinx.coroutines.withContext(kotlinx.coroutines.NonCancellable) {
                    late.await()
                    SessionCheck.REVOKED
                }
            } else {
                SessionCheck.TRANSIENT_ERROR
            }
        }
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_revoked")
        runCurrent()
        lc.reject("tok-0", 401, "session_revoked") // a check from before this one no longer counts as asking
        lc.onHostActivityResumed()
        runCurrent()
        assertEquals(2, asked)
        late.complete(Unit)
        runCurrent()
        assertWiped("the answer of the replaced check")
    }

    @Test
    fun nothingButItsEndStopsTheRetriesOfASignOut() = runAndStop {
        val ways = linkedMapOf<String, (KeyringLifecycle) -> Unit>(
            "dismissed" to { it.resetToIdle() },
            "device lock setting" to { it.changeDeviceLockPolicy { } },
            "unsupported server" to { it.beginSignIn(request(origin = "https://other.example.test")) },
        )
        for ((way, act) in ways) for (inFlight in listOf(true, false)) {
            val name = "$way, attempt under way: $inFlight"
            val held = FakeApp()
            val port = object : HostedAppPort by held {
                override fun enqueueServerLogoutResult(origin: String, pin: String?, token: String) =
                    HostedAppPort.LogoutEnqueueResult.QUEUE_FULL
            }
            vault.seed()
            server.logoutResult = false
            server.logoutGate = if (inFlight) CompletableDeferred() else null
            val lc = lifecycleWith(port)
            lc.adoptSession(Fx.session("tok-0").copy(sessionId = "sid-0"))
            runCurrent()
            lc.signOut()
            runCurrent()
            assertEquals(name, SavedSessionState.SIGNING_OUT, held.persisted?.sessionState)

            act(lc)
            runCurrent()
            server.logoutGate?.complete(Unit)
            runCurrent()
            assertNotNull(name, held.persisted)
            server.logoutResult = true
            advanceUntilIdle()
            assertNull(name, held.persisted)
            assertEquals(name, listOf("chat-u1"), held.wipedStores)
            assertEquals(name, KeyringUiState.Idle, lc.state.value)
            lc.retire()
        }
    }
}

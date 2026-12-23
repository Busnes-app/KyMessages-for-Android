package org.kysecurity.messages.core.keyring.lifecycle

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.keyring.AppLinkPreflightResult
import org.kysecurity.messages.core.keyring.BrowserSelection
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.KeyringUserAuthRequiredException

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
    private var nowMs = 1_700_000_000_000L
    private val launched = mutableListOf<String>()
    private val scopes = mutableListOf<CoroutineScope>()

    @After
    fun tearDown() = scopes.forEach { it.cancel() }

    private fun TestScope.lifecycle(
        restored: HostedSession? = null,
        staging: Boolean = false,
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
            clockMs = { nowMs },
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

    private fun KeyringLifecycle.reject(token: String, status: Int, code: String?, path: String = "/api/v1/rooms") =
        onRejection(Fx.ORIGIN, token, status, code, path)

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
        // r4 High 2: a verification context must not re-persist E2EE state after a wipe.
        vault.seed()
        app.store += "old-state"
        app.verifyGate = CompletableDeferred()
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
    fun signOutCancelsAReplacementSignInEvenAfterARevocation() = runTest {
        // Revoked, then a new sign-in starts, then sign-out, then the old sign-in completes.
        vault.seed()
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
    fun signOutAfterExpiredOrUnknownStillWipesEverything() = runTest {
        for (code in listOf("session_expired", null)) {
            vault.seed()
            app.store += "drafts"
            app.wipedStores.clear()
            val lc = lifecycle(restored = Fx.session("tok-$code"))
            lc.reject("tok-$code", 401, code)
            advanceUntilIdle()
            assertNull(app.persisted)

            lc.signOut()
            advanceUntilIdle()
            assertNull("sign-out after $code wipes the subkey", vault.active)
            assertEquals("sign-out after $code wipes the stores", listOf("chat-u1"), app.wipedStores)
            assertTrue(app.store.isEmpty())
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

    // ---- Invariant 3: rejections are monotonic and never lost ----

    @Test
    fun expiredThenUnknown401StillWipesTheSubkey() = runTest {
        // r4 High 1: EXPIRED cleared the account first; the later unknown 401 must still apply Tier 2.
        vault.seed()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "session_expired")
        advanceUntilIdle()
        assertNull("Tier 3 clears the session", app.persisted)
        assertNotNull("Tier 3 keeps the subkey", vault.active)

        lc.reject("tok-0", 401, null)
        advanceUntilIdle()
        assertNull("the later unknown 401 wipes the subkey", vault.active)
        assertTrue("Tier 2 keeps local stores", app.wipedStores.isEmpty())
    }

    @Test
    fun unknownThenRevokedEscalatesToTier1AfterTheAccountWasCleared() = runTest {
        vault.seed()
        app.store += "drafts"
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, "weird_code")
        advanceUntilIdle()
        assertNull(vault.active)
        assertEquals(listOf("drafts"), app.store)

        lc.reject("tok-0", 401, "session_revoked")
        advanceUntilIdle()
        assertEquals(listOf("chat-u1"), app.wipedStores)
        assertTrue(app.store.isEmpty())
    }

    @Test
    fun diagnosticCanRaiseButNeverRescue() = runTest {
        vault.seed()
        server.check = SessionCheck.VALID
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, null)
        advanceUntilIdle()
        assertEquals(1, server.checkCalls)
        assertNull("a VALID diagnostic never rescues an unknown 401", vault.active)
        assertNull(app.persisted)

        vault.seed()
        server.check = SessionCheck.REVOKED
        val lc2 = lifecycle(restored = Fx.session("tok-1"))
        lc2.reject("tok-1", 401, null)
        advanceUntilIdle()
        assertEquals("diagnostic raises to Tier 1", listOf("chat-u1"), app.wipedStores)
    }

    @Test
    fun slowDiagnosticNeitherDelaysNorDowngradesARevocation() = runTest {
        vault.seed()
        app.store += "drafts"
        server.check = SessionCheck.VALID
        server.checkGate = CompletableDeferred()
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 401, null)
        advanceUntilIdle()
        assertNull("Tier 2 applies without waiting for the diagnostic", vault.active)

        lc.reject("tok-0", 403, "session_revoked")
        advanceUntilIdle()
        assertEquals(listOf("chat-u1"), app.wipedStores)

        server.checkGate!!.complete(Unit)
        advanceUntilIdle()
        assertTrue(app.store.isEmpty())
        assertNull(app.persisted)
        assertEquals(1, server.checkCalls)
    }

    @Test
    fun resourceOnly403KeepsTheSessionWhenTheDiagnosticSaysValid() = runTest {
        vault.seed()
        server.check = SessionCheck.VALID
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 403, null, path = "/api/v1/rooms/r1")
        advanceUntilIdle()
        assertNotNull(vault.active)
        assertEquals(0, app.clears)

        lc.reject("tok-0", 403, "reauthentication_required", path = "/api/v1/keys/master")
        advanceUntilIdle()
        assertNotNull("step-up 403 is not a rejection", vault.active)
        assertEquals(1, server.checkCalls)

        lc.reject("tok-0", 403, null, path = "/api/auth/me")
        advanceUntilIdle()
        assertNull("a session-route 403 is at least Tier 2", vault.active)
    }

    @Test
    fun resourceOnly403WithATransientDiagnosticKeepsTheSession() = runTest {
        // A user denied one room, then a network blip: no definitive answer, so nothing changes.
        vault.seed()
        server.check = SessionCheck.TRANSIENT_ERROR
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 403, null, path = "/api/v1/rooms/r1")
        advanceUntilIdle()
        assertEquals(1, server.checkCalls)
        assertNotNull("subkey kept", vault.active)
        assertEquals("session kept", 0, app.clears)

        // The session-route rule is untouched: an unknown 401 or session-route 403 is still Tier 2.
        lc.reject("tok-0", 403, null, path = "/api/auth/me")
        advanceUntilIdle()
        assertNull(vault.active)
        assertEquals(1, app.clears)
    }

    @Test
    fun resourceOnly403EscalatesOnlyOnADefinitiveDiagnostic() = runTest {
        vault.seed()
        server.check = SessionCheck.UNAUTHENTICATED
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.reject("tok-0", 403, null, path = "/api/v1/rooms/r1")
        advanceUntilIdle()
        assertNull("a definitive UNAUTHENTICATED is Tier 2", vault.active)
        assertTrue(app.wipedStores.isEmpty())
    }

    @Test
    fun rejectionForASupersededSessionIsIgnored() = runTest {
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
        lc.onRejection("https://self.hosted.test", "self-tok", 401, "session_revoked", "/api/v1/rooms")
        advanceUntilIdle()
        assertNotNull(vault.active)
        assertEquals(0, app.clears)
        assertTrue(app.wipedStores.isEmpty())
        assertEquals(0, server.checkCalls)
    }

    @Test
    fun profileRefreshAfterARejectionCannotResurrectTheSession() = runTest {
        vault.seed()
        server.profileGate = CompletableDeferred()
        server.profileResult = Fx.profile.copy(displayName = "Alice Renamed")
        val lc = lifecycle(restored = Fx.session("tok-0"))
        lc.refreshProfile()
        advanceUntilIdle()
        lc.reject("tok-0", 401, null)
        advanceUntilIdle()
        server.profileGate!!.complete(Unit)
        advanceUntilIdle()
        assertNull(app.persisted)
        assertEquals(0, app.persistCount)

        lc.reject("tok-0", 401, "session_revoked")
        advanceUntilIdle()
        assertEquals("classification survives the refresh", listOf("chat-u1"), app.wipedStores)
    }

    @Test
    fun profileRefreshUpdatesTheLiveSession() = runTest {
        server.profileResult = Fx.profile.copy(displayName = "Alice Renamed")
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
        assertTrue(locked.reason.contains("SessionStore write failed"))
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
        assertEquals(KeyringLifecycle.ADMIN_IN_BROWSER, (lc.state.value as KeyringUiState.Locked).reason)

        server.handoffExpected = true
        server.bindingHandoffExpected = false
        signIn(lc)
        assertEquals(KeyringLifecycle.ADMIN_IN_BROWSER, (lc.state.value as KeyringUiState.Locked).reason)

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
    fun differentAccountOnReauthWipesTheOldAccountsStores() = runTest {
        // Spec §4: re-auth that returns another account is a Tier 1 wipe of the old one.
        val lc = lifecycle(restored = Fx.session("tok-0", userId = "someone-else"))
        signIn(lc)
        assertEquals(KeyringUiState.Ready(2), lc.state.value)
        assertEquals(listOf("someone-else"), app.wipedStores)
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
}

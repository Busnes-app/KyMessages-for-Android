package org.kysecurity.messages.core.keyring.lifecycle

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import org.kysecurity.messages.core.keyring.AllowedBrowser
import org.kysecurity.messages.core.keyring.AppLinkPreflightResult
import org.kysecurity.messages.core.keyring.BrowserSelection
import org.kysecurity.messages.core.keyring.CallbackParseResult
import org.kysecurity.messages.core.keyring.HandoffFragment
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.KeyringProtocol
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.KeyringUserAuthRequiredException
import org.kysecurity.messages.core.keyring.AuthResponseClassifier
import org.kysecurity.messages.core.keyring.ClassifiedAuthResponse
import org.kysecurity.messages.core.keyring.PendingNativeFlow
import org.kysecurity.messages.core.keyring.SavedSessionState
import org.kysecurity.messages.core.keyring.SealIntent
import org.kysecurity.messages.core.keyring.SealOutcome
import org.kysecurity.messages.core.keyring.SessionSeal
import org.kysecurity.messages.core.keyring.VerifiedAuthRejection
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ThreadLocalRandom

/** Opens a Custom Tab; returns false if it could not. */
typealias BrowserLauncher = (browserPackage: String, authorizeUrl: String) -> Boolean

class SignInRequest(
    val origin: String,
    val advert: KeyringAdvert?,
    val preflight: AppLinkPreflightResult,
    val browsers: BrowserSelection,
    val deviceName: String = "Android",
    val pin: String? = null,
    val fresh: Boolean = false,
    val isRetry: Boolean = false,
    val launcher: BrowserLauncher,
)

/**
 * The single owner of the hosted-keyring lifecycle (spec #422 §2.3, §4, D1, D2).
 *
 * Every event runs in order on one serial dispatcher. Only this class reads or writes the
 * hosted session, the subkey vault and the published engine, and only it decides when the
 * app's local stores are wiped. Network calls, the device-lock prompt and E2EE verification
 * run elsewhere and report back as events tagged with the [epoch] they started in. Every
 * wipe, sign-out and new sign-in bumps the epoch and closes the verification [WriteFence], so
 * a result from an older epoch is dropped and its secrets zeroed, and its writes cannot land.
 * A revocation that a second endpoint confirms is the exception: it counts in every epoch. What a
 * bump stops asking the server is asked again after the step ([askAgainIfInterrupted]).
 *
 * Contract, each pinned by a test in `KeyringLifecycleTest`:
 * 1. Not [KeyringUiState.Ready] ⇒ nothing published: no engine, store, sync or background work.
 * 2. A wipe is final: nothing started before it can persist a session, subkey or E2EE state.
 * 3. Rejections for one session only ever escalate: revoked > unknown > expired > keep.
 * 4. The vault commits a save only for the current epoch, and never deletes another save's files.
 * 5. The server must confirm the session after each restart of the phone and once in
 *    [CONFIRM_LIMIT_MS]. Without that access closes, nothing is deleted, and the next valid
 *    answer opens it again.
 */
class KeyringLifecycle(
    private val server: KeyringServer,
    private val vault: SubkeyVault,
    private val app: HostedAppPort,
    restored: HostedSession?,
    private val scope: CoroutineScope,
    private val actorDispatcher: CoroutineDispatcher,
    private val workDispatcher: CoroutineDispatcher,
    /** Hosts this build's manifest can receive the App Link callback on. Keyring works only there. */
    private val callbackHosts: Set<String>,
    /** Routes whose 403 means the session itself was refused, not one resource. */
    private val sessionPaths: Set<String> = emptySet(),
    /** Synchronous ring teardown hook called on every lifecycle epoch bump (§5.4). */
    private val onEpochBump: ((SessionIdentity?) -> Unit)? = null,
    private val stagingEnabled: Boolean = false,
    private val allowLoopbackHttp: Boolean = false,
    private val clock: () -> PhoneTime,
    /** Backoff delays (ms) when retrying a second-endpoint revocation confirmation after transient failure. */
    private val confirmationBackoffMs: List<Long> = DEFAULT_CONFIRMATION_BACKOFF_MS,
    private val jitterFactor: () -> Double = { ThreadLocalRandom.current().nextDouble(0.75, 1.25) },
    /** Waits (ms) between checks while access waits for the server alone. */
    private val recheckBackoffMs: List<Long> = AuthResponseClassifier.ORG_RECHECK_BACKOFF_MS,
    /** When `false`, the caller must invoke [start] after host properties are initialized. */
    autoStart: Boolean = true,
) {
    private val inbox = Channel<Event>(Channel.UNLIMITED)

    private val _state = MutableStateFlow<KeyringUiState>(KeyringUiState.Idle)
    val state: StateFlow<KeyringUiState> = _state.asStateFlow()

    private val _hasCachedSubkey = MutableStateFlow(false)
    val hasCachedSubkey: StateFlow<Boolean> = _hasCachedSubkey.asStateFlow()

    /** Public server settings only; safe to read from any thread. */
    private val adverts = ConcurrentHashMap<String, KeyringAdvert>()

    // ---- Actor-confined state: touched only inside step(). ----
    private var epoch = 0L
    private var session: HostedSession? = restored
    private var published = false

    /** Closing the engine failed since the last [endEngine], so a wipe can't rely on it being closed. */
    private var engineCloseFailed = false
    private var fence: WriteFence? = null
    private var pendingFlow: PendingNativeFlow? = null
    private var picker: Picker? = null
    private var deviceName = "Android"

    /** Origin of the latest sign-in, so an interrupted one can offer Try again. */
    private var signInOrigin: String? = null

    /** Pending sign-ins whose on-disk copy could not be deleted: never loaded again. */
    private val abandonedStates = HashSet<String>()

    /** The session whose E2EE state the live verification may be writing, for sign-out to wipe. */
    private var verifying: HostedSession? = null

    @Volatile
    private var ringSnapshot: Pair<HostedSession?, Long> = restored to 0L

    /**
     * Current `(session, epoch)` snapshot for [org.kysecurity.messages.core.ring.RingController]
     * fencing (§5.4). Readable from any thread without opening any engine or store.
     */
    fun currentRingSession(): Pair<HostedSession?, Long> = ringSnapshot

    /** The epoch of the unlock under way, if any; a sign-in is [KeyringUiState.Unlocking] too. */
    private var unlockEpoch = -1L

    /**
     * Whether the server's last confirmation still counts, read from the phone's clock now. For
     * every check that opens something, from any thread: no timer runs while the phone sleeps.
     * A read only closes what is still open. It never asks the server: reads have no limit, and
     * the recheck, [checkWhenDue] and a resume already ask.
     */
    fun isConfirmed(): Boolean {
        if (ringSnapshot.first?.verified.within(CONFIRM_LIMIT_MS)) return true
        if (closeOverduePosted.compareAndSet(false, true)) post(Event.CloseOverdue)
        return false
    }

    /** Whether a hosted session is held whose last confirmation is old enough to ask again. */
    fun isCheckDue(): Boolean = ringSnapshot.first?.let { !it.verified.within(CONFIRM_EVERY_MS) } ?: false

    /**
     * Asks the server if that is due and waits for the answer to be acted on, [SCREEN_WAIT_MS] at
     * most: without an answer the session stays open until [CONFIRM_LIMIT_MS]. A pause or an ended
     * session that was noted has left [KeyringUiState.Ready] by then, so its own screen is shown.
     */
    suspend fun awaitDueCheck() {
        checkWhenDue()
        withTimeoutOrNull(SCREEN_WAIT_MS) { awaitChecks() }
    }

    /** One [Event.CloseOverdue] waits; screens and notifications may read many times before it is handled. */
    private val closeOverduePosted = java.util.concurrent.atomic.AtomicBoolean()

    /**
     * Keeps the limit while the app runs: asks the server when due, and reads the clock in small
     * steps while a session is open. Runs until it is cancelled.
     */
    suspend fun watchClock(): Unit = coroutineScope {
        launch {
            while (true) {
                delay(nextCheckMs())
                checkWhenDue()
            }
        }
        state.collectLatest { open ->
            // Ends when the state changes: collectLatest cancels it.
            if (open is KeyringUiState.Ready) while (true) {
                delay(if (isConfirmed()) nextClockReadMs() else CLOSING_WAIT_MS)
            }
        }
    }

    /**
     * How long the server's last confirmation still counts, 0 if it doesn't. For what the system
     * keeps showing without this app, such as a notification.
     */
    fun confirmedForMs(): Long {
        val verified = ringSnapshot.first?.verified
        if (verified == null || !verified.within(CONFIRM_LIMIT_MS)) return 0L
        return (verified.elapsedMs + CONFIRM_LIMIT_MS - clock().elapsedMs).coerceAtLeast(0L)
    }

    /** When to call [checkWhenDue] next, while the phone is awake. */
    fun nextCheckMs(): Long {
        val verified = ringSnapshot.first?.verified ?: return CONFIRM_EVERY_MS
        val left = verified.elapsedMs + CONFIRM_LIMIT_MS - clock().elapsedMs
        return if (left in 1 until CONFIRM_EVERY_MS) left else CONFIRM_EVERY_MS
    }

    /** When an open screen reads the clock next. In small steps, because a delay stands still while the phone sleeps. */
    fun nextClockReadMs(): Long = confirmedForMs().coerceIn(1L, CLOCK_READ_EVERY_MS)

    private var lastSession: HostedSession? = restored

    /** What the saved session says about its last confirmation. */
    private var storedVerified = restored?.verified
    private var pendingRevocationEndpoint: String? = restored?.pendingRevocationEndpoint?.takeIf { it.isNotBlank() }
    private var applied = savedSeverity(restored)

    /** The probe under way for each session. An older one that answers late leaves a newer one in place. */
    private val probing = HashMap<SessionIdentity, Long>()
    private var probeId = 0L
    private var confirmationJob: Job? = null
    private var recheckJob: Job? = null

    /** The epoch [confirmationJob] belongs to; an answer from another one is dropped. */
    private var confirmationEpoch = -1L

    /** Of [confirmationJob]; each job writes only its own, also one that was cancelled. */
    private var confirmationAsk = ConfirmationAsk(waits = false, refusals = 0L)

    /** [waits]: for its next try, nothing sent yet. [refusals]: how many there were when it was sent. */
    private class ConfirmationAsk(@Volatile var waits: Boolean, @Volatile var refusals: Long)

    /** The one profile request under way, for [refreshEpoch]. */
    private var refreshJob: Job? = null
    private var refreshEpoch = -1L

    /** Checks that have sent a request or are about to; one that waits for its next try isn't here. */
    private val runningChecks = java.util.concurrent.CopyOnWriteArrayList<Job>()
    private val checksStarted = java.util.concurrent.atomic.AtomicLong()
    private var confirmationAttempt = 0

    /** The latest check of a revocation. The answer of an earlier one counts only if it says revoked. */
    private var confirmationId = 0L

    /** [bump] stopped or outdated what was asking the server; [askAgainIfInterrupted] asks again. */
    private var interrupted = false
    private var signOutRetryJob: Job? = null
    private var signOutRetryAttempt = 0
    private var signOutServerSettledForId: String? = null
    private var refreshGeneration = 0L
    private var lastConfirmedRefresh = 0L

    /** Verified refusals so far, also those during a pause. A check ends a pause only if none came since it was sent. */
    @Volatile
    private var refusals = 0L

    /** [refusals] when [refreshJob] was sent. */
    private var refreshRefusals = 0L
    private val started = java.util.concurrent.atomic.AtomicBoolean(false)

    /** Held for one [step]; [retire] takes it, so no step of a replaced lifecycle runs after that. */
    private val stepLock = Any()
    private var retired = false

    init {
        if (autoStart) start()
    }

    /** Starts the serial actor and posts [Event.Init]. Idempotent; call after host wiring completes. */
    fun start() {
        if (!started.compareAndSet(false, true)) return
        scope.launch(actorDispatcher) {
            for (event in inbox) {
                try {
                    synchronized(stepLock) {
                        if (retired) {
                            dispose(event)
                        } else {
                            step(event)
                            askAgainIfInterrupted()
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    if (event is Event.Adopt) runCatching { event.refuse(e.message ?: "Unexpected keyring error.") }
                    runCatching { dispose(event) }
                    synchronized(stepLock) {
                        if (!retired) {
                            runCatching { fail(e.message ?: "Unexpected keyring error.", lastOrigin()) }
                            runCatching { askAgainIfInterrupted(afterError = true) }
                        }
                    }
                }
            }
        }
        post(Event.Init)
    }

    /**
     * Ends this lifecycle before another one takes its place. A late retry of this one must never
     * write its session over what the new one has saved or removed.
     */
    fun retire() = synchronized(stepLock) {
        if (retired) return@synchronized
        retired = true
        epoch++
        cancelBackgroundChecks()
        endEngine(KeyringUiState.Idle)
    }

    // ---- Public commands. Each only enqueues. ----

    fun rememberAdvert(origin: String, advert: KeyringAdvert) {
        val norm = KeyringOriginPolicy.normalizeOrigin(origin)
        if (norm.isNotBlank()) adverts[norm] = advert
    }

    /**
     * Starts hosted keyring sign-in. Returns false when [SignInRequest.origin] is not a keyring
     * server and the caller should use ordinary SSO; the decision uses only public settings.
     */
    fun beginSignIn(request: SignInRequest): Boolean {
        val norm = KeyringOriginPolicy.normalizeOrigin(request.origin)
        if (KeyringOriginPolicy.isProductionOriginBlockedInStaging(norm, stagingEnabled)) {
            post(Event.Begin(request, norm, null, refetch = false))
            return true
        }
        request.advert?.let { rememberAdvert(norm, it) }
        val advert = request.advert ?: adverts[norm]
        if (KeyringOriginPolicy.hostOf(norm) !in callbackHosts) {
            // The callback can only arrive on a declared host; say so instead of a dead-end flow.
            if (!KeyringOriginPolicy.shouldUseKeyringFor(norm, advert, stagingEnabled)) return false
            post(Event.Unsupported(norm))
            return true
        }
        val refetch = advert == null && !KeyringOriginPolicy.isPinnedHostedOrigin(norm, stagingEnabled)
        if (refetch && !request.isRetry) return false
        if (!refetch && !KeyringOriginPolicy.shouldUseKeyringFor(norm, advert, stagingEnabled)) return false
        post(Event.Begin(request, norm, advert, refetch))
        return true
    }

    fun launchPickedBrowser(browser: AllowedBrowser, launcher: BrowserLauncher) = post(Event.Pick(browser, launcher))

    /**
     * The caller must already have scrubbed the Intent. Completes true only if the callback
     * matched the pending sign-in; a mismatched one never touches the seed and completes false,
     * so the caller must not bring the app forward for it.
     */
    fun deliverCallback(rawUri: String?): Deferred<Boolean> {
        val accepted = CompletableDeferred<Boolean>()
        if (rawUri.isNullOrBlank()) accepted.complete(false) else post(Event.Callback(rawUri, accepted))
        return accepted
    }

    fun onHostActivityResumed() = post(Event.HostResumed)

    /** Opens the cached subkey for the restored session. */
    fun unlock() = post(Event.Unlock)

    /** Every verified authenticated rejection the app sees, from any thread. */
    fun onRejection(origin: String, token: String, rejection: VerifiedAuthRejection, path: String) {
        if (token.isEmpty()) return
        val identity = SessionIdentity(KeyringOriginPolicy.normalizeOrigin(origin), token)
        post(Event.Rejected(identity, rejection, path))
    }

    fun refreshProfile() = post(Event.Refresh)

    /** Asks the server about the session, also while it is paused or locked, and waits for the answers. */
    suspend fun checkAccess() {
        post(Event.AccessCheck)
        awaitChecks()
    }

    /** Suspends until no check is under way and its answer has been acted on. */
    suspend fun awaitChecks() {
        while (true) {
            val seen = checksStarted.get()
            runningChecks.forEach { it.join() }
            // A check posts its answer before it ends, so this comes after all of those answers.
            CompletableDeferred<Unit>().also { post(Event.Barrier(it)) }.await()
            // An answer may have started another check, which may even be over already.
            if (checksStarted.get() == seen) break
        }
    }

    private fun trackCheck(job: Job) {
        checksStarted.incrementAndGet()
        runningChecks.add(job)
        job.invokeOnCompletion { runningChecks.remove(job) }
    }

    /** Closes access once the confirmation has run out, and asks the server for a new one when due. */
    fun checkWhenDue() = post(Event.CheckWhenDue)

    /** Triggered by a WebSocket `auth.revoked` frame: starts an HTTP check without pausing or wiping. */
    fun triggerSessionCheck() = post(Event.Refresh)

    /** Explicit sign-out: Tier 1 locally, then a best-effort server logout. */
    fun signOut() = post(Event.SignOut)

    /**
     * A hosted session that arrived some other way (QR pairing or mode flip): locked until re-auth.
     * [onRefused] is called once if nothing was saved: a sign-out or another session came first, or this
     * lifecycle was replaced (null), or for the reason given.
     */
    fun adoptSession(
        session: HostedSession,
        onRefused: (reason: String?) -> Unit = {},
        canCommit: () -> Boolean = { true },
    ) = post(Event.Adopt(session, canCommit, onRefused))

    /** D1 toggle: [apply] stores the new policy, then the old cache is wiped. */
    fun changeDeviceLockPolicy(apply: () -> Unit) = post(Event.Policy(apply))

    fun resetToIdle() = post(Event.Reset)

    private fun post(event: Event) {
        inbox.trySend(event)
    }

    // ---- The state machine. ----

    private fun step(event: Event) {
        when (event) {
            Event.Init -> {
                vault.reconcile()
                refreshCached()
                continueSavedState()
            }
            is Event.Begin -> begin(event)
            is Event.Unsupported -> {
                bump(settle = null)
                setState(locked(UNSUPPORTED_SERVER, event.origin, allowRetry = false))
            }
            is Event.Started -> started(event)
            is Event.Pick -> pick(event)
            Event.HostResumed -> {
                val awaiting = _state.value as? KeyringUiState.AwaitingBrowser
                if (awaiting != null) {
                    clearFlow()
                    setState(KeyringUiState.NoCallback(awaiting.origin, awaiting.fresh))
                } else {
                    if (session != null && applied == Severity.SIGNING_OUT) {
                        signOutNow()
                    } else if (applied == Severity.PAUSED && !_state.value.inProgress()) {
                        askAboutPause()
                    } else {
                        checkWhenDueNow()
                    }
                }
            }
            is Event.Callback -> event.accepted.complete(callback(event.rawUri))
            is Event.Handoff -> handoff(event)
            is Event.SignInVerified -> signInVerified(event)
            Event.Unlock -> {
                if (applied == Severity.SIGNING_OUT) {
                    signOutNow()
                } else {
                    unlock(session)
                }
            }
            is Event.Opened -> opened(event)
            is Event.UnlockVerified -> unlockVerified(event)
            is Event.Failed -> {
                event.cleanup()
                if (event.epoch == epoch) setState(event.locked)
            }
            is Event.Dropped -> {
                event.cleanup()
                if (event.epoch == epoch && _state.value.inProgress()) bump("Unlock was interrupted. Try again.")
            }
            is Event.Rejected -> rejected(event)
            is Event.Probed -> probed(event)
            is Event.Confirmed -> confirmed(event)
            is Event.ConfirmSameUserChecked -> confirmSameUserChecked(event)
            Event.Refresh -> refresh()
            Event.AccessCheck -> {
                closeOverdue()
                val current = session ?: return
                val pendingFrom = pendingRevocationEndpoint
                when {
                    applied == Severity.SIGNING_OUT -> signOutNow()
                    _state.value.inProgress() -> Unit
                    pendingFrom != null -> confirmNow(current, confirmEndpointFor(pendingFrom))
                    else -> refresh()
                }
            }
            is Event.Barrier -> event.passed.complete(Unit)
            Event.CheckWhenDue -> checkWhenDueNow()
            Event.CloseOverdue -> {
                closeOverduePosted.set(false)
                closeOverdue()
            }
            Event.Recheck ->
                if (!waitsForServer()) {
                    recheckJob?.cancel()
                    recheckJob = null
                } else if (!_state.value.inProgress()) {
                    refresh()
                }
            is Event.Profile -> profileFetched(event)
            Event.SignOut -> signOutNow()
            is Event.DirectSignOutAttempted -> {
                // Whatever the epoch: nothing but its end stops a sign-out.
                if (session?.identity == event.identity && applied == Severity.SIGNING_OUT) {
                    val live = session ?: return
                    val settled = event.directOk ||
                        app.enqueueServerLogoutResult(live.origin, live.pin, live.token) == HostedAppPort.LogoutEnqueueResult.QUEUED
                    if (settled) {
                        live.sessionId.takeIf { it.isNotBlank() }?.let { signOutServerSettledForId = it }
                        completeLocalSignOutWipe(alreadyHandledServerLogout = true)
                    } else {
                        scheduleSignOutRetry()
                    }
                }
            }
            is Event.EnqueueAbandonedLogout -> queueAbandoned(event)
            Event.SignOutRetryTick -> if (applied == Severity.SIGNING_OUT) signOutNow()
            is Event.Adopt -> {
                if (applied == Severity.SIGNING_OUT) {
                    signOutNow()
                    event.refuse(null)
                } else if (!event.canCommit()) {
                    // Stale adoption that started before a sign-out or replacement.
                    event.refuse(null)
                } else if (!app.ensureNamespaceCleanBeforeSignIn(event.session)) {
                    app.publishStorageError(event.session, STORAGE_ERROR_REASON)
                    setState(storageErrorLocked(event.session.origin))
                    event.refuse(STORAGE_ERROR_REASON)
                } else {
                    val prev = lastSession
                    val replaces = prev != null && !sameAccount(prev, event.session)
                    if (replaces) bump(settle = null)
                    if (replaces && !wipePreviousAccountBeforeReplace(prev)) {
                        app.publishStorageError(prev, STORAGE_ERROR_REASON)
                        setState(storageErrorLocked(event.session.origin))
                        event.refuse(STORAGE_ERROR_REASON)
                    } else {
                        bump(settle = null)
                        setState(KeyringUiState.Idle)
                        when (commitSession(event.session, event.canCommit, onSaved = { event.settled = true })) {
                            Commit.SAVED -> continueSavedState()
                            Commit.REFUSED -> event.refuse(null)
                            Commit.NOT_SAVED -> {
                                setState(locked(SESSION_NOT_SAVED_REASON, event.session.origin))
                                event.refuse(SESSION_NOT_SAVED_REASON)
                            }
                        }
                    }
                }
            }
            is Event.Policy -> {
                event.apply()
                bump("The device lock setting changed. Try again.")
                if (_state.value is KeyringUiState.Ready) {
                    // The cache is about to go: stop the app and ask for a sign-in under the new policy.
                    setState(locked("The device lock setting changed. Sign in again to protect your encryption key with it.", session?.origin ?: ""))
                }
                val vaultWiped = runCatching { vault.wipe() }.getOrDefault(false)
                refreshCached()
                if (!vaultWiped) {
                    handleVaultOnlyWipeFailure(session, session?.origin ?: lastOrigin() ?: "")
                }
            }
            Event.Reset -> {
                bump(settle = null)
                setState(KeyringUiState.Idle)
            }
        }
    }

    /** What the session was saved with goes on: a sign-out is finished, and a pause asks the server. */
    private fun continueSavedState() {
        val current = session ?: return
        if (applied == Severity.SIGNING_OUT) {
            setState(signingOutLocked(current.origin))
            signOutNow()
        } else if (applied == Severity.PAUSED) {
            setState(pausedLocked(current))
            recheckWhileWaiting()
            interrupted = false
            askAboutPause()
        }
    }

    /** Asks the server now whether a paused session is still good, or whether it is revoked. */
    private fun askAboutPause() {
        val current = session ?: return
        if (applied != Severity.PAUSED) return
        val pendingFrom = pendingRevocationEndpoint
        if (pendingFrom != null) {
            confirmNow(current, confirmEndpointFor(pendingFrom))
        } else {
            refresh()
        }
    }

    /**
     * Runs after every step, so no way out of a sign-in, and nothing else that calls [bump], needs to
     * remember it: once no sign-in is under way, what [bump] stopped starts again. [afterError] waits
     * first, because the same error could come again.
     */
    private fun askAgainIfInterrupted(afterError: Boolean = false) {
        if (!interrupted || _state.value.inProgress()) return
        interrupted = false
        when (applied) {
            Severity.SIGNING_OUT -> if (signOutRetryJob?.isActive != true) scheduleSignOutRetry()
            Severity.PAUSED -> {
                val current = session ?: return
                val pendingFrom = pendingRevocationEndpoint
                when {
                    // Something could not be deleted or saved. A running check goes on, but nothing new opens the session.
                    (_state.value as? KeyringUiState.Locked)?.errorCode == STORAGE_ERROR_CODE -> Unit
                    !afterError -> askAboutPause()
                    pendingFrom != null -> scheduleNextConfirmationRetry(current, confirmEndpointFor(pendingFrom))
                    else -> {
                        val delayMs = nextConfirmationDelay()
                        scope.launch(workDispatcher) {
                            delay(delayMs)
                            post(Event.Refresh)
                        }
                    }
                }
            }
            else -> Unit
        }
    }

    // -- Sign-in --

    private fun begin(e: Event.Begin) {
        if (applied == Severity.SIGNING_OUT) {
            setState(signingOutLocked(session?.origin ?: e.origin))
            signOutNow()
            return
        }
        val req = e.request
        val norm = e.origin
        signInOrigin = norm
        if (KeyringOriginPolicy.isProductionOriginBlockedInStaging(norm, stagingEnabled)) {
            bump(settle = null)
            setState(locked("Staging builds cannot sign in to production Krotri servers.", norm, allowRetry = false))
            return
        }
        val host = KeyringOriginPolicy.hostOf(norm)
        if (host.isNullOrBlank()) {
            setState(KeyringUiState.Locked(reason = "Invalid server origin.", origin = norm.ifBlank { null }))
            return
        }
        when (val p = req.preflight) {
            is AppLinkPreflightResult.LinkHandlingDisabled -> {
                bump(settle = null)
                setState(KeyringUiState.LinkHandlingDisabled(norm, p.host, p.packageName, req.fresh))
                return
            }
            is AppLinkPreflightResult.UnverifiedBuild -> {
                bump(settle = null)
                setState(KeyringUiState.UnverifiedBuild(norm, p.host))
                return
            }
            AppLinkPreflightResult.Verified -> Unit
        }
        if (req.browsers is BrowserSelection.InstallRequired) {
            bump(settle = null)
            setState(KeyringUiState.BrowserInstallRequired(req.browsers.candidates, norm, req.fresh))
            return
        }
        if (!e.refetch && KeyringOriginPolicy.expectedIssuerFor(norm, e.advert, stagingEnabled).isNullOrBlank()) {
            setState(locked("Server did not advertise a keyring issuer.", norm))
            return
        }
        bump(settle = null)
        deviceName = req.deviceName.ifBlank { "Android" }
        setState(KeyringUiState.Starting)
        val ep = epoch
        val known = lastSession?.takeIf { KeyringOriginPolicy.normalizeOrigin(it.origin) == norm }
        work(ep) {
            val afterRemoval = known != null && runCatching { app.isTakenOffDeviceList(known) }.getOrDefault(false)
            val advert = if (e.refetch) {
                val fetched = try {
                    server.advert(norm, req.pin)
                } catch (x: Exception) {
                    return@work Event.Failed(ep, locked(x.message ?: "Could not fetch server keyring settings.", norm))
                }
                fetched?.let { rememberAdvert(norm, it) }
                if (!KeyringOriginPolicy.shouldUseKeyringFor(norm, fetched, stagingEnabled)) {
                    return@work Event.Failed(ep, locked("Server does not advertise hosted keyring sign-in.", norm))
                }
                fetched
            } else {
                e.advert
            }
            val issuer = KeyringOriginPolicy.expectedIssuerFor(norm, advert, stagingEnabled)
                ?: return@work Event.Failed(ep, locked("Server did not advertise a keyring issuer.", norm))
            val redirectUri = "$norm${KeyringProtocol.CALLBACK_PATH}"
            val creds = KeyringProtocol.generateEphemeralCredentials()
            try {
                val start = server.start(norm, creds.keyringPk, creds.codeChallenge, req.fresh, req.pin)
                val url = KeyringProtocol.assertNativeAuthorizeUrl(
                    rawUrl = start.authorizeUrl,
                    expectedIssuerOrigin = issuer,
                    expectedRedirectUri = redirectUri,
                    expectedKeyringPk = creds.keyringPk,
                    expectedCodeChallenge = creds.codeChallenge,
                    expectedState = start.state,
                    allowLoopbackHttp = allowLoopbackHttp,
                )
                val flow = PendingNativeFlow(
                    origin = norm,
                    pin = req.pin,
                    expectedIssuer = issuer,
                    expectedClientId = KeyringOriginPolicy.expectedClientIdFor(advert),
                    redirectUri = redirectUri,
                    state = start.state,
                    keyringPk = creds.keyringPk,
                    seed = creds.seed,
                    codeVerifier = creds.codeVerifier,
                    codeChallenge = creds.codeChallenge,
                    expiresAtMs = clock().wallMs + KeyringProtocol.SEED_TTL_MS,
                    fresh = req.fresh,
                    afterRemoval = afterRemoval,
                )
                Event.Started(ep, flow, url, req)
            } catch (x: Exception) {
                creds.wipe()
                if (x is CancellationException) throw x
                Event.Failed(ep, locked(x.message ?: "Could not start sign-in.", norm))
            }
        }
    }

    private fun started(e: Event.Started) {
        if (e.epoch != epoch) return dispose(e)
        clearFlow()
        pendingFlow = e.flow
        vault.savePendingFlow(e.flow)
        when (val sel = e.request.browsers) {
            is BrowserSelection.Direct -> launch(e.flow, e.url, sel.browser, e.request.launcher)
            is BrowserSelection.Picker -> {
                picker = Picker(e.url, e.request.launcher)
                setState(KeyringUiState.BrowserPicker(e.flow.origin, e.url, sel.browsers))
            }
            is BrowserSelection.InstallRequired -> {
                clearFlow()
                setState(KeyringUiState.BrowserInstallRequired(sel.candidates, e.flow.origin, e.flow.fresh))
            }
        }
    }

    private fun pick(e: Event.Pick) {
        val current = _state.value as? KeyringUiState.BrowserPicker ?: return
        val flow = activeFlow()
        if (flow == null) {
            setState(KeyringUiState.NoCallback(current.origin, fresh = false))
            return
        }
        launch(flow, current.authorizeUrl, e.browser, e.launcher)
    }

    private fun launch(flow: PendingNativeFlow, url: String, browser: AllowedBrowser, launcher: BrowserLauncher) {
        picker = null
        setState(KeyringUiState.AwaitingBrowser(flow.origin, url, browser.packageName, flow.fresh))
        if (!runCatching { launcher(browser.packageName, url) }.getOrDefault(false)) {
            clearFlow()
            setState(locked("Could not open ${browser.displayName}.", flow.origin))
        }
    }

    /** True if [rawUri] matched the pending sign-in and consumed it. */
    private fun callback(rawUri: String): Boolean {
        val flow = activeFlow() ?: return false
        val host = KeyringOriginPolicy.hostOf(flow.origin) ?: return false
        val parsed = KeyringProtocol.parseCallbackUri(
            rawUri = rawUri,
            expectedHost = host,
            expectedState = flow.state,
            allowLoopbackHttp = allowLoopbackHttp,
        )
        if (parsed is CallbackParseResult.Ignored) return false
        // The seed is single-use from here on, whatever the outcome.
        pendingFlow = null
        try {
            vault.clearPendingFlow()
        } catch (x: Exception) {
            // Nobody else owns the flow now: wipe it here, then let the error path answer the verdict.
            abandonedStates += flow.state
            flow.wipe()
            (parsed as? CallbackParseResult.Success)?.fragment?.wipe()
            throw x
        }
        picker = null
        // A flow can outlive the process, so an unlock may be running: the callback supersedes it.
        bump(settle = null)
        if (clock().wallMs > flow.expiresAtMs) {
            flow.wipe()
            (parsed as? CallbackParseResult.Success)?.fragment?.wipe()
            setState(locked("Sign-in expired before completing. Please try again.", flow.origin))
            return true
        }
        when (parsed) {
            CallbackParseResult.Ignored -> Unit
            is CallbackParseResult.OAuthError -> {
                flow.wipe()
                setState(locked(parsed.errorDescription.ifBlank { "Sign-in cancelled (${parsed.error})." }, flow.origin))
            }
            is CallbackParseResult.FragmentRejected -> {
                flow.wipe()
                setState(locked(parsed.message, flow.origin))
            }
            is CallbackParseResult.Success -> {
                setState(KeyringUiState.Exchanging)
                val ep = epoch
                val device = deviceName
                val previousSession = lastSession
                work(ep) { exchange(ep, flow, parsed.code, parsed.fragment, device, previousSession) }
            }
        }
        return true
    }

    /** Runs off the actor. Owns [flow] and [fragment] and wipes both before returning. */
    private suspend fun exchange(
        ep: Long,
        flow: PendingNativeFlow,
        code: String,
        fragment: HandoffFragment?,
        device: String,
        previousSession: HostedSession?,
    ): Event {
        val origin = flow.origin
        var minted: NativeExchange? = null
        var handedOff = false
        try {
            val asked = clock()
            val ex = try {
                server.exchange(origin, code, flow.state, flow.codeVerifier, flow.keyringPk, flow.pin)
            } catch (x: KeyringServerException) {
                val msg = if (x.errorCode == "code_expired") {
                    "Sign-in code expired before completing. Tap Try again to restart."
                } else {
                    x.message ?: "Could not complete sign-in."
                }
                return Event.Failed(ep, locked(msg, origin))
            }
            minted = ex
            // Spec §2.3, §8.1: a keyring sign-in always expects a handoff. Anything else fails closed.
            if (!ex.handoffExpected) {
                return Event.Failed(ep, locked(USE_BROWSER, origin))
            }
            val profile = try {
                server.profile(origin, ex.token, flow.pin)
            } catch (x: Exception) {
                if (x is CancellationException) throw x
                KeyringProfile(ex.userId, ex.userId, ex.userId, "user", ex.orgId)
            }
            val binding = server.claimBinding(origin, ex.token, flow.pin)
                ?: return Event.Failed(ep, locked("Keyring handoff expired before binding could be claimed. Sign in again.", origin))
            if (!binding.handoffExpected) {
                return Event.Failed(ep, locked(USE_BROWSER, origin))
            }
            if (listOf(binding.issuer, binding.orgId, binding.userId, binding.clientId).any { it.isBlank() }) {
                return Event.Failed(ep, locked("Server returned an incomplete keyring scope. Sign in again.", origin))
            }
            if (fragment == null) {
                return Event.Failed(ep, locked("Keyring handoff packet was missing from the callback. Sign in again.", origin))
            }
            val subkey = KeyringProtocol.openHandoffPacket(
                seed = flow.seed,
                binding = binding,
                fragment = fragment,
                expectedIssuer = flow.expectedIssuer,
                expectedClientId = flow.expectedClientId,
                expectedRedirectUri = flow.redirectUri,
                expectedKeyringPk = flow.keyringPk,
            )
            val scope = KeyringSubkeyScope(
                issuer = binding.issuer,
                orgId = binding.orgId,
                userId = binding.userId,
                clientId = binding.clientId,
                keyringVersion = fragment.keyringVersion,
                keyVersion = fragment.keyVersion,
            )
            val prevSameAccount = previousSession?.takeIf {
                KeyringOriginPolicy.normalizeOrigin(it.origin) == origin &&
                    it.profile.id == profile.id &&
                    it.account?.let { a -> a.issuer == binding.issuer && a.orgId == binding.orgId } != false
            }
            val storageNamespace = if (prevSameAccount != null) {
                prevSameAccount.storageNamespace
            } else {
                HOSTED_STORAGE_NAMESPACE
            }
            val session = HostedSession(
                origin = origin,
                pin = flow.pin,
                token = ex.token,
                profile = profile,
                deviceName = device,
                account = KeyringAccount(binding.issuer, binding.orgId, binding.userId, binding.clientId),
                keyringState = profile.keyringState ?: "ready",
                sessionId = UUID.randomUUID().toString(),
                storageNamespace = storageNamespace,
                verified = asked,
            )
            handedOff = true
            return Event.Handoff(ep, session, scope, subkey, flow.fresh, flow.afterRemoval)
        } catch (x: Exception) {
            if (x is CancellationException) throw x
            return Event.Failed(ep, locked(x.message ?: "Could not complete sign-in.", origin))
        } finally {
            flow.wipe()
            fragment?.wipe()
            // A session the server minted for a sign-in that goes no further must not stay live.
            if (!handedOff) {
                minted?.let {
                    val ended = runCatching { server.logout(origin, it.token, flow.pin) }.getOrDefault(false)
                    if (!ended) {
                        post(Event.EnqueueAbandonedLogout(origin, flow.pin, it.token))
                    }
                }
            }
        }
    }

    private fun handoff(e: Event.Handoff) {
        if (e.epoch != epoch) return dispose(e)
        if (isAnotherAccount(e.session)) {
            e.subkey.fill(0)
            logout(e.session)
            setState(anotherAccountLocked(e.session.origin))
            return
        }
        val previous = lastSession
        if (previous != null && !sameAccount(previous, e.session) && sameStorageNamespace(previous, e.session)) {
            if (!wipePreviousAccountBeforeReplace(previous)) {
                e.subkey.fill(0)
                logout(e.session)
                app.publishStorageError(previous, STORAGE_ERROR_REASON)
                setState(storageErrorLocked(e.session.origin))
                return
            }
        }
        if (!app.ensureNamespaceCleanBeforeSignIn(e.session)) {
            e.subkey.fill(0)
            logout(e.session)
            app.publishStorageError(e.session, STORAGE_ERROR_REASON)
            setState(storageErrorLocked(e.session.origin))
            return
        }
        val f = newFence()
        verifying = e.session
        val seal = vault.beginSeal(e.scope)
        val ep = epoch
        setState(KeyringUiState.Unlocking)
        work(ep, cleanup = { f.close(); vault.discard(seal.ownerId) }) {
            // Verify before caching or committing anything, so a legacy identity fails closed (D2).
            val outcome: VerifyOutcome
            var sealed: SealedSubkey? = null
            var sealError: Exception? = null
            try {
                outcome = try {
                    app.verify(e.session, e.scope, e.subkey, f, again = e.afterRemoval)
                } catch (x: Exception) {
                    if (x is CancellationException) throw x
                    VerifyOutcome.Failed(x.message)
                }
                if (outcome is VerifyOutcome.Verified && f.isOpen) {
                    try {
                        sealed = seal.seal(e.subkey)
                    } catch (x: Exception) {
                        if (x is CancellationException) throw x
                        sealError = x
                    }
                }
            } finally {
                e.subkey.fill(0)
            }
            Event.SignInVerified(ep, e.session, outcome, seal.ownerId, sealed, sealError, e.fresh, f)
        }
    }

    private fun signInVerified(e: Event.SignInVerified) {
        closeOwnFence(e.fence)
        if (e.epoch != epoch) return dispose(e)
        val origin = e.session.origin
        when (val o = e.outcome) {
            is VerifyOutcome.Verified -> {
                val sealed = e.sealed
                if (sealed == null) {
                    vault.discard(e.ownerId)
                    logout(e.session)
                    val err = e.sealError
                    setState(
                        if (err is KeyringUserAuthRequiredException) {
                            locked(err.message ?: "Confirm your device lock to protect encryption keys, then try again.", origin, requiresDeviceAuth = true)
                        } else {
                            locked(err?.message ?: "Could not save encryption key to device security hardware.", origin)
                        },
                    )
                    return
                }
                app.newSessionRefusal()?.let { refusal ->
                    sealed.record.fill(0)
                    vault.discard(e.ownerId)
                    logout(e.session)
                    setState(locked(refusal, origin))
                    return
                }
                val previous = lastSession?.takeIf { !sameAccount(it, e.session) }
                val replaced = previous?.let { removeReplacedAccount(it) }
                if (previous != null && replaced == null) {
                    sealed.record.fill(0)
                    vault.discard(e.ownerId)
                    logout(e.session)
                    app.publishStorageError(previous, STORAGE_ERROR_REASON)
                    setState(storageErrorLocked(origin))
                    return
                }
                // From here on the previous account's key goes too, whether the new session is saved or not.
                replaced?.let(::forgetSession)
                if (!app.ensureNamespaceCleanBeforeSignIn(e.session)) {
                    sealed.record.fill(0)
                    vault.discard(e.ownerId)
                    logout(e.session)
                    app.publishStorageError(e.session, STORAGE_ERROR_REASON)
                    if (replaced == null || wipeVaultOfUnsavedSignIn(replaced)) {
                        setState(storageErrorLocked(origin))
                    } else {
                        handleVaultOnlyWipeFailure(null, origin)
                    }
                    return
                }
                val commit = try {
                    vault.commit(sealed)
                    refreshCached()
                    commitSession(e.session, canCommit = { app.newSessionRefusal() == null }, onSaved = { e.saved = true })
                } catch (x: Exception) {
                    if (e.saved) throw x
                    sealed.record.fill(0)
                    vault.discard(e.ownerId)
                    Commit.NOT_SAVED
                }
                if (commit != Commit.SAVED) {
                    // The new key belongs to a session that is not saved.
                    logout(e.session)
                    if (wipeVaultOfUnsavedSignIn(replaced)) {
                        val reason = if (commit == Commit.NOT_SAVED) SESSION_NOT_SAVED_REASON else app.newSessionRefusal()
                        setState(locked(reason ?: SIGN_OUT_PENDING_REASON, origin))
                    } else {
                        handleVaultOnlyWipeFailure(null, origin)
                    }
                    return
                }
                // Saving the new key deleted the previous one. An entry that stays is worked off at the next start.
                replaced?.let(::removeReplacementRecord)
                goReady(o.restoredSessions)
            }
            else -> {
                vault.discard(e.ownerId)
                logout(e.session)
                setState(verifyFailure(o, origin, e.fresh))
            }
        }
    }

    // -- Unlock from the cached subkey --

    private fun unlock(s: HostedSession?) {
        s ?: return
        if (applied == Severity.REVOKED) return
        if (applied == Severity.PAUSED || s.reauthRequired || pendingRevocationEndpoint != null) {
            if (!_state.value.inProgress()) {
                setState(pausedLocked(s))
            }
            return
        }
        when (_state.value) {
            is KeyringUiState.Ready, KeyringUiState.Unlocking, KeyringUiState.Starting, KeyringUiState.Exchanging,
            is KeyringUiState.AwaitingBrowser, is KeyringUiState.BrowserPicker,
            -> return
            else -> Unit
        }
        val origin = KeyringOriginPolicy.normalizeOrigin(s.origin)
        if (KeyringOriginPolicy.hostOf(origin) !in callbackHosts) {
            // A keyring server this build can't receive the callback for: never unlockable here.
            setState(locked(UNSUPPORTED_SERVER, origin, allowRetry = false))
            return
        }
        if (s.unverifiedBuild) {
            setState(
                KeyringUiState.Locked(
                    reason = "Automatic encryption-key unlock is unavailable for this build signature.",
                    origin = origin,
                    host = KeyringOriginPolicy.hostOf(origin),
                    isUnverifiedBuild = true,
                    allowRetry = false,
                ),
            )
            return
        }
        if (!s.verified.within(CONFIRM_LIMIT_MS)) {
            closeUnconfirmed(s)
            return
        }
        val account = s.account
        val start = if (account == null) SubkeyLoadStart.Missing else vault.beginLoad(account)
        when (start) {
            SubkeyLoadStart.Missing ->
                setState(locked("Encryption keys are locked on this device. Sign in again to unlock.", origin))
            SubkeyLoadStart.ScopeMismatch -> {
                val vaultWiped = runCatching { vault.wipe() }.getOrDefault(false)
                refreshCached()
                if (!vaultWiped) {
                    handleVaultOnlyWipeFailure(s, origin)
                } else {
                    setState(locked("Cached encryption key does not match this account. Sign in again.", origin))
                }
            }
            SubkeyLoadStart.Invalidated -> {
                val vaultWiped = runCatching { vault.wipe() }.getOrDefault(false)
                refreshCached()
                if (!vaultWiped) {
                    handleVaultOnlyWipeFailure(s, origin)
                } else {
                    setState(locked("Device security key was invalidated. Sign in again to restore encryption keys.", origin))
                }
            }
            SubkeyLoadStart.AuthenticationRequired ->
                setState(locked("Confirm your device lock to unlock encryption keys.", origin, requiresDeviceAuth = true))
            is SubkeyLoadStart.Ready -> {
                setState(KeyringUiState.Unlocking)
                val ep = epoch
                unlockEpoch = ep
                work(ep) { Event.Opened(ep, s, start.request.open()) }
            }
        }
    }

    private fun opened(e: Event.Opened) {
        if (e.epoch != epoch) return dispose(e)
        val origin = KeyringOriginPolicy.normalizeOrigin(e.session.origin)
        when (val r = e.result) {
            SubkeyOpenResult.AuthenticationRequired ->
                // Never wipe here: the key is intact and waits for the device lock (D1).
                setState(locked("Confirm your device lock to unlock encryption keys.", origin, requiresDeviceAuth = true))
            SubkeyOpenResult.Invalidated -> {
                val vaultWiped = runCatching { vault.wipe() }.getOrDefault(false)
                refreshCached()
                if (!vaultWiped) {
                    handleVaultOnlyWipeFailure(e.session, origin)
                } else {
                    setState(locked("Device security key was invalidated. Sign in again to restore encryption keys.", origin))
                }
            }
            is SubkeyOpenResult.Loaded -> {
                val f = newFence()
                verifying = e.session
                val ep = epoch
                work(ep, cleanup = { f.close() }) {
                    val outcome = try {
                        app.verify(e.session, r.scope, r.subkey, f, again = false)
                    } catch (x: Exception) {
                        if (x is CancellationException) throw x
                        VerifyOutcome.Failed(x.message)
                    } finally {
                        r.subkey.fill(0)
                    }
                    Event.UnlockVerified(ep, outcome, f)
                }
            }
        }
    }

    private fun unlockVerified(e: Event.UnlockVerified) {
        closeOwnFence(e.fence)
        if (e.epoch != epoch) return
        val origin = session?.origin ?: return
        when (val o = e.outcome) {
            is VerifyOutcome.Verified -> goReady(o.restoredSessions)
            else -> setState(verifyFailure(o, KeyringOriginPolicy.normalizeOrigin(origin), fresh = false))
        }
    }

    private fun verifyFailure(o: VerifyOutcome, origin: String, fresh: Boolean): KeyringUiState = when (o) {
        VerifyOutcome.LegacyKey -> KeyringUiState.Locked(
            reason = LEGACY_KEY_LOCKED_REASON,
            origin = origin,
            host = KeyringOriginPolicy.hostOf(origin),
            allowRetry = false,
            errorCode = LEGACY_KEY_ERROR_CODE,
        )
        VerifyOutcome.StepUp ->
            if (fresh) {
                locked("Fresh re-authentication is required to set up your encryption key.", origin)
            } else {
                KeyringUiState.StepUpRequired(origin)
            }
        is VerifyOutcome.Failed -> locked(o.message ?: "Could not unlock encryption keys.", origin)
        is VerifyOutcome.Verified -> error("not a failure")
    }

    // -- Rejections & two-endpoint confirmation --

    private fun rejected(e: Event.Rejected) {
        val last = lastSession ?: return
        if (e.identity != last.identity || applied >= Severity.SIGNING_OUT) return
        val triggerPath = normalizePath(e.path)
        val classified = e.rejection.classification
        if (classified is ClassifiedAuthResponse.Revoked && confirmsRevocation(triggerPath)) {
            // The second endpoint: this counts whatever happened since.
            refusals++
            wipeRevoked(e.identity)
            return
        }
        // Any other answer to a profile request from before a pause, a resume or a sign-in says nothing about what came after.
        if (e.epoch != null && e.epoch != epoch) return

        when (classified) {
            is ClassifiedAuthResponse.Revoked -> {
                refusals++
                val paused = pauseSession(e.identity, pendingRevocationFrom = triggerPath, pauseReason = classified.code) ?: return
                val confirmEndpoint = confirmEndpointFor(pendingRevocationEndpoint ?: triggerPath)
                if (confirmationJob?.isActive != true) {
                    confirmationAttempt = 0
                    launchConfirmation(paused, confirmEndpoint, delayMs = 0L)
                }
            }
            is ClassifiedAuthResponse.Pause -> {
                // Drop a refresh-sourced Pause ONLY if a refresh started later has already
                // been answered with a confirmed valid same-user profile. Never let a newer
                // outage/offline failure suppress an earlier confirmed refusal.
                if (e.refreshGeneration != null && e.refreshGeneration < lastConfirmedRefresh) return
                // Already paused, and a later refresh is under way: this older answer must not spoil that one's.
                val superseded = e.refreshGeneration != null && e.refreshGeneration < refreshGeneration
                if (applied != Severity.PAUSED || !superseded) refusals++
                val paused = pauseSession(e.identity, pendingRevocationFrom = null, pauseReason = classified.code) ?: return
                if (classified.code == null && pendingRevocationEndpoint == null && e.identity !in probing) {
                    launchProbe(paused, confirmEndpointFor(triggerPath))
                }
            }
            ClassifiedAuthResponse.NonSessionForbidden,
            ClassifiedAuthResponse.Outage,
            -> Unit
        }
    }

    private fun SessionCheck.refuses() =
        this == SessionCheck.REVOKED || this == SessionCheck.UNAUTHENTICATED ||
            this == SessionCheck.EXPIRED || this == SessionCheck.ORG_NOT_ACTIVE

    private fun launchProbe(s: HostedSession, endpoint: ConfirmEndpoint) {
        val ep = epoch
        val id = ++probeId
        probing[s.identity] = id
        scope.launch(workDispatcher) {
            val check = try {
                server.checkSession(s.origin, s.token, s.pin, endpoint)
            } catch (x: Exception) {
                if (x is CancellationException) throw x
                SessionCheck.TRANSIENT_ERROR
            }
            post(Event.Probed(ep, id, s.identity, endpoint, check))
        }.also(::trackCheck)
    }

    private fun probed(e: Event.Probed) {
        probing.remove(e.identity, e.id)
        val last = lastSession ?: return
        if (e.identity != last.identity || applied >= Severity.SIGNING_OUT) return
        // A revocation counts whatever happened since. After anything else the pause is asked about again anyway.
        if (e.result != SessionCheck.REVOKED && e.epoch != epoch) return
        if (e.result.refuses()) refusals++
        when (e.result) {
            SessionCheck.REVOKED -> {
                // First explicit revocation came from the probe endpoint; require a second distinct endpoint to confirm.
                if (confirmsRevocation(e.endpoint.path)) {
                    wipeRevoked(e.identity)
                    return
                }
                val paused = pauseSession(e.identity, pendingRevocationFrom = e.endpoint.path) ?: return
                confirmationAttempt = 0
                launchConfirmation(paused, otherEndpoint(e.endpoint), delayMs = 0L)
            }
            SessionCheck.VALID -> {
                if (applied == Severity.PAUSED && pendingRevocationEndpoint == null) {
                    // Verify via /api/auth/me that the token is valid for the exact same user before resuming.
                    refresh()
                }
            }
            SessionCheck.ORG_NOT_ACTIVE ->
                pauseSession(e.identity, pendingRevocationFrom = null, pauseReason = AuthResponseClassifier.ORG_NOT_ACTIVE)
            SessionCheck.UNAUTHENTICATED, SessionCheck.EXPIRED, SessionCheck.TRANSIENT_ERROR -> Unit // already paused
        }
    }

    /** Asks at once, instead of after the present wait. A confirmation already asking is left to finish. */
    private fun confirmNow(s: HostedSession, endpoint: ConfirmEndpoint) {
        if (confirmationJob?.isActive == true && confirmationEpoch == epoch && !confirmationAsk.waits &&
            confirmationAsk.refusals == refusals
        ) return
        confirmationAttempt = 0
        launchConfirmation(s, endpoint, delayMs = 0L)
    }

    private fun launchConfirmation(s: HostedSession, endpoint: ConfirmEndpoint, delayMs: Long) {
        confirmationJob?.cancel()
        val ep = epoch
        confirmationEpoch = ep
        val ask = ConfirmationAsk(waits = delayMs > 0L, refusals = refusals)
        confirmationAsk = ask
        val id = ++confirmationId
        confirmationJob = scope.launch(workDispatcher) {
            if (delayMs > 0L) {
                delay(delayMs)
                ensureActive()
                trackCheck(currentCoroutineContext().job)
                ask.waits = false
            }
            val seen = refusals
            ask.refusals = seen
            val check = try {
                server.checkSession(s.origin, s.token, s.pin, endpoint)
            } catch (x: Exception) {
                if (x is CancellationException) throw x
                SessionCheck.TRANSIENT_ERROR
            }
            post(Event.Confirmed(ep, id, s.identity, endpoint, check, seen))
        }.also { if (delayMs <= 0L) trackCheck(it) }
    }

    private fun confirmed(e: Event.Confirmed) {
        val last = lastSession ?: return
        val pending = pendingRevocationEndpoint ?: return
        if (e.identity != last.identity || applied != Severity.PAUSED) return
        if (e.result == SessionCheck.REVOKED) {
            // The second endpoint: this counts whatever happened since, also during a sign-in.
            if (confirmsRevocation(e.endpoint.path)) return wipeRevoked(e.identity)
        }
        if (e.id != confirmationId) return
        confirmationJob = null
        if (e.result.refuses()) refusals++
        when (e.result) {
            // Only the endpoint that said so first.
            SessionCheck.REVOKED -> launchConfirmation(session ?: last, confirmEndpointFor(pending), delayMs = 0L)
            SessionCheck.VALID -> {
                if (!mayResumeAfter(e.epoch)) return scheduleNextConfirmationRetry(session ?: last, e.endpoint)
                // Only a valid answer for the exact same user clears the revocation marker.
                // Confirm the same user via profile() before clearing pendingRevocationEndpoint.
                verifySameUserToClearConfirmation(last, e.endpoint, e.refusals)
            }
            SessionCheck.TRANSIENT_ERROR,
            SessionCheck.UNAUTHENTICATED,
            SessionCheck.EXPIRED,
            SessionCheck.ORG_NOT_ACTIVE,
            -> {
                // Keep pendingRevocationEndpoint persisted on any ambiguous or transient answer
                // and retry with growing jittered backoff.
                scheduleNextConfirmationRetry(session ?: last, e.endpoint)
            }
        }
    }

    /**
     * An answer opens a paused session only if nothing happened since it was asked for, and never
     * under a sign-in, which would replace that session. The question is then asked again.
     */
    private fun mayResumeAfter(askedInEpoch: Long): Boolean = askedInEpoch == epoch && !_state.value.inProgress()

    private fun scheduleNextConfirmationRetry(s: HostedSession, endpoint: ConfirmEndpoint) {
        launchConfirmation(s, endpoint, delayMs = nextConfirmationDelay())
    }

    private fun nextConfirmationDelay(): Long {
        val baseDelayMs = confirmationBackoffMs
            .getOrElse(confirmationAttempt) { confirmationBackoffMs.lastOrNull() ?: 30_000L }
        confirmationAttempt++
        return jitteredDelay(baseDelayMs)
    }

    private fun jitteredDelay(baseDelayMs: Long): Long {
        if (baseDelayMs <= 0L) return 0L
        val factor = jitterFactor().coerceIn(0.5, 1.5)
        return (baseDelayMs * factor).toLong().coerceAtLeast(1L)
    }

    private fun verifySameUserToClearConfirmation(s: HostedSession, retryEndpoint: ConfirmEndpoint, seen: Long) {
        val ep = epoch
        val id = ++confirmationId
        confirmationJob?.cancel()
        confirmationEpoch = ep
        confirmationAsk = ConfirmationAsk(waits = false, refusals = seen)
        confirmationJob = scope.launch(workDispatcher) {
            val asked = clock()
            val outcome = try {
                val profile = server.profile(s.origin, s.token, s.pin)
                if (profile.id.isNotBlank() && profile.id == s.profile.id) {
                    ConfirmSameUserResult.SameUser(profile)
                } else {
                    ConfirmSameUserResult.MismatchOrAmbiguous
                }
            } catch (x: KeyringServerException) {
                when (x.verifiedRejection?.classification) {
                    is ClassifiedAuthResponse.Revoked -> ConfirmSameUserResult.RevokedOnMe
                    is ClassifiedAuthResponse.Pause -> ConfirmSameUserResult.RefusedOnMe
                    else -> ConfirmSameUserResult.MismatchOrAmbiguous
                }
            } catch (x: Exception) {
                if (x is CancellationException) throw x
                ConfirmSameUserResult.MismatchOrAmbiguous
            }
            post(Event.ConfirmSameUserChecked(ep, id, s.identity, retryEndpoint, outcome, seen, asked))
        }.also(::trackCheck)
    }

    private fun confirmSameUserChecked(e: Event.ConfirmSameUserChecked) {
        val last = lastSession ?: return
        if (pendingRevocationEndpoint == null) return
        if (e.identity != last.identity || applied != Severity.PAUSED) return
        if (e.result == ConfirmSameUserResult.RevokedOnMe && confirmsRevocation(ConfirmEndpoint.ME.path)) {
            return wipeRevoked(e.identity)
        }
        if (e.id != confirmationId) return
        confirmationJob = null
        if (e.result is ConfirmSameUserResult.RevokedOnMe || e.result is ConfirmSameUserResult.RefusedOnMe) refusals++
        when (val result = e.result) {
            is ConfirmSameUserResult.SameUser -> {
                // Refused meanwhile: these two answers may be older.
                if (e.refusals != refusals || !mayResumeAfter(e.epoch)) {
                    return scheduleNextConfirmationRetry(session ?: last, e.retryEndpoint)
                }
                val s = session?.takeIf { it.identity == e.identity } ?: last
                cancelBackgroundChecks()
                applied = Severity.NONE
                pendingRevocationEndpoint = null
                val resumed = s.copy(
                    profile = result.profile,
                    keyringState = result.profile.keyringState ?: s.keyringState,
                    reauthRequired = false,
                    pendingRevocationEndpoint = null,
                    sessionState = SavedSessionState.ACTIVE,
                    pauseReason = null,
                    verified = e.asked,
                )
                session = resumed
                lastSession = resumed
                ringSnapshot = resumed to epoch
                persistResumed(resumed)
                unlock(resumed)
            }
            ConfirmSameUserResult.RevokedOnMe, // the endpoint that said so first
            ConfirmSameUserResult.RefusedOnMe,
            ConfirmSameUserResult.MismatchOrAmbiguous,
            -> {
                // Ambiguous or wrong-user response must never clear the pending revocation marker.
                scheduleNextConfirmationRetry(session ?: last, e.retryEndpoint)
            }
        }
    }

    /**
     * Moves [identity] to [Severity.PAUSED]: persists `reauthRequired` (and optional
     * `pendingRevocationEndpoint`) BEFORE publishing `Locked` so observers never read stale disk
     * state, and bumps [epoch] whenever entering `PAUSED` or newly recording a revocation marker
     * so pre-pause `/api/auth/me` requests can never resume or clear the marker.
     */
    private fun pauseSession(
        identity: SessionIdentity,
        pendingRevocationFrom: String?,
        pauseReason: String? = null,
    ): HostedSession? {
        val last = lastSession ?: return null
        if (last.identity != identity || applied >= Severity.SIGNING_OUT) return null
        val previousPending = pendingRevocationEndpoint
        if (pendingRevocationFrom != null && pendingRevocationEndpoint == null) {
            pendingRevocationEndpoint = pendingRevocationFrom
        }
        val base = session?.takeIf { it.identity == identity } ?: last
        val updated = base.copy(
            reauthRequired = true,
            pendingRevocationEndpoint = pendingRevocationEndpoint,
            sessionState = SavedSessionState.PAUSED,
            pauseReason = AuthResponseClassifier.pauseReasonAfter(
                previous = base.pauseReason,
                answered = pauseReason,
                revocationPending = pendingRevocationEndpoint != null,
            ),
        )
        val wasPaused = applied == Severity.PAUSED
        val newlyRecordedPending = previousPending == null && pendingRevocationEndpoint != null
        applied = Severity.PAUSED
        if (session?.identity == identity) {
            session = updated
        }
        lastSession = updated
        // The same refusal again, while the pause could not be saved: only the saving is still to be done.
        val repeated = wasPaused && updated == base
        // Seal durably BEFORE publishing Locked state: SessionStore -> fallback marker -> Keystore key deletion.
        val sealOutcome = if (repeated && !app.isPauseUnsaved(updated.sessionId)) {
            SealOutcome.SealedPrimary(fallbackMarkerLeft = false)
        } else {
            sealPause(updated)
        }
        val unsaved = sealOutcome is SealOutcome.Failed && !repeated
        val lockedState = if (unsaved) {
            app.publishStorageError(updated, STORAGE_ERROR_REASON)
            storageErrorLocked(updated.origin)
        } else {
            pausedLocked(updated)
        }
        if (!wasPaused || newlyRecordedPending || unsaved) {
            // The way out of a pause is a new sign-in, and one may be waiting in the browser.
            bump(settle = null, clearSessionSnapshot = false, dropSignIn = false)
            // The server has just answered, and a check of a new marker is the caller's.
            interrupted = false
            setState(lockedState)
        } else {
            ringSnapshot = session to epoch
            if (!_state.value.showsSignInResult()) {
                setState(lockedState)
            }
        }
        recheckWhileWaiting()
        return updated
    }

    /** The marker names no revocation still to be confirmed, so the app keeps the pause until the file has it. */
    private fun sealPause(paused: HostedSession): SealOutcome = app.withPersistenceLock {
        val outcome = SessionSeal.sealBeforeChange(
            intent = SealIntent.PAUSE,
            persistPrimary = { app.persistSessionChecked(paused) },
            clearFallbackMarker = {
                paused.sessionId.isBlank() || app.clearPausePersistPending(paused.sessionId)
            },
            persistFallbackMarker = {
                paused.sessionId.isNotBlank() && app.markPausePersistPending(paused.sessionId)
            },
            destroySessionKey = { app.destroySessionKey() },
        )
        if (outcome is SealOutcome.Failed || outcome is SealOutcome.SealedFallback) {
            app.keepUnsavedPause(paused)
        } else {
            app.forgetUnsavedPause(paused.sessionId)
        }
        outcome
    }

    /** Confirmed two-endpoint revocation (Tier 1): seals durably and verifies session + store wipe BEFORE publishing Idle. */
    private fun wipeRevoked(identity: SessionIdentity) {
        val last = lastSession ?: return
        if (last.identity != identity || applied == Severity.REVOKED) return
        applied = Severity.REVOKED
        cancelBackgroundChecks()
        pendingRevocationEndpoint = null
        val clearingLive = session?.identity == identity
        // The deletion comes first, also for a sign-in to the same account: [bump] stops it, and [dispose] ends
        // the session it got from the server.
        val interruptedSignIn = _state.value.inProgress()
        // Step 1: seal durably BEFORE changing live state or deleting stores.
        val sealOutcome = SessionSeal.sealBeforeChange(
            intent = SealIntent.WIPE,
            persistPrimary = { app.recordWipeCommitted(last, accessEnded = true) },
            clearFallbackMarker = {
                last.sessionId.isBlank() || app.clearWipePersistPending(last.sessionId)
            },
            persistFallbackMarker = { app.markWipePersistPending(last, accessEnded = true) },
            // The key may already protect another saved session.
            destroySessionKey = { clearingLive && app.destroySessionKey() },
        )
        // Nothing on the device remembers this removal, so the deletion doesn't wait for a record.
        val unrecorded = sealOutcome is SealOutcome.SealedByKeyDestruction || sealOutcome is SealOutcome.Failed
        val keyDestroyed = sealOutcome is SealOutcome.SealedByKeyDestruction
        val markerLeftAtSeal = (sealOutcome as? SealOutcome.SealedPrimary)?.fallbackMarkerLeft == true
        bump(
            settle = if (clearingLive) null else PREVIOUS_SESSION_ENDED_REASON,
            clearSessionSnapshot = false,
        )
        val engineEnded = endEngine(locked("Your session ended. Sign in again.", last.origin))
        val vaultWiped = runCatching { vault.wipe() }.getOrDefault(false)
        refreshCached()
        if (sealOutcome is SealOutcome.SealedFallback || (sealOutcome is SealOutcome.Failed && clearingLive)) {
            // Without a committed wipe journal entry, keep the account sealed; never transition to Idle.
            if (unrecorded) app.keepUnrecordedWipe(last, accessEnded = true)
            app.publishStorageError(last, STORAGE_ERROR_REASON)
            if (clearingLive) {
                setState(storageErrorLocked(last.origin))
            }
            return
        }
        val sessionCleared = if (clearingLive) {
            // Without its key nobody can read the session file, so its ID can't be compared.
            if (last.sessionId.isNotBlank() && !keyDestroyed) {
                runCatching { app.clearSessionIfMatches(last.sessionId) }.getOrDefault(false)
            } else {
                runCatching { app.clearSessionChecked() }.getOrDefault(false)
            }
        } else {
            true
        }
        val storesWiped = if (sessionCleared) {
            runCatching { app.wipeLocalStoresVerified(last) }.getOrDefault(false)
        } else {
            false
        }
        val journalRemoved = if (engineEnded && vaultWiped && sessionCleared && storesWiped) {
            if (last.sessionId.isNotBlank()) {
                runCatching { app.removeWipeJournalEntry(last.sessionId) }.getOrDefault(false)
            } else {
                true
            }
        } else {
            false
        }
        val fallbackCleared = if (vaultWiped && sessionCleared && storesWiped && journalRemoved && last.sessionId.isNotBlank()) {
            val pauseCleared = runCatching { app.clearPausePersistPending(last.sessionId) }.getOrDefault(false)
            val signOutCleared = runCatching { app.clearSigningOutPersistPending(last.sessionId) }.getOrDefault(false)
            val wipeCleared = runCatching { app.clearWipePersistPending(last.sessionId) }.getOrDefault(false)
            pauseCleared && signOutCleared && wipeCleared
        } else {
            vaultWiped && sessionCleared && storesWiped && journalRemoved && !markerLeftAtSeal
        }
        val allGone = vaultWiped && sessionCleared && storesWiped && journalRemoved && fallbackCleared
        if (unrecorded && !allGone) app.keepUnrecordedWipe(last, accessEnded = true)
        if (allGone && !keyDestroyed) {
            if (clearingLive) {
                session = null
                ringSnapshot = null to epoch
                app.onEndedAccountErased()
                setState(
                    if (interruptedSignIn) locked(PREVIOUS_SESSION_ENDED_REASON, signInOrigin ?: last.origin) else KeyringUiState.Idle,
                )
            }
        } else {
            // Journal entry stays on disk and account stays sealed until verified cleanup succeeds.
            app.publishStorageError(last, STORAGE_ERROR_REASON)
            if (clearingLive) {
                setState(storageErrorLocked(last.origin))
            }
        }
    }

    private fun cancelBackgroundChecks() {
        confirmationJob?.cancel()
        confirmationJob = null
        confirmationId++
        confirmationAttempt = 0
        recheckJob?.cancel()
        recheckJob = null
        refreshJob?.cancel()
        refreshJob = null
        signOutRetryJob?.cancel()
        signOutRetryJob = null
        probing.clear()
    }

    private fun orgInactive(s: HostedSession?): Boolean = s?.pauseReason == AuthResponseClassifier.ORG_NOT_ACTIVE

    /**
     * Counted on the clock nobody can set, so it holds only until the phone restarts. After a
     * restart nothing counts as confirmed, whatever the wall clock says.
     */
    private fun PhoneTime?.within(limitMs: Long): Boolean {
        val now = clock()
        return this != null && boot == now.boot && now.elapsedMs - elapsedMs in 0 until limitMs
    }

    /** The session is good, but the server hasn't confirmed it since the phone started or for too long. */
    private fun unconfirmed(s: HostedSession): Boolean =
        applied == Severity.NONE && !published && !s.verified.within(CONFIRM_LIMIT_MS)

    private fun waitsForServer(): Boolean {
        val s = session ?: return false
        return if (applied == Severity.PAUSED) orgInactive(s) else unconfirmed(s)
    }

    private fun checkWhenDueNow() {
        val s = session ?: return
        if (applied != Severity.NONE) return
        if (!closeOverdue() && !s.verified.within(CONFIRM_EVERY_MS)) refresh()
    }

    /** Closes a session that is still open or unlocking after the limit. False if there was none. */
    private fun closeOverdue(): Boolean {
        val s = session ?: return false
        val unlocking = _state.value == KeyringUiState.Unlocking && unlockEpoch == epoch
        if (applied != Severity.NONE || !(published || unlocking) || s.verified.within(CONFIRM_LIMIT_MS)) return false
        bump(settle = null, dropSignIn = false)
        closeUnconfirmed(s)
        return true
    }

    private fun closeUnconfirmed(s: HostedSession) {
        val origin = KeyringOriginPolicy.normalizeOrigin(s.origin)
        setState(
            KeyringUiState.Locked(
                reason = UNCONFIRMED_REASON,
                origin = origin,
                host = KeyringOriginPolicy.hostOf(origin),
                allowRetry = false,
                errorCode = UNCONFIRMED_ERROR_CODE,
            ),
        )
        refresh()
        recheckWhileWaiting()
    }

    /** Asks again with growing waits, so access returns by itself once the server says so. */
    private fun recheckWhileWaiting() {
        if (!waitsForServer() || recheckJob?.isActive == true) return
        recheckJob = scope.launch(workDispatcher) {
            var attempt = 0
            while (true) {
                delay(jitteredDelay(recheckBackoffMs.getOrElse(attempt++) { recheckBackoffMs.last() }))
                post(Event.Recheck)
            }
        }
    }

    private fun handleVaultOnlyWipeFailure(s: HostedSession?, origin: String) {
        val marked = runCatching { app.markVaultWipePending() }.getOrDefault(false)
        if (!marked) {
            // Even if durable marker write failed, stay sealed in STORAGE_ERROR so Retry still runs.
        }
        if (s != null) {
            app.publishStorageError(s, STORAGE_ERROR_REASON)
            setState(storageErrorLocked(origin))
        } else {
            setState(if (origin.isNotBlank()) storageErrorLocked(origin) else locked(STORAGE_ERROR_REASON, ""))
        }
    }

    /**
     * Explicit sign-out: one-way transition into [Severity.SIGNING_OUT].
     *
     * There is NO way back to active or paused (not via `/api/auth/me`, refresh, restart, or race).
     * Ends ONLY when:
     * 1. Server logout is confirmed or the token is durably queued (or queue unsupported), AND
     * 2. The local session file AND local stores are durably verified gone and the wipe journal
     *    entry is durably removed.
     */
    private fun signOutNow() {
        val live = session
        // A sign-in still being verified has a server session too. Queued here, it also ends if the app is closed now.
        val unfinished = verifying?.takeIf { it.token != live?.token }
        if (live == null) {
            unfinished?.let(::logout)
            bump(settle = null) // whatever happens to the wipe, no answer from before may open anything
            completeLocalSignOutWipe(alreadyHandledServerLogout = true)
            return
        }
        val wasSigningOut = applied == Severity.SIGNING_OUT
        val signingOut = live.copy(
            sessionState = SavedSessionState.SIGNING_OUT,
            reauthRequired = true,
        )
        // Seal SIGNING_OUT durably BEFORE queueing server logout, tearing down, or wiping stores
        // so process death right after queueing can never reopen the old active session on restart.
        val sealOutcome = persistSigningOutOrMarkPending(signingOut)
        applied = Severity.SIGNING_OUT
        cancelBackgroundChecks()
        pendingRevocationEndpoint = null
        session = signingOut
        lastSession = signingOut
        if (!wasSigningOut) {
            bump(settle = null, clearSessionSnapshot = false)
        }
        if (sealOutcome is SealOutcome.Failed) {
            app.recordPendingSignOut(signingOut.sessionId)
            setState(signingOutLocked(signingOut.origin))
            app.publishStorageError(signingOut, STORAGE_ERROR_REASON)
            scheduleSignOutRetry()
            return
        }
        app.clearPendingSignOut(signingOut.sessionId)

        val alreadySettled = live.sessionId.isNotBlank() && signOutServerSettledForId == live.sessionId
        val enqueueResult = if (alreadySettled) {
            HostedAppPort.LogoutEnqueueResult.QUEUED
        } else {
            app.enqueueServerLogoutResult(live.origin, live.pin, live.token)
        }
        unfinished?.let(::logout)
        when (enqueueResult) {
            HostedAppPort.LogoutEnqueueResult.QUEUED -> {
                if (live.sessionId.isNotBlank()) signOutServerSettledForId = live.sessionId
                completeLocalSignOutWipe(alreadyHandledServerLogout = true)
            }
            HostedAppPort.LogoutEnqueueResult.UNSUPPORTED -> {
                completeLocalSignOutWipe(alreadyHandledServerLogout = false)
            }
            HostedAppPort.LogoutEnqueueResult.QUEUE_FULL -> {
                setState(signingOutLocked(signingOut.origin))
                signOutRetryJob = scope.launch(workDispatcher) {
                    val directOk = try {
                        server.logout(live.origin, live.token, live.pin)
                    } catch (x: Exception) {
                        if (x is CancellationException) throw x
                        false
                    }
                    post(Event.DirectSignOutAttempted(live.identity, directOk))
                }
            }
        }
    }

    private fun persistSigningOutOrMarkPending(signingOut: HostedSession): SealOutcome =
        SessionSeal.sealBeforeChange(
            intent = SealIntent.SIGNING_OUT,
            persistPrimary = { app.persistSessionChecked(signingOut) },
            clearFallbackMarker = {
                signingOut.sessionId.isBlank() || app.clearSigningOutPersistPending(signingOut.sessionId)
            },
            persistFallbackMarker = {
                signingOut.sessionId.isNotBlank() && app.markSigningOutPersistPending(signingOut.sessionId)
            },
            destroySessionKey = { app.destroySessionKey() },
        )

    private fun completeLocalSignOutWipe(alreadyHandledServerLogout: Boolean) {
        val live = session
        val accounts = listOfNotNull(live ?: lastSession, verifying).distinctBy { KeyringOriginPolicy.normalizeOrigin(it.origin) to it.profile.id }
        cancelBackgroundChecks()
        pendingRevocationEndpoint = null
        val engineEnded = endEngine(signingOutLocked(accounts.firstOrNull()?.origin.orEmpty()))
        // Step 1: seal every account durably via WipeJournal (with fallback marker & Keystore key destruction).
        var allJournalCommitted = true
        var keyDestroyed = false
        val unrecorded = mutableListOf<HostedSession>()
        for (acct in accounts) {
            val sealOutcome = SessionSeal.sealBeforeChange(
                intent = SealIntent.WIPE,
                persistPrimary = { app.recordWipeCommitted(acct) },
                clearFallbackMarker = {
                    acct.sessionId.isBlank() || app.clearWipePersistPending(acct.sessionId)
                },
                persistFallbackMarker = { app.markWipePersistPending(acct) },
                destroySessionKey = { app.destroySessionKey() },
            )
            if (sealOutcome !is SealOutcome.SealedPrimary) {
                allJournalCommitted = false
            }
            if (sealOutcome is SealOutcome.SealedByKeyDestruction) keyDestroyed = true
            if (sealOutcome !is SealOutcome.SealedPrimary && sealOutcome !is SealOutcome.SealedFallback) unrecorded += acct
        }
        fun stayUnfinished(sealed: HostedSession, forceStorageError: Boolean) {
            unrecorded.forEach { app.keepUnrecordedWipe(it) }
            staySigningOutSealed(sealed, forceStorageError)
        }
        // Without the key nothing on the device remembers this wipe, so the deletion doesn't wait for a record.
        if (!allJournalCommitted && !keyDestroyed && live != null) {
            stayUnfinished(live, forceStorageError = true)
            return
        }
        val cleared = if (live != null) {
            if (live.sessionId.isNotBlank() && !keyDestroyed) {
                runCatching { app.clearSessionIfMatches(live.sessionId) }.getOrDefault(false)
            } else {
                runCatching { app.clearSessionChecked() }.getOrDefault(false)
            }
        } else {
            true
        }
        if (!cleared && live != null) {
            stayUnfinished(live, forceStorageError = keyDestroyed)
            return
        }
        val vaultWiped = runCatching { vault.wipe() }.getOrDefault(false)
        refreshCached()
        val allStoresWiped = accounts.all { acct ->
            runCatching { app.wipeLocalStoresVerified(acct) }.getOrDefault(false)
        }
        val allJournalRemoved = if (engineEnded && vaultWiped && allStoresWiped) {
            accounts.all { acct ->
                acct.sessionId.isBlank() || runCatching { app.removeWipeJournalEntry(acct.sessionId) }.getOrDefault(false)
            }
        } else {
            false
        }
        val allFallbacksCleared = if (vaultWiped && allStoresWiped && allJournalRemoved) {
            val wipeCleared = accounts.all { acct ->
                acct.sessionId.isBlank() || runCatching { app.clearWipePersistPending(acct.sessionId) }.getOrDefault(false)
            }
            val liveMarkersCleared = if (live != null && live.sessionId.isNotBlank()) {
                runCatching { app.clearPausePersistPending(live.sessionId) }.getOrDefault(false) &&
                    runCatching { app.clearSigningOutPersistPending(live.sessionId) }.getOrDefault(false)
            } else {
                true
            }
            wipeCleared && liveMarkersCleared
        } else {
            false
        }
        if (!vaultWiped || !allStoresWiped || !allJournalRemoved || !allFallbacksCleared) {
            val target = live ?: accounts.firstOrNull()
            if (target != null) {
                stayUnfinished(target, forceStorageError = true)
            }
            return
        }
        if (live != null && live.sessionId.isNotBlank()) {
            if (signOutServerSettledForId == live.sessionId) signOutServerSettledForId = null
        }
        signOutRetryAttempt = 0
        bump(settle = null, clearSessionSnapshot = true)
        applied = Severity.REVOKED
        setState(KeyringUiState.Idle)
        if (live != null && !alreadyHandledServerLogout) {
            scope.launch(workDispatcher) {
                val ended = runCatching { server.logout(live.origin, live.token, live.pin) }.getOrDefault(false)
                if (!ended) {
                    // Queue is UNSUPPORTED in this host; no durable queue available.
                }
            }
        }
    }

    private fun staySigningOutSealed(live: HostedSession, forceStorageError: Boolean) {
        val signingOut = live.copy(
            sessionState = SavedSessionState.SIGNING_OUT,
            reauthRequired = true,
        )
        session = signingOut
        lastSession = signingOut
        applied = Severity.SIGNING_OUT
        val sealOutcome = persistSigningOutOrMarkPending(signingOut)
        if (forceStorageError || sealOutcome is SealOutcome.Failed) {
            app.publishStorageError(signingOut, STORAGE_ERROR_REASON)
        }
        if (sealOutcome is SealOutcome.Failed) app.recordPendingSignOut(signingOut.sessionId) else app.clearPendingSignOut(signingOut.sessionId)
        setState(if (forceStorageError) storageErrorLocked(signingOut.origin) else signingOutLocked(signingOut.origin))
        scheduleSignOutRetry()
    }

    private fun scheduleSignOutRetry() {
        signOutRetryJob?.cancel()
        val baseDelayMs = confirmationBackoffMs
            .getOrElse(signOutRetryAttempt) { confirmationBackoffMs.lastOrNull() ?: 30_000L }
        signOutRetryAttempt++
        signOutRetryJob = scope.launch(workDispatcher) {
            delay(jitteredDelay(baseDelayMs))
            post(Event.SignOutRetryTick)
        }
    }

    /** The server didn't answer the logout, so the queue asks again. */
    private fun queueAbandoned(e: Event.EnqueueAbandonedLogout) {
        if (app.enqueueServerLogoutResult(e.origin, e.pin, e.token) != HostedAppPort.LogoutEnqueueResult.QUEUED) {
            // The queue is full or can't be written: the session stays until it expires or is removed on the server.
        }
    }

    /** Queues durable server logout when supported by the app port, else fires best-effort logout. */
    private fun logout(s: HostedSession) {
        if (app.enqueueServerLogoutResult(s.origin, s.pin, s.token) == HostedAppPort.LogoutEnqueueResult.QUEUED) return
        scope.launch(workDispatcher) {
            val ended = runCatching { server.logout(s.origin, s.token, s.pin) }.getOrDefault(false)
            if (!ended) {
                // Best-effort cleanup of an abandoned token when durable queue is unavailable/full.
            }
        }
    }

    // -- Profile refresh & automatic resume --

    /** The timer and every tap on "Try again" share one request. */
    private fun refresh() {
        val s = session ?: return
        if (applied >= Severity.SIGNING_OUT) return
        val ep = epoch
        // An answer from another epoch, or older than a refusal, is dropped: that request is no use here.
        if (refreshJob?.isActive == true && refreshEpoch == ep && refreshRefusals == refusals) return
        refreshJob?.cancel()
        refreshEpoch = ep
        val gen = ++refreshGeneration
        val seen = refusals
        refreshRefusals = seen
        refreshJob = scope.launch(workDispatcher) {
            // Before the request: the phone may sleep before the answer is used.
            val asked = clock()
            val profile = try {
                server.profile(s.origin, s.token, s.pin)
            } catch (x: KeyringServerException) {
                val verified = x.verifiedRejection
                if (verified != null) {
                    post(Event.Rejected(s.identity, verified, ConfirmEndpoint.ME.path, refreshGeneration = gen, epoch = ep))
                }
                return@launch
            } catch (x: Exception) {
                if (x is CancellationException) throw x
                // Offline or transient outage: keep session and cached key intact.
                return@launch
            }
            post(Event.Profile(ep, s.identity, profile, gen, seen, asked))
        }.also(::trackCheck)
    }

    /** The end of a pause. Its marker goes only once the open session is saved, or the next start would pause again. */
    private fun persistResumed(resumed: HostedSession) = app.withPersistenceLock {
        app.forgetUnsavedPause(resumed.sessionId)
        if (!app.persistSessionChecked(resumed)) return@withPersistenceLock
        storedVerified = resumed.verified
        if (resumed.sessionId.isNotBlank()) {
            app.clearPausePersistPending(resumed.sessionId) // one that stays only asks the server first
        }
    }

    private fun profileFetched(e: Event.Profile) {
        val s = session ?: return
        if (e.epoch != epoch || s.identity != e.identity || applied >= Severity.SIGNING_OUT) return
        // Never resume or update for an unreadable or mismatched user profile.
        if (e.profile.id.isBlank() || e.profile.id != s.profile.id) return
        // Refused since it was sent: the refusal may be the newer answer.
        if (e.refusals != refusals) return
        if (e.refreshGeneration > lastConfirmedRefresh) {
            lastConfirmedRefresh = e.refreshGeneration
        }
        if (applied == Severity.PAUSED) {
            // Asked again once the sign-in is over.
            if (!mayResumeAfter(e.epoch)) return
            val pending = pendingRevocationEndpoint
            if (pending != null) {
                // One rule everywhere: with a pending revocation marker, a valid /api/auth/me
                // (started in the current epoch) never clears the marker or resumes directly; it
                // triggers the second confirmation probe. Only when that also confirms valid (not
                // revoked) does the session resume and drop the marker.
                val updatedProfile = s.copy(
                    profile = e.profile,
                    keyringState = e.profile.keyringState ?: s.keyringState,
                )
                session = updatedProfile
                lastSession = updatedProfile
                ringSnapshot = updatedProfile to epoch
                val confirmEndpoint = if (normalizePath(pending) == ConfirmEndpoint.SUITE_APPS.path) {
                    ConfirmEndpoint.ME
                } else {
                    ConfirmEndpoint.SUITE_APPS
                }
                confirmNow(updatedProfile, confirmEndpoint)
                return
            }
            cancelBackgroundChecks()
            applied = Severity.NONE
            pendingRevocationEndpoint = null
            val resumed = s.copy(
                profile = e.profile,
                keyringState = e.profile.keyringState ?: s.keyringState,
                reauthRequired = false,
                pendingRevocationEndpoint = null,
                sessionState = SavedSessionState.ACTIVE,
                pauseReason = null,
                verified = e.asked,
            )
            session = resumed
            lastSession = resumed
            ringSnapshot = resumed to epoch
            persistResumed(resumed)
            unlock(resumed)
            return
        }
        val waited = unconfirmed(s)
        val updated = s.copy(
            profile = e.profile,
            keyringState = e.profile.keyringState ?: s.keyringState,
            verified = e.asked,
        )
        session = updated
        lastSession = updated
        ringSnapshot = updated to epoch
        if (updated.copy(verified = s.verified) != s) {
            persist(updated)
        } else if (!storedVerified.within(CONFIRM_EVERY_MS)) {
            // Best effort: a lost confirmation only closes access sooner.
            runCatching { app.persistConfirmation(updated) }.onSuccess { storedVerified = updated.verified }
        }
        if (waited && !_state.value.inProgress()) {
            cancelBackgroundChecks()
            if ((_state.value as? KeyringUiState.Locked)?.errorCode == UNCONFIRMED_ERROR_CODE) unlock(updated)
        }
    }

    // -- Helpers --

    private fun persist(s: HostedSession) {
        app.persistSession(s)
        storedVerified = s.verified
    }

    /** A replaced account whose session and stores are gone, and where that is still recorded. */
    private class ReplacedAccount(val session: HostedSession, val journaled: Boolean, val fallbackMarked: Boolean)

    /**
     * Completes and verifies the journaled Tier 1 wipe of [previous] BEFORE opening a shared
     * storage namespace or persisting a replacement session. Returns `true` only when the removal of
     * the session, the stores and the cached key, and journal cleanup are all verified.
     */
    private fun wipePreviousAccountBeforeReplace(previous: HostedSession): Boolean {
        val replaced = removeReplacedAccount(previous) ?: return false
        val vaultWiped = runCatching { vault.wipe() }.getOrDefault(false)
        refreshCached()
        if (!vaultWiped) {
            // The journal entry remembers it; a session without an ID has none.
            if (previous.sessionId.isBlank()) runCatching { app.markVaultWipePending() }
            return false
        }
        if (!removeReplacementRecord(replaced)) return false
        forgetSession(replaced)
        return true
    }

    /**
     * Deletes [previous]'s session and stores. The cached key and the journal entry stay: the caller
     * deletes the key, then the entry ([removeReplacementRecord]). Null if something could not be deleted.
     * Once the removal is recorded it is final, also then: no answer from the server opens [previous] again,
     * and the next sign-in or start finishes the removal.
     */
    private fun removeReplacedAccount(previous: HostedSession): ReplacedAccount? {
        if (!endEngine(locked("Signing in to another account.", previous.origin))) return null
        val journaled = runCatching { app.recordWipeCommitted(previous) }.getOrDefault(false)
        val fallbackMarked = if (!journaled) {
            runCatching { app.markWipePersistPending(previous) }.getOrDefault(false)
        } else {
            false
        }
        val recorded = journaled || fallbackMarked
        // A write that failed may still have left a record, and the next start works that off too.
        if (recorded || runCatching { app.isWipeRecorded(previous) }.getOrDefault(true)) closeForGood(previous)
        if (!recorded) return null
        val sessionCleared = if (previous.sessionId.isNotBlank()) {
            runCatching { app.clearSessionIfMatches(previous.sessionId) }.getOrDefault(false)
        } else {
            runCatching { app.clearSessionChecked() }.getOrDefault(false)
        }
        if (!sessionCleared) return null
        val wiped = runCatching { app.wipeLocalStoresVerified(previous) }.getOrDefault(false)
        return if (wiped) ReplacedAccount(previous, journaled, fallbackMarked) else null
    }

    /** [lastSession] stays, so the next sign-in tries the removal again. A sign-out under way already is final. */
    private fun closeForGood(removed: HostedSession) {
        if (lastSession?.identity != removed.identity || applied >= Severity.SIGNING_OUT) return
        applied = Severity.REVOKED
        cancelBackgroundChecks()
        pendingRevocationEndpoint = null
    }

    private fun removeReplacementRecord(replaced: ReplacedAccount): Boolean {
        val id = replaced.session.sessionId
        if (id.isBlank()) return true
        val journalCleared = !replaced.journaled || runCatching { app.removeWipeJournalEntry(id) }.getOrDefault(false)
        val fallbackCleared = !replaced.fallbackMarked || runCatching { app.clearWipePersistPending(id) }.getOrDefault(false)
        return journalCleared && fallbackCleared
    }

    private fun forgetSession(replaced: ReplacedAccount) {
        val identity = replaced.session.identity
        if (session?.identity == identity) {
            session = null
            ringSnapshot = null to epoch
        }
        if (lastSession?.identity == identity) lastSession = null
    }

    /** A sign-in that ends unsaved leaves no key behind, neither its own nor that of the account it [replaced]. */
    private fun wipeVaultOfUnsavedSignIn(replaced: ReplacedAccount?): Boolean {
        val wiped = runCatching { vault.wipe() }.getOrDefault(false)
        refreshCached()
        // One that stays does no harm: there is nothing left for it to delete.
        if (wiped) replaced?.let(::removeReplacementRecord)
        return wiped
    }

    private enum class Commit {
        SAVED,

        /** A sign-out or another session came first. */
        REFUSED,

        /** The device could not write it. */
        NOT_SAVED,
    }

    /**
     * Changes nothing unless it returns [Commit.SAVED]. A pause [next] arrives with stays, with the revocation
     * still to be confirmed: only the server's answer ends it. A session new from the server has none.
     */
    private fun commitSession(next: HostedSession, canCommit: () -> Boolean, onSaved: () -> Unit): Commit {
        val severity = savedSeverity(next)
        val kept = next.copy(
            reauthRequired = severity != Severity.NONE,
            pendingRevocationEndpoint = next.pendingRevocationEndpoint?.takeIf { it.isNotBlank() },
            sessionState = if (severity == Severity.PAUSED) SavedSessionState.PAUSED else next.sessionState,
        )
        val saved = app.withPersistenceLock {
            if (!canCommit()) return@withPersistenceLock Commit.REFUSED
            try {
                persist(kept)
                app.forgetUnsavedPause(kept.sessionId) // the file has it now, if it goes on
                Commit.SAVED
            } catch (_: Exception) {
                Commit.NOT_SAVED
            }
        }
        if (saved != Commit.SAVED) return saved
        onSaved()
        cancelBackgroundChecks()
        pendingRevocationEndpoint = kept.pendingRevocationEndpoint
        lastConfirmedRefresh = 0L
        session = kept
        lastSession = kept
        ringSnapshot = kept to epoch
        applied = severity
        return Commit.SAVED
    }

    private fun goReady(restored: Int) {
        val s = session ?: return setState(KeyringUiState.Idle)
        if (!s.verified.within(CONFIRM_LIMIT_MS)) return closeUnconfirmed(s)
        try {
            app.prepare(s)
        } catch (x: Exception) {
            runCatching { app.unpublish() }
            setState(locked(x.message ?: "Could not open encrypted chat storage.", s.origin))
            return
        }
        // Again, right before publishing: the phone may have slept since the unlock began.
        if (!s.verified.within(CONFIRM_LIMIT_MS)) {
            runCatching { app.unpublish() }
            closeUnconfirmed(s)
            return
        }
        published = true
        _state.value = KeyringUiState.Ready(restored)
        try {
            app.publish()
        } catch (x: Exception) {
            // Ready without sync or background work is not Ready: close up and offer a retry.
            setState(locked(x.message ?: "Could not start encrypted chat.", s.origin))
        }
    }

    /** Every state change goes through here, so leaving Ready always unpublishes. */
    private fun setState(next: KeyringUiState) {
        val leaving = next !is KeyringUiState.Ready && published
        // State first: engine lookups check it, so the engine is unreachable before it closes.
        _state.value = next
        if (leaving) {
            published = false
            // A failed close must not stop the step that is leaving Ready; [endEngine] reports it.
            if (runCatching { app.unpublish() }.isFailure) engineCloseFailed = true
        }
    }

    /**
     * Ends every writer to the local stores before they are deleted: the verification's fence and
     * the published engine, whose close waits for a write that is running. [next] is the state left
     * for Ready. False if the engine could not be closed; then this wipe isn't finished and the
     * next attempt deletes everything again.
     */
    private fun endEngine(next: KeyringUiState): Boolean {
        closeFence()
        if (published) setState(next)
        return !engineCloseFailed.also { engineCloseFailed = false }
    }

    /**
     * Invalidates everything in flight: results from older epochs are dropped, except a revocation, and
     * [askAgainIfInterrupted] starts again what a pause or a sign-out still needs. A state that
     * was waiting on that work becomes a retryable Locked with [settle] as the reason, so the
     * user is never stuck. Callers that set the next state themselves pass null.
     */
    private fun bump(
        settle: String? = "This was interrupted. Try again.",
        clearSessionSnapshot: Boolean = false,
        dropSignIn: Boolean = true,
    ) {
        val bumpedIdentity = session?.identity ?: lastSession?.identity
        epoch++
        interrupted = true
        if (clearSessionSnapshot) {
            session = null
        }
        ringSnapshot = session to epoch
        closeFence()
        if (dropSignIn) clearFlow()
        // Spec §5.4: EVERY hosted epoch bump stops ringing synchronously BEFORE bump completes.
        // Only invoke when a hosted identity existed; passing null would mean "all identities"
        // in RingController.onEpochBump and tear down an unrelated ordinary/self-hosted session.
        if (bumpedIdentity != null) {
            runCatching { onEpochBump?.invoke(bumpedIdentity) }
        }
        val reason = settle ?: return
        if (!_state.value.inProgress()) return
        val origin = lastOrigin()?.let { KeyringOriginPolicy.normalizeOrigin(it) }
        setState(KeyringUiState.Locked(reason = reason, origin = origin, host = origin?.let { KeyringOriginPolicy.hostOf(it) }))
    }

    /** At most one verification fence is live, so every bump reaches it. */
    private fun newFence(): WriteFence {
        closeFence()
        return WriteFence().also { fence = it }
    }

    /** A completion closes only the fence its own verification used, never a newer one. */
    private fun closeOwnFence(own: WriteFence) {
        own.close()
        if (fence === own) fence = null
    }

    private fun closeFence() {
        fence?.close()
        fence = null
    }

    private fun clearFlow() {
        val state = pendingFlow?.state
        pendingFlow?.wipe()
        pendingFlow = null
        picker = null
        // Best effort: the seed in memory is wiped; a leftover on disk is unreadable and never loaded again.
        runCatching { vault.clearPendingFlow() }.onFailure { state?.let(abandonedStates::add) }
    }

    private fun activeFlow(): PendingNativeFlow? {
        val now = clock().wallMs
        pendingFlow?.let { mem ->
            if (now <= mem.expiresAtMs) return mem
            clearFlow()
            return null
        }
        val loaded = vault.loadPendingFlow(now) ?: return null
        if (loaded.state in abandonedStates) {
            loaded.wipe()
            return null
        }
        return loaded.also { pendingFlow = it }
    }

    private fun refreshCached() {
        _hasCachedSubkey.value = runCatching { vault.hasCachedSubkey() }.getOrDefault(false)
    }

    private fun fail(reason: String, origin: String?) {
        bump(settle = null)
        setState(KeyringUiState.Locked(reason = reason, origin = origin, host = origin?.let { KeyringOriginPolicy.hostOf(it) }))
    }

    private fun lastOrigin(): String? = session?.origin ?: signInOrigin

    private fun locked(
        reason: String,
        origin: String,
        allowRetry: Boolean = true,
        requiresDeviceAuth: Boolean = false,
    ) = KeyringUiState.Locked(
        reason = reason,
        origin = origin,
        host = KeyringOriginPolicy.hostOf(origin),
        allowRetry = allowRetry,
        requiresDeviceAuth = requiresDeviceAuth,
    )

    /**
     * Runs [block] off the actor and feeds its event back. [cleanup] runs on the actor if the
     * block throws or is cancelled, releasing anything it reserved there.
     */
    private fun work(ep: Long, cleanup: () -> Unit = {}, block: suspend () -> Event) {
        val job = scope.launch(workDispatcher) {
            val event = try {
                block()
            } catch (x: Exception) {
                if (x is CancellationException) throw x
                Event.Failed(ep, KeyringUiState.Locked(reason = x.message ?: "Unexpected keyring error."), cleanup)
            }
            post(event)
        }
        job.invokeOnCompletion { cause -> if (cause != null) post(Event.Dropped(ep, cleanup)) }
    }

    /** Zeroes or releases whatever a dropped event owns, and ends a new session it carries unless that was saved. */
    private fun dispose(e: Event) {
        when (e) {
            is Event.Started -> e.flow.wipe()
            is Event.Callback -> e.accepted.complete(false)
            is Event.Barrier -> e.passed.complete(Unit)
            is Event.Handoff -> {
                e.subkey.fill(0)
                logout(e.session)
            }
            is Event.SignInVerified -> {
                e.sealed?.record?.fill(0)
                vault.discard(e.ownerId)
                if (!e.saved) logout(e.session)
            }
            is Event.Adopt -> e.refuse(null)
            is Event.EnqueueAbandonedLogout -> queueAbandoned(e)
            is Event.Opened -> (e.result as? SubkeyOpenResult.Loaded)?.subkey?.fill(0)
            is Event.Failed -> e.cleanup()
            is Event.Dropped -> e.cleanup()
            else -> Unit
        }
    }

    private fun pausedLocked(s: HostedSession): KeyringUiState.Locked {
        val norm = KeyringOriginPolicy.normalizeOrigin(s.origin)
        val orgInactive = orgInactive(s)
        return KeyringUiState.Locked(
            reason = if (orgInactive) ORG_INACTIVE_REASON else PAUSED_REAUTH_REASON,
            origin = norm,
            host = KeyringOriginPolicy.hostOf(norm),
            // The server refuses a new sign-in too while the organization is inactive.
            allowRetry = !orgInactive,
            errorCode = if (orgInactive) AuthResponseClassifier.ORG_NOT_ACTIVE else REAUTH_REQUIRED_ERROR_CODE,
        )
    }

    private fun signingOutLocked(origin: String): KeyringUiState.Locked {
        val norm = KeyringOriginPolicy.normalizeOrigin(origin)
        return KeyringUiState.Locked(
            reason = SIGN_OUT_PENDING_REASON,
            origin = norm,
            host = KeyringOriginPolicy.hostOf(norm),
            allowRetry = true,
            errorCode = SIGNING_OUT_ERROR_CODE,
        )
    }

    private fun storageErrorLocked(origin: String): KeyringUiState.Locked {
        val norm = KeyringOriginPolicy.normalizeOrigin(origin)
        return KeyringUiState.Locked(
            reason = STORAGE_ERROR_REASON,
            origin = norm,
            host = KeyringOriginPolicy.hostOf(norm),
            allowRetry = true,
            errorCode = STORAGE_ERROR_CODE,
        )
    }

    private fun normalizePath(path: String): String {
        val trimmed = path.trim().substringBefore('?').trimEnd('/')
        return if (trimmed.isEmpty()) "/" else if (trimmed.startsWith("/")) trimmed else "/$trimmed"
    }

    /**
     * Whether a "revoked" from [path] confirms the one that is pending. Only the two endpoints of
     * [ConfirmEndpoint] can, each for any other path. An ordinary route only starts the check.
     */
    private fun confirmsRevocation(path: String): Boolean {
        val pending = pendingRevocationEndpoint?.let(::normalizePath) ?: return false
        return pending != path && ConfirmEndpoint.entries.any { it.path == path }
    }

    private fun confirmEndpointFor(triggerPath: String): ConfirmEndpoint =
        if (normalizePath(triggerPath) == ConfirmEndpoint.SUITE_APPS.path) {
            ConfirmEndpoint.ME
        } else {
            ConfirmEndpoint.SUITE_APPS
        }

    private fun otherEndpoint(endpoint: ConfirmEndpoint): ConfirmEndpoint =
        if (endpoint == ConfirmEndpoint.SUITE_APPS) ConfirmEndpoint.ME else ConfirmEndpoint.SUITE_APPS

    /**
     * The account on this phone has to sign out first: its messages and drafts would go with the sign-in.
     * Not one whose removal is final but unfinished: the sign-in finishes that first.
     */
    private fun isAnotherAccount(next: HostedSession): Boolean =
        applied != Severity.REVOKED && session?.let { !sameAccount(it, next) } == true

    private fun anotherAccountLocked(origin: String) =
        locked(ANOTHER_ACCOUNT_REASON, origin).copy(errorCode = ANOTHER_ACCOUNT_ERROR_CODE)

    private fun sameAccount(a: HostedSession, b: HostedSession): Boolean =
        KeyringOriginPolicy.normalizeOrigin(a.origin) == KeyringOriginPolicy.normalizeOrigin(b.origin) &&
            a.profile.id == b.profile.id &&
            a.account?.let { x -> b.account?.let { y -> x.issuer == y.issuer && x.orgId == y.orgId } } != false

    private fun sameStorageNamespace(a: HostedSession, b: HostedSession): Boolean =
        KeyringOriginPolicy.normalizeOrigin(a.origin) == KeyringOriginPolicy.normalizeOrigin(b.origin) &&
            a.profile.id == b.profile.id &&
            a.storageNamespace == b.storageNamespace

    private fun KeyringUiState.inProgress(): Boolean = this == KeyringUiState.Starting ||
        this == KeyringUiState.Exchanging ||
        this == KeyringUiState.Unlocking ||
        this is KeyringUiState.AwaitingBrowser ||
        this is KeyringUiState.BrowserPicker

    /** How a sign-in stands or why it ended. A pause that is only confirmed again never replaces that. */
    private fun KeyringUiState.showsSignInResult(): Boolean = when (this) {
        KeyringUiState.Idle, is KeyringUiState.Ready -> false
        is KeyringUiState.Locked -> errorCode != REAUTH_REQUIRED_ERROR_CODE && errorCode != STORAGE_ERROR_CODE &&
            errorCode != AuthResponseClassifier.ORG_NOT_ACTIVE
        else -> true
    }

    private class Picker(val url: String, val launcher: BrowserLauncher)

    private sealed class Event {
        data object Init : Event()
        class Begin(val request: SignInRequest, val origin: String, val advert: KeyringAdvert?, val refetch: Boolean) : Event()
        class Unsupported(val origin: String) : Event()
        class Started(val epoch: Long, val flow: PendingNativeFlow, val url: String, val request: SignInRequest) : Event()
        class Pick(val browser: AllowedBrowser, val launcher: BrowserLauncher) : Event()
        data object HostResumed : Event()
        class Callback(val rawUri: String, val accepted: CompletableDeferred<Boolean>) : Event()
        class Handoff(
            val epoch: Long,
            val session: HostedSession,
            val scope: KeyringSubkeyScope,
            val subkey: ByteArray,
            val fresh: Boolean,
            val afterRemoval: Boolean,
        ) : Event()
        class SignInVerified(
            val epoch: Long,
            val session: HostedSession,
            val outcome: VerifyOutcome,
            val ownerId: String,
            val sealed: SealedSubkey?,
            val sealError: Exception?,
            val fresh: Boolean,
            val fence: WriteFence,
        ) : Event() {
            /** The session is on the disk, so it is no longer this event's to end. */
            var saved = false
        }
        data object Unlock : Event()
        class Opened(val epoch: Long, val session: HostedSession, val result: SubkeyOpenResult) : Event()
        class UnlockVerified(val epoch: Long, val outcome: VerifyOutcome, val fence: WriteFence) : Event()
        class Failed(val epoch: Long, val locked: KeyringUiState, val cleanup: () -> Unit = {}) : Event()
        class Rejected(
            val identity: SessionIdentity,
            val rejection: VerifiedAuthRejection,
            val path: String,
            /** Both only from a profile request: which one, and the epoch it was sent in. */
            val refreshGeneration: Long? = null,
            val epoch: Long? = null,
        ) : Event()
        class Probed(
            val epoch: Long,
            val id: Long,
            val identity: SessionIdentity,
            val endpoint: ConfirmEndpoint,
            val result: SessionCheck,
        ) : Event()
        class Confirmed(
            val epoch: Long,
            val id: Long,
            val identity: SessionIdentity,
            val endpoint: ConfirmEndpoint,
            val result: SessionCheck,
            val refusals: Long,
        ) : Event()
        class ConfirmSameUserChecked(
            val epoch: Long,
            val id: Long,
            val identity: SessionIdentity,
            val retryEndpoint: ConfirmEndpoint,
            val result: ConfirmSameUserResult,
            val refusals: Long,
            val asked: PhoneTime,
        ) : Event()
        data object Refresh : Event()
        data object AccessCheck : Event()

        /** Completes [passed] once every event posted before it was handled. */
        class Barrier(val passed: CompletableDeferred<Unit>) : Event()
        data object Recheck : Event()
        data object CheckWhenDue : Event()
        data object CloseOverdue : Event()
        class Profile(
            val epoch: Long,
            val identity: SessionIdentity,
            val profile: KeyringProfile,
            val refreshGeneration: Long,
            val refusals: Long,
            val asked: PhoneTime,
        ) : Event()
        data object SignOut : Event()
        class DirectSignOutAttempted(val identity: SessionIdentity, val directOk: Boolean) : Event()
        class EnqueueAbandonedLogout(val origin: String, val pin: String?, val token: String) : Event()
        data object SignOutRetryTick : Event()
        class Adopt(
            val session: HostedSession,
            val canCommit: () -> Boolean = { true },
            private val onRefused: (reason: String?) -> Unit = {},
        ) : Event() {
            /** Saved, or its caller was told that it is not. */
            var settled = false

            fun refuse(reason: String?) {
                if (settled) return
                settled = true
                onRefused(reason)
            }
        }
        class Policy(val apply: () -> Unit) : Event()
        data object Reset : Event()
        class Dropped(val epoch: Long, val cleanup: () -> Unit) : Event()
    }

    private sealed class ConfirmSameUserResult {
        class SameUser(val profile: KeyringProfile) : ConfirmSameUserResult()
        data object RevokedOnMe : ConfirmSameUserResult()
        data object RefusedOnMe : ConfirmSameUserResult()
        data object MismatchOrAmbiguous : ConfirmSameUserResult()
    }

    companion object {
        const val LEGACY_KEY_ERROR_CODE = "legacy_key"
        /**
         * The server hands this account no key: an administrator or staff account, or one that may only
         * export its data. It doesn't say which.
         */
        const val USE_BROWSER = "This account can't be used in the app. Use it in a browser."
        const val HOSTED_STORAGE_NAMESPACE = "hosted"
        const val REAUTH_REQUIRED_ERROR_CODE = "reauth_required"
        const val SIGNING_OUT_ERROR_CODE = "signing_out"
        const val STORAGE_ERROR_CODE = "storage_error"
        const val ANOTHER_ACCOUNT_ERROR_CODE = "another_account"
        const val ANOTHER_ACCOUNT_REASON =
            "Another account is signed in on this phone. Sign out of it first, then sign in again."
        const val PAUSED_REAUTH_REASON = "Syncing is paused. Sign in again to continue."
        const val ORG_INACTIVE_REASON = "Your organization's access is suspended. Your messages stay on this device."
        const val UNCONFIRMED_ERROR_CODE = "unconfirmed"
        const val UNCONFIRMED_REASON =
            "The server has to confirm this device after a restart, and at least once every 24 hours. Your messages stay on this device."

        /** How long access lasts without the server's confirmation. */
        const val CONFIRM_LIMIT_MS = 24 * 60 * 60 * 1000L

        /** How often it is renewed while the app is in use. */
        const val CONFIRM_EVERY_MS = 15 * 60 * 1000L

        /** The longest a screen waits for a due answer before it shows what is still open. */
        const val SCREEN_WAIT_MS = 3_000L

        /** An open screen closes at most this long after the limit. */
        const val CLOCK_READ_EVERY_MS = 30_000L

        /** Until the next look at a session that is just being closed. */
        private const val CLOSING_WAIT_MS = 250L
        const val PREVIOUS_SESSION_ENDED_REASON = "Your previous session ended. Sign in again."
        const val SIGN_OUT_PENDING_REASON = "Could not finish signing out with the server yet. Please try again when connected."
        const val SESSION_NOT_SAVED_REASON = "Could not save the new sign-in on this device. Free up some space, then sign in again."
        const val STORAGE_ERROR_REASON = "Could not verify local session or data cleanup. Unlock your device and tap Retry."
        const val UNSUPPORTED_SERVER = "This build can't use keyring sign-in with this server."
        const val LEGACY_KEY_LOCKED_REASON =
            "This account uses a legacy encryption identity that cannot be unlocked with the suite keyring."
        val DEFAULT_CONFIRMATION_BACKOFF_MS: List<Long> = listOf(1_000L, 2_000L, 4_000L, 8_000L, 16_000L, 30_000L)
    }
}

/** Monotonic lifecycle tiers, weakest first. Order matters: comparisons use it. */
enum class Severity { NONE, PAUSED, SIGNING_OUT, REVOKED }

/** How far a saved session was closed when it was written. */
private fun savedSeverity(session: HostedSession?): Severity = when {
    session == null -> Severity.NONE
    session.sessionState == SavedSessionState.SIGNING_OUT -> Severity.SIGNING_OUT
    session.sessionState == SavedSessionState.PAUSED ||
        session.reauthRequired ||
        !session.pendingRevocationEndpoint.isNullOrBlank() -> Severity.PAUSED
    else -> Severity.NONE
}

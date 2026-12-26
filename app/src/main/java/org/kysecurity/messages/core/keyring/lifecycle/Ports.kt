package org.kysecurity.messages.core.keyring.lifecycle

import org.kysecurity.messages.core.keyring.ClassifiedAuthResponse
import org.kysecurity.messages.core.keyring.KeyringBinding
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.KeyringProtocol
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.core.keyring.PendingNativeFlow
import org.kysecurity.messages.core.keyring.SavedSessionState
import org.kysecurity.messages.core.keyring.VerifiedAuthRejection

/** What a server's public settings say about keyring sign-in. */
data class KeyringAdvert(
    val hostedMode: Boolean,
    val issuer: String,
    val clientId: String,
)

data class KeyringProfile(
    val id: String,
    val username: String,
    val displayName: String,
    val role: String,
    val orgId: String,
    val keyringState: String? = null,
)

/** The account a cached subkey belongs to. */
data class KeyringAccount(
    val issuer: String,
    val orgId: String,
    val subject: String,
    val clientId: String,
)

data class SessionIdentity(val origin: String, val token: String)

/** The phone's clocks, read together. */
data class PhoneTime(
    /** The wall clock, which the person can set. */
    val wallMs: Long,
    /** Since the phone started, asleep or not; nobody can set it. */
    val elapsedMs: Long,
    /** Which start of the phone [elapsedMs] counts from. */
    val boot: Int,
)

/** A hosted keyring session. Only [KeyringLifecycle] creates, persists or clears one. */
data class HostedSession(
    val origin: String,
    val pin: String?,
    val token: String,
    val profile: KeyringProfile,
    val deviceName: String,
    val paired: Boolean = false,
    val unverifiedBuild: Boolean = false,
    val account: KeyringAccount? = null,
    val keyringState: String = "",
    /** Persisted when sync paused on an unconfirmed auth failure; blocks auto-unlock until resumed or re-authed. */
    val reauthRequired: Boolean = false,
    /** Persisted path of the first endpoint that returned an explicit revocation code while awaiting second-endpoint confirmation. */
    val pendingRevocationEndpoint: String? = null,
    /** Persisted UUID identifying this exact sign-in session across restarts and in the wipe journal. */
    val sessionId: String = "",
    /** Local store namespace (`""` for legacy installs; `"hosted"` for newly signed-in hosted accounts). */
    val storageNamespace: String = "",
    /** Single persisted lifecycle state (`active`, `paused`, `signing_out`). */
    val sessionState: SavedSessionState = if (reauthRequired || !pendingRevocationEndpoint.isNullOrBlank()) {
        SavedSessionState.PAUSED
    } else {
        SavedSessionState.ACTIVE
    },
    /** Optional machine-readable reason when [sessionState] is [SavedSessionState.PAUSED]. */
    val pauseReason: String? = null,
    /** When the server last accepted this session; null if never or not known, which keeps it closed. */
    val verified: PhoneTime? = null,
) {
    val identity: SessionIdentity get() = SessionIdentity(KeyringOriginPolicy.normalizeOrigin(origin), token)
}

/** Distinct server endpoints used to confirm revocation across two independent routes. */
enum class ConfirmEndpoint(val path: String) {
    SUITE_APPS("/api/v1/suite/apps"),
    ME("/api/auth/me"),
}

data class NativeStart(val authorizeUrl: String, val state: String)

data class NativeExchange(
    val token: String,
    val userId: String,
    val orgId: String,
    val handoffExpected: Boolean,
)

enum class SessionCheck { VALID, REVOKED, EXPIRED, UNAUTHENTICATED, ORG_NOT_ACTIVE, TRANSIENT_ERROR }

class KeyringServerException(
    val statusCode: Int,
    message: String,
    val errorCode: String? = null,
    val classification: ClassifiedAuthResponse = ClassifiedAuthResponse.Outage,
    val verifiedRejection: VerifiedAuthRejection? = null,
) : Exception(message)

/** The app server's keyring routes. Calls run off the lifecycle; failures throw. */
interface KeyringServer {
    /** `null` when the server publishes no settings the policy can use. */
    suspend fun advert(origin: String, pin: String?): KeyringAdvert?
    suspend fun start(origin: String, keyringPk: String, codeChallenge: String, fresh: Boolean, pin: String?): NativeStart
    suspend fun exchange(origin: String, code: String, state: String, codeVerifier: String, keyringPk: String, pin: String?): NativeExchange
    suspend fun profile(origin: String, token: String, pin: String?): KeyringProfile

    /** `null` when the binding expired or was already claimed. */
    suspend fun claimBinding(origin: String, token: String, pin: String?): KeyringBinding?

    /** Diagnostic/confirmation call. Must not report its own 401/403 back to [KeyringLifecycle.onRejection]. */
    suspend fun checkSession(
        origin: String,
        token: String,
        pin: String?,
        endpoint: ConfirmEndpoint = ConfirmEndpoint.SUITE_APPS,
    ): SessionCheck

    /**
     * Terminates the server session (`POST /api/auth/logout`). Must not report its own 401/403
     * back to [KeyringLifecycle.onRejection]. Returns `true` iff the server confirmed termination
     * or returned an explicit terminal auth code (`false` on 5xx, timeout, or ambiguous answer).
     */
    suspend fun logout(origin: String, token: String, pin: String?): Boolean
}

sealed class VerifyOutcome {
    data class Verified(val restoredSessions: Int) : VerifyOutcome()

    /** Spec D2: the server holds a pre-keyring identity. Never overwrite it. */
    data object LegacyKey : VerifyOutcome()

    /** The key server wants a fresh sign-in before the first identity write. */
    data object StepUp : VerifyOutcome()

    data class Failed(val message: String?) : VerifyOutcome()
}

/**
 * The app-specific half. [KeyringLifecycle] calls everything here from its own thread, except
 * [verify], which runs off it and may write only through [WriteFence.write].
 */
interface HostedAppPort {
    fun persistSession(session: HostedSession)

    /** Saves [session], which differs from the saved one only in [HostedSession.verified]. */
    fun persistConfirmation(session: HostedSession) = persistSession(session)
    fun persistSessionChecked(session: HostedSession): Boolean = runCatching {
        persistSession(session)
        true
    }.getOrDefault(false)
    /** Runs [block] under the lock that every session write and every sign-out takes. */
    fun <T> withPersistenceLock(block: () -> T): T = block()

    /** Remembers for the life of the process a sign-out of which nothing could be written. */
    fun recordPendingSignOut(sessionId: String) = Unit

    /** That sign-out is on disk now, or done. */
    fun clearPendingSignOut(sessionId: String) = Unit

    /** Remembers for the life of the process a pause that is not in the session file yet, and keeps trying to save it. */
    fun keepUnsavedPause(session: HostedSession) = Unit

    /** That pause is saved, or the server ended it. */
    fun forgetUnsavedPause(sessionId: String) = Unit

    fun isPauseUnsaved(sessionId: String): Boolean = false
    fun clearSession()
    fun clearSessionChecked(): Boolean = runCatching {
        clearSession()
        true
    }.getOrDefault(false)
    fun clearSessionIfMatches(sessionId: String): Boolean {
        return clearSessionChecked()
    }

    /** Fallback marker when full storage prevents persisting `paused` to `SessionStore`. */
    fun markPausePersistPending(sessionId: String): Boolean = false

    fun clearPausePersistPending(sessionId: String): Boolean = true

    /** Fallback marker when full storage prevents persisting `signing_out` to `SessionStore`. */
    fun markSigningOutPersistPending(sessionId: String): Boolean = false

    fun clearSigningOutPersistPending(sessionId: String): Boolean = true

    /** Fallback marker when committing a wipe to `WipeJournal` fails on disk. */
    fun markWipePersistPending(session: HostedSession, accessEnded: Boolean = false): Boolean = false

    fun clearWipePersistPending(sessionId: String): Boolean = true

    /** Remembers for the life of the process a confirmed removal that is neither recorded nor finished. */
    fun keepUnrecordedWipe(session: HostedSession, accessEnded: Boolean = false) = Unit

    /** Disk-free last-resort seal: deletes `SessionStore`'s Keystore key so restart cannot reopen the old session. */
    fun destroySessionKey(): Boolean = false

    /** Publishes `AccessState.STORAGE_ERROR` when a protective seal or wipe verification fails. */
    fun publishStorageError(session: HostedSession, reason: String) {}

    /** Marks that a vault-only wipe failed so Retry and startup re-attempt `SubkeyVault.wipe()`. */
    fun markVaultWipePending(): Boolean = true

    /** Removes a `COMMITTED` wipe journal entry ONLY after both session deletion and store wipe are verified. */
    fun removeWipeJournalEntry(sessionId: String): Boolean = true

    /**
     * Why no new session may be saved now, or null: any session's sign-out has begun and is not finished,
     * or the saved session could not be opened.
     */
    fun newSessionRefusal(): String? = null

    /**
     * Resolves and verifies any pending wipe entries for [session]'s account namespace before
     * opening stores or committing a new hosted sign-in. Returns `false` if cleanup could not be
     * verified, keeping sign-in locked with a retry.
     */
    fun ensureNamespaceCleanBeforeSignIn(session: HostedSession): Boolean = true

    /**
     * Verifies, restores or provisions the app's E2EE identity from [subkey] in an isolated
     * context. Every local write goes through [fence]; the context is closed and its key
     * material zeroed when this returns or when [fence] closes, whichever comes first. [again]: the user
     * started this sign-in after [isTakenOffDeviceList] was true, so it verifies this device again.
     */
    suspend fun verify(
        session: HostedSession,
        scope: KeyringSubkeyScope,
        subkey: ByteArray,
        fence: WriteFence,
        again: Boolean,
    ): VerifyOutcome

    /** Whether this device was taken off [session]'s user's list of devices and waits to be verified again. */
    fun isTakenOffDeviceList(session: HostedSession): Boolean = false

    /**
     * Opens the app's stores and builds its engine, invisible to the app until the lifecycle's
     * state is Ready: every engine lookup checks that state. Throws on failure.
     */
    fun prepare(session: HostedSession)

    /** Starts sync and background work. Called only after the state is Ready. */
    fun publish()

    /** Closes the engine and stops all sync and background work; no write survives the return. */
    fun unpublish()

    /**
     * Records a durable `COMMITTED` wipe journal entry BEFORE clearing the session file.
     * [accessEnded]: two endpoints said this phone no longer has access; nobody signed out here.
     */
    fun recordWipeCommitted(session: HostedSession, accessEnded: Boolean = false): Boolean = true

    /** Everything of the account whose access ended is verified gone, and no account is open. */
    fun onEndedAccountErased() {}

    /** True if the next start would delete [session]'s data, also when recording that reported a failure. */
    fun isWipeRecorded(session: HostedSession): Boolean = false

    /** Tier 1: deletes the decrypted local stores of [session]'s account. Called after [unpublish]. */
    fun wipeLocalStores(session: HostedSession)

    /** Verifies local stores and Keystore aliases are absent after deletion; returns `false` if any remain. */
    fun wipeLocalStoresVerified(session: HostedSession): Boolean = runCatching {
        wipeLocalStores(session)
        true
    }.getOrDefault(false)

    /** Result of attempting to durably queue a server logout before clearing local state. */
    enum class LogoutEnqueueResult {
        QUEUED,
        QUEUE_FULL,
        UNSUPPORTED,
    }

    /**
     * Queues a sealed server-logout retry. Return `true` if the app took ownership of retrying the
     * server logout; return `false` to fall back to [KeyringServer.logout].
     */
    fun enqueueServerLogout(origin: String, pin: String?, token: String): Boolean = false

    /**
     * Tri-state logout enqueue: distinguishes durable [LogoutEnqueueResult.QUEUED] from a full
     * queue ([LogoutEnqueueResult.QUEUE_FULL], where sign-out must stay pending) and apps/fakes
     * without a queue ([LogoutEnqueueResult.UNSUPPORTED]).
     */
    fun enqueueServerLogoutResult(origin: String, pin: String?, token: String): LogoutEnqueueResult =
        if (enqueueServerLogout(origin, pin, token)) LogoutEnqueueResult.QUEUED else LogoutEnqueueResult.UNSUPPORTED
}

sealed class SubkeyLoadStart {
    data object Missing : SubkeyLoadStart()
    data object ScopeMismatch : SubkeyLoadStart()
    data object Invalidated : SubkeyLoadStart()

    /** The device is locked or the Keystore wants fresh authentication; the cache is intact. */
    data object AuthenticationRequired : SubkeyLoadStart()
    class Ready(val request: SubkeyOpenRequest) : SubkeyLoadStart()
}

sealed class SubkeyOpenResult {
    class Loaded(val scope: KeyringSubkeyScope, val subkey: ByteArray) : SubkeyOpenResult()
    data object AuthenticationRequired : SubkeyOpenResult()
    data object Invalidated : SubkeyOpenResult()
}

/** Decrypts a cached subkey; may show the device-lock prompt. Touches no files. */
fun interface SubkeyOpenRequest {
    suspend fun open(): SubkeyOpenResult
}

/** One save's own Keystore key. Sealing may show the device-lock prompt and touches no files. */
interface SubkeySealRequest {
    val ownerId: String

    /** Throws [org.kysecurity.messages.core.keyring.KeyringUserAuthRequiredException] if the prompt was declined. */
    suspend fun seal(subkey: ByteArray): SealedSubkey
}

class SealedSubkey(val ownerId: String, val scope: KeyringSubkeyScope, val record: ByteArray)

/**
 * Keystore-backed subkey cache. Only [KeyringLifecycle] calls it, always from its own thread;
 * the two request types do their slow part (the prompt) elsewhere without touching storage.
 */
interface SubkeyVault {
    /** Startup crash recovery: keeps the active save, deletes every other artifact. */
    fun reconcile()
    fun hasCachedSubkey(): Boolean

    /** Returns the scope metadata of the currently cached subkey, or `null` if none is cached. */
    fun activeScope(): KeyringSubkeyScope? = null
    fun beginLoad(account: KeyringAccount): SubkeyLoadStart
    fun beginSeal(scope: KeyringSubkeyScope): SubkeySealRequest

    /** Writes the save's own artifacts, then atomically points the cache at them. */
    fun commit(sealed: SealedSubkey)

    /** Deletes one uncommitted save's own artifacts; never the active cache. */
    fun discard(ownerId: String)

    /** Deletes every cached subkey file and Keystore alias and returns `true` only when verified gone. */
    fun wipe(): Boolean

    fun savePendingFlow(flow: PendingNativeFlow)
    fun loadPendingFlow(nowMs: Long): PendingNativeFlow?
    fun clearPendingFlow()
}

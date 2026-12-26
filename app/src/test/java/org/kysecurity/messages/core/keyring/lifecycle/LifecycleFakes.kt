package org.kysecurity.messages.core.keyring.lifecycle

import kotlinx.coroutines.CompletableDeferred
import org.kysecurity.messages.core.crypto.XWing
import org.kysecurity.messages.core.keyring.BrowserAllowList
import org.kysecurity.messages.core.keyring.CanonicalTranscript
import org.kysecurity.messages.core.keyring.KeyringBinding
import org.kysecurity.messages.core.keyring.KeyringProtocol
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.PendingNativeFlow
import java.net.URLEncoder

/** Shared fixtures for the lifecycle tests: an in-memory server, vault and app port with gates. */
internal object Fx {
    const val ORIGIN = "https://chat.example.test"
    const val ISSUER = "https://id.example.test"
    const val ORG = "kyid-org-9"
    const val SUB = "kyid-sub-42"
    const val CLIENT = "kymessages"
    const val KEYRING_VERSION = "26142ca4-a93c-4dc3-b314-dad35b7fb82f"
    const val NONCE = "nonce-test-123"
    val subkey = ByteArray(32) { (0x20 + it).toByte() }
    val chrome = BrowserAllowList.findByPackage("com.android.chrome")!!
    val advert = KeyringAdvert(hostedMode = true, issuer = ISSUER, clientId = CLIENT)
    val account = KeyringAccount(ISSUER, ORG, SUB, CLIENT)
    val scope = KeyringSubkeyScope(ISSUER, ORG, SUB, CLIENT, KEYRING_VERSION, 1)
    val profile = KeyringProfile("chat-u1", "alice", "Alice", "user", "chat-org1", "ready")

    fun session(token: String, userId: String = "chat-u1") = HostedSession(
        origin = ORIGIN,
        pin = null,
        token = token,
        profile = profile.copy(id = userId),
        deviceName = "Android",
        account = account,
        keyringState = "ready",
        verified = at(START_MS),
    )

    const val START_MS = 1_700_000_000_000L

    /** The phone's clocks at [wallMs] when nobody has set or restarted it. */
    fun at(wallMs: Long) = PhoneTime(wallMs, wallMs - START_MS + 3_600_000L, boot = 7)
}

internal open class FakeServer : KeyringServer {
    var startCount = 0
    var lastFresh = false
    var lastKeyringPk = ""
    var lastState = ""
    var tokenCount = 0
    var exchangeError: KeyringServerException? = null
    var handoffExpected = true
    var bindingHandoffExpected = true
    var bindingOrg = Fx.ORG
    var advertOverride: KeyringAdvert? = Fx.advert
    var advertCalls = 0
    var check = SessionCheck.UNAUTHENTICATED
    var checkHandler: (suspend (ConfirmEndpoint) -> SessionCheck)? = null
    var checkGate: CompletableDeferred<Unit>? = null
    var checkCalls = 0
    val checkedEndpoints = mutableListOf<ConfirmEndpoint>()
    var profileGate: CompletableDeferred<Unit>? = null
    var profileError: Exception? = null
    var profileResult = Fx.profile
    var profileCalls = 0
    val logouts = mutableListOf<String>()

    override suspend fun advert(origin: String, pin: String?): KeyringAdvert? {
        advertCalls++
        return advertOverride
    }

    override suspend fun start(origin: String, keyringPk: String, codeChallenge: String, fresh: Boolean, pin: String?): NativeStart {
        startCount++
        lastFresh = fresh
        lastKeyringPk = keyringPk
        lastState = "state-native-$startCount"
        val redirect = "$origin/auth/android/callback"
        val url = "${Fx.ISSUER}/oauth/authorize?response_type=code&client_id=${Fx.CLIENT}" +
            "&keyring_pk=$keyringPk&code_challenge=$codeChallenge&code_challenge_method=S256" +
            "&redirect_uri=${URLEncoder.encode(redirect, "UTF-8")}&state=$lastState"
        return NativeStart(url, lastState)
    }

    override suspend fun exchange(
        origin: String,
        code: String,
        state: String,
        codeVerifier: String,
        keyringPk: String,
        pin: String?,
    ): NativeExchange {
        exchangeError?.let { throw it }
        tokenCount++
        return NativeExchange("tok-new-$tokenCount", "chat-u1", "chat-org1", handoffExpected)
    }

    override suspend fun profile(origin: String, token: String, pin: String?): KeyringProfile {
        profileCalls++
        profileGate?.await()
        profileError?.let { throw it }
        return profileResult
    }

    override suspend fun claimBinding(origin: String, token: String, pin: String?): KeyringBinding =
        binding().copy(handoffExpected = bindingHandoffExpected, orgId = bindingOrg)

    override suspend fun checkSession(
        origin: String,
        token: String,
        pin: String?,
        endpoint: ConfirmEndpoint,
    ): SessionCheck {
        checkCalls++
        checkedEndpoints += endpoint
        checkGate?.await()
        return checkHandler?.invoke(endpoint) ?: check
    }

    var logoutResult: Boolean = true
    var logoutGate: CompletableDeferred<Unit>? = null

    override suspend fun logout(origin: String, token: String, pin: String?): Boolean {
        logouts += token
        logoutGate?.await()
        return logoutResult
    }

    fun binding() = KeyringBinding(
        handoffExpected = true,
        issuer = Fx.ISSUER,
        orgId = Fx.ORG,
        userId = Fx.SUB,
        clientId = Fx.CLIENT,
        redirectUri = "${Fx.ORIGIN}/auth/android/callback",
        code = "auth-code-77",
        nonce = Fx.NONCE,
        keyringPk = lastKeyringPk,
    )

    /** The callback KyIdentity would send for the latest start: the subkey sealed to its X-Wing key. */
    fun callback(subkey: ByteArray = Fx.subkey): String {
        val (info, aad) = CanonicalTranscript.handoffTranscript(binding(), 1, Fx.KEYRING_VERSION)
        val pk = XWing.parsePublicKey(KeyringProtocol.decodeStrictBase64UrlNoPad(lastKeyringPk)!!)
        val kh = KeyringProtocol.encodeBase64UrlNoPad(XWing.seal(pk, info, aad, subkey))
        return "${Fx.ORIGIN}/auth/android/callback?code=auth-code-77&state=$lastState" +
            "#kh=$kh&kh_pk=xwing:1&kh_kv=1&kh_rv=${Fx.KEYRING_VERSION}"
    }
}

internal class FakeVault : SubkeyVault {
    var active: SealedSubkey? = null
    private val plain = HashMap<String, ByteArray>()
    private var owners = 0
    val commits = mutableListOf<String>()
    val discarded = mutableListOf<String>()
    var wipes = 0
    var wipeFails: Boolean = false
    var commitError: Exception? = null
    var sealGates = ArrayDeque<CompletableDeferred<Unit>>()
    var sealError: Exception? = null
    var openGate: CompletableDeferred<Unit>? = null
    var openResult: SubkeyOpenResult? = null
    var loadStart: SubkeyLoadStart? = null
    var pending: PendingNativeFlow? = null
    var reconciled = 0
    var clearPendingError: Exception? = null

    fun seed(scope: KeyringSubkeyScope = Fx.scope, subkey: ByteArray = Fx.subkey) {
        val owner = "seed-${++owners}"
        plain[owner] = subkey.copyOf()
        active = SealedSubkey(owner, scope, byteArrayOf(1))
    }

    fun activeSubkey(): ByteArray? = active?.let { plain[it.ownerId] }

    override fun reconcile() {
        reconciled++
    }

    override fun hasCachedSubkey() = active != null

    override fun beginLoad(account: KeyringAccount): SubkeyLoadStart {
        loadStart?.let { return it }
        val a = active ?: return SubkeyLoadStart.Missing
        if (!a.scope.matchesAccount(account.issuer, account.orgId, account.subject, account.clientId)) {
            return SubkeyLoadStart.ScopeMismatch
        }
        val bytes = plain.getValue(a.ownerId).copyOf()
        return SubkeyLoadStart.Ready {
            openGate?.await()
            openResult ?: SubkeyOpenResult.Loaded(a.scope, bytes)
        }
    }

    override fun beginSeal(scope: KeyringSubkeyScope): SubkeySealRequest {
        val owner = "save-${++owners}"
        val gate = sealGates.removeFirstOrNull()
        return object : SubkeySealRequest {
            override val ownerId = owner

            override suspend fun seal(subkey: ByteArray): SealedSubkey {
                gate?.await()
                sealError?.let { throw it }
                plain[owner] = subkey.copyOf()
                return SealedSubkey(owner, scope, byteArrayOf(1))
            }
        }
    }

    override fun commit(sealed: SealedSubkey) {
        commitError?.let { throw it }
        active?.let { if (it.ownerId != sealed.ownerId) plain.remove(it.ownerId) }
        active = sealed
        commits += sealed.ownerId
    }

    override fun discard(ownerId: String) {
        if (ownerId == active?.ownerId) return
        discarded += ownerId
        plain.remove(ownerId)
    }

    override fun wipe(): Boolean {
        wipes++
        if (wipeFails) return false
        active = null
        plain.clear()
        return true
    }

    override fun savePendingFlow(flow: PendingNativeFlow) {
        pending = flow.copy(seed = flow.seed.copyOf())
    }

    /** Every flow handed out, so a test can check its seed was wiped. */
    val loadedFlows = mutableListOf<PendingNativeFlow>()

    override fun loadPendingFlow(nowMs: Long): PendingNativeFlow? =
        pending?.takeIf { nowMs <= it.expiresAtMs }?.let { it.copy(seed = it.seed.copyOf()) }?.also { loadedFlows += it }

    override fun clearPendingFlow() {
        clearPendingError?.let { throw it }
        pending = null
    }
}

/**
 * The app half. [store] stands for the local E2EE store: verification writes to it only
 * through the fence, the way the real verification context does.
 */
internal open class FakeApp : HostedAppPort {
    var persisted: HostedSession? = null
    var persistCount = 0
    var persistError: Exception? = null
    var clears = 0
    val store = mutableListOf<String>()
    val wipedStores = mutableListOf<String>()
    var published: HostedSession? = null
    var publishCount = 0
    var backgroundRunning = false
    var publishError: Exception? = null
    /** Reads the lifecycle's state at each port call, to check the ordering around Ready. */
    var stateProbe: () -> KeyringUiState? = { null }
    val prepareStates = mutableListOf<KeyringUiState?>()
    val publishStates = mutableListOf<KeyringUiState?>()
    var unpublishCount = 0
    var verifyCalls = 0

    /** What each verification was told: whether the user started its sign-in after the phone was taken off. */
    val verifiedAgain = mutableListOf<Boolean>()
    var takenOff = false
    var verifyGate: CompletableDeferred<Unit>? = null
    /** Per-call gates, used before [verifyGate]. */
    val verifyGates = ArrayDeque<CompletableDeferred<Unit>>()
    val fences = mutableListOf<WriteFence>()
    var outcome: VerifyOutcome = VerifyOutcome.Verified(2)
    var lastFence: WriteFence? = null
    var verifiedSubkeys = mutableListOf<ByteArray>()
    var fencedWritesRefused = 0
    val enqueuedLogouts = mutableListOf<String>()
    var ensureNamespaceClean: (HostedSession) -> Boolean = { true }
    var ensureNamespaceCleanCalls = 0

    /** For each wipe recorded: whether the server ended the access. */
    val wipesForEndedAccess = mutableListOf<Boolean>()
    var erasedNotices = 0
    override fun recordWipeCommitted(session: HostedSession, accessEnded: Boolean): Boolean {
        wipesForEndedAccess += accessEnded
        return true
    }
    override fun onEndedAccountErased() {
        erasedNotices++
    }

    override fun ensureNamespaceCleanBeforeSignIn(session: HostedSession): Boolean {
        ensureNamespaceCleanCalls++
        return ensureNamespaceClean(session)
    }

    override fun enqueueServerLogout(origin: String, pin: String?, token: String): Boolean {
        enqueuedLogouts += token
        return false
    }

    /** Session ids whose pause is noted outside the session file; null when that isn't possible either. */
    var pauseMarkers: MutableSet<String>? = null
    override fun markPausePersistPending(sessionId: String) = pauseMarkers?.add(sessionId) ?: false
    override fun clearPausePersistPending(sessionId: String): Boolean {
        pauseMarkers?.remove(sessionId)
        return true
    }

    val confirmations = mutableListOf<HostedSession>()

    override fun persistConfirmation(session: HostedSession) {
        confirmations += session
        persistSession(session)
    }

    override fun persistSession(session: HostedSession) {
        persistError?.let { throw it }
        persisted = session
        persistCount++
    }

    override fun clearSession() {
        persisted = null
        clears++
    }

    override fun isTakenOffDeviceList(session: HostedSession): Boolean = takenOff

    override suspend fun verify(session: HostedSession, scope: KeyringSubkeyScope, subkey: ByteArray, fence: WriteFence, again: Boolean): VerifyOutcome {
        verifiedAgain += again
        verifyCalls++
        lastFence = fence
        fences += fence
        verifiedSubkeys += subkey.copyOf()
        val gate = verifyGates.removeFirstOrNull() ?: verifyGate
        fence.write { store += "opened:${session.profile.id}" }
        gate?.await()
        try {
            fence.write { store += "identity:${session.profile.id}" }
        } catch (e: FencedException) {
            fencedWritesRefused++
            throw e
        }
        return outcome
    }

    override fun prepare(session: HostedSession) {
        check(published == null) { "published twice" }
        prepareStates += stateProbe()
        published = session
        publishCount++
    }

    override fun publish() {
        publishError?.let { throw it }
        publishStates += stateProbe()
        backgroundRunning = true
    }

    override fun unpublish() {
        published = null
        backgroundRunning = false
        unpublishCount++
    }

    override fun wipeLocalStores(session: HostedSession) {
        wipedStores += session.profile.id
        store.clear()
    }
}

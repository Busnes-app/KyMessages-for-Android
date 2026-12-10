package org.kysecurity.messages

import android.app.Application
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.kysecurity.messages.calls.CallManager
import org.kysecurity.messages.core.AccountProfile
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.SignedInSession
import org.kysecurity.messages.core.chat.CachedMessage
import org.kysecurity.messages.core.chat.ChatEngine
import org.kysecurity.messages.core.chat.DemoChatSession
import org.kysecurity.messages.core.chat.HttpChatServerClient
import org.kysecurity.messages.core.crypto.AttachmentCipher
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.E2eeId
import org.kysecurity.messages.core.crypto.HttpKeyServerClient
import org.kysecurity.messages.core.crypto.QrVerificationJoin
import org.kysecurity.messages.core.crypto.QrVerificationOffer
import org.kysecurity.messages.core.crypto.QrVerificationPeer
import org.kysecurity.messages.core.crypto.RestoreResult
import org.kysecurity.messages.core.crypto.SetupIdentityResult
import org.kysecurity.messages.core.keyring.AppLinkPreflightResult
import org.kysecurity.messages.core.keyring.HostedKeyringAccessGate
import org.kysecurity.messages.core.keyring.KeyringHandoffCoordinator
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.KeyringVault
import org.kysecurity.messages.keyring.AndroidAppLinkPreflight
import org.kysecurity.messages.keyring.DeviceLockAuthenticator
import org.kysecurity.messages.notifications.MessageNotifier
import org.kysecurity.messages.notifications.UnreadPollScheduler
import org.kysecurity.messages.storage.AndroidChatStorage
import org.kysecurity.messages.storage.AndroidCryptoStorage
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.KeyringSubkeyStore
import org.kysecurity.messages.storage.PreferencesStore
import org.kysecurity.messages.storage.SessionStore
import org.kysecurity.messages.storage.StoredAccount
import java.io.ByteArrayOutputStream
import java.lang.ref.WeakReference
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

data class RoomComposerDraft(
    val text: String = "",
    val replyToId: String? = null,
    val replyToSenderName: String? = null,
    val pendingRef: String? = null,
)

data class PendingQrVerification(
    val offer: QrVerificationOffer? = null,
    val peer: QrVerificationPeer? = null,
    val join: QrVerificationJoin? = null,
)

class KyMessagesApp : Application() {
    lateinit var sessionStore: SessionStore
        private set
    lateinit var preferencesStore: PreferencesStore
        private set
    lateinit var authApi: AuthApi
        private set
    lateinit var signInController: SignInController
        private set
    lateinit var messageNotifier: MessageNotifier
        private set
    lateinit var keyringSubkeyStore: KeyringSubkeyStore
        private set
    lateinit var keyringCoordinator: KeyringHandoffCoordinator
        private set
    @Volatile
    private var activeKeyringVault: KeyringVault? = null

    @Volatile
    private var cachedEngineEntry: Pair<String, ChatEngine>? = null
    @Volatile
    private var cachedCallManagerEntry: Pair<String, CallManager>? = null
    @Volatile
    private var demoChatSessionInstance: DemoChatSession? = null
    @Volatile
    private var activeActivityRef: WeakReference<ComponentActivity> = WeakReference(null)
    private val cachedChatEngine: ChatEngine?
        get() = cachedEngineEntry?.second
    private val engineInitLock = ReentrantLock()
    private val accountCacheLocks = ConcurrentHashMap<String, ReentrantLock>()
    private val accountCryptoLocks = ConcurrentHashMap<String, ReentrantLock>()
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var inFlightIdentitySetup: Pair<CryptoEngine, Deferred<SetupIdentityResult>>? = null

    // Process-scoped, in-memory-only holder for a newly generated recovery key so screen rotation
    // or activity recreation does not discard it before the user confirms saving it. Never written
    // to savedInstanceState or disk, and cleared on acknowledgement, account switch, or sign-out.
    private val _pendingRecoveryKey = MutableStateFlow<String?>(null)
    val pendingRecoveryKey: StateFlow<String?> = _pendingRecoveryKey.asStateFlow()

    /**
     * Runs [CryptoEngine.setupIdentity] in [appScope] so activity recreation or navigating away
     * during the network/crypto setup cannot cancel persistence of the recovery key into
     * [pendingRecoveryKey].
     */
    suspend fun setupIdentity(crypto: CryptoEngine): SetupIdentityResult {
        val deferred = synchronized(this) {
            val existing = inFlightIdentitySetup
            if (existing != null && existing.first === crypto && existing.second.isActive) {
                existing.second
            } else {
                appScope.async {
                    val res = crypto.setupIdentity()
                    synchronized(this@KyMessagesApp) {
                        if (cachedChatEngine?.crypto === crypto) {
                            _pendingRecoveryKey.value = res.recoveryKey
                        }
                    }
                    res
                }.also { job ->
                    inFlightIdentitySetup = crypto to job
                    job.invokeOnCompletion {
                        synchronized(this@KyMessagesApp) {
                            if (inFlightIdentitySetup?.second === job) {
                                inFlightIdentitySetup = null
                            }
                        }
                    }
                }
            }
        }
        return deferred.await()
    }

    // Process-scoped, in-memory-only holder for per-room message drafts and reply targets so
    // rotation or temporarily opening Settings never discards unsent user input (never persisted
    // to savedInstanceState or disk; cleared on account switch or sign-out).
    private val _roomDrafts = MutableStateFlow<Map<String, RoomComposerDraft>>(emptyMap())
    val roomDrafts: StateFlow<Map<String, RoomComposerDraft>> = _roomDrafts.asStateFlow()

    // Tracks active app-scoped text sends per room so activity recreation or reopening the room
    // keeps the composer disabled and prevents duplicate submissions while a send is in flight.
    private val _sendingRoomIds = MutableStateFlow<Set<String>>(emptySet())
    val sendingRoomIds: StateFlow<Set<String>> = _sendingRoomIds.asStateFlow()
    private val inFlightRoomSends = HashMap<String, Deferred<CachedMessage>>()
    private val pendingAttachmentRefs = HashMap<String, String>()

    fun updateRoomDraft(roomId: String, draft: RoomComposerDraft) {
        _roomDrafts.update { current ->
            val next = current.toMutableMap()
            if (draft.text.isEmpty() && draft.replyToId == null) {
                next.remove(roomId)
            } else {
                next[roomId] = draft
            }
            next
        }
    }

    fun clearRoomReplyTarget(roomId: String, replyToId: String?) {
        if (replyToId == null) return
        _roomDrafts.update { current ->
            val existing = current[roomId] ?: return@update current
            if (existing.replyToId != replyToId) return@update current
            val updated = existing.copy(replyToId = null, replyToSenderName = null)
            val next = current.toMutableMap()
            if (updated.text.isEmpty()) next.remove(roomId) else next[roomId] = updated
            next
        }
    }

    /**
     * Sends a room text message on [appScope], deduplicating concurrent submissions for the same
     * room, preserving the submission's idempotency key across ambiguous retryable failures, and
     * clearing the matching draft on completion even if the calling UI coroutine is cancelled by
     * rotation or navigation mid-send.
     */
    suspend fun sendRoomTextMessage(
        engine: ChatEngine,
        roomId: String,
        text: String,
        replyToId: String?,
    ): CachedMessage {
        val deferred = synchronized(this) {
            val existing = inFlightRoomSends[roomId]
            if (existing != null && existing.isActive) {
                existing
            } else {
                val draftNow = _roomDrafts.value[roomId]
                val ref = draftNow?.takeIf {
                    it.text.trim() == text && it.replyToId == replyToId && !it.pendingRef.isNullOrBlank()
                }?.pendingRef ?: UUID.randomUUID().toString()
                if (draftNow != null && draftNow.text.trim() == text && draftNow.replyToId == replyToId && draftNow.pendingRef != ref) {
                    updateRoomDraft(roomId, draftNow.copy(pendingRef = ref))
                }
                _sendingRoomIds.update { it + roomId }
                appScope.async {
                    val sent = engine.sendTextMessage(roomId, text, replyToId, idempotencyKey = ref)
                    synchronized(this@KyMessagesApp) {
                        if (cachedChatEngine === engine) {
                            _roomDrafts.update { current ->
                                val existingDraft = current[roomId] ?: return@update current
                                val next = current.toMutableMap()
                                when {
                                    existingDraft.text.trim() == text && existingDraft.replyToId == replyToId ->
                                        next.remove(roomId)
                                    existingDraft.replyToId == replyToId -> {
                                        val updated = existingDraft.copy(
                                            replyToId = null,
                                            replyToSenderName = null,
                                            pendingRef = null,
                                        )
                                        if (updated.text.isEmpty()) next.remove(roomId) else next[roomId] = updated
                                    }
                                }
                                next
                            }
                        }
                    }
                    sent
                }.also { job ->
                    inFlightRoomSends[roomId] = job
                    job.invokeOnCompletion {
                        synchronized(this@KyMessagesApp) {
                            if (inFlightRoomSends[roomId] === job) {
                                inFlightRoomSends.remove(roomId)
                                _sendingRoomIds.update { it - roomId }
                            }
                        }
                    }
                }
            }
        }
        return deferred.await()
    }

    /**
     * Reads, encrypts, and uploads an attachment on [appScope], sharing [inFlightRoomSends] and
     * [sendingRoomIds] so activity recreation mid-upload keeps the composer disabled, prevents
     * duplicate retries (preserving the submission idempotency key across retries), and clears
     * the matching reply target upon completion.
     */
    suspend fun sendRoomAttachment(
        engine: ChatEngine,
        roomId: String,
        uri: Uri,
        replyToId: String?,
    ): CachedMessage {
        val deferred = synchronized(this) {
            val existing = inFlightRoomSends[roomId]
            if (existing != null && existing.isActive) {
                existing
            } else {
                val attKey = "$roomId\n$uri\n${replyToId.orEmpty()}"
                val ref = pendingAttachmentRefs.getOrPut(attKey) { UUID.randomUUID().toString() }
                _sendingRoomIds.update { it + roomId }
                appScope.async {
                    val (name, mime) = resolveDisplayMeta(uri)
                    val uploadCap = minOf(
                        AttachmentCipher.maxPlaintextBytes(),
                        ChatEngine.MAX_IN_MEMORY_ATTACHMENT_BYTES,
                    ).toLong()
                    val plaintext = readBoundedBytes(uri, uploadCap)
                    val sent = engine.sendEncryptedAttachment(
                        roomId = roomId,
                        filename = name,
                        mimeType = mime,
                        plaintextBytes = plaintext,
                        replyToId = replyToId,
                        idempotencyKey = ref,
                    )
                    synchronized(this@KyMessagesApp) {
                        pendingAttachmentRefs.remove(attKey)
                        if (cachedChatEngine === engine) {
                            clearRoomReplyTarget(roomId, replyToId)
                        }
                    }
                    sent
                }.also { job ->
                    inFlightRoomSends[roomId] = job
                    job.invokeOnCompletion {
                        synchronized(this@KyMessagesApp) {
                            if (inFlightRoomSends[roomId] === job) {
                                inFlightRoomSends.remove(roomId)
                                _sendingRoomIds.update { it - roomId }
                            }
                        }
                    }
                }
            }
        }
        return deferred.await()
    }

    private fun resolveDisplayMeta(uri: Uri): Pair<String, String> {
        var name = "attachment"
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && c.moveToFirst()) {
                val found = c.getString(idx)
                if (!found.isNullOrBlank()) name = found
            }
        }
        val mime = contentResolver.getType(uri)?.takeIf { it.isNotBlank() } ?: "application/octet-stream"
        return name to mime
    }

    private fun readBoundedBytes(uri: Uri, maxBytes: Long): ByteArray {
        val input = contentResolver.openInputStream(uri) ?: error("Could not open selected file")
        input.use { stream ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            var total = 0L
            while (true) {
                val n = stream.read(buf)
                if (n <= 0) break
                total += n
                if (total > maxBytes) {
                    throw IllegalArgumentException("File exceeds maximum encrypted attachment size.")
                }
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }
    }

    // Process-scoped, in-memory-only holder for an in-progress QR device verification exchange so
    // rotation or leaving Settings never drops the offer/peer/join state needed to finish it.
    private val _pendingQrVerification = MutableStateFlow(PendingQrVerification())
    val pendingQrVerification: StateFlow<PendingQrVerification> = _pendingQrVerification.asStateFlow()

    suspend fun startQrVerificationOffer(crypto: CryptoEngine): QrVerificationOffer = appScope.async {
        val offer = crypto.offerQrVerification()
        synchronized(this@KyMessagesApp) {
            if (cachedChatEngine?.crypto === crypto) {
                _pendingQrVerification.value = PendingQrVerification(offer = offer)
            }
        }
        offer
    }.await()

    suspend fun pollQrVerificationPeer(crypto: CryptoEngine, offer: QrVerificationOffer): QrVerificationPeer? =
        appScope.async {
            val peer = crypto.pollQrVerification(offer)
            if (peer != null) {
                synchronized(this@KyMessagesApp) {
                    if (cachedChatEngine?.crypto === crypto && _pendingQrVerification.value.offer?.pairingId == offer.pairingId) {
                        _pendingQrVerification.update { it.copy(peer = peer) }
                    }
                }
            }
            peer
        }.await()

    suspend fun approveQrVerification(
        crypto: CryptoEngine,
        offer: QrVerificationOffer,
        peer: QrVerificationPeer,
    ) = appScope.async {
        crypto.approveQrVerification(offer, peer)
        synchronized(this@KyMessagesApp) {
            if (cachedChatEngine?.crypto === crypto && _pendingQrVerification.value.offer?.pairingId == offer.pairingId) {
                _pendingQrVerification.value = PendingQrVerification()
            }
        }
    }.await()

    suspend fun joinQrVerification(crypto: CryptoEngine, qrText: String): QrVerificationJoin = appScope.async {
        val join = crypto.joinQrVerification(qrText)
        synchronized(this@KyMessagesApp) {
            if (cachedChatEngine?.crypto === crypto) {
                _pendingQrVerification.value = PendingQrVerification(join = join)
            }
        }
        join
    }.await()

    suspend fun pollAndFinishQrVerification(
        crypto: CryptoEngine,
        join: QrVerificationJoin,
    ): RestoreResult? = appScope.async {
        val res = crypto.pollAndFinishQrVerification(join)
        if (res != null) {
            synchronized(this@KyMessagesApp) {
                if (cachedChatEngine?.crypto === crypto) {
                    _pendingQrVerification.value = PendingQrVerification()
                }
            }
        }
        res
    }.await()

    fun cancelQrVerification(crypto: CryptoEngine) {
        val prev = synchronized(this) {
            val snapshot = _pendingQrVerification.value
            _pendingQrVerification.value = PendingQrVerification()
            snapshot
        }
        val pairingId = prev.offer?.pairingId
            ?: prev.join?.let { E2eeId.encodeBase64Url(it.qr.pairingId) }
        if (!pairingId.isNullOrBlank()) {
            appScope.launch {
                runCatching { crypto.cancelQrVerification(pairingId, unsealedOnly = false) }
            }
        }
    }

    fun clearPendingRecoveryKey() {
        _pendingRecoveryKey.value = null
    }

    override fun onCreate() {
        super.onCreate()
        sessionStore = SessionStore(this)
        preferencesStore = PreferencesStore(this)
        authApi = DeviceTls.authApi()
        messageNotifier = MessageNotifier(this)
        keyringSubkeyStore = KeyringSubkeyStore(
            context = this,
            requireDeviceLockProvider = { preferencesStore.requireDeviceLockForKeyring() },
            authenticateCipher = { cipher, aad, input ->
                val activity = activeActivityRef.get() ?: return@KeyringSubkeyStore null
                DeviceLockAuthenticator.authenticateAndDoFinal(
                    activity = activity,
                    title = getString(R.string.keyring_device_lock_prompt_title),
                    subtitle = getString(R.string.keyring_device_lock_prompt_subtitle),
                    cipher = cipher,
                    aad = aad,
                    input = input,
                )
            },
        )
        activeKeyringVault = keyringSubkeyStore
        keyringCoordinator = KeyringHandoffCoordinator(
            authApi = authApi,
            vault = keyringSubkeyStore,
            stagingEnabled = BuildConfig.IS_STAGING,
            onCommitSession = { commit ->
                signInController.commitKeyringSession(commit)
            },
            onUnlockCrypto = { session, scope, subkey ->
                verifyOrProvisionHostedCrypto(session, scope, subkey)
            },
        )
        signInController = SignInController(
            authApi = authApi,
            loadSession = { sessionStore.load() },
            saveSession = {
                sessionStore.save(it)
                if (!it.hostedKeyring ||
                    HostedKeyringAccessGate.allowBackgroundSync(
                        hostedKeyring = it.hostedKeyring,
                        unverifiedBuild = it.keyringUnverifiedBuild,
                        keyringState = keyringCoordinator.state.value,
                    )
                ) {
                    UnreadPollScheduler.schedule(this)
                }
            },
            clearSession = {
                UnreadPollScheduler.cancel(this)
                clearChatEngine()
                sessionStore.clear()
            },
            clearDemoState = {
                demoChatSessionInstance = null
                clearInFlightUiState()
            },
            onSessionRevoked = { revoked ->
                UnreadPollScheduler.cancel(this)
                keyringCoordinator.onSessionRevoked()
                clearChatEngine()
                if (revoked.hostedKeyring) {
                    AndroidCryptoStorage.wipe(this, revoked.origin, revoked.userId)
                    AndroidChatStorage.wipe(this, revoked.origin, revoked.userId)
                }
                sessionStore.clear()
            },
            onSessionUnauthenticated = { _ ->
                // Tier 2 fail-closed wipe (spec §4): wipe cached Keystore subkey & dead session
                // token so an offline-revoked phone past the 100-day tombstone cannot reuse its
                // subkey, while preserving local E2EE/chat stores until re-auth confirms the account.
                UnreadPollScheduler.cancel(this)
                keyringCoordinator.onSessionRevoked()
                clearChatEngine()
                sessionStore.clear()
            },
            onSessionExpired = { _ ->
                UnreadPollScheduler.cancel(this)
                keyringCoordinator.onSessionExpired()
                clearChatEngine()
                sessionStore.clear()
            },
            isHostedKeyringOrigin = { origin ->
                KeyringOriginPolicy.isPinnedHostedOrigin(origin, BuildConfig.IS_STAGING)
            },
            isAppLinkVerified = { origin ->
                val host = KeyringOriginPolicy.hostOf(origin)
                host != null && AndroidAppLinkPreflight.check(this, host) is AppLinkPreflightResult.Verified
            },
        )
        val restored = signInController.account.value
        if (restored != null &&
            restored.authMode != AuthMode.DEMO &&
            HostedKeyringAccessGate.allowBackgroundSync(
                hostedKeyring = restored.hostedKeyring,
                unverifiedBuild = restored.keyringUnverifiedBuild,
                keyringState = keyringCoordinator.state.value,
            )
        ) {
            UnreadPollScheduler.schedule(this)
        }
    }

    fun hasCachedKeyringSubkey(): Boolean = (activeKeyringVault ?: keyringSubkeyStore).hasCachedSubkey()

    internal data class TestHarnessBackup(
        val authApi: AuthApi,
        val vault: KeyringVault,
        val coordinator: KeyringHandoffCoordinator,
        val signInController: SignInController,
    )

    internal fun installTestHarness(
        testAuthApi: AuthApi,
        testVault: KeyringVault,
        testCoordinator: KeyringHandoffCoordinator,
        testSignInController: SignInController,
    ): TestHarnessBackup {
        val backup = TestHarnessBackup(
            authApi = authApi,
            vault = activeKeyringVault ?: keyringSubkeyStore,
            coordinator = keyringCoordinator,
            signInController = signInController,
        )
        clearChatEngine()
        authApi = testAuthApi
        activeKeyringVault = testVault
        keyringCoordinator = testCoordinator
        signInController = testSignInController
        return backup
    }

    internal fun restoreTestHarness(backup: TestHarnessBackup) {
        clearChatEngine()
        authApi = backup.authApi
        activeKeyringVault = backup.vault
        keyringCoordinator = backup.coordinator
        signInController = backup.signInController
    }

    /**
     * Attempts to unlock or provision a hosted keyring session from the Keystore-cached subkey.
     * Used on cold launch / resume when an authenticated hosted keyring session is restored.
     */
    suspend fun unlockHostedKeyringFromCache(account: StoredAccount): KeyringUiState {
        val session = SignedInSession(
            origin = account.origin,
            pin = account.pin,
            sessionToken = account.sessionToken,
            user = AccountProfile(
                id = account.userId,
                username = account.username,
                displayName = account.displayName,
                role = account.role,
                orgId = account.orgId,
                keyringState = account.keyringState.ifBlank { null },
            ),
            deviceName = account.deviceName,
            paired = account.authMode == AuthMode.PAIRED_DEVICE,
        )
        return keyringCoordinator.unlockFromCache(
            session = session,
            issuer = account.keyringIssuer,
            orgId = account.keyringOrgId,
            subject = account.keyringSubject,
            clientId = account.keyringClientId,
            unverifiedBuild = account.keyringUnverifiedBuild,
        )
    }

    fun setActiveActivity(activity: ComponentActivity?) {
        activeActivityRef = WeakReference(activity)
    }

    fun clearActiveActivity(activity: ComponentActivity) {
        if (activeActivityRef.get() === activity) {
            activeActivityRef = WeakReference(null)
        }
    }

    /**
     * Toggles D1 opt-in (`setUserAuthenticationRequired`) for the cached keyring subkey.
     * Refuses enabling when the device has no screen lock configured. Wipes the existing Keystore
     * key + wrapped subkey so the next keyring unlock re-wraps it under the new Keystore auth policy.
     */
    fun setRequireDeviceLockForKeyring(required: Boolean): Boolean {
        if (required && !DeviceLockAuthenticator.canAuthenticate(this)) return false
        if (preferencesStore.requireDeviceLockForKeyring() == required) return true
        keyringSubkeyStore.recreateKeyForPolicyChange {
            preferencesStore.setRequireDeviceLockForKeyring(required)
        }
        return true
    }

    fun demoChatSession(): DemoChatSession {
        demoChatSessionInstance?.let { return it }
        return synchronized(this) {
            demoChatSessionInstance ?: DemoChatSession(BuildConfig.BRAND_NAME).also {
                demoChatSessionInstance = it
            }
        }
    }

    /**
     * Launches a background zero-plaintext unread count pull on [appScope] (IO dispatcher) for
     * [org.kysecurity.messages.notifications.UnreadPollJobService].
     */
    fun launchBackgroundUnreadPoll(onFinished: () -> Unit): Job = appScope.launch {
        try {
            val active = signInController.account.value ?: sessionStore.load()
            if (active == null || active.authMode == AuthMode.DEMO) {
                if (active == null) UnreadPollScheduler.cancel(this@KyMessagesApp)
                return@launch
            }
            if (!HostedKeyringAccessGate.allowBackgroundSync(
                    hostedKeyring = active.hostedKeyring,
                    unverifiedBuild = active.keyringUnverifiedBuild,
                    keyringState = keyringCoordinator.state.value,
                )
            ) {
                // Fail closed: never construct ChatEngine, open E2EE/chat stores, or poll network
                // while a hosted keyring session is locked or not yet Ready.
                return@launch
            }
            val unread = runCatching {
                chatEngineFor(active).pollUnreadNotificationCount()
            }.getOrNull() ?: return@launch
            // Skip posting if the user signed out or switched accounts while the pull was in flight.
            val current = signInController.account.value
            if (current != null &&
                current.origin == active.origin &&
                current.userId == active.userId &&
                current.sessionToken == active.sessionToken
            ) {
                messageNotifier.showUnreadSummary(unread)
            }
        } finally {
            onFinished()
        }
    }

    private fun accountEngineKey(account: StoredAccount): String =
        "${account.origin}\n${account.userId}\n${account.sessionToken.hashCode()}"

    /**
     * Crypto-only, uncached unlock context for hosted keyring verification/restore/provisioning.
     * Never constructs or caches [ChatEngine] and never opens [AndroidChatStorage]; always closes
     * and discards the temporary [CryptoEngine] before returning so the full app engine is built
     * and published ONLY after [KeyringHandoffCoordinator] reaches [KeyringUiState.Ready].
     */
    internal fun verifyOrProvisionHostedCrypto(
        session: SignedInSession,
        scope: org.kysecurity.messages.core.keyring.KeyringSubkeyScope,
        subkey: ByteArray,
    ): Int {
        val accountLockKey = "${session.origin}\n${session.user.id}"
        val sharedCryptoLock = accountCryptoLocks.computeIfAbsent(accountLockKey) { ReentrantLock() }
        val keyServer = HttpKeyServerClient(authApi, session.origin, session.sessionToken, session.pin)
        val crypto = CryptoEngine.open(
            userId = session.user.id,
            server = keyServer,
            storage = AndroidCryptoStorage(this, session.origin, session.user.id),
            publish = false,
            storageLock = sharedCryptoLock,
        )
        return try {
            KeyringHandoffCoordinator.unlockOrProvisionChatCrypto(crypto, scope, subkey)
        } finally {
            crypto.close()
        }
    }

    private fun isHostedEngineAllowed(account: StoredAccount): Boolean =
        HostedKeyringAccessGate.evaluate(
            hostedKeyring = account.hostedKeyring,
            unverifiedBuild = account.keyringUnverifiedBuild,
            keyringState = keyringCoordinator.state.value,
        ) == org.kysecurity.messages.core.keyring.SessionShellGate.ALLOW_APP_SHELL

    /**
     * Lock-free lookup of an already initialized [ChatEngine] for [account]; returns `null`
     * on a cache miss or whenever a hosted keyring account is not yet [KeyringUiState.Ready].
     */
    fun peekChatEngine(account: StoredAccount): ChatEngine? {
        if (!isHostedEngineAllowed(account)) return null
        val key = accountEngineKey(account)
        val entry = cachedEngineEntry
        return if (entry != null && entry.first == key) entry.second else null
    }

    internal fun hasAnyCachedChatEngineForTest(): Boolean = cachedEngineEntry != null

    fun peekCallManager(account: StoredAccount): CallManager? {
        if (!isHostedEngineAllowed(account)) return null
        val key = accountEngineKey(account)
        val entry = cachedCallManagerEntry
        return if (entry != null && entry.first == key) entry.second else null
    }

    fun callManagerFor(account: StoredAccount, engine: ChatEngine): CallManager {
        check(isHostedEngineAllowed(account)) {
            "Hosted keyring must reach Ready before constructing CallManager."
        }
        val key = accountEngineKey(account)
        cachedCallManagerEntry?.let { entry ->
            if (entry.first == key) return entry.second
        }
        return engineInitLock.withLock {
            check(isHostedEngineAllowed(account)) {
                "Hosted keyring must reach Ready before constructing CallManager."
            }
            val current = cachedCallManagerEntry
            if (current != null && current.first == key) return@withLock current.second
            current?.second?.close()
            val mgr = CallManager(
                appContext = applicationContext,
                account = account,
                authApi = authApi,
                crypto = engine.crypto,
            )
            cachedCallManagerEntry = key to mgr
            mgr
        }
    }

    fun chatEngineFor(account: StoredAccount): ChatEngine {
        check(isHostedEngineAllowed(account)) {
            "Hosted keyring must reach Ready before constructing ChatEngine."
        }
        val key = accountEngineKey(account)
        cachedEngineEntry?.let { entry ->
            if (entry.first == key) return entry.second
        }
        return engineInitLock.withLock {
            check(isHostedEngineAllowed(account)) {
                "Hosted keyring must reach Ready before constructing ChatEngine."
            }
            val current = cachedEngineEntry
            if (current != null && current.first == key) return@withLock current.second
            if (current != null) {
                cachedCallManagerEntry?.second?.close()
                cachedCallManagerEntry = null
                current.second.close()
                clearInFlightUiState()
            }

            val accountLockKey = "${account.origin}\n${account.userId}"
            val sharedCacheLock = accountCacheLocks.computeIfAbsent(accountLockKey) { ReentrantLock() }
            val sharedCryptoLock = accountCryptoLocks.computeIfAbsent(accountLockKey) { ReentrantLock() }
            val keyServer = HttpKeyServerClient(authApi, account.origin, account.sessionToken, account.pin)
            val chatApi = HttpChatServerClient(authApi, account.origin, account.sessionToken, account.pin)
            val crypto = CryptoEngine.open(
                userId = account.userId,
                server = keyServer,
                storage = AndroidCryptoStorage(this, account.origin, account.userId),
                publish = false,
                storageLock = sharedCryptoLock,
            )
            val engine = ChatEngine(
                userId = account.userId,
                chatApi = chatApi,
                crypto = crypto,
                storage = AndroidChatStorage(this, account.origin, account.userId),
                cacheLock = sharedCacheLock,
            )
            cachedEngineEntry = key to engine
            engine
        }
    }

    fun clearChatEngine() {
        engineInitLock.withLock {
            val prevCall = cachedCallManagerEntry?.second
            cachedCallManagerEntry = null
            prevCall?.close()
            val prev = cachedEngineEntry?.second
            cachedEngineEntry = null
            prev?.close()
            clearInFlightUiState()
        }
    }

    @Synchronized
    private fun clearInFlightUiState() {
        val jobsToCancel = inFlightRoomSends.values.toList()
        inFlightRoomSends.clear()
        pendingAttachmentRefs.clear()
        _sendingRoomIds.value = emptySet()
        _pendingRecoveryKey.value = null
        _roomDrafts.value = emptyMap()
        _pendingQrVerification.value = PendingQrVerification()
        jobsToCancel.forEach { it.cancel() }
    }
}

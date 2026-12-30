package org.kysecurity.messages

import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import android.util.Log
import androidx.activity.ComponentActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.kysecurity.messages.calls.CallManager
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.PendingLogoutQueue
import org.kysecurity.messages.core.AuthenticatedRejection
import org.kysecurity.messages.core.chat.CachedMessage
import org.kysecurity.messages.core.chat.ChatEngine
import org.kysecurity.messages.core.chat.DemoChatSession
import org.kysecurity.messages.core.chat.DraftAccountScope
import org.kysecurity.messages.core.chat.HttpChatServerClient
import org.kysecurity.messages.core.chat.ScopedDraftState
import org.kysecurity.messages.core.chat.ScopedRoomDraftStore
import org.kysecurity.messages.core.crypto.AttachmentCipher
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.E2eeId
import org.kysecurity.messages.core.crypto.HttpKeyServerClient
import org.kysecurity.messages.core.crypto.QrVerificationJoin
import org.kysecurity.messages.core.crypto.QrVerificationOffer
import org.kysecurity.messages.core.crypto.QrVerificationPeer
import org.kysecurity.messages.core.crypto.RestoreResult
import org.kysecurity.messages.core.crypto.SetupIdentityResult
import org.kysecurity.messages.core.keyring.HostedKeyringAccessGate
import org.kysecurity.messages.core.keyring.AppLinkPreflightResult
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.SessionShellGate
import org.kysecurity.messages.core.keyring.lifecycle.HostedAppPort
import org.kysecurity.messages.core.keyring.lifecycle.HostedSession
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.messages.core.keyring.lifecycle.PublishedEngine
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyVault
import org.kysecurity.messages.core.keyring.lifecycle.VerifyOutcome
import org.kysecurity.messages.core.keyring.lifecycle.WriteFence
import org.kysecurity.messages.core.ring.ActiveRingRecord
import org.kysecurity.messages.core.ring.HttpRingApiClient
import org.kysecurity.messages.core.ring.RingApiClient
import org.kysecurity.messages.core.ring.RingAuthContext
import org.kysecurity.messages.core.ring.RingClaimResult
import org.kysecurity.messages.core.ring.RingController
import org.kysecurity.messages.core.ring.RingDeclineResult
import org.kysecurity.messages.core.ring.RingPlatformPort
import org.kysecurity.messages.core.ring.RingWakePort
import org.kysecurity.messages.core.keyring.lifecycle.SessionIdentity
import org.kysecurity.messages.core.session.AccessState
import org.kysecurity.messages.core.session.AccountNamespaceKey
import org.kysecurity.messages.core.session.AccountSessionOwner
import org.kysecurity.messages.core.session.AppReset
import org.kysecurity.messages.core.session.StoredSessionCheck
import org.kysecurity.messages.core.session.WipeDrainResult
import org.kysecurity.messages.core.session.LocalRemoval
import org.kysecurity.messages.core.session.WipeJournal
import org.kysecurity.messages.core.session.WipeJournalEntry
import org.kysecurity.messages.core.session.WipeJournalExecutor
import org.kysecurity.messages.core.session.WipeJournalLoadResult
import org.kysecurity.messages.core.session.WipeStage
import org.kysecurity.messages.keyring.AndroidAppLinkPreflight
import org.kysecurity.messages.keyring.AuthApiKeyringServer
import org.kysecurity.messages.keyring.ChatKeyringCrypto
import org.kysecurity.messages.keyring.FirstUseQuestion
import org.kysecurity.messages.keyring.DeviceLockAuthenticator
import org.kysecurity.messages.keyring.FencedCryptoStorage
import org.kysecurity.messages.keyring.GatedEngineCache
import org.kysecurity.messages.keyring.KeyringClassifier
import org.kysecurity.messages.keyring.ServerMode
import org.kysecurity.messages.keyring.phoneTime
import org.kysecurity.messages.keyring.restorableFor
import org.kysecurity.messages.keyring.toHostedSession
import org.kysecurity.messages.keyring.toStoredAccount
import org.kysecurity.messages.notifications.MessageNotifier
import org.kysecurity.messages.notifications.UnreadPollScheduler
import org.kysecurity.messages.ring.KeystoreWakeSealer
import org.kysecurity.messages.ring.NativePushRegistrar
import org.kysecurity.messages.ring.PendingDeclineJobService
import org.kysecurity.messages.ring.RingForegroundService
import org.kysecurity.messages.ring.RingNotificationManager
import org.kysecurity.messages.ring.RingTelecomAdapter
import org.kysecurity.messages.ring.SqliteRingStore
import org.kysecurity.messages.storage.AndroidChatStorage
import org.kysecurity.messages.storage.AndroidCryptoStorage
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.KeyringSubkeyStore
import org.kysecurity.messages.storage.PendingLogoutLoadResult
import org.kysecurity.messages.storage.PendingLogoutStore
import org.kysecurity.messages.storage.PreferencesStore
import org.kysecurity.messages.storage.SessionLoadResult
import org.kysecurity.messages.storage.SessionStore
import org.kysecurity.messages.storage.StoredAccount
import java.io.ByteArrayOutputStream
import java.io.File
import java.lang.ref.WeakReference
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlinx.coroutines.sync.withLock

data class PendingRoomAttachment(
    val uriString: String,
    val displayName: String,
    val replyToId: String? = null,
    val idempotencyKey: String,
)

data class RoomComposerDraft(
    val text: String = "",
    val replyToId: String? = null,
    val replyToSenderName: String? = null,
    val pendingRef: String? = null,
    val pendingAttachment: PendingRoomAttachment? = null,
) {
    val isEmpty: Boolean
        get() = text.isEmpty() && replyToId == null && pendingAttachment == null
}

data class PendingQrVerification(
    val offer: QrVerificationOffer? = null,
    val peer: QrVerificationPeer? = null,
    val join: QrVerificationJoin? = null,
)

class KyMessagesApp : Application() {
    lateinit var sessionStore: SessionStore
        private set
    lateinit var pendingLogoutQueue: PendingLogoutQueue
        private set
    lateinit var preferencesStore: PreferencesStore
        private set

    /** The last account's access ended and everything of it is verified gone from this phone. */
    private val _accountEndedNotice = MutableStateFlow(false)
    val accountEndedNotice: StateFlow<Boolean> = _accountEndedNotice.asStateFlow()

    /** The ended account is wiped and the app is about to be reset: nothing can be started any more. */
    private val _resetting = MutableStateFlow<AppReset.Step?>(null)
    val resetting: StateFlow<AppReset.Step?> = _resetting.asStateFlow()
    lateinit var authApi: AuthApi
        private set
    lateinit var signInController: SignInController
        private set
    lateinit var messageNotifier: MessageNotifier
        private set
    lateinit var ringStore: SqliteRingStore
        private set
    lateinit var ringNotificationManager: RingNotificationManager
        private set
    lateinit var ringNotificationCoordinator: org.kysecurity.messages.core.ring.RingNotificationCoordinator
        private set

    internal fun ringNotificationCoordinatorOrNull(): org.kysecurity.messages.core.ring.RingNotificationCoordinator? =
        if (::ringNotificationCoordinator.isInitialized) ringNotificationCoordinator else null

    internal fun ringNotificationManagerOrNull(): RingNotificationManager? =
        if (::ringNotificationManager.isInitialized) ringNotificationManager else null
    lateinit var ringTelecomAdapter: RingTelecomAdapter
        private set
    lateinit var ringController: RingController
        private set
    lateinit var nativePushRegistrar: NativePushRegistrar
        private set
    @Volatile
    lateinit var keyring: KeyringLifecycle
        private set
    val sessionOwner = AccountSessionOwner()
    lateinit var wipeJournal: WipeJournal
        private set
    private lateinit var localRemoval: LocalRemoval
    lateinit var appReset: AppReset
        private set
    private val resetRunning = java.util.concurrent.atomic.AtomicBoolean(false)
    private var forgetPendingSignIn: () -> Unit = {}
    private var wipeHostedVaultIfOwned: (WipeJournalEntry, StoredSessionCheck) -> Boolean = { _, _ -> false }
    private var wipeHostedVaultDirectly: () -> Boolean = { false }
    private val vaultWipePendingInMemory = java.util.concurrent.atomic.AtomicBoolean(false)
    private var reinstallWithVault: ((StoredAccount?) -> Unit)? = null
    private val inFlightAttachmentExports = ConcurrentHashMap.newKeySet<Job>()

    fun trackAttachmentExport(job: Job) {
        inFlightAttachmentExports.add(job)
        job.invokeOnCompletion { inFlightAttachmentExports.remove(job) }
    }

    fun cancelInFlightAttachmentExports() {
        val jobs = inFlightAttachmentExports.toList()
        inFlightAttachmentExports.clear()
        jobs.forEach { it.cancel() }
    }

    @Volatile
    private var demoChatSessionInstance: DemoChatSession? = null
    @Volatile
    private var activeActivityRef: WeakReference<ComponentActivity> = WeakReference(null)
    private val cachedChatEngine: ChatEngine?
        get() = hosted.current()?.engine ?: ordinary.current()?.engine
    private val accountStoreLocks = ConcurrentHashMap<String, org.kysecurity.messages.core.session.AccountStoreLocks>()
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var inFlightIdentitySetup: Pair<CryptoEngine, Deferred<SetupIdentityResult>>? = null

    /** Shown by MainActivity over whatever screen is open. */
    val firstUseQuestion = FirstUseQuestion()

    /** [CryptoEngine.restoring] of the newest hosted unlock or sign-in, which restores before the app opens its own engine. */
    private val verifyRestoring = MutableStateFlow<Flow<Boolean>>(flowOf(false))

    /** True while a hosted sign-in restores older messages' keys. */
    @OptIn(ExperimentalCoroutinesApi::class)
    val signInRestoring: Flow<Boolean> = verifyRestoring.flatMapLatest { it }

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

    // Process-scoped, in-memory-only holder for per-room message drafts, reply targets, and pending
    // attachment refs, strictly bound to (origin, userId) so drafts never cross accounts.
    private val draftStore = ScopedRoomDraftStore<RoomComposerDraft> { it.isEmpty }
    val scopedRoomDrafts: StateFlow<ScopedDraftState<RoomComposerDraft>> = draftStore.state

    // Tracks active app-scoped text sends per room so activity recreation or reopening the room
    // keeps the composer disabled and prevents duplicate submissions while a send is in flight.
    private val _sendingRoomIds = MutableStateFlow<Set<String>>(emptySet())
    val sendingRoomIds: StateFlow<Set<String>> = _sendingRoomIds.asStateFlow()
    private val inFlightRoomSends = HashMap<String, Deferred<CachedMessage>>()

    fun draftScopeFor(account: StoredAccount?): DraftAccountScope? =
        account?.let { DraftAccountScope.of(it.origin, it.userId) }

    fun updateRoomDraft(account: StoredAccount, roomId: String, draft: RoomComposerDraft) {
        val scope = draftScopeFor(account) ?: return
        draftStore.update(scope, roomId) { draft }
    }

    fun clearRoomReplyTarget(account: StoredAccount, roomId: String, replyToId: String?) {
        if (replyToId == null) return
        val scope = draftScopeFor(account) ?: return
        draftStore.update(scope, roomId) { existing ->
            if (existing == null || existing.replyToId != replyToId) existing
            else existing.copy(replyToId = null, replyToSenderName = null)
        }
    }

    fun clearPendingRoomAttachment(account: StoredAccount, roomId: String) {
        val scope = draftScopeFor(account) ?: return
        synchronized(this) {
            val existing = draftStore.draftsFor(scope)[roomId]?.pendingAttachment
            if (existing != null) {
                draftStore.removeAttachmentRef(scope, "$roomId\n${existing.uriString}\n${existing.replyToId.orEmpty()}")
            }
            draftStore.update(scope, roomId) { draft ->
                draft?.copy(pendingAttachment = null)
            }
        }
    }

    /**
     * Sends a room text message on [appScope], deduplicating concurrent submissions for the same
     * room, preserving the submission's text and idempotency key in [draftStore] across pauses
     * and retryable failures, and clearing the matching draft only on confirmed completion.
     */
    suspend fun sendRoomTextMessage(
        account: StoredAccount,
        engine: ChatEngine,
        roomId: String,
        text: String,
        replyToId: String?,
    ): CachedMessage {
        if (!sessionOwner.isActiveFor(account.origin, account.userId)) {
            throw IllegalStateException(SignInController.PAUSED_REAUTH_REASON)
        }
        val accountScope = DraftAccountScope.of(account.origin, account.userId)
        val deferred = synchronized(this) {
            val existing = inFlightRoomSends[roomId]
            if (existing != null && existing.isActive) {
                existing
            } else {
                val draftNow = draftStore.draftsFor(accountScope)[roomId]
                val ref = draftNow?.takeIf {
                    it.text.trim() == text && it.replyToId == replyToId && !it.pendingRef.isNullOrBlank()
                }?.pendingRef ?: UUID.randomUUID().toString()
                val preservedDraft = if (draftNow != null && draftNow.text.trim() == text && draftNow.replyToId == replyToId) {
                    draftNow.copy(pendingRef = ref)
                } else {
                    RoomComposerDraft(
                        text = text,
                        replyToId = replyToId,
                        replyToSenderName = draftNow?.takeIf { it.replyToId == replyToId }?.replyToSenderName,
                        pendingRef = ref,
                        pendingAttachment = draftNow?.pendingAttachment,
                    )
                }
                draftStore.update(accountScope, roomId) { preservedDraft }
                _sendingRoomIds.update { it + roomId }
                appScope.async {
                    val sent = engine.sendTextMessage(roomId, text, replyToId, idempotencyKey = ref)
                    synchronized(this@KyMessagesApp) {
                        if (cachedChatEngine === engine) {
                            draftStore.update(accountScope, roomId) { existingDraft ->
                                if (existingDraft == null) return@update null
                                when {
                                    existingDraft.text.trim() == text && existingDraft.replyToId == replyToId ->
                                        existingDraft.copy(
                                            text = "",
                                            replyToId = null,
                                            replyToSenderName = null,
                                            pendingRef = null,
                                        )
                                    existingDraft.replyToId == replyToId ->
                                        existingDraft.copy(
                                            replyToId = null,
                                            replyToSenderName = null,
                                            pendingRef = null,
                                        )
                                    else -> existingDraft
                                }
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
     * [sendingRoomIds] so activity recreation or a lifecycle pause keeps the unsent attachment and
     * its idempotency key in [draftStore] for deduplicated retry, clearing it only on completion.
     */
    suspend fun sendRoomAttachment(
        account: StoredAccount,
        engine: ChatEngine,
        roomId: String,
        uri: Uri,
        replyToId: String?,
        existingIdempotencyKey: String? = null,
    ): CachedMessage {
        if (!sessionOwner.isActiveFor(account.origin, account.userId)) {
            throw IllegalStateException(SignInController.PAUSED_REAUTH_REASON)
        }
        val accountScope = DraftAccountScope.of(account.origin, account.userId)
        val deferred = synchronized(this) {
            val existing = inFlightRoomSends[roomId]
            if (existing != null && existing.isActive) {
                existing
            } else {
                val uriString = uri.toString()
                val attKey = "$roomId\n$uriString\n${replyToId.orEmpty()}"
                val existingDraftAtt = draftStore.draftsFor(accountScope)[roomId]?.pendingAttachment
                val ref = existingIdempotencyKey?.takeIf { it.isNotBlank() }
                    ?: existingDraftAtt?.takeIf { it.uriString == uriString && it.replyToId == replyToId }?.idempotencyKey
                    ?: draftStore.getOrPutAttachmentRef(accountScope, attKey) { UUID.randomUUID().toString() }
                    ?: UUID.randomUUID().toString()
                draftStore.putAttachmentRef(accountScope, attKey, ref)
                val initialDisplayName = existingDraftAtt
                    ?.takeIf { it.uriString == uriString && it.displayName.isNotBlank() }
                    ?.displayName
                    ?: "attachment"
                val draftNow = draftStore.draftsFor(accountScope)[roomId] ?: RoomComposerDraft()
                draftStore.update(accountScope, roomId) {
                    draftNow.copy(
                        pendingAttachment = PendingRoomAttachment(
                            uriString = uriString,
                            displayName = initialDisplayName,
                            replyToId = replyToId,
                            idempotencyKey = ref,
                        ),
                    )
                }
                _sendingRoomIds.update { it + roomId }
                appScope.async {
                    val (displayName, resolvedMime) = runCatching { resolveDisplayMeta(uri) }
                        .getOrElse { initialDisplayName to "application/octet-stream" }
                    synchronized(this@KyMessagesApp) {
                        draftStore.update(accountScope, roomId) { draft ->
                            val pending = draft?.pendingAttachment
                            if (pending != null && pending.idempotencyKey == ref && pending.displayName != displayName) {
                                draft.copy(pendingAttachment = pending.copy(displayName = displayName))
                            } else {
                                draft
                            }
                        }
                    }
                    val uploadCap = minOf(
                        AttachmentCipher.maxPlaintextBytes(),
                        ChatEngine.MAX_IN_MEMORY_ATTACHMENT_BYTES,
                    ).toLong()
                    val plaintext = readBoundedBytes(uri, uploadCap)
                    val sent = engine.sendEncryptedAttachment(
                        roomId = roomId,
                        filename = displayName,
                        mimeType = resolvedMime,
                        plaintextBytes = plaintext,
                        replyToId = replyToId,
                        idempotencyKey = ref,
                    )
                    synchronized(this@KyMessagesApp) {
                        draftStore.removeAttachmentRef(accountScope, attKey)
                        if (cachedChatEngine === engine) {
                            draftStore.update(accountScope, roomId) { draft ->
                                if (draft == null) return@update null
                                var updated = if (draft.pendingAttachment?.idempotencyKey == ref) {
                                    draft.copy(pendingAttachment = null)
                                } else {
                                    draft
                                }
                                if (replyToId != null && updated.replyToId == replyToId) {
                                    updated = updated.copy(replyToId = null, replyToSenderName = null)
                                }
                                updated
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
        _accountEndedNotice.value = preferencesStore.accountEndedNotice()
        appReset = AppReset(File(filesDir, AppReset.FILENAME))
        wipeJournal = WipeJournal(File(filesDir, WipeJournal.FILENAME), beforeAccessEnded = appReset::record)
        localRemoval = LocalRemoval(File(filesDir, LocalRemoval.FILENAME), ::eraseEverythingVerified)
        authApi = DeviceTls.authApi()
        pendingLogoutQueue = PendingLogoutQueue(
            storage = PendingLogoutStore(this),
            sendLogout = { entry -> authApi.logoutAttempt(entry.origin, entry.token, entry.pin) },
            scope = appScope,
            dispatcher = Dispatchers.IO,
            onLimitReached = { count ->
                Log.w("KyMessagesApp", "Pending logout queue limit reached ($count)")
            },
        )
        pendingLogoutQueue.flush()
        messageNotifier = MessageNotifier(
            context = this,
            isEpochActive = { epoch -> !appReset.owed && sessionOwner.isActive(epoch) },
            isSessionActive = { !appReset.owed && sessionOwner.current().isActive },
            isHosted = ::isHostedAccount,
        )
        ringStore = SqliteRingStore(this)
        ringNotificationManager = RingNotificationManager(
            context = this,
            isSessionActive = { !appReset.owed && sessionOwner.current().isActive },
            confirmedForMs = ::hostedConfirmedForMs,
            isHosted = ::isHostedAccount,
        )
        ringTelecomAdapter = RingTelecomAdapter(
            context = this,
            onTelecomAnswer = { ringId ->
                // Always route Telecom answers through RingActivity's keyguard dismissal gate so
                // no PendingAnswer is queued or call joined while the device is locked (§5.4).
                val handle = ringController.handleForRingId(ringId)
                if (handle != null) {
                    val intent = Intent(this@KyMessagesApp, org.kysecurity.messages.ring.RingActivity::class.java)
                        .putExtra(RingNotificationManager.EXTRA_RING_HANDLE, handle)
                        .putExtra(RingNotificationManager.EXTRA_AUTO_ANSWER, true)
                        .addFlags(
                            Intent.FLAG_ACTIVITY_NEW_TASK or
                                Intent.FLAG_ACTIVITY_CLEAR_TOP or
                                Intent.FLAG_ACTIVITY_SINGLE_TOP,
                        )
                    runCatching { startActivity(intent) }
                }
            },
            onTelecomDecline = { ringId ->
                val roomId = ringController.roomIdForRingOrAnswer(ringId)
                ringController.onDeclineByRingId(ringId)
                ringController.onAnsweredCallEnded(ringId)
                if (roomId != null) {
                    val manager = signInController.account.value?.let { peekCallManager(it) }
                    if (manager != null) {
                        appScope.launch { manager.leaveCallIfInRoom(roomId, ringId = ringId) }
                    }
                }
            },
        )
        val ringApi: RingApiClient = HttpRingApiClient(authApi)
        nativePushRegistrar = NativePushRegistrar(context = this, ringApi = ringApi)
        ringNotificationCoordinator = org.kysecurity.messages.core.ring.RingNotificationCoordinator(
            startForeground = { record, localHandle, generation, onlyAlertOnce, allowFullScreen ->
                val notification = ringNotificationManager.buildIncomingCallNotification(
                    record = record,
                    localHandle = localHandle,
                    onlyAlertOnce = onlyAlertOnce,
                    attachFullScreen = allowFullScreen && ringNotificationManager.shouldAttachFullScreenIntent(),
                )
                RingForegroundService.start(
                    context = this@KyMessagesApp,
                    notificationId = record.notificationId,
                    notification = notification,
                    generation = generation,
                    localHandle = localHandle,
                )
            },
            postNotification = { record, localHandle, onlyAlertOnce ->
                ringNotificationManager.postIncomingCall(
                    record = record,
                    localHandle = localHandle,
                    onlyAlertOnce = onlyAlertOnce,
                )
            },
            cancelNotification = { ringId, notificationId ->
                ringNotificationManager.cancelIncomingCall(ringId, notificationId)
            },
            stopForeground = {
                RingForegroundService.stop(this@KyMessagesApp)
            },
        )
        ringController = RingController(
            store = ringStore,
            sealer = KeystoreWakeSealer(),
            platform = object : RingPlatformPort {
                override suspend fun startRinging(record: ActiveRingRecord, localHandle: String): Boolean {
                    val telecomOk = ringTelecomAdapter.addIncomingCall(record)
                    if (!telecomOk) return false
                    val started = ringNotificationCoordinator.onRingStarted(record, localHandle)
                    if (!started) {
                        ringTelecomAdapter.disconnect(record.ringId)
                        return false
                    }
                    return true
                }

                override fun refreshRingNotification(record: ActiveRingRecord, localHandle: String) {
                    ringNotificationCoordinator.onRingRefreshed(record, localHandle)
                }

                override fun stopRinging(ringId: String, notificationId: Int, keepTelecomActive: Boolean) {
                    if (!keepTelecomActive) {
                        ringTelecomAdapter.disconnect(ringId)
                    }
                    ringNotificationCoordinator.onRingStopped(ringId, notificationId)
                }

                override fun markTelecomActive(ringId: String) {
                    ringTelecomAdapter.setActive(ringId)
                }

                override fun disconnectTelecom(ringId: String) {
                    ringTelecomAdapter.disconnect(ringId)
                }

                override fun postMissedCall(ringId: String, callerName: String?, roomId: String?) {
                    ringNotificationManager.postMissedCall(ringId, callerName, roomId)
                }

                override fun cancelMissedCalls() {
                    ringNotificationManager.cancelAllMissedCalls()
                }

                override fun schedulePendingDeclineJob() {
                    PendingDeclineJobService.schedule(this@KyMessagesApp)
                }

                override fun cancelPendingDeclineJob() {
                    PendingDeclineJobService.cancel(this@KyMessagesApp)
                }
            },
            resolveAuth = { resolveRingAuthContext(ringApi) },
            currentSessionAndEpoch = { currentRingSessionAndEpoch() },
            scope = appScope,
            workDispatcher = Dispatchers.IO,
            confirmedForMs = ::hostedConfirmedForMs,
        )
        // Local on purpose: only the lifecycle and startup journal drain may reach the vault.
        val vault = KeyringSubkeyStore(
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
        wipeHostedVaultDirectly = { runCatching { vault.wipe() }.getOrDefault(false) }
        forgetPendingSignIn = vault::clearPendingFlow
        wipeHostedVaultIfOwned = { entry, storedCheck ->
            if (WipeJournalExecutor.shouldWipeHostedVault(entry, storedCheck)) {
                runCatching { vault.wipe() }.getOrDefault(false)
            } else if (entry.hostedKeyring && storedCheck is StoredSessionCheck.Present && storedCheck.hostedKeyring) {
                val activeScope = runCatching { vault.activeScope() }.getOrNull()
                val matchesEntry = activeScope != null &&
                    !entry.keyringSubject.isNullOrBlank() &&
                    activeScope.userId == entry.keyringSubject &&
                    (entry.keyringOrgId.isNullOrBlank() || activeScope.orgId == entry.keyringOrgId)
                val matchesStored = activeScope != null &&
                    !storedCheck.keyringSubject.isNullOrBlank() &&
                    activeScope.userId == storedCheck.keyringSubject
                if (matchesEntry && !matchesStored) {
                    runCatching { vault.wipe() }.getOrDefault(false)
                } else {
                    true
                }
            } else {
                true
            }
        }
        reinstallWithVault = { account ->
            // Reached only from retryUnverifiedWipes, on appScope (never the main thread).
            keyring.retire()
            signInController.retire()
            install(vault, account)
        }
        val startupLoad = loadStartupAccountAfterJournalDrain()
        val restoredForInstall = (startupLoad as? org.kysecurity.messages.core.session.StartupAccountLoadResult.Restored)?.account
        install(vault, restoredForInstall)
        registerDeviceUnlockRecoveryReceiver()
        registerNetworkRecoveryCallback()
        ringController.onStart()
        keepUnreadPoll()
        val restored = signInController.account.value
        if (restored != null && restored.authMode != AuthMode.DEMO) {
            if (!restored.hostedKeyring && sessionOwner.snapshot.value.isActive && restored.keyringClassified) {
                nativePushRegistrar.ensureRegistered(restored, isHostedReady = false)
            }
        }
        startOwedReset()
    }

    /** Has the background check scheduled if an account is signed in, also while it is paused or locked. */
    internal fun keepUnreadPoll() {
        val account = signInController.account.value ?: return
        if (account.authMode != AuthMode.DEMO) UnreadPollScheduler.schedule(this)
    }

    private fun wipeJournalEntryStoresVerified(entry: WipeJournalEntry): Boolean {
        val vaultOk = if (entry.hostedKeyring) {
            runCatching { wipeHostedVaultIfOwned(entry, inspectStoredSessionForJournal().forRemovalOf(entry.sessionId)) }.getOrDefault(false)
        } else {
            true
        }
        val storesOk = wipeAccountStoresVerified(
            origin = entry.origin,
            userId = entry.userId,
            storageNamespace = entry.storageNamespace,
            hostedKeyring = entry.hostedKeyring,
            keepOrdinaryStores = entry.keepOrdinaryStores,
        )
        val erased = vaultOk && storesOk
        // Not if another account is saved here: that one goes on.
        if (erased && entry.reason == WipeJournal.REASON_ACCESS_ENDED &&
            inspectStoredSessionForJournal() == StoredSessionCheck.Absent
        ) {
            showAccountEndedNotice(true)
        }
        return erased
    }

    private fun showAccountEndedNotice(shown: Boolean) {
        if (_accountEndedNotice.value == shown) return
        preferencesStore.setAccountEndedNotice(shown)
        _accountEndedNotice.value = shown
    }

    private fun endedAccountErased() {
        showAccountEndedNotice(true)
        startOwedReset()
    }

    /**
     * Goes on with an [AppReset] that is owed. The ended account's own wipe comes first and doesn't
     * depend on it; every wipe, start and retry calls this again.
     */
    private fun startOwedReset(): Job? {
        if (!appReset.owed || !resetRunning.compareAndSet(false, true)) return null
        if (_accountEndedNotice.value) _resetting.value = AppReset.Step.WAIT
        return appScope.launch {
            try {
                finishOwedReset()
            } finally {
                _resetting.value = null
                resetRunning.set(false)
            }
        }
    }

    private suspend fun finishOwedReset() {
        repeat(RESET_WAITS) {
            val step = sessionOwner.transitionMutex.withLock { resetStep() }
            if (!appReset.owed) return
            when (step) {
                AppReset.Step.WAIT -> delay(RESET_WAIT_MS)
                AppReset.Step.KEEP_OTHERS -> return appReset.drop()
                AppReset.Step.RESET -> return resetNow()
            }
        }
        // Still an account: it isn't the ended one. A wipe that isn't over stays owed.
        if (!endedWipePending()) appReset.drop()
    }

    private fun endedWipePending(): Boolean =
        (wipeJournal.loadResult() as? WipeJournalLoadResult.Loaded)?.entries?.isEmpty() != true ||
            preferencesStore.loadPendingWipes().isNotEmpty() ||
            vaultWipePendingInMemory.get() || preferencesStore.isVaultWipePending() || localRemoval.recorded

    private fun resetStep(): AppReset.Step = AppReset.decide(
        wipePending = endedWipePending(),
        accountOpen = signInController.account.value != null,
        othersData = {
            inspectStoredSessionForJournal() != StoredSessionCheck.Absent ||
                AppReset.hasAccountFiles(filesDir) ||
                AppReset.knowsOtherServers(preferencesStore.rememberedKeyringOrigins(), BuildConfig.IS_STAGING) ||
                // An earlier account's sign-out that its server doesn't know about yet.
                PendingLogoutStore(this).loadResult() != PendingLogoutLoadResult.Empty
        },
    )

    private suspend fun resetNow() {
        val going = sessionOwner.transitionMutex.withLock {
            // Decided under the locks a sign-in takes: one that is already there keeps its push entry, and a
            // later one registers again after this.
            synchronized(sessionOwner.persistenceLock) {
                (appReset.owed && resetStep() == AppReset.Step.RESET && appReset.nextTry()).also {
                    // The push service keeps an entry of its own for this app, which the reset can't reach.
                    if (it) nativePushRegistrar.unregisterAndClear(null, unregisterProvider = true)
                }
            }
        }
        if (!going) return appReset.drop()
        _resetting.value = AppReset.Step.RESET
        withTimeoutOrNull(RESET_UNREGISTER_MS) { nativePushRegistrar.awaitUnregistered() }
        if (activeActivityRef.get() != null) delay(RESET_READ_MS)
        sessionOwner.transitionMutex.withLock {
            // Read again: somebody may have signed in while the text was shown.
            val accepted = synchronized(sessionOwner.persistenceLock) {
                appReset.owed && resetStep() == AppReset.Step.RESET && PhoneReset.clear(this)
            }
            if (accepted) delay(RESET_END_MS)
        }
        // Android refused. The account itself is wiped, and the sign-in screen says so.
        appReset.drop()
    }

    private fun storeLocksFor(
        origin: String,
        userId: String,
        storageNamespace: String = "",
    ): org.kysecurity.messages.core.session.AccountStoreLocks =
        accountStoreLocks.computeIfAbsent("$origin\n$userId\n$storageNamespace") {
            org.kysecurity.messages.core.session.AccountStoreLocks(
                enforceDebugChecks = BuildConfig.DEBUG,
            )
        }

    private fun wipeAccountStoresVerified(
        origin: String,
        userId: String,
        storageNamespace: String,
        hostedKeyring: Boolean = false,
        keepOrdinaryStores: Boolean = false,
    ): Boolean {
        var allOk = true
        for ((named, ns) in WipeJournalExecutor.storesToWipeFor(origin, storageNamespace, hostedKeyring, keepOrdinaryStores)) {
            val locks = storeLocksFor(named, userId, ns)
            val nsOk = locks.withCryptoThenCache {
                val cryptoOk = AndroidCryptoStorage.wipeVerified(this, named, userId, ns)
                val chatOk = AndroidChatStorage.wipeVerified(this, named, userId, ns)
                cryptoOk && chatOk
            }
            if (!nsOk) allOk = false
        }
        return allOk
    }

    private fun inspectStoredSessionForJournal(): StoredSessionCheck =
        when (val peeked = sessionStore.peekResult()) {
            SessionLoadResult.Empty -> StoredSessionCheck.Absent
            is SessionLoadResult.Unreadable ->
                if (sessionStore.savedSessionKeyIsGone()) {
                    StoredSessionCheck.KeyGone(open = sessionOwner.snapshot.value.account?.let(::storedSessionOf))
                } else {
                    StoredSessionCheck.Unreadable
                }
            is SessionLoadResult.Loaded -> storedSessionOf(peeked.account)
        }

    private fun storedSessionOf(account: StoredAccount) = StoredSessionCheck.Present(
        sessionId = account.sessionId,
        namespaceKey = AccountNamespaceKey.of(account),
        hostedKeyring = account.hostedKeyring,
        keyringSubject = account.keyringSubject.ifBlank { null },
        keyringOrgId = account.keyringOrgId.ifBlank { null },
    )

    private fun clearWipeMarkerOf(sessionId: String): Boolean =
        preferencesStore.clearWipePersistPending(sessionId).also { if (it) sessionOwner.forgetUnrecordedWipe(sessionId) }

    private fun clearSavedSessionOf(sessionId: String): Boolean =
        sessionStore.clearIfOwnedBy(sessionId, openSessionId = sessionOwner.snapshot.value.sessionId)

    private fun loadStartupAccountAfterJournalDrain(): org.kysecurity.messages.core.session.StartupAccountLoadResult =
        org.kysecurity.messages.core.session.StartupSessionLoader.loadAfterJournalDrain(
            sessionOwner = sessionOwner,
            wipeJournal = wipeJournal,
            clearSessionIfMatches = ::clearSavedSessionOf,
            wipeStoresVerified = ::wipeJournalEntryStoresVerified,
            inspectStoredSession = ::inspectStoredSessionForJournal,
            loadSessionResult = {
                sessionStore.loadResult(
                    deriveLegacyOrdinaryConfirmed = { acct ->
                        AndroidCryptoStorage.hasStoredData(filesDir, acct.origin, acct.userId, acct.storageNamespace) ||
                            AndroidChatStorage.hasStoredData(filesDir, acct.origin, acct.userId, acct.storageNamespace) ||
                            !preferencesStore.keyringOrigins.isKeyring(acct.origin)
                    },
                )
            },
            restorableForBuild = { acct -> acct.restorableFor(BuildConfig.IS_STAGING) },
            isPausePersistPending = { sid -> preferencesStore.isPausePersistPending(sid) },
            isSigningOutPersistPending = { sid -> preferencesStore.isSigningOutPersistPending(sid) },
            clearPausePersistPending = { sid -> preferencesStore.clearPausePersistPending(sid) },
            clearSigningOutPersistPending = { sid -> preferencesStore.clearSigningOutPersistPending(sid) },
            isDeniedPersistPending = { sid -> preferencesStore.isDeniedPersistPending(sid) },
            clearDeniedPersistPending = { sid -> preferencesStore.clearDeniedPersistPending(sid) },
            loadFallbackPendingWipes = { preferencesStore.loadPendingWipes() },
            clearFallbackPendingWipe = { sid -> preferencesStore.clearWipePersistPending(sid) },
            isVaultWipePending = { vaultWipePendingInMemory.get() || preferencesStore.isVaultWipePending() },
            wipeHostedVaultVerified = { wipeHostedVaultDirectly() },
            clearVaultWipePending = {
                val cleared = preferencesStore.clearVaultWipePending()
                if (cleared) vaultWipePendingInMemory.set(false)
                cleared
            },
            finishRemoval = localRemoval::finish,
        )

    private val _deviceUnlockedSeq = MutableStateFlow(0L)
    /** Monotonic counter incremented on `ACTION_USER_PRESENT`, `ACTION_USER_UNLOCKED`, and foreground resume so locked-cache screens auto-retry. */
    val deviceUnlockedSeq: StateFlow<Long> = _deviceUnlockedSeq.asStateFlow()

    /** Called on Activity foreground resume (`MainActivity.onResume`) to retry locked-cache opens. */
    fun notifyDeviceUnlocked() {
        _deviceUnlockedSeq.value += 1L
    }

    private fun registerDeviceUnlockRecoveryReceiver() {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                val action = intent?.action
                if (action != Intent.ACTION_USER_PRESENT && action != Intent.ACTION_USER_UNLOCKED) return
                _deviceUnlockedSeq.value += 1L
                appScope.launch {
                    retryUnverifiedWipes()
                    if (::pendingLogoutQueue.isInitialized) {
                        pendingLogoutQueue.flush(resetBackoff = true)
                    }
                    if (::signInController.isInitialized) {
                        signInController.retryPendingPausePersistence()
                        signInController.retryPendingSignOut()
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_USER_PRESENT)
            addAction(Intent.ACTION_USER_UNLOCKED)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            registerReceiver(receiver, filter)
        }
    }

    private fun registerNetworkRecoveryCallback() {
        val cm = getSystemService(android.net.ConnectivityManager::class.java) ?: return
        runCatching {
            cm.registerDefaultNetworkCallback(
                object : android.net.ConnectivityManager.NetworkCallback() {
                    override fun onAvailable(network: android.net.Network) {
                        if (::pendingLogoutQueue.isInitialized) {
                            pendingLogoutQueue.flush(resetBackoff = true)
                        }
                        if (::signInController.isInitialized) {
                            signInController.retryPendingSignOut()
                        }
                    }
                },
            )
        }
    }

    /** Retries draining any remaining `COMMITTED` wipe journal entries (e.g., after device unlock or Retry). */
    fun retryUnverifiedWipes() {
        appScope.launch {
            sessionOwner.transitionMutex.withLock { retryRecoveryLocked() }
        }
    }

    /** Under `transitionMutex`. [paused]: a session that opens comes back paused. */
    private fun retryRecoveryLocked(paused: Boolean = false) =
        org.kysecurity.messages.core.session.StartupSessionLoader.retryRecovery(
            sessionOwner = sessionOwner,
            wipeJournal = wipeJournal,
            clearSessionIfMatches = ::clearSavedSessionOf,
            wipeStoresVerified = ::wipeJournalEntryStoresVerified,
            inspectStoredSession = ::inspectStoredSessionForJournal,
            loadSessionResult = {
                sessionStore.loadResult(
                    deriveLegacyOrdinaryConfirmed = { acct ->
                        AndroidCryptoStorage.hasStoredData(filesDir, acct.origin, acct.userId, acct.storageNamespace) ||
                            AndroidChatStorage.hasStoredData(filesDir, acct.origin, acct.userId, acct.storageNamespace) ||
                            !preferencesStore.keyringOrigins.isKeyring(acct.origin)
                    },
                )
            },
            restorableForBuild = { acct -> acct.restorableFor(BuildConfig.IS_STAGING) },
            isPausePersistPending = { sid -> paused || preferencesStore.isPausePersistPending(sid) },
            isSigningOutPersistPending = { sid -> preferencesStore.isSigningOutPersistPending(sid) },
            clearPausePersistPending = { sid -> preferencesStore.clearPausePersistPending(sid) },
            clearSigningOutPersistPending = { sid -> preferencesStore.clearSigningOutPersistPending(sid) },
            isDeniedPersistPending = { sid -> preferencesStore.isDeniedPersistPending(sid) },
            clearDeniedPersistPending = { sid -> preferencesStore.clearDeniedPersistPending(sid) },
            loadFallbackPendingWipes = { preferencesStore.loadPendingWipes() },
            clearFallbackPendingWipe = { sid -> preferencesStore.clearWipePersistPending(sid) },
            isVaultWipePending = { vaultWipePendingInMemory.get() || preferencesStore.isVaultWipePending() },
            wipeHostedVaultVerified = { wipeHostedVaultDirectly() },
            clearVaultWipePending = {
                val cleared = preferencesStore.clearVaultWipePending()
                if (cleared) vaultWipePendingInMemory.set(false)
                cleared
            },
            finishRemoval = localRemoval::finish,
            onSignedOut = { reinstallWithVault?.invoke(null) },
            onRestored = { account -> reinstallWithVault?.invoke(account) },
        ).also { startOwedReset() }

    /**
     * Recovery action from [AccessState.STORAGE_ERROR] ("Sign in again"): a session that opens by now
     * comes back. Otherwise the file is renamed aside BEFORE the error state is cleared, so a new sign-in
     * starts cleanly with a fresh `sessionId` and zero local stores are deleted.
     */
    fun recoverUnreadableFilesForSignIn() {
        if (sessionOwner.hasPendingSignOut()) {
            // The saved session may still say active: finish that sign-out before a new sign-in.
            retryUnverifiedWipes()
            signInController.retryPendingSignOut()
            return
        }
        appScope.launch {
            sessionOwner.transitionMutex.withLock {
                org.kysecurity.messages.core.session.StartupSessionLoader.recoverForSignIn(
                    sessionOwner = sessionOwner,
                    wipeJournal = wipeJournal,
                    setSessionAside = { sessionStore.setAsideCorrupt() != null },
                    onSignedOut = { reinstallWithVault?.invoke(null) },
                    retry = ::retryRecoveryLocked,
                )
            }
        }
    }

    /** "Remove from this phone" on the recovery screen, after the person confirmed it. */
    fun removeEverythingFromPhone() {
        if (sessionOwner.hasPendingSignOut()) return recoverUnreadableFilesForSignIn()
        appScope.launch {
            sessionOwner.transitionMutex.withLock {
                org.kysecurity.messages.core.session.StartupSessionLoader.removeEverything(
                    sessionOwner = sessionOwner,
                    record = localRemoval::record,
                    retry = ::retryRecoveryLocked,
                )
            }
        }
    }

    /** For [localRemoval] only. Logouts that are still owed stay queued. */
    private fun eraseEverythingVerified(): Boolean {
        cancelInFlightAttachmentExports()
        clearInFlightUiState(clearDrafts = true)
        if (::messageNotifier.isInitialized) messageNotifier.showUnreadSummary(0)
        if (::ringController.isInitialized) ringController.onEpochBump(identity = null, wipeAllStorage = true)
        if (::nativePushRegistrar.isInitialized) nativePushRegistrar.unregisterAndClear(null, unregisterProvider = true)
        val keyStore = java.security.KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val filesGone = LocalRemoval.eraseAccountFiles(filesDir, { keyStore.aliases().toList() }, keyStore::deleteEntry)
        runCatching { forgetPendingSignIn() }
        return filesGone && wipeHostedVaultDirectly() && preferencesStore.clearSessionMarkers()
    }

    /** Lock-free read of the current active session identity & access epoch; safe under `RingController.lock`. */
    private fun currentRingSessionAndEpoch(): Pair<SessionIdentity, Long>? {
        val snap = sessionOwner.current()
        if (!snap.isActive) return null
        val acct = snap.account ?: return null
        if (acct.authMode == AuthMode.DEMO || acct.sessionToken.isBlank()) return null
        return SessionIdentity(KeyringOriginPolicy.normalizeOrigin(acct.origin), acct.sessionToken) to snap.accessEpoch
    }

    /** Lock-free authorization lookup for call wakes and declines, backed solely by [sessionOwner]. */
    private fun resolveRingAuthContext(ringApi: RingApiClient): RingAuthContext {
        val snap = sessionOwner.current()
        if (snap.access == AccessState.CLASSIFYING) {
            return RingAuthContext.TransientUnavailable
        }
        if (!snap.isActive) {
            return RingAuthContext.Refused
        }
        val acct = snap.account ?: return RingAuthContext.Refused
        if (acct.authMode == AuthMode.DEMO || acct.sessionToken.isBlank()) {
            return RingAuthContext.Refused
        }
        val identity = SessionIdentity(KeyringOriginPolicy.normalizeOrigin(acct.origin), acct.sessionToken)
        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                ringApi.claimWake(acct.origin, acct.sessionToken, wakeId, acct.pin)

            override suspend fun decline(ringId: String): RingDeclineResult =
                ringApi.declineRing(acct.origin, acct.sessionToken, ringId, acct.pin)
        }
        return RingAuthContext.Authorized(
            identity = identity,
            epoch = snap.accessEpoch,
            pin = acct.pin,
            isHostedKeyring = acct.hostedKeyring,
            port = port,
        )
    }

    /** Also while no account is known: then nothing the server says is shown beyond this app's own words. */
    fun isHostedAccount(): Boolean = sessionOwner.current().account?.hostedKeyring != false

    /** How long the server's last confirmation still counts, null for a self-hosted account. */
    private fun hostedConfirmedForMs(): Long? =
        if (sessionOwner.current().account?.hostedKeyring == true) keyring.confirmedForMs() else null

    /** [KeyringLifecycle.watchClock] of the installed [keyring]. */
    private var clockJob: Job? = null

    /** Builds the lifecycle and sign-in controller around one restored session, read once. */
    private fun install(
        vault: SubkeyVault,
        restored: StoredAccount?,
        port: HostedAppPort = hostedPort,
        callbackHosts: Set<String> = setOfNotNull(KeyringOriginPolicy.callbackHost(BuildConfig.IS_STAGING)),
    ) {
        keyring = KeyringLifecycle(
            server = AuthApiKeyringServer { authApi },
            vault = vault,
            app = port,
            restored = restored?.takeIf { it.hostedKeyring }?.toHostedSession(),
            scope = appScope,
            actorDispatcher = Dispatchers.IO.limitedParallelism(1),
            workDispatcher = Dispatchers.IO,
            callbackHosts = callbackHosts,
            sessionPaths = SESSION_PATHS,
            onEpochBump = { identity ->
                if (identity != null && ::ringController.isInitialized) {
                    ringController.onEpochBump(identity)
                }
            },
            stagingEnabled = BuildConfig.IS_STAGING,
            clock = { phoneTime(this) },
            autoStart = false,
        )
        signInController = SignInController(
            authApi = authApi,
            loadSession = { restored },
            elapsedMs = { phoneTime(this).elapsedMs },
            saveSession = {
                sessionStore.save(it)
                UnreadPollScheduler.schedule(this)
                if (!it.reauthRequired) {
                    if (::nativePushRegistrar.isInitialized && !it.hostedKeyring && it.keyringClassified) {
                        nativePushRegistrar.ensureRegistered(it, isHostedReady = false)
                    }
                }
            },
            clearSession = {
                val prev = signInController.account.value
                if (::ringController.isInitialized) {
                    ringController.onEpochBump(identity = null, wipeAllStorage = true)
                }
                if (::nativePushRegistrar.isInitialized) {
                    nativePushRegistrar.unregisterAndClear(prev, unregisterProvider = true)
                }
                UnreadPollScheduler.cancel(this)
                PendingDeclineJobService.cancel(this)
                clearChatEngine()
                cancelInFlightAttachmentExports()
                clearInFlightUiState(clearDrafts = true)
                sessionStore.clear()
            },
            clearDemoState = {
                demoChatSessionInstance = null
                clearInFlightUiState(clearDrafts = true)
            },
            enqueueServerLogout = { origin, pin, token ->
                pendingLogoutQueue.enqueue(origin, pin, token)
            },
            onOrdinaryPaused = { paused ->
                PendingDeclineJobService.cancel(this)
                if (::messageNotifier.isInitialized) {
                    messageNotifier.showUnreadSummary(0)
                }
                // PAUSED closes the running ordinary engine and clears decrypted content from
                // memory while preserving encrypted stores on disk and unsent drafts in memory.
                ordinary.clear()
                cancelInFlightAttachmentExports()
                clearInFlightUiState(clearDrafts = false)
                if (::ringController.isInitialized) {
                    ringController.onEpochBump(
                        SessionIdentity(KeyringOriginPolicy.normalizeOrigin(paused.origin), paused.sessionToken),
                        wipeAllStorage = false,
                    )
                }
            },
            wipeOrdinaryLocalStores = { revoked ->
                val verified = wipeAccountStoresVerified(revoked.origin, revoked.userId, revoked.storageNamespace)
                if (!verified) {
                    sessionOwner.publishStorageError(
                        reason = "Could not verify local data cleanup. Unlock your device and tap Retry.",
                        sealedAccount = AccountNamespaceKey.of(revoked),
                    )
                }
            },
            onBeforeAccountChange = { previous, next ->
                if (next != null) {
                    showAccountEndedNotice(false)
                    if (next.sessionId != previous?.sessionId) appReset.drop()
                }
                val prevScope = draftScopeFor(previous)
                val nextScope = draftScopeFor(next)
                if (prevScope != nextScope) {
                    cancelInFlightAttachmentExports()
                    clearInFlightUiState(clearDrafts = true)
                    draftStore.switchOwner(nextScope)
                }
            },
            hosted = keyringOwner,
            isHostedKeyringOrigin = { origin ->
                KeyringOriginPolicy.isPinnedHostedOrigin(origin, BuildConfig.IS_STAGING)
            },
            advertisesKeyring = KeyringClassifier(
                fetchSettings = { origin, pin -> authApi.fetchSettings(origin, pin) },
                memory = preferencesStore.keyringOrigins,
                stagingEnabled = BuildConfig.IS_STAGING,
            )::classify,
            isAppLinkVerified = { origin ->
                val host = KeyringOriginPolicy.hostOf(origin)
                host != null && AndroidAppLinkPreflight.check(this, host) is AppLinkPreflightResult.Verified
            },
            sessionOwner = sessionOwner,
            wipeJournal = wipeJournal,
            saveSessionChecked = { acct ->
                val saved = sessionStore.saveChecked(acct)
                if (saved) {
                    UnreadPollScheduler.schedule(this)
                    if (!acct.reauthRequired) {
                        if (::nativePushRegistrar.isInitialized && !acct.hostedKeyring && acct.keyringClassified) {
                            nativePushRegistrar.ensureRegistered(acct, isHostedReady = false)
                        }
                    }
                }
                saved
            },
            clearSessionIfMatches = { sid ->
                org.kysecurity.messages.core.session.StartupSessionLoader.clearSessionIfMatchesGuarded(
                    sessionId = sid,
                    peekStoredSession = { sessionStore.peekResult() },
                    liveSessionId = { signInController.account.value?.sessionId },
                    clearFileIfMatches = ::clearSavedSessionOf,
                    onMatchedCleared = { fileAccount ->
                        val prev = signInController.account.value?.takeIf { it.sessionId == sid } ?: fileAccount
                        if (::ringController.isInitialized) {
                            ringController.onEpochBump(identity = null, wipeAllStorage = true)
                        }
                        if (::nativePushRegistrar.isInitialized) {
                            nativePushRegistrar.unregisterAndClear(prev, unregisterProvider = true)
                        }
                        UnreadPollScheduler.cancel(this)
                        PendingDeclineJobService.cancel(this)
                        clearChatEngine()
                        cancelInFlightAttachmentExports()
                        clearInFlightUiState(clearDrafts = true)
                    },
                )
            },
            wipeOrdinaryLocalStoresVerified = { revoked ->
                wipeAccountStoresVerified(revoked.origin, revoked.userId, revoked.storageNamespace)
            },
            wipeJournalEntryStoresVerified = ::wipeJournalEntryStoresVerified,
            markPausePersistPending = { sid -> preferencesStore.markPausePersistPending(sid) },
            clearPausePersistPending = { sid -> preferencesStore.clearPausePersistPending(sid) },
            markSigningOutPersistPending = { sid -> preferencesStore.markSigningOutPersistPending(sid) },
            clearSigningOutPersistPending = { sid -> preferencesStore.clearSigningOutPersistPending(sid) },
            markDeniedPersistPending = { sid -> preferencesStore.markDeniedPersistPending(sid) },
            clearDeniedPersistPending = { sid -> preferencesStore.clearDeniedPersistPending(sid) },
            markWipePersistPending = { entry ->
                if (entry.reason == WipeJournal.REASON_ACCESS_ENDED) appReset.record()
                preferencesStore.markWipePersistPending(entry)
            },
            onEndedAccountErased = ::endedAccountErased,
            clearWipePersistPending = ::clearWipeMarkerOf,
            loadFallbackPendingWipes = { preferencesStore.loadPendingWipes() },
            destroySessionKey = { sessionStore.destroySessionKey() },
            discardSessionWithoutKey = { sessionStore.clearChecked() },
            inspectStoredSession = ::inspectStoredSessionForJournal,
        )
        // Start the keyring actor only after both `keyring` and `signInController` are assigned so
        // `Event.Init` (e.g., resuming a restored SIGNING_OUT session) never hits uninitialized fields.
        sessionOwner.hostedConfirmed = keyring::isConfirmed
        keyring.start()
        if (restored?.hostedKeyring == true) keyring.refreshProfile()
        val lifecycle = keyring
        clockJob?.cancel()
        clockJob = appScope.launch { lifecycle.watchClock() }
    }

    /** The sign-in controller's view of the lifecycle; hosted sessions are owned there. */
    private val keyringOwner = object : HostedSessionOwner {
        override fun onRejection(rejection: AuthenticatedRejection) = keyring.onRejection(
            origin = rejection.origin,
            token = rejection.bearerToken,
            rejection = rejection.verified,
            path = rejection.path,
        )

        override fun signOut() = keyring.signOut()

        override fun triggerSessionCheck() = keyring.triggerSessionCheck()

        override fun canTakeOver(): Boolean = keyring.state.value.let { it is KeyringUiState.Idle || it is KeyringUiState.Locked }

        override fun adopt(account: StoredAccount) = adopt(account, canCommit = { true }, onRefused = {})

        override fun adopt(account: StoredAccount, canCommit: () -> Boolean, onRefused: (reason: String?) -> Unit) {
            if (!canCommit()) return onRefused(null)
            // Leaving ordinary mode without deleting ordinary stores: remember the origin as
            // keyring, close the ordinary engine cleanly, and adopt the hosted session in its own
            // isolated hosted namespace so ordinary stores stay sealed on disk until deleted.
            ordinary.closeForKeyring { preferencesStore.keyringOrigins.remember(account.origin) }
            if (!canCommit()) return onRefused(null)
            val hostedAccount = account.copy(
                hostedKeyring = true,
                storageNamespace = account.storageNamespace.ifBlank { SessionStore.HOSTED_STORAGE_NAMESPACE },
            )
            keyring.adoptSession(hostedAccount.toHostedSession(), canCommit = canCommit, onRefused = onRefused)
        }
    }

    /** Chat's half of the lifecycle. Every method but [HostedAppPort.verify] runs on the lifecycle's thread. */
    private val hostedPort = object : HostedAppPort {
        override fun persistSession(session: HostedSession) {
            synchronized(sessionOwner.persistenceLock) {
                preferencesStore.keyringOrigins.remember(session.origin)
                val stored = session.toStoredAccount()
                sessionStore.save(stored)
                signInController.publishHostedAccount(stored, hostedReady = keyring.state.value is KeyringUiState.Ready)
            }
        }

        override fun <T> withPersistenceLock(block: () -> T): T = synchronized(sessionOwner.persistenceLock) { block() }

        override fun newSessionRefusal(): String? = sessionOwner.newSessionRefusal()

        override fun recordPendingSignOut(sessionId: String) = sessionOwner.recordPendingSignOut(sessionId)

        override fun clearPendingSignOut(sessionId: String) = sessionOwner.clearPendingSignOut(sessionId)

        // Not published: open screens must not reload for it.
        override fun persistConfirmation(session: HostedSession) =
            synchronized(sessionOwner.persistenceLock) { sessionStore.save(session.toStoredAccount()) }

        override fun keepUnsavedPause(session: HostedSession) {
            sessionOwner.keepUnsavedPause(session.toStoredAccount())
            signInController.schedulePausePersistRetry()
        }

        override fun forgetUnsavedPause(sessionId: String) = sessionOwner.forgetUnsavedPause(sessionId)

        override fun isPauseUnsaved(sessionId: String): Boolean = sessionOwner.unsavedPause(sessionId) != null

        override fun persistSessionChecked(session: HostedSession): Boolean =
            synchronized(sessionOwner.persistenceLock) {
                preferencesStore.keyringOrigins.remember(session.origin)
                val stored = session.toStoredAccount()
                val saved = sessionStore.saveChecked(stored)
                signInController.publishHostedAccount(stored, hostedReady = keyring.state.value is KeyringUiState.Ready)
                saved
            }

        /**
         * The saved session is not the lifecycle's to delete: an ordinary one, also while its sign-out could
         * not be saved, which hides the account, or one that this start could not open.
         */
        private fun savedSessionIsNotHosted(): Boolean =
            signInController.account.value?.hostedKeyring == false ||
                sessionOwner.pendingSignOutAccount() != null || sessionOwner.savedSessionUnread

        override fun clearSession() {
            synchronized(sessionOwner.persistenceLock) {
                if (savedSessionIsNotHosted()) return
                cancelInFlightAttachmentExports()
                clearInFlightUiState(clearDrafts = true)
                sessionStore.clear()
                if (sessionOwner.snapshot.value.access != AccessState.STORAGE_ERROR) {
                    signInController.publishHostedAccount(null)
                }
            }
        }

        override fun clearSessionIfMatches(sessionId: String): Boolean =
            synchronized(sessionOwner.persistenceLock) {
                if (signInController.account.value?.hostedKeyring == false) return@synchronized false
                org.kysecurity.messages.core.session.StartupSessionLoader.clearSessionIfMatchesGuarded(
                    sessionId = sessionId,
                    peekStoredSession = { sessionStore.peekResult() },
                    liveSessionId = { signInController.account.value?.sessionId },
                    clearFileIfMatches = ::clearSavedSessionOf,
                    onMatchedCleared = {
                        cancelInFlightAttachmentExports()
                        clearInFlightUiState(clearDrafts = true)
                        if (sessionOwner.snapshot.value.access != AccessState.STORAGE_ERROR) {
                            signInController.publishHostedAccount(null)
                        }
                    },
                )
            }

        override fun clearSessionChecked(): Boolean =
            synchronized(sessionOwner.persistenceLock) {
                if (savedSessionIsNotHosted()) return@synchronized false
                cancelInFlightAttachmentExports()
                clearInFlightUiState(clearDrafts = true)
                val cleared = runCatching { sessionStore.clearChecked() }.getOrDefault(false)
                if (cleared && sessionOwner.snapshot.value.access != AccessState.STORAGE_ERROR) {
                    signInController.publishHostedAccount(null)
                }
                cleared
            }

        override fun markPausePersistPending(sessionId: String): Boolean =
            preferencesStore.markPausePersistPending(sessionId)

        override fun clearPausePersistPending(sessionId: String): Boolean =
            preferencesStore.clearPausePersistPending(sessionId)

        override fun markSigningOutPersistPending(sessionId: String): Boolean =
            preferencesStore.markSigningOutPersistPending(sessionId)

        override fun clearSigningOutPersistPending(sessionId: String): Boolean =
            preferencesStore.clearSigningOutPersistPending(sessionId)

        private fun wipeEntryOf(session: HostedSession, stage: WipeStage, accessEnded: Boolean) = WipeJournalEntry(
            sessionId = session.sessionId,
            origin = session.origin,
            userId = session.profile.id,
            storageNamespace = session.storageNamespace,
            hostedKeyring = true,
            stage = stage,
            reason = if (accessEnded) WipeJournal.REASON_ACCESS_ENDED else "hosted_wipe",
            createdAtMs = System.currentTimeMillis(),
            confirmed = true,
            keyringSubject = session.account?.subject?.ifBlank { null },
            keyringOrgId = session.account?.orgId?.ifBlank { null },
        )

        override fun markWipePersistPending(session: HostedSession, accessEnded: Boolean): Boolean {
            if (accessEnded) appReset.record()
            return preferencesStore.markWipePersistPending(wipeEntryOf(session, WipeStage.COMMITTED, accessEnded))
        }

        override fun keepUnrecordedWipe(session: HostedSession, accessEnded: Boolean) =
            sessionOwner.keepUnrecordedWipe(wipeEntryOf(session, WipeStage.COMMITTED, accessEnded))

        override fun clearWipePersistPending(sessionId: String): Boolean =
            clearWipeMarkerOf(sessionId)

        override fun destroySessionKey(): Boolean = sessionStore.destroySessionKey()

        override fun publishStorageError(session: HostedSession, reason: String) {
            val nsKey = AccountNamespaceKey.of(session.origin, session.profile.id, session.storageNamespace)
            sessionOwner.publishStorageError(reason = reason, sealedAccount = nsKey)
        }

        override fun markVaultWipePending(): Boolean {
            vaultWipePendingInMemory.set(true)
            return preferencesStore.markVaultWipePending()
        }

        override fun removeWipeJournalEntry(sessionId: String): Boolean {
            if (!::wipeJournal.isInitialized || sessionId.isBlank()) return true
            return wipeJournal.removeEntry(sessionId)
        }

        override fun ensureNamespaceCleanBeforeSignIn(session: HostedSession): Boolean {
            val nsKey = AccountNamespaceKey.of(session.origin, session.profile.id, session.storageNamespace)
            val vaultClean = synchronized(sessionOwner.persistenceLock) {
                org.kysecurity.messages.core.session.StartupSessionLoader.drainPendingVaultWipe(
                    isVaultWipePending = { vaultWipePendingInMemory.get() || preferencesStore.isVaultWipePending() },
                    wipeHostedVaultVerified = { wipeHostedVaultDirectly() },
                    clearVaultWipePending = {
                        val cleared = preferencesStore.clearVaultWipePending()
                        if (cleared) vaultWipePendingInMemory.set(false)
                        cleared
                    },
                )
            }
            if (!vaultClean) {
                sessionOwner.publishStorageError(
                    reason = KeyringLifecycle.STORAGE_ERROR_REASON,
                    sealedAccount = nsKey,
                )
                return false
            }
            if (!::wipeJournal.isInitialized) return true
            val clean = WipeJournalExecutor.ensureNamespaceCleanBeforeSignIn(
                journal = wipeJournal,
                key = nsKey,
                wipeStoresVerified = ::wipeJournalEntryStoresVerified,
                inspectStoredSession = ::inspectStoredSessionForJournal,
                clearSessionIfMatches = ::clearSavedSessionOf,
                loadFallbackPendingWipes = { preferencesStore.loadPendingWipes() + sessionOwner.unrecordedWipes() },
                clearFallbackPendingWipe = { sid ->
                    preferencesStore.clearWipePersistPending(sid).also { if (it) sessionOwner.forgetUnrecordedWipe(sid) }
                },
                persistenceLock = sessionOwner.persistenceLock,
            )
            if (!clean) {
                sessionOwner.publishStorageError(
                    reason = KeyringLifecycle.STORAGE_ERROR_REASON,
                    sealedAccount = nsKey,
                )
            }
            return clean
        }

        override fun recordWipeCommitted(session: HostedSession, accessEnded: Boolean): Boolean {
            if (!::wipeJournal.isInitialized || session.sessionId.isBlank()) return true
            val entry = wipeEntryOf(session, WipeStage.INTENDED, accessEnded)
            return wipeJournal.recordIntended(entry) && wipeJournal.promoteToCommitted(session.sessionId)
        }

        override fun isWipeRecorded(session: HostedSession): Boolean {
            if (!::wipeJournal.isInitialized || session.sessionId.isBlank()) return false
            return (wipeJournal.committedEntries() + preferencesStore.loadPendingWipes()).any { it.sessionId == session.sessionId }
        }

        override suspend fun verify(
            session: HostedSession,
            scope: KeyringSubkeyScope,
            subkey: ByteArray,
            fence: WriteFence,
            again: Boolean,
        ): VerifyOutcome = ChatKeyringCrypto.verify(
            fence = fence,
            open = {
                val locks = storeLocksFor(session.origin, session.profile.id, session.storageNamespace)
                CryptoEngine.open(
                    userId = session.profile.id,
                    server = HttpKeyServerClient(authApi, session.origin, session.token, session.pin),
                    storage = FencedCryptoStorage(
                        AndroidCryptoStorage(this@KyMessagesApp, session.origin, session.profile.id, session.storageNamespace),
                        fence,
                    ),
                    publish = false,
                    storageLock = locks.cryptoLock,
                    beforeAcquireStorageLock = { locks.assertCanAcquireCryptoLock() },
                ).also { verifyRestoring.value = it.restoring }
            },
            scope = scope,
            subkey = subkey,
            again = again,
            usedBefore = { firstUseQuestion.ask(fence, session.profile.run { username.ifBlank { displayName } }) },
        )

        override fun isTakenOffDeviceList(session: HostedSession): Boolean {
            val (origin, user, ns) = Triple(session.origin, session.profile.id, session.storageNamespace)
            if (!AndroidCryptoStorage.hasStoredData(filesDir, origin, user, ns)) return false
            return storeLocksFor(origin, user, ns).cryptoLock.withLock {
                AndroidCryptoStorage(this@KyMessagesApp, origin, user, ns).load().takenOff != null
            }
        }

        override fun prepare(session: HostedSession) {
            val account = session.toStoredAccount()
            hosted.prepare(HostedEngine(accountEngineKey(account), buildEngine(account)))
        }

        override fun publish() {
            hosted.publish()
            val current = signInController.account.value
            if (current != null && current.hostedKeyring) {
                signInController.publishHostedAccount(current, hostedReady = true)
                UnreadPollScheduler.schedule(this@KyMessagesApp)
                if (::nativePushRegistrar.isInitialized) {
                    nativePushRegistrar.ensureRegistered(current, isHostedReady = true)
                }
            }
        }

        override fun unpublish() {
            PendingDeclineJobService.cancel(this@KyMessagesApp)
            hosted.unpublish()
            cancelInFlightAttachmentExports()
            signInController.markHostedInactive()
        }

        override fun onEndedAccountErased() = endedAccountErased()

        override fun wipeLocalStores(session: HostedSession) {
            val ok = wipeLocalStoresVerified(session)
            if (!ok) {
                publishStorageError(session, "Could not verify local data cleanup. Unlock your device and tap Retry.")
            }
        }

        override fun wipeLocalStoresVerified(session: HostedSession): Boolean {
            if (::messageNotifier.isInitialized) messageNotifier.showUnreadSummary(0)
            cancelInFlightAttachmentExports()
            clearInFlightUiState(clearDrafts = true)
            if (::ringController.isInitialized) {
                ringController.onEpochBump(session.identity, wipeAllStorage = true)
            }
            if (::nativePushRegistrar.isInitialized) {
                nativePushRegistrar.unregisterAndClear(session.toStoredAccount(), unregisterProvider = true)
            }
            val nsKey = AccountNamespaceKey.of(session.origin, session.profile.id, session.storageNamespace)
            val storedCheck = inspectStoredSessionForJournal().forRemovalOf(session.sessionId)
            if (storedCheck is StoredSessionCheck.Unreadable) {
                sessionOwner.publishStorageError(
                    reason = "Could not verify local data cleanup while saved session is unreadable. Unlock your device and tap Retry.",
                    sealedAccount = nsKey,
                )
                return false
            }
            if (storedCheck is StoredSessionCheck.Present &&
                storedCheck.namespaceKey == nsKey &&
                session.sessionId.isNotBlank() &&
                storedCheck.sessionId != session.sessionId
            ) {
                // Out-of-date wipe for a namespace now owned by a newer live session: never delete stores.
                return true
            }
            val verified = wipeAccountStoresVerified(
                origin = session.origin,
                userId = session.profile.id,
                storageNamespace = session.storageNamespace,
                hostedKeyring = true,
                keepOrdinaryStores = WipeJournalExecutor.ordinaryStoresInUse(nsKey, session.sessionId, storedCheck),
            )
            if (!verified) {
                sessionOwner.publishStorageError(
                    reason = "Could not verify local data cleanup. Unlock your device and tap Retry.",
                    sealedAccount = nsKey,
                )
            }
            return verified
        }

        override fun enqueueServerLogout(origin: String, pin: String?, token: String): Boolean {
            if (!::pendingLogoutQueue.isInitialized) return false
            return pendingLogoutQueue.enqueue(origin, pin, token)
        }

        override fun enqueueServerLogoutResult(
            origin: String,
            pin: String?,
            token: String,
        ): HostedAppPort.LogoutEnqueueResult {
            if (!::pendingLogoutQueue.isInitialized) return HostedAppPort.LogoutEnqueueResult.UNSUPPORTED
            return if (pendingLogoutQueue.enqueue(origin, pin, token)) {
                HostedAppPort.LogoutEnqueueResult.QUEUED
            } else {
                HostedAppPort.LogoutEnqueueResult.QUEUE_FULL
            }
        }
    }

    internal data class TestHarnessBackup(val authApi: AuthApi, val keyring: KeyringLifecycle, val signInController: SignInController)

    /** Swaps in a test server and vault, rebuilding the lifecycle around [restored]. */
    internal fun installTestHarness(
        testAuthApi: AuthApi,
        testVault: SubkeyVault,
        restored: StoredAccount?,
        testPort: HostedAppPort = hostedPort,
        testCallbackHosts: Set<String>? = null,
    ): TestHarnessBackup {
        val backup = TestHarnessBackup(authApi, keyring, signInController)
        clearChatEngine()
        authApi = testAuthApi
        if (testCallbackHosts == null) install(testVault, restored, testPort) else install(testVault, restored, testPort, testCallbackHosts)
        return backup
    }

    internal fun restoreTestHarness(backup: TestHarnessBackup) {
        clearChatEngine()
        authApi = backup.authApi
        keyring = backup.keyring
        signInController = backup.signInController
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
     * D1 opt-in toggle. Refuses when the device has no screen lock. The lifecycle stores the new
     * policy and wipes the old cache, so the next unlock wraps the subkey under the new policy.
     */
    fun setRequireDeviceLockForKeyring(required: Boolean): Boolean {
        if (required && !DeviceLockAuthenticator.canAuthenticate(this)) return false
        if (preferencesStore.requireDeviceLockForKeyring() == required) return true
        keyring.changeDeviceLockPolicy { preferencesStore.setRequireDeviceLockForKeyring(required) }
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
     * [org.kysecurity.messages.notifications.UnreadPollJobService], fenced on [sessionOwner] epoch.
     * While the account is paused or locked it only asks whether the account still has access, so a
     * disabled account is erased without anybody opening the app. The job lasts until the answers
     * are in: after it, Android may stop the process.
     */
    fun launchBackgroundUnreadPoll(onFinished: () -> Unit): Job = appScope.launch {
        try {
            if (appReset.owed) {
                startOwedReset()?.join()
                return@launch
            }
            val snap = sessionOwner.current()
            val active = snap.account
            if (active == null || active.authMode == AuthMode.DEMO) {
                // After a storage error the account is still here, and its end must still be noticed.
                if (snap.access == AccessState.NONE) UnreadPollScheduler.cancel(this@KyMessagesApp)
                return@launch
            }
            if (!snap.isActive) {
                if (snap.access == AccessState.PAUSED) messageNotifier.showUnreadSummary(0)
                withTimeoutOrNull(ACCESS_CHECK_LIMIT_MS) {
                    if (active.hostedKeyring) keyring.checkAccess() else signInController.checkAccess()
                }
                return@launch
            }
            val startEpoch = snap.accessEpoch
            val unread = runCatching {
                chatEngineFor(active, expectedEpoch = startEpoch).pollUnreadNotificationCount()
            }.getOrNull()
            withTimeoutOrNull(ACCESS_CHECK_LIMIT_MS) {
                if (active.hostedKeyring) keyring.awaitChecks() else signInController.awaitChecks()
            }
            if (unread == null) return@launch
            // Centralized epoch check inside MessageNotifier drops the notification if paused/switched.
            messageNotifier.showUnreadSummary(unread, expectedEpoch = startEpoch)
        } finally {
            onFinished()
        }
    }

    internal fun hasAnyCachedChatEngineForTest(): Boolean = ordinary.current() != null || hosted.current() != null

    /** An ordinary session's engine and the call manager built on it, closed together. */
    private class OrdinaryEngine(val engine: ChatEngine) {
        var callManager: CallManager? = null
    }

    private val ordinary = GatedEngineCache<OrdinaryEngine> { o ->
        o.callManager?.close()
        o.engine.close()
        clearInFlightUiState(clearDrafts = false)
    }

    private fun accountEngineKey(account: StoredAccount): String =
        "${account.origin}\n${account.userId}\n${account.storageNamespace}\n${account.sessionId}\n${account.sessionToken.hashCode()}"

    /**
     * Live [AccountSessionOwner] check for ordinary engines: prevents a callback still holding a
     * stale pre-pause [StoredAccount] copy from rebuilding an engine after pause or sign-out.
     */
    private fun ordinaryEngineAllowed(account: StoredAccount, expectedEpoch: Long? = null): Boolean {
        val snap = sessionOwner.current()
        if (!snap.isActive) return false
        if (expectedEpoch != null && snap.accessEpoch != expectedEpoch) return false
        val live = snap.account ?: return false
        if (live.hostedKeyring) return false
        if (live.sessionId.isNotBlank() && account.sessionId.isNotBlank() && live.sessionId != account.sessionId) {
            return false
        }
        return KeyringOriginPolicy.normalizeOrigin(live.origin) == KeyringOriginPolicy.normalizeOrigin(account.origin) &&
            live.userId == account.userId &&
            live.sessionToken == account.sessionToken &&
            live.keyringClassified &&
            !preferencesStore.keyringOrigins.isKeyring(live.origin) &&
            !live.reauthRequired &&
            live.pendingRevocationEndpoint.isNullOrBlank()
    }

    /**
     * Single shared session access check backed by [sessionOwner].
     */
    fun isSessionAccessAllowed(account: StoredAccount, expectedEpoch: Long? = null): Boolean {
        if (account.authMode == AuthMode.DEMO) return true
        val snap = sessionOwner.current()
        if (!snap.isActive) return false
        if (expectedEpoch != null && snap.accessEpoch != expectedEpoch) return false
        val live = snap.account ?: return false
        return KeyringOriginPolicy.normalizeOrigin(live.origin) == KeyringOriginPolicy.normalizeOrigin(account.origin) &&
            live.userId == account.userId &&
            (live.sessionId.isBlank() || account.sessionId.isBlank() || live.sessionId == account.sessionId)
    }

    /** The hosted session's engine and the call manager built on it, published together. */
    private class HostedEngine(val key: String, val engine: ChatEngine) {
        var callManager: CallManager? = null
    }

    /**
     * Hosted engines live only here. The lifecycle prepares one before Ready, publishes it after,
     * and unpublishes it on leaving Ready; lookups read only the published reference, so they can
     * never see an engine that is not Ready or that unpublish has started to close.
     */
    private val hosted = PublishedEngine<HostedEngine> { h ->
        try {
            h.callManager?.close()
        } finally {
            h.engine.close()
        }
        clearInFlightUiState(clearDrafts = false)
    }

    private fun liveHosted(account: StoredAccount, expectedEpoch: Long? = null): HostedEngine? {
        if (!isSessionAccessAllowed(account, expectedEpoch)) return null
        return hosted.current()?.takeIf { it.key == accountEngineKey(account) }
    }

    /**
     * Lock-free lookup of an already initialized [ChatEngine] for [account]; returns `null`
     * on a cache miss or whenever [sessionOwner] is not [AccessState.ACTIVE].
     */
    fun peekChatEngine(account: StoredAccount, expectedEpoch: Long? = null): ChatEngine? {
        if (account.hostedKeyring) return liveHosted(account, expectedEpoch)?.engine
        if (!ordinaryEngineAllowed(account, expectedEpoch)) return null
        return ordinary.peek(accountEngineKey(account))?.engine
    }

    fun peekCallManager(account: StoredAccount, expectedEpoch: Long? = null): CallManager? {
        if (account.hostedKeyring) return liveHosted(account, expectedEpoch)?.callManager
        if (!ordinaryEngineAllowed(account, expectedEpoch)) return null
        return ordinary.peek(accountEngineKey(account))?.callManager
    }

    fun callManagerFor(account: StoredAccount, engine: ChatEngine, expectedEpoch: Long? = null): CallManager {
        val key = accountEngineKey(account)
        if (account.hostedKeyring) {
            return hosted.withLive { h ->
                check(isSessionAccessAllowed(account, expectedEpoch)) { "Session is not active." }
                check(h.key == key && h.engine === engine) { "Hosted keyring must reach Ready before constructing CallManager." }
                h.callManager ?: newCallManager(account, engine).also { h.callManager = it }
            } ?: error("Hosted keyring must reach Ready before constructing CallManager.")
        }
        return ordinary.withLive(key, { ordinaryEngineAllowed(account, expectedEpoch) }) { o ->
            check(o.engine === engine) { "CallManager requested for an engine that is no longer current." }
            o.callManager ?: newCallManager(account, engine).also { o.callManager = it }
        } ?: error(SignInController.PAUSED_REAUTH_REASON)
    }

    private fun newCallManager(account: StoredAccount, engine: ChatEngine) = CallManager(
        appContext = applicationContext,
        account = account,
        authApi = authApi,
        crypto = engine.crypto,
        onSessionCheckRequested = { signInController.triggerSessionCheck() },
    )

    /**
     * The account's engine, gated on live [sessionOwner] state and optional [expectedEpoch].
     */
    fun chatEngineFor(account: StoredAccount, expectedEpoch: Long? = null): ChatEngine {
        if (account.hostedKeyring) {
            return liveHosted(account, expectedEpoch)?.engine
                ?: error("Hosted keyring must reach Ready before using ChatEngine.")
        }
        val liveSnap = sessionOwner.snapshot.value
        if (liveSnap.access == AccessState.PAUSED || liveSnap.access == AccessState.WIPING || liveSnap.access == AccessState.STORAGE_ERROR) {
            error(SignInController.PAUSED_REAUTH_REASON)
        }
        if (!ordinaryEngineAllowed(account, expectedEpoch)) {
            if (liveSnap.access == AccessState.CLASSIFYING) {
                signInController.validateRestoredSession()
                error("Checking whether this server needs keyring sign-in. Try again.")
            }
            error(SignInController.PAUSED_REAUTH_REASON)
        }
        return ordinary.getOrBuild(accountEngineKey(account), { ordinaryEngineAllowed(account, expectedEpoch) }) {
            OrdinaryEngine(buildEngine(account))
        }.engine
    }

    /**
     * Whether the user's own sign-out, which erases a hosted account's stores, may delete keys no
     * backup has. Asks about the same stores as `wipeLocalStoresVerified`; true if it can't tell.
     */
    suspend fun signOutLosesKeys(account: StoredAccount): Boolean = account.hostedKeyring && withContext(Dispatchers.IO) {
        runCatching {
            val keepOrdinary = WipeJournalExecutor.ordinaryStoresInUse(
                AccountNamespaceKey.of(account), account.sessionId, inspectStoredSessionForJournal(),
            )
            WipeJournalExecutor.storesToWipeFor(account.origin, account.storageNamespace, true, keepOrdinary).any { (origin, ns) ->
                AndroidCryptoStorage.hasKeysOnlyHere(filesDir, origin, account.userId, ns)
            }
        }.getOrDefault(true)
    }

    private fun buildEngine(account: StoredAccount): ChatEngine {
        val locks = storeLocksFor(account.origin, account.userId, account.storageNamespace)
        val keyServer = HttpKeyServerClient(authApi, account.origin, account.sessionToken, account.pin)
        val chatApi = HttpChatServerClient(authApi, account.origin, account.sessionToken, account.pin)
        val crypto = CryptoEngine.open(
            userId = account.userId,
            server = keyServer,
            storage = AndroidCryptoStorage(this, account.origin, account.userId, account.storageNamespace),
            publish = false,
            storageLock = locks.cryptoLock,
            beforeAcquireStorageLock = { locks.assertCanAcquireCryptoLock() },
        )
        return ChatEngine(
            userId = account.userId,
            chatApi = chatApi,
            crypto = crypto,
            storage = AndroidChatStorage(this, account.origin, account.userId, account.storageNamespace),
            cacheLock = locks.cacheLock,
            hosted = account.hostedKeyring,
        )
    }

    fun clearChatEngine() {
        hosted.unpublish()
        ordinary.clear()
    }

    @Synchronized
    internal fun clearInFlightUiState(clearDrafts: Boolean = true) {
        val jobsToCancel = inFlightRoomSends.values.toList()
        inFlightRoomSends.clear()
        _sendingRoomIds.value = emptySet()
        _pendingRecoveryKey.value = null
        _pendingQrVerification.value = PendingQrVerification()
        if (clearDrafts) {
            draftStore.clearAll()
        }
        jobsToCancel.forEach { it.cancel() }
    }

    companion object {
        /** A background job waits this long for the server's word on the account; the next one asks again. */
        private const val ACCESS_CHECK_LIMIT_MS = 60_000L

        private const val RESET_WAITS = 10
        private const val RESET_WAIT_MS = 1_000L
        private const val RESET_UNREGISTER_MS = 3_000L
        /** Long enough to read why the app closes. */
        private const val RESET_READ_MS = 4_000L
        private const val RESET_END_MS = 5_000L

        /** Routes whose 403 means the session itself was refused (spec §4). */
        val SESSION_PATHS = setOf("/api/auth/me", "/api/v1/suite/apps", "/api/v1/bootstrap", "/api/v1/ws")
    }
}

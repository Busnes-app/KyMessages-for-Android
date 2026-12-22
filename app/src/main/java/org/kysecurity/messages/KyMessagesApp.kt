package org.kysecurity.messages

import android.app.Application
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import android.util.Log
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
import org.kysecurity.messages.keyring.AndroidAppLinkPreflight
import org.kysecurity.messages.keyring.AuthApiKeyringServer
import org.kysecurity.messages.keyring.ChatKeyringCrypto
import org.kysecurity.messages.keyring.DeviceLockAuthenticator
import org.kysecurity.messages.keyring.FencedCryptoStorage
import org.kysecurity.messages.keyring.GatedEngineCache
import org.kysecurity.messages.keyring.KeyringClassifier
import org.kysecurity.messages.keyring.ServerMode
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
import org.kysecurity.messages.storage.PendingLogoutStore
import org.kysecurity.messages.storage.PreferencesStore
import org.kysecurity.messages.storage.SessionStore
import org.kysecurity.messages.storage.StoredAccount
import java.io.ByteArrayOutputStream
import java.lang.ref.WeakReference
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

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
    private val ordinaryRingEpoch = java.util.concurrent.atomic.AtomicLong(0L)

    @Volatile
    private var demoChatSessionInstance: DemoChatSession? = null
    @Volatile
    private var activeActivityRef: WeakReference<ComponentActivity> = WeakReference(null)
    private val cachedChatEngine: ChatEngine?
        get() = hosted.current()?.engine ?: ordinary.current()?.engine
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
        if (!account.hostedKeyring && account.reauthRequired) {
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
        if (!account.hostedKeyring && account.reauthRequired) {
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
                val (displayName, resolvedMime) = runCatching { resolveDisplayMeta(uri) }
                    .getOrElse { "attachment" to "application/octet-stream" }
                val draftNow = draftStore.draftsFor(accountScope)[roomId] ?: RoomComposerDraft()
                draftStore.update(accountScope, roomId) {
                    draftNow.copy(
                        pendingAttachment = PendingRoomAttachment(
                            uriString = uriString,
                            displayName = displayName,
                            replyToId = replyToId,
                            idempotencyKey = ref,
                        ),
                    )
                }
                _sendingRoomIds.update { it + roomId }
                appScope.async {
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
        messageNotifier = MessageNotifier(this)
        ringStore = SqliteRingStore(this)
        ringNotificationManager = RingNotificationManager(this)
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
        )
        // Local on purpose: only the lifecycle may reach the vault.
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
        install(vault, sessionStore.load()?.restorableFor(BuildConfig.IS_STAGING))
        ringController.onStart()
        val restored = signInController.account.value
        if (restored != null && restored.authMode != AuthMode.DEMO && !restored.hostedKeyring) {
            UnreadPollScheduler.schedule(this)
            if (restored.keyringClassified) {
                nativePushRegistrar.ensureRegistered(restored, isHostedReady = false)
            }
        }
    }

    private fun currentRingSessionAndEpoch(): Pair<SessionIdentity, Long>? {
        val (hostedSession, hostedEpoch) = keyring.currentRingSession()
        if (hostedSession != null) {
            return hostedSession.identity to hostedEpoch
        }
        val ord = signInController.account.value ?: return null
        if (ord.authMode == AuthMode.DEMO || ord.sessionToken.isBlank() || ord.hostedKeyring) return null
        return SessionIdentity(KeyringOriginPolicy.normalizeOrigin(ord.origin), ord.sessionToken) to ordinaryRingEpoch.get()
    }

    private fun resolveRingAuthContext(ringApi: RingApiClient): RingAuthContext {
        val (hostedSession, hostedEpoch) = keyring.currentRingSession()
        if (hostedSession != null) {
            val port = object : RingWakePort {
                override suspend fun claim(wakeId: String): RingClaimResult =
                    ringApi.claimWake(hostedSession.origin, hostedSession.token, wakeId, hostedSession.pin)

                override suspend fun decline(ringId: String): RingDeclineResult =
                    ringApi.declineRing(hostedSession.origin, hostedSession.token, ringId, hostedSession.pin)
            }
            return RingAuthContext.Authorized(
                identity = hostedSession.identity,
                epoch = hostedEpoch,
                pin = hostedSession.pin,
                isHostedKeyring = true,
                port = port,
                onUnauthorized = { status, code, path ->
                    keyring.onRejection(hostedSession.origin, hostedSession.token, status, code, path)
                },
            )
        }
        val inMemoryAccount = signInController.account.value
        val stored = inMemoryAccount
            ?: sessionStore.load()?.restorableFor(BuildConfig.IS_STAGING)
            ?: return RingAuthContext.Refused
        if (stored.authMode == AuthMode.DEMO || stored.sessionToken.isBlank() || stored.reauthRequired) {
            return RingAuthContext.Refused
        }
        val alreadyClassifiedOrdinary = inMemoryAccount != null &&
            stored.keyringClassified &&
            !stored.hostedKeyring &&
            !KeyringOriginPolicy.isProductionOriginBlockedInStaging(stored.origin, BuildConfig.IS_STAGING) &&
            !KeyringOriginPolicy.isPinnedHostedOrigin(stored.origin, BuildConfig.IS_STAGING) &&
            !preferencesStore.keyringOrigins.isKeyring(stored.origin)
        if (!alreadyClassifiedOrdinary) {
            val classifier = KeyringClassifier(
                fetchSettings = { origin, pin -> authApi.fetchSettings(origin, pin) },
                memory = preferencesStore.keyringOrigins,
                stagingEnabled = BuildConfig.IS_STAGING,
            )
            when (classifier.classify(stored.origin, stored.pin)) {
                ServerMode.ORDINARY -> Unit
                ServerMode.KEYRING -> {
                    keyringOwner.adopt(stored.copy(hostedKeyring = true))
                    return RingAuthContext.Refused
                }
                ServerMode.DENIED -> return RingAuthContext.Refused
                ServerMode.UNKNOWN -> return RingAuthContext.TransientUnavailable
            }
        }
        val identity = SessionIdentity(KeyringOriginPolicy.normalizeOrigin(stored.origin), stored.sessionToken)
        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                ringApi.claimWake(stored.origin, stored.sessionToken, wakeId, stored.pin)

            override suspend fun decline(ringId: String): RingDeclineResult =
                ringApi.declineRing(stored.origin, stored.sessionToken, ringId, stored.pin)
        }
        return RingAuthContext.Authorized(
            identity = identity,
            epoch = ordinaryRingEpoch.get(),
            pin = stored.pin,
            isHostedKeyring = false,
            port = port,
            onUnauthorized = { status, _, _ ->
                if (status == 401) {
                    // Invariant 6: a mid-session 401 does not sign out ordinary/self-hosted sessions.
                    // Stop any active ring for this identity fail-closed without unregistering
                    // FCM/UnifiedPush (full push teardown runs on clearSession).
                    ordinaryRingEpoch.incrementAndGet()
                    ringController.onEpochBump(identity, wipeAllStorage = false)
                }
            },
        )
    }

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
        )
        signInController = SignInController(
            authApi = authApi,
            loadSession = { restored },
            saveSession = {
                sessionStore.save(it)
                if (it.reauthRequired) {
                    UnreadPollScheduler.cancel(this)
                } else {
                    UnreadPollScheduler.schedule(this)
                    if (::nativePushRegistrar.isInitialized && !it.hostedKeyring && it.keyringClassified) {
                        nativePushRegistrar.ensureRegistered(it, isHostedReady = false)
                    }
                }
            },
            clearSession = {
                val prev = signInController.account.value
                ordinaryRingEpoch.incrementAndGet()
                if (::ringController.isInitialized) {
                    ringController.onEpochBump(identity = null, wipeAllStorage = true)
                }
                if (::nativePushRegistrar.isInitialized) {
                    nativePushRegistrar.unregisterAndClear(prev, unregisterProvider = true)
                }
                UnreadPollScheduler.cancel(this)
                clearChatEngine()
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
                UnreadPollScheduler.cancel(this)
                if (::messageNotifier.isInitialized) {
                    messageNotifier.showUnreadSummary(0)
                }
                // PAUSED closes the running ordinary engine and clears decrypted content from
                // memory while preserving encrypted stores on disk and unsent drafts in memory.
                ordinary.clear()
                clearInFlightUiState(clearDrafts = false)
                ordinaryRingEpoch.incrementAndGet()
                if (::ringController.isInitialized) {
                    ringController.onEpochBump(
                        SessionIdentity(KeyringOriginPolicy.normalizeOrigin(paused.origin), paused.sessionToken),
                        wipeAllStorage = false,
                    )
                }
            },
            wipeOrdinaryLocalStores = { revoked ->
                // Engine and all writers are already closed by clearSession() before this runs.
                val accountLockKey = "${revoked.origin}\n${revoked.userId}"
                val cacheLock = accountCacheLocks.computeIfAbsent(accountLockKey) { ReentrantLock() }
                val cryptoLock = cryptoLockFor(revoked.origin, revoked.userId)
                cryptoLock.lock()
                try {
                    cacheLock.lock()
                    try {
                        AndroidCryptoStorage.wipe(this, revoked.origin, revoked.userId)
                        AndroidChatStorage.wipe(this, revoked.origin, revoked.userId)
                    } finally {
                        cacheLock.unlock()
                    }
                } finally {
                    cryptoLock.unlock()
                }
            },
            onBeforeAccountChange = { previous, next ->
                val prevScope = draftScopeFor(previous)
                val nextScope = draftScopeFor(next)
                if (prevScope != nextScope) {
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
        )
        if (restored?.hostedKeyring == true) keyring.refreshProfile()
    }

    /** The sign-in controller's view of the lifecycle; hosted sessions are owned there. */
    private val keyringOwner = object : HostedSessionOwner {
        override fun onRejection(rejection: AuthenticatedRejection) = keyring.onRejection(
            origin = rejection.origin,
            token = rejection.bearerToken,
            statusCode = rejection.statusCode,
            errorCode = rejection.errorCode,
            path = rejection.path,
        )

        override fun signOut() = keyring.signOut()

        override fun adopt(account: StoredAccount) {
            // Leaving ordinary mode, atomically with any ordinary build: remember the origin as
            // keyring, close the engine, and wipe the ordinary E2EE and chat state it persisted.
            // Only then may the keyring session start.
            ordinary.closeForKeyring(
                markKeyring = { preferencesStore.keyringOrigins.remember(account.origin) },
                wipe = {
                    AndroidCryptoStorage.wipe(this@KyMessagesApp, account.origin, account.userId)
                    AndroidChatStorage.wipe(this@KyMessagesApp, account.origin, account.userId)
                },
            )
            keyring.adoptSession(account.toHostedSession())
        }
    }

    /** Chat's half of the lifecycle. Every method but [HostedAppPort.verify] runs on the lifecycle's thread. */
    private val hostedPort = object : HostedAppPort {
        override fun persistSession(session: HostedSession) {
            preferencesStore.keyringOrigins.remember(session.origin)
            val stored = session.toStoredAccount()
            sessionStore.save(stored)
            signInController.publishHostedAccount(stored)
        }

        override fun clearSession() {
            if (signInController.account.value?.hostedKeyring == false) return
            clearInFlightUiState(clearDrafts = true)
            sessionStore.clear()
            signInController.publishHostedAccount(null)
        }

        override suspend fun verify(
            session: HostedSession,
            scope: KeyringSubkeyScope,
            subkey: ByteArray,
            fence: WriteFence,
        ): VerifyOutcome = ChatKeyringCrypto.verify(
            fence = fence,
            open = {
                CryptoEngine.open(
                    userId = session.profile.id,
                    server = HttpKeyServerClient(authApi, session.origin, session.token, session.pin),
                    storage = FencedCryptoStorage(AndroidCryptoStorage(this@KyMessagesApp, session.origin, session.profile.id), fence),
                    publish = false,
                    storageLock = cryptoLockFor(session.origin, session.profile.id),
                )
            },
            scope = scope,
            subkey = subkey,
        )

        override fun prepare(session: HostedSession) {
            val account = session.toStoredAccount()
            hosted.prepare(HostedEngine(accountEngineKey(account), buildEngine(account)))
        }

        override fun publish() {
            hosted.publish()
            UnreadPollScheduler.schedule(this@KyMessagesApp)
            val current = signInController.account.value
            if (current != null && current.hostedKeyring && ::nativePushRegistrar.isInitialized) {
                nativePushRegistrar.ensureRegistered(current, isHostedReady = true)
            }
        }

        override fun unpublish() {
            UnreadPollScheduler.cancel(this@KyMessagesApp)
            hosted.unpublish()
        }

        override fun wipeLocalStores(session: HostedSession) {
            clearInFlightUiState(clearDrafts = true)
            if (::ringController.isInitialized) {
                ringController.onEpochBump(session.identity, wipeAllStorage = true)
            }
            if (::nativePushRegistrar.isInitialized) {
                nativePushRegistrar.unregisterAndClear(session.toStoredAccount(), unregisterProvider = true)
            }
            AndroidCryptoStorage.wipe(this@KyMessagesApp, session.origin, session.profile.id)
            AndroidChatStorage.wipe(this@KyMessagesApp, session.origin, session.profile.id)
        }

        override fun enqueueServerLogout(origin: String, pin: String?, token: String): Boolean {
            if (!::pendingLogoutQueue.isInitialized) return false
            pendingLogoutQueue.enqueue(origin, pin, token)
            return true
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
     * [org.kysecurity.messages.notifications.UnreadPollJobService].
     */
    fun launchBackgroundUnreadPoll(onFinished: () -> Unit): Job = appScope.launch {
        try {
            val active = signInController.account.value
                // Straight from disk: never trusted as classified, so it can't open an engine here.
                ?: sessionStore.load()?.restorableFor(BuildConfig.IS_STAGING)?.takeIf { !it.hostedKeyring }?.copy(keyringClassified = false)
            if (active == null || active.authMode == AuthMode.DEMO) {
                if (active == null) UnreadPollScheduler.cancel(this@KyMessagesApp)
                return@launch
            }
            if (!HostedKeyringAccessGate.allowBackgroundSync(
                    hostedKeyring = active.hostedKeyring,
                    unverifiedBuild = active.keyringUnverifiedBuild,
                    keyringState = keyring.state.value,
                    reauthRequired = active.reauthRequired || !active.pendingRevocationEndpoint.isNullOrBlank(),
                )
            ) {
                if (active.reauthRequired || !active.pendingRevocationEndpoint.isNullOrBlank()) {
                    UnreadPollScheduler.cancel(this@KyMessagesApp)
                    messageNotifier.showUnreadSummary(0)
                }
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
        "${account.origin}\n${account.userId}\n${account.sessionToken.hashCode()}"

    private fun cryptoLockFor(origin: String, userId: String): ReentrantLock =
        accountCryptoLocks.computeIfAbsent("$origin\n$userId") { ReentrantLock() }

    /** An ordinary engine needs an unpaused, classified session on an origin never seen in keyring mode. */
    private fun ordinaryEngineAllowed(account: StoredAccount): Boolean =
        !account.reauthRequired &&
            account.pendingRevocationEndpoint.isNullOrBlank() &&
            account.keyringClassified &&
            !preferencesStore.keyringOrigins.isKeyring(account.origin)

    /**
     * Single shared session access check used by Activity entry points (app shell, notifications,
     * deep links, attachments, calls) and background workers.
     */
    fun isSessionAccessAllowed(account: StoredAccount): Boolean {
        if (account.authMode == AuthMode.DEMO) return true
        val gate = HostedKeyringAccessGate.evaluate(
            hostedKeyring = account.hostedKeyring,
            unverifiedBuild = account.keyringUnverifiedBuild,
            keyringState = keyring.state.value,
            reauthRequired = account.reauthRequired || !account.pendingRevocationEndpoint.isNullOrBlank(),
        )
        if (gate != SessionShellGate.ALLOW_APP_SHELL) return false
        return account.hostedKeyring || ordinaryEngineAllowed(account)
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
        h.callManager?.close()
        h.engine.close()
        clearInFlightUiState(clearDrafts = false)
    }

    private fun liveHosted(account: StoredAccount): HostedEngine? =
        hosted.current()?.takeIf { it.key == accountEngineKey(account) }

    /**
     * Lock-free lookup of an already initialized [ChatEngine] for [account]; returns `null`
     * on a cache miss or whenever a hosted keyring account is not [KeyringUiState.Ready].
     */
    fun peekChatEngine(account: StoredAccount): ChatEngine? {
        if (account.hostedKeyring) return liveHosted(account)?.engine
        if (!ordinaryEngineAllowed(account)) return null
        return ordinary.peek(accountEngineKey(account))?.engine
    }

    fun peekCallManager(account: StoredAccount): CallManager? {
        if (account.hostedKeyring) return liveHosted(account)?.callManager
        if (!ordinaryEngineAllowed(account)) return null
        return ordinary.peek(accountEngineKey(account))?.callManager
    }

    fun callManagerFor(account: StoredAccount, engine: ChatEngine): CallManager {
        val key = accountEngineKey(account)
        if (account.hostedKeyring) {
            // Same lock as unpublish: a manager attached here is closed with its engine.
            return hosted.withLive { h ->
                check(h.key == key && h.engine === engine) { "Hosted keyring must reach Ready before constructing CallManager." }
                h.callManager ?: newCallManager(account, engine).also { h.callManager = it }
            } ?: error("Hosted keyring must reach Ready before constructing CallManager.")
        }
        // Gated under the cache lock, like the engine build: a flip to keyring stops it.
        return ordinary.withLive(key, { ordinaryEngineAllowed(account) }) { o ->
            check(o.engine === engine) { "CallManager requested for an engine that is no longer current." }
            o.callManager ?: newCallManager(account, engine).also { o.callManager = it }
        } ?: error("Checking whether this server needs keyring sign-in. Try again.")
    }

    private fun newCallManager(account: StoredAccount, engine: ChatEngine) = CallManager(
        appContext = applicationContext,
        account = account,
        authApi = authApi,
        crypto = engine.crypto,
    )

    /**
     * The account's engine. For a hosted keyring account this only returns the engine the
     * lifecycle published at Ready; it never builds one.
     */
    fun chatEngineFor(account: StoredAccount): ChatEngine {
        if (account.hostedKeyring) {
            return liveHosted(account)?.engine ?: error("Hosted keyring must reach Ready before using ChatEngine.")
        }
        if (account.reauthRequired || !account.pendingRevocationEndpoint.isNullOrBlank()) {
            error(SignInController.PAUSED_REAUTH_REASON)
        }
        if (!ordinaryEngineAllowed(account)) {
            // Not yet known, or known to need keyring sign-in: ask again, open nothing.
            signInController.validateRestoredSession()
            error("Checking whether this server needs keyring sign-in. Try again.")
        }
        // Re-checked under the cache lock: a build waiting there while the origin flips to
        // keyring fails instead of producing a fresh ordinary engine.
        return ordinary.getOrBuild(accountEngineKey(account), { ordinaryEngineAllowed(account) }) {
            OrdinaryEngine(buildEngine(account))
        }.engine
    }

    private fun buildEngine(account: StoredAccount): ChatEngine {
        val accountLockKey = "${account.origin}\n${account.userId}"
        val sharedCacheLock = accountCacheLocks.computeIfAbsent(accountLockKey) { ReentrantLock() }
        val keyServer = HttpKeyServerClient(authApi, account.origin, account.sessionToken, account.pin)
        val chatApi = HttpChatServerClient(authApi, account.origin, account.sessionToken, account.pin)
        val crypto = CryptoEngine.open(
            userId = account.userId,
            server = keyServer,
            storage = AndroidCryptoStorage(this, account.origin, account.userId),
            publish = false,
            storageLock = cryptoLockFor(account.origin, account.userId),
        )
        return ChatEngine(
            userId = account.userId,
            chatApi = chatApi,
            crypto = crypto,
            storage = AndroidChatStorage(this, account.origin, account.userId),
            cacheLock = sharedCacheLock,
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
        /** Routes whose 403 means the session itself was refused (spec §4). */
        val SESSION_PATHS = setOf("/api/auth/me", "/api/v1/suite/apps", "/api/v1/bootstrap", "/api/v1/ws")
    }
}

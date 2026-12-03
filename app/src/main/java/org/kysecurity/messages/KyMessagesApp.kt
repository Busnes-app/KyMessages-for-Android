package org.kysecurity.messages

import android.app.Application
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.chat.ChatEngine
import org.kysecurity.messages.core.chat.HttpChatServerClient
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.HttpKeyServerClient
import org.kysecurity.messages.core.crypto.SetupIdentityResult
import org.kysecurity.messages.notifications.MessageNotifier
import org.kysecurity.messages.storage.AndroidChatStorage
import org.kysecurity.messages.storage.AndroidCryptoStorage
import org.kysecurity.messages.storage.PreferencesStore
import org.kysecurity.messages.storage.SessionStore
import org.kysecurity.messages.storage.StoredAccount

data class RoomComposerDraft(
    val text: String = "",
    val replyToId: String? = null,
    val replyToSenderName: String? = null,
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

    private var cachedKey: String? = null
    private var cachedChatEngine: ChatEngine? = null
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

    fun updateRoomDraft(roomId: String, draft: RoomComposerDraft) {
        val next = _roomDrafts.value.toMutableMap()
        if (draft.text.isEmpty() && draft.replyToId == null) {
            next.remove(roomId)
        } else {
            next[roomId] = draft
        }
        _roomDrafts.value = next
    }

    fun clearRoomReplyTarget(roomId: String, replyToId: String?) {
        if (replyToId == null) return
        val current = _roomDrafts.value[roomId] ?: return
        if (current.replyToId == replyToId) {
            updateRoomDraft(roomId, current.copy(replyToId = null, replyToSenderName = null))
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
        signInController = SignInController(
            authApi = authApi,
            loadSession = { sessionStore.load() },
            saveSession = { sessionStore.save(it) },
            clearSession = {
                clearChatEngine()
                sessionStore.clear()
            },
        )
    }

    @Synchronized
    fun chatEngineFor(account: StoredAccount): ChatEngine {
        val key = "${account.origin}\n${account.userId}\n${account.sessionToken.hashCode()}"
        val existing = cachedChatEngine
        if (existing != null && cachedKey == key) return existing
        if (cachedKey != null && cachedKey != key) {
            _pendingRecoveryKey.value = null
            _roomDrafts.value = emptyMap()
        }

        val keyServer = HttpKeyServerClient(authApi, account.origin, account.sessionToken, account.pin)
        val chatApi = HttpChatServerClient(authApi, account.origin, account.sessionToken, account.pin)
        val crypto = CryptoEngine.open(
            userId = account.userId,
            server = keyServer,
            storage = AndroidCryptoStorage(this, account.origin, account.userId),
            publish = false,
        )
        val engine = ChatEngine(
            userId = account.userId,
            chatApi = chatApi,
            crypto = crypto,
            storage = AndroidChatStorage(this, account.origin, account.userId),
        )
        cachedKey = key
        cachedChatEngine = engine
        return engine
    }

    @Synchronized
    fun clearChatEngine() {
        cachedKey = null
        cachedChatEngine = null
        _pendingRecoveryKey.value = null
        _roomDrafts.value = emptyMap()
    }
}

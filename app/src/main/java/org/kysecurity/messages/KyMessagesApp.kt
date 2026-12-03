package org.kysecurity.messages

import android.app.Application
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.chat.ChatEngine
import org.kysecurity.messages.core.chat.HttpChatServerClient
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.HttpKeyServerClient
import org.kysecurity.messages.notifications.MessageNotifier
import org.kysecurity.messages.storage.AndroidChatStorage
import org.kysecurity.messages.storage.AndroidCryptoStorage
import org.kysecurity.messages.storage.PreferencesStore
import org.kysecurity.messages.storage.SessionStore
import org.kysecurity.messages.storage.StoredAccount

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

    // Process-scoped, in-memory-only holder for a newly generated recovery key so screen rotation
    // or activity recreation does not discard it before the user confirms saving it. Never written
    // to savedInstanceState or disk, and cleared on acknowledgement, account switch, or sign-out.
    private val _pendingRecoveryKey = MutableStateFlow<String?>(null)
    val pendingRecoveryKey: StateFlow<String?> = _pendingRecoveryKey.asStateFlow()

    fun setPendingRecoveryKey(key: String?) {
        _pendingRecoveryKey.value = key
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
    }
}

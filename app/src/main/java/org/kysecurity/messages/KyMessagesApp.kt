package org.kysecurity.messages

import android.app.Application
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.storage.PreferencesStore
import org.kysecurity.messages.storage.SessionStore

class KyMessagesApp : Application() {
    lateinit var sessionStore: SessionStore
        private set
    lateinit var preferencesStore: PreferencesStore
        private set
    lateinit var authApi: AuthApi
        private set
    lateinit var signInController: SignInController
        private set

    override fun onCreate() {
        super.onCreate()
        sessionStore = SessionStore(this)
        preferencesStore = PreferencesStore(this)
        authApi = DeviceTls.authApi()
        signInController = SignInController(
            authApi = authApi,
            loadSession = { sessionStore.load() },
            saveSession = { sessionStore.save(it) },
            clearSession = { sessionStore.clear() },
        )
    }
}

package org.kysecurity.messages.ring

import android.content.Intent
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import org.kysecurity.messages.KyMessagesApp
import org.kysecurity.messages.core.ring.RingProtocol

/**
 * Play-only FCM wake receiver (`2026-12-11-android-call-ringing-design.md` §5.2).
 * Declared `exported="false"`, `directBootAware="false"` in `src/play/AndroidManifest.xml`.
 */
class KyFirebaseMessagingService : FirebaseMessagingService() {
    /** Without this, the library shows a push that carries a notification by itself while the app is in the background. */
    override fun handleIntent(intent: Intent) {
        intent.extras?.keySet().orEmpty().filter(RingProtocol::isPushNotificationField).forEach(intent::removeExtra)
        super.handleIntent(intent)
    }

    override fun onMessageReceived(message: RemoteMessage) {
        val wakeId = RingProtocol.parseWakeMap(message.data) ?: return
        val app = applicationContext as? KyMessagesApp ?: return
        if (app.appReset.owed) return
        app.ringController.onWakeReceived(wakeId)
    }

    override fun onNewToken(token: String) {
        val app = applicationContext as? KyMessagesApp ?: return
        if (app.appReset.owed) return
        app.nativePushRegistrar.onNewFcmToken(token)
    }
}

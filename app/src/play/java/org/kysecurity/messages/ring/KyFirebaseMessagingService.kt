package org.kysecurity.messages.ring

import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import org.kysecurity.messages.KyMessagesApp
import org.kysecurity.messages.core.ring.RingProtocol

/**
 * Play-only FCM wake receiver (`2026-12-11-android-call-ringing-design.md` §5.2).
 * Declared `exported="false"`, `directBootAware="false"` in `src/play/AndroidManifest.xml`.
 */
class KyFirebaseMessagingService : FirebaseMessagingService() {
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

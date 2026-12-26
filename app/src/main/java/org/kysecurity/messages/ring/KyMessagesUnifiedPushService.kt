package org.kysecurity.messages.ring

import org.kysecurity.messages.KyMessagesApp
import org.kysecurity.messages.core.ring.RingProtocol
import org.unifiedpush.android.connector.FailedReason
import org.unifiedpush.android.connector.PushService
import org.unifiedpush.android.connector.data.PushEndpoint
import org.unifiedpush.android.connector.data.PushMessage

/**
 * UnifiedPush receiver for F-Droid, GitHub, and optional Play installs
 * (`2026-12-11-android-call-ringing-design.md` §3, §5.2).
 *
 * Security invariant: drops any payload unless `message.decrypted` is true (RFC 8291 decrypted
 * under this install's keys from the registered distributor) and matches `{"w":"<43 chars>"}`
 * within [RingProtocol.MAX_WAKE_PAYLOAD_BYTES].
 */
class KyMessagesUnifiedPushService : PushService() {

    override fun onMessage(message: PushMessage, instance: String) {
        if (!message.decrypted) return
        val wakeId = RingProtocol.parseWakePayload(message.content) ?: return
        val app = applicationContext as? KyMessagesApp ?: return
        if (app.appReset.owed) return
        app.ringController.onWakeReceived(wakeId)
    }

    override fun onNewEndpoint(endpoint: PushEndpoint, instance: String) {
        val pubKey = endpoint.pubKeySet?.pubKey ?: return
        val auth = endpoint.pubKeySet?.auth ?: return
        val app = applicationContext as? KyMessagesApp ?: return
        if (app.appReset.owed) return
        app.nativePushRegistrar.onNewUnifiedPushEndpoint(
            endpointUrl = endpoint.url,
            p256dh = pubKey,
            auth = auth,
        )
    }

    override fun onRegistrationFailed(reason: FailedReason, instance: String) = Unit

    override fun onUnregistered(instance: String) {
        val app = applicationContext as? KyMessagesApp ?: return
        app.nativePushRegistrar.clearLocalRegistrationCache()
    }
}

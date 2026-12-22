package org.kysecurity.messages.ring

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.kysecurity.messages.KyMessagesApp

/**
 * Handles the notification **Decline** action in the background (`goAsync()`) without starting
 * an Activity or requiring device unlock (`2026-12-11-android-call-ringing-design.md` §5.2, §5.4).
 * Declared `exported="false"`, `directBootAware="false"`.
 */
class RingActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != RingNotificationManager.ACTION_DECLINE_BROADCAST) return
        val handle = intent.getStringExtra(RingNotificationManager.EXTRA_RING_HANDLE) ?: return
        val app = context.applicationContext as? KyMessagesApp ?: return
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                app.ringController.onDeclineByHandle(handle)
            } finally {
                pending.finish()
            }
        }
    }
}

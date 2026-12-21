package org.kysecurity.messages.ring

import android.app.Notification
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import androidx.core.content.IntentCompat

/**
 * Foreground service (`foregroundServiceType="phoneCall"`) holding incoming-call ringing active
 * while a ring is live (`2026-12-11-android-call-ringing-design.md` §5.2, §5.5).
 * Declared `exported="false"`, `directBootAware="false"`.
 */
class RingForegroundService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val notifId = intent?.getIntExtra(EXTRA_NOTIFICATION_ID, 0) ?: 0
        val notification = intent?.let {
            IntentCompat.getParcelableExtra(it, EXTRA_NOTIFICATION, Notification::class.java)
        }
        if (notifId == 0 || notification == null) {
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(notifId, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_PHONE_CALL)
        return START_NOT_STICKY
    }

    companion object {
        private const val EXTRA_NOTIFICATION_ID = "notif_id"
        private const val EXTRA_NOTIFICATION = "notification"

        fun start(context: Context, notificationId: Int, notification: Notification): Boolean {
            val intent = Intent(context, RingForegroundService::class.java)
                .putExtra(EXTRA_NOTIFICATION_ID, notificationId)
                .putExtra(EXTRA_NOTIFICATION, notification)
            return runCatching { context.startForegroundService(intent) }.isSuccess
        }

        fun stop(context: Context) {
            runCatching { context.stopService(Intent(context, RingForegroundService::class.java)) }
        }
    }
}

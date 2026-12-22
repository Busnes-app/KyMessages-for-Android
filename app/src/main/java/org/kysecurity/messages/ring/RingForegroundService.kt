package org.kysecurity.messages.ring

import android.app.Notification
import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.IBinder
import androidx.core.content.IntentCompat
import org.kysecurity.messages.KyMessagesApp
import org.kysecurity.messages.core.ring.RingForegroundServiceLogic
import org.kysecurity.messages.core.ring.RingNotificationCoordinator

/**
 * Foreground service (`foregroundServiceType="phoneCall"`) holding incoming-call ringing active
 * while a ring is live (`2026-12-11-android-call-ringing-design.md` §5.2, §5.5).
 * Declared `exported="false"`, `directBootAware="false"`.
 */
class RingForegroundService : Service() {
    private var currentForegroundNotificationId: Int = 0

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val generation = intent?.getLongExtra(EXTRA_FG_GENERATION, 0L) ?: 0L
        val localHandle = intent?.getStringExtra(EXTRA_RING_HANDLE)
        val intentNotification = intent?.let {
            IntentCompat.getParcelableExtra(it, EXTRA_NOTIFICATION, Notification::class.java)
        }
        val app = application as? KyMessagesApp
        val coordinator = app?.ringNotificationCoordinatorOrNull()
        val notifManager = app?.ringNotificationManagerOrNull() ?: RingNotificationManager(this)
        val systemNm = getSystemService(NotificationManager::class.java)

        RingForegroundServiceLogic.handleStartCommand(
            coordinator = coordinator,
            generation = generation,
            localHandle = localHandle,
            hasIntentNotification = intentNotification != null,
            startId = startId,
            stalePlaceholderNotificationId = STALE_PLACEHOLDER_NOTIFICATION_ID,
            actions = object : RingForegroundServiceLogic.ServiceActions {
                override var currentForegroundNotificationId: Int
                    get() = this@RingForegroundService.currentForegroundNotificationId
                    set(value) {
                        this@RingForegroundService.currentForegroundNotificationId = value
                    }

                override fun startForegroundLive(
                    notificationId: Int,
                    delivery: RingNotificationCoordinator.ForegroundDelivery,
                ) {
                    val notification = if (delivery.handleRotated || intentNotification == null) {
                        notifManager.buildIncomingCallNotification(
                            record = delivery.record,
                            localHandle = delivery.localHandle,
                            onlyAlertOnce = true,
                            attachFullScreen = false,
                        )
                    } else {
                        intentNotification
                    }
                    startForeground(
                        notificationId,
                        notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_PHONE_CALL,
                    )
                }

                override fun startForegroundNeutralPlaceholder() {
                    startForeground(
                        STALE_PLACEHOLDER_NOTIFICATION_ID,
                        notifManager.buildStaleForegroundPlaceholderNotification(),
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_PHONE_CALL,
                    )
                }

                override fun stopForegroundRemove() {
                    stopForeground(STOP_FOREGROUND_REMOVE)
                }

                override fun cancelNotification(notificationId: Int) {
                    systemNm?.cancel(notificationId)
                }

                override fun stopSelfForStart(startId: Int) {
                    stopSelf(startId)
                }
            },
        )
        completedStartCommandsForTest.incrementAndGet()
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        currentForegroundNotificationId = 0
        (application as? KyMessagesApp)?.ringNotificationCoordinatorOrNull()?.onForegroundServiceDestroyed()
        super.onDestroy()
    }

    companion object {
        private const val EXTRA_NOTIFICATION_ID = "notif_id"
        private const val EXTRA_NOTIFICATION = "notification"
        private const val EXTRA_FG_GENERATION = "fg_generation"
        private const val EXTRA_RING_HANDLE = "ring_handle"

        /** Reserved ID outside MessageNotifier (1001), CallForegroundService (4102), RingStore, and MissedCalls (9000+). */
        internal const val STALE_PLACEHOLDER_NOTIFICATION_ID = 4199
        internal val completedStartCommandsForTest = java.util.concurrent.atomic.AtomicInteger(0)

        fun start(
            context: Context,
            notificationId: Int,
            notification: Notification,
            generation: Long,
            localHandle: String,
        ): Boolean {
            val intent = Intent(context, RingForegroundService::class.java)
                .putExtra(EXTRA_NOTIFICATION_ID, notificationId)
                .putExtra(EXTRA_NOTIFICATION, notification)
                .putExtra(EXTRA_FG_GENERATION, generation)
                .putExtra(EXTRA_RING_HANDLE, localHandle)
            return runCatching { context.startForegroundService(intent) }.isSuccess
        }

        fun stop(context: Context) {
            runCatching { context.stopService(Intent(context, RingForegroundService::class.java)) }
        }
    }
}

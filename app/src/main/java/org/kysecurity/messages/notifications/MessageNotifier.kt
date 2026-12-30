package org.kysecurity.messages.notifications

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.MainActivity
import org.kysecurity.messages.R

/**
 * Displays unread-message notifications containing strictly zero message plaintext,
 * zero sender names, and zero room names — safe on lock screens and compatible across
 * Play, GitHub, and F-Droid builds with no Google Play Services dependency.
 * On hosted the text is fixed, without the server's count.
 */
class MessageNotifier(
    private val context: Context,
    private val isEpochActive: (Long) -> Boolean = { true },
    private val isSessionActive: () -> Boolean = { true },
    private val isHosted: () -> Boolean = { true },
) {
    private val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    private var lastShownUnreadCount: Int = 0

    fun ensureChannel() {
        val channel = NotificationChannel(
            CHANNEL_ID,
            context.getString(R.string.notification_channel_messages),
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            lockscreenVisibility = NotificationCompat.VISIBILITY_PRIVATE
        }
        manager.createNotificationChannel(channel)
    }

    @Synchronized
    fun showUnreadSummary(unreadCount: Int, expectedEpoch: Long? = null) {
        if (unreadCount <= 0) {
            if (lastShownUnreadCount != 0) {
                lastShownUnreadCount = 0
            }
            manager.cancel(NOTIFICATION_ID)
            return
        }
        if (expectedEpoch != null) {
            if (!isEpochActive(expectedEpoch)) return
        } else if (!isSessionActive()) {
            return
        }
        val previous = lastShownUnreadCount
        if (unreadCount == previous) {
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return
        }
        ensureChannel()
        val body = if (isHosted()) {
            context.getString(R.string.notification_new_message)
        } else {
            context.resources.getQuantityString(R.plurals.notification_new_messages, unreadCount, unreadCount)
        }
        val launchIntent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val contentIntent = PendingIntent.getActivity(
            context,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setContentTitle(BuildConfig.BRAND_NAME)
            .setContentText(body)
            .setContentIntent(contentIntent)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setOnlyAlertOnce(unreadCount <= previous)
            .setAutoCancel(true)
            .build()
        manager.notify(NOTIFICATION_ID, notification)
        lastShownUnreadCount = unreadCount
    }

    companion object {
        private const val CHANNEL_ID = "encrypted_messages"
        private const val NOTIFICATION_ID = 1001
    }
}

package org.kysecurity.messages.ring

import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.RingtoneManager
import android.os.Build
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.Person
import org.kysecurity.messages.MainActivity
import org.kysecurity.messages.R
import org.kysecurity.messages.core.ring.ActiveRingRecord

/**
 * Builds and manages `CallStyle` incoming-call notifications and missed-call notifications
 * (`2026-12-11-android-call-ringing-design.md` §5.2, §5.5).
 *
 * Security invariants:
 * - Every PendingIntent is explicit, `FLAG_IMMUTABLE | FLAG_ONE_SHOT`, and carries ONLY the random
 *   local ring handle (never `ring_id`, wake id, room id, or token).
 * - Answer, open, and full-screen intents target [RingActivity] directly (never a broadcast
 *   trampoline); Decline targets [RingActionReceiver].
 * - `Intent.setIdentifier("<handle>/<action>")` + unique per-ring request codes prevent aliasing
 *   between two simultaneous rings.
 * - `VISIBILITY_PRIVATE` with a content-free public version ("Incoming call" / "Missed call").
 * - Full-screen intent attached ONLY when phone is locked or non-interactive AND API 34+
 *   `canUseFullScreenIntent()` is granted.
 * - A notification that names a caller ends by itself: Android removes it when the server's last
 *   confirmation of a hosted account runs out ([confirmedForMs], null for a self-hosted account),
 *   an incoming call already when its ring ends. That works without this app's process.
 * - On hosted no notification names a caller ([isHosted]): the name is only the server's word.
 */
class RingNotificationManager(
    private val context: Context,
    private val isSessionActive: () -> Boolean = { true },
    private val confirmedForMs: () -> Long? = { null },
    private val isHosted: () -> Boolean = { true },
) {

    private val nm: NotificationManager =
        context.getSystemService(NotificationManager::class.java)

    fun ensureChannels() {
        val ringtoneUri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE)
        val audioAttrs = AudioAttributes.Builder()
            .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
            .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
            .build()
        val incoming = NotificationChannel(
            CHANNEL_INCOMING_CALL,
            context.getString(R.string.channel_incoming_calls),
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            setSound(ringtoneUri, audioAttrs)
            enableVibration(true)
        }
        val missed = NotificationChannel(
            CHANNEL_MISSED_CALLS,
            context.getString(R.string.channel_missed_calls),
            NotificationManager.IMPORTANCE_DEFAULT,
        ).apply {
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        }
        nm.createNotificationChannel(incoming)
        nm.createNotificationChannel(missed)
    }

    fun canUseFullScreenIntent(): Boolean =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            nm.canUseFullScreenIntent()
        } else {
            true
        }

    fun shouldAttachFullScreenIntent(): Boolean {
        val kg = context.getSystemService(KeyguardManager::class.java)
        val pm = context.getSystemService(PowerManager::class.java)
        val lockedOrScreenOff = (kg?.isKeyguardLocked == true) || (pm?.isInteractive == false)
        return lockedOrScreenOff && canUseFullScreenIntent()
    }

    fun buildIncomingCallNotification(
        record: ActiveRingRecord,
        localHandle: String,
        onlyAlertOnce: Boolean = false,
        attachFullScreen: Boolean = shouldAttachFullScreenIntent(),
    ): Notification {
        ensureChannels()

        val openPi = buildRingActivityPendingIntent(
            handle = localHandle,
            action = ACTION_OPEN,
            requestCode = record.requestCodeBase + REQ_OFFSET_OPEN,
            autoAnswer = false,
        )
        val answerPi = buildRingActivityPendingIntent(
            handle = localHandle,
            action = ACTION_ANSWER,
            requestCode = record.requestCodeBase + REQ_OFFSET_ANSWER,
            autoAnswer = true,
        )
        val declinePi = buildDeclinePendingIntent(
            handle = localHandle,
            requestCode = record.requestCodeBase + REQ_OFFSET_DECLINE,
        )

        val publicVersion = NotificationCompat.Builder(context, CHANNEL_INCOMING_CALL)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle(context.getString(R.string.incoming_call_generic_title))
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .build()

        val callerPerson = Person.Builder()
            .setName(
                record.callerName.takeUnless { isHosted() || it.isBlank() }
                    ?: context.getString(R.string.incoming_call_generic_title),
            )
            .setImportant(true)
            .build()

        val builder = NotificationCompat.Builder(context, CHANNEL_INCOMING_CALL)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setOngoing(true)
            .setAutoCancel(false)
            .setOnlyAlertOnce(onlyAlertOnce)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicVersion)
            // Android ignores this for the notification a running foreground service owns.
            .setTimeoutAfter(
                incomingCallTimeoutMs(record.expiresAtMs - System.currentTimeMillis(), confirmedForMs()),
            )
            .setContentIntent(openPi)
            .setStyle(
                NotificationCompat.CallStyle.forIncomingCall(callerPerson, declinePi, answerPi)
                    .setIsVideo(record.video),
            )

        if (attachFullScreen) {
            val fullScreenPi = buildRingActivityPendingIntent(
                handle = localHandle,
                action = ACTION_FULLSCREEN,
                requestCode = record.requestCodeBase + REQ_OFFSET_FULLSCREEN,
                autoAnswer = false,
            )
            builder.setFullScreenIntent(fullScreenPi, true)
        }
        return builder.build()
    }

    /**
     * Neutral, caller-free silent notification used only when a late or post-restart
     * `RingForegroundService.onStartCommand()` must satisfy Android's `startForeground()` contract
     * before stopping immediately. Never includes caller names, rooms, or handles.
     */
    fun buildStaleForegroundPlaceholderNotification(): Notification {
        ensureChannels()
        return NotificationCompat.Builder(context, CHANNEL_INCOMING_CALL)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle(context.getString(R.string.incoming_call_generic_title))
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setSilent(true)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .build()
    }

    fun postIncomingCall(
        record: ActiveRingRecord,
        localHandle: String,
        onlyAlertOnce: Boolean = false,
    ): Boolean {
        if (!isSessionActive()) return false
        return runCatching {
            val notification = buildIncomingCallNotification(
                record = record,
                localHandle = localHandle,
                onlyAlertOnce = onlyAlertOnce,
            )
            // Use a null tag so updates share the exact notification slot owned by
            // RingForegroundService.startForeground(record.notificationId, ...) without duplicating.
            nm.notify(record.notificationId, notification)
        }.isSuccess
    }

    fun cancelIncomingCall(ringId: String, notificationId: Int) {
        nm.cancel(notificationId)
    }

    fun postMissedCall(ringId: String, callerName: String?, roomId: String?) {
        if (!isSessionActive()) return
        val shownForMs = confirmedForMs()
        if (shownForMs != null && shownForMs <= 0L) return
        ensureChannels()
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP
            identifier = "missed/$ringId"
            if (!roomId.isNullOrBlank()) {
                putExtra(EXTRA_OPEN_ROOM_ID, roomId)
            }
        }
        val pi = PendingIntent.getActivity(
            context,
            ringId.hashCode(),
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT,
        )
        val publicVersion = NotificationCompat.Builder(context, CHANNEL_MISSED_CALLS)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle(context.getString(R.string.missed_call_generic_title))
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .build()
        val title = if (!isHosted() && !callerName.isNullOrBlank()) {
            context.getString(R.string.missed_call_from, callerName)
        } else {
            context.getString(R.string.missed_call_generic_title)
        }
        val notification = NotificationCompat.Builder(context, CHANNEL_MISSED_CALLS)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentTitle(title)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicVersion)
            .apply { shownForMs?.let(::setTimeoutAfter) }
            .build()
        nm.notify("$MISSED_TAG_PREFIX$ringId", MISSED_BASE_ID + (ringId.hashCode() and 0x0FFF), notification)
    }

    fun cancelAllMissedCalls() {
        for (active in nm.activeNotifications) {
            if (active.tag?.startsWith(MISSED_TAG_PREFIX) == true) {
                nm.cancel(active.tag, active.id)
            }
        }
    }

    private fun buildRingActivityPendingIntent(
        handle: String,
        action: String,
        requestCode: Int,
        autoAnswer: Boolean,
    ): PendingIntent {
        val intent = Intent(context, RingActivity::class.java).apply {
            identifier = "$handle/$action"
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(EXTRA_RING_HANDLE, handle)
            putExtra(EXTRA_AUTO_ANSWER, autoAnswer)
        }
        return PendingIntent.getActivity(
            context,
            requestCode,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT,
        )
    }

    private fun buildDeclinePendingIntent(handle: String, requestCode: Int): PendingIntent {
        val intent = Intent(context, RingActionReceiver::class.java).apply {
            action = ACTION_DECLINE_BROADCAST
            identifier = "$handle/$ACTION_DECLINE"
            putExtra(EXTRA_RING_HANDLE, handle)
        }
        return PendingIntent.getBroadcast(
            context,
            requestCode,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_ONE_SHOT,
        )
    }

    companion object {
        const val CHANNEL_INCOMING_CALL = "kymessages_incoming_call"
        const val CHANNEL_MISSED_CALLS = "kymessages_missed_calls"
        const val EXTRA_RING_HANDLE = "ring_handle"
        const val EXTRA_AUTO_ANSWER = "auto_answer"
        const val EXTRA_OPEN_ROOM_ID = "open_room_id"
        const val ACTION_DECLINE_BROADCAST = "org.kysecurity.messages.ring.ACTION_DECLINE"

        private const val ACTION_OPEN = "open"
        private const val ACTION_ANSWER = "answer"
        private const val ACTION_DECLINE = "decline"
        private const val ACTION_FULLSCREEN = "fullscreen"

        private const val REQ_OFFSET_OPEN = 0
        private const val REQ_OFFSET_ANSWER = 1
        private const val REQ_OFFSET_DECLINE = 2
        private const val REQ_OFFSET_FULLSCREEN = 3

        private const val MISSED_TAG_PREFIX = "missed:"
        private const val MISSED_BASE_ID = 9000

        /** At least 1: Android reads 0 as "never". */
        internal fun incomingCallTimeoutMs(ringLeftMs: Long, confirmedForMs: Long?): Long =
            minOf(ringLeftMs, confirmedForMs ?: Long.MAX_VALUE).coerceAtLeast(1L)
    }
}

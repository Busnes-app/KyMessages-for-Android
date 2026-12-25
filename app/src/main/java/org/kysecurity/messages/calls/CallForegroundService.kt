package org.kysecurity.messages.calls

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import org.kysecurity.messages.MainActivity
import org.kysecurity.messages.R

/**
 * Coordinates `CallForegroundService` start/stop requests with pending delivery tracking.
 *
 * Because `Context.startForegroundService()` delivers `onStartCommand()` asynchronously, calling
 * `Context.stopService()` before the service has completed `Service.startForeground()` causes
 * Android to kill the process with `ForegroundServiceDidNotStartInTimeException`. This controller
 * suppresses `stopService()` whenever a start generation has not yet completed its
 * `startForeground()` attempt; the queued delivery then observes that the generation is no longer
 * active, satisfies Android's foreground-service contract, and stops itself cleanly.
 */
internal class CallForegroundServiceController {
    private val lock = Any()
    private var activeGeneration: Long = 0L
    private var lastIssuedGeneration: Long = 0L
    private var lastHandledGeneration: Long = 0L

    fun requestStart(
        cameraActive: Boolean,
        dispatchStart: (generation: Long, cameraActive: Boolean) -> Boolean,
    ): Boolean = synchronized(lock) {
        val prevIssued = lastIssuedGeneration
        val prevActive = activeGeneration
        val gen = prevIssued + 1L
        lastIssuedGeneration = gen
        activeGeneration = gen
        val started = runCatching { dispatchStart(gen, cameraActive) }.getOrDefault(false)
        if (!started) {
            lastIssuedGeneration = prevIssued
            activeGeneration = prevActive
        }
        started
    }

    fun requestStop(dispatchStop: () -> Unit) = synchronized(lock) {
        activeGeneration = 0L
        if (!hasPendingStartDeliveryLocked()) {
            runCatching { dispatchStop() }
        }
    }

    fun isGenerationCurrent(generation: Long): Boolean = synchronized(lock) {
        generation > 0L && activeGeneration == generation
    }

    fun hasActiveCall(): Boolean = synchronized(lock) {
        activeGeneration != 0L
    }

    fun hasPendingStartDelivery(): Boolean = synchronized(lock) {
        hasPendingStartDeliveryLocked()
    }

    /**
     * Marks [generation] as having completed its `Service.startForeground()` attempt (live,
     * fallback, or thrown). Callers must invoke this ONLY after `startForeground()` returns.
     */
    fun markGenerationHandled(generation: Long) = synchronized(lock) {
        if (generation > lastHandledGeneration && generation <= lastIssuedGeneration) {
            lastHandledGeneration = generation
        }
    }

    fun onStartFailed(generation: Long) = synchronized(lock) {
        if (activeGeneration == generation) {
            activeGeneration = 0L
        }
    }

    fun onServiceDestroyed() = synchronized(lock) {
        if (!hasPendingStartDeliveryLocked()) {
            activeGeneration = 0L
        }
    }

    private fun hasPendingStartDeliveryLocked(): Boolean =
        lastHandledGeneration < lastIssuedGeneration
}

/**
 * Pure-Kotlin state machine for `CallForegroundService.onStartCommand` so pending stops,
 * permission revocations, `SecurityException` fallbacks, and process restarts can be verified
 * directly in JVM unit tests as well as on Android.
 */
internal object CallForegroundServiceLogic {
    interface ServiceActions {
        var isForeground: Boolean

        /** In the foreground for a call, not only to satisfy Android before stopping. */
        var isLive: Boolean
        fun computeForegroundType(cameraActive: Boolean): Int
        fun startForegroundWithType(fgsType: Int)
        fun startForegroundFallback()
        fun stopForegroundRemove()
        fun stopSelfForStart(startId: Int)
    }

    fun handleStartCommand(
        controller: CallForegroundServiceController,
        generation: Long,
        cameraActive: Boolean,
        isStopAction: Boolean,
        startId: Int,
        actions: ServiceActions,
    ) {
        val isActive = !isStopAction && controller.isGenerationCurrent(generation)
        if (!isActive) {
            if (!actions.isForeground) {
                if (runCatching { actions.startForegroundFallback() }.isSuccess) {
                    actions.isForeground = true
                }
            }
            controller.markGenerationHandled(generation)
            if (!controller.hasActiveCall()) {
                runCatching { actions.stopForegroundRemove() }
                actions.isForeground = false
                actions.isLive = false
                actions.stopSelfForStart(startId)
            }
            return
        }

        // Android refuses the camera in the background: the call then goes on with the microphone.
        val types = listOf(cameraActive, false).map(actions::computeForegroundType).filter { it != 0 }.distinct()
        val liveStarted = types.any { runCatching { actions.startForegroundWithType(it) }.isSuccess }

        if (!liveStarted && actions.isLive) {
            controller.markGenerationHandled(generation) // as it was started for this call before
            if (!controller.hasActiveCall()) { // unless the call ended meanwhile
                runCatching { actions.stopForegroundRemove() }
                actions.isForeground = false
                actions.isLive = false
                actions.stopSelfForStart(startId)
            }
            return
        }
        if (!liveStarted) {
            if (!actions.isForeground) {
                if (runCatching { actions.startForegroundFallback() }.isSuccess) {
                    actions.isForeground = true
                }
            }
            controller.markGenerationHandled(generation)
            controller.onStartFailed(generation)
            if (!controller.hasActiveCall()) {
                runCatching { actions.stopForegroundRemove() }
                actions.isForeground = false
                actions.isLive = false
                actions.stopSelfForStart(startId)
            }
            return
        }

        actions.isForeground = true
        actions.isLive = true
        controller.markGenerationHandled(generation)

        // Re-check after startForeground() returns in case stop() raced while it was executing.
        if (!controller.isGenerationCurrent(generation)) {
            if (!controller.hasActiveCall()) {
                runCatching { actions.stopForegroundRemove() }
                actions.isForeground = false
                actions.isLive = false
                actions.stopSelfForStart(startId)
            }
        }
    }
}

/**
 * Unexported foreground service keeping audio/video capture alive while a call is active.
 * Displays strictly zero-sensitive notification text (`VISIBILITY_PRIVATE`, no room or caller
 * names, no message content).
 */
class CallForegroundService : Service() {

    private var isForegroundActive: Boolean = false
    private var isLiveActive: Boolean = false

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val isStopAction = intent?.action == ACTION_STOP
        val generation = intent?.getLongExtra(EXTRA_GENERATION, 0L) ?: 0L
        val includeCamera = intent?.getBooleanExtra(EXTRA_CAMERA_ACTIVE, false) == true
        ensureChannel()
        val notification = buildNotification()

        val actions = object : CallForegroundServiceLogic.ServiceActions {
            override var isForeground: Boolean
                get() = isForegroundActive
                set(value) {
                    isForegroundActive = value
                }
            override var isLive: Boolean by ::isLiveActive

            override fun computeForegroundType(cameraActive: Boolean): Int =
                this@CallForegroundService.computeForegroundType(cameraActive)

            override fun startForegroundWithType(fgsType: Int) {
                startForeground(NOTIFICATION_ID, notification, fgsType)
            }

            override fun startForegroundFallback() {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startForeground(
                        NOTIFICATION_ID,
                        notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE,
                    )
                } else {
                    startForeground(
                        NOTIFICATION_ID,
                        notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_NONE,
                    )
                }
            }

            override fun stopForegroundRemove() {
                stopForeground(STOP_FOREGROUND_REMOVE)
            }

            override fun stopSelfForStart(startId: Int) {
                stopSelf(startId)
            }
        }

        CallForegroundServiceLogic.handleStartCommand(
            controller = controller,
            generation = generation,
            cameraActive = includeCamera,
            isStopAction = isStopAction,
            startId = startId,
            actions = actions,
        )
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        isForegroundActive = false
        isLiveActive = false
        controller.onServiceDestroyed()
        super.onDestroy()
    }

    private fun computeForegroundType(includeCamera: Boolean): Int {
        var type = 0
        val hasMic = ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) ==
            PackageManager.PERMISSION_GRANTED
        val hasCam = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) ==
            PackageManager.PERMISSION_GRANTED
        if (hasMic) {
            type = type or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
        }
        if (includeCamera && hasCam) {
            type = type or ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA
        }
        return type
    }

    private fun ensureChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        if (nm.getNotificationChannel(CHANNEL_ID) != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            getString(R.string.notification_channel_calls),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
            setShowBadge(false)
        }
        nm.createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pending = PendingIntent.getActivity(
            this,
            0,
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_launcher_monochrome)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(R.string.call_foreground_notification))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setContentIntent(pending)
            .build()
    }

    companion object {
        private const val CHANNEL_ID = "kymessages_active_call"
        private const val NOTIFICATION_ID = 4102
        private const val ACTION_START = "org.kysecurity.messages.calls.START"
        private const val ACTION_STOP = "org.kysecurity.messages.calls.STOP"
        private const val EXTRA_CAMERA_ACTIVE = "camera_active"
        private const val EXTRA_GENERATION = "generation"

        private val controller = CallForegroundServiceController()

        /** Whether Android took the request. */
        fun start(context: Context, cameraActive: Boolean): Boolean {
            val hasMic = ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) ==
                PackageManager.PERMISSION_GRANTED
            val hasCam = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
            if (!hasMic && !(cameraActive && hasCam)) return false
            return controller.requestStart(cameraActive) { generation, cam ->
                val intent = Intent(context, CallForegroundService::class.java).apply {
                    action = ACTION_START
                    putExtra(EXTRA_CAMERA_ACTIVE, cam)
                    putExtra(EXTRA_GENERATION, generation)
                }
                runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        context.startForegroundService(intent)
                    } else {
                        context.startService(intent)
                    }
                    true
                }.getOrDefault(false)
            }
        }

        fun stop(context: Context) {
            controller.requestStop {
                val intent = Intent(context, CallForegroundService::class.java).apply {
                    action = ACTION_STOP
                }
                runCatching { context.stopService(intent) }
            }
        }
    }
}

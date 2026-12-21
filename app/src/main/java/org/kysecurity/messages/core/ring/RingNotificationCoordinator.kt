package org.kysecurity.messages.core.ring

/**
 * Coordinates the single Android foreground-service notification slot across overlapping incoming
 * rings (`RingForegroundService` can own only one foreground notification ID at a time).
 *
 * All state transitions and non-blocking platform dispatch calls (`startForeground`,
 * `postNotification`, `cancelNotification`, `stopForeground`) are serialized under one monitor lock
 * so refresh, foreground promotion, per-ring teardown, and sign-out teardown cannot interleave or
 * leave an orphaned notification/service behind.
 *
 * Each foreground start is tagged with a monotonically increasing [generation] token and the ring's
 * opaque [localHandle]. Because `Context.startForegroundService()` delivers `onStartCommand()`
 * asynchronously, this coordinator also tracks [lastIssuedFgGeneration] vs
 * [lastDeliveredFgGeneration]: a generation is only marked handled via [markForegroundStartHandled]
 * AFTER the service's `Service.startForeground()` attempt (live, placeholder, or thrown) returns.
 * If the last ring ends while any issued start has not yet finished its `startForeground()` call,
 * `stopForeground()` (`stopService()`) is suppressed so Android does not tear down the service
 * before `startForeground()` completes; the service's post-start re-check (or stale delivery path)
 * then removes the notification and stops itself cleanly.
 */
class RingNotificationCoordinator(
    private val startForeground: (
        record: ActiveRingRecord,
        localHandle: String,
        generation: Long,
        onlyAlertOnce: Boolean,
        allowFullScreen: Boolean,
    ) -> Boolean,
    private val postNotification: (
        record: ActiveRingRecord,
        localHandle: String,
        onlyAlertOnce: Boolean,
    ) -> Boolean,
    private val cancelNotification: (ringId: String, notificationId: Int) -> Unit,
    private val stopForeground: () -> Unit,
) {
    private data class Entry(
        val record: ActiveRingRecord,
        val localHandle: String,
    )

    data class ForegroundDelivery(
        val record: ActiveRingRecord,
        val localHandle: String,
        val handleRotated: Boolean,
    )

    private val lock = Any()
    private val active = LinkedHashMap<String, Entry>()
    private var foregroundRingId: String? = null
    private var currentFgGeneration: Long = 0L
    private var nextFgGeneration: Long = 1L
    private var lastIssuedFgGeneration: Long = 0L
    private var lastDeliveredFgGeneration: Long = 0L

    private fun hasPendingStartDeliveryLocked(): Boolean =
        lastIssuedFgGeneration > lastDeliveredFgGeneration

    fun onRingStarted(record: ActiveRingRecord, localHandle: String): Boolean = synchronized(lock) {
        active[record.ringId] = Entry(record, localHandle)
        val attemptForeground = (foregroundRingId == null || foregroundRingId == record.ringId)
        if (attemptForeground) {
            val gen = nextFgGeneration++
            val prevIssued = lastIssuedFgGeneration
            foregroundRingId = record.ringId
            currentFgGeneration = gen
            lastIssuedFgGeneration = gen
            if (startForeground(record, localHandle, gen, false, true)) {
                return@synchronized true
            }
            // Synchronous startForegroundService() failure never queues onStartCommand(), so roll
            // back lastIssuedFgGeneration so it never counts as pending.
            if (lastIssuedFgGeneration == gen) {
                lastIssuedFgGeneration = prevIssued
            }
            if (foregroundRingId == record.ringId && currentFgGeneration == gen) {
                foregroundRingId = null
                currentFgGeneration = 0L
            }
            val fallbackOk = postNotification(record, localHandle, false)
            if (!fallbackOk) {
                active.remove(record.ringId)
            }
            return@synchronized fallbackOk
        }
        val posted = postNotification(record, localHandle, false)
        if (!posted) {
            active.remove(record.ringId)
        }
        posted
    }

    fun onRingRefreshed(record: ActiveRingRecord, localHandle: String) = synchronized(lock) {
        if (!active.containsKey(record.ringId)) return@synchronized
        active[record.ringId] = Entry(record, localHandle)
        postNotification(record, localHandle, true)
    }

    fun onRingStopped(ringId: String, notificationId: Int) = synchronized(lock) {
        active.remove(ringId)
        val wasForeground = (foregroundRingId == ringId)
        if (active.isEmpty()) {
            if (foregroundRingId != null) {
                foregroundRingId = null
                currentFgGeneration = 0L
                // Never call stopService() while an earlier startForegroundService() delivery has
                // not yet finished its startForeground() call; let onStartCommand() clean up once
                // startForeground() returns.
                if (!hasPendingStartDeliveryLocked()) {
                    stopForeground()
                }
            }
        } else if (wasForeground) {
            val next = active.values.first()
            val gen = nextFgGeneration++
            val prevIssued = lastIssuedFgGeneration
            foregroundRingId = next.record.ringId
            currentFgGeneration = gen
            lastIssuedFgGeneration = gen
            if (!startForeground(next.record, next.localHandle, gen, true, false)) {
                if (lastIssuedFgGeneration == gen) {
                    lastIssuedFgGeneration = prevIssued
                }
                foregroundRingId = null
                currentFgGeneration = 0L
                if (!hasPendingStartDeliveryLocked()) {
                    stopForeground()
                }
            }
        }
        cancelNotification(ringId, notificationId)
    }

    /**
     * Validates an asynchronously delivered `RingForegroundService.onStartCommand` against current
     * tracked state. Does NOT mark [generation] handled yet — callers must invoke
     * [markForegroundStartHandled] only AFTER the `Service.startForeground()` attempt returns.
     */
    fun resolveForegroundDelivery(generation: Long, localHandle: String?): ForegroundDelivery? =
        synchronized(lock) {
            if (generation <= 0L || localHandle.isNullOrBlank()) return@synchronized null
            if (currentFgGeneration != generation) return@synchronized null
            val fgId = foregroundRingId ?: return@synchronized null
            val entry = active[fgId] ?: return@synchronized null
            ForegroundDelivery(
                record = entry.record,
                localHandle = entry.localHandle,
                handleRotated = entry.localHandle != localHandle,
            )
        }

    /**
     * Marks [generation] as having completed its `Service.startForeground()` attempt (live,
     * placeholder, or thrown) so subsequent stops know no `startForeground()` obligation remains
     * pending for this generation.
     */
    fun markForegroundStartHandled(generation: Long) = synchronized(lock) {
        if (generation > lastDeliveredFgGeneration && generation <= lastIssuedFgGeneration) {
            lastDeliveredFgGeneration = generation
        }
    }

    /**
     * Records service destruction (`RingForegroundService.onDestroy()`). Only clears foreground
     * ownership when no newer start delivery is already queued for a recreated service instance.
     */
    fun onForegroundServiceDestroyed() = synchronized(lock) {
        if (!hasPendingStartDeliveryLocked()) {
            foregroundRingId = null
            currentFgGeneration = 0L
        }
    }

    fun isForegroundGenerationStillCurrent(generation: Long): Boolean = synchronized(lock) {
        generation > 0L &&
            currentFgGeneration == generation &&
            foregroundRingId != null &&
            active.containsKey(foregroundRingId)
    }

    fun hasActiveForeground(): Boolean = synchronized(lock) {
        foregroundRingId != null && currentFgGeneration > 0L && active.containsKey(foregroundRingId)
    }

    fun hasPendingStartDelivery(): Boolean = synchronized(lock) { hasPendingStartDeliveryLocked() }

    fun currentForegroundNotificationIdOrNull(): Int? = synchronized(lock) {
        foregroundRingId?.let { active[it]?.record?.notificationId }
    }

    /**
     * Called by `RingForegroundService` (outside any service lock) when `Service.startForeground()`
     * throws inside `onStartCommand()`. Clears foreground ownership for [generation] and falls back
     * to a normal notification if the ring is still live; no-ops if the ring already ended or was
     * superseded.
     */
    fun onForegroundStartFailed(generation: Long): Boolean = synchronized(lock) {
        if (generation <= 0L || currentFgGeneration != generation) return@synchronized false
        val fgId = foregroundRingId ?: return@synchronized false
        foregroundRingId = null
        currentFgGeneration = 0L
        val entry = active[fgId] ?: return@synchronized false
        postNotification(entry.record, entry.localHandle, false)
    }

    fun foregroundRingIdOrNull(): String? = synchronized(lock) { foregroundRingId }
}

/**
 * Pure-Kotlin state machine for `RingForegroundService.onStartCommand` so late/stale deliveries,
 * process-restart deliveries, in-flight stops during `startForeground()`, and
 * `Service.startForeground()` failures can be verified directly in JVM unit tests as well as on
 * Android.
 */
object RingForegroundServiceLogic {
    interface ServiceActions {
        var currentForegroundNotificationId: Int
        fun startForegroundLive(
            notificationId: Int,
            delivery: RingNotificationCoordinator.ForegroundDelivery,
        )
        fun startForegroundNeutralPlaceholder()
        fun stopForegroundRemove()
        fun cancelNotification(notificationId: Int)
        fun stopSelfForStart(startId: Int)
    }

    fun handleStartCommand(
        coordinator: RingNotificationCoordinator?,
        generation: Long,
        localHandle: String?,
        hasIntentNotification: Boolean,
        startId: Int,
        stalePlaceholderNotificationId: Int,
        actions: ServiceActions,
    ) {
        val delivery = if (hasIntentNotification) {
            coordinator?.resolveForegroundDelivery(generation, localHandle)
        } else {
            null
        }

        if (delivery == null) {
            val previousId = actions.currentForegroundNotificationId
            val alreadyInForeground = previousId != 0
            // Android requires every startForegroundService() delivery to call startForeground()
            // before stopping; use a neutral caller-free placeholder unless a newer live ring is
            // already hosting the service's foreground notification.
            if (!alreadyInForeground) {
                runCatching { actions.startForegroundNeutralPlaceholder() }
                actions.currentForegroundNotificationId = stalePlaceholderNotificationId
            }
            // Only mark handled AFTER the startForeground() attempt has returned so a concurrent
            // stop during the call is suppressed instead of racing stopService() ahead of it.
            coordinator?.markForegroundStartHandled(generation)
            val newerForegroundActive = coordinator?.hasActiveForeground() == true
            if (!newerForegroundActive) {
                runCatching { actions.stopForegroundRemove() }
                actions.cancelNotification(stalePlaceholderNotificationId)
                if (previousId != 0 && previousId != stalePlaceholderNotificationId) {
                    actions.cancelNotification(previousId)
                }
                actions.currentForegroundNotificationId = 0
                actions.stopSelfForStart(startId)
            }
            return
        }

        val previousId = actions.currentForegroundNotificationId
        val notifId = delivery.record.notificationId
        val started = try {
            actions.startForegroundLive(notifId, delivery)
            true
        } catch (_: Throwable) {
            coordinator?.markForegroundStartHandled(generation)
            actions.currentForegroundNotificationId = 0
            runCatching { actions.stopForegroundRemove() }
            actions.stopSelfForStart(startId)
            false
        }

        if (!started) {
            // Report outside any lock so the coordinator can drop foreground ownership and fall
            // back to a normal notification if the ring is still active.
            coordinator?.onForegroundStartFailed(generation)
            return
        }

        // Mark handled only after startForeground() has returned.
        coordinator?.markForegroundStartHandled(generation)
        actions.currentForegroundNotificationId = notifId
        if (previousId != 0 && previousId != notifId) {
            actions.cancelNotification(previousId)
        }

        // Re-check after startForeground() returns in case teardown or sign-out raced between the
        // pre-check and the Binder call (including while startForeground() was executing).
        if (coordinator == null || !coordinator.isForegroundGenerationStillCurrent(generation)) {
            if (coordinator?.hasActiveForeground() != true) {
                runCatching { actions.stopForegroundRemove() }
                actions.cancelNotification(notifId)
                actions.currentForegroundNotificationId = 0
                actions.stopSelfForStart(startId)
            } else if (coordinator.currentForegroundNotificationIdOrNull() != notifId) {
                actions.cancelNotification(notifId)
            }
        }
    }
}

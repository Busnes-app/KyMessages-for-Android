package org.kysecurity.messages.core.ring

/**
 * Coordinates the single Android foreground-service notification slot across overlapping incoming
 * rings (`RingForegroundService` can own only one foreground notification ID at a time).
 *
 * All state transitions and platform notification/service calls (`startForeground`,
 * `postNotification`, `cancelNotification`, `stopForeground`) are serialized under one monitor lock
 * so refresh, foreground promotion, per-ring teardown, and sign-out teardown cannot interleave or
 * leave an orphaned notification/service behind. Callers must supply non-blocking, non-reentrant
 * platform callbacks.
 *
 * Invariants:
 * - The first active ring claims the foreground service slot via [startForeground].
 * - Additional overlapping rings are posted via [postNotification] so [startForeground] is never
 *   called with a second notification ID that would cancel the first ring's live notification.
 * - [onRingRefreshed] checks that the ring is still tracked under the lock before updating
 *   `(record, localHandle)` and re-posting (`onlyAlertOnce = true`), so a refresh racing teardown
 *   cannot resurrect a cancelled notification and a later foreground promotion never uses a stale
 *   handle.
 * - Ending a non-foreground ring cancels only that ring's notification without stopping the
 *   foreground service or disturbing the foreground ring.
 * - Ending the foreground ring while another ring is still active silently promotes a surviving
 *   ring to the foreground slot (`onlyAlertOnce = true`, `allowFullScreen = false`) and cancels
 *   the ended ring's notification without stopping the service.
 * - Ending the last active ring stops the foreground service and cancels the notification.
 */
class RingNotificationCoordinator(
    private val startForeground: (
        record: ActiveRingRecord,
        localHandle: String,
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

    private val lock = Any()
    private val active = LinkedHashMap<String, Entry>()
    private var foregroundRingId: String? = null

    fun onRingStarted(record: ActiveRingRecord, localHandle: String): Boolean = synchronized(lock) {
        active[record.ringId] = Entry(record, localHandle)
        val attemptForeground = (foregroundRingId == null || foregroundRingId == record.ringId)
        if (attemptForeground) {
            if (startForeground(record, localHandle, false, true)) {
                foregroundRingId = record.ringId
                return@synchronized true
            }
            if (foregroundRingId == record.ringId) {
                foregroundRingId = null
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
                stopForeground()
            }
        } else if (wasForeground) {
            val next = active.values.first()
            if (startForeground(next.record, next.localHandle, true, false)) {
                foregroundRingId = next.record.ringId
            } else {
                foregroundRingId = null
                stopForeground()
            }
        }
        cancelNotification(ringId, notificationId)
    }

    fun foregroundRingIdOrNull(): String? = synchronized(lock) { foregroundRingId }
}

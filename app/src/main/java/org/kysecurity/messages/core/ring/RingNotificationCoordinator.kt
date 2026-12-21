package org.kysecurity.messages.core.ring

/**
 * Coordinates the single Android foreground-service notification slot across overlapping incoming
 * rings (`RingForegroundService` can own only one foreground notification ID at a time).
 *
 * Invariants:
 * - The first active ring claims the foreground service slot via [startForeground].
 * - Additional overlapping rings are posted via [postNotification] so [startForeground] is never
 *   called with a second notification ID that would cancel the first ring's live notification.
 * - [onRingRefreshed] updates the tracked `(record, localHandle)` and re-posts in place
 *   (`onlyAlertOnce = true`) so a subsequent foreground promotion never reuses a rotated handle.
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

    fun onRingStarted(record: ActiveRingRecord, localHandle: String): Boolean {
        val attemptForeground: Boolean
        synchronized(lock) {
            active[record.ringId] = Entry(record, localHandle)
            attemptForeground = (foregroundRingId == null || foregroundRingId == record.ringId)
            if (attemptForeground) {
                foregroundRingId = record.ringId
            }
        }
        if (attemptForeground) {
            val fgOk = startForeground(record, localHandle, false, true)
            if (fgOk) return true
            synchronized(lock) {
                if (foregroundRingId == record.ringId) {
                    foregroundRingId = null
                }
            }
            val fallbackOk = postNotification(record, localHandle, false)
            if (!fallbackOk) {
                synchronized(lock) {
                    active.remove(record.ringId)
                }
            }
            return fallbackOk
        }
        val posted = postNotification(record, localHandle, false)
        if (!posted) {
            synchronized(lock) {
                active.remove(record.ringId)
            }
        }
        return posted
    }

    fun onRingRefreshed(record: ActiveRingRecord, localHandle: String) {
        synchronized(lock) {
            if (active.containsKey(record.ringId)) {
                active[record.ringId] = Entry(record, localHandle)
            }
        }
        postNotification(record, localHandle, true)
    }

    fun onRingStopped(ringId: String, notificationId: Int) {
        var promote: Entry? = null
        var shouldStopService = false
        synchronized(lock) {
            active.remove(ringId)
            val wasForeground = (foregroundRingId == ringId)
            if (active.isEmpty()) {
                shouldStopService = (foregroundRingId != null)
                foregroundRingId = null
            } else if (wasForeground) {
                val next = active.values.first()
                foregroundRingId = next.record.ringId
                promote = next
            }
        }
        val toPromote = promote
        if (toPromote != null) {
            val promoted = startForeground(toPromote.record, toPromote.localHandle, true, false)
            if (!promoted) {
                synchronized(lock) {
                    if (foregroundRingId == toPromote.record.ringId) {
                        foregroundRingId = null
                    }
                }
                stopForeground()
            }
        } else if (shouldStopService) {
            stopForeground()
        }
        cancelNotification(ringId, notificationId)
    }

    fun foregroundRingIdOrNull(): String? = synchronized(lock) { foregroundRingId }
}

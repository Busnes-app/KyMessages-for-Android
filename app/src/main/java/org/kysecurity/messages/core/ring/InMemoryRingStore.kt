package org.kysecurity.messages.core.ring

import java.util.concurrent.atomic.AtomicInteger

/**
 * Pure-JVM synchronized in-memory implementation of [RingStore] mirroring the SQLite schema's
 * transactional CAS semantics for fast deterministic unit tests and revert proofs (§7).
 */
class InMemoryRingStore : RingStore {
    private val lock = Any()
    private val wakes = LinkedHashMap<String, WakeRow>()
    private val slots = LinkedHashMap<String, RingSlotRow>()
    private val declines = LinkedHashMap<String, PendingDeclineRow>()
    private val nextNotifId = AtomicInteger(7000)
    private val nextReqCodeBase = AtomicInteger(20000)

    fun snapshotWake(wakeHash: String): WakeRow? = synchronized(lock) { wakes[wakeHash] }
    fun snapshotDeclines(): List<PendingDeclineRow> = synchronized(lock) { declines.values.toList() }

    private fun isHolderGone(
        rowOwner: String?,
        rowTaskGen: Long?,
        currentOwner: String,
        activeTaskGens: Set<Long>,
    ): Boolean {
        if (rowOwner == null) return true
        if (rowOwner != currentOwner) return true
        return rowTaskGen == null || rowTaskGen !in activeTaskGens
    }

    override fun tryTakeWake(
        wakeHash: String,
        wakeSealed: ByteArray?,
        owner: String,
        taskGen: Long,
        leaseUntilMs: Long,
        windowEndMs: Long,
        activeTaskGens: Set<Long>,
        nowMs: Long,
    ): TakeWakeResult = synchronized(lock) {
        val existing = wakes[wakeHash]
        if (existing == null) {
            val row = WakeRow(
                wakeHash = wakeHash,
                wakeSealed = wakeSealed?.clone(),
                state = WakeState.PROCESSING,
                owner = owner,
                taskGen = taskGen,
                leaseUntilMs = leaseUntilMs,
                retryAfterMs = null,
                attempts = 1,
                windowEndMs = windowEndMs,
                terminalAtMs = null,
            )
            wakes[wakeHash] = row
            return TakeWakeResult.Acquired(row)
        }
        if (existing.state.isTerminal) return TakeWakeResult.AlreadyHandledOrBusy
        if (nowMs >= existing.windowEndMs) {
            wakes[wakeHash] = existing.copy(
                state = WakeState.DONE_IGNORED,
                wakeSealed = null,
                owner = null,
                taskGen = null,
                leaseUntilMs = null,
                terminalAtMs = nowMs,
            )
            return TakeWakeResult.AlreadyHandledOrBusy
        }
        val canTake = when (existing.state) {
            WakeState.RETRY -> (existing.retryAfterMs ?: 0L) <= nowMs
            WakeState.PROCESSING -> {
                val expired = (existing.leaseUntilMs ?: 0L) <= nowMs
                expired && isHolderGone(existing.owner, existing.taskGen, owner, activeTaskGens)
            }
            else -> false
        }
        if (!canTake) return TakeWakeResult.AlreadyHandledOrBusy
        val updated = existing.copy(
            wakeSealed = existing.wakeSealed ?: wakeSealed?.clone(),
            state = WakeState.PROCESSING,
            owner = owner,
            taskGen = taskGen,
            leaseUntilMs = leaseUntilMs,
            retryAfterMs = null,
            attempts = existing.attempts + 1,
        )
        wakes[wakeHash] = updated
        TakeWakeResult.Acquired(updated)
    }

    override fun countWakesWithWindowEnd(afterMs: Long, untilMs: Long): Int = synchronized(lock) {
        wakes.values.count { it.windowEndMs > afterMs && it.windowEndMs <= untilMs }
    }

    override fun renewWakeLease(
        wakeHash: String,
        owner: String,
        taskGen: Long,
        newLeaseUntilMs: Long,
    ): Boolean = synchronized(lock) {
        val row = wakes[wakeHash] ?: return false
        if (row.state != WakeState.PROCESSING || row.owner != owner || row.taskGen != taskGen) return false
        wakes[wakeHash] = row.copy(leaseUntilMs = newLeaseUntilMs)
        true
    }

    override fun markWakeRetry(
        wakeHash: String,
        owner: String,
        taskGen: Long,
        retryAfterMs: Long,
        attempts: Int,
    ): Boolean = synchronized(lock) {
        val row = wakes[wakeHash] ?: return false
        if (row.state != WakeState.PROCESSING || row.owner != owner || row.taskGen != taskGen) return false
        wakes[wakeHash] = row.copy(
            state = WakeState.RETRY,
            owner = null,
            taskGen = null,
            leaseUntilMs = null,
            retryAfterMs = retryAfterMs,
            attempts = attempts,
        )
        true
    }

    override fun markWakeTerminal(
        wakeHash: String,
        owner: String,
        taskGen: Long,
        state: WakeState,
        nowMs: Long,
    ): Boolean = synchronized(lock) {
        require(state.isTerminal)
        val row = wakes[wakeHash] ?: return false
        if (row.owner != owner || row.taskGen != taskGen) return false
        wakes[wakeHash] = row.copy(
            state = state,
            wakeSealed = null,
            owner = null,
            taskGen = null,
            leaseUntilMs = null,
            retryAfterMs = null,
            terminalAtMs = nowMs,
        )
        true
    }

    override fun forceWakeIgnored(wakeHash: String, nowMs: Long) = synchronized(lock) {
        val row = wakes[wakeHash] ?: return@synchronized
        wakes[wakeHash] = row.copy(
            state = WakeState.DONE_IGNORED,
            wakeSealed = null,
            owner = null,
            taskGen = null,
            leaseUntilMs = null,
            retryAfterMs = null,
            terminalAtMs = nowMs,
        )
    }

    override fun tryReserveSlot(
        ringId: String,
        owner: String,
        taskGen: Long,
        leaseUntilMs: Long,
        ringExpiresAtMs: Long,
        activeTaskGens: Set<Long>,
        nowMs: Long,
    ): ReserveSlotResult = synchronized(lock) {
        val existing = slots[ringId]
        if (existing == null) {
            val slot = RingSlotRow(
                ringId = ringId,
                state = RingSlotState.RESERVED,
                owner = owner,
                taskGen = taskGen,
                leaseUntilMs = leaseUntilMs,
                ringExpiresAtMs = ringExpiresAtMs,
                endedAtMs = null,
                notificationId = nextNotifId.getAndIncrement(),
                requestCodeBase = nextReqCodeBase.getAndAdd(4),
                locallyDeclined = false,
            )
            slots[ringId] = slot
            return ReserveSlotResult.Acquired(slot, tookOverStale = false)
        }
        if (existing.state == RingSlotState.RESERVED &&
            (existing.leaseUntilMs ?: 0L) <= nowMs &&
            isHolderGone(existing.owner, existing.taskGen, owner, activeTaskGens)
        ) {
            val taken = existing.copy(
                owner = owner,
                taskGen = taskGen,
                leaseUntilMs = leaseUntilMs,
                ringExpiresAtMs = ringExpiresAtMs,
            )
            slots[ringId] = taken
            return ReserveSlotResult.Acquired(taken, tookOverStale = true)
        }
        ReserveSlotResult.AlreadyExists(existing)
    }

    override fun markSlotRinging(ringId: String, owner: String, taskGen: Long): Boolean = synchronized(lock) {
        val existing = slots[ringId] ?: return false
        if (existing.state != RingSlotState.RESERVED || existing.owner != owner || existing.taskGen != taskGen) {
            return false
        }
        slots[ringId] = existing.copy(state = RingSlotState.RINGING)
        true
    }

    override fun releaseReservedSlot(ringId: String, owner: String, taskGen: Long): Boolean = synchronized(lock) {
        val existing = slots[ringId] ?: return false
        if (existing.state != RingSlotState.RESERVED || existing.owner != owner || existing.taskGen != taskGen) {
            return false
        }
        slots.remove(ringId)
        true
    }

    override fun markSlotEnded(ringId: String, locallyDeclined: Boolean, nowMs: Long): RingSlotRow? =
        synchronized(lock) {
            val existing = slots[ringId] ?: return null
            val updated = existing.copy(
                state = RingSlotState.ENDED,
                endedAtMs = existing.endedAtMs ?: nowMs,
                locallyDeclined = existing.locallyDeclined || locallyDeclined,
            )
            slots[ringId] = updated
            updated
        }

    override fun getSlot(ringId: String): RingSlotRow? = synchronized(lock) { slots[ringId] }

    override fun rotateSlotRequestCodes(ringId: String): RingSlotRow? = synchronized(lock) {
        val existing = slots[ringId] ?: return null
        if (existing.state != RingSlotState.RINGING) return null
        val updated = existing.copy(requestCodeBase = nextReqCodeBase.getAndAdd(4))
        slots[ringId] = updated
        updated
    }

    override fun insertPendingDeclineAndEndSlot(row: PendingDeclineRow, nowMs: Long): Boolean =
        synchronized(lock) {
            val slot = slots[row.ringId]
            if (slot != null) {
                if (slot.state == RingSlotState.ENDED) return false
                slots[row.ringId] = slot.copy(
                    state = RingSlotState.ENDED,
                    endedAtMs = nowMs,
                    locallyDeclined = true,
                )
            }
            declines[row.ringId] = row
            true
        }

    override fun tryLeasePendingDecline(
        ringId: String,
        owner: String,
        taskGen: Long,
        epoch: Long,
        leaseUntilMs: Long,
        activeTaskGens: Set<Long>,
        nowMs: Long,
    ): PendingDeclineRow? = synchronized(lock) {
        val row = declines[ringId] ?: return null
        if (nowMs >= row.deadlineAtMs) {
            declines.remove(ringId)
            return null
        }
        val leaseActive = (row.leaseUntilMs ?: 0L) > nowMs &&
            !isHolderGone(row.owner, row.taskGen, owner, activeTaskGens)
        if (leaseActive) return null
        if (row.retryAfterMs > nowMs && row.leaseUntilMs == null) return null
        val updated = row.copy(
            owner = owner,
            epoch = epoch,
            taskGen = taskGen,
            leaseUntilMs = leaseUntilMs,
        )
        declines[ringId] = updated
        updated
    }

    override fun updatePendingDeclineRetry(
        ringId: String,
        owner: String,
        taskGen: Long,
        retryAfterMs: Long,
        attempts: Int,
    ): Boolean = synchronized(lock) {
        val row = declines[ringId] ?: return false
        if (row.owner != owner || row.taskGen != taskGen) return false
        declines[ringId] = row.copy(
            taskGen = null,
            leaseUntilMs = null,
            retryAfterMs = retryAfterMs,
            attempts = attempts,
        )
        true
    }

    override fun deletePendingDecline(ringId: String): Boolean = synchronized(lock) {
        declines.remove(ringId) != null
    }

    override fun deletePendingDeclinesForSession(sessionOrigin: String, sessionTokenHash: String): Int =
        synchronized(lock) {
            val keys = declines.values
                .filter { it.sessionOrigin == sessionOrigin && it.sessionTokenHash == sessionTokenHash }
                .map { it.ringId }
            keys.forEach { declines.remove(it) }
            keys.size
        }

    override fun deleteAllPendingDeclines(): Int = synchronized(lock) {
        val n = declines.size
        declines.clear()
        n
    }

    override fun hasPendingDeclines(): Boolean = synchronized(lock) { declines.isNotEmpty() }

    override fun findEligibleWakes(owner: String, activeTaskGens: Set<Long>, nowMs: Long): List<WakeRow> =
        synchronized(lock) {
            val out = mutableListOf<WakeRow>()
            for ((hash, row) in wakes.toList()) {
                if (row.state.isTerminal) continue
                if (nowMs >= row.windowEndMs) {
                    wakes[hash] = row.copy(
                        state = WakeState.DONE_IGNORED,
                        wakeSealed = null,
                        owner = null,
                        taskGen = null,
                        leaseUntilMs = null,
                        terminalAtMs = nowMs,
                    )
                    continue
                }
                val eligible = when (row.state) {
                    WakeState.RETRY -> (row.retryAfterMs ?: 0L) <= nowMs
                    WakeState.PROCESSING -> (row.leaseUntilMs ?: 0L) <= nowMs &&
                        isHolderGone(row.owner, row.taskGen, owner, activeTaskGens)
                    else -> false
                }
                if (eligible) out += row
            }
            out
        }

    override fun findEligibleDeclines(
        owner: String,
        activeTaskGens: Set<Long>,
        nowMs: Long,
    ): List<PendingDeclineRow> = synchronized(lock) {
        val out = mutableListOf<PendingDeclineRow>()
        for ((id, row) in declines.toList()) {
            if (nowMs >= row.deadlineAtMs) {
                declines.remove(id)
                continue
            }
            val leaseExpiredOrNone = row.leaseUntilMs == null ||
                (row.leaseUntilMs <= nowMs && isHolderGone(row.owner, row.taskGen, owner, activeTaskGens))
            if (leaseExpiredOrNone && row.retryAfterMs <= nowMs) {
                out += row
            }
        }
        out
    }

    override fun earliestPendingDeadlineMs(
        owner: String,
        activeTaskGens: Set<Long>,
        nowMs: Long,
    ): Long? = synchronized(lock) {
        val candidates = mutableListOf<Long>()
        for (row in wakes.values) {
            if (row.state.isTerminal) continue
            if (row.state == WakeState.PROCESSING && !isHolderGone(row.owner, row.taskGen, owner, activeTaskGens)) {
                // Active in-process task re-arms the timer in its own finally block.
                continue
            }
            candidates += row.windowEndMs
            if (row.state == WakeState.RETRY && row.retryAfterMs != null) candidates += row.retryAfterMs
            if (row.state == WakeState.PROCESSING && row.leaseUntilMs != null) candidates += row.leaseUntilMs
        }
        for (row in declines.values) {
            if (row.leaseUntilMs != null && !isHolderGone(row.owner, row.taskGen, owner, activeTaskGens)) {
                // Active in-process decline task re-arms the timer in its own finally block;
                // do not spin on its lease expiry while the HTTP request is still in flight.
                continue
            }
            candidates += row.deadlineAtMs
            if (row.leaseUntilMs != null) candidates += row.leaseUntilMs
            if (row.retryAfterMs > nowMs) candidates += row.retryAfterMs
        }
        candidates.minOrNull()
    }

    override fun purge(owner: String, activeTaskGens: Set<Long>, nowMs: Long): PurgeReport = synchronized(lock) {
        val dayMs = 24L * 60L * 60L * 1000L
        wakes.entries.removeIf { (_, row) ->
            row.state.isTerminal && row.terminalAtMs != null && (nowMs - row.terminalAtMs) >= dayMs
        }
        declines.entries.removeIf { (_, row) -> nowMs >= row.deadlineAtMs }

        val abandoned = mutableListOf<RingSlotRow>()
        val endedToRemove = mutableListOf<String>()
        for ((id, slot) in slots.toList()) {
            when (slot.state) {
                RingSlotState.ENDED -> {
                    if (slot.endedAtMs != null && (nowMs - slot.endedAtMs) >= dayMs) {
                        endedToRemove += id
                    }
                }
                RingSlotState.RINGING -> {
                    // Mid-ring process death (another owner) or >60s past expiry with gone holder:
                    // compensate and mark ENDED (never ring again, §5.3).
                    val gone = isHolderGone(slot.owner, slot.taskGen, owner, activeTaskGens)
                    val fromDeadProcess = slot.owner != null && slot.owner != owner
                    val expiredPast60s = nowMs > slot.ringExpiresAtMs + 60_000L
                    if (gone && (fromDeadProcess || expiredPast60s)) {
                        abandoned += slot
                        slots[id] = slot.copy(state = RingSlotState.ENDED, endedAtMs = nowMs)
                    }
                }
                RingSlotState.RESERVED -> {
                    val gone = isHolderGone(slot.owner, slot.taskGen, owner, activeTaskGens)
                    val expiredPast60s = nowMs > slot.ringExpiresAtMs + 60_000L
                    if (gone && expiredPast60s) {
                        abandoned += slot
                        slots[id] = slot.copy(state = RingSlotState.ENDED, endedAtMs = nowMs)
                    }
                }
            }
        }
        endedToRemove.forEach { slots.remove(it) }
        PurgeReport(abandonedSlots = abandoned)
    }

    override fun wipeAll() = synchronized(lock) {
        wakes.clear()
        slots.clear()
        declines.clear()
    }
}

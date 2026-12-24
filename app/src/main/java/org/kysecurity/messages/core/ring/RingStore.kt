package org.kysecurity.messages.core.ring

/**
 * Durable per-install ring dedup, slot reservation, and pending-decline storage contract
 * (`2026-12-11-android-call-ringing-design.md` §5.3–§5.4).
 *
 * Security invariants:
 * - No `room_id`, `caller_name`, or raw bearer token is ever persisted in any table.
 * - `wake_sealed` is sealed under Keystore alias `org.kysecurity.messages.ring_wakes.v1`
 *   with AAD = `wake_hash`, and cleared to `NULL` as soon as the wake reaches a terminal state.
 * - Every write by a processing holder is fenced on `(owner, taskGen)`.
 */
enum class WakeState {
    PROCESSING,
    RETRY,
    DONE_RANG,
    DONE_STOPPED,
    DONE_IGNORED,
    ;

    val isTerminal: Boolean
        get() = this == DONE_RANG || this == DONE_STOPPED || this == DONE_IGNORED
}

enum class RingSlotState {
    RESERVED,
    RINGING,
    ENDED,
}

data class WakeRow(
    val wakeHash: String,
    val wakeSealed: ByteArray?,
    val state: WakeState,
    val owner: String?,
    val taskGen: Long?,
    val leaseUntilMs: Long?,
    val retryAfterMs: Long?,
    val attempts: Int,
    val windowEndMs: Long,
    val terminalAtMs: Long?,
)

data class RingSlotRow(
    val ringId: String,
    val state: RingSlotState,
    val owner: String?,
    val taskGen: Long?,
    val leaseUntilMs: Long?,
    val ringExpiresAtMs: Long,
    val endedAtMs: Long?,
    val notificationId: Int,
    val requestCodeBase: Int,
    val locallyDeclined: Boolean,
)

data class PendingDeclineRow(
    val ringId: String,
    val sessionOrigin: String,
    val sessionTokenHash: String,
    val owner: String,
    val epoch: Long,
    val taskGen: Long?,
    val leaseUntilMs: Long?,
    val deadlineAtMs: Long,
    val retryAfterMs: Long,
    val attempts: Int,
)

/** Seals/opens raw wake IDs under `org.kysecurity.messages.ring_wakes.v1` (AAD = `wakeHash`). */
interface WakeSealer {
    fun seal(rawWakeId: String, wakeHash: String): ByteArray
    fun open(sealed: ByteArray, wakeHash: String): String?
    fun deleteKey()
}

sealed class TakeWakeResult {
    data class Acquired(val row: WakeRow) : TakeWakeResult()
    data object AlreadyHandledOrBusy : TakeWakeResult()
}

sealed class ReserveSlotResult {
    /** Caller owns this slot and must drive it to RINGING (with [tookOverStale] indicating prior compensation needed). */
    data class Acquired(val slot: RingSlotRow, val tookOverStale: Boolean) : ReserveSlotResult()
    /** Another live holder already reserved/rang it, or it is already ENDED. */
    data class AlreadyExists(val slot: RingSlotRow) : ReserveSlotResult()
}

data class PurgeReport(
    /** Abandoned `reserved` or `ringing` slots whose holder is gone and must be compensated. */
    val abandonedSlots: List<RingSlotRow>,
)

interface RingStore {
    fun tryTakeWake(
        wakeHash: String,
        wakeSealed: ByteArray?,
        owner: String,
        taskGen: Long,
        leaseUntilMs: Long,
        windowEndMs: Long,
        activeTaskGens: Set<Long>,
        nowMs: Long,
    ): TakeWakeResult

    /** Wakes, in any state, whose window ends after [afterMs] and no later than [untilMs]. */
    fun countWakesWithWindowEnd(afterMs: Long, untilMs: Long): Int

    fun renewWakeLease(
        wakeHash: String,
        owner: String,
        taskGen: Long,
        newLeaseUntilMs: Long,
    ): Boolean

    fun markWakeRetry(
        wakeHash: String,
        owner: String,
        taskGen: Long,
        retryAfterMs: Long,
        attempts: Int,
    ): Boolean

    /** Marks wake terminal and ALWAYS sets `wake_sealed = NULL`. */
    fun markWakeTerminal(
        wakeHash: String,
        owner: String,
        taskGen: Long,
        state: WakeState,
        nowMs: Long,
    ): Boolean

    fun forceWakeIgnored(wakeHash: String, nowMs: Long)

    fun tryReserveSlot(
        ringId: String,
        owner: String,
        taskGen: Long,
        leaseUntilMs: Long,
        ringExpiresAtMs: Long,
        activeTaskGens: Set<Long>,
        nowMs: Long,
    ): ReserveSlotResult

    fun markSlotRinging(ringId: String, owner: String, taskGen: Long): Boolean

    /** Releases a `RESERVED` slot owned by `(owner, taskGen)` when `startRinging` failed so retry can re-acquire it. */
    fun releaseReservedSlot(ringId: String, owner: String, taskGen: Long): Boolean

    fun markSlotEnded(ringId: String, locallyDeclined: Boolean, nowMs: Long): RingSlotRow?

    fun getSlot(ringId: String): RingSlotRow?

    /** Allocates a fresh block of request codes for a ring whose unlock was cancelled (§5.4). */
    fun rotateSlotRequestCodes(ringId: String): RingSlotRow?

    /**
     * Atomically persists a `pending_declines` row AND marks the `ring_slots` row `ENDED`
     * with `locallyDeclined = true` in a single transaction BEFORE tearing down local UI (§5.4).
     */
    fun insertPendingDeclineAndEndSlot(row: PendingDeclineRow, nowMs: Long): Boolean

    fun tryLeasePendingDecline(
        ringId: String,
        owner: String,
        taskGen: Long,
        epoch: Long,
        leaseUntilMs: Long,
        activeTaskGens: Set<Long>,
        nowMs: Long,
    ): PendingDeclineRow?

    fun updatePendingDeclineRetry(
        ringId: String,
        owner: String,
        taskGen: Long,
        retryAfterMs: Long,
        attempts: Int,
    ): Boolean

    fun deletePendingDecline(ringId: String): Boolean

    fun deletePendingDeclinesForSession(sessionOrigin: String, sessionTokenHash: String): Int

    fun deleteAllPendingDeclines(): Int

    fun hasPendingDeclines(): Boolean

    fun findEligibleWakes(owner: String, activeTaskGens: Set<Long>, nowMs: Long): List<WakeRow>

    fun findEligibleDeclines(owner: String, activeTaskGens: Set<Long>, nowMs: Long): List<PendingDeclineRow>

    fun earliestPendingDeadlineMs(owner: String, activeTaskGens: Set<Long>, nowMs: Long): Long?

    /**
     * Runs startup/wake purge pass (§5.3):
     * - removes terminal wakes and ended slots older than 24 h;
     * - removes expired pending_declines (`nowMs >= deadlineAtMs`);
     * - returns abandoned `reserved` or `ringing` slots (holder gone, either mid-ring restart or >60s past expiry)
     *   for compensation and marks abandoned `ringing` slots `ENDED`.
     */
    fun purge(owner: String, activeTaskGens: Set<Long>, nowMs: Long): PurgeReport

    /** Wipes all three tables (sign-out and every wipe tier). */
    fun wipeAll()
}

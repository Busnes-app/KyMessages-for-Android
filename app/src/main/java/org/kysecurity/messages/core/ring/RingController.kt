package org.kysecurity.messages.core.ring

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.lifecycle.SessionIdentity
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

/**
 * In-memory active ring metadata held ONLY for the lifetime of an active ring in this process
 * (`2026-12-11-android-call-ringing-design.md` §5.2–§5.4). Never persisted to disk or Intent extras.
 */
data class ActiveRingRecord(
    val ringId: String,
    val roomId: String,
    val callerUserId: String,
    val callerName: String,
    val video: Boolean,
    val guests: Boolean,
    val expiresAtMs: Long,
    val notificationId: Int,
    val requestCodeBase: Int,
    val identity: SessionIdentity,
    val epoch: Long,
)

data class PendingAnswer(
    val ringId: String,
    val roomId: String,
    val video: Boolean,
    val guests: Boolean,
    val identity: SessionIdentity,
    val epoch: Long,
)

/** Resolved session credential + classification for claiming or declining a ring. */
sealed class RingAuthContext {
    data class Authorized(
        val identity: SessionIdentity,
        val epoch: Long,
        val pin: String?,
        val isHostedKeyring: Boolean,
        val port: RingWakePort,
    ) : RingAuthContext()

    /** DENIED origin, guest, demo, or no active account: never claim, never ring. */
    data object Refused : RingAuthContext()

    /** Transient classification/network failure (e.g. ServerMode.UNKNOWN): retry within window/deadline. */
    data object TransientUnavailable : RingAuthContext()
}

/** Platform side effects owned by Android (notifications, Core-Telecom, RingActivity, JobScheduler). */
interface RingPlatformPort {
    /**
     * Posts the `CallStyle` incoming-call notification (by tag `record.ringId`) AND registers
     * Core-Telecom `addCall`. Returns `true` ONLY when BOTH succeeded; if either failed, the
     * implementation must already have compensated the other before returning `false`.
     */
    suspend fun startRinging(record: ActiveRingRecord, localHandle: String): Boolean

    /** Re-posts the active notification with fresh `FLAG_IMMUTABLE | FLAG_ONE_SHOT` PendingIntents (`setOnlyAlertOnce(true)`). */
    fun refreshRingNotification(record: ActiveRingRecord, localHandle: String)

    /** Cancels notification by tag (`ringId`), stops ring service if idle, and optionally disconnects Telecom. */
    fun stopRinging(ringId: String, notificationId: Int, keepTelecomActive: Boolean = false)

    /** Marks a Telecom call active after the media call joins while incoming ringing stops. */
    fun markTelecomActive(ringId: String) {}

    /** Disconnects a Telecom call whose answered media session has ended or been wiped. */
    fun disconnectTelecom(ringId: String) {}

    /** Posts a missed-call notification (named if `callerName`/`roomId` known, generic otherwise). */
    fun postMissedCall(ringId: String, callerName: String?, roomId: String?)

    /** Cancels all missed-call notifications for the wiped/bumped identity. */
    fun cancelMissedCalls()

    /** Schedules expedited `PendingDeclineJobService` (`setExpedited(true)`, `NETWORK_TYPE_ANY`). */
    fun schedulePendingDeclineJob()

    /** Cancels `PendingDeclineJobService` once `pending_declines` is empty or wiped. */
    fun cancelPendingDeclineJob()

    /** Notifies any open `RingActivity` of a rotated handle after cancelled unlock (§5.4). */
    fun onHandleRotated(ringId: String, newHandle: String) {}
}

/**
 * Single serial actor owning incoming-call wake dedup, ring slot lifecycle, handle fencing,
 * local timeout fallback, Answer fencing, and durable Decline retries
 * (`2026-12-11-android-call-ringing-design.md` §5.2–§5.5).
 */
class RingController(
    private val store: RingStore,
    private val sealer: WakeSealer,
    private val platform: RingPlatformPort,
    private val resolveAuth: suspend () -> RingAuthContext,
    private val currentSessionAndEpoch: () -> Pair<SessionIdentity, Long>?,
    private val scope: CoroutineScope,
    private val workDispatcher: CoroutineDispatcher,
    private val nowMs: () -> Long = System::currentTimeMillis,
    /** How long the server's confirmation of a hosted account still counts, null for a self-hosted one. */
    private val confirmedForMs: () -> Long? = { null },
    val ownerId: String = UUID.randomUUID().toString(),
) {
    private val lock = Any()
    /** Serializes missed-call notification posting against session teardown (`onEpochBump`). */
    private val notifFence = Any()
    /** Makes counting and storing one step, so concurrent pushes can't pass [MAX_WAKES_PER_WINDOW]. */
    private val wakeIntakeLock = Any()

    /** Guarded by [wakeIntakeLock]. */
    private var lastIntakePurgeMs: Long? = null
    private val taskGenSeq = AtomicLong(0L)
    private val activeTaskGens = ConcurrentHashMap.newKeySet<Long>()

    private data class AnsweredRingRef(
        val identity: SessionIdentity,
        val epoch: Long,
        val roomId: String,
    )

    // Active ring state in memory ONLY (never persisted to disk).
    private val activeByRingId = LinkedHashMap<String, ActiveRingRecord>()
    private val handleToRingId = LinkedHashMap<String, String>()
    private val ringIdToHandle = LinkedHashMap<String, String>()
    private val answeredRoomByRingId = LinkedHashMap<String, AnsweredRingRef>()
    private val answeredMediaActiveRingIds = LinkedHashSet<String>()
    private val timeoutJobs = HashMap<String, Job>()
    private var pendingAnswer: PendingAnswer? = null
    private val _pendingAnswerSeq = MutableStateFlow(0L)
    /** Monotonic counter incremented whenever a new [PendingAnswer] is queued for `MainActivity`. */
    val pendingAnswerSeq: StateFlow<Long> = _pendingAnswerSeq.asStateFlow()
    private val _endedRingEvents = MutableSharedFlow<String>(extraBufferCapacity = 32)
    /** Emits a `ringId` (or `""` on epoch bump/wipe, covering every ring of that session) whenever a ring ends, is declined, or is invalidated. */
    val endedRingEvents: SharedFlow<String> = _endedRingEvents.asSharedFlow()
    private var retryTimerJob: Job? = null

    private val random = SecureRandom()

    fun activeRingForHandle(handle: String): ActiveRingRecord? = synchronized(lock) {
        val current = currentSessionAndEpoch() ?: return null
        val ringId = handleToRingId[handle] ?: return null
        val rec = activeByRingId[ringId] ?: return null
        if (rec.identity != current.first || rec.epoch != current.second) null else rec
    }

    fun hasActiveRings(): Boolean = synchronized(lock) { activeByRingId.isNotEmpty() }

    /** Returns the current local handle for an active ring belonging to the current `(SessionIdentity, epoch)`. */
    fun handleForRingId(ringId: String): String? = synchronized(lock) {
        val current = currentSessionAndEpoch() ?: return null
        val rec = activeByRingId[ringId] ?: return null
        if (rec.identity != current.first || rec.epoch != current.second) return null
        ringIdToHandle[ringId]
    }

    /** Returns the room ID for an active ring or an answer-in-progress so Telecom disconnect can cancel an in-flight join. */
    fun roomIdForRingOrAnswer(ringId: String): String? = synchronized(lock) {
        val current = currentSessionAndEpoch() ?: return null
        activeByRingId[ringId]?.takeIf { it.identity == current.first && it.epoch == current.second }?.roomId
            ?: pendingAnswer?.takeIf { it.ringId == ringId && it.identity == current.first && it.epoch == current.second }?.roomId
            ?: answeredRoomByRingId[ringId]?.takeIf { it.identity == current.first && it.epoch == current.second }?.roomId
    }

    /**
     * Returns `true` iff [ringId] belongs to the current `(SessionIdentity, epoch)` and has not
     * been declined, timed out, ended, or wiped. Used by `MainActivity` to guard deferred
     * permission callbacks against starting a call after a headset/Telecom hang-up.
     */
    fun isRingAnswerStillCurrent(ringId: String): Boolean = roomIdForRingOrAnswer(ringId) != null

    fun pendingAnswerSnapshot(): PendingAnswer? = synchronized(lock) { pendingAnswer }

    /**
     * Startup / recovery pass (§5.3–§5.4): purges expired rows, compensates any abandoned slots
     * from a dead process, re-enqueues eligible wakes and pending declines, and arms the retry timer.
     */
    fun onStart() {
        scope.launch(workDispatcher) {
            purge()
            scanAndSchedule()
        }
    }

    private fun purge() {
        val report = store.purge(ownerId, activeTaskGens, nowMs())
        for (slot in report.abandonedSlots) {
            platform.stopRinging(slot.ringId, slot.notificationId)
        }
    }

    /**
     * Wakes arrive for as long as the process lives, so [onStart] alone would let them pile up. Not
     * while a call rings: were the phone's clock set forward, the wake that is ringing would look a
     * day old, and the same wake could ring again.
     */
    private fun purgeDuringIntake(now: Long) {
        val last = lastIntakePurgeMs
        if (last != null && now - last in 0 until PURGE_EVERY_MS) return
        lastIntakePurgeMs = now
        scope.launch(workDispatcher) { if (!hasActiveRings()) runCatching { purge() } }
    }

    /** Entry point for FCM (`KyFirebaseMessagingService`) and UnifiedPush (`KyMessagesUnifiedPushService`). */
    fun onWakeReceived(rawWakeId: String): Unit = synchronized(wakeIntakeLock) {
        val wakeHash = RingProtocol.sha256Hex(rawWakeId)
        val now = nowMs()
        purgeDuringIntake(now)
        // Every wake taken in the last window counts, whatever became of it. The upper bound skips
        // rows from before the clock was set back. Refused before anything is sealed or stored.
        if (store.countWakesWithWindowEnd(now, now + WAKE_WINDOW_MS) >= MAX_WAKES_PER_WINDOW) return
        val sealed = try {
            sealer.seal(rawWakeId, wakeHash)
        } catch (_: Exception) {
            return
        }
        val gen = taskGenSeq.incrementAndGet()
        activeTaskGens.add(gen)
        val taken = store.tryTakeWake(
            wakeHash = wakeHash,
            wakeSealed = sealed,
            owner = ownerId,
            taskGen = gen,
            leaseUntilMs = now + LEASE_MS,
            windowEndMs = now + WAKE_WINDOW_MS,
            activeTaskGens = activeTaskGens,
            nowMs = now,
        )
        if (taken !is TakeWakeResult.Acquired) {
            activeTaskGens.remove(gen)
            return
        }
        launchWakeTask(taken.row, rawWakeId, gen)
    }

    /**
     * Synchronous epoch-bump teardown (§5.4): MUST complete before `KeyringLifecycle.bump()` returns.
     * Stops all ringing, cancels notifications, invalidates handles & pending answers, deletes
     * `pending_declines` for the identity, and cancels `PendingDeclineJobService` if empty.
     */
    fun onEpochBump(identity: SessionIdentity?, wipeAllStorage: Boolean = false) {
        val toStop: List<Pair<String, Int>>
        val answeredToDisconnect: List<String>
        synchronized(lock) {
            toStop = activeByRingId.values
                .filter { identity == null || it.identity == identity }
                .map { it.ringId to it.notificationId }
            for ((ringId, _) in toStop) {
                removeActiveLocked(ringId)
            }
            if (identity == null || pendingAnswer?.identity == identity) {
                pendingAnswer = null
            }
            if (identity == null) {
                answeredToDisconnect = answeredRoomByRingId.keys.toList()
                answeredRoomByRingId.clear()
                answeredMediaActiveRingIds.clear()
            } else {
                answeredToDisconnect = answeredRoomByRingId
                    .filterValues { it.identity == identity }
                    .keys
                    .toList()
                answeredRoomByRingId.entries.removeAll { it.value.identity == identity }
                answeredMediaActiveRingIds.removeAll(answeredToDisconnect.toSet())
            }
        }
        _endedRingEvents.tryEmit("")
        for ((ringId, notifId) in toStop) {
            runCatching { platform.stopRinging(ringId, notifId) }
            runCatching { store.markSlotEnded(ringId, locallyDeclined = false, nowMs = nowMs()) }
        }
        for (ringId in answeredToDisconnect) {
            runCatching { platform.disconnectTelecom(ringId) }
        }
        synchronized(notifFence) {
            runCatching { platform.cancelMissedCalls() }
        }
        // Keep storage/key teardown synchronous so a subsequent sign-in cannot race with an
        // in-flight wipeAll on Dispatchers.IO, while isolating each step with runCatching so a
        // storage/Keystore error never blocks the remaining teardown steps.
        if (wipeAllStorage) {
            runCatching { store.wipeAll() }
            runCatching { sealer.deleteKey() }
            runCatching { platform.cancelPendingDeclineJob() }
        } else if (identity != null) {
            val stillHasPending = runCatching {
                store.deletePendingDeclinesForSession(
                    sessionOrigin = KeyringOriginPolicy.normalizeOrigin(identity.origin),
                    sessionTokenHash = RingProtocol.sha256Hex(identity.token),
                )
                store.hasPendingDeclines()
            }.getOrDefault(false)
            if (!stillHasPending) {
                runCatching { platform.cancelPendingDeclineJob() }
            }
        } else {
            runCatching { store.deleteAllPendingDeclines() }
            runCatching { platform.cancelPendingDeclineJob() }
        }
    }

    /**
     * Durable, session- and epoch-fenced Decline (§5.4).
     * Persists `pending_declines` + marks slot `ENDED` in ONE transaction BEFORE tearing down local UI.
     */
    fun onDeclineByHandle(handle: String): Boolean {
        val now = nowMs()
        val current = currentSessionAndEpoch() ?: return false
        val rec = synchronized(lock) {
            val ringId = handleToRingId[handle] ?: return false
            val active = activeByRingId[ringId] ?: return false
            if (active.identity != current.first || active.epoch != current.second) return false
            active
        }
        return declineRingInternal(rec, now)
    }

    /** Decline from Core-Telecom callback (identified directly by `ringId`). */
    fun onDeclineByRingId(ringId: String): Boolean {
        val now = nowMs()
        val current = currentSessionAndEpoch() ?: return false
        val rec = synchronized(lock) {
            val active = activeByRingId[ringId] ?: return false
            if (active.identity != current.first || active.epoch != current.second) return false
            active
        }
        return declineRingInternal(rec, now)
    }

    private fun declineRingInternal(rec: ActiveRingRecord, now: Long): Boolean {
        val deadline = minOf(now + DECLINE_WINDOW_MS, rec.expiresAtMs + 15_000L)
        val row = PendingDeclineRow(
            ringId = rec.ringId,
            sessionOrigin = KeyringOriginPolicy.normalizeOrigin(rec.identity.origin),
            sessionTokenHash = RingProtocol.sha256Hex(rec.identity.token),
            owner = ownerId,
            epoch = rec.epoch,
            taskGen = null,
            leaseUntilMs = null,
            deadlineAtMs = deadline,
            retryAfterMs = now,
            attempts = 0,
        )
        // Step 2: Persist BEFORE tearing down UI.
        val persisted = store.insertPendingDeclineAndEndSlot(row, now)
        if (!persisted) return false

        // Step 3: Schedule expedited background delivery BEFORE stopping foreground work.
        platform.schedulePendingDeclineJob()

        // Step 4: Tear down local ringing synchronously.
        synchronized(lock) {
            removeActiveLocked(rec.ringId)
            answeredRoomByRingId.remove(rec.ringId)
            if (pendingAnswer?.ringId == rec.ringId) {
                pendingAnswer = null
            }
        }
        _endedRingEvents.tryEmit(rec.ringId)
        platform.stopRinging(rec.ringId, rec.notificationId)

        // Step 5: Start immediate delivery attempt.
        scanAndSchedule()
        return true
    }

    /**
     * Begins Answer from `RingActivity` (§5.4).
     * Holds [PendingAnswer] in memory fenced on `(SessionIdentity, epoch)`.
     */
    fun onAnswerByHandle(handle: String): PendingAnswer? {
        val ringId = synchronized(lock) { handleToRingId[handle] } ?: return null
        return onAnswerByRingId(ringId)
    }

    /**
     * Begins Answer from Core-Telecom (Bluetooth / watch / car) or handle lookup (§5.4).
     * Holds [PendingAnswer] in memory fenced on `(SessionIdentity, epoch)`.
     */
    fun onAnswerByRingId(ringId: String): PendingAnswer? {
        val current = currentSessionAndEpoch() ?: return null
        val pending = synchronized(lock) {
            val active = activeByRingId[ringId] ?: return null
            if (active.identity != current.first || active.epoch != current.second) return null
            val next = PendingAnswer(
                ringId = active.ringId,
                roomId = active.roomId,
                video = active.video,
                guests = active.guests,
                identity = active.identity,
                epoch = active.epoch,
            )
            pendingAnswer = next
            answeredRoomByRingId[active.ringId] = AnsweredRingRef(active.identity, active.epoch, active.roomId)
            next
        }
        _pendingAnswerSeq.value += 1L
        return pending
    }

    /**
     * Called when Ready completes and the app is about to call `POST /api/v1/rooms/{roomId}/calls/join`
     * with `ring_id`. Returns `null` if the pending answer was cancelled by an end wake or epoch bump.
     */
    fun consumePendingAnswerIfStillCurrent(): PendingAnswer? {
        val current = currentSessionAndEpoch() ?: return null
        return synchronized(lock) {
            val pending = pendingAnswer ?: return null
            if (pending.identity != current.first || pending.epoch != current.second) {
                pendingAnswer = null
                return null
            }
            if (!activeByRingId.containsKey(pending.ringId)) {
                pendingAnswer = null
                return null
            }
            pendingAnswer = null
            pending
        }
    }

    /**
     * Called after `calls/join` with `ring_id` succeeds (`keepTelecomActive = true`) or ends/fails
     * (`keepTelecomActive = false`). When `keepTelecomActive` is true, ringing UI stops while
     * Telecom and `answeredRoomByRingId` stay attached until [onAnsweredCallEnded] fires.
     */
    fun finishAnsweredOrEndedRing(ringId: String, keepTelecomActive: Boolean = false) {
        val notifId = synchronized(lock) {
            val rec = activeByRingId[ringId]
            removeActiveLocked(ringId)
            if (keepTelecomActive) {
                answeredMediaActiveRingIds.add(ringId)
            } else {
                answeredRoomByRingId.remove(ringId)
                answeredMediaActiveRingIds.remove(ringId)
            }
            if (pendingAnswer?.ringId == ringId) pendingAnswer = null
            rec?.notificationId ?: store.getSlot(ringId)?.notificationId
        }
        store.markSlotEnded(ringId, locallyDeclined = false, nowMs = nowMs())
        if (notifId != null) {
            platform.stopRinging(ringId, notifId, keepTelecomActive = keepTelecomActive)
        } else if (!keepTelecomActive) {
            platform.disconnectTelecom(ringId)
        }
        if (!keepTelecomActive) {
            _endedRingEvents.tryEmit(ringId)
        }
        if (keepTelecomActive) {
            platform.markTelecomActive(ringId)
        }
    }

    /** Called when an answered media call ends (locally, remotely, or via Telecom disconnect). */
    fun onAnsweredCallEnded(ringId: String) {
        val notifId = synchronized(lock) {
            answeredRoomByRingId.remove(ringId)
            answeredMediaActiveRingIds.remove(ringId)
            val rec = activeByRingId[ringId]
            if (rec != null) {
                removeActiveLocked(ringId)
            }
            if (pendingAnswer?.ringId == ringId) pendingAnswer = null
            rec?.notificationId
        }
        _endedRingEvents.tryEmit(ringId)
        if (notifId != null) {
            platform.stopRinging(ringId, notifId, keepTelecomActive = false)
        } else {
            platform.disconnectTelecom(ringId)
        }
    }

    /**
     * Cancelled unlock while the ring is still active (§5.4):
     * clears pending answer, rotates local handle & request codes, updates open `RingActivity`,
     * and re-posts notification with `setOnlyAlertOnce(true)` + fresh `FLAG_ONE_SHOT` PendingIntents.
     */
    fun onUnlockCancelled(ringId: String): String? {
        val updatedPair: Pair<ActiveRingRecord, String>? = synchronized(lock) {
            if (pendingAnswer?.ringId == ringId) pendingAnswer = null
            answeredRoomByRingId.remove(ringId)
            val current = currentSessionAndEpoch() ?: return null
            val rec = activeByRingId[ringId] ?: return null
            if (rec.identity != current.first || rec.epoch != current.second) return null
            val rotatedSlot = store.rotateSlotRequestCodes(ringId) ?: return null
            val oldHandle = ringIdToHandle.remove(ringId)
            if (oldHandle != null) handleToRingId.remove(oldHandle)
            val newHandle = allocateHandle()
            val updatedRec = rec.copy(requestCodeBase = rotatedSlot.requestCodeBase)
            activeByRingId[ringId] = updatedRec
            handleToRingId[newHandle] = ringId
            ringIdToHandle[ringId] = newHandle
            updatedRec to newHandle
        }
        val (rec, newHandle) = updatedPair ?: return null
        platform.onHandleRotated(ringId, newHandle)
        platform.refreshRingNotification(rec, newHandle)
        return newHandle
    }

    /** Scans persisted eligible wakes & pending declines and re-arms the in-process retry timer (§5.3). */
    fun scanAndSchedule() {
        val now = nowMs()
        val wakes = store.findEligibleWakes(ownerId, activeTaskGens, now)
        for (wake in wakes) {
            val raw = wake.wakeSealed?.let { sealer.open(it, wake.wakeHash) }
            if (raw == null) {
                store.forceWakeIgnored(wake.wakeHash, now)
                continue
            }
            val gen = taskGenSeq.incrementAndGet()
            activeTaskGens.add(gen)
            val taken = store.tryTakeWake(
                wakeHash = wake.wakeHash,
                wakeSealed = wake.wakeSealed,
                owner = ownerId,
                taskGen = gen,
                leaseUntilMs = now + LEASE_MS,
                windowEndMs = wake.windowEndMs,
                activeTaskGens = activeTaskGens,
                nowMs = now,
            )
            if (taken is TakeWakeResult.Acquired) {
                launchWakeTask(taken.row, raw, gen)
            } else {
                activeTaskGens.remove(gen)
            }
        }

        val declines = store.findEligibleDeclines(ownerId, activeTaskGens, now)
        for (decline in declines) {
            launchDeclineTask(decline)
        }
        if (!store.hasPendingDeclines()) {
            platform.cancelPendingDeclineJob()
        }
        rearmRetryTimer()
    }

    private fun launchWakeTask(row: WakeRow, rawWakeId: String, taskGen: Long) {
        scope.launch(workDispatcher) {
            val renewJob = scope.launch(workDispatcher) {
                while (true) {
                    delay(LEASE_RENEW_MS)
                    if (!store.renewWakeLease(row.wakeHash, ownerId, taskGen, nowMs() + LEASE_MS)) {
                        break
                    }
                }
            }
            try {
                processWake(row, rawWakeId, taskGen)
            } finally {
                renewJob.cancel()
                activeTaskGens.remove(taskGen)
                rearmRetryTimer()
            }
        }
    }

    private suspend fun processWake(row: WakeRow, rawWakeId: String, taskGen: Long) {
        val auth = when (val resolved = resolveAuth()) {
            is RingAuthContext.Authorized -> resolved
            RingAuthContext.TransientUnavailable -> {
                scheduleWakeRetryOrIgnore(row, taskGen)
                return
            }
            RingAuthContext.Refused -> {
                store.markWakeTerminal(row.wakeHash, ownerId, taskGen, WakeState.DONE_IGNORED, nowMs())
                return
            }
        }
        val claimResult = auth.port.claim(rawWakeId)

        // Fence check: drop stale result if (SessionIdentity, epoch) changed during claim (§5.4).
        val current = currentSessionAndEpoch()
        if (current == null || current.first != auth.identity || current.second != auth.epoch) {
            store.markWakeTerminal(row.wakeHash, ownerId, taskGen, WakeState.DONE_IGNORED, nowMs())
            return
        }

        when (claimResult) {
            is RingClaimResult.LiveRing -> {
                handleLiveRing(row, taskGen, auth, claimResult)
            }
            is RingClaimResult.FinalState -> {
                handleFinalRingState(row, taskGen, auth, claimResult)
            }
            RingClaimResult.NotFound,
            RingClaimResult.DeniedOrigin,
                -> {
                store.markWakeTerminal(row.wakeHash, ownerId, taskGen, WakeState.DONE_IGNORED, nowMs())
            }
            is RingClaimResult.Unauthorized -> {
                store.markWakeTerminal(row.wakeHash, ownerId, taskGen, WakeState.DONE_IGNORED, nowMs())
            }
            is RingClaimResult.TransientError -> {
                scheduleWakeRetryOrIgnore(row, taskGen)
            }
        }
    }

    private suspend fun handleLiveRing(
        row: WakeRow,
        taskGen: Long,
        auth: RingAuthContext.Authorized,
        live: RingClaimResult.LiveRing,
    ) {
        val now = nowMs()
        if (now >= live.expiresAtMs) {
            store.markWakeTerminal(row.wakeHash, ownerId, taskGen, WakeState.DONE_IGNORED, now)
            return
        }
        val reserved = store.tryReserveSlot(
            ringId = live.ringId,
            owner = ownerId,
            taskGen = taskGen,
            leaseUntilMs = now + LEASE_MS,
            ringExpiresAtMs = live.expiresAtMs,
            activeTaskGens = activeTaskGens,
            nowMs = now,
        )
        val slot = when (reserved) {
            is ReserveSlotResult.AlreadyExists -> {
                // Another wake already reserved/rang or ended this ring.
                store.markWakeTerminal(row.wakeHash, ownerId, taskGen, WakeState.DONE_IGNORED, now)
                return
            }
            is ReserveSlotResult.Acquired -> {
                if (reserved.tookOverStale) {
                    platform.stopRinging(reserved.slot.ringId, reserved.slot.notificationId)
                }
                reserved.slot
            }
        }

        // Re-check fencing before side effects.
        val current = currentSessionAndEpoch()
        if (current == null || current.first != auth.identity || current.second != auth.epoch) {
            store.markSlotEnded(live.ringId, locallyDeclined = false, nowMs = nowMs())
            store.markWakeTerminal(row.wakeHash, ownerId, taskGen, WakeState.DONE_IGNORED, nowMs())
            return
        }

        val handle = allocateHandle()
        val record = ActiveRingRecord(
            ringId = live.ringId,
            roomId = live.roomId,
            callerUserId = live.callerUserId,
            callerName = live.callerDisplayName,
            video = live.video,
            guests = live.guests,
            expiresAtMs = live.expiresAtMs,
            notificationId = slot.notificationId,
            requestCodeBase = slot.requestCodeBase,
            identity = auth.identity,
            epoch = auth.epoch,
        )
        synchronized(lock) {
            activeByRingId[live.ringId] = record
            handleToRingId[handle] = live.ringId
            ringIdToHandle[live.ringId] = handle
        }

        val started = platform.startRinging(record, handle)
        if (!started) {
            synchronized(lock) { removeActiveLocked(live.ringId) }
            _endedRingEvents.tryEmit(live.ringId)
            store.releaseReservedSlot(live.ringId, ownerId, taskGen)
            scheduleWakeRetryOrIgnore(row, taskGen)
            return
        }

        // Re-check fencing AND ring state after side effects in case epoch bumped or an end/decline
        // wake removed the ring while addCall / startRinging was suspended.
        val after = currentSessionAndEpoch()
        val stillActive = synchronized(lock) { activeByRingId[live.ringId] === record }
        val slotEnded = store.getSlot(live.ringId)?.state == RingSlotState.ENDED
        if (after == null || after.first != auth.identity || after.second != auth.epoch || !stillActive || slotEnded) {
            synchronized(lock) {
                if (activeByRingId[live.ringId] === record) {
                    removeActiveLocked(live.ringId)
                }
            }
            _endedRingEvents.tryEmit(live.ringId)
            platform.stopRinging(live.ringId, slot.notificationId)
            store.markSlotEnded(live.ringId, locallyDeclined = false, nowMs = nowMs())
            store.markWakeTerminal(row.wakeHash, ownerId, taskGen, WakeState.DONE_IGNORED, nowMs())
            return
        }

        store.markSlotRinging(live.ringId, ownerId, taskGen)
        // Terminal ONLY after side effects complete; clears wake_sealed = NULL (§5.3).
        store.markWakeTerminal(row.wakeHash, ownerId, taskGen, WakeState.DONE_RANG, nowMs())
        armRingTimeout(record)
    }

    private fun handleFinalRingState(
        row: WakeRow,
        taskGen: Long,
        auth: RingAuthContext.Authorized,
        finalState: RingClaimResult.FinalState,
    ) {
        val now = nowMs()
        store.deletePendingDecline(finalState.ringId)
        if (!store.hasPendingDeclines()) {
            platform.cancelPendingDeclineJob()
        }
        val preserveLocalAnswer = synchronized(lock) {
            finalState.ringId in answeredMediaActiveRingIds ||
                (
                    finalState.state == "answered" &&
                        (pendingAnswer?.ringId == finalState.ringId || finalState.ringId in answeredRoomByRingId)
                )
        }
        if (preserveLocalAnswer) {
            // This device is already joining or has joined the call: preserve pendingAnswer,
            // answeredRoomByRingId, and Telecom until onAnsweredCallEnded / local cancel runs.
            store.markSlotEnded(finalState.ringId, locallyDeclined = false, nowMs = now)
            store.markWakeTerminal(row.wakeHash, ownerId, taskGen, WakeState.DONE_STOPPED, now)
            return
        }
        val activeRec = synchronized(lock) {
            val rec = activeByRingId[finalState.ringId]
            removeActiveLocked(finalState.ringId)
            answeredRoomByRingId.remove(finalState.ringId)
            if (pendingAnswer?.ringId == finalState.ringId) {
                pendingAnswer = null
            }
            rec
        }
        _endedRingEvents.tryEmit(finalState.ringId)
        val endedSlot = store.markSlotEnded(finalState.ringId, locallyDeclined = false, nowMs = now)
        val notifId = activeRec?.notificationId ?: endedSlot?.notificationId
        if (notifId != null) {
            platform.stopRinging(finalState.ringId, notifId)
        }
        val locallyDeclined = endedSlot?.locallyDeclined == true
        if ((finalState.state == "expired" || finalState.state == "cancelled") && !locallyDeclined) {
            synchronized(notifFence) {
                val after = currentSessionAndEpoch()
                if (after != null && after.first == auth.identity && after.second == auth.epoch) {
                    // In-memory record present -> named missed call opening room_id;
                    // after mid-ring process death -> generic "Missed call" opening room list (§5.5).
                    platform.postMissedCall(
                        ringId = finalState.ringId,
                        callerName = activeRec?.callerName,
                        roomId = activeRec?.roomId,
                    )
                }
            }
        }
        store.markWakeTerminal(row.wakeHash, ownerId, taskGen, WakeState.DONE_STOPPED, now)
    }

    /** Ends the ring at its own end, or as soon as the server's confirmation has run out; then nobody is named. */
    private fun armRingTimeout(record: ActiveRingRecord) {
        val delayMs = (record.expiresAtMs - nowMs()).coerceAtLeast(0L)
        val job = scope.launch(workDispatcher) {
            var left = delayMs
            var confirmed = true
            while (left > 0L && confirmed) {
                // Read again after each step: the server may have confirmed meanwhile.
                val step = minOf(left, confirmedForMs() ?: left)
                confirmed = step > 0L
                if (confirmed) delay(step)
                left -= step
            }
            val removed = synchronized(lock) {
                val cur = activeByRingId[record.ringId] ?: return@synchronized null
                if (cur.identity != record.identity || cur.epoch != record.epoch) return@synchronized null
                removeActiveLocked(record.ringId)
                answeredRoomByRingId.remove(record.ringId)
                if (pendingAnswer?.ringId == record.ringId) pendingAnswer = null
                cur
            } ?: return@launch
            _endedRingEvents.tryEmit(removed.ringId)
            val ended = store.markSlotEnded(removed.ringId, locallyDeclined = false, nowMs = nowMs())
            platform.stopRinging(removed.ringId, removed.notificationId)
            if (confirmed && ended?.locallyDeclined != true) {
                synchronized(notifFence) {
                    val after = currentSessionAndEpoch()
                    if (after != null && after.first == removed.identity && after.second == removed.epoch) {
                        platform.postMissedCall(
                            ringId = removed.ringId,
                            callerName = removed.callerName,
                            roomId = removed.roomId,
                        )
                    }
                }
            }
        }
        synchronized(lock) {
            timeoutJobs.remove(record.ringId)?.cancel()
            timeoutJobs[record.ringId] = job
        }
    }

    private fun scheduleWakeRetryOrIgnore(row: WakeRow, taskGen: Long) {
        val now = nowMs()
        if (row.attempts >= MAX_WAKE_ATTEMPTS) {
            store.markWakeTerminal(row.wakeHash, ownerId, taskGen, WakeState.DONE_IGNORED, now)
            return
        }
        val backoffMs = (1_000L shl (row.attempts - 1).coerceIn(0, 4))
        val retryAt = now + backoffMs
        if (retryAt >= row.windowEndMs) {
            store.markWakeTerminal(row.wakeHash, ownerId, taskGen, WakeState.DONE_IGNORED, now)
        } else {
            store.markWakeRetry(row.wakeHash, ownerId, taskGen, retryAt, row.attempts)
        }
    }

    private fun launchDeclineTask(row: PendingDeclineRow) {
        val gen = taskGenSeq.incrementAndGet()
        activeTaskGens.add(gen)
        scope.launch(workDispatcher) {
            try {
                val now = nowMs()
                if (now >= row.deadlineAtMs) {
                    store.deletePendingDecline(row.ringId)
                    return@launch
                }
                val current = currentSessionAndEpoch()
                if (current == null ||
                    KeyringOriginPolicy.normalizeOrigin(current.first.origin) != row.sessionOrigin ||
                    RingProtocol.sha256Hex(current.first.token) != row.sessionTokenHash
                ) {
                    store.deletePendingDecline(row.ringId)
                    return@launch
                }
                val auth = when (val resolved = resolveAuth()) {
                    is RingAuthContext.Authorized -> resolved
                    RingAuthContext.TransientUnavailable -> {
                        val leased = store.tryLeasePendingDecline(
                            ringId = row.ringId,
                            owner = ownerId,
                            taskGen = gen,
                            epoch = current.second,
                            leaseUntilMs = now + LEASE_MS,
                            activeTaskGens = activeTaskGens,
                            nowMs = now,
                        ) ?: return@launch
                        val tNow = nowMs()
                        val backoffSec = (1L shl leased.attempts.coerceIn(0, 4)).coerceAtMost(16L)
                        val nextRetry = tNow + backoffSec * 1_000L
                        if (tNow >= leased.deadlineAtMs || nextRetry >= leased.deadlineAtMs) {
                            store.deletePendingDecline(leased.ringId)
                        } else {
                            store.updatePendingDeclineRetry(
                                ringId = leased.ringId,
                                owner = ownerId,
                                taskGen = gen,
                                retryAfterMs = nextRetry,
                                attempts = leased.attempts + 1,
                            )
                        }
                        return@launch
                    }
                    RingAuthContext.Refused -> {
                        store.deletePendingDecline(row.ringId)
                        return@launch
                    }
                }
                val leased = store.tryLeasePendingDecline(
                    ringId = row.ringId,
                    owner = ownerId,
                    taskGen = gen,
                    epoch = auth.epoch,
                    leaseUntilMs = now + LEASE_MS,
                    activeTaskGens = activeTaskGens,
                    nowMs = now,
                ) ?: return@launch

                val res = auth.port.decline(leased.ringId)
                val after = currentSessionAndEpoch()
                if (after == null || after.first != auth.identity || after.second != auth.epoch) {
                    return@launch
                }
                when (res) {
                    is RingDeclineResult.Done,
                    is RingDeclineResult.PermanentFailure,
                    RingDeclineResult.DeniedOrigin,
                        -> {
                        store.deletePendingDecline(leased.ringId)
                    }
                    is RingDeclineResult.Unauthorized -> {
                        store.deletePendingDecline(leased.ringId)
                    }
                    is RingDeclineResult.TransientError -> {
                        val tNow = nowMs()
                        val backoffSec = res.retryAfterSec
                            ?: (1L shl leased.attempts.coerceIn(0, 4)).coerceAtMost(16L)
                        val nextRetry = tNow + backoffSec * 1_000L
                        if (tNow >= leased.deadlineAtMs || nextRetry >= leased.deadlineAtMs) {
                            store.deletePendingDecline(leased.ringId)
                        } else {
                            store.updatePendingDeclineRetry(
                                ringId = leased.ringId,
                                owner = ownerId,
                                taskGen = gen,
                                retryAfterMs = nextRetry,
                                attempts = leased.attempts + 1,
                            )
                        }
                    }
                }
            } finally {
                activeTaskGens.remove(gen)
                if (!store.hasPendingDeclines()) {
                    platform.cancelPendingDeclineJob()
                }
                rearmRetryTimer()
            }
        }
    }

    private fun rearmRetryTimer() {
        synchronized(lock) {
            // Read under the lock: an older time must never replace the timer of a newer one.
            val nextAt = store.earliestPendingDeadlineMs(ownerId, activeTaskGens, nowMs())
            retryTimerJob?.cancel()
            retryTimerJob = if (nextAt != null) {
                val waitMs = (nextAt - nowMs()).coerceAtLeast(1L)
                scope.launch(workDispatcher) {
                    delay(waitMs)
                    scanAndSchedule()
                }
            } else {
                null
            }
        }
    }

    private fun removeActiveLocked(ringId: String) {
        activeByRingId.remove(ringId)
        val oldHandle = ringIdToHandle.remove(ringId)
        if (oldHandle != null) handleToRingId.remove(oldHandle)
        timeoutJobs.remove(ringId)?.cancel()
    }

    private fun allocateHandle(): String {
        val bytes = ByteArray(16)
        random.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    companion object {
        const val LEASE_MS = 15_000L
        const val LEASE_RENEW_MS = 10_000L
        const val WAKE_WINDOW_MS = 60_000L
        /**
         * Bounds what a flood on the UnifiedPush endpoint can store and send to the server. It must
         * never bite on real calls: the end wake it refused would leave an ended call ringing. The
         * server sends an account at most 20 rings an hour, each with at most one end wake
         * (design §4.5), so 40 wakes, and this takes ten accounts' whole hour at once: 10 * 40.
         * Setting the phone's clock back reopens the window; only the phone's own user can do that.
         */
        const val MAX_WAKES_PER_WINDOW = 400

        /** How often wakes a day old are deleted while new ones arrive. */
        const val PURGE_EVERY_MS = 60_000L
        const val DECLINE_WINDOW_MS = 60_000L
        const val MAX_WAKE_ATTEMPTS = 3
    }
}

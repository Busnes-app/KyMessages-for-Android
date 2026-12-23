package org.kysecurity.messages.ring

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import org.kysecurity.messages.core.ring.PendingDeclineRow
import org.kysecurity.messages.core.ring.PurgeReport
import org.kysecurity.messages.core.ring.ReserveSlotResult
import org.kysecurity.messages.core.ring.RingSlotRow
import org.kysecurity.messages.core.ring.RingSlotState
import org.kysecurity.messages.core.ring.RingStore
import org.kysecurity.messages.core.ring.TakeWakeResult
import org.kysecurity.messages.core.ring.WakeRow
import org.kysecurity.messages.core.ring.WakeSealer
import org.kysecurity.messages.core.ring.WakeState
import org.kysecurity.messages.storage.KeystoreCipher
import java.nio.charset.StandardCharsets

/**
 * Hardware-backed Keystore sealer for raw wake IDs (`2026-12-11-android-call-ringing-design.md` §5.3).
 * Alias: `org.kysecurity.messages.ring_wakes.v1`, AES-256-GCM, no unlocked-device requirement so
 * a locked phone can recover pending wakes. AAD is the wake hash.
 */
class KeystoreWakeSealer : WakeSealer {
    private val cipher = KeystoreCipher(KEY_ALIAS)

    override fun seal(rawWakeId: String, wakeHash: String): ByteArray {
        val plain = rawWakeId.toByteArray(StandardCharsets.UTF_8)
        return try {
            cipher.seal(plain, wakeHash.toByteArray(StandardCharsets.UTF_8))
        } finally {
            plain.fill(0)
        }
    }

    override fun open(sealed: ByteArray, wakeHash: String): String? = try {
        val plain = cipher.open(sealed, wakeHash.toByteArray(StandardCharsets.UTF_8))
        try {
            String(plain, StandardCharsets.UTF_8)
        } finally {
            plain.fill(0)
        }
    } catch (_: Exception) {
        null
    }

    override fun deleteKey() {
        runCatching { cipher.deleteKey() }
    }

    companion object {
        const val KEY_ALIAS = "org.kysecurity.messages.ring_wakes.v1"
    }
}

/**
 * SQLite-backed [RingStore] in no-unlock app storage (`2026-12-11-android-call-ringing-design.md` §5.3–§5.4).
 * All transactions serialize under one process-wide lock. Never stores `room_id`, `caller_name`,
 * or raw bearer tokens.
 */
class SqliteRingStore(context: Context) : RingStore {
    private val dbLock = Any()
    private val helper = DbHelper(context.applicationContext)

    private class DbHelper(context: Context) : SQLiteOpenHelper(context, DB_NAME, null, DB_VERSION) {
        override fun onCreate(db: SQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE ring_wakes (
                    wake_hash TEXT PRIMARY KEY,
                    wake_sealed BLOB,
                    state TEXT NOT NULL,
                    owner TEXT,
                    task_gen INTEGER,
                    lease_until INTEGER,
                    retry_after INTEGER,
                    attempts INTEGER NOT NULL,
                    window_end INTEGER NOT NULL,
                    terminal_at INTEGER
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE ring_slots (
                    ring_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    owner TEXT,
                    task_gen INTEGER,
                    lease_until INTEGER,
                    ring_expires_at INTEGER NOT NULL,
                    ended_at INTEGER,
                    notification_id INTEGER NOT NULL,
                    request_code_base INTEGER NOT NULL,
                    locally_declined INTEGER NOT NULL DEFAULT 0
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE pending_declines (
                    ring_id TEXT PRIMARY KEY,
                    session_origin TEXT NOT NULL,
                    session_token_hash TEXT NOT NULL,
                    owner TEXT NOT NULL,
                    epoch INTEGER NOT NULL,
                    task_gen INTEGER,
                    lease_until INTEGER,
                    deadline_at INTEGER NOT NULL,
                    retry_after INTEGER NOT NULL,
                    attempts INTEGER NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE ring_counters (
                    name TEXT PRIMARY KEY,
                    value INTEGER NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL("INSERT INTO ring_counters(name, value) VALUES ('notif_id', 7000)")
            db.execSQL("INSERT INTO ring_counters(name, value) VALUES ('req_code', 20000)")
        }

        override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) = Unit

        /** Not a new version: an earlier build must still be able to open the database. */
        override fun onOpen(db: SQLiteDatabase) {
            if (!db.isReadOnly) db.execSQL(WAKE_WINDOW_INDEX)
        }
    }

    private fun nextCounter(db: SQLiteDatabase, name: String, step: Int): Int {
        val cur = db.rawQuery("SELECT value FROM ring_counters WHERE name = ?", arrayOf(name)).use { c ->
            if (c.moveToFirst()) c.getInt(0) else 20000
        }
        val next = if (cur > Int.MAX_VALUE - 1000) 20000 else cur + step
        db.execSQL("UPDATE ring_counters SET value = ? WHERE name = ?", arrayOf<Any>(next, name))
        return cur
    }

    private fun isHolderGone(
        rowOwner: String?,
        rowTaskGen: Long?,
        currentOwner: String,
        activeTaskGens: Set<Long>,
    ): Boolean {
        if (rowOwner == null || rowOwner != currentOwner) return true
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
    ): TakeWakeResult = synchronized(dbLock) {
        val db = helper.writableDatabase
        db.beginTransaction()
        try {
            val existing = queryWake(db, wakeHash)
            if (existing == null) {
                val cv = ContentValues().apply {
                    put("wake_hash", wakeHash)
                    put("wake_sealed", wakeSealed)
                    put("state", WakeState.PROCESSING.name)
                    put("owner", owner)
                    put("task_gen", taskGen)
                    put("lease_until", leaseUntilMs)
                    putNull("retry_after")
                    put("attempts", 1)
                    put("window_end", windowEndMs)
                    putNull("terminal_at")
                }
                db.insertOrThrow("ring_wakes", null, cv)
                db.setTransactionSuccessful()
                return TakeWakeResult.Acquired(
                    WakeRow(wakeHash, wakeSealed?.clone(), WakeState.PROCESSING, owner, taskGen, leaseUntilMs, null, 1, windowEndMs, null),
                )
            }
            if (existing.state.isTerminal) return TakeWakeResult.AlreadyHandledOrBusy
            if (nowMs >= existing.windowEndMs) {
                markWakeIgnoredLocked(db, wakeHash, nowMs)
                db.setTransactionSuccessful()
                return TakeWakeResult.AlreadyHandledOrBusy
            }
            val canTake = when (existing.state) {
                WakeState.RETRY -> (existing.retryAfterMs ?: 0L) <= nowMs
                WakeState.PROCESSING -> (existing.leaseUntilMs ?: 0L) <= nowMs &&
                    isHolderGone(existing.owner, existing.taskGen, owner, activeTaskGens)
                else -> false
            }
            if (!canTake) return TakeWakeResult.AlreadyHandledOrBusy
            val sealedToKeep = existing.wakeSealed ?: wakeSealed
            val cv = ContentValues().apply {
                if (sealedToKeep != null) put("wake_sealed", sealedToKeep)
                put("state", WakeState.PROCESSING.name)
                put("owner", owner)
                put("task_gen", taskGen)
                put("lease_until", leaseUntilMs)
                putNull("retry_after")
                put("attempts", existing.attempts + 1)
            }
            db.update("ring_wakes", cv, "wake_hash = ?", arrayOf(wakeHash))
            db.setTransactionSuccessful()
            TakeWakeResult.Acquired(
                existing.copy(
                    wakeSealed = sealedToKeep?.clone(),
                    state = WakeState.PROCESSING,
                    owner = owner,
                    taskGen = taskGen,
                    leaseUntilMs = leaseUntilMs,
                    retryAfterMs = null,
                    attempts = existing.attempts + 1,
                ),
            )
        } finally {
            db.endTransaction()
        }
    }

    override fun countWakesWithWindowEnd(afterMs: Long, untilMs: Long): Int = synchronized(dbLock) {
        helper.readableDatabase.rawQuery(
            "SELECT COUNT(*) FROM ring_wakes WHERE window_end > ? AND window_end <= ?",
            arrayOf(afterMs.toString(), untilMs.toString()),
        ).use { c -> if (c.moveToFirst()) c.getInt(0) else 0 }
    }

    override fun renewWakeLease(wakeHash: String, owner: String, taskGen: Long, newLeaseUntilMs: Long): Boolean =
        synchronized(dbLock) {
            val cv = ContentValues().apply { put("lease_until", newLeaseUntilMs) }
            val n = helper.writableDatabase.update(
                "ring_wakes",
                cv,
                "wake_hash = ? AND state = ? AND owner = ? AND task_gen = ?",
                arrayOf(wakeHash, WakeState.PROCESSING.name, owner, taskGen.toString()),
            )
            n == 1
        }

    override fun markWakeRetry(wakeHash: String, owner: String, taskGen: Long, retryAfterMs: Long, attempts: Int): Boolean =
        synchronized(dbLock) {
            val cv = ContentValues().apply {
                put("state", WakeState.RETRY.name)
                putNull("owner")
                putNull("task_gen")
                putNull("lease_until")
                put("retry_after", retryAfterMs)
                put("attempts", attempts)
            }
            val n = helper.writableDatabase.update(
                "ring_wakes",
                cv,
                "wake_hash = ? AND state = ? AND owner = ? AND task_gen = ?",
                arrayOf(wakeHash, WakeState.PROCESSING.name, owner, taskGen.toString()),
            )
            n == 1
        }

    override fun markWakeTerminal(wakeHash: String, owner: String, taskGen: Long, state: WakeState, nowMs: Long): Boolean =
        synchronized(dbLock) {
            require(state.isTerminal)
            val cv = ContentValues().apply {
                put("state", state.name)
                putNull("wake_sealed") // Always clear raw wake secret on terminal state (§5.3)
                putNull("owner")
                putNull("task_gen")
                putNull("lease_until")
                putNull("retry_after")
                put("terminal_at", nowMs)
            }
            val n = helper.writableDatabase.update(
                "ring_wakes",
                cv,
                "wake_hash = ? AND owner = ? AND task_gen = ?",
                arrayOf(wakeHash, owner, taskGen.toString()),
            )
            n == 1
        }

    override fun forceWakeIgnored(wakeHash: String, nowMs: Long) = synchronized(dbLock) {
        markWakeIgnoredLocked(helper.writableDatabase, wakeHash, nowMs)
    }

    private fun markWakeIgnoredLocked(db: SQLiteDatabase, wakeHash: String, nowMs: Long) {
        val cv = ContentValues().apply {
            put("state", WakeState.DONE_IGNORED.name)
            putNull("wake_sealed")
            putNull("owner")
            putNull("task_gen")
            putNull("lease_until")
            putNull("retry_after")
            put("terminal_at", nowMs)
        }
        db.update("ring_wakes", cv, "wake_hash = ?", arrayOf(wakeHash))
    }

    override fun tryReserveSlot(
        ringId: String,
        owner: String,
        taskGen: Long,
        leaseUntilMs: Long,
        ringExpiresAtMs: Long,
        activeTaskGens: Set<Long>,
        nowMs: Long,
    ): ReserveSlotResult = synchronized(dbLock) {
        val db = helper.writableDatabase
        db.beginTransaction()
        try {
            val existing = querySlot(db, ringId)
            if (existing == null) {
                val notifId = nextCounter(db, "notif_id", 1)
                val reqBase = nextCounter(db, "req_code", 4)
                val cv = ContentValues().apply {
                    put("ring_id", ringId)
                    put("state", RingSlotState.RESERVED.name)
                    put("owner", owner)
                    put("task_gen", taskGen)
                    put("lease_until", leaseUntilMs)
                    put("ring_expires_at", ringExpiresAtMs)
                    putNull("ended_at")
                    put("notification_id", notifId)
                    put("request_code_base", reqBase)
                    put("locally_declined", 0)
                }
                db.insertOrThrow("ring_slots", null, cv)
                db.setTransactionSuccessful()
                return ReserveSlotResult.Acquired(
                    RingSlotRow(ringId, RingSlotState.RESERVED, owner, taskGen, leaseUntilMs, ringExpiresAtMs, null, notifId, reqBase, false),
                    tookOverStale = false,
                )
            }
            if (existing.state == RingSlotState.RESERVED &&
                (existing.leaseUntilMs ?: 0L) <= nowMs &&
                isHolderGone(existing.owner, existing.taskGen, owner, activeTaskGens)
            ) {
                val cv = ContentValues().apply {
                    put("owner", owner)
                    put("task_gen", taskGen)
                    put("lease_until", leaseUntilMs)
                    put("ring_expires_at", ringExpiresAtMs)
                }
                db.update("ring_slots", cv, "ring_id = ? AND state = ?", arrayOf(ringId, RingSlotState.RESERVED.name))
                db.setTransactionSuccessful()
                return ReserveSlotResult.Acquired(
                    existing.copy(owner = owner, taskGen = taskGen, leaseUntilMs = leaseUntilMs, ringExpiresAtMs = ringExpiresAtMs),
                    tookOverStale = true,
                )
            }
            ReserveSlotResult.AlreadyExists(existing)
        } finally {
            db.endTransaction()
        }
    }

    override fun markSlotRinging(ringId: String, owner: String, taskGen: Long): Boolean = synchronized(dbLock) {
        val cv = ContentValues().apply { put("state", RingSlotState.RINGING.name) }
        helper.writableDatabase.update(
            "ring_slots",
            cv,
            "ring_id = ? AND state = ? AND owner = ? AND task_gen = ?",
            arrayOf(ringId, RingSlotState.RESERVED.name, owner, taskGen.toString()),
        ) == 1
    }

    override fun releaseReservedSlot(ringId: String, owner: String, taskGen: Long): Boolean =
        synchronized(dbLock) {
            val n = helper.writableDatabase.delete(
                "ring_slots",
                "ring_id = ? AND state = ? AND owner = ? AND task_gen = ?",
                arrayOf(ringId, RingSlotState.RESERVED.name, owner, taskGen.toString()),
            )
            n == 1
        }

    override fun markSlotEnded(ringId: String, locallyDeclined: Boolean, nowMs: Long): RingSlotRow? =
        synchronized(dbLock) {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                val existing = querySlot(db, ringId) ?: return null
                val declinedFlag = if (existing.locallyDeclined || locallyDeclined) 1 else 0
                val endedAt = existing.endedAtMs ?: nowMs
                val cv = ContentValues().apply {
                    put("state", RingSlotState.ENDED.name)
                    put("ended_at", endedAt)
                    put("locally_declined", declinedFlag)
                }
                db.update("ring_slots", cv, "ring_id = ?", arrayOf(ringId))
                db.setTransactionSuccessful()
                existing.copy(state = RingSlotState.ENDED, endedAtMs = endedAt, locallyDeclined = declinedFlag == 1)
            } finally {
                db.endTransaction()
            }
        }

    override fun getSlot(ringId: String): RingSlotRow? = synchronized(dbLock) {
        querySlot(helper.readableDatabase, ringId)
    }

    override fun rotateSlotRequestCodes(ringId: String): RingSlotRow? = synchronized(dbLock) {
        val db = helper.writableDatabase
        db.beginTransaction()
        try {
            val existing = querySlot(db, ringId) ?: return null
            if (existing.state != RingSlotState.RINGING) return null
            val nextBase = nextCounter(db, "req_code", 4)
            val cv = ContentValues().apply { put("request_code_base", nextBase) }
            db.update("ring_slots", cv, "ring_id = ?", arrayOf(ringId))
            db.setTransactionSuccessful()
            existing.copy(requestCodeBase = nextBase)
        } finally {
            db.endTransaction()
        }
    }

    override fun insertPendingDeclineAndEndSlot(row: PendingDeclineRow, nowMs: Long): Boolean =
        synchronized(dbLock) {
            val db = helper.writableDatabase
            db.beginTransaction()
            try {
                val slot = querySlot(db, row.ringId)
                if (slot != null) {
                    if (slot.state == RingSlotState.ENDED) return false
                    val slotCv = ContentValues().apply {
                        put("state", RingSlotState.ENDED.name)
                        put("ended_at", nowMs)
                        put("locally_declined", 1)
                    }
                    db.update("ring_slots", slotCv, "ring_id = ?", arrayOf(row.ringId))
                }
                val cv = ContentValues().apply {
                    put("ring_id", row.ringId)
                    put("session_origin", row.sessionOrigin)
                    put("session_token_hash", row.sessionTokenHash)
                    put("owner", row.owner)
                    put("epoch", row.epoch)
                    if (row.taskGen != null) put("task_gen", row.taskGen) else putNull("task_gen")
                    if (row.leaseUntilMs != null) put("lease_until", row.leaseUntilMs) else putNull("lease_until")
                    put("deadline_at", row.deadlineAtMs)
                    put("retry_after", row.retryAfterMs)
                    put("attempts", row.attempts)
                }
                db.insertWithOnConflict("pending_declines", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
                db.setTransactionSuccessful()
                true
            } finally {
                db.endTransaction()
            }
        }

    override fun tryLeasePendingDecline(
        ringId: String,
        owner: String,
        taskGen: Long,
        epoch: Long,
        leaseUntilMs: Long,
        activeTaskGens: Set<Long>,
        nowMs: Long,
    ): PendingDeclineRow? = synchronized(dbLock) {
        val db = helper.writableDatabase
        db.beginTransaction()
        try {
            val row = queryDecline(db, ringId) ?: return null
            if (nowMs >= row.deadlineAtMs) {
                db.delete("pending_declines", "ring_id = ?", arrayOf(ringId))
                db.setTransactionSuccessful()
                return null
            }
            val leaseActive = (row.leaseUntilMs ?: 0L) > nowMs &&
                !isHolderGone(row.owner, row.taskGen, owner, activeTaskGens)
            if (leaseActive) return null
            if (row.retryAfterMs > nowMs && row.leaseUntilMs == null) return null
            val cv = ContentValues().apply {
                put("owner", owner)
                put("epoch", epoch)
                put("task_gen", taskGen)
                put("lease_until", leaseUntilMs)
            }
            db.update("pending_declines", cv, "ring_id = ?", arrayOf(ringId))
            db.setTransactionSuccessful()
            row.copy(owner = owner, epoch = epoch, taskGen = taskGen, leaseUntilMs = leaseUntilMs)
        } finally {
            db.endTransaction()
        }
    }

    override fun updatePendingDeclineRetry(
        ringId: String,
        owner: String,
        taskGen: Long,
        retryAfterMs: Long,
        attempts: Int,
    ): Boolean = synchronized(dbLock) {
        val cv = ContentValues().apply {
            putNull("task_gen")
            putNull("lease_until")
            put("retry_after", retryAfterMs)
            put("attempts", attempts)
        }
        helper.writableDatabase.update(
            "pending_declines",
            cv,
            "ring_id = ? AND owner = ? AND task_gen = ?",
            arrayOf(ringId, owner, taskGen.toString()),
        ) == 1
    }

    override fun deletePendingDecline(ringId: String): Boolean = synchronized(dbLock) {
        helper.writableDatabase.delete("pending_declines", "ring_id = ?", arrayOf(ringId)) > 0
    }

    override fun deletePendingDeclinesForSession(sessionOrigin: String, sessionTokenHash: String): Int =
        synchronized(dbLock) {
            helper.writableDatabase.delete(
                "pending_declines",
                "session_origin = ? AND session_token_hash = ?",
                arrayOf(sessionOrigin, sessionTokenHash),
            )
        }

    override fun deleteAllPendingDeclines(): Int = synchronized(dbLock) {
        helper.writableDatabase.delete("pending_declines", null, null)
    }

    override fun hasPendingDeclines(): Boolean = synchronized(dbLock) {
        helper.readableDatabase.rawQuery("SELECT 1 FROM pending_declines LIMIT 1", null).use { it.moveToFirst() }
    }

    override fun findEligibleWakes(owner: String, activeTaskGens: Set<Long>, nowMs: Long): List<WakeRow> =
        synchronized(dbLock) {
            val db = helper.writableDatabase
            val out = mutableListOf<WakeRow>()
            db.rawQuery(
                "SELECT * FROM ring_wakes WHERE state IN (?, ?)",
                arrayOf(WakeState.PROCESSING.name, WakeState.RETRY.name),
            ).use { c ->
                while (c.moveToNext()) {
                    val row = readWake(c)
                    if (nowMs >= row.windowEndMs) {
                        markWakeIgnoredLocked(db, row.wakeHash, nowMs)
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
            }
            out
        }

    override fun findEligibleDeclines(owner: String, activeTaskGens: Set<Long>, nowMs: Long): List<PendingDeclineRow> =
        synchronized(dbLock) {
            val db = helper.writableDatabase
            val out = mutableListOf<PendingDeclineRow>()
            db.rawQuery("SELECT * FROM pending_declines", null).use { c ->
                while (c.moveToNext()) {
                    val row = readDecline(c)
                    if (nowMs >= row.deadlineAtMs) {
                        db.delete("pending_declines", "ring_id = ?", arrayOf(row.ringId))
                        continue
                    }
                    val leaseFree = row.leaseUntilMs == null ||
                        (row.leaseUntilMs <= nowMs && isHolderGone(row.owner, row.taskGen, owner, activeTaskGens))
                    if (leaseFree && row.retryAfterMs <= nowMs) {
                        out += row
                    }
                }
            }
            out
        }

    override fun earliestPendingDeadlineMs(
        owner: String,
        activeTaskGens: Set<Long>,
        nowMs: Long,
    ): Long? = synchronized(dbLock) {
        val db = helper.readableDatabase
        val candidates = mutableListOf<Long>()
        db.rawQuery(
            "SELECT state, retry_after, lease_until, window_end, owner, task_gen FROM ring_wakes WHERE state IN (?, ?)",
            arrayOf(WakeState.PROCESSING.name, WakeState.RETRY.name),
        ).use { c ->
            while (c.moveToNext()) {
                val st = WakeState.valueOf(c.getString(0))
                val rowOwner = if (c.isNull(4)) null else c.getString(4)
                val rowTaskGen = if (c.isNull(5)) null else c.getLong(5)
                if (st == WakeState.PROCESSING && !isHolderGone(rowOwner, rowTaskGen, owner, activeTaskGens)) {
                    continue
                }
                if (!c.isNull(1) && st == WakeState.RETRY) candidates += c.getLong(1)
                if (!c.isNull(2) && st == WakeState.PROCESSING) candidates += c.getLong(2)
                candidates += c.getLong(3)
            }
        }
        db.rawQuery("SELECT deadline_at, lease_until, retry_after, owner, task_gen FROM pending_declines", null).use { c ->
            while (c.moveToNext()) {
                val hasLease = !c.isNull(1)
                val rowOwner = if (c.isNull(3)) null else c.getString(3)
                val rowTaskGen = if (c.isNull(4)) null else c.getLong(4)
                if (hasLease && !isHolderGone(rowOwner, rowTaskGen, owner, activeTaskGens)) {
                    continue
                }
                candidates += c.getLong(0)
                if (hasLease) candidates += c.getLong(1)
                val ra = c.getLong(2)
                if (ra > nowMs) candidates += ra
            }
        }
        candidates.minOrNull()
    }

    override fun purge(owner: String, activeTaskGens: Set<Long>, nowMs: Long): PurgeReport = synchronized(dbLock) {
        val db = helper.writableDatabase
        val cutoff = nowMs - 24L * 60L * 60L * 1000L
        db.delete(
            "ring_wakes",
            "state IN (?, ?, ?) AND terminal_at IS NOT NULL AND terminal_at <= ?",
            arrayOf(WakeState.DONE_RANG.name, WakeState.DONE_STOPPED.name, WakeState.DONE_IGNORED.name, cutoff.toString()),
        )
        db.delete(
            "ring_slots",
            "state = ? AND ended_at IS NOT NULL AND ended_at <= ?",
            arrayOf(RingSlotState.ENDED.name, cutoff.toString()),
        )
        db.delete("pending_declines", "deadline_at <= ?", arrayOf(nowMs.toString()))

        val abandoned = mutableListOf<RingSlotRow>()
        db.rawQuery(
            "SELECT * FROM ring_slots WHERE state IN (?, ?)",
            arrayOf(RingSlotState.RESERVED.name, RingSlotState.RINGING.name),
        ).use { c ->
            while (c.moveToNext()) {
                val slot = readSlot(c)
                val gone = isHolderGone(slot.owner, slot.taskGen, owner, activeTaskGens)
                val fromDeadProcess = slot.owner != null && slot.owner != owner
                val pastExpiry60s = nowMs > slot.ringExpiresAtMs + 60_000L
                val abandon = when (slot.state) {
                    RingSlotState.RINGING -> gone && (fromDeadProcess || pastExpiry60s)
                    RingSlotState.RESERVED -> gone && pastExpiry60s
                    RingSlotState.ENDED -> false
                }
                if (abandon) {
                    abandoned += slot
                    val cv = ContentValues().apply {
                        put("state", RingSlotState.ENDED.name)
                        put("ended_at", nowMs)
                    }
                    db.update("ring_slots", cv, "ring_id = ?", arrayOf(slot.ringId))
                }
            }
        }
        PurgeReport(abandonedSlots = abandoned)
    }

    override fun wipeAll() = synchronized(dbLock) {
        val db = helper.writableDatabase
        db.beginTransaction()
        try {
            db.delete("ring_wakes", null, null)
            db.delete("ring_slots", null, null)
            db.delete("pending_declines", null, null)
            db.setTransactionSuccessful()
        } finally {
            db.endTransaction()
        }
    }

    private fun queryWake(db: SQLiteDatabase, wakeHash: String): WakeRow? =
        db.rawQuery("SELECT * FROM ring_wakes WHERE wake_hash = ?", arrayOf(wakeHash)).use { c ->
            if (c.moveToFirst()) readWake(c) else null
        }

    private fun querySlot(db: SQLiteDatabase, ringId: String): RingSlotRow? =
        db.rawQuery("SELECT * FROM ring_slots WHERE ring_id = ?", arrayOf(ringId)).use { c ->
            if (c.moveToFirst()) readSlot(c) else null
        }

    private fun queryDecline(db: SQLiteDatabase, ringId: String): PendingDeclineRow? =
        db.rawQuery("SELECT * FROM pending_declines WHERE ring_id = ?", arrayOf(ringId)).use { c ->
            if (c.moveToFirst()) readDecline(c) else null
        }

    private fun readWake(c: android.database.Cursor): WakeRow = WakeRow(
        wakeHash = c.getString(c.getColumnIndexOrThrow("wake_hash")),
        wakeSealed = c.getBlob(c.getColumnIndexOrThrow("wake_sealed")),
        state = WakeState.valueOf(c.getString(c.getColumnIndexOrThrow("state"))),
        owner = c.getString(c.getColumnIndexOrThrow("owner")),
        taskGen = c.getLongOrNull("task_gen"),
        leaseUntilMs = c.getLongOrNull("lease_until"),
        retryAfterMs = c.getLongOrNull("retry_after"),
        attempts = c.getInt(c.getColumnIndexOrThrow("attempts")),
        windowEndMs = c.getLong(c.getColumnIndexOrThrow("window_end")),
        terminalAtMs = c.getLongOrNull("terminal_at"),
    )

    private fun readSlot(c: android.database.Cursor): RingSlotRow = RingSlotRow(
        ringId = c.getString(c.getColumnIndexOrThrow("ring_id")),
        state = RingSlotState.valueOf(c.getString(c.getColumnIndexOrThrow("state"))),
        owner = c.getString(c.getColumnIndexOrThrow("owner")),
        taskGen = c.getLongOrNull("task_gen"),
        leaseUntilMs = c.getLongOrNull("lease_until"),
        ringExpiresAtMs = c.getLong(c.getColumnIndexOrThrow("ring_expires_at")),
        endedAtMs = c.getLongOrNull("ended_at"),
        notificationId = c.getInt(c.getColumnIndexOrThrow("notification_id")),
        requestCodeBase = c.getInt(c.getColumnIndexOrThrow("request_code_base")),
        locallyDeclined = c.getInt(c.getColumnIndexOrThrow("locally_declined")) != 0,
    )

    private fun readDecline(c: android.database.Cursor): PendingDeclineRow = PendingDeclineRow(
        ringId = c.getString(c.getColumnIndexOrThrow("ring_id")),
        sessionOrigin = c.getString(c.getColumnIndexOrThrow("session_origin")),
        sessionTokenHash = c.getString(c.getColumnIndexOrThrow("session_token_hash")),
        owner = c.getString(c.getColumnIndexOrThrow("owner")),
        epoch = c.getLong(c.getColumnIndexOrThrow("epoch")),
        taskGen = c.getLongOrNull("task_gen"),
        leaseUntilMs = c.getLongOrNull("lease_until"),
        deadlineAtMs = c.getLong(c.getColumnIndexOrThrow("deadline_at")),
        retryAfterMs = c.getLong(c.getColumnIndexOrThrow("retry_after")),
        attempts = c.getInt(c.getColumnIndexOrThrow("attempts")),
    )

    private fun android.database.Cursor.getLongOrNull(col: String): Long? {
        val idx = getColumnIndexOrThrow(col)
        return if (isNull(idx)) null else getLong(idx)
    }

    companion object {
        private const val DB_NAME = "kymessages_ring_state.db"
        private const val DB_VERSION = 1

        /** Every push counts the wakes of the last window ([countWakesWithWindowEnd]). */
        private const val WAKE_WINDOW_INDEX = "CREATE INDEX IF NOT EXISTS ring_wakes_window_end ON ring_wakes(window_end)"
    }
}

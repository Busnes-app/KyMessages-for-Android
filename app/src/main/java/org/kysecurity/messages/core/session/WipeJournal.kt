package org.kysecurity.messages.core.session

import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.SealIntent
import org.kysecurity.messages.core.keyring.SealOutcome
import org.kysecurity.messages.core.keyring.SessionSeal
import java.io.File
import java.io.FileOutputStream
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/** Two-stage lifecycle of a durable [WipeJournalEntry]. */
enum class WipeStage {
    /** Confirmation succeeded and wipe is about to tear down live state; startup drops this without deleting stores. */
    INTENDED,

    /** Teardown finished and wipe is committed for [WipeJournalEntry.sessionId]; startup finishes & verifies deletion. */
    COMMITTED,
}

/** Durable record of one confirmed local-store wipe bound to a specific [sessionId] and namespace. */
data class WipeJournalEntry(
    val sessionId: String,
    val origin: String,
    val userId: String,
    val storageNamespace: String,
    val hostedKeyring: Boolean,
    val stage: WipeStage,
    val reason: String,
    val createdAtMs: Long,
) {
    val namespaceKey: AccountNamespaceKey
        get() = AccountNamespaceKey.of(origin, userId, storageNamespace)
}

/** Typed load result distinguishing an empty/valid journal from an unreadable/corrupt journal file. */
sealed interface WipeJournalLoadResult {
    data class Loaded(val entries: List<WipeJournalEntry>) : WipeJournalLoadResult
    data class Unreadable(val file: File, val cause: Throwable) : WipeJournalLoadResult
}

/** Result of startup [WipeJournalExecutor.drainOnStartup]. */
sealed interface WipeDrainResult {
    data class Completed(val remainingCommitted: List<WipeJournalEntry>) : WipeDrainResult
    data class JournalUnreadable(val file: File, val cause: Throwable) : WipeDrainResult
}

/**
 * Snapshot of the persisted session file consulted before wiping any [WipeJournalEntry].
 *
 * Ensures a wipe journal entry NEVER deletes a namespace belonging to a newer live session
 * (different `sessionId` in the same namespace) or when the session file cannot be read.
 */
sealed interface StoredSessionCheck {
    /** No persisted session file exists on disk. */
    data object Absent : StoredSessionCheck

    /** Persisted session file is readable and owned by [sessionId] in [namespaceKey]. */
    data class Present(
        val sessionId: String,
        val namespaceKey: AccountNamespaceKey,
    ) : StoredSessionCheck

    /** Persisted session file exists but cannot be read/decrypted — never delete stores. */
    data object Unreadable : StoredSessionCheck
}

/**
 * Durable two-stage, session-bound wipe journal (`filesDir/wipe_journal.json`).
 *
 * Written atomically (`*.tmp` + `fd.sync()` + atomic rename + parent directory fsync). Never
 * treats an unreadable journal file as empty and never deletes local stores until a
 * [WipeStage.COMMITTED] entry exists for that exact [WipeJournalEntry.sessionId].
 */
class WipeJournal(
    private val file: File,
    private val syncDir: (File) -> Unit = ::defaultSyncDir,
    private val writeAtomically: (File, ByteArray, (File) -> Unit) -> Boolean = ::defaultWriteAtomically,
) {
    @Synchronized
    fun loadResult(): WipeJournalLoadResult {
        if (!file.exists()) return WipeJournalLoadResult.Loaded(emptyList())
        return try {
            val raw = Files.readAllBytes(file.toPath())
            val text = String(raw, StandardCharsets.UTF_8)
            val root = JSONObject(text)
            val arr = root.getJSONArray("entries")
            val entries = ArrayList<WipeJournalEntry>(arr.length())
            for (i in 0 until arr.length()) {
                val obj = arr.getJSONObject(i)
                val sessionId = obj.getString("sessionId").trim()
                val origin = obj.getString("origin").trim()
                val userId = obj.getString("userId").trim()
                val stage = WipeStage.valueOf(obj.getString("stage").trim())
                if (sessionId.isEmpty() || origin.isEmpty() || userId.isEmpty()) {
                    throw IllegalArgumentException("Malformed wipe journal entry at index $i")
                }
                entries.add(
                    WipeJournalEntry(
                        sessionId = sessionId,
                        origin = KeyringOriginPolicy.normalizeOrigin(origin),
                        userId = userId,
                        storageNamespace = obj.optString("storageNamespace", "").trim(),
                        hostedKeyring = obj.optBoolean("hostedKeyring", false),
                        stage = stage,
                        reason = obj.optString("reason", ""),
                        createdAtMs = obj.optLong("createdAtMs", 0L),
                    ),
                )
            }
            WipeJournalLoadResult.Loaded(entries)
        } catch (t: Throwable) {
            WipeJournalLoadResult.Unreadable(file, t)
        }
    }

    @Synchronized
    fun recordIntended(entry: WipeJournalEntry): Boolean {
        val loaded = loadResult() as? WipeJournalLoadResult.Loaded ?: return false
        val normalized = entry.copy(
            origin = KeyringOriginPolicy.normalizeOrigin(entry.origin),
            storageNamespace = entry.storageNamespace.trim(),
            stage = WipeStage.INTENDED,
        )
        val updated = loaded.entries.filterNot { it.sessionId == normalized.sessionId } + normalized
        return writeEntriesLocked(updated)
    }

    @Synchronized
    fun promoteToCommitted(sessionId: String): Boolean {
        val loaded = loadResult() as? WipeJournalLoadResult.Loaded ?: return false
        var found = false
        val updated = loaded.entries.map { entry ->
            if (entry.sessionId == sessionId) {
                found = true
                entry.copy(stage = WipeStage.COMMITTED)
            } else {
                entry
            }
        }
        if (!found) return false
        return writeEntriesLocked(updated)
    }

    @Synchronized
    fun removeEntry(sessionId: String): Boolean {
        val loaded = loadResult() as? WipeJournalLoadResult.Loaded ?: return false
        val updated = loaded.entries.filterNot { it.sessionId == sessionId }
        if (updated.size == loaded.entries.size) return true
        return writeEntriesLocked(updated)
    }

    @Synchronized
    fun dropAllIntended(): Boolean {
        val loaded = loadResult() as? WipeJournalLoadResult.Loaded ?: return false
        val committed = loaded.entries.filter { it.stage == WipeStage.COMMITTED }
        if (committed.size == loaded.entries.size) return true
        return writeEntriesLocked(committed)
    }

    @Synchronized
    fun committedEntries(): List<WipeJournalEntry> {
        val loaded = loadResult() as? WipeJournalLoadResult.Loaded ?: return emptyList()
        return loaded.entries.filter { it.stage == WipeStage.COMMITTED }
    }

    @Synchronized
    fun hasCommittedEntryFor(key: AccountNamespaceKey): Boolean =
        committedEntries().any { it.namespaceKey == key }

    /**
     * Atomically renames an unreadable journal file aside BEFORE any new journal can be written.
     */
    @Synchronized
    fun setAsideCorrupt(nowMs: Long = System.currentTimeMillis()): File? =
        AtomicFileOps.setAsideUnreadable(
            file = file,
            nowMs = nowMs,
            syncDir = { target -> target.parentFile?.let(syncDir) },
        )

    private fun writeEntriesLocked(entries: List<WipeJournalEntry>): Boolean {
        val arr = JSONArray()
        for (e in entries) {
            arr.put(
                JSONObject()
                    .put("sessionId", e.sessionId)
                    .put("origin", e.origin)
                    .put("userId", e.userId)
                    .put("storageNamespace", e.storageNamespace)
                    .put("hostedKeyring", e.hostedKeyring)
                    .put("stage", e.stage.name)
                    .put("reason", e.reason)
                    .put("createdAtMs", e.createdAtMs),
            )
        }
        val bytes = JSONObject().put("entries", arr).toString().toByteArray(StandardCharsets.UTF_8)
        return writeAtomically(file, bytes, syncDir)
    }

    companion object {
        const val FILENAME = "wipe_journal.json"

        private fun defaultWriteAtomically(
            target: File,
            bytes: ByteArray,
            syncDir: (File) -> Unit,
        ): Boolean = AtomicFileOps.writeAtomically(
            target = target,
            bytes = bytes,
            syncDir = { f -> f.parentFile?.let(syncDir) },
        )

        private fun defaultSyncDir(dir: File) {
            if (!dir.isDirectory) return
            runCatching {
                FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) }
            }
        }
    }
}

/**
 * Coordinates two-stage journaled wipes, startup drain, retry, and pre-sign-in namespace cleanup.
 */
object WipeJournalExecutor {
    private enum class EntryStoreDecision {
        /** Safe to clear matching session and wipe this entry's namespace. */
        WIPE,

        /** A newer live session owns this namespace — do NOT wipe; drop this stale entry. */
        STALE_DROP_ONLY,

        /** Persisted session file is unreadable — do NOT wipe and do NOT drop entry. */
        BLOCKED_UNREADABLE,
    }

    private fun evaluateAgainstStoredSession(
        entry: WipeJournalEntry,
        storedSession: StoredSessionCheck,
    ): EntryStoreDecision = when (storedSession) {
        StoredSessionCheck.Absent -> EntryStoreDecision.WIPE
        StoredSessionCheck.Unreadable -> EntryStoreDecision.BLOCKED_UNREADABLE
        is StoredSessionCheck.Present -> {
            if (storedSession.namespaceKey == entry.namespaceKey &&
                storedSession.sessionId != entry.sessionId
            ) {
                EntryStoreDecision.STALE_DROP_ONLY
            } else {
                EntryStoreDecision.WIPE
            }
        }
    }

    /**
     * Startup drain run BEFORE any UI, engine, ring, or background worker opens.
     *
     * - Unreadable journal → returns [WipeDrainResult.JournalUnreadable] without deleting stores.
     * - [WipeStage.INTENDED] entries → dropped cleanly without deleting stores.
     * - [WipeStage.COMMITTED] entries:
     *   - If [inspectStoredSession] reports [StoredSessionCheck.Unreadable] → never deletes stores;
     *     entry remains pending.
     *   - If [inspectStoredSession] reports a live session in the same namespace with a DIFFERENT
     *     `sessionId` → never deletes stores; drops the out-of-date entry (counts as done only if
     *     `removeEntry` succeeds durably).
     *   - Otherwise → clears `SessionStore` only if `sessionId` matches, deletes & verifies files
     *     + both Keystore aliases, and counts the entry as done ONLY when both verification AND
     *     `journal.removeEntry(entry.sessionId)` succeed durably.
     */
    fun drainOnStartup(
        journal: WipeJournal,
        clearSessionIfMatches: (sessionId: String) -> Boolean,
        wipeStoresVerified: (WipeJournalEntry) -> Boolean,
        inspectStoredSession: () -> StoredSessionCheck = { StoredSessionCheck.Absent },
        loadFallbackPendingWipes: () -> List<WipeJournalEntry> = { emptyList() },
        clearFallbackPendingWipe: (sessionId: String) -> Boolean = { true },
    ): WipeDrainResult {
        val loaded = when (val res = journal.loadResult()) {
            is WipeJournalLoadResult.Unreadable -> return WipeDrainResult.JournalUnreadable(res.file, res.cause)
            is WipeJournalLoadResult.Loaded -> res
        }
        // Best-effort drop of INTENDED entries: if this write fails (e.g., full disk), remaining
        // INTENDED entries are harmless because startup never deletes stores for INTENDED entries
        // and drops them on the next drain.
        val intendedDropped = journal.dropAllIntended()
        val remaining = mutableListOf<WipeJournalEntry>()
        val seenSessionIds = HashSet<String>()
        for (entry in loaded.entries) {
            if (entry.stage != WipeStage.COMMITTED) continue
            seenSessionIds.add(entry.sessionId)
            when (evaluateAgainstStoredSession(entry, inspectStoredSession())) {
                EntryStoreDecision.BLOCKED_UNREADABLE -> {
                    remaining.add(entry)
                }
                EntryStoreDecision.STALE_DROP_ONLY -> {
                    val removed = journal.removeEntry(entry.sessionId)
                    val fallbackCleared = clearFallbackPendingWipe(entry.sessionId)
                    if (!removed || !fallbackCleared) {
                        remaining.add(entry)
                    }
                }
                EntryStoreDecision.WIPE -> {
                    val sessionCleared = runCatching { clearSessionIfMatches(entry.sessionId) }.getOrDefault(false)
                    val verified = runCatching { wipeStoresVerified(entry) }.getOrDefault(false)
                    val removed = if (sessionCleared && verified) journal.removeEntry(entry.sessionId) else false
                    val fallbackCleared = if (sessionCleared && verified && removed) {
                        clearFallbackPendingWipe(entry.sessionId)
                    } else {
                        false
                    }
                    if (!sessionCleared || !verified || !removed || !fallbackCleared) {
                        remaining.add(entry)
                    }
                }
            }
        }
        // Also drain any fallback pending wipes recorded when WipeJournal itself could not be written.
        for (entry in loadFallbackPendingWipes()) {
            if (entry.sessionId in seenSessionIds) continue
            when (evaluateAgainstStoredSession(entry, inspectStoredSession())) {
                EntryStoreDecision.BLOCKED_UNREADABLE -> {
                    remaining.add(entry)
                }
                EntryStoreDecision.STALE_DROP_ONLY -> {
                    if (!clearFallbackPendingWipe(entry.sessionId)) {
                        remaining.add(entry)
                    }
                }
                EntryStoreDecision.WIPE -> {
                    val sessionCleared = runCatching { clearSessionIfMatches(entry.sessionId) }.getOrDefault(false)
                    val verified = runCatching { wipeStoresVerified(entry) }.getOrDefault(false)
                    val fallbackCleared = if (sessionCleared && verified) {
                        clearFallbackPendingWipe(entry.sessionId)
                    } else {
                        false
                    }
                    if (!sessionCleared || !verified || !fallbackCleared) {
                        remaining.add(entry)
                    }
                }
            }
        }
        // Keep compiler happy if intendedDropped was false (harmless for INTENDED entries).
        if (!intendedDropped && remaining.isEmpty()) {
            return WipeDrainResult.Completed(emptyList())
        }
        return WipeDrainResult.Completed(remaining)
    }

    /**
     * Executes a full two-stage journaled wipe serialized under [owner.transitionMutex].
     *
     * Goes through [SessionSeal.sealBeforeChange] before wiping so even if `WipeJournal` fails
     * to commit, the fallback marker or disk-free Keystore key destruction guarantees an offline
     * restart can never reopen the old active session.
     *
     * Returns `true` ONLY when session deletion, store verification, AND durable `removeEntry`
     * all succeed (or when skipped because another session already replaced [entry.sessionId]).
     * Returns `false` and seals [entry.namespaceKey] with [AccessState.STORAGE_ERROR] otherwise.
     */
    suspend fun executeJournaledWipe(
        owner: AccountSessionOwner,
        journal: WipeJournal,
        entry: WipeJournalEntry,
        teardownOutsideGate: () -> Unit,
        clearSessionIfMatches: (sessionId: String) -> Boolean,
        wipeStoresVerified: (WipeJournalEntry) -> Boolean,
        inspectStoredSession: () -> StoredSessionCheck = { StoredSessionCheck.Absent },
        markWipePersistPending: (WipeJournalEntry) -> Boolean = { false },
        clearWipePersistPending: (sessionId: String) -> Boolean = { true },
        destroySessionKey: () -> Boolean = { false },
        afterStageForTest: ((WipeStage) -> Unit)? = null,
    ): Boolean = owner.transitionMutex.withLock {
        val live = owner.snapshot.value
        if (live.sessionId != entry.sessionId) {
            return@withLock true
        }
        val intendedOk = journal.recordIntended(entry)
        if (!intendedOk) {
            val fallbackSeal = SessionSeal.sealBeforeChange(
                intent = SealIntent.WIPE,
                persistPrimary = { false },
                persistFallbackMarker = { markWipePersistPending(entry.copy(stage = WipeStage.COMMITTED)) },
                destroySessionKey = destroySessionKey,
            )
            teardownOutsideGate()
            val sealSuffix = if (fallbackSeal is SealOutcome.Failed) {
                " Storage and key cleanup both failed."
            } else {
                ""
            }
            owner.publishStorageError(
                reason = "Could not record local data cleanup. Tap Retry to try again.$sealSuffix",
                sealedAccount = entry.namespaceKey,
                onlyIfSessionMatches = entry.sessionId,
            )
            return@withLock false
        }
        afterStageForTest?.invoke(WipeStage.INTENDED)

        if (owner.beginWiping(entry.sessionId) == null) {
            val cleanedUp = journal.removeEntry(entry.sessionId)
            if (!cleanedUp) {
                // INTENDED entries never delete stores on startup and will be dropped next drain.
            }
            return@withLock true
        }

        // All teardown runs strictly outside gateLock.
        teardownOutsideGate()

        val commitSeal = SessionSeal.sealBeforeChange(
            intent = SealIntent.WIPE,
            persistPrimary = { journal.promoteToCommitted(entry.sessionId) },
            clearFallbackMarker = { val _ignored = clearWipePersistPending(entry.sessionId) },
            persistFallbackMarker = { markWipePersistPending(entry.copy(stage = WipeStage.COMMITTED)) },
            destroySessionKey = destroySessionKey,
        )
        if (commitSeal !is SealOutcome.SealedPrimary) {
            owner.publishStorageError(
                reason = "Could not finalize local data cleanup. Tap Retry to try again.",
                sealedAccount = entry.namespaceKey,
                onlyIfSessionMatches = entry.sessionId,
            )
            return@withLock false
        }
        afterStageForTest?.invoke(WipeStage.COMMITTED)

        val storedCheck = inspectStoredSession()
        val done = when (evaluateAgainstStoredSession(entry, storedCheck)) {
            EntryStoreDecision.BLOCKED_UNREADABLE -> false
            EntryStoreDecision.STALE_DROP_ONLY -> {
                val removed = journal.removeEntry(entry.sessionId)
                val fallbackCleared = clearWipePersistPending(entry.sessionId)
                removed && fallbackCleared
            }
            EntryStoreDecision.WIPE -> {
                val sessionCleared = runCatching { clearSessionIfMatches(entry.sessionId) }.getOrDefault(false)
                val verified = runCatching { wipeStoresVerified(entry) }.getOrDefault(false)
                val removed = if (sessionCleared && verified) journal.removeEntry(entry.sessionId) else false
                val fallbackCleared = if (sessionCleared && verified && removed) {
                    clearWipePersistPending(entry.sessionId)
                } else {
                    false
                }
                sessionCleared && verified && removed && fallbackCleared
            }
        }
        if (done) {
            val remainingForSame = journal.hasCommittedEntryFor(entry.namespaceKey)
            if (!remainingForSame && owner.snapshot.value.unverifiedWipeSealedAccount == entry.namespaceKey) {
                owner.setUnverifiedWipeSealedAccount(null)
            }
            owner.finishToNone(entry.sessionId)
            true
        } else {
            owner.publishStorageError(
                reason = "Could not verify local data cleanup. Unlock your device and tap Retry.",
                sealedAccount = entry.namespaceKey,
                onlyIfSessionMatches = entry.sessionId,
            )
            false
        }
    }

    /**
     * Ensures no open [WipeStage.COMMITTED] journal entry remains for [key] before signing in
     * for the same `(origin, userId, storageNamespace)`. Entries for OTHER accounts/namespaces do
     * not block [key].
     *
     * Returns `true` ONLY when every matching entry has verified session & store removal AND has
     * been durably removed from [journal] (never deleting stores if [inspectStoredSession] reports
     * an unreadable session file or a live replacement session in the same namespace).
     */
    fun ensureNamespaceCleanBeforeSignIn(
        journal: WipeJournal,
        key: AccountNamespaceKey,
        wipeStoresVerified: (WipeJournalEntry) -> Boolean,
        inspectStoredSession: () -> StoredSessionCheck = { StoredSessionCheck.Absent },
        clearSessionIfMatches: (sessionId: String) -> Boolean = { true },
        loadFallbackPendingWipes: () -> List<WipeJournalEntry> = { emptyList() },
        clearFallbackPendingWipe: (sessionId: String) -> Boolean = { true },
    ): Boolean {
        val loaded = journal.loadResult() as? WipeJournalLoadResult.Loaded ?: return false
        val journalMatching = loaded.entries.filter { it.stage == WipeStage.COMMITTED && it.namespaceKey == key }
        val fallbackMatching = loadFallbackPendingWipes().filter { it.namespaceKey == key }
        if (journalMatching.isEmpty() && fallbackMatching.isEmpty()) return true
        val storedCheck = inspectStoredSession()
        if (storedCheck is StoredSessionCheck.Unreadable) return false
        var allClean = true
        for (entry in journalMatching) {
            when (evaluateAgainstStoredSession(entry, storedCheck)) {
                EntryStoreDecision.BLOCKED_UNREADABLE -> {
                    allClean = false
                }
                EntryStoreDecision.STALE_DROP_ONLY -> {
                    val removed = journal.removeEntry(entry.sessionId)
                    val fbCleared = clearFallbackPendingWipe(entry.sessionId)
                    if (!removed || !fbCleared) {
                        allClean = false
                    }
                }
                EntryStoreDecision.WIPE -> {
                    val sessionCleared = runCatching { clearSessionIfMatches(entry.sessionId) }.getOrDefault(false)
                    val verified = runCatching { wipeStoresVerified(entry) }.getOrDefault(false)
                    val removed = if (sessionCleared && verified) journal.removeEntry(entry.sessionId) else false
                    val fbCleared = if (sessionCleared && verified && removed) clearFallbackPendingWipe(entry.sessionId) else false
                    if (!sessionCleared || !verified || !removed || !fbCleared) {
                        allClean = false
                    }
                }
            }
        }
        val seenIds = journalMatching.mapTo(HashSet()) { it.sessionId }
        for (entry in fallbackMatching) {
            if (entry.sessionId in seenIds) continue
            when (evaluateAgainstStoredSession(entry, storedCheck)) {
                EntryStoreDecision.BLOCKED_UNREADABLE -> allClean = false
                EntryStoreDecision.STALE_DROP_ONLY -> {
                    if (!clearFallbackPendingWipe(entry.sessionId)) allClean = false
                }
                EntryStoreDecision.WIPE -> {
                    val sessionCleared = runCatching { clearSessionIfMatches(entry.sessionId) }.getOrDefault(false)
                    val verified = runCatching { wipeStoresVerified(entry) }.getOrDefault(false)
                    val fbCleared = if (sessionCleared && verified) clearFallbackPendingWipe(entry.sessionId) else false
                    if (!sessionCleared || !verified || !fbCleared) allClean = false
                }
            }
        }
        return allClean
    }
}

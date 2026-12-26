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
    /**
     * Wipe is about to tear down live state.
     * - Plain unconfirmed intentions (`confirmed = false`) are dropped on startup without wiping.
     * - Confirmed revocations (`confirmed = true`) are restart-safe and resolved on startup before
     *   any session is restored.
     */
    INTENDED,

    /** Teardown finished and wipe is committed for [WipeJournalEntry.sessionId]; startup finishes & verifies deletion. */
    COMMITTED,
}

/** Durable record of one local-store wipe bound to a specific [sessionId] and namespace. */
data class WipeJournalEntry(
    val sessionId: String,
    val origin: String,
    val userId: String,
    val storageNamespace: String,
    val hostedKeyring: Boolean,
    val stage: WipeStage,
    val reason: String,
    val createdAtMs: Long,
    /** True once the wipe decision itself is confirmed (e.g., two-endpoint revocation or explicit sign-out). */
    val confirmed: Boolean = stage == WipeStage.COMMITTED,
    /** Optional KyIdentity subject (`sub`) for hosted keyring sessions, used to scope shared vault wipes. */
    val keyringSubject: String? = null,
    /** Optional KyIdentity org ID for hosted keyring sessions, used to scope shared vault wipes. */
    val keyringOrgId: String? = null,
    /** Never saved: set for one wipe while another session uses the account's ordinary stores. */
    val keepOrdinaryStores: Boolean = false,
) {
    val namespaceKey: AccountNamespaceKey
        get() = AccountNamespaceKey.of(origin, userId, storageNamespace)

    /** Every namespace this wipe deletes, [namespaceKey] first. */
    val wipedNamespaceKeys: List<AccountNamespaceKey>
        get() = WipeJournalExecutor.namespacesToWipeFor(storageNamespace, hostedKeyring, keepOrdinaryStores)
            .map { AccountNamespaceKey.of(origin, userId, it) }

    /** True iff startup MUST resolve this entry before restoring any session. */
    val mustResolveOnStartup: Boolean
        get() = stage == WipeStage.COMMITTED || confirmed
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
        val hostedKeyring: Boolean = false,
        val keyringSubject: String? = null,
        val keyringOrgId: String? = null,
    ) : StoredSessionCheck

    /** Persisted session file exists but cannot be read/decrypted — never delete stores. */
    data object Unreadable : StoredSessionCheck

    /**
     * The file is there, but its key was destroyed and is verifiably gone, so nobody will ever read it again.
     * It belongs to the session that is [open], if there is one. Never used for a locked device or a failed read.
     */
    data class KeyGone(val open: Present? = null) : StoredSessionCheck

    /** What this means for a removal of [sessionId]: without its key, a file only counts for another open session. */
    fun forRemovalOf(sessionId: String): StoredSessionCheck =
        if (this is KeyGone) open?.takeIf { it.sessionId != sessionId } ?: Absent else this
}

/**
 * Durable two-stage, session-bound wipe journal (`filesDir/wipe_journal.json`).
 *
 * Written atomically (`*.tmp` + `fd.sync()` + atomic rename + parent directory fsync). Never
 * treats an unreadable journal file as empty and never deletes local stores until a
 * [WipeStage.COMMITTED] entry exists for that exact [WipeJournalEntry.sessionId].
 *
 * Origins are kept exactly as the session was saved with, because the stores are named from that form.
 * They are compared only through [WipeJournalEntry.namespaceKey].
 */
class WipeJournal(
    private val file: File,
    private val syncDir: (File) -> Unit = ::defaultSyncDir,
    private val writeAtomically: (File, ByteArray, (File) -> Unit) -> Boolean = ::defaultWriteAtomically,
    /** Runs before the wipe of an account whose access has ended is recorded, so before anything is deleted. */
    private val beforeAccessEnded: () -> Unit = {},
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
                // Exactly as saved: files, key aliases and locks are named from these.
                val sessionId = obj.getString("sessionId")
                val origin = obj.getString("origin")
                val userId = obj.getString("userId")
                val stage = WipeStage.valueOf(obj.getString("stage").trim())
                if (sessionId.isBlank() || origin.isBlank() || userId.isBlank()) {
                    throw IllegalArgumentException("Malformed wipe journal entry at index $i")
                }
                entries.add(
                    WipeJournalEntry(
                        sessionId = sessionId,
                        origin = origin,
                        userId = userId,
                        storageNamespace = obj.optString("storageNamespace", "").trim(),
                        hostedKeyring = obj.optBoolean("hostedKeyring", false),
                        stage = stage,
                        reason = obj.optString("reason", ""),
                        createdAtMs = obj.optLong("createdAtMs", 0L),
                        confirmed = if (obj.has("confirmed")) {
                            obj.optBoolean("confirmed", false)
                        } else {
                            stage == WipeStage.COMMITTED
                        },
                        keyringSubject = obj.optString("keyringSubject", "").ifBlank { null },
                        keyringOrgId = obj.optString("keyringOrgId", "").ifBlank { null },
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
        if (entry.reason == REASON_ACCESS_ENDED) beforeAccessEnded()
        val loaded = loadResult() as? WipeJournalLoadResult.Loaded ?: return false
        val intended = entry.copy(storageNamespace = entry.storageNamespace.trim(), stage = WipeStage.INTENDED)
        val updated = loaded.entries.filterNot { it.sessionId == intended.sessionId } + intended
        return writeEntriesLocked(updated)
    }

    @Synchronized
    fun promoteToCommitted(sessionId: String): Boolean {
        val loaded = loadResult() as? WipeJournalLoadResult.Loaded ?: return false
        var found = false
        val updated = loaded.entries.map { entry ->
            if (entry.sessionId == sessionId) {
                found = true
                entry.copy(stage = WipeStage.COMMITTED, confirmed = true)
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

    /** Drops ONLY unconfirmed [WipeStage.INTENDED] entries; confirmed intentions and [WipeStage.COMMITTED] entries stay. */
    @Synchronized
    fun dropAllIntended(): Boolean {
        val loaded = loadResult() as? WipeJournalLoadResult.Loaded ?: return false
        val kept = loaded.entries.filter { it.mustResolveOnStartup }
        if (kept.size == loaded.entries.size) return true
        return writeEntriesLocked(kept)
    }

    @Synchronized
    fun committedEntries(): List<WipeJournalEntry> {
        val loaded = loadResult() as? WipeJournalLoadResult.Loaded ?: return emptyList()
        return loaded.entries.filter { it.mustResolveOnStartup }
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
                    .put("confirmed", e.confirmed)
                    .put("reason", e.reason)
                    .put("createdAtMs", e.createdAtMs)
                    .apply {
                        if (!e.keyringSubject.isNullOrBlank()) put("keyringSubject", e.keyringSubject)
                        if (!e.keyringOrgId.isNullOrBlank()) put("keyringOrgId", e.keyringOrgId)
                    },
            )
        }
        val bytes = JSONObject().put("entries", arr).toString().toByteArray(StandardCharsets.UTF_8)
        return writeAtomically(file, bytes, syncDir)
    }

    companion object {
        const val FILENAME = "wipe_journal.json"

        /** [WipeJournalEntry.reason] when two endpoints said this phone no longer has access. */
        const val REASON_ACCESS_ENDED = "confirmed_revocation"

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
        /** Stored session is absent or matches [WipeJournalEntry.sessionId]: clear session first, then wipe stores. */
        WIPE_MATCHING_SESSION,

        /** A different account/namespace is persisted on disk: keep that session & its hosted vault, wipe only this entry's per-account stores. */
        WIPE_OTHER_NAMESPACE_ONLY,

        /** Another session uses the ordinary stores this hosted wipe would delete too: keep those, wipe the rest. */
        WIPE_KEEPING_ORDINARY_STORES,

        /** A newer live session owns this exact namespace — do NOT wipe; drop this stale entry. */
        STALE_DROP_ONLY,

        /** Persisted session file is unreadable — do NOT wipe and do NOT drop entry. */
        BLOCKED_UNREADABLE,
    }

    /**
     * Returns all local store namespaces to wipe for an account.
     *
     * A server flip from ordinary (`""`) to hosted (`"hosted"`) keeps the pre-switch ordinary
     * stores locked on disk without deleting them during the flip. When the hosted account later
     * signs out for good or is confirmed revoked, both `"hosted"` and any sealed pre-switch `""`
     * stores for that `(origin, userId)` are wiped together so no old data remains on the device.
     * [keepOrdinaryStores] leaves out `""` while another session uses it ([ordinaryStoresInUse]).
     */
    fun namespacesToWipeFor(
        storageNamespace: String,
        hostedKeyring: Boolean,
        keepOrdinaryStores: Boolean = false,
    ): List<String> =
        if (hostedKeyring && storageNamespace.isNotBlank() && !keepOrdinaryStores) {
            listOf(storageNamespace, "")
        } else {
            listOf(storageNamespace)
        }

    /**
     * Every form of [origin] that may name stores of its accounts: as saved, canonical, and with the
     * default port written out. A session saved before its server switched to keyring sign-in, or an
     * entry from an older version, may have another form than the account that is wiped now.
     */
    fun originsToWipeFor(origin: String): Set<String> {
        val canonical = KeyringOriginPolicy.normalizeOrigin(origin)
        return setOfNotNull(origin, canonical, KeyringOriginPolicy.withDefaultPort(canonical))
    }

    /** Every (origin, namespace) whose stores a wipe erases. A sign-out asks about exactly these. */
    fun storesToWipeFor(
        origin: String,
        storageNamespace: String,
        hostedKeyring: Boolean,
        keepOrdinaryStores: Boolean = false,
    ): List<Pair<String, String>> = namespacesToWipeFor(storageNamespace, hostedKeyring, keepOrdinaryStores)
        .flatMap { ns -> originsToWipeFor(origin).map { it to ns } }

    /**
     * Returns `true` if the saved session is not [sessionId] but uses the ordinary stores that a
     * hosted wipe of [wiped] would delete together with its own.
     */
    fun ordinaryStoresInUse(
        wiped: AccountNamespaceKey,
        sessionId: String,
        storedSession: StoredSessionCheck,
    ): Boolean {
        val stored = storedSession.forRemovalOf(sessionId)
        return stored is StoredSessionCheck.Present &&
            wiped.storageNamespace.isNotBlank() &&
            stored.namespaceKey == wiped.copy(storageNamespace = "") &&
            stored.sessionId != sessionId
    }

    /**
     * Returns `true` iff wiping [entry] may clear the shared hosted subkey vault without
     * destroying another live hosted account's cached subkey.
     */
    fun shouldWipeHostedVault(
        entry: WipeJournalEntry,
        storedSession: StoredSessionCheck,
    ): Boolean {
        if (!entry.hostedKeyring) return false
        return when (val stored = storedSession.forRemovalOf(entry.sessionId)) {
            StoredSessionCheck.Absent, is StoredSessionCheck.KeyGone -> true
            StoredSessionCheck.Unreadable -> false
            is StoredSessionCheck.Present -> !stored.hostedKeyring || stored.sessionId == entry.sessionId
        }
    }

    private fun evaluateAgainstStoredSession(
        entry: WipeJournalEntry,
        storedSession: StoredSessionCheck,
    ): EntryStoreDecision = when (val stored = storedSession.forRemovalOf(entry.sessionId)) {
        StoredSessionCheck.Absent, is StoredSessionCheck.KeyGone -> EntryStoreDecision.WIPE_MATCHING_SESSION
        StoredSessionCheck.Unreadable -> EntryStoreDecision.BLOCKED_UNREADABLE
        is StoredSessionCheck.Present -> {
            when {
                stored.namespaceKey !in entry.wipedNamespaceKeys ->
                    EntryStoreDecision.WIPE_OTHER_NAMESPACE_ONLY
                stored.sessionId.isBlank() -> {
                    // A blank saved sessionId is an unfinished legacy migration, never proof of a
                    // newer replacement session: keep the wipe pending and block restore.
                    EntryStoreDecision.BLOCKED_UNREADABLE
                }
                ordinaryStoresInUse(entry.namespaceKey, entry.sessionId, stored) ->
                    EntryStoreDecision.WIPE_KEEPING_ORDINARY_STORES
                stored.sessionId != entry.sessionId -> EntryStoreDecision.STALE_DROP_ONLY
                else -> EntryStoreDecision.WIPE_MATCHING_SESSION
            }
        }
    }

    /**
     * Executes one serialized entry wipe/drop under [persistenceLock].
     *
     * Invariant:
     * - For [EntryStoreDecision.WIPE_MATCHING_SESSION], [wipeStoresVerified] is NEVER invoked
     *   unless [clearSessionIfMatches] returns `true`.
     * - For [EntryStoreDecision.WIPE_OTHER_NAMESPACE_ONLY], the live session file belonging to
     *   another account is never touched; only this entry's own per-account stores are wiped.
     * - For [EntryStoreDecision.WIPE_KEEPING_ORDINARY_STORES], [wipeStoresVerified] gets the entry
     *   with [WipeJournalEntry.keepOrdinaryStores] set and must leave the ordinary stores alone.
     */
    private fun processEntryLocked(
        entry: WipeJournalEntry,
        journal: WipeJournal?,
        clearSessionIfMatches: (sessionId: String) -> Boolean,
        wipeStoresVerified: (WipeJournalEntry) -> Boolean,
        inspectStoredSession: () -> StoredSessionCheck,
        clearFallbackPendingWipe: (sessionId: String) -> Boolean,
        afterInspectForTest: ((WipeJournalEntry) -> Unit)?,
    ): Boolean {
        val storedCheck = inspectStoredSession()
        afterInspectForTest?.invoke(entry)
        return when (val decision = evaluateAgainstStoredSession(entry, storedCheck)) {
            EntryStoreDecision.BLOCKED_UNREADABLE -> false
            EntryStoreDecision.STALE_DROP_ONLY -> {
                val removed = journal?.removeEntry(entry.sessionId) ?: true
                val fallbackCleared = clearFallbackPendingWipe(entry.sessionId)
                removed && fallbackCleared
            }
            EntryStoreDecision.WIPE_OTHER_NAMESPACE_ONLY,
            EntryStoreDecision.WIPE_KEEPING_ORDINARY_STORES,
            -> {
                val wiped = entry.copy(
                    keepOrdinaryStores = decision == EntryStoreDecision.WIPE_KEEPING_ORDINARY_STORES,
                )
                val verified = runCatching { wipeStoresVerified(wiped) }.getOrDefault(false)
                val removed = if (verified) (journal?.removeEntry(entry.sessionId) ?: true) else false
                val fallbackCleared = if (verified && removed) {
                    clearFallbackPendingWipe(entry.sessionId)
                } else {
                    false
                }
                verified && removed && fallbackCleared
            }
            EntryStoreDecision.WIPE_MATCHING_SESSION -> {
                val sessionCleared = runCatching { clearSessionIfMatches(entry.sessionId) }.getOrDefault(false)
                if (!sessionCleared) {
                    // Never delete stores when clearing the matching session failed. If a
                    // replacement session now owns this namespace, drop only the stale entry.
                    val recheck = inspectStoredSession()
                    return if (evaluateAgainstStoredSession(entry, recheck) == EntryStoreDecision.STALE_DROP_ONLY) {
                        val removed = journal?.removeEntry(entry.sessionId) ?: true
                        val fallbackCleared = clearFallbackPendingWipe(entry.sessionId)
                        removed && fallbackCleared
                    } else {
                        false
                    }
                }
                val verified = runCatching { wipeStoresVerified(entry) }.getOrDefault(false)
                val removed = if (verified) (journal?.removeEntry(entry.sessionId) ?: true) else false
                val fallbackCleared = if (verified && removed) {
                    clearFallbackPendingWipe(entry.sessionId)
                } else {
                    false
                }
                verified && removed && fallbackCleared
            }
        }
    }

    /**
     * Startup drain run BEFORE any UI, engine, ring, or background worker opens.
     *
     * - Unreadable journal → returns [WipeDrainResult.JournalUnreadable] without deleting stores.
     * - Unconfirmed [WipeStage.INTENDED] entries → dropped cleanly without deleting stores.
     * - Confirmed [WipeStage.INTENDED] and [WipeStage.COMMITTED] entries:
     *   - Serialized under [persistenceLock] with sign-in commits.
     *   - If [inspectStoredSession] reports [StoredSessionCheck.Unreadable] → never deletes stores;
     *     entry remains pending. A file whose key is gone ([StoredSessionCheck.KeyGone]) doesn't block.
     *   - If [inspectStoredSession] reports a live session in the same namespace with a DIFFERENT
     *     `sessionId` → never deletes stores; drops the out-of-date entry (counts as done only if
     *     `removeEntry` succeeds durably).
     *   - If [inspectStoredSession] reports a live session in a DIFFERENT namespace → keeps that
     *     session file (and its hosted subkey vault) intact and wipes only this entry's own stores.
     *     Of those, ordinary stores that the live session uses are kept.
     *   - Otherwise → clears `SessionStore` only if `sessionId` matches (skipping store deletion
     *     if session clearing fails), deletes & verifies files + both Keystore aliases, and counts
     *     the entry as done ONLY when both verification AND `journal.removeEntry(entry.sessionId)`
     *     succeed durably.
     */
    fun drainOnStartup(
        journal: WipeJournal,
        clearSessionIfMatches: (sessionId: String) -> Boolean,
        wipeStoresVerified: (WipeJournalEntry) -> Boolean,
        inspectStoredSession: () -> StoredSessionCheck = { StoredSessionCheck.Absent },
        loadFallbackPendingWipes: () -> List<WipeJournalEntry> = { emptyList() },
        clearFallbackPendingWipe: (sessionId: String) -> Boolean = { true },
        persistenceLock: Any = Any(),
        afterInspectForTest: ((WipeJournalEntry) -> Unit)? = null,
    ): WipeDrainResult {
        val loaded = when (val res = journal.loadResult()) {
            is WipeJournalLoadResult.Unreadable -> return WipeDrainResult.JournalUnreadable(res.file, res.cause)
            is WipeJournalLoadResult.Loaded -> res
        }
        // Drop ONLY unconfirmed INTENDED entries; confirmed INTENDED entries and COMMITTED entries
        // are both resolved before anything is restored.
        val intendedDropped = journal.dropAllIntended()
        val remaining = mutableListOf<WipeJournalEntry>()
        val seenSessionIds = HashSet<String>()
        for (entry in loaded.entries) {
            if (!entry.mustResolveOnStartup) continue
            seenSessionIds.add(entry.sessionId)
            val readyEntry = if (entry.stage == WipeStage.INTENDED) {
                if (!journal.promoteToCommitted(entry.sessionId)) {
                    remaining.add(entry)
                    continue
                }
                entry.copy(stage = WipeStage.COMMITTED, confirmed = true)
            } else {
                entry
            }
            val done = synchronized(persistenceLock) {
                processEntryLocked(
                    entry = readyEntry,
                    journal = journal,
                    clearSessionIfMatches = clearSessionIfMatches,
                    wipeStoresVerified = wipeStoresVerified,
                    inspectStoredSession = inspectStoredSession,
                    clearFallbackPendingWipe = clearFallbackPendingWipe,
                    afterInspectForTest = afterInspectForTest,
                )
            }
            if (!done) {
                remaining.add(readyEntry)
            }
        }
        // Also drain any fallback pending wipes recorded when WipeJournal itself could not be written.
        for (entry in loadFallbackPendingWipes()) {
            if (entry.sessionId in seenSessionIds) continue
            val done = synchronized(persistenceLock) {
                processEntryLocked(
                    entry = entry,
                    journal = null,
                    clearSessionIfMatches = clearSessionIfMatches,
                    wipeStoresVerified = wipeStoresVerified,
                    inspectStoredSession = inspectStoredSession,
                    clearFallbackPendingWipe = clearFallbackPendingWipe,
                    afterInspectForTest = afterInspectForTest,
                )
            }
            if (!done) {
                remaining.add(entry)
            }
        }
        // Keep compiler happy if intendedDropped was false (harmless for INTENDED entries).
        if (!intendedDropped && remaining.isEmpty()) {
            return WipeDrainResult.Completed(emptyList())
        }
        return WipeDrainResult.Completed(remaining)
    }

    /**
     * Executes a full two-stage journaled wipe serialized under [owner.transitionMutex] and
     * [owner.persistenceLock].
     *
     * Goes through [SessionSeal.sealBeforeChange] before wiping so even if `WipeJournal` fails
     * to commit, the fallback marker or disk-free Keystore key destruction guarantees an offline
     * restart can never reopen the old active session.
     *
     * If only the key of the live session could be destroyed, nothing would remember the removal, so its
     * stores are deleted in the same step, and so are those of a session that has ended already. If that fails
     * too, or not even the key could be destroyed, [owner] keeps the entry for the next recovery.
     *
     * Returns `true` ONLY when session deletion, store verification, AND durable `removeEntry`
     * all succeed (or when the caller was replaced before anything was recorded).
     * Returns `false` and seals [entry.namespaceKey] with [AccessState.STORAGE_ERROR] otherwise.
     *
     * The session may have ended just before, for example by a sign-out, which keeps the stores.
     * The removal is confirmed all the same: the entry is recorded and worked off against the saved
     * session, and stays until the stores are verified gone. The live state is left alone then.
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
        /** Deletes the live session's file once its key is destroyed: nobody can read it any more. */
        discardSessionWithoutKey: () -> Boolean = { false },
        /** Checked once the transition lock is held: false when the caller was replaced meanwhile. */
        stillWanted: () -> Boolean = { true },
        afterStageForTest: ((WipeStage) -> Unit)? = null,
        afterInspectForTest: ((WipeJournalEntry) -> Unit)? = null,
    ): Boolean = owner.transitionMutex.withLock {
        if (!stillWanted()) return@withLock true
        // No sign-in is saved while this lock is held, so an ended session stays ended.
        val isLive = owner.snapshot.value.sessionId == entry.sessionId
        // Seal the confirmed wipe durably BEFORE teardown so process death at INTENDED still
        // resolves the wipe on startup instead of restoring the revoked session.
        val confirmedIntended = entry.copy(stage = WipeStage.INTENDED, confirmed = true)
        val intendedSeal = SessionSeal.sealBeforeChange(
            intent = SealIntent.WIPE,
            persistPrimary = { journal.recordIntended(confirmedIntended) },
            clearFallbackMarker = { clearWipePersistPending(confirmedIntended.sessionId) },
            persistFallbackMarker = { markWipePersistPending(confirmedIntended.copy(stage = WipeStage.COMMITTED)) },
            // The key may already protect another saved session.
            destroySessionKey = { isLive && destroySessionKey() },
        )
        fun processEntry(toProcess: WipeJournalEntry, recordedIn: WipeJournal?) = synchronized(owner.persistenceLock) {
            processEntryLocked(
                entry = toProcess,
                journal = recordedIn,
                clearSessionIfMatches = clearSessionIfMatches,
                wipeStoresVerified = wipeStoresVerified,
                inspectStoredSession = inspectStoredSession,
                clearFallbackPendingWipe = clearWipePersistPending,
                afterInspectForTest = afterInspectForTest,
            )
        }
        // Nobody can read the session file without its key, so it goes first: it would block the stores.
        fun wipeWithoutKey(recordedIn: WipeJournal?): Boolean = synchronized(owner.persistenceLock) {
            runCatching { discardSessionWithoutKey() }.getOrDefault(false) && processEntry(confirmedIntended, recordedIn)
        }
        if (intendedSeal !is SealOutcome.SealedPrimary) {
            val recorded = intendedSeal is SealOutcome.SealedFallback
            if (!isLive) {
                if (recorded) return@withLock false
                val done = processEntry(confirmedIntended, null)
                if (!done) owner.keepUnrecordedWipe(confirmedIntended)
                return@withLock done
            }
            val keyDestroyed = intendedSeal is SealOutcome.SealedByKeyDestruction
            if (keyDestroyed) owner.beginWiping(entry.sessionId) // nothing opens the stores again
            teardownOutsideGate()
            if (!recorded && !(keyDestroyed && wipeWithoutKey(null))) {
                owner.keepUnrecordedWipe(confirmedIntended)
            }
            val sealSuffix = if (intendedSeal is SealOutcome.Failed) {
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
            // Kept if this fails: worked off at the next unlock or start, or before the next sign-in.
            return@withLock processEntry(confirmedIntended, journal)
        }

        // All teardown runs strictly outside gateLock.
        teardownOutsideGate()

        val commitSeal = SessionSeal.sealBeforeChange(
            intent = SealIntent.WIPE,
            persistPrimary = { journal.promoteToCommitted(entry.sessionId) },
            clearFallbackMarker = { clearWipePersistPending(entry.sessionId) },
            persistFallbackMarker = { markWipePersistPending(entry.copy(stage = WipeStage.COMMITTED)) },
            destroySessionKey = destroySessionKey,
        )
        if (commitSeal !is SealOutcome.SealedPrimary) {
            // What fails here stays in the journal.
            if (commitSeal is SealOutcome.SealedByKeyDestruction) wipeWithoutKey(journal)
            owner.publishStorageError(
                reason = "Could not finalize local data cleanup. Tap Retry to try again.",
                sealedAccount = entry.namespaceKey,
                onlyIfSessionMatches = entry.sessionId,
            )
            return@withLock false
        }
        afterStageForTest?.invoke(WipeStage.COMMITTED)

        val done = processEntry(entry, journal)
        if (done) {
            val remainingForSame = journal.hasCommittedEntryFor(entry.namespaceKey)
            if (!remainingForSame && owner.snapshot.value.unverifiedWipeSealedAccount == entry.namespaceKey) {
                owner.setUnverifiedWipeSealedAccount(null)
            }
            // The server ended this session itself, so a sign-out that began meanwhile owes nothing.
            owner.clearPendingSignOut(entry.sessionId)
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
     * Ensures no open [WipeStage.COMMITTED] journal entry that would delete [key]'s stores remains
     * before signing in for that `(origin, userId, storageNamespace)`: also a hosted one, which
     * takes the ordinary stores along. Entries for OTHER accounts/namespaces do not block [key].
     *
     * Returns `true` ONLY when every matching entry has verified session & store removal AND has
     * been durably removed from [journal] (never deleting stores if [inspectStoredSession] reports
     * an unreadable session file, a live replacement session in the same namespace, or a failed
     * [clearSessionIfMatches]).
     */
    fun ensureNamespaceCleanBeforeSignIn(
        journal: WipeJournal,
        key: AccountNamespaceKey,
        wipeStoresVerified: (WipeJournalEntry) -> Boolean,
        inspectStoredSession: () -> StoredSessionCheck = { StoredSessionCheck.Absent },
        clearSessionIfMatches: (sessionId: String) -> Boolean = { true },
        loadFallbackPendingWipes: () -> List<WipeJournalEntry> = { emptyList() },
        clearFallbackPendingWipe: (sessionId: String) -> Boolean = { true },
        persistenceLock: Any = Any(),
        afterInspectForTest: ((WipeJournalEntry) -> Unit)? = null,
    ): Boolean = synchronized(persistenceLock) {
        val loaded = journal.loadResult() as? WipeJournalLoadResult.Loaded ?: return@synchronized false
        val journalMatching = loaded.entries.filter { it.mustResolveOnStartup && key in it.wipedNamespaceKeys }
        val fallbackMatching = loadFallbackPendingWipes().filter { key in it.wipedNamespaceKeys }
        if (journalMatching.isEmpty() && fallbackMatching.isEmpty()) return@synchronized true
        if (inspectStoredSession() is StoredSessionCheck.Unreadable) return@synchronized false
        var allClean = true
        for (entry in journalMatching) {
            val ok = processEntryLocked(
                entry = entry,
                journal = journal,
                clearSessionIfMatches = clearSessionIfMatches,
                wipeStoresVerified = wipeStoresVerified,
                inspectStoredSession = inspectStoredSession,
                clearFallbackPendingWipe = clearFallbackPendingWipe,
                afterInspectForTest = afterInspectForTest,
            )
            if (!ok) allClean = false
        }
        val seenIds = journalMatching.mapTo(HashSet()) { it.sessionId }
        for (entry in fallbackMatching) {
            if (entry.sessionId in seenIds) continue
            val ok = processEntryLocked(
                entry = entry,
                journal = null,
                clearSessionIfMatches = clearSessionIfMatches,
                wipeStoresVerified = wipeStoresVerified,
                inspectStoredSession = inspectStoredSession,
                clearFallbackPendingWipe = clearFallbackPendingWipe,
                afterInspectForTest = afterInspectForTest,
            )
            if (!ok) allClean = false
        }
        allClean
    }
}

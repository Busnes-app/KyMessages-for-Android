package org.kysecurity.messages.core.session

import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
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
 * Durable two-stage, session-bound wipe journal (`filesDir/wipe_journal.json`).
 *
 * Written with [AtomicFile] + `fd.sync()` + parent directory fsync. Never treats an unreadable
 * journal file as empty and never deletes local stores until a [WipeStage.COMMITTED] entry exists
 * for that exact [WipeJournalEntry.sessionId].
 */
class WipeJournal(
    private val file: File,
    private val syncDir: (File) -> Unit = ::defaultSyncDir,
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
    fun setAsideCorrupt(nowMs: Long = System.currentTimeMillis()): File? {
        if (!file.exists()) return null
        val target = File(file.parentFile, "${file.name}.corrupt.$nowMs")
        return try {
            Files.move(
                file.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
            file.parentFile?.let(syncDir)
            target
        } catch (_: Throwable) {
            if (file.renameTo(target)) {
                file.parentFile?.let(syncDir)
                target
            } else {
                null
            }
        }
    }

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
        val tmp = File(file.parentFile, "${file.name}.tmp")
        return try {
            file.parentFile?.mkdirs()
            FileOutputStream(tmp).use { fos ->
                fos.write(bytes)
                fos.flush()
                fos.fd.sync()
            }
            try {
                Files.move(
                    tmp.toPath(),
                    file.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: Throwable) {
                Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
            file.parentFile?.let(syncDir)
            true
        } catch (_: Throwable) {
            runCatching { tmp.delete() }
            false
        }
    }

    companion object {
        const val FILENAME = "wipe_journal.json"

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
    /**
     * Startup drain run BEFORE any UI, engine, ring, or background worker opens.
     *
     * - Unreadable journal → returns [WipeDrainResult.JournalUnreadable] without deleting stores.
     * - [WipeStage.INTENDED] entries → dropped cleanly without deleting stores.
     * - [WipeStage.COMMITTED] entries → clears `SessionStore` only if `sessionId` matches, deletes
     *   & verifies files + both Keystore aliases, and removes the entry only after verification.
     */
    fun drainOnStartup(
        journal: WipeJournal,
        clearSessionIfMatches: (sessionId: String) -> Unit,
        wipeStoresVerified: (WipeJournalEntry) -> Boolean,
    ): WipeDrainResult {
        val loaded = when (val res = journal.loadResult()) {
            is WipeJournalLoadResult.Unreadable -> return WipeDrainResult.JournalUnreadable(res.file, res.cause)
            is WipeJournalLoadResult.Loaded -> res
        }
        journal.dropAllIntended()
        val remaining = mutableListOf<WipeJournalEntry>()
        for (entry in loaded.entries) {
            if (entry.stage != WipeStage.COMMITTED) continue
            runCatching { clearSessionIfMatches(entry.sessionId) }
            val verified = runCatching { wipeStoresVerified(entry) }.getOrDefault(false)
            if (verified) {
                journal.removeEntry(entry.sessionId)
            } else {
                remaining.add(entry)
            }
        }
        return WipeDrainResult.Completed(remaining)
    }

    /**
     * Executes a full two-stage journaled wipe serialized under [owner.transitionMutex].
     *
     * Returns `true` if verified and completed (or skipped because another session replaced
     * [entry.sessionId]), or `false` if verification failed and the account stays sealed for Retry.
     */
    suspend fun executeJournaledWipe(
        owner: AccountSessionOwner,
        journal: WipeJournal,
        entry: WipeJournalEntry,
        teardownOutsideGate: () -> Unit,
        clearSessionIfMatches: (sessionId: String) -> Unit,
        wipeStoresVerified: (WipeJournalEntry) -> Boolean,
        afterStageForTest: ((WipeStage) -> Unit)? = null,
    ): Boolean = owner.transitionMutex.withLock {
        val live = owner.snapshot.value
        if (live.sessionId != entry.sessionId) {
            return@withLock true
        }
        if (!journal.recordIntended(entry)) {
            owner.publishStorageError(
                reason = "Could not record local data cleanup. Tap Retry to try again.",
                sealedAccount = entry.namespaceKey,
                onlyIfSessionMatches = entry.sessionId,
            )
            return@withLock false
        }
        afterStageForTest?.invoke(WipeStage.INTENDED)

        if (owner.beginWiping(entry.sessionId) == null) {
            journal.removeEntry(entry.sessionId)
            return@withLock true
        }

        // All teardown runs strictly outside gateLock.
        teardownOutsideGate()

        if (!journal.promoteToCommitted(entry.sessionId)) {
            owner.publishStorageError(
                reason = "Could not finalize local data cleanup. Tap Retry to try again.",
                sealedAccount = entry.namespaceKey,
                onlyIfSessionMatches = entry.sessionId,
            )
            return@withLock false
        }
        afterStageForTest?.invoke(WipeStage.COMMITTED)

        runCatching { clearSessionIfMatches(entry.sessionId) }
        val verified = runCatching { wipeStoresVerified(entry) }.getOrDefault(false)
        if (verified) {
            journal.removeEntry(entry.sessionId)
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
     */
    fun ensureNamespaceCleanBeforeSignIn(
        journal: WipeJournal,
        key: AccountNamespaceKey,
        wipeStoresVerified: (WipeJournalEntry) -> Boolean,
    ): Boolean {
        val loaded = journal.loadResult() as? WipeJournalLoadResult.Loaded ?: return false
        val matching = loaded.entries.filter { it.stage == WipeStage.COMMITTED && it.namespaceKey == key }
        if (matching.isEmpty()) return true
        var allClean = true
        for (entry in matching) {
            val verified = runCatching { wipeStoresVerified(entry) }.getOrDefault(false)
            if (verified) {
                journal.removeEntry(entry.sessionId)
            } else {
                allClean = false
            }
        }
        return allClean
    }
}

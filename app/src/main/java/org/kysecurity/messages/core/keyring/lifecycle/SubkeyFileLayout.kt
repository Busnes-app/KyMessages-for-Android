package org.kysecurity.messages.core.keyring.lifecycle

import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.charset.StandardCharsets
import java.nio.file.StandardOpenOption

/** The Keystore keys that belong to cached subkey saves, one per owner id. */
interface SubkeyAliases {
    fun delete(ownerId: String)
    fun ownerIds(): List<String>
    fun deleteLegacy()
    fun hasLegacyAlias(): Boolean = false
}

/**
 * On-disk layout of the subkey cache, kept free of Android so its crash rules run on the JVM.
 *
 * Each save owns `<prefix><ownerId>.json`, `<prefix><ownerId>.bin` and one Keystore alias.
 * [ACTIVE_FILE] names the live owner and is the only thing a commit switches, atomically.
 * Crash anywhere leaves either the old owner or the new one active, never a mix; [reconcile]
 * then deletes every artifact that is not the active owner's.
 *
 * [crashPoint] is a test hook called between commit steps.
 */
class SubkeyFileLayout(
    private val dir: File,
    private val aliases: SubkeyAliases,
    private val crashPoint: (String) -> Unit = {},
) {
    private val activeFile = File(dir, ACTIVE_FILE)

    fun activeOwner(): String? {
        val id = runCatching { String(activeFile.readBytes(), StandardCharsets.UTF_8).trim() }.getOrNull()
        return id?.takeIf { OWNER_ID.matches(it) }
    }

    /** The active owner's `(meta, record)`, or null if either file is missing. */
    fun readActive(): Triple<String, ByteArray, ByteArray>? {
        val owner = activeOwner() ?: return null
        val meta = runCatching { metaFile(owner).readBytes() }.getOrNull() ?: return null
        val record = runCatching { recordFile(owner).readBytes() }.getOrNull() ?: return null
        return Triple(owner, meta, record)
    }

    fun commit(ownerId: String, meta: ByteArray, record: ByteArray) {
        require(OWNER_ID.matches(ownerId)) { "Invalid owner id." }
        val previous = activeOwner()
        atomicWrite(metaFile(ownerId), meta)
        atomicWrite(recordFile(ownerId), record)
        crashPoint(AFTER_ARTIFACTS)
        atomicWrite(activeFile, ownerId.toByteArray(StandardCharsets.UTF_8))
        crashPoint(AFTER_POINTER)
        if (previous != null && previous != ownerId) deleteOwner(previous)
        deleteLegacy()
    }

    /** Deletes an uncommitted save. The active owner is never touched. */
    fun discard(ownerId: String) {
        if (!OWNER_ID.matches(ownerId) || ownerId == activeOwner()) return
        deleteOwner(ownerId)
    }

    /**
     * Deletes every subkey cache file and Keystore alias (current, orphan, and legacy) and
     * verifies that none remain. Returns `true` only when every file and alias is confirmed gone.
     */
    fun wipe(): Boolean {
        runCatching { activeFile.delete() }
        syncDir()
        ownedFileIds().forEach(::deleteOwner)
        runCatching { aliases.ownerIds() }.getOrDefault(emptyList()).forEach { runCatching { aliases.delete(it) } }
        deleteLegacy()
        val activeGone = !activeFile.exists()
        val remainingFiles = listOwnedFileIdsOrNull()
        val ownedFilesGone = remainingFiles != null && remainingFiles.isEmpty()
        val legacyFilesGone = LEGACY_FILES.none { File(dir, it).exists() }
        val aliasesGone = runCatching { aliases.ownerIds().isEmpty() }.getOrDefault(false)
        val legacyAliasGone = runCatching { !aliases.hasLegacyAlias() }.getOrDefault(false)
        return activeGone && ownedFilesGone && legacyFilesGone && aliasesGone && legacyAliasGone
    }

    /** Startup recovery. Runs before any save can be in flight. */
    fun reconcile() {
        dir.listFiles()?.filter { it.name.endsWith(TMP_SUFFIX) }?.forEach { it.delete() }
        val active = activeOwner()?.takeIf { metaFile(it).exists() && recordFile(it).exists() }
        if (active == null) {
            activeFile.delete()
            syncDir()
        }
        ownedFileIds().filter { it != active }.forEach(::deleteOwner)
        aliases.ownerIds().filter { it != active }.forEach { runCatching { aliases.delete(it) } }
        deleteLegacy()
    }

    private fun deleteOwner(ownerId: String) {
        metaFile(ownerId).delete()
        recordFile(ownerId).delete()
        runCatching { aliases.delete(ownerId) }
    }

    private fun deleteLegacy() {
        LEGACY_FILES.forEach { File(dir, it).delete() }
        runCatching { aliases.deleteLegacy() }
    }

    private fun ownedFileIds(): Set<String> = listOwnedFileIdsOrNull().orEmpty()

    private fun listOwnedFileIdsOrNull(): Set<String>? {
        if (!dir.exists()) return emptySet()
        val files = dir.listFiles() ?: return null
        return files
            .map { it.name }
            .filter { it.startsWith(PREFIX) && (it.endsWith(".json") || it.endsWith(".bin")) }
            .map { it.removePrefix(PREFIX).removeSuffix(".json").removeSuffix(".bin") }
            .filter { OWNER_ID.matches(it) }
            .toSet()
    }

    private fun metaFile(ownerId: String) = File(dir, "$PREFIX$ownerId.json")
    private fun recordFile(ownerId: String) = File(dir, "$PREFIX$ownerId.bin")

    private fun atomicWrite(target: File, bytes: ByteArray) {
        dir.mkdirs()
        val tmp = File(dir, target.name + TMP_SUFFIX)
        FileOutputStream(tmp).use { out ->
            out.write(bytes)
            out.fd.sync()
        }
        if (!tmp.renameTo(target)) {
            tmp.delete()
            throw IOException("Could not replace ${target.name}.")
        }
        syncDir()
    }

    /** Makes a rename durable. Best effort: not every filesystem lets a directory be opened. */
    private fun syncDir() {
        runCatching { FileChannel.open(dir.toPath(), StandardOpenOption.READ).use { it.force(true) } }
    }

    companion object {
        const val ACTIVE_FILE = "keyring-subkey-active"
        const val PREFIX = "keyring-subkey-gen-"
        const val AFTER_ARTIFACTS = "after-artifacts"
        const val AFTER_POINTER = "after-pointer"
        private const val TMP_SUFFIX = ".tmp"
        private val LEGACY_FILES = listOf("keyring-subkey.bin", "keyring-subkey-meta.json", "keyring-subkey-active.json")
        val OWNER_ID = Regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    }
}

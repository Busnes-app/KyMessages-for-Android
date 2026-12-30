package org.kysecurity.messages.core.session

import java.io.File
import java.io.FileOutputStream
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption

/**
 * Shared durable atomic file helpers for `WipeJournal`, `SessionStore`, `PendingLogoutStore`,
 * and `AndroidChatStorage`.
 *
 * Uses `Files.move` with `ATOMIC_MOVE` and `REPLACE_EXISTING` (falling back to non-atomic
 * `Files.move` only on [AtomicMoveNotSupportedException], never `File.renameTo`) so every move
 * failure throws explicitly and is reported back to callers.
 */
object AtomicFileOps {
    /**
     * Atomically moves [source] over [target], falling back to non-atomic `Files.move` only if
     * the underlying filesystem throws [AtomicMoveNotSupportedException]. Throws on any failure.
     */
    fun moveReplacing(source: File, target: File) {
        try {
            Files.move(
                source.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(
                source.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
            )
        }
    }

    /**
     * Writes [bytes] to a sibling `.tmp` file, calls `fd.sync()`, replaces [target] via
     * [moveFile], and fsyncs the parent directory. Removes the `.tmp` file and returns `false` on
     * any error so callers never mistake a failed move for a durable save.
     */
    fun writeAtomically(
        target: File,
        bytes: ByteArray,
        moveFile: (source: File, destination: File) -> Unit = ::moveReplacing,
        syncDir: (File) -> Unit = ::syncParentDir,
    ): Boolean {
        val parent = target.parentFile
        if (parent != null && !parent.exists() && !parent.mkdirs() && !parent.exists()) {
            return false
        }
        val tmp = File(parent, "${target.name}.tmp")
        return try {
            FileOutputStream(tmp).use { fos ->
                fos.write(bytes)
                fos.flush()
                fos.fd.sync()
            }
            moveFile(tmp, target)
            syncDir(target)
            true
        } catch (_: Throwable) {
            runCatching { if (tmp.exists()) tmp.delete() }
            false
        }
    }

    /**
     * Moves an unreadable/corrupt [file] aside to `<name>.corrupt.<nowMs>` via [moveFile] and
     * fsyncs the parent directory. Returns the moved [File] ONLY if the move succeeded and the
     * original path is gone; returns `null` on failure, leaving [file] intact on disk.
     */
    fun setAsideUnreadable(
        file: File,
        nowMs: Long = System.currentTimeMillis(),
        moveFile: (source: File, destination: File) -> Unit = ::moveReplacing,
        syncDir: (File) -> Unit = ::syncParentDir,
    ): File? {
        if (!file.exists()) return null
        val target = File(file.parentFile, "${file.name}.corrupt.$nowMs")
        return try {
            moveFile(file, target)
            syncDir(file)
            if (!file.exists() && target.exists()) target else null
        } catch (_: Throwable) {
            null
        }
    }

    fun syncParentDir(target: File) {
        if (target.parentFile?.isDirectory == true) runCatching { syncParentDirOrThrow(target) }
    }

    /** Like [syncParentDir], for a caller that must know whether a move or a new file is on disk. */
    fun syncParentDirOrThrow(target: File) {
        FileChannel.open(checkNotNull(target.parentFile).toPath(), StandardOpenOption.READ).use { it.force(true) }
    }
}

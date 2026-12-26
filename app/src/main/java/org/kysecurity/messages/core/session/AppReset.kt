package org.kysecurity.messages.core.session

import java.io.File
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy

/**
 * What is still to do after the server confirmed that this phone lost access to its account: once that
 * account's own data is wiped, the whole app is reset, unless something here has to stay.
 *
 * [marker] is written before the first deletion, so an erase that was cut short goes on at the next
 * start. While it is [owed] nothing that comes in is shown or stored.
 */
class AppReset(
    private val marker: File,
    private val write: (File, ByteArray) -> Boolean = { file, bytes -> AtomicFileOps.writeAtomically(file, bytes) },
) {
    @Volatile
    var owed: Boolean = marker.exists()
        private set

    /** A marker that can't be saved holds nothing up: this process still knows. */
    @Synchronized
    fun record() {
        if (owed) return
        owed = true
        runCatching { write(marker, byteArrayOf(0)) }
    }

    /** No reset after all. A marker that stays behind is only looked at again at the next start. */
    @Synchronized
    fun drop() {
        owed = false
        runCatching {
            marker.delete()
            AtomicFileOps.syncParentDir(marker)
        }
    }

    /**
     * Counts a try. False once there were [MAX_TRIES] or if the try can't be saved, so no phone starts into
     * a reset for ever.
     */
    @Synchronized
    fun nextTry(): Boolean {
        val before = runCatching { marker.readBytes().firstOrNull()?.toInt() }.getOrNull() ?: 0
        if (before >= MAX_TRIES) return false
        return runCatching { write(marker, byteArrayOf((before + 1).toByte())) }.getOrDefault(false)
    }

    enum class Step { WAIT, KEEP_OTHERS, RESET }

    companion object {
        const val FILENAME = "reset_app"
        const val MAX_TRIES = 3

        /**
         * [wipePending]: the ended account isn't wiped yet. [accountOpen]: an account is signed in, which may
         * still be the ended one. [othersData]: something here isn't the ended account's alone, or can't be told.
         */
        fun decide(wipePending: Boolean, accountOpen: Boolean, othersData: () -> Boolean): Step = when {
            wipePending || accountOpen -> Step.WAIT
            runCatching(othersData).getOrDefault(true) -> Step.KEEP_OTHERS
            else -> Step.RESET
        }

        /** Whether any account's message or key files are left in [filesDir]; also true if it can't be listed. */
        fun hasAccountFiles(filesDir: File): Boolean = LocalRemoval.STORE_DIRS.any { hasFile(File(filesDir, it)) }

        /**
         * Whether [keyringOrigins], which only ever grows, names a server this build doesn't know by itself.
         * A reset would lose that; the built-in server stays known.
         */
        fun knowsOtherServers(keyringOrigins: Set<String>, stagingEnabled: Boolean): Boolean =
            keyringOrigins.any { !KeyringOriginPolicy.isPinnedHostedOrigin(it, stagingEnabled) }

        private fun hasFile(file: File): Boolean = when {
            file.isDirectory -> file.listFiles()?.any(::hasFile) ?: true
            else -> file.exists()
        }
    }
}

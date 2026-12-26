package org.kysecurity.messages.core.session

import java.io.File

/**
 * "Remove from this phone" for a saved session that can't be opened: nobody knows whose it is, so
 * everything this app keeps for any account goes.
 *
 * [marker] is written before anything is deleted and goes last, so a removal that was cut short goes
 * on at the next start, before anything is read. It is a file of its own because the wipe journal may
 * be what can't be read. [eraseVerified] is true only once nothing is left.
 */
class LocalRemoval(
    private val marker: File,
    private val eraseVerified: () -> Boolean,
    private val write: (File) -> Boolean = { AtomicFileOps.writeAtomically(it, byteArrayOf(1)) },
) {
    val recorded: Boolean get() = marker.exists()

    /** False if it can't be recorded; nothing may be deleted then. */
    fun record(): Boolean = recorded || write(marker) && recorded

    /** Goes on with a recorded removal. False while something is left. */
    fun finish(): Boolean {
        if (!recorded) return true
        if (!runCatching(eraseVerified).getOrDefault(false)) return false
        marker.delete()
        AtomicFileOps.syncParentDir(marker)
        return !recorded
    }

    companion object {
        const val FILENAME = "remove_everything"

        /** Deletes the sealed files of every account in [filesDir] and their keys; false if one is left. */
        fun eraseAccountFiles(
            filesDir: File,
            aliases: () -> List<String>,
            deleteAlias: (String) -> Unit,
        ): Boolean {
            fun files() = filesDir.listFiles { f ->
                f.name in STORE_DIRS || ACCOUNT_FILES.any { f.name == it || f.name.startsWith("$it.") }
            } ?: error("Could not list the app's files.")

            fun keys() = aliases().filter { alias -> KEY_PREFIXES.any { alias.startsWith(it) } }
            files().forEach { it.deleteRecursively() }
            AtomicFileOps.syncParentDir(File(filesDir, FILENAME))
            keys().forEach { runCatching { deleteAlias(it) } }
            return files().isEmpty() && keys().isEmpty()
        }

        internal val STORE_DIRS = setOf("chat", "e2ee")

        // With their `.new`, `.bak`, `.tmp` and set-aside `.corrupt.<ts>` files.
        private val ACCOUNT_FILES = setOf("kymessages_session.sealed", WipeJournal.FILENAME)
        private val KEY_PREFIXES = listOf(
            "org.kysecurity.messages.chat.",
            "org.kysecurity.messages.e2ee.",
            "org.kysecurity.messages.session.",
        )
    }
}

package org.kysecurity.messages.core

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext

/** The document Android created for a download. It exists, empty, before the app has written anything. */
class NewDocument(private val size: () -> Long?, private val delete: () -> Unit) {
    /**
     * Runs [save], which says whether the file was saved, and deletes the document if it wasn't, also after
     * a cancellation. Only a document that was empty before is deleted: people may also pick a file of theirs.
     */
    suspend fun keepOnlyIfSaved(io: CoroutineDispatcher, save: suspend () -> Boolean): Boolean {
        val wasEmpty = withContext(NonCancellable + io) { runCatching(size).getOrNull() == 0L }
        var saved = false
        try {
            saved = save()
            return saved
        } finally {
            if (!saved && wasEmpty) withContext(NonCancellable + io) { runCatching(delete) }
        }
    }
}

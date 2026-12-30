package org.kysecurity.messages.core.chat

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.consumeEach
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull

/**
 * Backs up room keys beside everything else, one [upload] at a time. After an error it tries
 * again by itself, and waits longer each time, unless it is asked while [hurry] says that something new
 * came in. Also fetches keys that had to wait on the server.
 */
internal class KeyBackupJob(
    private val pauseMs: (failures: Int) -> Long,
    private val hurry: () -> Boolean = { false },
    private val upload: () -> Unit,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val asked = Channel<Unit>(Channel.CONFLATED)
    private val hurried = Channel<Unit>(Channel.CONFLATED)

    init {
        scope.launch {
            asked.consumeEach { uploadUntilDone() }
        }
    }

    private suspend fun uploadUntilDone() {
        var failures = 0
        while (true) {
            hurried.tryReceive()
            try {
                return upload()
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                withTimeoutOrNull(pauseMs(++failures)) { hurried.receive() }
            }
        }
    }

    fun ask() {
        if (hurry()) hurried.trySend(Unit)
        asked.trySend(Unit)
    }

    fun close() = scope.cancel()

    companion object {
        /** 5 s, doubled each time, at most 15 minutes. */
        fun growingPause(failures: Int): Long = (5_000L shl (failures - 1).coerceAtMost(8)).coerceAtMost(15 * 60_000L)
    }
}

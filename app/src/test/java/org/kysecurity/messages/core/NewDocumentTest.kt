package org.kysecurity.messages.core

import java.io.File
import java.io.IOException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class NewDocumentTest {
    @get:Rule val folder = TemporaryFolder()
    private lateinit var file: File

    @Before
    fun setUp() {
        file = folder.newFile("photo.jpg") // Android has just created it, empty
    }

    private fun document(size: () -> Long? = { file.length() }) = NewDocument(size) { file.delete() }

    @Test
    fun aSavedFileStays() = runBlocking {
        assertTrue(document().keepOnlyIfSaved(Dispatchers.IO) { file.writeText("photo"); true })
        assertEquals("photo", file.readText())
    }

    @Test
    fun aSavedEmptyAttachmentStays() = runBlocking {
        assertTrue(document().keepOnlyIfSaved(Dispatchers.IO) { true })
        assertTrue(file.exists())
    }

    @Test
    fun aFailedDownloadLeavesNoFile() = runBlocking {
        val failure = runCatching { document().keepOnlyIfSaved(Dispatchers.IO) { throw IOException("offline") } }
        assertEquals("offline", failure.exceptionOrNull()?.message)
        assertFalse(file.exists())
    }

    @Test
    fun aFailureHalfwayLeavesNoFile() = runBlocking {
        runCatching { document().keepOnlyIfSaved(Dispatchers.IO) { file.writeText("pho"); throw IOException("full") } }
        assertFalse(file.exists())
    }

    @Test
    fun nothingToSaveLeavesNoFile() = runBlocking {
        assertFalse(document().keepOnlyIfSaved(Dispatchers.IO) { false })
        assertFalse(file.exists())
    }

    @Test
    fun aCancelledDownloadLeavesNoFile() = runBlocking {
        val started = CompletableDeferred<Unit>()
        val job = launch(Dispatchers.Default) {
            document().keepOnlyIfSaved(Dispatchers.IO) { started.complete(Unit); awaitCancellation() }
        }
        started.await()
        job.cancelAndJoin()
        assertFalse(file.exists())
    }

    @Test
    fun aFileThatHeldSomethingIsNeverDeleted() = runBlocking {
        file.writeText("an older photo")
        runCatching { document().keepOnlyIfSaved(Dispatchers.IO) { throw IOException("offline") } }
        assertEquals("an older photo", file.readText())
    }

    @Test
    fun aFileOfUnknownSizeIsNeverDeleted() = runBlocking {
        for (size in listOf<() -> Long?>({ null }, { throw SecurityException("no") })) {
            document(size).keepOnlyIfSaved(Dispatchers.IO) { false }
            assertTrue(file.exists())
        }
    }
}

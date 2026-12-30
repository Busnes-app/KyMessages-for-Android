package org.kysecurity.messages.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

class KeySavesTest {
    private val saves = KeySaves()

    private fun waited(key: String, limitMs: Long): Long {
        val start = System.nanoTime()
        saves.await(key, limitMs)
        return TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)
    }

    /** Somebody who waits for [key] with no limit that matters; the answer says whether they went on. */
    private fun waiter(key: String): () -> Boolean {
        val done = CountDownLatch(1)
        val t = thread { saves.await(key, 600_000L); done.countDown() }
        while (t.state != Thread.State.TIMED_WAITING) Thread.sleep(1)
        return { done.await(10, TimeUnit.SECONDS) }
    }

    @Test(timeout = 20_000)
    fun onlyAKeyWithoutAnAnswerIsWaitedForAndTheLimitIsSharedAndStartsWithTheFirstWait() {
        assertTrue(waited("unknown", 600_000L) < 5_000)
        saves.begin("a")
        saves.begin("b")
        Thread.sleep(150)
        assertTrue("the time before the first wait doesn't count", waited("a", 200L) >= 190)
        assertTrue("one limit for all", waited("b", 600_000L) < 5_000)
        saves.attempt { }
        saves.begin("c")
        assertTrue("a new limit after an upload has ended", waited("c", 200L) >= 190)
    }

    @Test(timeout = 20_000)
    fun anAnswerLetsThoseGoOnWhoWaitForIt() {
        saves.begin("a")
        saves.begin("b")
        val a = waiter("a")
        saves.end(listOf("a"), saves.mark())
        assertTrue(a())
        assertFalse(saves.isEmpty)
        val b = waiter("b")
        assertThrows(IOException::class.java) { saves.attempt { throw IOException("offline") } }
        assertTrue("a failure ends it too", b())
        assertTrue(saves.isEmpty)
    }

    @Test
    fun aKeyThatCameInDuringAnUploadHasItsOwnTurn() {
        saves.begin("a")
        saves.attempt {
            val mark = saves.mark()
            saves.begin("a")
            saves.begin("b")
            saves.end(listOf("a"), mark)
        }
        assertTrue("it came in again after it was read for that upload", waited("a", 50L) >= 45)
        saves.end(listOf("a"), saves.mark())
        assertFalse(saves.isEmpty)
        assertThrows(IOException::class.java) { saves.attempt { saves.begin("c"); throw IOException("offline") } }
        assertFalse("nor does a failure end what it never had", saves.isEmpty)
        saves.attempt { }
        assertTrue(saves.isEmpty)
    }

    @Test(timeout = 20_000)
    fun closingLetsEverybodyGoOn() {
        saves.begin("a")
        val a = waiter("a")
        saves.close()
        assertTrue(a())
        saves.begin("late")
        assertTrue(saves.isEmpty)
    }

    @Test(timeout = 20_000)
    fun anInterruptedWaitEndsAndStaysInterrupted() {
        saves.begin("a")
        var interrupted = false
        val t = thread { saves.await("a", 600_000L); interrupted = Thread.currentThread().isInterrupted }
        while (t.state != Thread.State.TIMED_WAITING) Thread.sleep(1)
        t.interrupt()
        t.join()
        assertEquals(true, interrupted)
    }
}

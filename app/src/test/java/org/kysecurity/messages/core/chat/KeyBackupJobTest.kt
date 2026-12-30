package org.kysecurity.messages.core.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class KeyBackupJobTest {
    @Test(timeout = 30_000)
    fun onlySomethingNewCutsThePauseAfterAFailureShort() {
        val new = java.util.concurrent.atomic.AtomicBoolean(false)
        val runs = AtomicInteger(0)
        val paused = CountDownLatch(1)
        val again = CountDownLatch(1)
        val job = KeyBackupJob({ paused.countDown(); 600_000L }, hurry = new::get) {
            if (runs.incrementAndGet() == 1) throw IOException("offline")
            again.countDown()
        }
        job.ask()
        assertTrue(paused.await(10, TimeUnit.SECONDS))
        job.ask()
        assertFalse("nothing new came in", again.await(300, TimeUnit.MILLISECONDS))
        assertEquals(1, runs.get())
        new.set(true)
        job.ask()
        assertTrue(again.await(10, TimeUnit.SECONDS))
        job.close()
    }
}

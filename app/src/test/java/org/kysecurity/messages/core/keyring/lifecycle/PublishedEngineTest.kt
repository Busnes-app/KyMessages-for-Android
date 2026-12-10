package org.kysecurity.messages.core.keyring.lifecycle

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/** Finding 3 (round 6): readiness and the engine are one read, and unpublish is serialised with attach. */
class PublishedEngineTest {
    private class Engine {
        var attached: String? = null
        var closedWithAttached: String? = null
    }

    @Test
    fun preparedEngineIsInvisibleUntilPublished() {
        val slot = PublishedEngine<Engine> {}
        val e = Engine()
        slot.prepare(e)
        assertNull(slot.current())
        assertNull(slot.withLive { it })
        slot.publish()
        assertSame(e, slot.current())
    }

    @Test
    fun unpublishHidesTheEngineBeforeClosingIt() {
        lateinit var slot: PublishedEngine<Engine>
        val seenWhileClosing = mutableListOf<Engine?>()
        slot = PublishedEngine { seenWhileClosing += slot.current() }
        slot.prepare(Engine())
        slot.publish()
        slot.unpublish()
        assertEquals("no lookup can get an engine that is being closed", listOf<Engine?>(null), seenWhileClosing)
        assertNull(slot.current())
    }

    @Test
    fun attachDuringUnpublishIsClosedWithTheEngineAndNothingAttachesAfter() {
        val slot = PublishedEngine<Engine> { it.closedWithAttached = it.attached }
        val e = Engine()
        slot.prepare(e)
        slot.publish()

        val inAttach = CountDownLatch(1)
        val finishAttach = CountDownLatch(1)
        val attacher = thread {
            slot.withLive {
                inAttach.countDown()
                finishAttach.await(5, TimeUnit.SECONDS)
                it.attached = "call-manager"
            }
        }
        assertTrue(inAttach.await(5, TimeUnit.SECONDS))
        val unpublisher = thread { slot.unpublish() }
        Thread.sleep(50)
        assertTrue("unpublish waits for an attach in progress", unpublisher.isAlive)
        finishAttach.countDown()
        attacher.join(5_000)
        unpublisher.join(5_000)

        assertEquals("the attached manager is closed with its engine", "call-manager", e.closedWithAttached)
        assertNull("nothing can attach after unpublish", slot.withLive { it.attached = "late"; it })
    }
}

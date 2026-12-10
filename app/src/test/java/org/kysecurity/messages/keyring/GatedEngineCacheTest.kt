package org.kysecurity.messages.keyring

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

/** Round 2 of the #18 review: a flip to keyring while an ordinary build waits must not build. */
class GatedEngineCacheTest {
    private class Engine(val id: Int) {
        var manager: String? = null
    }

    @Test
    fun aBuildWaitingOnTheLockFailsWhenTheOriginFlipsToKeyring() {
        val ordinaryAllowed = AtomicBoolean(true)
        val builds = AtomicInteger(0)
        val cache = GatedEngineCache<Engine> {}
        cache.getOrBuild("k-other", { true }) { Engine(builds.incrementAndGet()) }

        // Hold the cache lock so the next build has to wait for it.
        val holding = CountDownLatch(1)
        val release = CountDownLatch(1)
        val holder = thread {
            cache.withLive("k-other", { true }) {
                holding.countDown()
                release.await(5, TimeUnit.SECONDS)
            }
        }
        assertTrue(holding.await(5, TimeUnit.SECONDS))

        // An ordinary build for the session starts, allowed at this moment, and queues on the lock.
        val result = AtomicReference<Result<Engine>>()
        val builder = thread {
            result.set(runCatching { cache.getOrBuild("k-session", { ordinaryAllowed.get() }) { Engine(builds.incrementAndGet()) } })
        }
        Thread.sleep(100)
        assertTrue("the build is waiting on the lock", builder.isAlive)

        // The origin is now known to be keyring, and the engine is cleared.
        ordinaryAllowed.set(false)
        val clearer = thread { cache.clear() }
        release.countDown()
        holder.join(5_000)
        builder.join(5_000)
        clearer.join(5_000)

        assertTrue("the waiting build must fail", result.get().isFailure)
        assertEquals("no ordinary engine built after the flip", 1, builds.get())
        assertNull(cache.peek("k-session"))
    }

    @Test
    fun aCallManagerCannotAttachOnceTheOriginIsKeyring() {
        val allowed = AtomicBoolean(true)
        val cache = GatedEngineCache<Engine> {}
        val engine = cache.getOrBuild("k", { allowed.get() }) { Engine(1) }
        assertEquals("cm", cache.withLive("k", { allowed.get() }) { it.manager = "cm"; it.manager })

        allowed.set(false)
        assertNull("no attach after the flip", cache.withLive("k", { allowed.get() }) { it.manager = "late"; it.manager })
        assertEquals("cm", engine.manager)
    }

    @Test
    fun clearClosesTheEngineAndAReplacementClosesTheOldOne() {
        val closed = mutableListOf<Int>()
        val cache = GatedEngineCache<Engine> { closed += it.id }
        cache.getOrBuild("a", { true }) { Engine(1) }
        cache.getOrBuild("b", { true }) { Engine(2) }
        assertEquals(listOf(1), closed)
        cache.clear()
        assertEquals(listOf(1, 2), closed)
        assertNull(cache.current())
    }
}

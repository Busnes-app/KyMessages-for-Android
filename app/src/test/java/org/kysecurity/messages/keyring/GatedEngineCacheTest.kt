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

    @Test
    fun aFlipDuringABuildWaitsForItThenClosesAndWipesWhatItPersisted() {
        val keyring = AtomicBoolean(false)
        val persisted = java.util.Collections.synchronizedList(mutableListOf<String>())
        val closed = java.util.Collections.synchronizedList(mutableListOf<Int>())
        val events = java.util.Collections.synchronizedList(mutableListOf<String>())
        val cache = GatedEngineCache<Engine> { closed += it.id }

        // An ordinary build that persists state, pauses mid-way (like CryptoEngine.open), then persists more.
        val midBuild = CountDownLatch(1)
        val finishBuild = CountDownLatch(1)
        val builder = thread {
            runCatching {
                cache.getOrBuild("k", { !keyring.get() }) {
                    persisted += "account-pickle"
                    midBuild.countDown()
                    finishBuild.await(5, TimeUnit.SECONDS)
                    persisted += "device-keys"
                    Engine(1)
                }
            }
        }
        assertTrue(midBuild.await(5, TimeUnit.SECONDS))

        // The server flips to keyring while the build is mid-persist.
        val flipper = thread {
            cache.closeForKeyring({ keyring.set(true) }) {
                persisted.clear()
                events += "wiped"
            }
            events += "keyring-session-started"
        }
        Thread.sleep(100)
        assertTrue("the flip waits for the build in progress", flipper.isAlive)
        assertTrue("nothing wiped mid-build", events.isEmpty())

        finishBuild.countDown()
        builder.join(5_000)
        flipper.join(5_000)

        assertEquals("the build's engine is closed", listOf(1), closed)
        assertNull("no usable ordinary engine remains", cache.current())
        assertTrue("no ordinary state survives the flip: $persisted", persisted.isEmpty())
        assertEquals("the keyring session starts only after the wipe", listOf("wiped", "keyring-session-started"), events)
        assertTrue("and no new ordinary build is allowed", runCatching { cache.getOrBuild("k", { !keyring.get() }) { Engine(2) } }.isFailure)
    }

    @Test
    fun aFailedReplacementBuildLeavesNoClosedEngineBehind() {
        val closed = mutableListOf<Int>()
        val cache = GatedEngineCache<Engine> { closed += it.id }
        cache.getOrBuild("a", { true }) { Engine(1) }

        // Replacing it for another key fails, as opening Keystore-backed storage can.
        assertTrue(runCatching { cache.getOrBuild("b", { true }) { error("keystore unavailable") } }.isFailure)

        assertEquals(listOf(1), closed)
        assertNull("the closed engine is not served", cache.current())
        assertNull(cache.peek("a"))
        assertEquals("its key rebuilds instead of reusing the closed engine", 3, cache.getOrBuild("a", { true }) { Engine(3) }.id)
    }

    @Test
    fun aBlockingCloseNeverLeavesTheClosingEngineVisible() {
        val keyring = AtomicBoolean(false)
        val flip: (GatedEngineCache<Engine>) -> Unit = { it.closeForKeyring({ keyring.set(true) }) {} }
        val clear: (GatedEngineCache<Engine>) -> Unit = { it.clear() }
        for (op in listOf(flip, clear)) {
            val closing = CountDownLatch(1)
            val finishClose = CountDownLatch(1)
            val cache = GatedEngineCache<Engine> {
                closing.countDown()
                finishClose.await(5, TimeUnit.SECONDS)
            }
            cache.getOrBuild("k", { true }) { Engine(1) }
            val closer = thread { op(cache) }
            assertTrue(closing.await(5, TimeUnit.SECONDS))

            // Mid-close, lock-free readers get nothing.
            assertNull(cache.current())
            assertNull(cache.peek("k"))
            if (op === flip) assertTrue("the origin is keyring before the engine closes", keyring.get())

            finishClose.countDown()
            closer.join(5_000)
        }
    }
}

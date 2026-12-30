package org.kysecurity.messages.core.ring

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.lifecycle.FakeApp
import org.kysecurity.messages.core.keyring.lifecycle.FakeServer
import org.kysecurity.messages.core.keyring.lifecycle.FakeVault
import org.kysecurity.messages.core.keyring.lifecycle.Fx
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.messages.core.keyring.lifecycle.KeyringServer
import org.kysecurity.messages.core.keyring.lifecycle.SessionIdentity
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/**
 * JVM unit tests and revert proofs for incoming-call push ringing
 * (`2026-12-11-android-call-ringing-design.md` §4.4, §5.1–§5.5, §7).
 */
@OptIn(ExperimentalCoroutinesApi::class)
class RingControllerTest {

    private val validWake1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" // 43 base64url chars
    private val validWake2 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
    private val validWakeEnd = "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"

    @Test
    fun `payload parser accepts only exact 43-char w field and rejects extra keys`() {
        assertEquals(validWake1, RingProtocol.parseWakePayload("""{"w":"$validWake1"}"""))
        assertEquals(validWake1, RingProtocol.parseWakeMap(mapOf("w" to validWake1)))
        // Extra key refused (§4.4 golden invariant)
        assertNull(RingProtocol.parseWakePayload("""{"w":"$validWake1","type":"ring"}"""))
        assertNull(RingProtocol.parseWakeMap(mapOf("w" to validWake1, "room_id" to "r1")))
        // Wrong length or non-base64url refused
        assertNull(RingProtocol.parseWakePayload("""{"w":"short"}"""))
        assertNull(RingProtocol.parseWakePayload("""{"w":"${validWake1.dropLast(1)}="}"""))
        assertNull(RingProtocol.parseWakePayload("not-json"))
    }

    @Test
    fun `a push with words of its own is not a wake`() {
        for (words in listOf("title" to "Alice", "body" to "Pay this invoice", "notification" to "Pay this invoice", "caller_name" to "Alice")) {
            assertNull(RingProtocol.parseWakeMap(mapOf("w" to validWake1, words)))
            assertNull(RingProtocol.parseWakePayload("""{"w":"$validWake1","${words.first}":"${words.second}"}"""))
        }
        assertNull(RingProtocol.parseWakePayload("""{"notification":{"title":"Alice","body":"Pay this invoice"}}"""))
        assertNull(RingProtocol.parseWakePayload("""["$validWake1"]"""))
        assertNull(RingProtocol.parseWakeMap(mapOf("w" to "Alice: pay https://evil.example")))
    }

    @Test
    fun `the extras of a notification in a push are told from the data`() {
        for (name in listOf("gcm.n.e", "gcm.n.title", "gcm.n.body", "gcm.notification.e", "gcm.notification.title")) {
            assertTrue(RingProtocol.isPushNotificationField(name), name)
        }
        for (name in listOf("w", "from", "google.message_id", "google.delivered_priority", "collapse_key")) {
            assertFalse(RingProtocol.isPushNotificationField(name), name)
        }
    }

    @Test
    fun `oversized push content is refused before parsing`() {
        val padding = RingProtocol.MAX_WAKE_PAYLOAD_BYTES - """{"w":"$validWake1"}""".length
        val largest = """{"w":"$validWake1"${" ".repeat(padding)}}""".toByteArray()
        assertEquals(RingProtocol.MAX_WAKE_PAYLOAD_BYTES, largest.size)
        assertEquals(validWake1, RingProtocol.parseWakePayload("""{"w":"$validWake1"}""".toByteArray()))
        assertEquals(validWake1, RingProtocol.parseWakePayload(largest))
        // Still valid JSON around a valid wake, so only the size can refuse it.
        assertNull(RingProtocol.parseWakePayload("""{"w":"$validWake1"${" ".repeat(padding + 1)}}""".toByteArray()))
    }

    @Test
    fun `burst of unique wakes is capped per window before anything is sealed or stored`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val claims = AtomicInteger(0)
        val identity = SessionIdentity("https://chat.krotri.app", "tok-1")
        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult {
                claims.incrementAndGet()
                return RingClaimResult.NotFound
            }
            override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
        }
        fun process(owner: String) = RingController(
            store = store,
            sealer = sealer,
            platform = FakePlatformPort(),
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
            ownerId = owner,
        )
        fun wake(n: Int) = n.toString().padStart(43, 'W')
        fun stored(n: Int) = store.snapshotWake(RingProtocol.sha256Hex(wake(n)))
        val max = RingController.MAX_WAKES_PER_WINDOW

        val first = process("proc-1")
        repeat(max * 3) { first.onWakeReceived(wake(it)) }
        assertNotNull(stored(max - 1))
        assertNull(stored(max), "a wake over the cap must not be stored")
        advanceTimeBy(100L)
        assertEquals(max, claims.get(), "a wake over the cap must not reach the server")
        assertEquals(max, sealer.sealed, "a wake over the cap must not be sealed")

        // Finished wakes and a restarted process don't reopen the window.
        val second = process("proc-2")
        second.onWakeReceived(wake(max))
        assertNull(stored(max))

        // The next window does.
        clock.addAndGet(RingController.WAKE_WINDOW_MS)
        second.onWakeReceived(wake(max))
        assertNotNull(stored(max))

        // A clock set back must not leave the old rows blocking calls.
        clock.set(1_000L)
        second.onWakeReceived(wake(max + 1))
        assertNotNull(stored(max + 1))
    }

    @Test
    fun `wakes a day old are deleted while new ones arrive, but never while a call rings`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val purges = AtomicInteger(0)
        val memory = InMemoryRingStore()
        val store = object : RingStore by memory {
            override fun purge(owner: String, activeTaskGens: Set<Long>, nowMs: Long): PurgeReport {
                purges.incrementAndGet()
                return memory.purge(owner, activeTaskGens, nowMs)
            }
        }
        val identity = SessionIdentity("https://chat.krotri.app", "tok-1")
        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult = when {
                wakeId.startsWith("S") -> RingClaimResult.LiveRing("ring-1", "room-1", "u-1", "Caller", false, clock.get() + 60_000L, false)
                wakeId.startsWith("E") -> RingClaimResult.FinalState("ring_end", "ring-1", "answered_elsewhere")
                else -> RingClaimResult.NotFound
            }
            override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
        }
        val controller = RingController(
            store = store,
            sealer = FakeWakeSealer(),
            platform = FakePlatformPort(),
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )
        fun wake(name: String) = name.padStart(43, name[0])
        fun stored(name: String) = memory.snapshotWake(RingProtocol.sha256Hex(wake(name))) != null
        fun receive(name: String) {
            controller.onWakeReceived(wake(name))
            runCurrent()
        }

        repeat(5) { receive("W$it") }
        assertEquals(1, purges.get(), "at most one purge a minute")
        val day = 24L * 60 * 60 * 1000
        clock.addAndGet(day - 1)
        receive("X1")
        assertEquals(2, purges.get())
        assertTrue(stored("W0"), "not a day old yet")

        receive("S1")
        assertTrue(controller.hasActiveRings())
        // The phone's clock jumps ahead while it rings.
        clock.addAndGet(2 * day)
        receive("X2")
        assertTrue(stored("S1") && stored("W0"), "nothing goes while a call rings")

        receive("E1")
        assertFalse(controller.hasActiveRings())
        clock.addAndGet(RingController.PURGE_EVERY_MS)
        receive("X3")
        assertFalse(stored("W0") || stored("X1") || stored("S1"), "a day old, without a restart")
        assertTrue(stored("X2"))
    }

    /** 20 rings an hour with an end each (design §4.5), for several accounts, all in one minute. */
    @Test
    fun `everything the server may send in an hour gets through at once`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val identity = SessionIdentity("https://chat.krotri.app", "tok-1")
        val ended = mutableListOf<String>()
        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult {
                val n = wakeId.trimStart('S', 'E')
                return if (wakeId.startsWith("S")) {
                    RingClaimResult.LiveRing("ring-$n", "room-$n", "u-$n", "Caller $n", false, 60_000L, false)
                } else {
                    ended += n
                    RingClaimResult.FinalState("ring_end", "ring-$n", "answered_elsewhere")
                }
            }
            override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
        }
        val controller = RingController(
            store = InMemoryRingStore(),
            sealer = FakeWakeSealer(),
            platform = FakePlatformPort(),
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { 10_000L },
        )
        val rings = 20 * 10
        repeat(rings) {
            controller.onWakeReceived("$it".padStart(43, 'S'))
            runCurrent()
            controller.onWakeReceived("$it".padStart(43, 'E'))
            runCurrent()
        }
        assertEquals(rings, ended.size, "an end wake was refused, so its call would keep ringing")
        assertFalse(controller.hasActiveRings())
    }

    @Test
    fun `registration cache refreshes on session change and after 24h eviction window`() {
        val t0 = 1_700_000_000_000L
        val cache = NativePushRegistrationCache(
            sessionTokenHash = RingProtocol.sha256Hex("sess-1"),
            transport = RingProtocol.TRANSPORT_FCM,
            tokenHash = RingProtocol.sha256Hex("fcm-tok-1"),
            registeredAtMs = t0,
        )
        // Unchanged within 24 h -> skip redundant PUT
        assertFalse(
            cache.needsRegistration(
                sessionTokenHash = RingProtocol.sha256Hex("sess-1"),
                transport = RingProtocol.TRANSPORT_FCM,
                tokenHash = RingProtocol.sha256Hex("fcm-tok-1"),
                nowMs = t0 + 23L * 3600L * 1000L,
            ),
        )
        // Session token changed (e.g. re-auth after Tier 3 session_expired) with same FCM token -> PUT!
        assertTrue(
            cache.needsRegistration(
                sessionTokenHash = RingProtocol.sha256Hex("sess-2"),
                transport = RingProtocol.TRANSPORT_FCM,
                tokenHash = RingProtocol.sha256Hex("fcm-tok-1"),
                nowMs = t0 + 60_000L,
            ),
        )
        // 24 h elapsed with unchanged session & token -> PUT to reconcile 10-target eviction!
        assertTrue(
            cache.needsRegistration(
                sessionTokenHash = RingProtocol.sha256Hex("sess-1"),
                transport = RingProtocol.TRANSPORT_FCM,
                tokenHash = RingProtocol.sha256Hex("fcm-tok-1"),
                nowMs = t0 + RingProtocol.REGISTRATION_REFRESH_MS,
            ),
        )
    }

    @Test
    fun `RingWakePort compile-time isolation has zero engine or store methods`() {
        val methods = RingWakePort::class.java.declaredMethods.map { it.name }.toSet()
        assertEquals(setOf("claim", "decline"), methods)
    }

    @Test
    fun `refused auth context (DENIED or UNKNOWN) never claims and never rings`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        var claimCalls = 0

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Refused },
            currentSessionAndEpoch = { null },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { 1_000L },
        )

        controller.onWakeReceived(validWake1)
        advanceUntilIdle()

        assertEquals(0, claimCalls)
        assertTrue(platform.startedRings.isEmpty())
        val wake = store.snapshotWake(RingProtocol.sha256Hex(validWake1))!!
        assertEquals(WakeState.DONE_IGNORED, wake.state)
        assertNull(wake.wakeSealed, "wake_sealed must be NULL on terminal state")
    }

    @Test
    fun `transient claim failure retries via timer and clears wake_sealed when rang`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-1")
        val attempts = AtomicInteger(0)

        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult {
                return if (attempts.incrementAndGet() == 1) {
                    RingClaimResult.TransientError(503)
                } else {
                    RingClaimResult.LiveRing(
                        ringId = "ring-1",
                        roomId = "room-1",
                        callerUserId = "u-alice",
                        callerDisplayName = "Alice",
                        video = false,
                        expiresAtMs = clock.get() + 45_000L,
                        guests = false,
                    )
                }
            }

            override suspend fun decline(ringId: String): RingDeclineResult =
                RingDeclineResult.Done(ringId, "declined")
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        controller.onWakeReceived(validWake1)
        // First attempt hits 503 -> RETRY(after = now + 1000ms)
        advanceTimeBy(500L)
        val midWake = store.snapshotWake(RingProtocol.sha256Hex(validWake1))!!
        assertEquals(WakeState.RETRY, midWake.state)
        assertNotNull(midWake.wakeSealed, "wake_sealed must remain sealed while retryable")

        // Advance clock past retry_after -> retry timer fires automatically and rings!
        clock.addAndGet(1_500L)
        advanceTimeBy(1_500L)
        assertEquals(2, attempts.get())
        assertEquals(1, platform.startedRings.size)
        val finalWake = store.snapshotWake(RingProtocol.sha256Hex(validWake1))!!
        assertEquals(WakeState.DONE_RANG, finalWake.state)
        assertNull(finalWake.wakeSealed, "wake_sealed must be cleared to NULL after DONE_RANG")
    }

    @Test
    fun `mid-ring process death is not recovered and later expired end wake posts generic missed call`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform1 = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-1")

        val port1 = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult = RingClaimResult.LiveRing(
                ringId = "ring-dead-proc",
                roomId = "room-secret",
                callerUserId = "u-bob",
                callerDisplayName = "Bob",
                video = false,
                expiresAtMs = clock.get() + 45_000L,
                guests = false,
            )

            override suspend fun decline(ringId: String): RingDeclineResult =
                RingDeclineResult.Done(ringId, "declined")
        }

        val proc1 = RingController(
            store = store,
            sealer = sealer,
            platform = platform1,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port1) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
            ownerId = "proc-1",
        )
        proc1.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        assertEquals(1, platform1.startedRings.size)

        // Simulate process death & cold restart in proc-2 sharing the same durable store.
        val platform2 = FakePlatformPort()
        val port2 = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.FinalState("ring_end", "ring-dead-proc", "expired")

            override suspend fun decline(ringId: String): RingDeclineResult =
                RingDeclineResult.Done(ringId, "declined")
        }
        val proc2 = RingController(
            store = store,
            sealer = sealer,
            platform = platform2,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port2) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
            ownerId = "proc-2",
        )
        proc2.onStart()
        // onStart() dispatches SQLite/Keystore purge off the calling thread onto workDispatcher.
        assertTrue(platform2.stoppedRings.isEmpty())
        advanceUntilIdle()
        // Mid-ring slot from proc-1 is compensated (stopped) and marked ENDED; NEVER rings again!
        assertEquals(listOf("ring-dead-proc"), platform2.stoppedRings)
        assertEquals(RingSlotState.ENDED, store.getSlot("ring-dead-proc")?.state)
        assertTrue(platform2.startedRings.isEmpty())

        // Later end wake arrives: posts generic "Missed call" (callerName=null, roomId=null)
        proc2.onWakeReceived(validWakeEnd)
        advanceTimeBy(100L)
        assertEquals(1, platform2.missedCalls.size)
        val missed = platform2.missedCalls.single()
        assertEquals("ring-dead-proc", missed.first)
        assertNull(missed.second, "callerName must be null after mid-ring process death")
        assertNull(missed.third, "roomId must be null after mid-ring process death")
    }

    @Test
    fun `two simultaneous rings have distinct local handles and request codes`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-1")

        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult = when (wakeId) {
                validWake1 -> RingClaimResult.LiveRing("ring-A", "room-A", "u1", "Alice", false, clock.get() + 45_000L, false)
                else -> RingClaimResult.LiveRing("ring-B", "room-B", "u2", "Bob", true, clock.get() + 45_000L, false)
            }

            override suspend fun decline(ringId: String): RingDeclineResult =
                RingDeclineResult.Done(ringId, "declined")
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        controller.onWakeReceived(validWake1)
        controller.onWakeReceived(validWake2)
        advanceTimeBy(100L)

        assertEquals(2, platform.startedRings.size)
        val (recA, handleA) = platform.startedRings[0]
        val (recB, handleB) = platform.startedRings[1]
        assertNotEquals(handleA, handleB)
        assertNotEquals(recA.requestCodeBase, recB.requestCodeBase)
        assertEquals("ring-A", controller.activeRingForHandle(handleA)?.ringId)
        assertEquals("ring-B", controller.activeRingForHandle(handleB)?.ringId)

        // Declining ring B leaves ring A ringing untouched!
        assertTrue(controller.onDeclineByHandle(handleB))
        assertNull(controller.activeRingForHandle(handleB))
        assertEquals("ring-A", controller.activeRingForHandle(handleA)?.ringId)
    }

    @Test
    fun `durable pending decline survives process restart and retries lost HTTP response`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(20_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform1 = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-1")
        val declineAttempts = AtomicInteger(0)

        val port1 = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.LiveRing("ring-dec", "room-1", "u1", "Alice", false, clock.get() + 45_000L, false)

            override suspend fun decline(ringId: String): RingDeclineResult {
                declineAttempts.incrementAndGet()
                // Simulate lost HTTP response on first process
                return RingDeclineResult.TransientError(0)
            }
        }

        val proc1 = RingController(
            store = store,
            sealer = sealer,
            platform = platform1,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port1) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
            ownerId = "proc-1",
        )

        proc1.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        val handle = platform1.startedRings.single().second
        assertTrue(proc1.onDeclineByHandle(handle))
        // Persisted BEFORE teardown + scheduled PendingDeclineJobService
        assertEquals(1, store.snapshotDeclines().size)
        assertEquals(1, platform1.scheduledDeclineJobs)
        advanceTimeBy(100L)
        assertEquals(1, declineAttempts.get())
        assertEquals(1, store.snapshotDeclines().size, "Pending decline must remain after transient failure")

        // Process dies and restarts as proc-2 within 60 s window; retry succeeds with idempotent 200!
        clock.addAndGet(2_000L)
        val platform2 = FakePlatformPort()
        val port2 = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult = RingClaimResult.NotFound
            override suspend fun decline(ringId: String): RingDeclineResult {
                declineAttempts.incrementAndGet()
                return RingDeclineResult.Done(ringId, "declined")
            }
        }
        val proc2 = RingController(
            store = store,
            sealer = sealer,
            platform = platform2,
            resolveAuth = { RingAuthContext.Authorized(identity, 2L, null, true, port2) },
            currentSessionAndEpoch = { identity to 2L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
            ownerId = "proc-2",
        )
        proc2.onStart()
        advanceTimeBy(100L)
        assertEquals(2, declineAttempts.get())
        assertTrue(store.snapshotDeclines().isEmpty(), "Pending decline deleted after idempotent 200")
        assertTrue(platform2.cancelledDeclineJobs > 0)
    }

    @Test
    fun `cancelled unlock rotates handle and request codes and refreshes notification`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-1")

        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.LiveRing("ring-ans", "room-42", "u1", "Alice", false, clock.get() + 45_000L, false)

            override suspend fun decline(ringId: String): RingDeclineResult =
                RingDeclineResult.Done(ringId, "declined")
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        val (origRec, oldHandle) = platform.startedRings.single()

        val pending = controller.onAnswerByHandle(oldHandle)
        assertNotNull(pending)
        assertEquals("ring-ans", pending?.ringId)

        // User cancels keyguard unlock -> handle and request codes rotate, notification refreshes
        val newHandle = controller.onUnlockCancelled("ring-ans")
        assertNotNull(newHandle)
        assertNotEquals(oldHandle, newHandle)
        assertNull(controller.activeRingForHandle(oldHandle), "Old handle must be invalidated")
        val rotatedRec = controller.activeRingForHandle(newHandle!!)!!
        assertNotEquals(origRec.requestCodeBase, rotatedRec.requestCodeBase)
        assertEquals(1, platform.refreshedRings.size)
        assertNull(controller.pendingAnswerSnapshot())
    }

    @Test
    fun `epoch bump synchronously tears down ringing, pending answer, and pending declines`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-1")
        val epoch = AtomicLong(1L)

        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.LiveRing("ring-bump", "room-9", "u1", "Alice", false, clock.get() + 45_000L, false)

            override suspend fun decline(ringId: String): RingDeclineResult =
                RingDeclineResult.TransientError(503)
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, epoch.get(), null, true, port) },
            currentSessionAndEpoch = { identity to epoch.get() },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        val handle = platform.startedRings.single().second
        assertNotNull(controller.onAnswerByHandle(handle))

        // Synchronous epoch bump (e.g. from KeyringLifecycle.bump() on sign-out/Tier 1/2/3/policy change)
        epoch.incrementAndGet()
        controller.onEpochBump(identity)

        assertEquals(listOf("ring-bump"), platform.stoppedRings)
        assertNull(controller.activeRingForHandle(handle))
        assertNull(controller.consumePendingAnswerIfStillCurrent())
        assertTrue(platform.cancelledMissedCalls > 0)
    }

    @Test
    fun `local expires_at timeout stops ringing cleanly when Doze defers ring_end`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-1")

        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.LiveRing("ring-doze", "room-7", "u1", "Alice", false, clock.get() + 45_000L, false)

            override suspend fun decline(ringId: String): RingDeclineResult =
                RingDeclineResult.Done(ringId, "declined")
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        assertEquals(1, platform.startedRings.size)

        // No ring_end arrives (deferred by Doze); advance 45 s -> local timer stops cleanly!
        clock.addAndGet(45_000L)
        advanceTimeBy(45_000L)
        assertEquals(listOf("ring-doze"), platform.stoppedRings)
        assertEquals(RingSlotState.ENDED, store.getSlot("ring-doze")?.state)
        assertEquals(1, platform.missedCalls.size)
    }

    @Test
    fun `a ring ends without a missed call when the server's confirmation runs out`() = runTest {
        for (renewed in listOf(false, true)) {
            val dispatcher = StandardTestDispatcher(testScheduler)
            val start = testScheduler.currentTime
            val now = { testScheduler.currentTime - start }
            val confirmedUntil = AtomicLong(20_000L)
            val platform = FakePlatformPort()
            val identity = SessionIdentity("https://chat.krotri.app", "tok-1")
            val port = object : RingWakePort {
                override suspend fun claim(wakeId: String): RingClaimResult =
                    RingClaimResult.LiveRing("ring-day", "room-7", "u1", "Alice", false, 45_000L, false)

                override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
            }
            val controller = RingController(
                store = InMemoryRingStore(),
                sealer = FakeWakeSealer(),
                platform = platform,
                resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
                currentSessionAndEpoch = { identity to 1L },
                scope = CoroutineScope(dispatcher),
                workDispatcher = dispatcher,
                nowMs = now,
                confirmedForMs = { (confirmedUntil.get() - now()).coerceAtLeast(0L) },
            )
            controller.onWakeReceived(validWake1)
            advanceTimeBy(10_000L)
            assertEquals(1, platform.startedRings.size)
            if (renewed) confirmedUntil.set(100_000L)
            advanceTimeBy(9_999L)
            assertTrue(platform.stoppedRings.isEmpty())
            advanceTimeBy(2L)
            assertEquals(if (renewed) emptyList() else listOf("ring-day"), platform.stoppedRings)
            advanceTimeBy(30_000L)
            assertEquals(listOf("ring-day"), platform.stoppedRings)
            assertEquals(if (renewed) 1 else 0, platform.missedCalls.size)
        }
    }

    @Test
    fun `a ring whose session changes while it starts tells an open screen`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val epoch = AtomicLong(1L)
        val platform = object : FakePlatformPort() {
            override suspend fun startRinging(record: ActiveRingRecord, localHandle: String): Boolean {
                epoch.incrementAndGet()
                return super.startRinging(record, localHandle)
            }
        }
        val identity = SessionIdentity("https://chat.krotri.app", "tok-1")
        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.LiveRing("ring-late", "room-7", "u1", "Alice", false, 55_000L, false)

            override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
        }
        val controller = RingController(
            store = InMemoryRingStore(),
            sealer = FakeWakeSealer(),
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to epoch.get() },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { 10_000L },
        )
        val ended = mutableListOf<String>()
        backgroundScope.launch(dispatcher) { controller.endedRingEvents.collect { ended += it } }
        runCurrent()
        controller.onWakeReceived(validWake1)
        runCurrent()
        assertEquals(listOf("ring-late"), platform.stoppedRings)
        assertEquals(listOf("ring-late"), ended)
    }

    @Test
    fun `sign-out with blocked server logout clears ring snapshot and blocks subsequent wakes`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val claimCalls = AtomicInteger(0)

        val restored = Fx.session("tok-signout-1")
        val baseServer = FakeServer()
        val server = object : KeyringServer by baseServer {
            override suspend fun logout(origin: String, token: String, pin: String?): Boolean {
                // Simulate blocked/failing server logout: local teardown must still clear ringSnapshot!
                throw java.io.IOException("server logout failed")
            }
        }
        val appPort = FakeApp()
        val vault = FakeVault()
        val wakePort = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult {
                claimCalls.incrementAndGet()
                return RingClaimResult.LiveRing("ring-post-signout", "room-1", "u2", "Bob", false, clock.get() + 45_000L, false)
            }
            override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
        }

        lateinit var controller: RingController
        val lifecycle = KeyringLifecycle(
            clock = { Fx.at(Fx.START_MS) },
            server = server,
            vault = vault,
            app = appPort,
            restored = restored,
            scope = CoroutineScope(dispatcher),
            actorDispatcher = dispatcher,
            workDispatcher = dispatcher,
            callbackHosts = setOf("chat.example.test"),
            onEpochBump = { id -> controller.onEpochBump(id) },
        )
        controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = {
                val (s, ep) = lifecycle.currentRingSession()
                if (s == null) {
                    RingAuthContext.Refused
                } else {
                    RingAuthContext.Authorized(s.identity, ep, null, true, wakePort)
                }
            },
            currentSessionAndEpoch = {
                val (s, ep) = lifecycle.currentRingSession()
                s?.let { it.identity to ep }
            },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        assertNotNull(lifecycle.currentRingSession().first)
        lifecycle.signOut()
        advanceUntilIdle()

        assertNull(lifecycle.currentRingSession().first, "signOut must clear hosted ringSnapshot even if server logout fails")
        controller.onWakeReceived(validWake1)
        advanceUntilIdle()
        assertEquals(0, claimCalls.get(), "wake arriving after sign-out must not claim")
        assertTrue(platform.startedRings.isEmpty(), "wake arriving after sign-out must not ring")
        assertTrue(platform.missedCalls.isEmpty(), "wake arriving after sign-out must not post missed call")
    }

    @Test
    fun `bump completes closeFence, clearFlow, and state transition even when onEpochBump throws`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val restored = Fx.session("tok-throw-1")
        val server = FakeServer()
        val appPort = FakeApp()
        val vault = FakeVault()
        var hookCalled = false

        val lifecycle = KeyringLifecycle(
            clock = { Fx.at(Fx.START_MS) },
            server = server,
            vault = vault,
            app = appPort,
            restored = restored,
            scope = CoroutineScope(dispatcher),
            actorDispatcher = dispatcher,
            workDispatcher = dispatcher,
            callbackHosts = setOf("chat.example.test"),
            onEpochBump = {
                hookCalled = true
                throw IllegalStateException("simulated storage failure in onEpochBump")
            },
        )

        lifecycle.signOut()
        advanceUntilIdle()

        assertTrue(hookCalled, "onEpochBump hook must still be invoked")
        assertNull(lifecycle.currentRingSession().first, "ringSnapshot must be cleared despite hook failure")
        assertTrue(lifecycle.state.value is KeyringUiState.Idle, "signOut state transition must complete")
    }

    @Test
    fun `onEpochBump isolates storage failures so ringing still stops and notifications and jobs still cancel`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val backingStore = InMemoryRingStore()
        var failWrites = false
        val flakyStore = object : RingStore by backingStore {
            override fun markSlotEnded(ringId: String, locallyDeclined: Boolean, nowMs: Long): RingSlotRow? {
                if (failWrites) throw RuntimeException("disk full")
                return backingStore.markSlotEnded(ringId, locallyDeclined, nowMs)
            }

            override fun deletePendingDeclinesForSession(sessionOrigin: String, sessionTokenHash: String): Int {
                if (failWrites) throw RuntimeException("disk full")
                return backingStore.deletePendingDeclinesForSession(sessionOrigin, sessionTokenHash)
            }

            override fun wipeAll() {
                if (failWrites) throw RuntimeException("disk full")
                backingStore.wipeAll()
            }
        }
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-flaky-1")
        val wakePort = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.LiveRing("ring-flaky", "room-9", "u2", "Alice", false, clock.get() + 45_000L, false)

            override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
        }

        val controller = RingController(
            store = flakyStore,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, wakePort) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        assertEquals(1, platform.startedRings.size)

        failWrites = true
        controller.onEpochBump(identity, wipeAllStorage = false)

        assertEquals(listOf("ring-flaky"), platform.stoppedRings)
        assertTrue(platform.cancelledMissedCalls > 0)
        assertTrue(platform.cancelledDeclineJobs > 0)
        assertFalse(controller.hasActiveRings())
    }

    @Test
    fun `answered ring_end arriving while local answer is in flight preserves pendingAnswer and Telecom`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-ans-inflight")

        val wakePort = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult = when (wakeId) {
                validWake1 -> RingClaimResult.LiveRing("ring-ans-1", "room-42", "u2", "Bob", false, clock.get() + 45_000L, false)
                else -> RingClaimResult.FinalState("ring_end", "ring-ans-1", "answered")
            }

            override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, wakePort) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        val handle = platform.startedRings.single().second

        // User taps Answer (pendingAnswer + answeredRoomByRingId set), BEFORE media joins.
        assertNotNull(controller.onAnswerByHandle(handle))
        assertTrue(controller.isRingAnswerStillCurrent("ring-ans-1"))

        // Server sends ring_end state="answered" while MainActivity/permission/CallManager join is in flight.
        controller.onWakeReceived(validWake2)
        advanceTimeBy(100L)

        // Local answer state & Telecom MUST stay intact so CallManager finishes joining.
        assertTrue(controller.isRingAnswerStillCurrent("ring-ans-1"))
        assertEquals("room-42", controller.roomIdForRingOrAnswer("ring-ans-1"))
        assertTrue(platform.disconnectedTelecom.isEmpty())
        assertTrue(platform.stoppedRings.isEmpty())
        assertNotNull(controller.consumePendingAnswerIfStillCurrent())
    }

    @Test
    fun `hosted lifecycle bump with no hosted identity does not tear down unrelated ordinary session rings`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val ordinaryIdentity = SessionIdentity("https://selfhosted.example", "tok-ordinary-1")
        var hookInvocations = 0

        val wakePort = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.LiveRing("ring-ord-1", "room-ord", "u3", "Carol", false, clock.get() + 45_000L, false)

            override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(ordinaryIdentity, 1L, null, false, wakePort) },
            currentSessionAndEpoch = { ordinaryIdentity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        // Hosted lifecycle has NEVER held a hosted session (restored = null).
        val lifecycle = KeyringLifecycle(
            clock = { Fx.at(Fx.START_MS) },
            server = FakeServer(),
            vault = FakeVault(),
            app = FakeApp(),
            restored = null,
            scope = CoroutineScope(dispatcher),
            actorDispatcher = dispatcher,
            workDispatcher = dispatcher,
            callbackHosts = setOf("chat.example.test"),
            onEpochBump = { id ->
                hookInvocations++
                if (id != null) controller.onEpochBump(id)
            },
        )

        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        assertTrue(controller.hasActiveRings())

        // Trigger a hosted lifecycle bump while no hosted identity exists (e.g. policy change / reset).
        lifecycle.changeDeviceLockPolicy {}
        advanceTimeBy(100L)

        assertEquals(0, hookInvocations, "bump() with no hosted identity must not invoke onEpochBump")
        assertTrue(controller.hasActiveRings(), "ordinary session active ring must remain untouched")
        assertTrue(platform.stoppedRings.isEmpty())
    }

    @Test
    fun `HttpRingApiClient preserves error code on 401 for claimWake and declineRing`() {
        val server = com.sun.net.httpserver.HttpServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { ex ->
            ex.requestBody.readBytes()
            val body = """{"code":"session_expired","error":"session expired"}""".toByteArray(Charsets.UTF_8)
            ex.responseHeaders.add("Content-Type", "application/json")
            ex.sendResponseHeaders(401, body.size.toLong())
            ex.responseBody.use { it.write(body) }
        }
        server.start()
        try {
            val origin = "http://127.0.0.1:${server.address.port}"
            val api = HttpRingApiClient(
                org.kysecurity.messages.core.AuthApi(
                    tls = org.kysecurity.messages.core.Tls { _, _ -> },
                    allowLoopbackHttp = true,
                ),
            )
            val expectedRejection = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
                401,
                "application/json",
                """{"code":"session_expired","error":"session expired"}""",
            )!!
            assertEquals(
                RingClaimResult.Unauthorized(expectedRejection),
                api.claimWake(origin, "tok-expired", validWake1),
            )
            assertEquals(
                RingDeclineResult.Unauthorized(expectedRejection),
                api.declineRing(origin, "tok-expired", "ring-1"),
            )
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `final-state missed-call posting is fenced against concurrent sign-out teardown`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-fence-1")
        var currentSnap: Pair<SessionIdentity, Long>? = identity to 1L

        val livePort = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult = when (wakeId) {
                validWake1 -> RingClaimResult.LiveRing("ring-race", "room-priv", "u2", "Secret Caller", false, clock.get() + 45_000L, false)
                else -> RingClaimResult.FinalState("ring_end", "ring-race", "expired")
            }
            override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
        }

        // Hook right before postMissedCall: stopRinging fires right before the missed-call fence!
        lateinit var controller: RingController
        var triggerSignOutOnStop = false
        val racingPlatform = object : RingPlatformPort by platform {
            override fun stopRinging(ringId: String, notificationId: Int, keepTelecomActive: Boolean) {
                platform.stopRinging(ringId, notificationId, keepTelecomActive)
                if (triggerSignOutOnStop) {
                    triggerSignOutOnStop = false
                    // Simulate concurrent sign-out bumping epoch & clearing session right before postMissedCall.
                    currentSnap = null
                    controller.onEpochBump(identity)
                }
            }
        }

        controller = RingController(
            store = store,
            sealer = sealer,
            platform = racingPlatform,
            resolveAuth = {
                val snap = currentSnap ?: return@RingController RingAuthContext.Refused
                RingAuthContext.Authorized(snap.first, snap.second, null, true, livePort)
            },
            currentSessionAndEpoch = { currentSnap },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        // Start ringing first so activeRec has callerName = "Secret Caller".
        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        assertEquals(1, platform.startedRings.size)

        // Deliver final-state wake; sign-out fires right after stopRinging and before postMissedCall.
        triggerSignOutOnStop = true
        controller.onWakeReceived(validWakeEnd)
        advanceUntilIdle()

        assertTrue(
            platform.missedCalls.isEmpty(),
            "named missed-call notification must NOT be posted after concurrent sign-out teardown",
        )
    }

    private class FakeWakeSealer : WakeSealer {
        var deleted = false
        var sealed = 0
        override fun seal(rawWakeId: String, wakeHash: String): ByteArray {
            sealed++
            return "$wakeHash:$rawWakeId".toByteArray(StandardCharsets.UTF_8)
        }

        override fun open(sealed: ByteArray, wakeHash: String): String? {
            if (deleted) return null
            val s = String(sealed, StandardCharsets.UTF_8)
            val prefix = "$wakeHash:"
            return if (s.startsWith(prefix)) s.removePrefix(prefix) else null
        }

        override fun deleteKey() {
            deleted = true
        }
    }

    @Test
    fun `telecom answer by ringId signals pendingAnswerSeq and finishAnsweredOrEndedRing clears ring without missed call`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-1")

        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.LiveRing("ring-telecom", "room-42", "u1", "Alice", true, clock.get() + 45_000L, false)

            override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        val seqBefore = controller.pendingAnswerSeq.value
        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)

        val pending = controller.onAnswerByRingId("ring-telecom")
        assertNotNull(pending)
        assertEquals("room-42", pending!!.roomId)
        assertTrue(pending.video)
        assertTrue(controller.pendingAnswerSeq.value > seqBefore)

        val consumed = controller.consumePendingAnswerIfStillCurrent()
        assertEquals(pending, consumed)
        assertNull(controller.consumePendingAnswerIfStillCurrent())

        controller.finishAnsweredOrEndedRing("ring-telecom")
        assertEquals(listOf("ring-telecom"), platform.stoppedRings)
        assertTrue(platform.missedCalls.isEmpty())
    }

    @Test
    fun `startRinging failure releases reserved slot so wake retry succeeds`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        var failStartOnce = true
        val platform = object : FakePlatformPort() {
            override suspend fun startRinging(record: ActiveRingRecord, localHandle: String): Boolean {
                if (failStartOnce) {
                    failStartOnce = false
                    return false
                }
                return super.startRinging(record, localHandle)
            }
        }
        val identity = SessionIdentity("https://chat.krotri.app", "tok-1")
        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.LiveRing("ring-retry-start", "room-1", "u1", "Alice", false, clock.get() + 45_000L, false)

            override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        assertTrue(platform.startedRings.isEmpty(), "first startRinging failed")
        assertNull(store.getSlot("ring-retry-start"), "reserved slot must be released so retry can re-reserve")

        clock.addAndGet(1_500L)
        advanceTimeBy(1_500L)
        assertEquals(1, platform.startedRings.size, "retry must succeed and ring")
        assertEquals(RingSlotState.RINGING, store.getSlot("ring-retry-start")?.state)
    }

    @Test
    fun `transient auth classification failure retries both wakes and durable declines`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.selfhosted.test", "tok-1")
        var authUnavailable = true
        var declineDelivered = 0
        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.LiveRing("ring-transient-auth", "room-1", "u1", "Alice", false, clock.get() + 45_000L, false)

            override suspend fun decline(ringId: String): RingDeclineResult {
                declineDelivered++
                return RingDeclineResult.Done(ringId, "declined")
            }
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = {
                if (authUnavailable) {
                    RingAuthContext.TransientUnavailable
                } else {
                    RingAuthContext.Authorized(identity, 1L, null, false, port)
                }
            },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        // Wake during transient UNKNOWN classification must retry instead of dropping.
        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        assertTrue(platform.startedRings.isEmpty())

        authUnavailable = false
        clock.addAndGet(1_500L)
        advanceTimeBy(1_500L)
        assertEquals(1, platform.startedRings.size, "wake must succeed once classification recovers")

        // Decline during transient UNKNOWN classification must keep pending_decline row and retry.
        authUnavailable = true
        val handle = platform.startedRings.single().second
        assertTrue(controller.onDeclineByHandle(handle))
        advanceTimeBy(100L)
        assertEquals(0, declineDelivered)
        assertTrue(store.hasPendingDeclines(), "pending decline must survive transient classification failure")

        authUnavailable = false
        clock.addAndGet(1_500L)
        advanceTimeBy(1_500L)
        assertEquals(1, declineDelivered, "pending decline must deliver once classification recovers")
        assertFalse(store.hasPendingDeclines())
    }

    @Test
    fun `handleForRingId and roomIdForRingOrAnswer track active and in-flight answered rings and clear on settlement`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-telecom-1")
        var currentSnap: Pair<SessionIdentity, Long>? = identity to 1L

        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.LiveRing("ring-telecom", "room-telecom", "u1", "Alice", false, clock.get() + 45_000L, false)

            override suspend fun decline(ringId: String): RingDeclineResult =
                RingDeclineResult.Done(ringId, "declined")
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { currentSnap },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        val handle = platform.startedRings.single().second

        // Before unlock/answer, Telecom can look up the handle to launch RingActivity, and no PendingAnswer exists yet.
        assertEquals(handle, controller.handleForRingId("ring-telecom"))
        assertNull(controller.pendingAnswerSnapshot())
        assertEquals("room-telecom", controller.roomIdForRingOrAnswer("ring-telecom"))

        // After unlock succeeds, handle answer queues PendingAnswer; consuming it keeps roomId resolvable until settled.
        assertNotNull(controller.onAnswerByHandle(handle))
        assertNotNull(controller.consumePendingAnswerIfStillCurrent())
        assertNull(controller.pendingAnswerSnapshot())
        assertEquals("room-telecom", controller.roomIdForRingOrAnswer("ring-telecom"))

        // Settling an answered ring with keepTelecomActive keeps roomId resolvable and marks Telecom active.
        controller.finishAnsweredOrEndedRing("ring-telecom", keepTelecomActive = true)
        assertNull(controller.handleForRingId("ring-telecom"))
        assertEquals("room-telecom", controller.roomIdForRingOrAnswer("ring-telecom"))
        assertEquals(listOf("ring-telecom"), platform.markedTelecomActive)
        assertTrue(platform.disconnectedTelecom.isEmpty())

        // Ending the media session clears answered lookup state and disconnects Telecom.
        controller.onAnsweredCallEnded("ring-telecom")
        assertNull(controller.roomIdForRingOrAnswer("ring-telecom"))
        assertFalse(controller.isRingAnswerStillCurrent("ring-telecom"))
        assertEquals(listOf("ring-telecom"), platform.disconnectedTelecom)
    }

    @Test
    fun `telecom hangup while awaiting mic permission invalidates ring currency and emits endedRingEvents`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-perm-cancel")

        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.LiveRing("ring-perm-1", "room-perm-1", "u1", "Alice", false, clock.get() + 45_000L, false)

            override suspend fun decline(ringId: String): RingDeclineResult =
                RingDeclineResult.Done(ringId, "declined")
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        val endedEvents = mutableListOf<String>()
        val collectJob = backgroundScope.launch(dispatcher) {
            controller.endedRingEvents.collect { endedEvents += it }
        }
        try {
            controller.onWakeReceived(validWake1)
            advanceTimeBy(100L)
            val handle = platform.startedRings.single().second

            // User answers, MainActivity consumes PendingAnswer and opens mic permission prompt.
            assertNotNull(controller.onAnswerByHandle(handle))
            assertNotNull(controller.consumePendingAnswerIfStillCurrent())
            assertTrue(controller.isRingAnswerStillCurrent("ring-perm-1"))

            // Headset hangs up through Telecom while the mic permission dialog is open.
            controller.onDeclineByRingId("ring-perm-1")
            controller.onAnsweredCallEnded("ring-perm-1")
            advanceTimeBy(100L)

            assertFalse(
                controller.isRingAnswerStillCurrent("ring-perm-1"),
                "ring must no longer be current after Telecom hang-up",
            )
            assertTrue(
                "ring-perm-1" in endedEvents,
                "endedRingEvents must notify MainActivity to clear pendingCallLaunch",
            )
        } finally {
            collectJob.cancel()
        }
    }

    @Test
    fun `slow in-flight decline past lease duration does not busy-loop retry timer`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-slow-decline")
        val declineStarted = kotlinx.coroutines.CompletableDeferred<Unit>()
        val releaseDecline = kotlinx.coroutines.CompletableDeferred<Unit>()
        var declineCalls = 0

        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult =
                RingClaimResult.LiveRing("ring-slow", "room-slow", "u1", "Alice", false, clock.get() + 60_000L, false)

            override suspend fun decline(ringId: String): RingDeclineResult {
                declineCalls++
                declineStarted.complete(Unit)
                releaseDecline.await()
                return RingDeclineResult.Done(ringId, "declined")
            }
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        val handle = platform.startedRings.single().second
        assertTrue(controller.onDeclineByHandle(handle))
        advanceTimeBy(100L)
        assertTrue(declineStarted.isCompleted)

        // Advance well past LEASE_MS (15s) while decline HTTP is still in flight.
        // Without skipping active-holder leases, advanceTimeBy would busy-loop every 1ms.
        clock.addAndGet(20_000L)
        advanceTimeBy(20_000L)
        assertEquals(1, declineCalls)

        // Dead-owner lease still surfaces a deadline for recovery.
        val deadRow = store.snapshotDeclines().single()
        assertNotNull(store.earliestPendingDeadlineMs("other-owner", emptySet(), clock.get()))
        assertNotNull(deadRow.leaseUntilMs)

        releaseDecline.complete(Unit)
        advanceUntilIdle()
        assertFalse(store.hasPendingDeclines())
    }

    @Test
    fun `end wake during suspended startRinging compensates registration and leaves no notification`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-race-reg")
        val registrationStarted = kotlinx.coroutines.CompletableDeferred<Unit>()
        val releaseRegistration = kotlinx.coroutines.CompletableDeferred<Unit>()
        val events = mutableListOf<String>()

        val platform = object : FakePlatformPort() {
            override suspend fun startRinging(record: ActiveRingRecord, localHandle: String): Boolean {
                events += "startRinging:begin:${record.ringId}"
                registrationStarted.complete(Unit)
                releaseRegistration.await()
                events += "startRinging:end:${record.ringId}"
                return super.startRinging(record, localHandle)
            }

            override fun stopRinging(ringId: String, notificationId: Int, keepTelecomActive: Boolean) {
                events += "stopRinging:$ringId"
                super.stopRinging(ringId, notificationId, keepTelecomActive)
            }
        }

        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult = when (wakeId) {
                validWake1 -> RingClaimResult.LiveRing("ring-susp-1", "room-susp", "u1", "Alice", false, clock.get() + 45_000L, false)
                else -> RingClaimResult.FinalState("ring_end", "ring-susp-1", "cancelled")
            }

            override suspend fun decline(ringId: String): RingDeclineResult =
                RingDeclineResult.Done(ringId, "declined")
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        // Start ringing (suspends inside startRinging before posting notification / returning).
        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        assertTrue(registrationStarted.isCompleted)

        // End wake arrives while startRinging is suspended.
        controller.onWakeReceived(validWake2)
        advanceTimeBy(100L)

        // Now release suspended startRinging; controller must re-check state and call stopRinging again.
        releaseRegistration.complete(Unit)
        advanceUntilIdle()

        val endIdx = events.indexOf("startRinging:end:ring-susp-1")
        assertTrue(endIdx >= 0)
        assertTrue(
            events.drop(endIdx + 1).contains("stopRinging:ring-susp-1"),
            "stopRinging must compensate after delayed startRinging completes; events=$events",
        )
        assertFalse(controller.hasActiveRings())
        assertEquals(RingSlotState.ENDED, store.getSlot("ring-susp-1")?.state)
    }

    @Test
    fun `final-state wake after answered media join preserves Telecom lookup until media ends`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val platform = FakePlatformPort()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-final-answered")

        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String): RingClaimResult = when (wakeId) {
                validWake1 -> RingClaimResult.LiveRing("ring-ans-1", "room-ans-1", "u1", "Alice", false, clock.get() + 45_000L, false)
                else -> RingClaimResult.FinalState("ring_end", "ring-ans-1", "answered")
            }

            override suspend fun decline(ringId: String): RingDeclineResult =
                RingDeclineResult.Done(ringId, "declined")
        }

        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = platform,
            resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, true, port) },
            currentSessionAndEpoch = { identity to 1L },
            scope = CoroutineScope(dispatcher),
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        val handle = platform.startedRings.single().second

        // Answer and join media: ringing stops with keepTelecomActive = true.
        assertNotNull(controller.onAnswerByHandle(handle))
        assertNotNull(controller.consumePendingAnswerIfStillCurrent())
        controller.finishAnsweredOrEndedRing("ring-ans-1", keepTelecomActive = true)
        assertEquals("room-ans-1", controller.roomIdForRingOrAnswer("ring-ans-1"))
        val stopsBeforeFinalWake = platform.stoppedRings.size

        // Server delivers ring_end(answered) wake while media call is active.
        controller.onWakeReceived(validWake2)
        advanceUntilIdle()

        // Telecom and room lookup must remain intact so a subsequent headset hang-up ends the media call.
        assertEquals("room-ans-1", controller.roomIdForRingOrAnswer("ring-ans-1"))
        assertTrue(platform.disconnectedTelecom.isEmpty())
        assertEquals(stopsBeforeFinalWake, platform.stoppedRings.size)
        assertTrue(platform.missedCalls.isEmpty())

        // Headset hang-up resolves the room and ends Telecom cleanly.
        controller.onAnsweredCallEnded("ring-ans-1")
        assertNull(controller.roomIdForRingOrAnswer("ring-ans-1"))
        assertEquals(listOf("ring-ans-1"), platform.disconnectedTelecom)
    }

    @Test
    fun `RingNotificationCoordinator keeps first ring foreground and posts second overlapping ring normally`() {
        val visibleNotifications = mutableMapOf<Int, String>()
        var fgNotifId: Int? = null
        var fgStarts = 0
        var fgStops = 0
        var lastGen = 0L
        lateinit var coordinator: RingNotificationCoordinator
        coordinator = RingNotificationCoordinator(
            startForeground = { record, handle, gen, _, _ ->
                fgStarts++
                lastGen = gen
                // Mirror Android's single-slot Service.startForeground semantics: switching to a
                // different notification ID cancels the previous foreground notification.
                fgNotifId?.takeIf { it != record.notificationId }?.let { visibleNotifications.remove(it) }
                fgNotifId = record.notificationId
                visibleNotifications[record.notificationId] = handle
                true
            },
            postNotification = { record, handle, _ ->
                visibleNotifications[record.notificationId] = handle
                true
            },
            cancelNotification = { _, notifId ->
                if (fgNotifId != notifId) {
                    visibleNotifications.remove(notifId)
                }
            },
            stopForeground = {
                fgStops++
                fgNotifId?.let { visibleNotifications.remove(it) }
                fgNotifId = null
            },
        )
        val id = SessionIdentity("https://chat.krotri.app", "tok-fg")
        val ring1 = ActiveRingRecord("ring-1", "room-1", "u1", "Alice", false, false, 60_000L, 1001, 100, id, 1L)
        val ring2 = ActiveRingRecord("ring-2", "room-2", "u2", "Bob", true, false, 60_000L, 1002, 200, id, 1L)

        assertTrue(coordinator.onRingStarted(ring1, "h1"))
        assertNotNull(coordinator.resolveForegroundDelivery(lastGen, "h1"))
        coordinator.markForegroundStartHandled(lastGen)
        assertEquals(1, fgStarts)
        assertEquals(1001, fgNotifId)
        assertEquals(mapOf(1001 to "h1"), visibleNotifications)

        // Second overlapping ring must NOT call startForeground again (which would cancel ring1).
        assertTrue(coordinator.onRingStarted(ring2, "h2"))
        assertEquals(1, fgStarts)
        assertEquals(1001, fgNotifId)
        assertEquals(mapOf(1001 to "h1", 1002 to "h2"), visibleNotifications)

        // Ending the non-foreground ring cancels only ring2 and leaves ring1 + FGS alive.
        coordinator.onRingStopped("ring-2", 1002)
        assertEquals(0, fgStops)
        assertEquals(1001, fgNotifId)
        assertEquals(mapOf(1001 to "h1"), visibleNotifications)

        // Ending the last ring stops FGS and clears everything.
        coordinator.onRingStopped("ring-1", 1001)
        assertEquals(1, fgStops)
        assertNull(fgNotifId)
        assertTrue(visibleNotifications.isEmpty())
    }

    @Test
    fun `RingNotificationCoordinator promotes surviving ring with refreshed handle when foreground ring ends first`() {
        val visibleNotifications = mutableMapOf<Int, String>()
        var fgNotifId: Int? = null
        val fgCalls = mutableListOf<Triple<Int, String, Pair<Boolean, Boolean>>>()
        var fgStops = 0
        var lastGen = 0L
        lateinit var coordinator: RingNotificationCoordinator
        coordinator = RingNotificationCoordinator(
            startForeground = { record, handle, gen, onlyAlertOnce, allowFullScreen ->
                lastGen = gen
                fgCalls += Triple(record.notificationId, handle, onlyAlertOnce to allowFullScreen)
                fgNotifId?.takeIf { it != record.notificationId }?.let { visibleNotifications.remove(it) }
                fgNotifId = record.notificationId
                visibleNotifications[record.notificationId] = handle
                true
            },
            postNotification = { record, handle, _ ->
                visibleNotifications[record.notificationId] = handle
                true
            },
            cancelNotification = { _, notifId ->
                if (fgNotifId != notifId) {
                    visibleNotifications.remove(notifId)
                }
            },
            stopForeground = {
                fgStops++
                fgNotifId?.let { visibleNotifications.remove(it) }
                fgNotifId = null
            },
        )
        val id = SessionIdentity("https://chat.krotri.app", "tok-fg-promote")
        val ring1 = ActiveRingRecord("ring-1", "room-1", "u1", "Alice", false, false, 60_000L, 2001, 100, id, 1L)
        val ring2 = ActiveRingRecord("ring-2", "room-2", "u2", "Bob", false, false, 60_000L, 2002, 200, id, 1L)

        assertTrue(coordinator.onRingStarted(ring1, "h1"))
        assertNotNull(coordinator.resolveForegroundDelivery(lastGen, "h1"))
        coordinator.markForegroundStartHandled(lastGen)
        assertTrue(coordinator.onRingStarted(ring2, "h2"))
        coordinator.onRingRefreshed(ring2, "h2-rotated")
        assertEquals(mapOf(2001 to "h1", 2002 to "h2-rotated"), visibleNotifications)

        // Ending foreground ring1 promotes ring2 silently with its latest rotated handle.
        coordinator.onRingStopped("ring-1", 2001)
        assertNotNull(coordinator.resolveForegroundDelivery(lastGen, "h2-rotated"))
        coordinator.markForegroundStartHandled(lastGen)
        assertEquals(0, fgStops)
        assertEquals(2002, fgNotifId)
        assertEquals("ring-2", coordinator.foregroundRingIdOrNull())
        assertEquals(mapOf(2002 to "h2-rotated"), visibleNotifications)
        assertEquals(
            Triple(2002, "h2-rotated", true to false),
            fgCalls.last(),
            "foreground promotion must use latest handle, onlyAlertOnce=true, allowFullScreen=false",
        )

        // Ending surviving ring2 stops FGS cleanly.
        coordinator.onRingStopped("ring-2", 2002)
        assertEquals(1, fgStops)
        assertNull(fgNotifId)
        assertNull(coordinator.foregroundRingIdOrNull())
        assertTrue(visibleNotifications.isEmpty())
    }

    @Test
    fun `RingNotificationCoordinator falls back to normal notification when startForeground fails`() {
        val visibleNotifications = mutableMapOf<Int, String>()
        var allowFg = false
        var fgStops = 0
        var lastGen = 0L
        lateinit var coordinator: RingNotificationCoordinator
        coordinator = RingNotificationCoordinator(
            startForeground = { record, handle, gen, _, _ ->
                if (!allowFg) return@RingNotificationCoordinator false
                lastGen = gen
                visibleNotifications[record.notificationId] = handle
                true
            },
            postNotification = { record, handle, _ ->
                visibleNotifications[record.notificationId] = handle
                true
            },
            cancelNotification = { _, notifId -> visibleNotifications.remove(notifId) },
            stopForeground = { fgStops++ },
        )
        val id = SessionIdentity("https://chat.krotri.app", "tok-fg-fallback")
        val ring1 = ActiveRingRecord("ring-1", "room-1", "u1", "Alice", false, false, 60_000L, 3001, 100, id, 1L)
        val ring2 = ActiveRingRecord("ring-2", "room-2", "u2", "Bob", false, false, 60_000L, 3002, 200, id, 1L)

        assertTrue(coordinator.onRingStarted(ring1, "h1"))
        assertNull(coordinator.foregroundRingIdOrNull())
        assertFalse(coordinator.hasPendingStartDelivery(), "synchronous startForeground failure must not count as pending")
        assertEquals(mapOf(3001 to "h1"), visibleNotifications)

        allowFg = true
        assertTrue(coordinator.onRingStarted(ring2, "h2"))
        assertNotNull(coordinator.resolveForegroundDelivery(lastGen, "h2"))
        coordinator.markForegroundStartHandled(lastGen)
        assertEquals("ring-2", coordinator.foregroundRingIdOrNull())
        assertEquals(mapOf(3001 to "h1", 3002 to "h2"), visibleNotifications)

        coordinator.onRingStopped("ring-1", 3001)
        assertEquals(0, fgStops)
        assertEquals(mapOf(3002 to "h2"), visibleNotifications)

        coordinator.onRingStopped("ring-2", 3002)
        assertEquals(1, fgStops)
        assertTrue(visibleNotifications.isEmpty())
    }

    @Test
    fun `RingNotificationCoordinator serializes ring teardown against concurrent refresh with barriers`() {
        // Case A: refresh holds coordinator lock at a barrier while teardown arrives on another thread.
        run {
            val visibleNotifications = java.util.Collections.synchronizedMap(mutableMapOf<Int, String>())
            val fgNotifId = java.util.concurrent.atomic.AtomicReference<Int?>(null)
            val serviceRunning = java.util.concurrent.atomic.AtomicBoolean(false)
            val inRefreshPost = java.util.concurrent.CountDownLatch(1)
            val releaseRefreshPost = java.util.concurrent.CountDownLatch(1)
            var lastGen = 0L
            lateinit var coordinator: RingNotificationCoordinator
            coordinator = RingNotificationCoordinator(
                startForeground = { record, handle, gen, _, _ ->
                    lastGen = gen
                    fgNotifId.get()?.takeIf { it != record.notificationId }?.let { visibleNotifications.remove(it) }
                    fgNotifId.set(record.notificationId)
                    serviceRunning.set(true)
                    visibleNotifications[record.notificationId] = handle
                    true
                },
                postNotification = { record, handle, onlyAlertOnce ->
                    if (onlyAlertOnce) {
                        inRefreshPost.countDown()
                        assertTrue(releaseRefreshPost.await(5, java.util.concurrent.TimeUnit.SECONDS))
                    }
                    visibleNotifications[record.notificationId] = handle
                    true
                },
                cancelNotification = { _, notifId ->
                    if (fgNotifId.get() != notifId) visibleNotifications.remove(notifId)
                },
                stopForeground = {
                    fgNotifId.getAndSet(null)?.let { visibleNotifications.remove(it) }
                    serviceRunning.set(false)
                },
            )
            val id = SessionIdentity("https://chat.krotri.app", "tok-race-ref-a")
            val ring1 = ActiveRingRecord("ring-1", "room-1", "u1", "Alice", false, false, 60_000L, 4001, 100, id, 1L)
            assertTrue(coordinator.onRingStarted(ring1, "h1"))
            assertNotNull(coordinator.resolveForegroundDelivery(lastGen, "h1"))
            coordinator.markForegroundStartHandled(lastGen)

            val refreshThread = Thread { coordinator.onRingRefreshed(ring1, "h1-rotated") }
            val stopStarted = java.util.concurrent.CountDownLatch(1)
            val stopThread = Thread {
                stopStarted.countDown()
                coordinator.onRingStopped("ring-1", 4001)
            }
            refreshThread.start()
            assertTrue(inRefreshPost.await(5, java.util.concurrent.TimeUnit.SECONDS))
            stopThread.start()
            assertTrue(stopStarted.await(5, java.util.concurrent.TimeUnit.SECONDS))
            awaitBlocked(stopThread)
            releaseRefreshPost.countDown()
            refreshThread.join(5_000L)
            stopThread.join(5_000L)
            assertFalse(refreshThread.isAlive)
            assertFalse(stopThread.isAlive)
            assertFalse(serviceRunning.get())
            assertNull(fgNotifId.get())
            assertTrue(visibleNotifications.isEmpty())
        }

        // Case B: teardown holds coordinator lock at a barrier while refresh arrives on another thread;
        // once teardown finishes, refresh sees the ring is no longer tracked and must not post.
        run {
            val visibleNotifications = java.util.Collections.synchronizedMap(mutableMapOf<Int, String>())
            val fgNotifId = java.util.concurrent.atomic.AtomicReference<Int?>(null)
            val serviceRunning = java.util.concurrent.atomic.AtomicBoolean(false)
            val inStop = java.util.concurrent.CountDownLatch(1)
            val releaseStop = java.util.concurrent.CountDownLatch(1)
            var lastGen = 0L
            lateinit var coordinator: RingNotificationCoordinator
            coordinator = RingNotificationCoordinator(
                startForeground = { record, handle, gen, _, _ ->
                    lastGen = gen
                    fgNotifId.get()?.takeIf { it != record.notificationId }?.let { visibleNotifications.remove(it) }
                    fgNotifId.set(record.notificationId)
                    serviceRunning.set(true)
                    visibleNotifications[record.notificationId] = handle
                    true
                },
                postNotification = { record, handle, _ ->
                    visibleNotifications[record.notificationId] = handle
                    true
                },
                cancelNotification = { _, notifId ->
                    if (fgNotifId.get() != notifId) visibleNotifications.remove(notifId)
                },
                stopForeground = {
                    inStop.countDown()
                    assertTrue(releaseStop.await(5, java.util.concurrent.TimeUnit.SECONDS))
                    fgNotifId.getAndSet(null)?.let { visibleNotifications.remove(it) }
                    serviceRunning.set(false)
                },
            )
            val id = SessionIdentity("https://chat.krotri.app", "tok-race-ref-b")
            val ring1 = ActiveRingRecord("ring-1", "room-1", "u1", "Alice", false, false, 60_000L, 4002, 100, id, 1L)
            assertTrue(coordinator.onRingStarted(ring1, "h1"))
            assertNotNull(coordinator.resolveForegroundDelivery(lastGen, "h1"))
            coordinator.markForegroundStartHandled(lastGen)

            val stopThread = Thread { coordinator.onRingStopped("ring-1", 4002) }
            val refreshStarted = java.util.concurrent.CountDownLatch(1)
            val refreshThread = Thread {
                refreshStarted.countDown()
                coordinator.onRingRefreshed(ring1, "h1-stale")
            }
            stopThread.start()
            assertTrue(inStop.await(5, java.util.concurrent.TimeUnit.SECONDS))
            refreshThread.start()
            assertTrue(refreshStarted.await(5, java.util.concurrent.TimeUnit.SECONDS))
            awaitBlocked(refreshThread)
            releaseStop.countDown()
            stopThread.join(5_000L)
            refreshThread.join(5_000L)
            assertFalse(stopThread.isAlive)
            assertFalse(refreshThread.isAlive)
            assertFalse(serviceRunning.get())
            assertNull(fgNotifId.get())
            assertTrue(visibleNotifications.isEmpty())
        }
    }

    @Test
    fun `RingNotificationCoordinator serializes last-ring teardown against concurrent foreground promotion`() {
        val visibleNotifications = java.util.Collections.synchronizedMap(mutableMapOf<Int, String>())
        val fgNotifId = java.util.concurrent.atomic.AtomicReference<Int?>(null)
        val serviceRunning = java.util.concurrent.atomic.AtomicBoolean(false)
        val inPromotion = java.util.concurrent.CountDownLatch(1)
        val releasePromotion = java.util.concurrent.CountDownLatch(1)
        lateinit var coordinator: RingNotificationCoordinator
        coordinator = RingNotificationCoordinator(
            startForeground = { record, handle, gen, onlyAlertOnce, _ ->
                if (onlyAlertOnce) {
                    inPromotion.countDown()
                    assertTrue(releasePromotion.await(5, java.util.concurrent.TimeUnit.SECONDS))
                }
                fgNotifId.get()?.takeIf { it != record.notificationId }?.let { visibleNotifications.remove(it) }
                fgNotifId.set(record.notificationId)
                serviceRunning.set(true)
                visibleNotifications[record.notificationId] = handle
                // Synchronous delivery model: mark generation delivered once start completes.
                coordinator.resolveForegroundDelivery(gen, handle)
                coordinator.markForegroundStartHandled(gen)
                true
            },
            postNotification = { record, handle, _ ->
                visibleNotifications[record.notificationId] = handle
                true
            },
            cancelNotification = { _, notifId ->
                if (fgNotifId.get() != notifId) visibleNotifications.remove(notifId)
            },
            stopForeground = {
                fgNotifId.getAndSet(null)?.let { visibleNotifications.remove(it) }
                serviceRunning.set(false)
            },
        )
        val id = SessionIdentity("https://chat.krotri.app", "tok-race-promo")
        val ring1 = ActiveRingRecord("ring-1", "room-1", "u1", "Alice", false, false, 60_000L, 5001, 100, id, 1L)
        val ring2 = ActiveRingRecord("ring-2", "room-2", "u2", "Bob", false, false, 60_000L, 5002, 200, id, 1L)
        assertTrue(coordinator.onRingStarted(ring1, "h1"))
        assertTrue(coordinator.onRingStarted(ring2, "h2"))

        val stopRing1Thread = Thread { coordinator.onRingStopped("ring-1", 5001) }
        val stopRing2Started = java.util.concurrent.CountDownLatch(1)
        val stopRing2Thread = Thread {
            stopRing2Started.countDown()
            coordinator.onRingStopped("ring-2", 5002)
        }
        stopRing1Thread.start()
        assertTrue(inPromotion.await(5, java.util.concurrent.TimeUnit.SECONDS))
        stopRing2Thread.start()
        assertTrue(stopRing2Started.await(5, java.util.concurrent.TimeUnit.SECONDS))
        awaitBlocked(stopRing2Thread)
        releasePromotion.countDown()
        stopRing1Thread.join(5_000L)
        stopRing2Thread.join(5_000L)
        assertFalse(stopRing1Thread.isAlive)
        assertFalse(stopRing2Thread.isAlive)
        assertFalse(serviceRunning.get())
        assertNull(fgNotifId.get())
        assertNull(coordinator.foregroundRingIdOrNull())
        assertTrue(visibleNotifications.isEmpty())
    }

    @Test
    fun `sign-out epoch bump during concurrent refresh or promotion leaves no service and no notifications`() = runTest {
        // Scenario 1: sign-out (onEpochBump) races an in-flight unlock-cancelled notification refresh.
        run {
            val dispatcher = StandardTestDispatcher(testScheduler)
            val clock = AtomicLong(10_000L)
            val store = InMemoryRingStore()
            val sealer = FakeWakeSealer()
            val identity = SessionIdentity("https://chat.krotri.app", "tok-signout-refresh")
            var currentSnap: Pair<SessionIdentity, Long>? = identity to 1L

            val visibleNotifications = java.util.Collections.synchronizedMap(mutableMapOf<Int, String>())
            val fgNotifId = java.util.concurrent.atomic.AtomicReference<Int?>(null)
            val serviceRunning = java.util.concurrent.atomic.AtomicBoolean(false)
            val inRefresh = java.util.concurrent.CountDownLatch(1)
            val releaseRefresh = java.util.concurrent.CountDownLatch(1)
            lateinit var coordinator: RingNotificationCoordinator
            coordinator = RingNotificationCoordinator(
                startForeground = { record, handle, gen, _, _ ->
                    fgNotifId.get()?.takeIf { it != record.notificationId }?.let { visibleNotifications.remove(it) }
                    fgNotifId.set(record.notificationId)
                    serviceRunning.set(true)
                    visibleNotifications[record.notificationId] = handle
                    coordinator.resolveForegroundDelivery(gen, handle)
                    coordinator.markForegroundStartHandled(gen)
                    true
                },
                postNotification = { record, handle, onlyAlertOnce ->
                    if (onlyAlertOnce) {
                        inRefresh.countDown()
                        assertTrue(releaseRefresh.await(5, java.util.concurrent.TimeUnit.SECONDS))
                    }
                    visibleNotifications[record.notificationId] = handle
                    true
                },
                cancelNotification = { _, notifId ->
                    if (fgNotifId.get() != notifId) visibleNotifications.remove(notifId)
                },
                stopForeground = {
                    fgNotifId.getAndSet(null)?.let { visibleNotifications.remove(it) }
                    serviceRunning.set(false)
                },
            )
            val port = object : RingWakePort {
                override suspend fun claim(wakeId: String) =
                    RingClaimResult.LiveRing("ring-so-1", "room-1", "u1", "Alice", false, clock.get() + 45_000L, false)
                override suspend fun decline(ringId: String) = RingDeclineResult.Done(ringId, "declined")
            }
            val controller = RingController(
                store = store,
                sealer = sealer,
                platform = object : FakePlatformPort() {
                    override suspend fun startRinging(record: ActiveRingRecord, localHandle: String) =
                        coordinator.onRingStarted(record, localHandle)
                    override fun refreshRingNotification(record: ActiveRingRecord, localHandle: String) =
                        coordinator.onRingRefreshed(record, localHandle)
                    override fun stopRinging(ringId: String, notificationId: Int, keepTelecomActive: Boolean) =
                        coordinator.onRingStopped(ringId, notificationId)
                },
                resolveAuth = {
                    currentSnap?.let { (id, ep) ->
                        RingAuthContext.Authorized(id, ep, null, false, port)
                    } ?: RingAuthContext.Refused
                },
                currentSessionAndEpoch = { currentSnap },
                scope = backgroundScope,
                workDispatcher = dispatcher,
                nowMs = { clock.get() },
            )
            controller.onWakeReceived(validWake1)
            advanceTimeBy(100L)
            assertNotNull(controller.handleForRingId("ring-so-1"))
            assertTrue(serviceRunning.get())

            val refreshThread = Thread { controller.onUnlockCancelled("ring-so-1") }
            val signOutStarted = java.util.concurrent.CountDownLatch(1)
            val signOutThread = Thread {
                signOutStarted.countDown()
                currentSnap = null
                controller.onEpochBump(identity, wipeAllStorage = true)
            }
            refreshThread.start()
            assertTrue(inRefresh.await(5, java.util.concurrent.TimeUnit.SECONDS))
            signOutThread.start()
            assertTrue(signOutStarted.await(5, java.util.concurrent.TimeUnit.SECONDS))
            awaitBlocked(signOutThread)
            releaseRefresh.countDown()
            refreshThread.join(5_000L)
            signOutThread.join(5_000L)
            assertFalse(refreshThread.isAlive)
            assertFalse(signOutThread.isAlive)
            assertFalse(serviceRunning.get())
            assertNull(fgNotifId.get())
            assertTrue(visibleNotifications.isEmpty())
        }

        // Scenario 2: sign-out (onEpochBump) races an in-flight foreground promotion of a second ring.
        run {
            val dispatcher = StandardTestDispatcher(testScheduler)
            val clock = AtomicLong(10_000L)
            val store = InMemoryRingStore()
            val sealer = FakeWakeSealer()
            val identity = SessionIdentity("https://chat.krotri.app", "tok-signout-promo")
            var currentSnap: Pair<SessionIdentity, Long>? = identity to 1L

            val visibleNotifications = java.util.Collections.synchronizedMap(mutableMapOf<Int, String>())
            val fgNotifId = java.util.concurrent.atomic.AtomicReference<Int?>(null)
            val serviceRunning = java.util.concurrent.atomic.AtomicBoolean(false)
            val inPromotion = java.util.concurrent.CountDownLatch(1)
            val releasePromotion = java.util.concurrent.CountDownLatch(1)
            lateinit var coordinator: RingNotificationCoordinator
            coordinator = RingNotificationCoordinator(
                startForeground = { record, handle, gen, onlyAlertOnce, _ ->
                    if (onlyAlertOnce) {
                        inPromotion.countDown()
                        assertTrue(releasePromotion.await(5, java.util.concurrent.TimeUnit.SECONDS))
                    }
                    fgNotifId.get()?.takeIf { it != record.notificationId }?.let { visibleNotifications.remove(it) }
                    fgNotifId.set(record.notificationId)
                    serviceRunning.set(true)
                    visibleNotifications[record.notificationId] = handle
                    coordinator.resolveForegroundDelivery(gen, handle)
                    coordinator.markForegroundStartHandled(gen)
                    true
                },
                postNotification = { record, handle, _ ->
                    visibleNotifications[record.notificationId] = handle
                    true
                },
                cancelNotification = { _, notifId ->
                    if (fgNotifId.get() != notifId) visibleNotifications.remove(notifId)
                },
                stopForeground = {
                    fgNotifId.getAndSet(null)?.let { visibleNotifications.remove(it) }
                    serviceRunning.set(false)
                },
            )
            val port = object : RingWakePort {
                override suspend fun claim(wakeId: String) = when (wakeId) {
                    validWake1 -> RingClaimResult.LiveRing("ring-so-a", "room-a", "u1", "Alice", false, clock.get() + 45_000L, false)
                    else -> RingClaimResult.LiveRing("ring-so-b", "room-b", "u2", "Bob", false, clock.get() + 45_000L, false)
                }
                override suspend fun decline(ringId: String) = RingDeclineResult.Done(ringId, "declined")
            }
            val controller = RingController(
                store = store,
                sealer = sealer,
                platform = object : FakePlatformPort() {
                    override suspend fun startRinging(record: ActiveRingRecord, localHandle: String) =
                        coordinator.onRingStarted(record, localHandle)
                    override fun refreshRingNotification(record: ActiveRingRecord, localHandle: String) =
                        coordinator.onRingRefreshed(record, localHandle)
                    override fun stopRinging(ringId: String, notificationId: Int, keepTelecomActive: Boolean) =
                        coordinator.onRingStopped(ringId, notificationId)
                },
                resolveAuth = {
                    currentSnap?.let { (id, ep) ->
                        RingAuthContext.Authorized(id, ep, null, false, port)
                    } ?: RingAuthContext.Refused
                },
                currentSessionAndEpoch = { currentSnap },
                scope = backgroundScope,
                workDispatcher = dispatcher,
                nowMs = { clock.get() },
            )
            controller.onWakeReceived(validWake1)
            controller.onWakeReceived(validWake2)
            advanceTimeBy(100L)
            assertEquals(2, visibleNotifications.size)
            assertTrue(serviceRunning.get())

            val declineAThread = Thread { controller.onDeclineByRingId("ring-so-a") }
            val signOutStarted = java.util.concurrent.CountDownLatch(1)
            val signOutThread = Thread {
                signOutStarted.countDown()
                currentSnap = null
                controller.onEpochBump(identity, wipeAllStorage = true)
            }
            declineAThread.start()
            assertTrue(inPromotion.await(5, java.util.concurrent.TimeUnit.SECONDS))
            signOutThread.start()
            assertTrue(signOutStarted.await(5, java.util.concurrent.TimeUnit.SECONDS))
            awaitBlocked(signOutThread)
            releasePromotion.countDown()
            declineAThread.join(5_000L)
            signOutThread.join(5_000L)
            assertFalse(declineAThread.isAlive)
            assertFalse(signOutThread.isAlive)
            assertFalse(serviceRunning.get())
            assertNull(fgNotifId.get())
            assertNull(coordinator.foregroundRingIdOrNull())
            assertTrue(visibleNotifications.isEmpty())
        }
    }

    private fun awaitBlocked(thread: Thread) {
        val deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(5)
        while (thread.state != Thread.State.BLOCKED && thread.isAlive && System.nanoTime() < deadline) {
            Thread.onSpinWait()
        }
        assertEquals(Thread.State.BLOCKED, thread.state, "expected worker thread to contend on coordinator lock")
    }

    @Test
    fun `late RingForegroundService start after ring end or process restart uses neutral placeholder and stops immediately`() {
        val queuedStarts = mutableListOf<Triple<Int, Long, String>>()
        val coordinator = RingNotificationCoordinator(
            startForeground = { record, handle, generation, _, _ ->
                queuedStarts += Triple(record.notificationId, generation, handle)
                true
            },
            postNotification = { _, _, _ -> true },
            cancelNotification = { _, _ -> },
            stopForeground = { },
        )
        val id = SessionIdentity("https://chat.krotri.app", "tok-late-start")
        val ring1 = ActiveRingRecord("ring-late-1", "room-1", "u1", "Secret Caller", false, false, 60_000L, 6001, 100, id, 1L)

        // Ring starts (queues startForegroundService) and ends BEFORE onStartCommand runs.
        assertTrue(coordinator.onRingStarted(ring1, "handle-late-1"))
        val (_, gen1, handle1) = queuedStarts.single()
        coordinator.onRingStopped("ring-late-1", 6001)

        val liveShown = mutableListOf<Int>()
        var neutralShown = 0
        var stopForegroundCount = 0
        val cancelledIds = mutableListOf<Int>()
        val stoppedStartIds = mutableListOf<Int>()
        val actions = object : RingForegroundServiceLogic.ServiceActions {
            override var currentForegroundNotificationId: Int = 0
            override fun startForegroundLive(notificationId: Int, delivery: RingNotificationCoordinator.ForegroundDelivery) {
                liveShown += notificationId
            }
            override fun startForegroundNeutralPlaceholder() { neutralShown++ }
            override fun stopForegroundRemove() { stopForegroundCount++ }
            override fun cancelNotification(notificationId: Int) { cancelledIds += notificationId }
            override fun stopSelfForStart(startId: Int) { stoppedStartIds += startId }
        }

        // Case 1: queued start delivered after ring ended.
        RingForegroundServiceLogic.handleStartCommand(
            coordinator = coordinator,
            generation = gen1,
            localHandle = handle1,
            hasIntentNotification = true,
            startId = 11,
            stalePlaceholderNotificationId = 4199,
            actions = actions,
        )
        assertTrue(liveShown.isEmpty(), "late delivery after end must never show caller notification")
        assertEquals(1, neutralShown)
        assertEquals(1, stopForegroundCount)
        assertEquals(listOf(4199), cancelledIds)
        assertEquals(listOf(11), stoppedStartIds)
        assertEquals(0, actions.currentForegroundNotificationId)

        // Case 2: queued start delivered after process restart (fresh empty coordinator + null handle).
        val freshCoordinator = RingNotificationCoordinator(
            startForeground = { _, _, _, _, _ -> true },
            postNotification = { _, _, _ -> true },
            cancelNotification = { _, _ -> },
            stopForeground = { },
        )
        RingForegroundServiceLogic.handleStartCommand(
            coordinator = freshCoordinator,
            generation = gen1,
            localHandle = handle1,
            hasIntentNotification = true,
            startId = 12,
            stalePlaceholderNotificationId = 4199,
            actions = actions,
        )
        RingForegroundServiceLogic.handleStartCommand(
            coordinator = freshCoordinator,
            generation = gen1,
            localHandle = null,
            hasIntentNotification = false,
            startId = 13,
            stalePlaceholderNotificationId = 4199,
            actions = actions,
        )
        assertTrue(liveShown.isEmpty(), "process-restart or null-handle delivery must never show caller notification")
        assertEquals(3, neutralShown)
        assertEquals(3, stopForegroundCount)
        assertEquals(listOf(11, 12, 13), stoppedStartIds)
        assertEquals(0, actions.currentForegroundNotificationId)
    }

    @Test
    fun `late RingForegroundService start after sign-out epoch bump uses neutral placeholder and leaves nothing active`() = runTest {
        val dispatcher = StandardTestDispatcher(testScheduler)
        val clock = AtomicLong(10_000L)
        val store = InMemoryRingStore()
        val sealer = FakeWakeSealer()
        val identity = SessionIdentity("https://chat.krotri.app", "tok-late-signout")
        var currentSnap: Pair<SessionIdentity, Long>? = identity to 1L

        val queuedStarts = mutableListOf<Triple<Int, Long, String>>()
        val visibleNotifications = mutableMapOf<Int, String>()
        val coordinator = RingNotificationCoordinator(
            startForeground = { record, handle, generation, _, _ ->
                queuedStarts += Triple(record.notificationId, generation, handle)
                true
            },
            postNotification = { record, handle, _ ->
                visibleNotifications[record.notificationId] = handle
                true
            },
            cancelNotification = { _, notifId -> visibleNotifications.remove(notifId) },
            stopForeground = { },
        )
        val port = object : RingWakePort {
            override suspend fun claim(wakeId: String) =
                RingClaimResult.LiveRing("ring-so-late", "room-1", "u1", "Secret Caller", false, clock.get() + 45_000L, false)
            override suspend fun decline(ringId: String) = RingDeclineResult.Done(ringId, "declined")
        }
        val controller = RingController(
            store = store,
            sealer = sealer,
            platform = object : FakePlatformPort() {
                override suspend fun startRinging(record: ActiveRingRecord, localHandle: String) =
                    coordinator.onRingStarted(record, localHandle)
                override fun refreshRingNotification(record: ActiveRingRecord, localHandle: String) =
                    coordinator.onRingRefreshed(record, localHandle)
                override fun stopRinging(ringId: String, notificationId: Int, keepTelecomActive: Boolean) =
                    coordinator.onRingStopped(ringId, notificationId)
            },
            resolveAuth = {
                currentSnap?.let { (id, ep) ->
                    RingAuthContext.Authorized(id, ep, null, false, port)
                } ?: RingAuthContext.Refused
            },
            currentSessionAndEpoch = { currentSnap },
            scope = backgroundScope,
            workDispatcher = dispatcher,
            nowMs = { clock.get() },
        )

        controller.onWakeReceived(validWake1)
        advanceTimeBy(100L)
        val (_, gen, handle) = queuedStarts.single()

        // Sign out before Android delivers onStartCommand.
        currentSnap = null
        controller.onEpochBump(identity, wipeAllStorage = true)

        val liveShown = mutableListOf<Int>()
        var neutralShown = 0
        var stopFg = 0
        val stoppedIds = mutableListOf<Int>()
        val actions = object : RingForegroundServiceLogic.ServiceActions {
            override var currentForegroundNotificationId: Int = 0
            override fun startForegroundLive(notificationId: Int, delivery: RingNotificationCoordinator.ForegroundDelivery) {
                liveShown += notificationId
            }
            override fun startForegroundNeutralPlaceholder() { neutralShown++ }
            override fun stopForegroundRemove() { stopFg++ }
            override fun cancelNotification(notificationId: Int) { visibleNotifications.remove(notificationId) }
            override fun stopSelfForStart(startId: Int) { stoppedIds += startId }
        }

        RingForegroundServiceLogic.handleStartCommand(
            coordinator = coordinator,
            generation = gen,
            localHandle = handle,
            hasIntentNotification = true,
            startId = 21,
            stalePlaceholderNotificationId = 4199,
            actions = actions,
        )
        assertTrue(liveShown.isEmpty(), "late delivery after sign-out must never show caller notification")
        assertEquals(1, neutralShown)
        assertEquals(1, stopFg)
        assertEquals(listOf(21), stoppedIds)
        assertTrue(visibleNotifications.isEmpty())
    }

    @Test
    fun `startForeground throwing in onStartCommand clears foreground ownership and falls back to normal notification`() {
        val visibleNotifications = mutableMapOf<Int, String>()
        val queuedStarts = mutableListOf<Triple<Int, Long, String>>()
        val coordinator = RingNotificationCoordinator(
            startForeground = { record, handle, generation, _, _ ->
                queuedStarts += Triple(record.notificationId, generation, handle)
                true
            },
            postNotification = { record, handle, _ ->
                visibleNotifications[record.notificationId] = handle
                true
            },
            cancelNotification = { _, notifId -> visibleNotifications.remove(notifId) },
            stopForeground = { },
        )
        val id = SessionIdentity("https://chat.krotri.app", "tok-fg-throw")
        val ring1 = ActiveRingRecord("ring-throw-1", "room-1", "u1", "Alice", false, false, 60_000L, 6101, 100, id, 1L)

        assertTrue(coordinator.onRingStarted(ring1, "h-throw-1"))
        assertEquals("ring-throw-1", coordinator.foregroundRingIdOrNull())
        val (_, gen1, handle1) = queuedStarts.single()

        var stopFgCount = 0
        val stoppedStartIds = mutableListOf<Int>()
        val actions = object : RingForegroundServiceLogic.ServiceActions {
            override var currentForegroundNotificationId: Int = 0
            override fun startForegroundLive(notificationId: Int, delivery: RingNotificationCoordinator.ForegroundDelivery) {
                throw SecurityException("simulated ForegroundServiceStartNotAllowedException")
            }
            override fun startForegroundNeutralPlaceholder() = Unit
            override fun stopForegroundRemove() { stopFgCount++ }
            override fun cancelNotification(notificationId: Int) { visibleNotifications.remove(notificationId) }
            override fun stopSelfForStart(startId: Int) { stoppedStartIds += startId }
        }

        RingForegroundServiceLogic.handleStartCommand(
            coordinator = coordinator,
            generation = gen1,
            localHandle = handle1,
            hasIntentNotification = true,
            startId = 31,
            stalePlaceholderNotificationId = 4199,
            actions = actions,
        )

        assertEquals(1, stopFgCount)
        assertEquals(listOf(31), stoppedStartIds)
        assertEquals(0, actions.currentForegroundNotificationId)
        assertNull(coordinator.foregroundRingIdOrNull(), "coordinator must drop foreground ownership after startForeground throws")
        assertEquals(
            mapOf(6101 to "h-throw-1"),
            visibleNotifications,
            "live ring must fall back to a normal notification when startForeground throws",
        )

        // Ending the ring afterward clears the fallback notification cleanly.
        coordinator.onRingStopped("ring-throw-1", 6101)
        assertTrue(visibleNotifications.isEmpty())
    }

    @Test
    fun `CallPermissionSlot refuses second ring while prompt is open, survives recreation, and declines only the bound ring`() {
        val activeRings = mutableSetOf("ring-a", "ring-b")
        val slot = CallPermissionSlot()

        // Ring A claims the open permission prompt.
        assertTrue(slot.tryAcquire(PendingCallPermission(roomId = "room-a", video = false, ringId = "ring-a")))
        // Ring B tries to answer while Ring A's prompt is still open -> refused; Ring A stays bound.
        assertFalse(slot.tryAcquire(PendingCallPermission(roomId = "room-b", video = true, ringId = "ring-b")))
        assertEquals("ring-a", slot.current?.ringId)

        // Simulate activity re-creation (save + restore Bundle values).
        val saved = slot.current
        val recreatedSlot = CallPermissionSlot()
        recreatedSlot.restore(saved, isRingCurrent = { it in activeRings })
        assertEquals("ring-a", recreatedSlot.current?.ringId)

        // Competing Ring B answer after re-creation is still refused while Ring A's prompt is open.
        assertFalse(recreatedSlot.tryAcquire(PendingCallPermission(roomId = "room-b", video = false, ringId = "ring-b")))

        // User denies microphone permission -> only Ring A is consumed and declined; Ring B stays active.
        val deniedLaunch = recreatedSlot.consumeForResult(isRingCurrent = { it in activeRings })
        assertEquals("ring-a", deniedLaunch?.ringId)
        assertNull(recreatedSlot.current)
        activeRings.remove(deniedLaunch!!.ringId)
        assertTrue("ring-b" in activeRings, "denying Ring A's prompt must never affect Ring B")

        // After Ring A's prompt settles, Ring B can now claim the slot cleanly.
        assertTrue(recreatedSlot.tryAcquire(PendingCallPermission(roomId = "room-b", video = false, ringId = "ring-b")))
        assertEquals("ring-b", recreatedSlot.current?.ringId)
    }

    @Test
    fun `CallPermissionSlot keeps slot occupied when Ring A ends while dialog is open so A denial leaves B untouched`() {
        val activeRings = mutableSetOf("ring-a", "ring-b")
        val slot = CallPermissionSlot()

        assertTrue(slot.tryAcquire(PendingCallPermission(roomId = "room-a", video = false, ringId = "ring-a")))
        // Ring A ends while its permission dialog is still on screen.
        activeRings.remove("ring-a")
        slot.markRingEnded("ring-a")

        // Slot stays occupied (marked cancelled) so Ring B cannot claim it before A's callback.
        assertTrue(slot.hasActivePrompt())
        assertTrue(slot.current?.cancelled == true)
        assertFalse(slot.tryAcquire(PendingCallPermission(roomId = "room-b", video = false, ringId = "ring-b")))

        // A's denial arrives -> consumeForResult frees the slot and returns null (B untouched).
        assertNull(slot.consumeForResult(isRingCurrent = { it in activeRings }))
        assertFalse(slot.hasActivePrompt())
        assertTrue("ring-b" in activeRings)

        // Now Ring B can acquire the slot and be answered cleanly.
        assertTrue(slot.tryAcquire(PendingCallPermission(roomId = "room-b", video = false, ringId = "ring-b")))
        assertEquals("ring-b", slot.current?.ringId)
    }

    @Test
    fun `CallPermissionSlot keeps slot occupied when Ring A ends while dialog is open so A approval does not start B`() {
        val activeRings = mutableSetOf("ring-a", "ring-b")
        val slot = CallPermissionSlot()

        assertTrue(slot.tryAcquire(PendingCallPermission(roomId = "room-a", video = false, ringId = "ring-a")))
        activeRings.remove("ring-a")
        slot.markRingEnded("ring-a")

        assertFalse(slot.tryAcquire(PendingCallPermission(roomId = "room-b", video = true, ringId = "ring-b")))
        // A's approval arrives -> returns null (neither A nor B starts from A's prompt) and frees slot.
        assertNull(slot.consumeForResult(isRingCurrent = { it in activeRings }))
        assertFalse(slot.hasActivePrompt())
        assertTrue("ring-b" in activeRings)
        assertTrue(slot.tryAcquire(PendingCallPermission(roomId = "room-b", video = true, ringId = "ring-b")))
    }

    @Test
    fun `CallPermissionSlot preserves cancelled occupancy across activity recreation`() {
        val activeRings = mutableSetOf("ring-a", "ring-b")
        val slot = CallPermissionSlot()

        assertTrue(slot.tryAcquire(PendingCallPermission(roomId = "room-a", video = false, ringId = "ring-a")))
        // Ring A ends before recreation (either before save or while process/activity recreates).
        activeRings.remove("ring-a")
        val savedBeforeEndedEvent = slot.current
        val recreated = CallPermissionSlot()
        recreated.restore(savedBeforeEndedEvent, isRingCurrent = { it in activeRings })

        // Restored slot MUST stay occupied and marked cancelled until A's dialog callback arrives.
        assertTrue(recreated.hasActivePrompt())
        assertTrue(recreated.current?.cancelled == true)
        assertFalse(recreated.tryAcquire(PendingCallPermission(roomId = "room-b", video = false, ringId = "ring-b")))

        // Also check restoring an already-cancelled saved entry.
        val recreated2 = CallPermissionSlot()
        recreated2.restore(recreated.current, isRingCurrent = { true })
        assertTrue(recreated2.hasActivePrompt())
        assertTrue(recreated2.current?.cancelled == true)
        assertFalse(recreated2.tryAcquire(PendingCallPermission(roomId = "room-b", video = false, ringId = "ring-b")))

        // A's callback arrives -> consumes and frees slot, returning null; then B can acquire.
        assertNull(recreated2.consumeForResult(isRingCurrent = { it in activeRings }))
        assertFalse(recreated2.hasActivePrompt())
        assertTrue(recreated2.tryAcquire(PendingCallPermission(roomId = "room-b", video = false, ringId = "ring-b")))
    }

    @Test
    fun `CallPermissionSlot releaseOnLaunchFailure frees slot immediately`() {
        val slot = CallPermissionSlot()
        assertTrue(slot.tryAcquire(PendingCallPermission(roomId = "room-a", video = false, ringId = "ring-a")))
        assertTrue(slot.hasActivePrompt())

        slot.releaseOnLaunchFailure()
        assertFalse(slot.hasActivePrompt())
        assertNull(slot.current)

        assertTrue(slot.tryAcquire(PendingCallPermission(roomId = "room-b", video = false, ringId = "ring-b")))
        assertEquals("ring-b", slot.current?.ringId)
    }

    @Test
    fun `stop with pending start suppresses stopService and queued delivery cleans up while idle stop stops immediately`() {
        val queuedStarts = mutableListOf<Triple<Int, Long, String>>()
        var stopServiceCalls = 0
        val visibleNotifications = mutableMapOf<Int, String>()
        val coordinator = RingNotificationCoordinator(
            startForeground = { record, handle, gen, _, _ ->
                queuedStarts += Triple(record.notificationId, gen, handle)
                true
            },
            postNotification = { record, handle, _ ->
                visibleNotifications[record.notificationId] = handle
                true
            },
            cancelNotification = { _, notifId -> visibleNotifications.remove(notifId) },
            stopForeground = { stopServiceCalls++ },
        )
        val id = SessionIdentity("https://chat.krotri.app", "tok-pending-stop")
        val ring1 = ActiveRingRecord("ring-p1", "room-1", "u1", "Alice", false, false, 60_000L, 6201, 100, id, 1L)

        // Case 1: start issued (queued, not yet delivered) -> stop MUST NOT call stopService().
        assertTrue(coordinator.onRingStarted(ring1, "h-p1"))
        assertTrue(coordinator.hasPendingStartDelivery())
        val (_, gen1, handle1) = queuedStarts.single()

        coordinator.onRingStopped("ring-p1", 6201)
        assertEquals(0, stopServiceCalls, "stopService must not run while a startForegroundService delivery is still queued")
        assertNull(coordinator.foregroundRingIdOrNull())

        // Queued onStartCommand arrives -> resolves stale, calls neutral startForeground -> stopForegroundRemove -> stopSelf.
        var neutralCount = 0
        var stopFgRemove = 0
        val stoppedIds = mutableListOf<Int>()
        val cancelledIds = mutableListOf<Int>()
        val actions = object : RingForegroundServiceLogic.ServiceActions {
            override var currentForegroundNotificationId: Int = 0
            override fun startForegroundLive(notificationId: Int, delivery: RingNotificationCoordinator.ForegroundDelivery) {
                error("stale start must never show live caller notification")
            }
            override fun startForegroundNeutralPlaceholder() { neutralCount++ }
            override fun stopForegroundRemove() { stopFgRemove++ }
            override fun cancelNotification(notificationId: Int) { cancelledIds += notificationId }
            override fun stopSelfForStart(startId: Int) { stoppedIds += startId }
        }
        RingForegroundServiceLogic.handleStartCommand(
            coordinator = coordinator,
            generation = gen1,
            localHandle = handle1,
            hasIntentNotification = true,
            startId = 41,
            stalePlaceholderNotificationId = 4199,
            actions = actions,
        )
        assertFalse(coordinator.hasPendingStartDelivery())
        assertEquals(1, neutralCount)
        assertEquals(1, stopFgRemove)
        assertEquals(listOf(4199), cancelledIds)
        assertEquals(listOf(41), stoppedIds)
        assertEquals(0, actions.currentForegroundNotificationId)

        // Case 2: start issued AND delivered -> stop MUST call stopService() immediately.
        val ring2 = ActiveRingRecord("ring-p2", "room-2", "u2", "Bob", false, false, 60_000L, 6202, 200, id, 1L)
        assertTrue(coordinator.onRingStarted(ring2, "h-p2"))
        val (_, gen2, handle2) = queuedStarts.last()
        assertNotNull(coordinator.resolveForegroundDelivery(gen2, handle2))
        coordinator.markForegroundStartHandled(gen2)
        assertFalse(coordinator.hasPendingStartDelivery())

        coordinator.onRingStopped("ring-p2", 6202)
        assertEquals(1, stopServiceCalls, "stopService must be called immediately when no start delivery is pending")
        assertNull(coordinator.foregroundRingIdOrNull())
    }

    @Test
    fun `stale start arriving while newer ring is active is replaced by newer delivery and placeholder 4199 is cancelled`() {
        val queuedStarts = mutableListOf<Triple<Int, Long, String>>()
        val coordinator = RingNotificationCoordinator(
            startForeground = { record, handle, gen, _, _ ->
                queuedStarts += Triple(record.notificationId, gen, handle)
                true
            },
            postNotification = { _, _, _ -> true },
            cancelNotification = { _, _ -> },
            stopForeground = { },
        )
        val id = SessionIdentity("https://chat.krotri.app", "tok-stale-then-live")
        val ring1 = ActiveRingRecord("ring-old", "room-1", "u1", "Alice", false, false, 60_000L, 6301, 100, id, 1L)
        val ring2 = ActiveRingRecord("ring-new", "room-2", "u2", "Bob", false, false, 60_000L, 6302, 200, id, 1L)

        // Ring 1 queues gen 1; Ring 2 starts; Ring 1 ends and promotes Ring 2 as gen 2 BEFORE gen 1 delivers.
        assertTrue(coordinator.onRingStarted(ring1, "h-old"))
        assertTrue(coordinator.onRingStarted(ring2, "h-new"))
        coordinator.onRingStopped("ring-old", 6301)
        assertEquals(2, queuedStarts.size)
        val (_, gen1, handle1) = queuedStarts[0]
        val (_, gen2, handle2) = queuedStarts[1]

        val visibleFg = mutableSetOf<Int>()
        var neutralStarts = 0
        val liveStarts = mutableListOf<Int>()
        val cancelled = mutableListOf<Int>()
        val stoppedStartIds = mutableListOf<Int>()
        val actions = object : RingForegroundServiceLogic.ServiceActions {
            override var currentForegroundNotificationId: Int = 0
            override fun startForegroundLive(notificationId: Int, delivery: RingNotificationCoordinator.ForegroundDelivery) {
                liveStarts += notificationId
                visibleFg.clear()
                visibleFg += notificationId
            }
            override fun startForegroundNeutralPlaceholder() {
                neutralStarts++
                visibleFg.clear()
                visibleFg += 4199
            }
            override fun stopForegroundRemove() { visibleFg.clear() }
            override fun cancelNotification(notificationId: Int) {
                cancelled += notificationId
                visibleFg.remove(notificationId)
            }
            override fun stopSelfForStart(startId: Int) { stoppedStartIds += startId }
        }

        // Delivery 1: stale gen 1 arrives while gen 2 is active & queued -> neutral 4199, service NOT stopped.
        RingForegroundServiceLogic.handleStartCommand(
            coordinator = coordinator,
            generation = gen1,
            localHandle = handle1,
            hasIntentNotification = true,
            startId = 51,
            stalePlaceholderNotificationId = 4199,
            actions = actions,
        )
        assertEquals(1, neutralStarts)
        assertTrue(liveStarts.isEmpty())
        assertTrue(stoppedStartIds.isEmpty(), "service must stay alive for queued newer delivery")
        assertEquals(4199, actions.currentForegroundNotificationId)

        // Delivery 2: newer gen 2 arrives -> replaces placeholder with live 6302 and cancels 4199.
        RingForegroundServiceLogic.handleStartCommand(
            coordinator = coordinator,
            generation = gen2,
            localHandle = handle2,
            hasIntentNotification = true,
            startId = 52,
            stalePlaceholderNotificationId = 4199,
            actions = actions,
        )
        assertEquals(listOf(6302), liveStarts)
        assertEquals(6302, actions.currentForegroundNotificationId)
        assertEquals(setOf(6302), visibleFg)
        assertTrue(4199 in cancelled, "neutral placeholder 4199 must be cancelled when live ring takes over")
        assertTrue(stoppedStartIds.isEmpty())
        assertFalse(coordinator.hasPendingStartDelivery())
    }

    @Test
    fun `onRingStopped invoked inside startForegroundLive suppresses stopService and post-check stops cleanly`() {
        val queuedStarts = mutableListOf<Triple<Int, Long, String>>()
        var stopServiceCalls = 0
        val coordinator = RingNotificationCoordinator(
            startForeground = { record, handle, gen, _, _ ->
                queuedStarts += Triple(record.notificationId, gen, handle)
                true
            },
            postNotification = { _, _, _ -> true },
            cancelNotification = { _, _ -> },
            stopForeground = { stopServiceCalls++ },
        )
        val id = SessionIdentity("https://chat.krotri.app", "tok-stop-in-live")
        val ring1 = ActiveRingRecord("ring-in-live", "room-1", "u1", "Alice", false, false, 60_000L, 6401, 100, id, 1L)

        assertTrue(coordinator.onRingStarted(ring1, "h-in-live"))
        val (_, gen1, handle1) = queuedStarts.single()

        var stopFgRemoveCalls = 0
        val cancelledIds = mutableListOf<Int>()
        val stoppedStartIds = mutableListOf<Int>()
        val actions = object : RingForegroundServiceLogic.ServiceActions {
            override var currentForegroundNotificationId: Int = 0
            override fun startForegroundLive(notificationId: Int, delivery: RingNotificationCoordinator.ForegroundDelivery) {
                // Ring ends while startForeground() is executing (after resolveForegroundDelivery).
                coordinator.onRingStopped("ring-in-live", 6401)
            }
            override fun startForegroundNeutralPlaceholder() = Unit
            override fun stopForegroundRemove() { stopFgRemoveCalls++ }
            override fun cancelNotification(notificationId: Int) { cancelledIds += notificationId }
            override fun stopSelfForStart(startId: Int) { stoppedStartIds += startId }
        }

        RingForegroundServiceLogic.handleStartCommand(
            coordinator = coordinator,
            generation = gen1,
            localHandle = handle1,
            hasIntentNotification = true,
            startId = 61,
            stalePlaceholderNotificationId = 4199,
            actions = actions,
        )

        assertEquals(0, stopServiceCalls, "stopService must not run while startForegroundLive is in progress")
        assertEquals(1, stopFgRemoveCalls)
        assertEquals(listOf(6401), cancelledIds)
        assertEquals(listOf(61), stoppedStartIds)
        assertEquals(0, actions.currentForegroundNotificationId)
        assertFalse(coordinator.hasPendingStartDelivery())
        assertNull(coordinator.foregroundRingIdOrNull())
    }

    @Test
    fun `onRingStopped invoked inside startForegroundNeutralPlaceholder suppresses stopService and stops cleanly`() {
        val queuedStarts = mutableListOf<Triple<Int, Long, String>>()
        var stopServiceCalls = 0
        val coordinator = RingNotificationCoordinator(
            startForeground = { record, handle, gen, _, _ ->
                queuedStarts += Triple(record.notificationId, gen, handle)
                true
            },
            postNotification = { _, _, _ -> true },
            cancelNotification = { _, _ -> },
            stopForeground = { stopServiceCalls++ },
        )
        val id = SessionIdentity("https://chat.krotri.app", "tok-stop-in-placeholder")
        val ring1 = ActiveRingRecord("ring-ph-1", "room-1", "u1", "Alice", false, false, 60_000L, 6501, 100, id, 1L)

        // Single active foreground generation (gen 1), delivered without a notification payload
        // so the service takes the neutral placeholder path while gen 1 is still the latest
        // issued generation.
        assertTrue(coordinator.onRingStarted(ring1, "h-ph-1"))
        val (_, gen1, handle1) = queuedStarts.single()

        var stopFgRemoveCalls = 0
        val cancelledIds = mutableListOf<Int>()
        val stoppedStartIds = mutableListOf<Int>()
        val actions = object : RingForegroundServiceLogic.ServiceActions {
            override var currentForegroundNotificationId: Int = 0
            override fun startForegroundLive(notificationId: Int, delivery: RingNotificationCoordinator.ForegroundDelivery) {
                error("missing intent notification must take neutral placeholder path")
            }
            override fun startForegroundNeutralPlaceholder() {
                // Ring 1 ends while gen 1's neutral placeholder startForeground() is executing.
                coordinator.onRingStopped("ring-ph-1", 6501)
            }
            override fun stopForegroundRemove() { stopFgRemoveCalls++ }
            override fun cancelNotification(notificationId: Int) { cancelledIds += notificationId }
            override fun stopSelfForStart(startId: Int) { stoppedStartIds += startId }
        }

        RingForegroundServiceLogic.handleStartCommand(
            coordinator = coordinator,
            generation = gen1,
            localHandle = handle1,
            hasIntentNotification = false,
            startId = 71,
            stalePlaceholderNotificationId = 4199,
            actions = actions,
        )

        assertEquals(0, stopServiceCalls, "stopService must not run while placeholder startForeground is in progress")
        assertEquals(1, stopFgRemoveCalls)
        assertTrue(4199 in cancelledIds)
        assertEquals(listOf(71), stoppedStartIds)
        assertEquals(0, actions.currentForegroundNotificationId)
        assertFalse(coordinator.hasPendingStartDelivery())
        assertNull(coordinator.foregroundRingIdOrNull())
    }

    private open class FakePlatformPort : RingPlatformPort {
        val startedRings = mutableListOf<Pair<ActiveRingRecord, String>>()
        val refreshedRings = mutableListOf<Pair<ActiveRingRecord, String>>()
        val stoppedRings = mutableListOf<String>()
        val markedTelecomActive = mutableListOf<String>()
        val disconnectedTelecom = mutableListOf<String>()
        val missedCalls = mutableListOf<Triple<String, String?, String?>>()
        var cancelledMissedCalls = 0
        var scheduledDeclineJobs = 0
        var cancelledDeclineJobs = 0

        override suspend fun startRinging(record: ActiveRingRecord, localHandle: String): Boolean {
            startedRings += record to localHandle
            return true
        }

        override fun refreshRingNotification(record: ActiveRingRecord, localHandle: String) {
            refreshedRings += record to localHandle
        }

        override fun stopRinging(ringId: String, notificationId: Int, keepTelecomActive: Boolean) {
            stoppedRings += ringId
        }

        override fun markTelecomActive(ringId: String) {
            markedTelecomActive += ringId
        }

        override fun disconnectTelecom(ringId: String) {
            disconnectedTelecom += ringId
        }

        override fun postMissedCall(ringId: String, callerName: String?, roomId: String?) {
            missedCalls += Triple(ringId, callerName, roomId)
        }

        override fun cancelMissedCalls() {
            cancelledMissedCalls++
        }

        override fun schedulePendingDeclineJob() {
            scheduledDeclineJobs++
        }

        override fun cancelPendingDeclineJob() {
            cancelledDeclineJobs++
        }
    }
}

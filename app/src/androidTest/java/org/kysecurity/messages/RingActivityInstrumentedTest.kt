package org.kysecurity.messages

import android.app.KeyguardManager
import android.content.Intent
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.core.keyring.lifecycle.SessionIdentity
import org.kysecurity.messages.core.ring.ActiveRingRecord
import org.kysecurity.messages.core.ring.InMemoryRingStore
import org.kysecurity.messages.core.ring.RingAuthContext
import org.kysecurity.messages.core.ring.RingClaimResult
import org.kysecurity.messages.core.ring.RingController
import org.kysecurity.messages.core.ring.RingDeclineResult
import org.kysecurity.messages.core.ring.RingPlatformPort
import org.kysecurity.messages.core.ring.RingWakePort
import org.kysecurity.messages.core.ring.WakeSealer
import org.kysecurity.messages.core.ring.WakeState
import org.kysecurity.messages.core.session.AccessState
import org.kysecurity.messages.ring.RingActivity
import org.kysecurity.messages.ring.RingNotificationManager
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount
import java.util.concurrent.ConcurrentHashMap

/**
 * The real `RingActivity` on a device: it closes with its ring, and names no caller on a locked
 * phone. Sets and clears a PIN and wipes the ring store, so run it on a throwaway emulator.
 */
@RunWith(AndroidJUnit4::class)
class RingActivityInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = ApplicationProvider.getApplicationContext<KyMessagesApp>()
    private val controllerField = KyMessagesApp::class.java.getDeclaredField("ringController").apply { isAccessible = true }
    private val realController = app.ringController
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val identity = SessionIdentity("https://chat.example", "tok-ring-screen")
    private val handles = ConcurrentHashMap<String, String>()
    private val genericTitle = app.getString(R.string.incoming_call_generic_title)

    private val port = object : RingWakePort {
        override suspend fun claim(wakeId: String): RingClaimResult = when (wakeId) {
            WAKE_ALICE -> live("ring-a", ALICE)
            WAKE_BOB -> live("ring-b", BOB)
            else -> RingClaimResult.FinalState("ring_end", "ring-a", "cancelled")
        }
        override suspend fun decline(ringId: String): RingDeclineResult = RingDeclineResult.Done(ringId, "declined")
        private fun live(id: String, name: String) =
            RingClaimResult.LiveRing(id, "room-$id", "u-$id", name, false, System.currentTimeMillis() + 120_000L, false)
    }

    private val controller = RingController(
        store = InMemoryRingStore(),
        sealer = object : WakeSealer {
            override fun seal(rawWakeId: String, wakeHash: String) = rawWakeId.toByteArray()
            override fun open(sealed: ByteArray, wakeHash: String) = String(sealed)
            override fun deleteKey() = Unit
        },
        platform = object : RingPlatformPort {
            override suspend fun startRinging(record: ActiveRingRecord, localHandle: String): Boolean {
                handles[record.ringId] = localHandle
                return true
            }
            override fun refreshRingNotification(record: ActiveRingRecord, localHandle: String) = Unit
            override fun stopRinging(ringId: String, notificationId: Int, keepTelecomActive: Boolean) = Unit
            override fun postMissedCall(ringId: String, callerName: String?, roomId: String?) = Unit
            override fun cancelMissedCalls() = Unit
            override fun schedulePendingDeclineJob() = Unit
            override fun cancelPendingDeclineJob() = Unit
        },
        resolveAuth = { RingAuthContext.Authorized(identity, 1L, null, false, port) { _, _ -> } },
        currentSessionAndEpoch = { identity to 1L },
        scope = scope,
        workDispatcher = Dispatchers.Default,
    )

    @Before
    fun setUp() {
        shell("input keyevent KEYCODE_WAKEUP")
        shell("wm dismiss-keyguard")
        // The screen opens only for an active session. Demo mode keeps this one off the network.
        app.sessionOwner.publishSession(
            StoredAccount(identity.origin, null, AuthMode.DEMO, "u-me", "me", "Me", "member", "org", "", "Test", sessionId = "ring-screen-test"),
            AccessState.ACTIVE,
        )
        controllerField.set(app, controller)
    }

    @After
    fun tearDown() {
        controllerField.set(app, realController)
        app.sessionOwner.finishToNone(null)
        scope.cancel()
    }

    @Test
    fun hangUpInFrontClosesTheScreen() = showingAlice { scenario ->
        controller.onWakeReceived(WAKE_END)
        assertCloses(scenario)
    }

    @Test
    fun sessionWipeInFrontClosesTheScreen() = showingAlice { scenario ->
        controller.onEpochBump(identity = null, wipeAllStorage = true)
        assertCloses(scenario)
    }

    @Test
    fun endOfTheSessionInFrontClosesTheScreen() = showingAlice { scenario ->
        app.sessionOwner.finishToNone(null)
        assertCloses(scenario)
    }

    @Test
    fun lockingHidesTheCallerAndASecondRingStaysGeneric() {
        val keyguard = app.getSystemService(KeyguardManager::class.java)
        shell("locksettings set-pin $PIN")
        try {
            showingAlice { scenario ->
                shell("input keyevent KEYCODE_SLEEP")
                waitUntil("phone locks") { keyguard.isKeyguardLocked }
                shell("input keyevent KEYCODE_WAKEUP")
                waitUntil("generic title over the lock screen") { shows(genericTitle) }
                assertFalse("caller named on a locked phone", shows(ALICE))

                ring(WAKE_BOB, "ring-b")
                scenario.onActivity { it.startActivity(ringIntent("ring-b").addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP)) }
                // Ring A ending no longer matters, so the screen now belongs to ring B.
                SystemClock.sleep(1_000L)
                controller.onWakeReceived(WAKE_END)
                SystemClock.sleep(1_000L)
                assertTrue("second ring is showing", shows(genericTitle))
                assertFalse("second caller named on a locked phone", shows(BOB))

                shell("wm dismiss-keyguard")
                SystemClock.sleep(1_000L)
                shell("input text $PIN")
                shell("input keyevent KEYCODE_ENTER")
                waitUntil("phone unlocks") { !keyguard.isKeyguardLocked }
                waitUntil("second caller is named once unlocked") { shows(BOB) }
            }
        } finally {
            shell("locksettings clear --old $PIN")
        }
    }

    @Test
    fun sqliteStoreCountsWakesByWindowInAnyState() {
        val store = app.ringStore
        store.wipeAll()
        try {
            for ((hash, windowEnd) in listOf("past" to 100L, "done" to 150L, "live" to 160L, "clock-set-back" to 900L)) {
                store.tryTakeWake(hash, byteArrayOf(1), "owner", 1L, 100L, windowEnd, setOf(1L), 90L)
            }
            store.markWakeTerminal("done", "owner", 1L, WakeState.DONE_IGNORED, 95L)
            assertEquals(2, store.countWakesWithWindowEnd(afterMs = 100L, untilMs = 160L))
        } finally {
            store.wipeAll()
        }
    }

    private fun showingAlice(block: (ActivityScenario<RingActivity>) -> Unit) {
        ring(WAKE_ALICE, "ring-a")
        ActivityScenario.launch<RingActivity>(ringIntent("ring-a")).use { scenario ->
            waitUntil("unlocked screen names the caller") { shows(ALICE) }
            block(scenario)
        }
    }

    private fun ring(wake: String, ringId: String) {
        controller.onWakeReceived(wake)
        waitUntil("$ringId is active") { handles[ringId]?.let(controller::activeRingForHandle) != null }
    }

    private fun ringIntent(ringId: String) = Intent(app, RingActivity::class.java)
        .putExtra(RingNotificationManager.EXTRA_RING_HANDLE, handles.getValue(ringId))

    private fun assertCloses(scenario: ActivityScenario<RingActivity>) =
        waitUntil("ring screen closes by itself") { scenario.state == Lifecycle.State.DESTROYED }

    /** Walks the tree itself: Compose nodes don't answer `findAccessibilityNodeInfosByText`. */
    private fun shows(text: String): Boolean = instrumentation.uiAutomation.rootInActiveWindow.contains(text)

    private fun AccessibilityNodeInfo?.contains(wanted: String): Boolean =
        this != null && (text?.toString() == wanted || (0 until childCount).any { getChild(it).contains(wanted) })

    private fun waitUntil(what: String, condition: () -> Boolean) {
        val deadline = SystemClock.uptimeMillis() + 8_000L
        while (!condition()) {
            assertTrue("timed out: $what", SystemClock.uptimeMillis() < deadline)
            SystemClock.sleep(100L)
        }
    }

    private fun shell(command: String) {
        ParcelFileDescriptor.AutoCloseInputStream(instrumentation.uiAutomation.executeShellCommand(command)).use { it.readBytes() }
    }

    private companion object {
        const val PIN = "1234"
        const val ALICE = "Alice Example"
        const val BOB = "Bob Example"
        val WAKE_ALICE = "A".repeat(43)
        val WAKE_BOB = "B".repeat(43)
        val WAKE_END = "E".repeat(43)
    }
}

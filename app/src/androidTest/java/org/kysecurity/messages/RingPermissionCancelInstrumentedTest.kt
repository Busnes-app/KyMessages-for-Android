package org.kysecurity.messages

import android.Manifest
import android.app.NotificationManager
import android.os.SystemClock
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.core.keyring.lifecycle.SessionIdentity
import org.kysecurity.messages.core.ring.ActiveRingRecord
import org.kysecurity.messages.ring.RingForegroundService

/**
 * Device/emulator instrumented proofs for incoming-call permission fencing and late
 * `RingForegroundService` delivery.
 */
@RunWith(AndroidJUnit4::class)
class RingPermissionCancelInstrumentedTest {

    @Test
    fun telecomHangupWhileMicPromptOpenPreventsCallJoinWhenPermissionGranted() {
        val app = ApplicationProvider.getApplicationContext<KyMessagesApp>()
        app.signInController.enterDemo()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val ringId = "ring-perm-hangup-test"
            val roomId = "room-perm-hangup-test"

            // Simulate pending permission launch awaiting microphone grant for an answered ring.
            scenario.onActivity { activity ->
                activity.setPendingCallLaunchForTest(roomId = roomId, video = false, ringId = ringId)
            }

            // Simulate Telecom disconnect ending the ring while the OS permission dialog is open.
            app.ringController.onAnsweredCallEnded(ringId)
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()

            // Granting microphone permission afterward must not join or start any call, and while
            // the dialog is still open the slot stays occupied (marked cancelled) so a competing
            // ring cannot claim it until the callback arrives.
            scenario.onActivity { activity ->
                assertTrue(
                    "slot must stay occupied until the open permission dialog returns",
                    activity.hasPendingCallLaunchForTest(),
                )
                assertTrue(
                    "pendingCallLaunch must be marked cancelled as soon as the ring ends",
                    activity.isPendingCallLaunchCancelledForTest(),
                )
                assertFalse(
                    "competing ring must not acquire slot before cancelled dialog returns",
                    activity.tryAcquireCallPermissionForTest(roomId = "room-competing", video = false, ringId = "ring-competing"),
                )
                activity.handleCallPermissionsResult(mapOf(Manifest.permission.RECORD_AUDIO to true))
                assertFalse(
                    "slot must be released once the cancelled dialog callback returns",
                    activity.hasPendingCallLaunchForTest(),
                )
            }
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()

            val active = app.signInController.account.value
            val callMgr = active?.let { app.peekCallManager(it) }
            assertNull("no call may be active after Telecom hang-up before permission grant", callMgr?.activeCall?.value)
        }
    }

    @Test
    fun openPermissionPromptRefusesCompetingRingAcrossRecreation() {
        val app = ApplicationProvider.getApplicationContext<KyMessagesApp>()
        app.signInController.enterDemo()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            // Outgoing call (ringId = null) holds the open permission prompt slot and survives recreation.
            scenario.onActivity { activity ->
                assertTrue(activity.tryAcquireCallPermissionForTest(roomId = "room-a", video = false, ringId = null))
                assertFalse(activity.tryAcquireCallPermissionForTest(roomId = "room-b", video = true, ringId = "ring-b"))
            }

            scenario.recreate()
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()

            scenario.onActivity { activity ->
                assertTrue("permission prompt binding must survive activity recreation", activity.hasPendingCallLaunchForTest())
                assertNull(activity.pendingCallLaunchRingIdForTest())
                assertFalse(
                    "competing ring answer must remain refused after recreation while prompt is open",
                    activity.tryAcquireCallPermissionForTest(roomId = "room-b", video = false, ringId = "ring-b"),
                )
                // Denying mic permission clears the bound prompt without crashing or touching ring-b.
                activity.handleCallPermissionsResult(mapOf(Manifest.permission.RECORD_AUDIO to false))
                assertFalse(activity.hasPendingCallLaunchForTest())
            }
        }
    }

    @Test
    fun staleRingForegroundServiceStartSatisfiesContractAndLeavesNoNotification() {
        val app = ApplicationProvider.getApplicationContext<KyMessagesApp>()
        val nm = app.getSystemService(NotificationManager::class.java)
        val staleNotifId = 6991
        val placeholder = app.ringNotificationManager.buildStaleForegroundPlaceholderNotification()

        val beforeCount = RingForegroundService.completedStartCommandsForTest.get()
        // Deliver a stale/unknown generation directly to RingForegroundService (modeling a queued
        // startForegroundService() arriving after the ring ended, sign-out, or process restart).
        val started = RingForegroundService.start(
            context = app,
            notificationId = staleNotifId,
            notification = placeholder,
            generation = 999_999L,
            localHandle = "stale-handle-never-active",
        )
        assertTrue("startForegroundService must succeed from instrumented foreground context", started)

        // Wait until onStartCommand() actually runs on the main thread and completes teardown.
        val deadline = SystemClock.uptimeMillis() + 5_000L
        while (RingForegroundService.completedStartCommandsForTest.get() <= beforeCount &&
            SystemClock.uptimeMillis() < deadline
        ) {
            SystemClock.sleep(50L)
        }
        assertTrue(
            "RingForegroundService.onStartCommand must run and finish handling the stale start",
            RingForegroundService.completedStartCommandsForTest.get() > beforeCount,
        )
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        val remainingIds = nm.activeNotifications.map { it.id }.toSet()
        assertFalse("stale ring notification must never appear", staleNotifId in remainingIds)
        assertFalse(
            "neutral stale placeholder must be removed immediately",
            RingForegroundService.STALE_PLACEHOLDER_NOTIFICATION_ID in remainingIds,
        )
        assertEquals(null, app.ringNotificationCoordinator.foregroundRingIdOrNull())
    }

    @Test
    fun backToBackStartAndStopOnMainThreadSurvivesWithNoNotification() {
        val app = ApplicationProvider.getApplicationContext<KyMessagesApp>()
        val nm = app.getSystemService(NotificationManager::class.java)
        val notifId = 6992
        val record = ActiveRingRecord(
            ringId = "ring-back-to-back",
            roomId = "room-back-to-back",
            callerUserId = "u1",
            callerName = "Fast Cancel Caller",
            video = false,
            guests = false,
            expiresAtMs = System.currentTimeMillis() + 45_000L,
            notificationId = notifId,
            requestCodeBase = 69920,
            identity = SessionIdentity("https://chat.krotri.app", "tok-b2b"),
            epoch = 1L,
        )
        val beforeCount = RingForegroundService.completedStartCommandsForTest.get()

        // Invoke start and stop back-to-back synchronously on the main thread so onStartCommand()
        // cannot execute in between; without pending-delivery tracking, stopService() tears down
        // the service before startForeground() runs and Android kills the process.
        InstrumentationRegistry.getInstrumentation().runOnMainSync {
            assertTrue(app.ringNotificationCoordinator.onRingStarted(record, "handle-b2b"))
            app.ringNotificationCoordinator.onRingStopped(record.ringId, record.notificationId)
        }

        // Wait for the queued onStartCommand() to execute stale neutral startForeground -> stopSelf.
        val deadline = SystemClock.uptimeMillis() + 5_000L
        while (RingForegroundService.completedStartCommandsForTest.get() <= beforeCount &&
            SystemClock.uptimeMillis() < deadline
        ) {
            SystemClock.sleep(50L)
        }
        assertTrue(
            "queued startForegroundService delivery must run and satisfy the FGS contract",
            RingForegroundService.completedStartCommandsForTest.get() > beforeCount,
        )
        InstrumentationRegistry.getInstrumentation().waitForIdleSync()
        val remainingIds = nm.activeNotifications.map { it.id }.toSet()
        assertFalse("stopped ring notification must not remain", notifId in remainingIds)
        assertFalse(
            "neutral stale placeholder must not remain",
            RingForegroundService.STALE_PLACEHOLDER_NOTIFICATION_ID in remainingIds,
        )
        assertFalse(app.ringNotificationCoordinator.hasPendingStartDelivery())
        assertEquals(null, app.ringNotificationCoordinator.foregroundRingIdOrNull())
    }
}

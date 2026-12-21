package org.kysecurity.messages

import android.Manifest
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Verifies that hanging up an incoming call via Telecom while the microphone permission prompt is
 * open invalidates `MainActivity.pendingCallLaunch`, and granting permission afterward never joins
 * the call or starts microphone capture.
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

            // Granting microphone permission afterward must not join or start any call.
            scenario.onActivity { activity ->
                assertFalse(
                    "pendingCallLaunch must be invalidated as soon as the ring ends",
                    activity.hasPendingCallLaunchForTest(),
                )
                // Also exercise the synchronous currency guard even if a stale pending launch remained.
                activity.setPendingCallLaunchForTest(roomId = roomId, video = false, ringId = ringId)
                activity.handleCallPermissionsResult(mapOf(Manifest.permission.RECORD_AUDIO to true))
            }
            InstrumentationRegistry.getInstrumentation().waitForIdleSync()

            val active = app.signInController.account.value
            val callMgr = active?.let { app.peekCallManager(it) }
            assertNull("no call may be active after Telecom hang-up before permission grant", callMgr?.activeCall?.value)
        }
    }
}

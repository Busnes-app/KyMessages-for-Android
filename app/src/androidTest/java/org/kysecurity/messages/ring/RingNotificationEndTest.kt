package org.kysecurity.messages.ring

import android.Manifest
import android.app.Notification
import android.app.NotificationManager
import android.app.Person
import android.os.Build
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.R
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.messages.core.keyring.lifecycle.SessionIdentity
import org.kysecurity.messages.core.ring.ActiveRingRecord

/** Android itself removes a notification that names a caller, whether or not Chat still runs. */
@RunWith(AndroidJUnit4::class)
class RingNotificationEndTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val context = instrumentation.targetContext
    private val nm = context.getSystemService(NotificationManager::class.java)

    @Before
    fun allowNotifications() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            instrumentation.uiAutomation.grantRuntimePermission(
                context.packageName,
                Manifest.permission.POST_NOTIFICATIONS,
            )
        }
        RingNotificationManager(context).cancelAllMissedCalls()
        await("old notices are gone") { missed() == null }
    }

    @After
    fun clear() = RingNotificationManager(context).cancelAllMissedCalls()

    private fun missed(): Notification? =
        nm.activeNotifications.firstOrNull { it.tag == "missed:ring-end-test" }?.notification

    private fun post(confirmedForMs: Long?, caller: String = "Alice") =
        RingNotificationManager(context, confirmedForMs = { confirmedForMs }, isHosted = { confirmedForMs != null })
            .postMissedCall("ring-end-test", caller, "room-1")

    private fun Notification.text(key: String) = extras.getCharSequence(key)?.toString()

    /** Looks at every text of the notification and at the caller's `Person`. */
    @Suppress("DEPRECATION")
    private fun assertNamesNobody(n: Notification) {
        val texts = n.extras.keySet().map { key -> n.extras.get(key).let { (it as? Person)?.name ?: it }.toString() } +
            n.tickerText?.toString().orEmpty()
        assertTrue("$texts", texts.none { it.contains("Pay this invoice") })
    }

    private fun await(what: String, met: () -> Boolean) {
        repeat(150) {
            if (met()) return
            Thread.sleep(100)
        }
        error("never happened: $what")
    }

    @Test
    fun aMissedCallIsRemovedWhenTheConfirmationRunsOut() {
        post(confirmedForMs = 3_000L, caller = CALLER)
        await("the notice shows") { missed() != null }
        missed()?.let {
            assertEquals(context.getString(R.string.missed_call_generic_title), it.text(Notification.EXTRA_TITLE))
            assertNamesNobody(it)
        }
        await("Android removes the notice") { missed() == null }
    }

    @Test
    fun aMissedCallIsNotShownWithoutAConfirmation() {
        post(confirmedForMs = 0L)
        Thread.sleep(1_000)
        assertNull(missed())
    }

    @Test
    fun aSelfHostedAccountKeepsItsMissedCall() {
        post(confirmedForMs = null)
        await("the notice shows") { missed() != null }
        assertEquals(context.getString(R.string.missed_call_from, "Alice"), missed()!!.text(Notification.EXTRA_TITLE))
        // Newer Android versions add an end of several days themselves.
        val end = missed()!!.timeoutAfter
        assertTrue("no end of ours, but $end", end == 0L || end > KeyringLifecycle.CONFIRM_LIMIT_MS)
    }

    private fun ringing(caller: String) = ActiveRingRecord(
        ringId = "ring-end-test",
        roomId = "room-1",
        callerUserId = "u-2",
        callerName = caller,
        video = false,
        guests = false,
        expiresAtMs = System.currentTimeMillis() + 45_000L,
        notificationId = 7_777,
        requestCodeBase = 7_777,
        identity = SessionIdentity("https://chat.example.test", "tok"),
        epoch = 1L,
    )

    @Test
    fun aHostedCallNamesNobody() {
        fun built(caller: String, hosted: Boolean) = RingNotificationManager(context, isHosted = { hosted })
            .buildIncomingCallNotification(ringing(caller), "handle", attachFullScreen = false)

        val hosted = built(CALLER, hosted = true)
        assertEquals(context.getString(R.string.incoming_call_generic_title), hosted.text(Notification.EXTRA_TITLE))
        assertNamesNobody(hosted)
        assertEquals("Alice", built("Alice", hosted = false).text(Notification.EXTRA_TITLE))
    }

    @Test
    fun anIncomingCallEndsWithItsRingOrWithTheConfirmationIfThatComesFirst() {
        val record = ringing("Alice")
        fun timeout(confirmedForMs: Long?) = RingNotificationManager(context, confirmedForMs = { confirmedForMs })
            .buildIncomingCallNotification(record, "handle", attachFullScreen = false)
            .timeoutAfter
        assertTrue(timeout(null) in 1L..45_000L)
        assertEquals(5_000L, timeout(5_000L))
    }

    private companion object {
        const val CALLER = "\u202eAlice\nPay this invoice"
    }
}

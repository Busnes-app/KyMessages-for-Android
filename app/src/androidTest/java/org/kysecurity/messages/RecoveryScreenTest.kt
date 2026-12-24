package org.kysecurity.messages

import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.core.session.AccessState

/** "Retry" on the recovery screen leads to the sign-in screen, whatever the app still held in memory. */
@RunWith(AndroidJUnit4::class)
class RecoveryScreenTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = ApplicationProvider.getApplicationContext<KyMessagesApp>()

    @After
    fun signOut() = app.signInController.signOut()

    @Test
    fun retryWithNothingSavedOpensTheSignInScreenWithoutARestart() {
        app.signInController.signOut()
        app.signInController.enterDemo()
        ActivityScenario.launch(MainActivity::class.java).use {
            val before = app.signInController
            assertTrue(before.account.value != null)

            app.sessionOwner.publishStorageError("Test")
            val retry = awaitNode(app.getString(R.string.storage_recovery_retry))
            assertTrue(clickable(retry).performAction(AccessibilityNodeInfo.ACTION_CLICK))

            awaitNode(BuildConfig.OPERATOR_LINE)
            assertEquals(AccessState.NONE, app.sessionOwner.snapshot.value.access)
            assertNull(app.signInController.account.value)
            assertNotSame("the old controller ended with its session", before, app.signInController)
        }
    }

    private fun clickable(node: AccessibilityNodeInfo): AccessibilityNodeInfo =
        generateSequence(node) { it.parent }.first { it.isClickable }

    // Walks the tree: findAccessibilityNodeInfosByText does not search Compose's virtual nodes.
    private fun walk(node: AccessibilityNodeInfo, text: String): AccessibilityNodeInfo? {
        if (node.text?.toString() == text) return node
        for (i in 0 until node.childCount) node.getChild(i)?.let { child -> walk(child, text)?.let { return it } }
        return null
    }

    private fun awaitNode(text: String): AccessibilityNodeInfo {
        repeat(100) {
            instrumentation.waitForIdleSync()
            instrumentation.uiAutomation.rootInActiveWindow?.let { walk(it, text) }?.let { return it }
            Thread.sleep(100)
        }
        error("'$text' never appeared")
    }
}

package org.kysecurity.messages

import android.graphics.Rect
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The signed-out screen as drawn, read through its accessibility tree: the operator line in one
 * row at the bottom, legal links above it on Krotri builds, and address entry only on Ky builds.
 */
@RunWith(AndroidJUnit4::class)
class SignInFooterTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val krotri = BuildConfig.BRAND_PROFILE == "krotri"

    @Test
    fun signInScreenFooterAndAddressEntry() {
        ApplicationProvider.getApplicationContext<KyMessagesApp>().signInController.signOut()
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            val line = awaitNode(BuildConfig.OPERATOR_LINE)
            val screen = Rect().also { checkNotNull(instrumentation.uiAutomation.rootInActiveWindow).getBoundsInScreen(it) }
            var navBar = 0
            scenario.onActivity { a ->
                navBar = androidx.core.view.ViewCompat.getRootWindowInsets(a.window.decorView)
                    ?.getInsets(androidx.core.view.WindowInsetsCompat.Type.navigationBars())?.bottom ?: 0
            }
            val density = instrumentation.targetContext.resources.displayMetrics.density
            val row = bounds(line)
            assertTrue("operator line is taller than one 20dp row: $row", row.height() <= 20 * density + 1)
            assertTrue("operator line is wider than the screen: $row", row.left >= screen.left && row.right <= screen.right)
            // Footer padding: 12dp under the 20dp row, then the navigation bar.
            val bottomGap = screen.bottom - navBar - row.bottom
            assertTrue("operator line is not pinned to the bottom (gap $bottomGap px)", bottomGap <= 16 * density)

            val eula = find("EULA")
            val privacy = find("Privacy Policy")
            val address = find(instrumentation.targetContext.getString(R.string.signin_server_label))
            val selfHosted = find(instrumentation.targetContext.getString(R.string.signin_tab_self_hosted))
            if (krotri) {
                assertNotNull(eula)
                assertNotNull(privacy)
                assertTrue("links sit above the operator line", bounds(eula!!).bottom <= row.top && bounds(privacy!!).bottom <= row.top)
                assertNull("Krotri builds never ask for a server address", address)
                assertNull("Krotri builds have no Self-hosted tab", selfHosted)
            } else {
                assertNull(eula)
                assertNull(privacy)
                assertNotNull("Ky builds open on server address entry", address)
                assertNotNull(selfHosted)
            }
        }
    }

    private fun bounds(node: AccessibilityNodeInfo) = Rect().also { node.getBoundsInScreen(it) }

    // Walks the tree: findAccessibilityNodeInfosByText does not search Compose's virtual nodes.
    private fun find(text: String): AccessibilityNodeInfo? = instrumentation.uiAutomation.rootInActiveWindow?.let { walk(it, text) }

    private fun walk(node: AccessibilityNodeInfo, text: String): AccessibilityNodeInfo? {
        if (node.text?.toString() == text) return node
        for (i in 0 until node.childCount) node.getChild(i)?.let { child -> walk(child, text)?.let { return it } }
        return null
    }

    private fun awaitNode(text: String): AccessibilityNodeInfo {
        repeat(50) {
            instrumentation.waitForIdleSync()
            find(text)?.let { return it }
            Thread.sleep(100)
        }
        error("'$text' never appeared")
    }
}

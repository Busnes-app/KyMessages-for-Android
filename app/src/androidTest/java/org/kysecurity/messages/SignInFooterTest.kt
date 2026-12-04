package org.kysecurity.messages

import android.app.Activity
import android.graphics.Rect
import android.view.View
import android.view.ViewGroup
import android.view.accessibility.AccessibilityNodeInfo
import androidx.compose.ui.platform.ViewRootForTest
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.text.TextLayoutResult
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The signed-out screen as drawn, read through its accessibility tree: the operator line in one
 * row at the bottom (two at 8sp on a narrow screen at the largest font), legal links above it on
 * Krotri builds, and address entry only on Ky builds.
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

    @Test
    fun narrowScreenAtTheLargestFontWrapsTheWholeLine() {
        LargeFontNarrowScreen().use {
            ApplicationProvider.getApplicationContext<KyMessagesApp>().signInController.signOut()
            ActivityScenario.launch(MainActivity::class.java).use { scenario ->
                val row = bounds(awaitNode(BuildConfig.OPERATOR_LINE))
                val screen = Rect().also { checkNotNull(instrumentation.uiAutomation.rootInActiveWindow).getBoundsInScreen(it) }
                var navBar = 0
                lateinit var layout: TextLayoutResult
                scenario.onActivity { a ->
                    navBar = androidx.core.view.ViewCompat.getRootWindowInsets(a.window.decorView)
                        ?.getInsets(androidx.core.view.WindowInsetsCompat.Type.navigationBars())?.bottom ?: 0
                    layout = operatorLineLayout(a)
                }
                // Krotri's line overflows 360dp even at 8sp with font scale 2, so it wraps once, at 8sp; Ky's shorter line still fits.
                assertEquals("operator line rows", if (krotri) 2 else 1, layout.lineCount)
                if (krotri) assertEquals(8f, layout.layoutInput.style.fontSize.value, 0.01f)
                // Every character laid out, no row cut off below, no row wider than the text node.
                // (hasVisualOverflow is not usable: a centred line narrower than the box reports width overflow.)
                assertEquals("operator line is cut short", BuildConfig.OPERATOR_LINE.length, layout.getLineEnd(layout.lineCount - 1))
                assertFalse("operator line is clipped below", layout.didOverflowHeight)
                for (i in 0 until layout.lineCount) {
                    assertTrue("operator line row $i is clipped", layout.getLineRight(i) - layout.getLineLeft(i) <= layout.size.width + 0.5f)
                }
                // Owner, 4 Dec: "busnes.app" and "LLC" never on two lines; nor "Ky" and "Technologies".
                for (phrase in listOfNotNull("busnes.app\u00a0LLC".takeIf { krotri }, "Ky\u00a0Technologies")) {
                    val start = BuildConfig.OPERATOR_LINE.indexOf(phrase)
                    assertTrue("\"$phrase\" is not in the operator line", start >= 0)
                    assertEquals("\"$phrase\" splits across rows", layout.getLineForOffset(start), layout.getLineForOffset(start + phrase.length - 1))
                }
                assertTrue("operator line is wider than the screen: $row", row.left >= screen.left && row.right <= screen.right)
                val bottomGap = screen.bottom - navBar - row.bottom
                val density = instrumentation.targetContext.resources.displayMetrics.density
                assertTrue("operator line is not pinned above the navigation bar (gap $bottomGap px)", bottomGap in 0..(16 * density).toInt())
                if (krotri) assertTrue("links sit above the operator line", bounds(find("EULA")!!).bottom <= row.top)
            }
        }
    }

    /** The operator line as laid out, read from the Compose semantics tree. */
    private fun operatorLineLayout(a: Activity): TextLayoutResult {
        val root = views(a.window.decorView).filterIsInstance<ViewRootForTest>().single()
        val node = semantics(root.semanticsOwner.unmergedRootSemanticsNode)
            .single { it.config.getOrNull(SemanticsProperties.Text)?.joinToString() == BuildConfig.OPERATOR_LINE }
        return mutableListOf<TextLayoutResult>().also { checkNotNull(node.config[SemanticsActions.GetTextLayoutResult].action)(it) }.single()
    }

    private fun views(view: View): List<View> = listOf(view) + ((view as? ViewGroup)?.let { g -> (0 until g.childCount).flatMap { views(g.getChildAt(it)) } } ?: emptyList())

    private fun semantics(node: SemanticsNode): List<SemanticsNode> = listOf(node) + node.children.flatMap { semantics(it) }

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

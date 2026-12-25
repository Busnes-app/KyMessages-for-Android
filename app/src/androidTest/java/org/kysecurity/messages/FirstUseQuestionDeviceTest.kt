package org.kysecurity.messages

import android.Manifest
import android.accessibilityservice.AccessibilityService
import android.os.Build
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.core.keyring.lifecycle.FencedException
import org.kysecurity.messages.core.keyring.lifecycle.WriteFence

/** The question before a first encryption identity is made, over the real activity. */
@RunWith(AndroidJUnit4::class)
class FirstUseQuestionDeviceTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = ApplicationProvider.getApplicationContext<KyMessagesApp>()
    private val title = app.getString(R.string.e2ee_first_use_title)
    private val setUpButton = app.getString(R.string.e2ee_first_use_setup)
    private val usedBeforeButton = app.getString(R.string.e2ee_first_use_used_before)
    private val fence = WriteFence()

    @Before
    fun setUp() {
        // The app asks for this at its first start, and Android's question would cover ours.
        if (Build.VERSION.SDK_INT >= 33) {
            instrumentation.uiAutomation.grantRuntimePermission(app.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    @After
    fun tearDown() = fence.close()

    @Test
    fun eachButtonGivesItsAnswerAndClosesTheQuestion() = ActivityScenario.launch(MainActivity::class.java).use {
        for ((button, usedBefore) in listOf(setUpButton to false, usedBeforeButton to true)) {
            val answer = ask()
            waitUntil("the question") { shows(title) }
            assertTrue(shows(app.getString(R.string.e2ee_first_use_account, "alice")))
            tap(button)
            assertEquals(button, usedBefore, answer.get(5, TimeUnit.SECONDS))
            waitUntil("the question closes") { !shows(title) }
        }
    }

    @Test
    fun backAndRotationAnswerNothing() = ActivityScenario.launch(MainActivity::class.java).use { scenario ->
        val answer = ask()
        waitUntil("the question") { shows(title) }
        instrumentation.uiAutomation.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK)
        instrumentation.waitForIdleSync()
        waitUntil("the question after Back") { shows(title) }
        scenario.recreate()
        waitUntil("the question after a rotation") { shows(title) }
        assertFalse(answer.isDone)
        tap(usedBeforeButton)
        assertTrue(answer.get(5, TimeUnit.SECONDS))
    }

    @Test
    fun aSignOutEndsTheQuestionWithoutAnAnswer() = ActivityScenario.launch(MainActivity::class.java).use {
        val answer = ask()
        waitUntil("the question") { shows(title) }
        fence.close()
        val ended = assertThrows(ExecutionException::class.java) { answer.get(5, TimeUnit.SECONDS) }
        assertTrue("${ended.cause}", ended.cause is FencedException)
        waitUntil("the question closes") { !shows(title) }
    }

    @Test
    fun bothButtonsCanBeReachedWithTheLargestTextOnANarrowScreen() {
        LargeFontNarrowScreen().use {
            ActivityScenario.launch(MainActivity::class.java).use {
                val answer = ask()
                waitUntil("both buttons") { listOf(setUpButton, usedBeforeButton).all { find(it)?.isVisibleToUser == true } }
                tap(usedBeforeButton)
                assertTrue(answer.get(5, TimeUnit.SECONDS))
            }
        }
    }

    private fun ask(): CompletableFuture<Boolean> = CompletableFuture.supplyAsync { app.firstUseQuestion.ask(fence, "alice") }

    private fun tap(text: String) {
        var button = find(text)
        while (button != null && !button.isClickable) button = button.parent
        assertTrue("'$text' can't be tapped", button!!.performAction(AccessibilityNodeInfo.ACTION_CLICK))
    }

    private fun shows(text: String): Boolean = find(text) != null

    private fun find(text: String): AccessibilityNodeInfo? =
        instrumentation.uiAutomation.rootInActiveWindow?.let { walk(it, text) }

    private fun walk(node: AccessibilityNodeInfo, text: String): AccessibilityNodeInfo? {
        if (node.text?.toString() == text) return node
        for (i in 0 until node.childCount) node.getChild(i)?.let { child -> walk(child, text)?.let { return it } }
        return null
    }

    private fun waitUntil(what: String, met: () -> Boolean) {
        repeat(100) {
            instrumentation.waitForIdleSync()
            if (met()) return
            Thread.sleep(100)
        }
        error("$what: not within 10 s")
    }
}

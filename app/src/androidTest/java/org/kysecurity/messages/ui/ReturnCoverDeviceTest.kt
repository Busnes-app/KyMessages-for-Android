package org.kysecurity.messages.ui

import android.app.Activity
import android.view.View
import android.view.inspector.WindowInspector
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.Text
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.MainActivity

/** The cover hides the screen and its dialog, keeps both, and survives a resume. */
@RunWith(AndroidJUnit4::class)
class ReturnCoverDeviceTest {
    private fun content(activity: Activity) = activity.findViewById<View>(android.R.id.content)

    private fun dialogs(activity: Activity) = WindowInspector.getGlobalWindowViews().filter { it !== activity.window.decorView }

    @Test
    fun theScreenAndItsDialogAreHiddenAndComeBackAsTheyWere() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            var made = 0
            lateinit var cover: ReturnCover
            scenario.onActivity { activity ->
                cover = ReturnCover(activity)
                activity.setContent {
                    val number by remember { mutableIntStateOf(++made) }
                    Column { Text("chat $number") }
                    AppDialog(onDismissRequest = {}, title = { Text("members") }, confirmButton = {})
                }
            }
            // Compose opens the dialog's window with a later frame.
            for (i in 1..100) {
                var open = false
                scenario.onActivity { open = dialogs(it).isNotEmpty() }
                if (open) break
                Thread.sleep(100)
            }
            scenario.onActivity { activity ->
                assertTrue("the dialog is open", dialogs(activity).isNotEmpty())
                cover.put()
            }
            // Android shows a window's own view again on each resume.
            scenario.moveToState(Lifecycle.State.CREATED)
            scenario.moveToState(Lifecycle.State.RESUMED)
            scenario.onActivity { activity ->
                assertTrue(cover.isUp)
                assertFalse("the screen", content(activity).isShown)
                assertTrue("the dialog", dialogs(activity).none { it.isShown })
                cover.lift()
                assertFalse(cover.isUp)
                assertTrue(content(activity).isShown)
                assertTrue(dialogs(activity).any { it.isShown })
                assertEquals("nothing was made again", 1, made)
            }
        }
    }

    @Test
    fun aDialogThatComesUnderTheCoverWaitsUntilItIsLifted() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            lateinit var cover: ReturnCover
            val due = mutableStateOf(false)
            scenario.onActivity { activity ->
                cover = ReturnCover(activity)
                activity.setContent {
                    CompositionLocalProvider(LocalReturnCover provides cover) {
                        Column { Text("chat") }
                        if (due.value) AppDialog(onDismissRequest = {}, title = { Text("new key") }, confirmButton = {})
                    }
                }
                cover.put()
                due.value = true
            }
            repeat(10) {
                Thread.sleep(100)
                scenario.onActivity { assertTrue("no window above the cover", dialogs(it).isEmpty()) }
            }
            scenario.onActivity { cover.lift() }
            var open = false
            for (i in 1..100) {
                scenario.onActivity { activity -> open = dialogs(activity).any { it.isShown } }
                if (open) break
                Thread.sleep(100)
            }
            assertTrue("it opens afterwards", open)
        }
    }
}

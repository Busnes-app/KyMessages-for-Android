package org.kysecurity.messages.ui

import android.app.Activity
import android.view.View
import android.view.inspector.WindowInspector
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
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
                    AlertDialog(onDismissRequest = {}, title = { Text("members") }, confirmButton = {})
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
}

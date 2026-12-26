package org.kysecurity.messages.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.view.View
import android.view.inspector.WindowInspector
import androidx.compose.material3.AlertDialog
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf

/**
 * Hides everything an activity shows, its open dialogs too, without closing any of it: what was
 * typed or scrolled is still there when the cover is lifted. A dialog that is due meanwhile opens
 * then ([AppDialog]). Main thread only.
 */
class ReturnCover(private val activity: Activity) {
    private val hidden = mutableListOf<View>()

    var isUp by mutableStateOf(false)
        private set

    fun put() {
        isUp = true
        // The content, not the window's own view: Android shows that one again on every resume.
        val content = activity.findViewById<View>(android.R.id.content)
        // Dialogs and menus are windows of their own.
        val others = WindowInspector.getGlobalWindowViews()
            .filter { it !== activity.window.decorView && it.context.belongsTo(activity) }
        for (view in others + content) {
            if (view.visibility != View.VISIBLE) continue
            view.visibility = View.INVISIBLE
            hidden += view
        }
    }

    fun lift() {
        hidden.forEach { it.visibility = View.VISIBLE }
        hidden.clear()
        isUp = false
    }

    private tailrec fun Context.belongsTo(activity: Activity): Boolean = when {
        this === activity -> true
        this is ContextWrapper && baseContext != null -> baseContext.belongsTo(activity)
        else -> false
    }
}

/** The cover of the activity a screen belongs to. */
val LocalReturnCover = staticCompositionLocalOf<ReturnCover?> { null }

/**
 * Every dialog of the app. [ReturnCover.put] hides the windows that exist, and a new one would lie above
 * the cover, so a dialog that comes while it is up waits. One that was open stays, with what was typed.
 */
@Composable
fun AppDialog(
    onDismissRequest: () -> Unit,
    confirmButton: @Composable () -> Unit,
    dismissButton: @Composable (() -> Unit)? = null,
    title: @Composable (() -> Unit)? = null,
    text: @Composable (() -> Unit)? = null,
) {
    var opened by remember { mutableStateOf(false) }
    if (LocalReturnCover.current?.isUp != true) opened = true
    if (!opened) return
    AlertDialog(onDismissRequest = onDismissRequest, confirmButton = confirmButton, dismissButton = dismissButton, title = title, text = text)
}

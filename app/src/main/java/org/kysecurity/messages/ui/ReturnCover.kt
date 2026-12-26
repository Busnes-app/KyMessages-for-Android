package org.kysecurity.messages.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.view.View
import android.view.inspector.WindowInspector
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue

/**
 * Hides everything an activity shows, its open dialogs too, without closing any of it: what was
 * typed or scrolled is still there when the cover is lifted. Main thread only.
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

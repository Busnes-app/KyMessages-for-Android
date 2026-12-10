package org.kysecurity.messages

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import org.kysecurity.messages.core.keyring.KeyringUiState

/**
 * Verified HTTPS App Link receiver for `https://<host>/auth/android/callback` (spec §2.3 step 6).
 *
 * Security invariants:
 * - Declared `exported="true"`, `launchMode="singleTask"`, `excludeFromRecents="true"`,
 *   `noHistory="true"` with `autoVerify="true"` HTTPS App Link intent filter ONLY (never a custom
 *   URL scheme for `#kh=`).
 * - Always copies `incoming?.dataString` and immediately scrubs `incoming?.data = null` and
 *   `setIntent(Intent())` BEFORE any early return (blank URI, null application, or wrong/idle
 *   `state`) so `#kh=` never lingers on the Activity's Intent.
 * - Hands the URI in memory to the keyring lifecycle, which checks `state` in constant time
 *   before touching the live seed (export-DoS guard). Never copies `#kh=` into Intent extras,
 *   Bundle, SavedStateHandle, logs, or disk.
 */
class KeyringCallbackActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        if (!BuildConfig.ALLOW_SCREENSHOTS) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        window.setHideOverlayWindows(true)
        super.onCreate(savedInstanceState)
        handleIncomingIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(incoming: Intent?) {
        val rawUri = incoming?.dataString
        // Scrub URI & fragment unconditionally BEFORE any early return so `#kh=` never remains
        // on the incoming Intent or Activity Intent on wrong-state or idle callbacks.
        incoming?.data = null
        setIntent(Intent())

        val app = application as? KyMessagesApp
        if (app == null || rawUri.isNullOrBlank()) {
            finish()
            return
        }
        // Only bring the app forward while a sign-in waits; the lifecycle ignores a
        // mismatched state without touching the live seed (export-DoS guard).
        val waiting = app.keyring.state.value.let {
            it is KeyringUiState.AwaitingBrowser || it is KeyringUiState.BrowserPicker || it is KeyringUiState.NoCallback
        }
        app.keyring.deliverCallback(rawUri)
        if (!waiting) {
            finish()
            return
        }
        val bringToFront = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        startActivity(bringToFront)
        finish()
    }
}

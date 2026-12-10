package org.kysecurity.messages

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity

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
 * - Checks constant-time `state` against the active pending flow BEFORE touching or wiping any
 *   live seed (export-DoS guard), and hands the parsed callback in memory to
 *   [org.kysecurity.messages.core.keyring.KeyringHandoffCoordinator] — never copies `#kh=` into
 *   Intent extras, Bundle, SavedStateHandle, logs, or disk.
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
        // State-mismatch DoS guard: ignore forged/unsolicited intents WITHOUT wiping the live seed.
        if (!app.keyringCoordinator.matchesActiveState(rawUri)) {
            finish()
            return
        }

        app.keyringCoordinator.deliverCallback(rawUri)
        val bringToFront = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        startActivity(bringToFront)
        finish()
    }
}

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
 * - Checks constant-time `state` against the active pending flow BEFORE touching or wiping any
 *   live seed (export-DoS guard).
 * - Immediately strips `intent.data = null` and `setIntent(Intent())` before handing the parsed
 *   callback to the in-memory [org.kysecurity.messages.core.keyring.KeyringHandoffCoordinator] — never
 *   copies `#kh=` into Intent extras, Bundle, SavedStateHandle, logs, or disk.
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
        val app = application as? KyMessagesApp
        val rawUri = incoming?.dataString
        if (app == null || rawUri.isNullOrBlank()) {
            finish()
            return
        }
        // State-mismatch DoS guard: ignore forged/unsolicited intents WITHOUT wiping the live seed.
        if (!app.keyringCoordinator.matchesActiveState(rawUri)) {
            finish()
            return
        }
        // Strip URI & fragment immediately from Activity process memory before any work.
        incoming.data = null
        setIntent(Intent())

        app.keyringCoordinator.deliverCallback(rawUri)
        val bringToFront = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        startActivity(bringToFront)
        finish()
    }
}

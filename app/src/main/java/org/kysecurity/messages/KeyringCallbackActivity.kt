package org.kysecurity.messages

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch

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
 *   before touching the live seed, and brings `MainActivity` forward only for an accepted
 *   callback (export-DoS guard). Never copies `#kh=` into Intent extras, Bundle,
 *   SavedStateHandle, logs, or disk.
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
        // Bring the app forward only once the lifecycle has accepted the callback. A forged or
        // stale one is ignored without touching the live seed, and the app stays where it was,
        // so MainActivity's resume can't consume the real pending sign-in (export-DoS guard).
        val verdict = app.keyring.deliverCallback(rawUri)
        lifecycleScope.launch {
            if (verdict.await()) {
                startActivity(
                    Intent(this@KeyringCallbackActivity, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
                )
            }
            finish()
        }
    }
}

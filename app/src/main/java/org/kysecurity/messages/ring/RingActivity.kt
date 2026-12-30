package org.kysecurity.messages.ring

import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.launch
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.KyMessagesApp
import org.kysecurity.messages.MainActivity
import org.kysecurity.messages.R
import org.kysecurity.messages.core.ring.RingScreen

/**
 * Full-screen & Answer UI for incoming calls (`2026-12-11-android-call-ringing-design.md` §5.2, §5.5).
 *
 * Security invariants:
 * - Not exported (`exported="false"`), `directBootAware="false"`.
 * - `FLAG_SECURE` always set in production (kept out of screenshots and recents).
 * - While `KeyguardManager.isKeyguardLocked()` is true, renders a strictly content-free state:
 *   "Incoming call", Answer, and Decline — NEVER caller name, room, or guest notice.
 * - Caller, room, and guest warning appear ONLY after `requestDismissKeyguard` succeeds or once
 *   the keyguard is unlocked. The keyguard is re-read on every new intent, start, resume, focus
 *   change and unlock, and the caller is hidden again when the screen goes off or stops.
 * - Closes by itself as soon as its ring is over ([RingScreen.awaitRingEnd]).
 */
class RingActivity : ComponentActivity() {

    private val screen = RingScreen(
        activeRing = { (application as? KyMessagesApp)?.ringController?.activeRingForHandle(it) },
        isKeyguardLocked = { getSystemService(KeyguardManager::class.java)?.isKeyguardLocked },
    )

    /** The phone can lock or unlock behind this screen without a lifecycle or focus change. */
    private val lockReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == Intent.ACTION_SCREEN_OFF) screen.hideCaller() else screen.refreshKeyguard()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        if (!BuildConfig.ALLOW_SCREENSHOTS) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        window.setHideOverlayWindows(true)
        setShowWhenLocked(true)
        setTurnScreenOn(true)
        super.onCreate(savedInstanceState)

        val app = application as? KyMessagesApp
        val initialSnap = app?.sessionOwner?.current()
        if (app == null || initialSnap == null || !initialSnap.isActive || !showRing(intent)) {
            finish()
            return
        }
        val startedEpoch = initialSnap.accessEpoch
        lifecycleScope.launch {
            app.sessionOwner.snapshot.collect { snap ->
                if (!snap.isActive || snap.accessEpoch != startedEpoch) {
                    screen.show(null)
                    finish()
                }
            }
        }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                screen.awaitRingEnd(app.ringController.endedRingEvents)
                finish()
            }
        }

        if (intent.getBooleanExtra(RingNotificationManager.EXTRA_AUTO_ANSWER, false)) {
            beginAnswerFlow()
        }

        setContent {
            val unlocked by screen.showCaller.collectAsState()
            val record by screen.record.collectAsState()
            if (record == null) {
                finish()
                return@setContent
            }
            val current = record!!
            Surface(
                modifier = Modifier.fillMaxSize(),
                color = MaterialTheme.colorScheme.background,
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(32.dp),
                    verticalArrangement = Arrangement.SpaceBetween,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Spacer(modifier = Modifier.height(48.dp))
                        // Content-free while locked (§5.5): never show caller name or guest notice.
                        // On hosted never: the name is only the server's word.
                        val title = if (unlocked && !app.isHostedAccount() && current.callerName.isNotBlank()) {
                            current.callerName
                        } else {
                            stringResource(R.string.incoming_call_generic_title)
                        }
                        Text(text = title, style = MaterialTheme.typography.headlineMedium)
                        if (unlocked) {
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(
                                text = if (current.video) {
                                    stringResource(R.string.incoming_video_call_subtitle)
                                } else {
                                    stringResource(R.string.incoming_audio_call_subtitle)
                                },
                                style = MaterialTheme.typography.bodyLarge,
                            )
                            if (current.guests) {
                                Spacer(modifier = Modifier.height(16.dp))
                                Text(
                                    text = stringResource(R.string.incoming_call_guests_warning),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceEvenly,
                    ) {
                        OutlinedButton(onClick = ::declineCurrentRing) {
                            Text(text = stringResource(R.string.action_decline))
                        }
                        Button(
                            onClick = ::beginAnswerFlow,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.primary,
                            ),
                        ) {
                            Text(text = stringResource(R.string.action_answer))
                        }
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (!showRing(intent)) {
            finish()
        } else if (intent.getBooleanExtra(RingNotificationManager.EXTRA_AUTO_ANSWER, false)) {
            beginAnswerFlow()
        }
    }

    override fun onStart() {
        super.onStart()
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF).apply { addAction(Intent.ACTION_USER_PRESENT) }
        ContextCompat.registerReceiver(this, lockReceiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
        if (!accessOpen()) {
            screen.show(null)
            finish()
            return
        }
        screen.refreshKeyguard()
    }

    override fun onResume() {
        super.onResume()
        screen.refreshKeyguard()
        if (!screen.recheck() || !accessOpen()) finish()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        screen.refreshKeyguard()
    }

    override fun onStop() {
        unregisterReceiver(lockReceiver)
        screen.hideCaller()
        super.onStop()
    }

    private fun accessOpen() = (application as? KyMessagesApp)?.sessionOwner?.current()?.isActive == true

    private fun showRing(incoming: Intent?): Boolean =
        screen.show(incoming?.getStringExtra(RingNotificationManager.EXTRA_RING_HANDLE))

    private fun declineCurrentRing() {
        val handle = screen.handle ?: return finish()
        val app = application as? KyMessagesApp
        app?.ringController?.onDeclineByHandle(handle)
        finish()
    }

    private fun beginAnswerFlow() {
        val handle = screen.handle ?: return finish()
        val app = application as? KyMessagesApp ?: return finish()
        val record = app.ringController.activeRingForHandle(handle) ?: return finish()

        // A phone that can't say counts as locked, and there is no way to ask for the unlock.
        val km = getSystemService(KeyguardManager::class.java) ?: return finish()
        if (km.isKeyguardLocked) {
            km.requestDismissKeyguard(
                this,
                object : KeyguardManager.KeyguardDismissCallback() {
                    override fun onDismissSucceeded() {
                        screen.refreshKeyguard()
                        val answered = screen.answerAfterUnlock(handle, record.ringId) {
                            app.ringController.onAnswerByHandle(it) != null
                        }
                        if (answered) {
                            handOffToMainActivity()
                        } else if (!screen.recheck()) {
                            finish()
                        }
                    }

                    override fun onDismissCancelled() = onNotUnlocked()

                    override fun onDismissError() = onNotUnlocked()

                    /** Spec §5.4: cancelled unlock keeps ringing and rotates the handle. */
                    private fun onNotUnlocked() {
                        val newHandle = app.ringController.onUnlockCancelled(record.ringId)
                        if (newHandle != null) screen.onHandleRotated(record.ringId, newHandle)
                        // A second ring may have replaced this one while the unlock prompt was up.
                        if (!screen.recheck()) finish()
                    }
                },
            )
        } else {
            if (app.ringController.onAnswerByHandle(handle) != null) {
                handOffToMainActivity()
            } else {
                finish()
            }
        }
    }

    private fun handOffToMainActivity() {
        startActivity(
            Intent(this, MainActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
        )
        finish()
    }
}

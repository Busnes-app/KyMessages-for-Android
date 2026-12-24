package org.kysecurity.messages.ring

import android.app.KeyguardManager
import android.content.Intent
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
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.KyMessagesApp
import org.kysecurity.messages.MainActivity
import org.kysecurity.messages.R
import org.kysecurity.messages.core.ring.ActiveRingRecord

/**
 * Full-screen & Answer UI for incoming calls (`2026-12-11-android-call-ringing-design.md` §5.2, §5.5).
 *
 * Security invariants:
 * - Not exported (`exported="false"`), `directBootAware="false"`.
 * - `FLAG_SECURE` always set in production (kept out of screenshots and recents).
 * - While `KeyguardManager.isKeyguardLocked()` is true, renders a strictly content-free state:
 *   "Incoming call", Answer, and Decline — NEVER caller name, room, or guest notice.
 * - Caller, room, and guest warning appear ONLY after `requestDismissKeyguard` succeeds or once
 *   the keyguard is unlocked.
 */
class RingActivity : ComponentActivity() {

    private val currentHandle = MutableStateFlow<String?>(null)
    private val keyguardUnlocked = MutableStateFlow(false)
    private val activeRecord = MutableStateFlow<ActiveRingRecord?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        if (!BuildConfig.ALLOW_SCREENSHOTS) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        window.setHideOverlayWindows(true)
        setShowWhenLocked(true)
        setTurnScreenOn(true)
        super.onCreate(savedInstanceState)

        updateFromIntent(intent)
        val app = application as? KyMessagesApp
        val initialSnap = app?.sessionOwner?.snapshot?.value
        if (app == null || activeRecord.value == null || initialSnap == null || !initialSnap.isActive) {
            activeRecord.value = null
            finish()
            return
        }
        val startedEpoch = initialSnap.accessEpoch
        lifecycleScope.launch {
            app.sessionOwner.snapshot.collect { snap ->
                if (!snap.isActive || snap.accessEpoch != startedEpoch) {
                    activeRecord.value = null
                    finish()
                }
            }
        }

        val km = getSystemService(KeyguardManager::class.java)
        keyguardUnlocked.value = km?.isKeyguardLocked != true

        if (intent.getBooleanExtra(RingNotificationManager.EXTRA_AUTO_ANSWER, false)) {
            beginAnswerFlow()
        }

        setContent {
            val unlocked by keyguardUnlocked.collectAsState()
            val record by activeRecord.collectAsState()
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
                        val title = if (unlocked && current.callerName.isNotBlank()) {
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
        updateFromIntent(intent)
        if (activeRecord.value == null) {
            finish()
        } else if (intent.getBooleanExtra(RingNotificationManager.EXTRA_AUTO_ANSWER, false)) {
            beginAnswerFlow()
        }
    }

    override fun onResume() {
        super.onResume()
        val km = getSystemService(KeyguardManager::class.java)
        keyguardUnlocked.value = km?.isKeyguardLocked != true
        val handle = currentHandle.value
        val app = application as? KyMessagesApp
        if (handle == null || app?.ringController?.activeRingForHandle(handle) == null) {
            finish()
        }
    }

    private fun updateFromIntent(incoming: Intent?) {
        val handle = incoming?.getStringExtra(RingNotificationManager.EXTRA_RING_HANDLE)
        currentHandle.value = handle
        val app = application as? KyMessagesApp
        activeRecord.value = handle?.let { app?.ringController?.activeRingForHandle(it) }
    }

    private fun declineCurrentRing() {
        val handle = currentHandle.value ?: return finish()
        val app = application as? KyMessagesApp
        app?.ringController?.onDeclineByHandle(handle)
        finish()
    }

    private fun beginAnswerFlow() {
        val handle = currentHandle.value ?: return finish()
        val app = application as? KyMessagesApp ?: return finish()
        val record = app.ringController.activeRingForHandle(handle) ?: return finish()

        val km = getSystemService(KeyguardManager::class.java)
        if (km?.isKeyguardLocked == true) {
            km.requestDismissKeyguard(
                this,
                object : KeyguardManager.KeyguardDismissCallback() {
                    override fun onDismissSucceeded() {
                        keyguardUnlocked.value = true
                        if (app.ringController.onAnswerByHandle(handle) != null) {
                            handOffToMainActivity()
                        } else {
                            finish()
                        }
                    }

                    override fun onDismissCancelled() {
                        // Spec §5.4: cancelled unlock keeps ringing and rotates the handle.
                        val newHandle = app.ringController.onUnlockCancelled(record.ringId)
                        if (newHandle != null) {
                            currentHandle.value = newHandle
                            activeRecord.value = app.ringController.activeRingForHandle(newHandle)
                        } else {
                            finish()
                        }
                    }

                    override fun onDismissError() {
                        val newHandle = app.ringController.onUnlockCancelled(record.ringId)
                        if (newHandle != null) {
                            currentHandle.value = newHandle
                            activeRecord.value = app.ringController.activeRingForHandle(newHandle)
                        } else {
                            finish()
                        }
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

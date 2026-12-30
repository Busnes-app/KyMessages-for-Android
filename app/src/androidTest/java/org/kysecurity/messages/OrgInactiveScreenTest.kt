package org.kysecurity.messages

import android.view.accessibility.AccessibilityNodeInfo
import androidx.activity.compose.setContent
import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.core.keyring.AuthResponseClassifier
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.messages.core.keyring.SessionShellGate
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount
import org.kysecurity.messages.ui.KeyringLockScreen
import java.util.concurrent.atomic.AtomicInteger

/** A suspended organization says so and offers to try again, never a sign-in that ends the kept session. Also what the screen says while it waits. */
@RunWith(AndroidJUnit4::class)
class OrgInactiveScreenTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = instrumentation.targetContext

    private fun account(hosted: Boolean, reason: String?) = StoredAccount(
        origin = "https://chat.example.test",
        pin = null,
        authMode = AuthMode.SESSION,
        userId = "u-1",
        username = "alice",
        displayName = "Alice",
        role = "user",
        orgId = "org-1",
        sessionToken = "tok",
        deviceName = "TestPhone",
        hostedKeyring = hosted,
        reauthRequired = true,
        pauseReason = reason,
    )

    private fun show(hosted: Boolean, reason: String?, retries: AtomicInteger, check: () -> Unit) {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity { activity ->
                activity.setContent {
                    KeyringLockScreen(
                        account = account(hosted, reason),
                        gate = if (hosted) SessionShellGate.KEYRING_LOCKED else SessionShellGate.SESSION_PAUSED,
                        keyringState = if (hosted) {
                            KeyringUiState.Locked(
                                reason = "paused",
                                origin = "https://chat.example.test",
                                host = "chat.example.test",
                                allowRetry = reason != AuthResponseClassifier.ORG_NOT_ACTIVE,
                                errorCode = reason,
                            )
                        } else {
                            KeyringUiState.Idle
                        },
                        hasCachedSubkey = true,
                        onRetryPausedConnection = { retries.incrementAndGet() },
                        onUnlockWithDeviceLock = {},
                        onReauthenticate = {},
                        onPickBrowser = {},
                        onOpenInstallUrl = {},
                        onOpenAppLinkSettings = {},
                        onOpenSettings = {},
                        onSignOut = {},
                    )
                }
            }
            check()
        }
    }

    private val signInTexts = listOf(
        app.getString(R.string.session_paused_sign_in_again),
        app.getString(R.string.keyring_unlock_button, BuildConfig.ACCOUNT_BRAND_NAME),
    )

    @Test
    fun aSuspendedOrganizationOffersOnlyToTryAgain() {
        for (hosted in listOf(true, false)) {
            val retries = AtomicInteger()
            show(hosted, AuthResponseClassifier.ORG_NOT_ACTIVE, retries) {
                await(app.getString(R.string.session_org_inactive_title))
                assertNotNull(find(app.getString(R.string.session_org_inactive_body)))
                assertNotNull(find(app.getString(R.string.action_sign_out)))
                for (text in signInTexts) assertNull("hosted=$hosted: $text", find(text))
                var button: AccessibilityNodeInfo? = await(app.getString(R.string.keyring_try_again))
                while (button != null && !button.isClickable) button = button.parent
                button!!.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                instrumentation.waitForIdleSync()
                assertEquals(1, retries.get())
            }
        }
    }

    @Test
    fun anUnconfirmedSessionOffersOnlyToTryAgain() {
        val retries = AtomicInteger()
        show(hosted = true, reason = KeyringLifecycle.UNCONFIRMED_ERROR_CODE, retries) {
            await(app.getString(R.string.session_unconfirmed_title))
            assertNotNull(find(app.getString(R.string.session_unconfirmed_body)))
            for (text in signInTexts) assertNull(text, find(text))
            var button: AccessibilityNodeInfo? = await(app.getString(R.string.keyring_try_again))
            while (button != null && !button.isClickable) button = button.parent
            button!!.performAction(AccessibilityNodeInfo.ACTION_CLICK)
            instrumentation.waitForIdleSync()
            assertEquals(1, retries.get())
        }
    }

    @Test
    fun anEndedSessionStillOffersToSignIn() {
        for ((hosted, reason, text) in listOf(
            Triple(false, "session_expired", signInTexts[0]),
            Triple(true, "reauth_required", signInTexts[1]),
        )) {
            show(hosted, reason, AtomicInteger()) {
                await(text)
                assertNull(reason, find(app.getString(R.string.session_org_inactive_title)))
            }
        }
    }

    @Test
    fun aRunningRestoreSaysSoInPlaceOfTheUnlockText() {
        val restore = app.getString(R.string.restore_running)
        val unlock = app.getString(R.string.keyring_unlocking_body)
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            for ((restoring, shown, hidden) in listOf(Triple(false, unlock, restore), Triple(true, restore, unlock))) {
                scenario.onActivity { activity ->
                    activity.setContent {
                        KeyringLockScreen(
                            account = account(hosted = true, reason = null),
                            gate = SessionShellGate.KEYRING_UNLOCKING,
                            keyringState = KeyringUiState.Unlocking,
                            hasCachedSubkey = true,
                            restoring = restoring,
                            onUnlockWithDeviceLock = {},
                            onReauthenticate = {},
                            onPickBrowser = {},
                            onOpenInstallUrl = {},
                            onOpenAppLinkSettings = {},
                            onOpenSettings = {},
                            onSignOut = {},
                        )
                    }
                }
                await(shown)
                assertNull(find(hidden))
            }
        }
    }

    private fun find(text: String): AccessibilityNodeInfo? =
        instrumentation.uiAutomation.rootInActiveWindow?.let { walk(it, text) }

    private fun walk(node: AccessibilityNodeInfo, text: String): AccessibilityNodeInfo? {
        if (node.text?.toString() == text) return node
        for (i in 0 until node.childCount) node.getChild(i)?.let { child -> walk(child, text)?.let { return it } }
        return null
    }

    private fun await(text: String): AccessibilityNodeInfo {
        repeat(50) {
            instrumentation.waitForIdleSync()
            find(text)?.let { return it }
            Thread.sleep(100)
        }
        error("'$text' never appeared")
    }
}

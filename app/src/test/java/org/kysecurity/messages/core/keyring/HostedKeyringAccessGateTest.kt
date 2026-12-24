package org.kysecurity.messages.core.keyring

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle

class HostedKeyringAccessGateTest {
    @Test
    fun hostedAccountBlockedUntilKeyringReadyAcrossEveryLockedAndPendingState() {
        val unlockingStates = listOf(
            KeyringUiState.Idle,
            KeyringUiState.Starting,
            KeyringUiState.Exchanging,
            KeyringUiState.Unlocking,
            KeyringUiState.AwaitingBrowser("https://chat.krotri.app", "https://id.krotri.app/oauth/authorize", "com.android.chrome", false),
            KeyringUiState.StepUpRequired("https://chat.krotri.app"),
        )
        for (state in unlockingStates) {
            assertEquals(
                "Hosted account must stay gated in KEYRING_UNLOCKING for $state",
                SessionShellGate.KEYRING_UNLOCKING,
                HostedKeyringAccessGate.evaluate(hostedKeyring = true, unverifiedBuild = false, keyringState = state),
            )
            assertFalse(
                "Background sync must be blocked for hosted $state",
                HostedKeyringAccessGate.allowBackgroundSync(hostedKeyring = true, unverifiedBuild = false, keyringState = state),
            )
        }

        val lockedStates = listOf(
            KeyringUiState.Locked(reason = "Encryption keys are locked on this device."),
            KeyringUiState.Locked(reason = "Confirm your device lock.", requiresDeviceAuth = true),
            KeyringUiState.Locked(reason = "Legacy identity.", allowRetry = false, errorCode = KeyringLifecycle.LEGACY_KEY_ERROR_CODE),
            KeyringUiState.NoCallback("https://chat.krotri.app", fresh = false),
            KeyringUiState.UnverifiedBuild("https://chat.krotri.app", "chat.krotri.app"),
            KeyringUiState.LinkHandlingDisabled("https://chat.krotri.app", "chat.krotri.app", "org.kysecurity.messages"),
            KeyringUiState.BrowserPicker("https://chat.krotri.app", "https://id.krotri.app/oauth/authorize", emptyList()),
            KeyringUiState.BrowserInstallRequired(emptyList(), "https://chat.krotri.app"),
        )
        for (state in lockedStates) {
            assertEquals(
                "Hosted account must stay gated in KEYRING_LOCKED for $state",
                SessionShellGate.KEYRING_LOCKED,
                HostedKeyringAccessGate.evaluate(hostedKeyring = true, unverifiedBuild = false, keyringState = state),
            )
            assertFalse(
                "Background sync must be blocked for hosted $state",
                HostedKeyringAccessGate.allowBackgroundSync(hostedKeyring = true, unverifiedBuild = false, keyringState = state),
            )
        }

        // Unverified build stays locked even if state were Ready.
        assertEquals(
            SessionShellGate.KEYRING_LOCKED,
            HostedKeyringAccessGate.evaluate(hostedKeyring = true, unverifiedBuild = true, keyringState = KeyringUiState.Ready(0)),
        )
        assertFalse(
            HostedKeyringAccessGate.allowBackgroundSync(hostedKeyring = true, unverifiedBuild = true, keyringState = KeyringUiState.Ready(0)),
        )

        // ONLY Ready with verified build unlocks the app shell and background sync.
        assertEquals(
            SessionShellGate.ALLOW_APP_SHELL,
            HostedKeyringAccessGate.evaluate(hostedKeyring = true, unverifiedBuild = false, keyringState = KeyringUiState.Ready(2)),
        )
        assertTrue(
            HostedKeyringAccessGate.allowBackgroundSync(hostedKeyring = true, unverifiedBuild = false, keyringState = KeyringUiState.Ready(2)),
        )
    }

    @Test
    fun selfHostedNonKeyringAccountAlwaysAllowsAppShellUnchanged() {
        val states = listOf(
            KeyringUiState.Idle,
            KeyringUiState.Locked("locked"),
            KeyringUiState.UnverifiedBuild("https://chat.example", "chat.example"),
            KeyringUiState.Ready(0),
        )
        for (state in states) {
            assertEquals(
                "Self-hosted account must bypass keyring gate when not paused for $state",
                SessionShellGate.ALLOW_APP_SHELL,
                HostedKeyringAccessGate.evaluate(hostedKeyring = false, unverifiedBuild = true, keyringState = state),
            )
            assertTrue(
                "Self-hosted account background sync must remain unchanged when not paused for $state",
                HostedKeyringAccessGate.allowBackgroundSync(hostedKeyring = false, unverifiedBuild = true, keyringState = state),
            )
            assertEquals(
                "Paused self-hosted account must be blocked behind SESSION_PAUSED",
                SessionShellGate.SESSION_PAUSED,
                HostedKeyringAccessGate.evaluate(
                    hostedKeyring = false,
                    unverifiedBuild = false,
                    keyringState = state,
                    reauthRequired = true,
                ),
            )
            assertFalse(
                "Paused self-hosted account must block background sync, notifications, and deep links",
                HostedKeyringAccessGate.allowBackgroundSync(
                    hostedKeyring = false,
                    unverifiedBuild = false,
                    keyringState = state,
                    reauthRequired = true,
                ),
            )
        }
    }
}

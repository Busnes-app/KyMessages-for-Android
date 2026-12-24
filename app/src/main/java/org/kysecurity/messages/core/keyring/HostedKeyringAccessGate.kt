package org.kysecurity.messages.core.keyring

/**
 * Gate decision controlling whether an authenticated account may construct `ChatEngine`,
 * open local E2EE/chat stores, start sync/calls/background polling, honor deep links or
 * notifications, or render chat/search UI.
 */
enum class SessionShellGate {
    /** Active non-keyring account (not paused), or hosted keyring account in [KeyringUiState.Ready]. */
    ALLOW_APP_SHELL,

    /** Hosted keyring account whose cached subkey unlock or sign-in handoff is currently in progress. */
    KEYRING_UNLOCKING,

    /** Hosted keyring account that is fail-closed locked until unlock or sign-out. */
    KEYRING_LOCKED,

    /** Ordinary account paused on an unconfirmed API auth rejection: data kept on disk, not shown. */
    SESSION_PAUSED,

    /** Account is in one-way sign-out awaiting server confirmation/queueing and local session removal. */
    SESSION_SIGNING_OUT,
}

/**
 * Single shared access gate for hosted keyring accounts (spec #422 §4, D1, D2) and paused
 * ordinary sessions (`reauthRequired`).
 *
 * Security invariant: whenever [evaluate] returns anything other than [SessionShellGate.ALLOW_APP_SHELL],
 * the app MUST NOT construct `ChatEngine`, open local E2EE/chat stores, start sync/push/calls,
 * open a room from a notification or deep link, or render any chat/search surface.
 */
object HostedKeyringAccessGate {
    fun evaluate(
        hostedKeyring: Boolean,
        unverifiedBuild: Boolean,
        keyringState: KeyringUiState,
        reauthRequired: Boolean = false,
        signingOut: Boolean = false,
    ): SessionShellGate {
        if (signingOut) return SessionShellGate.SESSION_SIGNING_OUT
        if (!hostedKeyring) {
            return if (reauthRequired) {
                SessionShellGate.SESSION_PAUSED
            } else {
                SessionShellGate.ALLOW_APP_SHELL
            }
        }
        if (unverifiedBuild) return SessionShellGate.KEYRING_LOCKED
        if (reauthRequired && keyringState is KeyringUiState.Ready) {
            return SessionShellGate.KEYRING_LOCKED
        }
        return when (keyringState) {
            is KeyringUiState.Ready -> SessionShellGate.ALLOW_APP_SHELL
            KeyringUiState.Idle,
            KeyringUiState.Starting,
            KeyringUiState.Exchanging,
            KeyringUiState.Unlocking,
            is KeyringUiState.AwaitingBrowser,
            is KeyringUiState.StepUpRequired,
            -> SessionShellGate.KEYRING_UNLOCKING
            is KeyringUiState.Locked,
            is KeyringUiState.NoCallback,
            is KeyringUiState.UnverifiedBuild,
            is KeyringUiState.LinkHandlingDisabled,
            is KeyringUiState.BrowserPicker,
            is KeyringUiState.BrowserInstallRequired,
            -> SessionShellGate.KEYRING_LOCKED
        }
    }

    fun allowBackgroundSync(
        hostedKeyring: Boolean,
        unverifiedBuild: Boolean,
        keyringState: KeyringUiState,
        reauthRequired: Boolean = false,
        signingOut: Boolean = false,
    ): Boolean = evaluate(
        hostedKeyring = hostedKeyring,
        unverifiedBuild = unverifiedBuild,
        keyringState = keyringState,
        reauthRequired = reauthRequired,
        signingOut = signingOut,
    ) == SessionShellGate.ALLOW_APP_SHELL
}

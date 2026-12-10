package org.kysecurity.messages.core.keyring

/**
 * Gate decision controlling whether an authenticated account may construct `ChatEngine`,
 * open local E2EE/chat stores, start sync/calls/background polling, or render chat/search UI.
 */
enum class SessionShellGate {
    /** Non-keyring (self-hosted / paired) account, or hosted keyring account in [KeyringUiState.Ready]. */
    ALLOW_APP_SHELL,

    /** Hosted keyring account whose cached subkey unlock or sign-in handoff is currently in progress. */
    KEYRING_UNLOCKING,

    /** Hosted keyring account that is fail-closed locked until unlock or sign-out. */
    KEYRING_LOCKED,
}

/**
 * Pure-Kotlin access gate for hosted keyring accounts (spec #422 §4, D1, D2).
 *
 * Security invariant: for hosted keyring accounts (`hostedKeyring == true`), the app MUST NOT
 * construct `ChatEngine`, open local E2EE/chat stores, start sync/push/calls, or render any
 * chat/search surface until `keyringState` reaches [KeyringUiState.Ready] (and `unverifiedBuild`
 * is `false`). Non-keyring (self-hosted) accounts always bypass this gate unchanged.
 */
object HostedKeyringAccessGate {
    fun evaluate(
        hostedKeyring: Boolean,
        unverifiedBuild: Boolean,
        keyringState: KeyringUiState,
    ): SessionShellGate {
        if (!hostedKeyring) return SessionShellGate.ALLOW_APP_SHELL
        if (unverifiedBuild) return SessionShellGate.KEYRING_LOCKED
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
    ): Boolean = evaluate(hostedKeyring, unverifiedBuild, keyringState) == SessionShellGate.ALLOW_APP_SHELL
}

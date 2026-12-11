package org.kysecurity.messages.core.keyring

/**
 * UI-observable state for the Wave 3 native Android keyring handoff and unlock lifecycle.
 */
sealed class KeyringUiState {
    data object Idle : KeyringUiState()

    data object Starting : KeyringUiState()

    data class BrowserPicker(
        val origin: String,
        val authorizeUrl: String,
        val browsers: List<AllowedBrowser>,
    ) : KeyringUiState()

    /** No allow-listed browser is installed; [origin] and [fresh] let the user retry after installing one. */
    data class BrowserInstallRequired(
        val candidates: List<InstallCandidate>,
        val origin: String,
        val fresh: Boolean = false,
    ) : KeyringUiState()

    /** [fresh] is the requested freshness, kept so the retry after fixing the setting asks for it again. */
    data class LinkHandlingDisabled(
        val origin: String,
        val host: String,
        val packageName: String,
        val fresh: Boolean = false,
    ) : KeyringUiState()

    data class UnverifiedBuild(
        val origin: String,
        val host: String,
    ) : KeyringUiState()

    data class AwaitingBrowser(
        val origin: String,
        val authorizeUrl: String,
        val browserPackage: String,
        val fresh: Boolean,
    ) : KeyringUiState()

    /**
     * Shown when the user returns to the app from Custom Tabs without a matching callback arriving
     * (spec §2.3 step 6: "no callback, Try again"). Pending X-Wing seed has already been wiped.
     */
    data class NoCallback(
        val origin: String,
        val fresh: Boolean,
    ) : KeyringUiState()

    data object Exchanging : KeyringUiState()

    /** Opening the cached subkey and verifying the app's E2EE identity. */
    data object Unlocking : KeyringUiState()

    data class Ready(
        val restoredSessions: Int = 0,
    ) : KeyringUiState()

    /**
     * Triggered when `PUT /api/v1/keys/master` returns `403 reauthentication_required` (`e2eeFresh`)
     * on the first keyring provisioning attempt; callers re-run `/native/start` ONCE with `fresh=true`.
     */
    data class StepUpRequired(
        val origin: String,
    ) : KeyringUiState()

    /**
     * Fail-closed locked state: never regenerates an existing account key and never prompts for a
     * per-app passphrase on hosted keyring sessions.
     */
    data class Locked(
        val reason: String,
        val origin: String? = null,
        val host: String? = null,
        val isUnverifiedBuild: Boolean = false,
        val allowRetry: Boolean = true,
        val requiresDeviceAuth: Boolean = false,
        val errorCode: String? = null,
    ) : KeyringUiState()
}

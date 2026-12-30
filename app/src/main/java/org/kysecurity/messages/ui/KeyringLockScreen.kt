package org.kysecurity.messages.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.R
import org.kysecurity.messages.core.keyring.AllowedBrowser
import org.kysecurity.messages.core.keyring.AuthResponseClassifier
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.SessionShellGate
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.messages.storage.StoredAccount

/**
 * Full-screen fail-closed lock gate rendered for hosted keyring accounts whenever
 * [KeyringUiState] is not [KeyringUiState.Ready].
 *
 * Renders zero chat rooms, zero messages, zero search UI, and zero E2EE plaintext; offers only
 * unlock / re-authenticate, Settings (without opening E2EE/chat stores), and Sign out.
 */
@Composable
fun KeyringLockScreen(
    account: StoredAccount,
    gate: SessionShellGate,
    keyringState: KeyringUiState,
    hasCachedSubkey: Boolean,
    restoring: Boolean = false,
    hasUnsentDrafts: Boolean = false,
    onRetryPausedConnection: () -> Unit = {},
    onRetrySignOut: () -> Unit = {},
    onReauthenticatePaused: () -> Unit = {},
    onUnlockWithDeviceLock: () -> Unit,
    onReauthenticate: (fresh: Boolean) -> Unit,
    onPickBrowser: (AllowedBrowser) -> Unit,
    onOpenInstallUrl: (String) -> Unit,
    onOpenAppLinkSettings: (String) -> Unit,
    onOpenSettings: () -> Unit,
    onSignOut: () -> Unit,
) {
    Surface(
        modifier = Modifier
            .fillMaxSize()
            .testTag("keyring_lock_screen"),
        color = MaterialTheme.colorScheme.background,
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(24.dp),
            contentAlignment = Alignment.Center,
        ) {
            Card(
                modifier = Modifier
                    .widthIn(max = 440.dp)
                    .fillMaxWidth(),
                colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                        .padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Lock,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(40.dp),
                    )

                    val accountLabel = account.displayName.ifBlank { account.username }.ifBlank { account.origin }
                    if (accountLabel.isNotBlank()) {
                        Text(
                            text = accountLabel,
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                    }

                    if (gate == SessionShellGate.SESSION_SIGNING_OUT) {
                        Text(
                            text = stringResource(R.string.session_signing_out_title),
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.error,
                            textAlign = TextAlign.Center,
                        )
                        Text(
                            text = stringResource(R.string.session_signing_out_body),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                        Button(
                            onClick = onRetrySignOut,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.session_signing_out_retry))
                        }
                    } else if (orgInactive(account, gate, keyringState) || unconfirmed(keyringState)) {
                        val waiting = unconfirmed(keyringState)
                        Text(
                            text = stringResource(if (waiting) R.string.session_unconfirmed_title else R.string.session_org_inactive_title),
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.error,
                            textAlign = TextAlign.Center,
                        )
                        Text(
                            text = stringResource(if (waiting) R.string.session_unconfirmed_body else R.string.session_org_inactive_body),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                        Button(
                            onClick = onRetryPausedConnection,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.keyring_try_again))
                        }
                    } else if (gate == SessionShellGate.SESSION_PAUSED) {
                        Text(
                            text = stringResource(R.string.session_paused_title),
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.error,
                            textAlign = TextAlign.Center,
                        )
                        Text(
                            text = stringResource(R.string.session_paused_banner),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                        Button(
                            onClick = onReauthenticatePaused,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.session_paused_sign_in_again))
                        }
                        OutlinedButton(
                            onClick = onRetryPausedConnection,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.keyring_try_again))
                        }
                        if (hasUnsentDrafts) {
                            Text(
                                text = stringResource(R.string.keyring_unsent_drafts_account_switch_warning),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                textAlign = TextAlign.Center,
                            )
                        }
                    } else if (gate == SessionShellGate.KEYRING_UNLOCKING) {
                        Text(
                            text = stringResource(R.string.keyring_unlocking_title),
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        CircularProgressIndicator(modifier = Modifier.padding(vertical = 8.dp))
                        Text(
                            text = stringResource(if (restoring) R.string.restore_running else R.string.keyring_unlocking_body),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                        )
                    } else {
                        val hostLabel = KeyringOriginPolicy.hostOf(account.origin).orEmpty()
                            .ifBlank { KeyringOriginPolicy.hostOf(BuildConfig.HOSTED_ORIGIN).orEmpty() }

                        when {
                            account.keyringUnverifiedBuild || keyringState is KeyringUiState.UnverifiedBuild -> {
                                val host = (keyringState as? KeyringUiState.UnverifiedBuild)?.host
                                    ?.ifBlank { hostLabel } ?: hostLabel
                                Text(
                                    text = stringResource(R.string.keyring_unverified_build_title),
                                    style = MaterialTheme.typography.titleLarge,
                                    color = MaterialTheme.colorScheme.error,
                                    textAlign = TextAlign.Center,
                                )
                                Text(
                                    text = stringResource(
                                        R.string.keyring_unverified_build_body,
                                        host,
                                        BuildConfig.BRAND_NAME,
                                    ),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center,
                                )
                            }

                            keyringState is KeyringUiState.LinkHandlingDisabled -> {
                                Text(
                                    text = stringResource(R.string.keyring_link_handling_disabled_title),
                                    style = MaterialTheme.typography.titleLarge,
                                    color = MaterialTheme.colorScheme.error,
                                    textAlign = TextAlign.Center,
                                )
                                Text(
                                    text = stringResource(
                                        R.string.keyring_link_handling_disabled_body,
                                        keyringState.host,
                                        BuildConfig.BRAND_NAME,
                                    ),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center,
                                )
                                Button(
                                    onClick = { onOpenAppLinkSettings(keyringState.packageName) },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_open_link_settings))
                                }
                                OutlinedButton(
                                    onClick = { onReauthenticate(keyringState.fresh) },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_try_again))
                                }
                            }

                            keyringState is KeyringUiState.NoCallback -> {
                                Text(
                                    text = stringResource(R.string.keyring_no_callback_title),
                                    style = MaterialTheme.typography.titleLarge,
                                    color = MaterialTheme.colorScheme.error,
                                    textAlign = TextAlign.Center,
                                )
                                Text(
                                    text = stringResource(R.string.keyring_no_callback_body),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center,
                                )
                                Button(
                                    onClick = { onReauthenticate(keyringState.fresh) },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_try_again))
                                }
                            }

                            keyringState is KeyringUiState.BrowserPicker -> {
                                Text(
                                    text = stringResource(R.string.keyring_browser_picker_title),
                                    style = MaterialTheme.typography.titleLarge,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    textAlign = TextAlign.Center,
                                )
                                Text(
                                    text = stringResource(R.string.keyring_browser_picker_body),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center,
                                )
                                keyringState.browsers.forEach { browser ->
                                    Button(
                                        onClick = { onPickBrowser(browser) },
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(browser.displayName)
                                    }
                                }
                            }

                            keyringState is KeyringUiState.BrowserInstallRequired -> {
                                Text(
                                    text = stringResource(R.string.keyring_browser_install_title),
                                    style = MaterialTheme.typography.titleLarge,
                                    color = MaterialTheme.colorScheme.error,
                                    textAlign = TextAlign.Center,
                                )
                                Text(
                                    text = stringResource(R.string.keyring_browser_install_body),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center,
                                )
                                keyringState.candidates.forEach { candidate ->
                                    OutlinedButton(
                                        onClick = { onOpenInstallUrl(candidate.installUrl) },
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(stringResource(R.string.keyring_browser_install_action, candidate.displayName))
                                    }
                                }
                                Button(
                                    onClick = { onReauthenticate(keyringState.fresh) },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_try_again))
                                }
                            }

                            keyringState is KeyringUiState.Locked -> {
                                Text(
                                    text = stringResource(R.string.keyring_locked_title),
                                    style = MaterialTheme.typography.titleLarge,
                                    color = MaterialTheme.colorScheme.error,
                                    textAlign = TextAlign.Center,
                                )
                                Text(
                                    text = keyringState.reason,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    textAlign = TextAlign.Center,
                                )
                                if (keyringState.requiresDeviceAuth && hasCachedSubkey) {
                                    Button(
                                        onClick = onUnlockWithDeviceLock,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(stringResource(R.string.keyring_unlock_device_button))
                                    }
                                    if (keyringState.allowRetry) {
                                        OutlinedButton(
                                            onClick = { onReauthenticate(false) },
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text(stringResource(R.string.keyring_unlock_button, BuildConfig.ACCOUNT_BRAND_NAME))
                                        }
                                    }
                                } else if (keyringState.allowRetry) {
                                    Button(
                                        onClick = { onReauthenticate(false) },
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(stringResource(R.string.keyring_unlock_button, BuildConfig.ACCOUNT_BRAND_NAME))
                                    }
                                }
                                if (hasUnsentDrafts) {
                                    Text(
                                        text = stringResource(R.string.keyring_unsent_drafts_sign_out_warning),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        textAlign = TextAlign.Center,
                                    )
                                }
                            }

                            else -> {
                                Text(
                                    text = stringResource(R.string.keyring_locked_title),
                                    style = MaterialTheme.typography.titleLarge,
                                    color = MaterialTheme.colorScheme.error,
                                    textAlign = TextAlign.Center,
                                )
                                Button(
                                    onClick = { onReauthenticate(false) },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_unlock_button, BuildConfig.ACCOUNT_BRAND_NAME))
                                }
                            }
                        }
                    }

                    if (gate != SessionShellGate.SESSION_SIGNING_OUT) {
                        Spacer(modifier = Modifier.height(4.dp))

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            OutlinedButton(
                                onClick = onOpenSettings,
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(
                                    imageVector = Icons.Rounded.Settings,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp),
                                )
                                Spacer(modifier = Modifier.size(6.dp))
                                Text(stringResource(R.string.action_settings))
                            }
                            OutlinedButton(
                                onClick = onSignOut,
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(
                                    imageVector = Icons.AutoMirrored.Rounded.Logout,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp),
                                )
                                Spacer(modifier = Modifier.size(6.dp))
                                Text(stringResource(R.string.action_sign_out))
                            }
                        }
                    }
                }
            }
        }
    }
}

/** Whether the data can still be opened from this lock screen. Otherwise there is nothing to keep by staying signed in. */
internal fun hasWayBack(account: StoredAccount, gate: SessionShellGate, state: KeyringUiState, hasCachedSubkey: Boolean): Boolean = when {
    orgInactive(account, gate, state) || unconfirmed(state) -> true
    account.keyringUnverifiedBuild || state is KeyringUiState.UnverifiedBuild -> false
    state is KeyringUiState.Locked -> state.allowRetry || (state.requiresDeviceAuth && hasCachedSubkey)
    else -> true
}

/** The session is good and opens by itself, so the screen offers no new sign-in. */
private fun unconfirmed(state: KeyringUiState): Boolean =
    (state as? KeyringUiState.Locked)?.errorCode == KeyringLifecycle.UNCONFIRMED_ERROR_CODE

/** A suspended organization keeps its session, so the screen offers no new sign-in (it signs out first). */
private fun orgInactive(account: StoredAccount, gate: SessionShellGate, state: KeyringUiState): Boolean =
    if (gate == SessionShellGate.SESSION_PAUSED) {
        account.pauseReason == AuthResponseClassifier.ORG_NOT_ACTIVE
    } else {
        (state as? KeyringUiState.Locked)?.errorCode == AuthResponseClassifier.ORG_NOT_ACTIVE
    }

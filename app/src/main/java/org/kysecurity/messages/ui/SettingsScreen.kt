package org.kysecurity.messages.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.PendingQrVerification
import org.kysecurity.messages.R
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.QrVerificationJoin
import org.kysecurity.messages.core.crypto.QrVerificationOffer
import org.kysecurity.messages.core.crypto.QrVerificationPeer
import org.kysecurity.messages.core.crypto.RestoreResult
import androidx.compose.foundation.layout.Row
import androidx.compose.material3.Button
import androidx.compose.material3.Switch
import androidx.compose.ui.Alignment
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.compose.ui.platform.LocalContext
import org.kysecurity.messages.KyMessagesApp
import org.kysecurity.messages.ring.ChannelPush
import org.unifiedpush.android.connector.UnifiedPush

/**
 * Settings screen hosting Account, Phones & apps, Encryption & verification, Appearance, and About sections.
 * Per owner UI rules, these live inside Settings and never as top-level navigation items.
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun SettingsScreen(
    account: StoredAccount,
    crypto: CryptoEngine?,
    themeSelection: ThemeSelection,
    railOnRight: Boolean,
    pendingRecoveryKey: String?,
    onSetupIdentity: suspend () -> Unit,
    onAcknowledgeRecoveryKey: () -> Unit,
    pendingQrVerification: PendingQrVerification,
    onStartQrOffer: suspend () -> QrVerificationOffer,
    onPollQrPeer: suspend (QrVerificationOffer) -> QrVerificationPeer?,
    onApproveQrPeer: suspend (QrVerificationOffer, QrVerificationPeer) -> Unit,
    onJoinQrVerification: suspend (String) -> QrVerificationJoin,
    onPollFinishQrJoin: suspend (QrVerificationJoin) -> RestoreResult?,
    onCancelQrVerification: () -> Unit,
    scannedQrText: String?,
    onClearScannedQr: () -> Unit,
    onRequestScanQr: () -> Unit,
    onSelectTheme: (ThemeSelection) -> Unit,
    onSelectRailOnRight: (Boolean) -> Unit,
    keyringState: KeyringUiState = KeyringUiState.Idle,
    requireDeviceLockForKeyring: Boolean = false,
    onToggleRequireDeviceLockForKeyring: (Boolean) -> Unit = {},
    onUnlockKeyring: () -> Unit = {},
    onOpenUrl: (String) -> Unit = {},
    onExitDemo: (() -> Unit)? = null,
    onBack: () -> Unit,
) {
    val availablePairs = Themes.pairsForBrand(BuildConfig.BRAND_PROFILE)

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.settings_title)) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = stringResource(R.string.action_back),
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface,
                ),
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            val isDemo = account.authMode == AuthMode.DEMO
            SettingsCard(title = stringResource(R.string.settings_account)) {
                KeyValueRow(
                    label = stringResource(R.string.settings_server),
                    value = if (isDemo) stringResource(R.string.settings_demo_server) else account.origin,
                )
                KeyValueRow(
                    label = stringResource(R.string.signin_username_label),
                    value = account.displayName.ifBlank { account.username },
                )
                KeyValueRow(
                    label = stringResource(R.string.settings_auth_mode),
                    value = when (account.authMode) {
                        AuthMode.PAIRED_DEVICE -> "Paired device"
                        AuthMode.SESSION -> "Signed-in session"
                        AuthMode.DEMO -> stringResource(R.string.settings_demo_connection)
                    },
                )
                if (isDemo && onExitDemo != null) {
                    OutlinedButton(onClick = onExitDemo) {
                        Text(stringResource(R.string.settings_exit_demo))
                    }
                }
            }

            val accountPage = KeyringOriginPolicy.accountPageFor(account.origin, BuildConfig.IS_STAGING)
            if (accountPage != null && account.authMode != AuthMode.DEMO) {
                SettingsCard(title = stringResource(R.string.delete_hosted_account)) {
                    Text(
                        text = stringResource(R.string.delete_hosted_account_note),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    OutlinedButton(onClick = { onOpenUrl(accountPage) }) {
                        Text(stringResource(R.string.delete_hosted_account))
                    }
                }
            }

            SettingsCard(title = stringResource(R.string.settings_devices)) {
                KeyValueRow(
                    label = stringResource(R.string.settings_device_name),
                    value = account.deviceName.ifBlank { "Android" },
                )
                if (account.userId.isNotBlank()) {
                    KeyValueRow(
                        label = stringResource(R.string.settings_user_id),
                        value = account.userId,
                    )
                }
            }

            if (crypto != null) {
                EncryptionSettingsCard(
                    crypto = crypto,
                    pendingRecoveryKey = pendingRecoveryKey,
                    onSetupIdentity = onSetupIdentity,
                    onAcknowledgeRecoveryKey = onAcknowledgeRecoveryKey,
                    pendingQrVerification = pendingQrVerification,
                    onStartQrOffer = onStartQrOffer,
                    onPollQrPeer = onPollQrPeer,
                    onApproveQrPeer = onApproveQrPeer,
                    onJoinQrVerification = onJoinQrVerification,
                    onPollFinishQrJoin = onPollFinishQrJoin,
                    onCancelQrVerification = onCancelQrVerification,
                    onRequestScanQr = onRequestScanQr,
                    scannedQrText = scannedQrText,
                    onClearScannedQr = onClearScannedQr,
                    account = account,
                    keyringState = keyringState,
                    requireDeviceLockForKeyring = requireDeviceLockForKeyring,
                    onToggleRequireDeviceLockForKeyring = onToggleRequireDeviceLockForKeyring,
                    onUnlockKeyring = onUnlockKeyring,
                )
            } else if (account.hostedKeyring) {
                SettingsCard(title = stringResource(R.string.settings_encryption)) {
                    val lockedReason = when {
                        account.keyringUnverifiedBuild -> {
                            val host = KeyringOriginPolicy.hostOf(account.origin).orEmpty()
                                .ifBlank { KeyringOriginPolicy.hostOf(BuildConfig.HOSTED_ORIGIN).orEmpty() }
                            stringResource(R.string.keyring_unverified_build_body, host, BuildConfig.BRAND_NAME)
                        }
                        keyringState is KeyringUiState.Locked -> keyringState.reason
                        else -> stringResource(R.string.keyring_unlocking_body)
                    }
                    Text(
                        text = lockedReason,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.error,
                    )
                    val canRetryUnlock = !account.keyringUnverifiedBuild &&
                        (keyringState !is KeyringUiState.Locked || keyringState.allowRetry || keyringState.requiresDeviceAuth)
                    if (canRetryUnlock) {
                        Button(
                            onClick = onUnlockKeyring,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.keyring_unlock_button, BuildConfig.ACCOUNT_BRAND_NAME))
                        }
                    }
                    if (!account.keyringUnverifiedBuild) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(
                                modifier = Modifier.weight(1f).padding(end = 12.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.keyring_require_lock_title),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurface,
                                )
                                Text(
                                    text = stringResource(R.string.keyring_require_lock_summary),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            Switch(
                                checked = requireDeviceLockForKeyring,
                                onCheckedChange = onToggleRequireDeviceLockForKeyring,
                            )
                        }
                    }
                }
            } else {
                SettingsCard(title = stringResource(R.string.settings_encryption)) {
                    Text(
                        text = stringResource(R.string.e2ee_state_demo),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                }
            }

            SettingsCard(title = stringResource(R.string.settings_appearance)) {
                Text(
                    text = stringResource(R.string.settings_theme_pair),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    availablePairs.forEach { pair ->
                        FilterChip(
                            selected = themeSelection.pairId == pair.id,
                            onClick = { onSelectTheme(themeSelection.copy(pairId = pair.id)) },
                            label = { Text(pair.name) },
                        )
                    }
                }

                Text(
                    text = stringResource(R.string.settings_theme_mode),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    ThemeMode.entries.forEach { mode ->
                        FilterChip(
                            selected = themeSelection.mode == mode,
                            onClick = { onSelectTheme(themeSelection.copy(mode = mode)) },
                            label = { Text(mode.label) },
                        )
                    }
                }

                Text(
                    text = stringResource(R.string.settings_rail_side),
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    FilterChip(
                        selected = railOnRight,
                        onClick = { onSelectRailOnRight(true) },
                        label = { Text(stringResource(R.string.settings_rail_right)) },
                    )
                    FilterChip(
                        selected = !railOnRight,
                        onClick = { onSelectRailOnRight(false) },
                        label = { Text(stringResource(R.string.settings_rail_left)) },
                    )
                }
            }

            SettingsCard(title = stringResource(R.string.settings_calls)) {
                val context = LocalContext.current
                val app = context.applicationContext as? KyMessagesApp
                val canFullScreen = app?.ringNotificationManager?.canUseFullScreenIntent() ?: true
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && !canFullScreen) {
                    OutlinedButton(
                        onClick = {
                            runCatching {
                                context.startActivity(
                                    Intent(
                                        Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT,
                                        Uri.parse("package:${context.packageName}"),
                                    ),
                                )
                            }
                        },
                    ) {
                        Text(text = stringResource(R.string.settings_calls_fullscreen_button))
                    }
                }
                Text(
                    text = stringResource(R.string.settings_calls_no_push_note),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val isHostedOrigin = KeyringOriginPolicy.isPinnedHostedOrigin(account.origin, BuildConfig.IS_STAGING)
                val needsUnifiedPush = !ChannelPush.hasFirebase || !isHostedOrigin
                val availableDistributors = remember(needsUnifiedPush) {
                    if (needsUnifiedPush) {
                        runCatching { UnifiedPush.getDistributors(context) }.getOrDefault(emptyList())
                    } else {
                        emptyList()
                    }
                }
                if (needsUnifiedPush && UnifiedPush.getAckDistributor(context) == null) {
                    val distributor = availableDistributors.firstOrNull()
                    if (distributor != null) {
                        OutlinedButton(
                            onClick = {
                                (context.applicationContext as? org.kysecurity.messages.KyMessagesApp)
                                    ?.nativePushRegistrar
                                    ?.registerUnifiedPushDistributor(distributor)
                            },
                        ) {
                            Text(text = stringResource(R.string.settings_calls_unifiedpush_action))
                        }
                    } else {
                        Text(
                            text = stringResource(R.string.settings_calls_unifiedpush_install_hint),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }

            SettingsCard(title = stringResource(R.string.settings_about)) {
                Text(
                    text = BuildConfig.BRAND_NAME,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                KeyValueRow(
                    label = stringResource(R.string.settings_version),
                    value = BuildConfig.VERSION_NAME,
                )
                Text(
                    text = BuildConfig.OPERATOR_LINE,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun SettingsCard(
    title: String,
    content: @Composable () -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.primary,
            )
            content()
        }
    }
}

@Composable
private fun KeyValueRow(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

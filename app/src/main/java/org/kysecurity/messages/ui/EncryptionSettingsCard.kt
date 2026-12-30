package org.kysecurity.messages.ui

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.os.Build
import android.os.PersistableBundle
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.PendingQrVerification
import org.kysecurity.messages.R
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.IdentityNotFoundException
import org.kysecurity.messages.core.crypto.IdentityState
import org.kysecurity.messages.core.crypto.IdentityStatusSnapshot
import org.kysecurity.messages.core.crypto.NotVerifiedException
import org.kysecurity.messages.core.crypto.QrVerificationJoin
import org.kysecurity.messages.core.crypto.QrVerificationOffer
import org.kysecurity.messages.core.crypto.QrVerificationPeer
import org.kysecurity.messages.core.crypto.RestoreResult
import org.kysecurity.messages.core.crypto.VerificationCheckFailedException
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.storage.StoredAccount

@Composable
fun EncryptionSettingsCard(
    crypto: CryptoEngine,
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
    onRequestScanQr: () -> Unit,
    scannedQrText: String?,
    onClearScannedQr: () -> Unit,
    account: StoredAccount? = null,
    keyringState: KeyringUiState = KeyringUiState.Idle,
    requireDeviceLockForKeyring: Boolean = false,
    onToggleRequireDeviceLockForKeyring: (Boolean) -> Unit = {},
    onUnlockKeyring: () -> Unit = {},
) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    // null while a check runs and when one could not be finished: neither verified nor not verified.
    var status by remember(crypto) { mutableStateOf<IdentityStatusSnapshot?>(null) }
    var checkFailed by remember(crypto) { mutableStateOf(false) }
    val checks = remember(crypto) { AtomicInteger() }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var recoveryInput by remember { mutableStateOf("") }
    var qrInput by remember { mutableStateOf("") }
    val activeOffer = pendingQrVerification.offer
    val activePeer = pendingQrVerification.peer
    val activeJoin = pendingQrVerification.join

    /** Nothing of an earlier answer stays on screen, and only the newest check answers. */
    suspend fun check() {
        val mine = checks.incrementAndGet()
        status = null
        checkFailed = false
        val answer = try {
            withContext(Dispatchers.IO) { crypto.identityStatus() }
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            null
        }
        if (mine != checks.get()) return
        status = answer
        checkFailed = answer == null
    }

    /** Right after an action was refused because this device isn't verified, or may not be: show what holds now. */
    suspend fun checkAfter(e: Exception) {
        if (e is NotVerifiedException || e is VerificationCheckFailedException) check()
    }

    val restoreUnfinished by crypto.restoreUnfinished.collectAsState()
    val restoring by crypto.restoring.collectAsState()

    fun refresh() {
        busy = true
        error = null
        scope.launch {
            try {
                check()
            } finally {
                busy = false
            }
        }
    }

    LaunchedEffect(crypto, pendingRecoveryKey) { refresh() }
    // Beside the status, which doesn't wait for it.
    LaunchedEffect(crypto) {
        withContext(Dispatchers.IO) {
            if (crypto.backupFull.value) runCatching { crypto.flushBackup(retryRefused = true) }
        }
    }

    LaunchedEffect(scannedQrText) {
        if (!scannedQrText.isNullOrBlank()) {
            qrInput = scannedQrText
            onClearScannedQr()
        }
    }

    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(
                text = stringResource(R.string.settings_encryption),
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.primary,
            )

            Text(
                text = "${stringResource(R.string.settings_device_id)}: ${crypto.deviceId}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            val snap = status
            if (snap != null) {
                val label = if (snap.putBack) {
                    stringResource(if (account?.hostedKeyring == true) R.string.e2ee_put_back else R.string.e2ee_put_back_sign_in)
                } else when (snap.state) {
                    IdentityState.NO_IDENTITY -> stringResource(R.string.e2ee_state_none)
                    IdentityState.UNVERIFIED -> stringResource(R.string.e2ee_state_unverified)
                    IdentityState.VERIFIED -> stringResource(R.string.e2ee_state_verified)
                    IdentityState.IDENTITY_MOVED -> stringResource(R.string.e2ee_state_moved)
                    IdentityState.IDENTITY_MISSING -> stringResource(R.string.e2ee_state_missing)
                }
                Text(
                    text = label,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                if (restoring || restoreUnfinished) {
                    Text(
                        text = stringResource(if (restoring) R.string.restore_running else R.string.restore_unfinished),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                snap.formattedFingerprint?.takeUnless { snap.putBack }?.let { fp ->
                    Text(
                        text = fp,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            if (snap == null) {
                Text(
                    text = stringResource(if (checkFailed) R.string.e2ee_state_unknown else R.string.e2ee_state_checking),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                if (checkFailed) {
                    OutlinedButton(onClick = ::refresh, enabled = !busy) { Text(stringResource(R.string.chat_engine_retry)) }
                }
            }

            if (error != null) {
                Surface(
                    color = MaterialTheme.colorScheme.error.copy(alpha = 0.12f),
                    shape = MaterialTheme.shapes.small,
                ) {
                    Text(
                        text = error!!,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.fillMaxWidth().padding(10.dp),
                    )
                }
            }

            if (message != null) {
                Text(
                    text = message!!,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.primary,
                )
            }

            val isHostedKeyring = account?.hostedKeyring == true
            val isUnverifiedBuild = isHostedKeyring && account.keyringUnverifiedBuild
            val hostLabel = account?.origin?.let { KeyringOriginPolicy.hostOf(it) }.orEmpty()
                .ifBlank { KeyringOriginPolicy.hostOf(BuildConfig.HOSTED_ORIGIN).orEmpty() }

            if (isUnverifiedBuild) {
                Surface(
                    color = MaterialTheme.colorScheme.surfaceVariant,
                    shape = MaterialTheme.shapes.small,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.keyring_unverified_build_title),
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        Text(
                            text = stringResource(
                                R.string.keyring_unverified_build_body,
                                hostLabel,
                                BuildConfig.BRAND_NAME,
                            ),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                return@Column
            }

            if (isHostedKeyring) {
                if (keyringState is KeyringUiState.Locked) {
                    Surface(
                        color = MaterialTheme.colorScheme.error.copy(alpha = 0.12f),
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.keyring_locked_title),
                                style = MaterialTheme.typography.titleSmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                            Text(
                                text = keyringState.reason,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                            if (keyringState.allowRetry) {
                                Button(
                                    onClick = onUnlockKeyring,
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_unlock_button, BuildConfig.ACCOUNT_BRAND_NAME))
                                }
                            }
                        }
                    }
                } else if (snap != null && snap.state != IdentityState.VERIFIED) {
                    Button(
                        onClick = onUnlockKeyring,
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            if (snap.putBack) {
                                stringResource(R.string.e2ee_put_back_button)
                            } else {
                                stringResource(R.string.keyring_unlock_button, BuildConfig.ACCOUNT_BRAND_NAME)
                            },
                        )
                    }
                }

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

            if (pendingRecoveryKey != null && !isHostedKeyring) {
                val recoveryCopiedMessage = stringResource(R.string.e2ee_recovery_copied)
                Surface(
                    color = MaterialTheme.colorScheme.primaryContainer,
                    shape = MaterialTheme.shapes.small,
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.e2ee_recovery_save_notice),
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                        )
                        SelectionContainer {
                            Text(
                                text = pendingRecoveryKey,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                            )
                        }
                        OutlinedButton(
                            onClick = {
                                copySensitiveText(context, "Recovery key", pendingRecoveryKey)
                                message = recoveryCopiedMessage
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.e2ee_recovery_copy_button))
                        }
                        TextButton(onClick = onAcknowledgeRecoveryKey) {
                            Text(stringResource(R.string.e2ee_recovery_saved))
                        }
                    }
                }
            }

            when (snap?.takeUnless { it.putBack }?.state) {
                IdentityState.NO_IDENTITY -> if (!isHostedKeyring) {
                    var askFirstUse by remember { mutableStateOf(false) }
                    fun setUp() {
                        busy = true
                        error = null
                        message = null
                        scope.launch {
                            try {
                                onSetupIdentity()
                                check()
                            } catch (e: Exception) {
                                error = e.message ?: "Encryption setup failed."
                            } finally {
                                busy = false
                            }
                        }
                    }
                    if (askFirstUse) {
                        FirstUseDialog(
                            onAnswer = { usedBefore ->
                                askFirstUse = false
                                if (usedBefore) error = IdentityNotFoundException().message else setUp()
                            },
                            onDismiss = { askFirstUse = false },
                        )
                    }
                    Button(
                        onClick = { askFirstUse = true },
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(stringResource(R.string.e2ee_setup_button))
                    }
                }

                IdentityState.UNVERIFIED, IdentityState.IDENTITY_MOVED -> if (!isHostedKeyring) {
                    OutlinedTextField(
                        value = recoveryInput,
                        onValueChange = { recoveryInput = it },
                        enabled = !busy,
                        label = { Text(stringResource(R.string.e2ee_recovery_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = {
                            busy = true
                            error = null
                            message = null
                            val text = recoveryInput
                            scope.launch {
                                try {
                                    val res = withContext(Dispatchers.IO) { crypto.restoreWithRecoveryKey(text) }
                                    recoveryInput = ""
                                    message = verifiedMessage(res)
                                    check()
                                } catch (e: Exception) {
                                    error = e.message ?: "Recovery failed."
                                } finally {
                                    busy = false
                                }
                            }
                        },
                        enabled = !busy && recoveryInput.isNotBlank(),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(stringResource(R.string.e2ee_restore_button))
                    }

                    OutlinedTextField(
                        value = qrInput,
                        onValueChange = { qrInput = it },
                        enabled = !busy,
                        label = { Text(stringResource(R.string.e2ee_qr_join_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(
                        onClick = onRequestScanQr,
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(stringResource(R.string.signin_scan_qr))
                    }
                    if (activeJoin == null) {
                        OutlinedButton(
                            onClick = {
                                busy = true
                                error = null
                                val raw = qrInput
                                scope.launch {
                                    try {
                                        onJoinQrVerification(raw)
                                    } catch (e: Exception) {
                                        error = e.message ?: "Could not join verification."
                                    } finally {
                                        busy = false
                                    }
                                }
                            },
                            enabled = !busy && qrInput.isNotBlank(),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.e2ee_qr_join_button))
                        }
                    } else {
                        Text(
                            text = "${stringResource(R.string.e2ee_comparison_code)}: ${activeJoin.comparisonCode}",
                            style = MaterialTheme.typography.titleMedium,
                            color = MaterialTheme.colorScheme.primary,
                        )
                        Button(
                            onClick = {
                                busy = true
                                error = null
                                scope.launch {
                                    try {
                                        val res = onPollFinishQrJoin(activeJoin)
                                        if (res == null) {
                                            message = "Waiting for your other device to confirm."
                                        } else {
                                            qrInput = ""
                                            message = verifiedMessage(res)
                                            check()
                                        }
                                    } catch (e: Exception) {
                                        error = e.message ?: "Could not finish verification."
                                    } finally {
                                        busy = false
                                    }
                                }
                            },
                            enabled = !busy,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.e2ee_qr_check_button))
                        }
                        TextButton(
                            onClick = {
                                onCancelQrVerification()
                                message = null
                                error = null
                            },
                            enabled = !busy,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.e2ee_qr_cancel_button))
                        }
                    }
                }

                IdentityState.VERIFIED -> {
                    val offer = activeOffer
                    if (offer == null) {
                        OutlinedButton(
                            onClick = {
                                busy = true
                                error = null
                                message = null
                                scope.launch {
                                    try {
                                        onStartQrOffer()
                                    } catch (e: Exception) {
                                        error = e.message ?: "Could not start verification."
                                        checkAfter(e)
                                    } finally {
                                        busy = false
                                    }
                                }
                            },
                            enabled = !busy,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.e2ee_verify_other_button))
                        }
                    } else {
                        val qrBitmap by produceState<ImageBitmap?>(initialValue = null, key1 = offer.qrText) {
                            value = withContext(Dispatchers.Default) {
                                renderQrBitmap(offer.qrText)?.asImageBitmap()
                            }
                        }
                        qrBitmap?.let { bmp ->
                            Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                                Surface(
                                    color = androidx.compose.ui.graphics.Color.White,
                                    shape = MaterialTheme.shapes.medium,
                                ) {
                                    Image(
                                        bitmap = bmp,
                                        contentDescription = stringResource(R.string.e2ee_qr_code_description),
                                        modifier = Modifier.padding(12.dp).size(220.dp),
                                    )
                                }
                            }
                        }
                        SelectionContainer {
                            Text(
                                text = offer.qrText,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        val qrCopiedMessage = stringResource(R.string.e2ee_qr_copied)
                        OutlinedButton(
                            onClick = {
                                copySensitiveText(context, "Verification code", offer.qrText)
                                message = qrCopiedMessage
                            },
                            enabled = !busy,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.e2ee_qr_copy_button))
                        }
                        val peer = activePeer
                        if (peer == null) {
                            OutlinedButton(
                                onClick = {
                                    busy = true
                                    error = null
                                    scope.launch {
                                        try {
                                            val found = onPollQrPeer(offer)
                                            if (found == null) {
                                                message = "Waiting for the new device to scan this code."
                                            }
                                        } catch (e: Exception) {
                                            error = e.message ?: "Could not check verification."
                                        } finally {
                                            busy = false
                                        }
                                    }
                                },
                                enabled = !busy,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(stringResource(R.string.e2ee_qr_check_button))
                            }
                        } else {
                            Text(
                                text = "${stringResource(R.string.e2ee_comparison_code)}: ${peer.comparisonCode}",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            Button(
                                onClick = {
                                    busy = true
                                    error = null
                                    scope.launch {
                                        try {
                                            onApproveQrPeer(offer, peer)
                                            message = "Verification approved."
                                        } catch (e: Exception) {
                                            error = e.message ?: "Could not approve verification."
                                            checkAfter(e)
                                        } finally {
                                            busy = false
                                        }
                                    }
                                },
                                enabled = !busy,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(stringResource(R.string.e2ee_qr_confirm_button))
                            }
                        }
                        TextButton(
                            onClick = {
                                onCancelQrVerification()
                                message = null
                                error = null
                            },
                            enabled = !busy,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.e2ee_qr_cancel_button))
                        }
                    }
                }

                IdentityState.IDENTITY_MISSING, null -> Unit
            }

            val pendingChanges = snap?.pendingChanges.orEmpty()
            if (pendingChanges.isNotEmpty()) {
                Text(
                    text = stringResource(R.string.e2ee_identity_changes_heading),
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.error,
                )
                for (change in pendingChanges) {
                    Surface(
                        color = MaterialTheme.colorScheme.errorContainer,
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = stringResource(R.string.e2ee_identity_changed_for, change.userId),
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                            )
                            Text(
                                text = "${stringResource(R.string.e2ee_fingerprint_previous)}: ${CryptoEngine.formatFingerprint(change.pinnedFingerprint)}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                            )
                            Text(
                                text = "${stringResource(R.string.e2ee_fingerprint_new)}: ${CryptoEngine.formatFingerprint(change.candidateFingerprint)}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                            )
                            OutlinedButton(
                                onClick = {
                                    busy = true
                                    error = null
                                    message = null
                                    scope.launch {
                                        try {
                                            withContext(Dispatchers.IO) {
                                                crypto.acceptIdentityChange(
                                                    change.userId,
                                                    change.pinnedFingerprint,
                                                    change.candidateFingerprint,
                                                )
                                            }
                                            // Keys that came before the answer may go into the key backup now.
                                            scope.launch(Dispatchers.IO) { runCatching { crypto.flushBackup() } }
                                            message = "Accepted updated identity for ${change.userId}."
                                            check()
                                        } catch (e: Exception) {
                                            error = e.message ?: "Could not accept identity change."
                                            checkAfter(e)
                                        } finally {
                                            busy = false
                                        }
                                    }
                                },
                                enabled = !busy,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(stringResource(R.string.e2ee_accept_identity_change))
                            }
                        }
                    }
                }
            }
        }
    }
}

private fun renderQrBitmap(text: String, sizePx: Int = 512): Bitmap? = runCatching {
    val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, sizePx, sizePx)
    val w = matrix.width
    val h = matrix.height
    val pixels = IntArray(w * h) { idx ->
        if (matrix.get(idx % w, idx / w)) Color.BLACK else Color.WHITE
    }
    Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888).apply {
        setPixels(pixels, 0, w, 0, 0, w, h)
    }
}.getOrNull()

private fun copySensitiveText(context: Context, label: String, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
    val clip = ClipData.newPlainText(label, text)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
    }
    cm.setPrimaryClip(clip)
}

internal fun verifiedMessage(result: RestoreResult): String =
    if (result.finished) {
        "Device verified (${result.restoredSessions} sessions restored)."
    } else {
        "Device verified. Restoring your older messages is not finished (${result.restoredSessions} sessions so far)."
    }

package org.kysecurity.messages.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.GppMaybe
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.messages.R
import org.kysecurity.messages.core.chat.ChatSession
import org.kysecurity.messages.core.chat.RoomContactKey
import org.kysecurity.messages.core.crypto.CryptoEngine

/**
 * KM-2 H3: the room's members, each with the safety number to compare out of band (the shared
 * v1 number Chat web shows), the fingerprints, and the verified mark, which the user's other
 * devices see and which reads as not verified again once the key changes.
 */
@Composable
fun VerifyKeysDialog(chat: ChatSession, roomId: String, onDismiss: () -> Unit) {
    val scope = rememberCoroutineScope()
    var members by remember(roomId) { mutableStateOf<List<RoomContactKey>?>(null) }
    var error by remember(roomId) { mutableStateOf<String?>(null) }
    var busy by remember(roomId) { mutableStateOf(false) }
    var tick by remember(roomId) { mutableIntStateOf(0) }
    // A check that could not be finished shows only that and Retry, never "nobody else is in this chat".
    var notChecked by remember(roomId) { mutableStateOf(false) }

    LaunchedEffect(chat, roomId, tick) {
        // Nothing of an earlier answer stays on screen while a check runs.
        members = null
        notChecked = false
        try {
            members = withContext(Dispatchers.IO) { chat.roomContactKeys(roomId) }
        } catch (e: CancellationException) {
            // Another check has taken over; this one says nothing.
            throw e
        } catch (_: Exception) {
            notChecked = true
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.verify_keys_title)) },
        text = {
            Column(
                modifier = Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                val list = members
                when {
                    notChecked -> {
                        Text(stringResource(R.string.verify_keys_not_checked))
                        OutlinedButton(onClick = { notChecked = false; tick++ }) { Text(stringResource(R.string.chat_engine_retry)) }
                    }
                    list == null -> Text(stringResource(R.string.verify_keys_loading))
                    list.isEmpty() -> Text(stringResource(R.string.verify_keys_nobody))
                    else -> for (m in list) {
                        ContactKeyPanel(m, enabled = !busy) { verified ->
                            val key = m.key ?: return@ContactKeyPanel
                            busy = true
                            error = null
                            scope.launch {
                                try {
                                    withContext(Dispatchers.IO) { chat.markContactVerified(m.userId, key.theirFingerprint, verified) }
                                } catch (e: Exception) {
                                    error = e.message ?: "Could not save."
                                } finally {
                                    busy = false
                                    tick++
                                }
                            }
                        }
                    }
                }
                error?.let { Text(it, color = MaterialTheme.colorScheme.error, modifier = Modifier.semantics { contentDescription = it }) }
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_close)) } },
    )
}

@Composable
private fun ContactKeyPanel(m: RoomContactKey, enabled: Boolean, onMark: (Boolean) -> Unit) {
    Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = MaterialTheme.shapes.medium, modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            val key = m.key
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (key?.checked == true) {
                    Icon(
                        imageVector = if (key.verified) Icons.Rounded.VerifiedUser else Icons.Rounded.GppMaybe,
                        contentDescription = null,
                        tint = if (key.verified) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(20.dp),
                    )
                }
                Text(m.name, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (key == null) {
                Text(stringResource(R.string.verify_keys_none_yet, m.name), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                return@Column
            }
            if (!key.checked) {
                Text(
                    stringResource(R.string.verify_keys_contact_not_checked, m.name),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.testTag("verify-state-${m.userId}"),
                )
                return@Column
            }
            Text(
                text = if (key.verified) stringResource(R.string.verify_keys_verified, m.name) else stringResource(R.string.verify_keys_not_verified, m.name),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.testTag("verify-state-${m.userId}"),
            )
            Text(stringResource(R.string.verify_keys_safety_number), style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
            // Twelve groups of five, three to a line (four lines), as people read them out; fits a phone.
            Text(
                text = key.safetyNumber.split(" ").chunked(3).joinToString("\n") { it.joinToString("  ") },
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.testTag("safety-number-${m.userId}"),
            )
            Text(
                text = "${m.name}: ${CryptoEngine.formatFingerprint(key.theirFingerprint)}\n" +
                    "${stringResource(R.string.verify_keys_you)}: ${CryptoEngine.formatFingerprint(key.ownFingerprint)}",
                fontFamily = FontFamily.Monospace,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            OutlinedButton(onClick = { onMark(!key.verified) }, enabled = enabled, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(if (key.verified) R.string.verify_keys_unmark else R.string.verify_keys_mark))
            }
        }
    }
}

package org.kysecurity.messages.ui

import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import org.kysecurity.messages.R

/** Says what a removal deletes, and calls [onRemove] only once the person confirmed it. */
@Composable
fun RemoveFromPhoneButton(onRemove: () -> Unit) {
    var asking by rememberSaveable { mutableStateOf(false) }
    TextButton(onClick = { asking = true }) {
        Text(stringResource(R.string.storage_recovery_remove), color = MaterialTheme.colorScheme.error)
    }
    if (!asking) return
    AlertDialog(
        onDismissRequest = { asking = false },
        title = { Text(stringResource(R.string.storage_recovery_remove_title)) },
        text = {
            Text(
                text = stringResource(R.string.storage_recovery_remove_body),
                modifier = Modifier.verticalScroll(rememberScrollState()),
            )
        },
        confirmButton = {
            TextButton(
                onClick = {
                    asking = false
                    onRemove()
                },
            ) {
                Text(stringResource(R.string.storage_recovery_remove_confirm), color = MaterialTheme.colorScheme.error)
            }
        },
        dismissButton = {
            TextButton(onClick = { asking = false }) { Text(stringResource(R.string.action_cancel)) }
        },
    )
}

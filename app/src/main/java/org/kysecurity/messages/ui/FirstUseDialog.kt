package org.kysecurity.messages.ui

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import org.kysecurity.messages.R

/** Asks before a first encryption identity is made. Closing it is no answer; [onDismiss] says what that does. */
@Composable
fun FirstUseDialog(onAnswer: (usedBefore: Boolean) -> Unit, onDismiss: () -> Unit = {}) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.e2ee_first_use_title)) },
        text = { Text(stringResource(R.string.e2ee_first_use_body)) },
        confirmButton = {
            TextButton(onClick = { onAnswer(false) }) { Text(stringResource(R.string.e2ee_first_use_setup)) }
        },
        dismissButton = {
            TextButton(onClick = { onAnswer(true) }) { Text(stringResource(R.string.e2ee_first_use_used_before)) }
        },
    )
}

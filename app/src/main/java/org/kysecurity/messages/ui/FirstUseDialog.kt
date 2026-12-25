package org.kysecurity.messages.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.kysecurity.messages.R

/**
 * Asks before a first encryption identity is made. Closing it is no answer; [onDismiss] says what that
 * does. [account] names who is signing in, where the screen behind doesn't.
 */
@Composable
fun FirstUseDialog(onAnswer: (usedBefore: Boolean) -> Unit, onDismiss: () -> Unit = {}, account: String = "") {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.e2ee_first_use_title)) },
        text = {
            Column(modifier = Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                if (account.isNotBlank()) Text(stringResource(R.string.e2ee_first_use_account, account))
                Text(stringResource(R.string.e2ee_first_use_body))
            }
        },
        confirmButton = {
            TextButton(onClick = { onAnswer(false) }) { Text(stringResource(R.string.e2ee_first_use_setup)) }
        },
        dismissButton = {
            TextButton(onClick = { onAnswer(true) }) { Text(stringResource(R.string.e2ee_first_use_used_before)) }
        },
    )
}

package org.kysecurity.messages.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.BasicText
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.R

/**
 * The sign-in footer every Ky app shares: EULA and Privacy Policy (Krotri builds), then the
 * operator line ([OperatorLine]), on the navigation bar.
 */
@Composable
fun LegalFooter(onOpenUrl: (String) -> Unit) {
    Column(
        modifier = Modifier.fillMaxWidth().navigationBarsPadding().padding(start = 16.dp, end = 16.dp, bottom = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Row {
            // Ky builds have no EULA page, only the privacy policy.
            if (BuildConfig.EULA_URL.isNotEmpty()) {
                LegalLink(stringResource(R.string.legal_eula)) { onOpenUrl(BuildConfig.EULA_URL) }
            }
            LegalLink(stringResource(R.string.legal_privacy)) { onOpenUrl(BuildConfig.PRIVACY_URL) }
        }
        OperatorLine()
    }
}

/**
 * One line at the largest size from 12sp down to 8sp that fits. When even 8sp overflows (a narrow
 * screen with a large system font), it wraps at 8sp. Sized to its content, so it is never clipped
 * or ellipsized. KyAuth, KyPost and KyDrive size theirs the same way (OperatorLineView).
 */
@Composable
private fun OperatorLine() {
    val style = MaterialTheme.typography.bodySmall.copy(color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
    val measurer = rememberTextMeasurer()
    BoxWithConstraints(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
        val width = Constraints(maxWidth = constraints.maxWidth)
        var size = 12f
        while (size > 8f && measurer.measure(BuildConfig.OPERATOR_LINE, style.copy(fontSize = size.sp), maxLines = 1, constraints = width).hasVisualOverflow) {
            size -= 0.5f
        }
        BasicText(text = BuildConfig.OPERATOR_LINE, style = style.copy(fontSize = size.sp))
    }
}

@Composable
private fun LegalLink(label: String, onClick: () -> Unit) {
    Box(
        modifier = Modifier.heightIn(min = 48.dp).clickable(role = Role.Button, onClick = onClick).padding(horizontal = 12.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(label, style = MaterialTheme.typography.bodyMedium.copy(fontSize = 14.sp), color = MaterialTheme.colorScheme.primary)
    }
}

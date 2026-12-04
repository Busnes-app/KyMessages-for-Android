package org.kysecurity.messages.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.R

/**
 * The sign-in footer every Ky app shares: EULA and Privacy Policy (Krotri builds), then the
 * operator line on one line, scaled down rather than wrapped, on the navigation bar.
 */
@Composable
fun LegalFooter(onOpenUrl: (String) -> Unit) {
    Column(
        modifier = Modifier.fillMaxWidth().navigationBarsPadding().padding(start = 16.dp, end = 16.dp, bottom = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        if (BuildConfig.EULA_URL.isNotEmpty()) {
            Row {
                LegalLink(stringResource(R.string.legal_eula)) { onOpenUrl(BuildConfig.EULA_URL) }
                LegalLink(stringResource(R.string.legal_privacy)) { onOpenUrl(BuildConfig.PRIVACY_URL) }
            }
        }
        Box(modifier = Modifier.fillMaxWidth().height(20.dp), contentAlignment = Alignment.Center) {
            BasicText(
                text = BuildConfig.OPERATOR_LINE,
                style = MaterialTheme.typography.bodySmall.copy(color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center),
                maxLines = 1,
                autoSize = TextAutoSize.StepBased(minFontSize = 8.sp, maxFontSize = 12.sp, stepSize = 0.5.sp),
            )
        }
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

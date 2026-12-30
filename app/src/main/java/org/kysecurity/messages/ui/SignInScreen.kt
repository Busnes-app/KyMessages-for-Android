package org.kysecurity.messages.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.listSaver
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.PendingMfa
import org.kysecurity.messages.R
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.PairPayload
import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.SignInMode
import org.kysecurity.messages.core.SignInRouteKind
import org.kysecurity.messages.core.keyring.AllowedBrowser
import org.kysecurity.messages.core.keyring.KeyringUiState

internal enum class SignInTab { HOSTED, SELF_HOSTED, PAIR }

/** Krotri builds have their server built in: Krotri Account or a pairing code, never an address. */
internal fun signInTabs(hosted: Boolean): List<SignInTab> =
    if (hosted) listOf(SignInTab.HOSTED, SignInTab.PAIR) else SignInTab.entries

private val SelfHostedSignInStateSaver = listSaver<SelfHostedSignInState, Any?>(
    save = { it.toSavedList() },
    restore = { SelfHostedSignInState.fromSavedList(it) },
)

@Composable
fun SignInScreen(
    authApi: AuthApi,
    signInBusy: Boolean,
    signInError: String?,
    awaitingSsoPair: Boolean,
    pendingMfa: PendingMfa?,
    pendingScannedPayload: String?,
    onClearScannedPayload: () -> Unit,
    onClearSignInError: () -> Unit,
    onCancelMfa: () -> Unit,
    onRequestScanQr: () -> Unit,
    onOpenBrowserUrl: (String) -> Boolean,
    onBrowserSsoOpened: () -> Unit,
    onPasswordSignIn: (origin: String, username: String, password: CharArray) -> Unit,
    onSubmitMfa: (code: String, isRecoveryCode: Boolean) -> Unit,
    onSubmitManualPairing: (String) -> Unit,
    onEnterDemo: () -> Unit,
    accountEnded: Boolean = false,
    keyringState: KeyringUiState = KeyringUiState.Idle,
    restoring: Boolean = false,
    onStartKeyringSignIn: (origin: String, settings: ServerSettings?, fresh: Boolean) -> Boolean = { _, _, _ -> false },
    onRetryKeyringSignIn: (origin: String, fresh: Boolean) -> Unit = { origin, fresh ->
        onStartKeyringSignIn(origin, null, fresh)
    },
    onPickKeyringBrowser: (AllowedBrowser) -> Unit = {},
    onOpenAppLinkSettings: (packageName: String) -> Unit = {},
    onDismissKeyringState: () -> Unit = {},
) {
    val defaultTab = if (BuildConfig.DEFAULT_HOSTED) SignInTab.HOSTED else SignInTab.SELF_HOSTED
    var selectedTab by rememberSaveable { mutableStateOf(defaultTab) }
    var selfHosted by rememberSaveable(stateSaver = SelfHostedSignInStateSaver) { mutableStateOf(SelfHostedSignInState()) }
    var password by remember { mutableStateOf("") }
    var mfaCode by remember { mutableStateOf("") }
    var useRecoveryCode by rememberSaveable { mutableStateOf(false) }
    var pairPayloadText by rememberSaveable { mutableStateOf("") }
    var localBusy by remember { mutableStateOf(false) }
    var localError by remember { mutableStateOf<String?>(null) }
    val keyringBusy = keyringState is KeyringUiState.Starting ||
        keyringState is KeyringUiState.Exchanging ||
        keyringState is KeyringUiState.Unlocking
    val busy = localBusy || signInBusy || keyringBusy
    val errorMessage = localError ?: signInError
    val noBrowserError = stringResource(R.string.signin_no_browser)
    val noBrowserForPage = stringResource(R.string.legal_no_browser)
    val scope = rememberCoroutineScope()

    fun clearErrors() {
        localError = null
        onClearSignInError()
        if (keyringState !is KeyringUiState.Idle && !keyringBusy) {
            onDismissKeyringState()
        }
    }

    LaunchedEffect(pendingScannedPayload) {
        if (pendingScannedPayload != null) {
            pairPayloadText = pendingScannedPayload
            selectedTab = SignInTab.PAIR
            onClearScannedPayload()
        }
    }

    LaunchedEffect(pendingMfa) {
        if (pendingMfa == null) {
            mfaCode = ""
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = { LegalFooter { url -> if (!onOpenBrowserUrl(url)) localError = noBrowserForPage } },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 28.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Column(
                modifier = Modifier.widthIn(max = 460.dp).fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text(
                    text = BuildConfig.BRAND_NAME,
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onBackground,
                )
                Text(
                    text = stringResource(R.string.signin_subtitle),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                val tabs = signInTabs(BuildConfig.DEFAULT_HOSTED)
                // Krotri has two steps, not choices: the account button leads to pairing and back.
                if (SignInTab.SELF_HOSTED in tabs) SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    val labels = mapOf(
                        SignInTab.HOSTED to stringResource(R.string.signin_tab_hosted),
                        SignInTab.SELF_HOSTED to stringResource(R.string.signin_tab_self_hosted),
                        SignInTab.PAIR to stringResource(R.string.signin_tab_pair),
                    )
                    tabs.forEachIndexed { idx, tab ->
                        val label = labels.getValue(tab)
                        SegmentedButton(
                            selected = selectedTab == tab,
                            onClick = {
                                selectedTab = tab
                                clearErrors()
                                if (tab == SignInTab.HOSTED) {
                                    onCancelMfa()
                                }
                            },
                            shape = SegmentedButtonDefaults.itemShape(idx, tabs.size),
                            label = { Text(label, maxLines = 1) },
                        )
                    }
                }

                if (accountEnded) {
                    Surface(
                        color = MaterialTheme.colorScheme.secondaryContainer,
                        shape = MaterialTheme.shapes.medium,
                    ) {
                        Text(
                            text = stringResource(R.string.signin_account_ended),
                            color = MaterialTheme.colorScheme.onSecondaryContainer,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.fillMaxWidth().padding(12.dp),
                        )
                    }
                }

                if (errorMessage != null) {
                    Surface(
                        color = MaterialTheme.colorScheme.error.copy(alpha = 0.12f),
                        shape = MaterialTheme.shapes.medium,
                    ) {
                        Text(
                            text = errorMessage,
                            color = MaterialTheme.colorScheme.error,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.fillMaxWidth().padding(12.dp),
                        )
                    }
                }

                if (awaitingSsoPair) {
                    Surface(
                        color = MaterialTheme.colorScheme.primaryContainer,
                        shape = MaterialTheme.shapes.medium,
                    ) {
                        Text(
                            text = stringResource(R.string.signin_sso_pair_step),
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.fillMaxWidth().padding(12.dp),
                        )
                    }
                }

                when (val ks = keyringState) {
                    is KeyringUiState.NoCallback -> {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.keyring_no_callback_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = stringResource(R.string.keyring_no_callback_body),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Button(
                                    onClick = { onRetryKeyringSignIn(ks.origin, ks.fresh) },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_try_again))
                                }
                            }
                        }
                    }

                    is KeyringUiState.LinkHandlingDisabled -> {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.keyring_link_handling_disabled_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onErrorContainer,
                                )
                                Text(
                                    text = stringResource(
                                        R.string.keyring_link_handling_disabled_body,
                                        BuildConfig.BRAND_NAME,
                                        ks.host,
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onErrorContainer,
                                )
                                Button(
                                    onClick = { onOpenAppLinkSettings(ks.packageName) },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_open_link_settings))
                                }
                                OutlinedButton(
                                    onClick = { onRetryKeyringSignIn(ks.origin, ks.fresh) },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_try_again))
                                }
                            }
                        }
                    }

                    is KeyringUiState.UnverifiedBuild -> {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.keyring_unverified_build_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = stringResource(
                                        R.string.keyring_unverified_build_body,
                                        ks.host,
                                        BuildConfig.BRAND_NAME,
                                    ),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                OutlinedButton(
                                    onClick = {
                                        onDismissKeyringState()
                                        selectedTab = SignInTab.PAIR
                                    },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_unverified_continue_qr))
                                }
                            }
                        }
                    }

                    is KeyringUiState.BrowserPicker -> {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.keyring_browser_picker_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = stringResource(R.string.keyring_browser_picker_body),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                ks.browsers.forEach { browser ->
                                    Button(
                                        onClick = { onPickKeyringBrowser(browser) },
                                        enabled = !busy,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(browser.displayName)
                                    }
                                }
                            }
                        }
                    }

                    is KeyringUiState.BrowserInstallRequired -> {
                        Card(
                            modifier = Modifier.fillMaxWidth(),
                            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = stringResource(R.string.keyring_browser_install_title),
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = stringResource(R.string.keyring_browser_install_body),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                ks.candidates.forEach { candidate ->
                                    OutlinedButton(
                                        onClick = {
                                            if (!onOpenBrowserUrl(candidate.installUrl)) {
                                                localError = noBrowserForPage
                                            }
                                        },
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(stringResource(R.string.keyring_browser_install_action, candidate.displayName))
                                    }
                                }
                                Button(
                                    onClick = { onRetryKeyringSignIn(ks.origin, ks.fresh) },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.keyring_try_again))
                                }
                            }
                        }
                    }

                    is KeyringUiState.Locked -> {
                        Surface(
                            color = MaterialTheme.colorScheme.error.copy(alpha = 0.12f),
                            shape = MaterialTheme.shapes.medium,
                        ) {
                            Column(
                                modifier = Modifier.fillMaxWidth().padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = ks.reason,
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.bodySmall,
                                )
                                val retryOrigin = ks.origin?.takeIf { it.isNotBlank() }
                                if (ks.allowRetry && retryOrigin != null) {
                                    OutlinedButton(
                                        onClick = { onRetryKeyringSignIn(retryOrigin, false) },
                                        enabled = !busy,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(stringResource(R.string.keyring_try_again))
                                    }
                                }
                            }
                        }
                    }

                    else -> Unit
                }

                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
                ) {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(18.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        when (selectedTab) {
                            SignInTab.HOSTED -> {
                                Text(
                                    text = stringResource(R.string.signin_hosted_body, BuildConfig.ACCOUNT_BRAND_NAME),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Button(
                                    onClick = {
                                        clearErrors()
                                        val hostedOrigin = BuildConfig.HOSTED_ORIGIN
                                        if (!onStartKeyringSignIn(hostedOrigin, null, false)) {
                                            val ssoUrl = authApi.hostedSsoUrl(hostedOrigin)
                                            if (onOpenBrowserUrl(ssoUrl)) {
                                                onBrowserSsoOpened()
                                                selectedTab = SignInTab.PAIR
                                            } else {
                                                localError = noBrowserError
                                            }
                                        }
                                    },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.signin_open_sso, BuildConfig.ACCOUNT_BRAND_NAME))
                                }
                                if (BuildConfig.DEFAULT_HOSTED) {
                                    OutlinedButton(
                                        onClick = {
                                            clearErrors()
                                            selectedTab = SignInTab.PAIR
                                        },
                                        enabled = !busy,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(stringResource(R.string.signin_enter_code))
                                    }
                                }
                                OutlinedButton(
                                    onClick = {
                                        clearErrors()
                                        selectedTab = SignInTab.PAIR
                                        onRequestScanQr()
                                    },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
                                    Spacer(modifier = Modifier.widthIn(min = 8.dp))
                                    Text(stringResource(R.string.signin_scan_qr))
                                }
                                if (BuildConfig.DEFAULT_HOSTED) {
                                    OutlinedButton(
                                        onClick = {
                                            clearErrors()
                                            onEnterDemo()
                                        },
                                        enabled = !busy,
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(stringResource(R.string.signin_try_demo))
                                    }
                                }
                            }

                            SignInTab.SELF_HOSTED -> {
                                if (pendingMfa != null) {
                                    Text(
                                        text = stringResource(R.string.signin_mfa_title),
                                        style = MaterialTheme.typography.titleMedium,
                                        color = MaterialTheme.colorScheme.onSurface,
                                    )
                                    OutlinedTextField(
                                        value = mfaCode,
                                        onValueChange = { mfaCode = it },
                                        enabled = !busy,
                                        label = {
                                            Text(
                                                stringResource(
                                                    if (useRecoveryCode) {
                                                        R.string.signin_mfa_recovery_label
                                                    } else {
                                                        R.string.signin_mfa_totp_label
                                                    },
                                                ),
                                            )
                                        },
                                        singleLine = true,
                                        keyboardOptions = KeyboardOptions(
                                            keyboardType = if (useRecoveryCode) KeyboardType.Text else KeyboardType.Number,
                                        ),
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                    Button(
                                        onClick = {
                                            clearErrors()
                                            val code = mfaCode
                                            mfaCode = ""
                                            onSubmitMfa(code, useRecoveryCode)
                                        },
                                        enabled = !busy && mfaCode.isNotBlank(),
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Text(stringResource(R.string.signin_mfa_verify))
                                    }
                                    TextButton(
                                        onClick = {
                                            useRecoveryCode = !useRecoveryCode
                                            mfaCode = ""
                                        },
                                        enabled = !busy,
                                    ) {
                                        Text(
                                            stringResource(
                                                if (useRecoveryCode) {
                                                    R.string.signin_mfa_use_totp
                                                } else {
                                                    R.string.signin_mfa_use_recovery
                                                },
                                            ),
                                        )
                                    }
                                    TextButton(
                                        onClick = {
                                            mfaCode = ""
                                            onCancelMfa()
                                        },
                                        enabled = !busy,
                                    ) {
                                        Text(stringResource(R.string.signin_back))
                                    }
                                } else {
                                    OutlinedTextField(
                                        value = selfHosted.serverUrl,
                                        onValueChange = {
                                            selfHosted = selfHosted.onServerUrlChanged(it)
                                            password = ""
                                        },
                                        enabled = !busy,
                                        label = { Text(stringResource(R.string.signin_server_label)) },
                                        placeholder = { Text(stringResource(R.string.signin_server_placeholder)) },
                                        singleLine = true,
                                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                                        modifier = Modifier.fillMaxWidth(),
                                    )

                                    val settings = selfHosted.discoveredSettings
                                    if (settings == null) {
                                        Button(
                                            onClick = {
                                                val origin = PairPayload.parseOrigin(selfHosted.serverUrl)
                                                if (origin == null) {
                                                    localError = "Enter a valid HTTPS server URL."
                                                    return@Button
                                                }
                                                val generation = selfHosted.discoveryGeneration
                                                clearErrors()
                                                localBusy = true
                                                scope.launch {
                                                    try {
                                                        val loaded = withContext(Dispatchers.IO) {
                                                            authApi.fetchSettings(origin)
                                                        }
                                                        selfHosted = selfHosted.applyDiscovery(generation, loaded)
                                                    } catch (e: Exception) {
                                                        if (selfHosted.discoveryGeneration == generation) {
                                                            localError = e.message ?: "Could not reach server."
                                                        }
                                                    } finally {
                                                        localBusy = false
                                                    }
                                                }
                                            },
                                            enabled = !busy && selfHosted.serverUrl.isNotBlank(),
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text(stringResource(R.string.signin_continue))
                                        }
                                    } else if (settings.signInMode == SignInMode.HOSTED) {
                                        Text(
                                            text = stringResource(R.string.signin_hosted_body, BuildConfig.ACCOUNT_BRAND_NAME),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                        Button(
                                            onClick = {
                                                clearErrors()
                                                if (!onStartKeyringSignIn(settings.origin, settings, false)) {
                                                    val ssoUrl = authApi.hostedSsoUrl(settings.origin)
                                                    if (onOpenBrowserUrl(ssoUrl)) {
                                                        onBrowserSsoOpened()
                                                        selectedTab = SignInTab.PAIR
                                                    } else {
                                                        localError = noBrowserError
                                                    }
                                                }
                                            },
                                            enabled = !busy,
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text(stringResource(R.string.signin_open_sso, BuildConfig.ACCOUNT_BRAND_NAME))
                                        }
                                    } else if (settings.signInMode == SignInMode.EMAIL && selfHosted.detectedRoute == null) {
                                        OutlinedTextField(
                                            value = selfHosted.email,
                                            onValueChange = { selfHosted = selfHosted.onEmailChanged(it) },
                                            enabled = !busy,
                                            label = { Text(stringResource(R.string.signin_email_label)) },
                                            singleLine = true,
                                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                                            modifier = Modifier.fillMaxWidth(),
                                        )
                                        Button(
                                            onClick = {
                                                val discGen = selfHosted.discoveryGeneration
                                                val routeGen = selfHosted.routeGeneration
                                                val targetEmail = selfHosted.email.trim()
                                                clearErrors()
                                                localBusy = true
                                                scope.launch {
                                                    try {
                                                        val route = withContext(Dispatchers.IO) {
                                                            authApi.resolveSignInRoute(settings.origin, targetEmail)
                                                        }
                                                        selfHosted = selfHosted.applySignInRoute(
                                                            discoveryGen = discGen,
                                                            routeGen = routeGen,
                                                            requestedOrigin = settings.origin,
                                                            requestedEmail = targetEmail,
                                                            route = route,
                                                        )
                                                    } catch (e: Exception) {
                                                        if (selfHosted.discoveryGeneration == discGen && selfHosted.routeGeneration == routeGen) {
                                                            localError = e.message ?: "Could not check sign-in method."
                                                        }
                                                    } finally {
                                                        localBusy = false
                                                    }
                                                }
                                            },
                                            enabled = !busy && selfHosted.email.isNotBlank(),
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text(stringResource(R.string.signin_continue))
                                        }
                                    } else if (selfHosted.detectedRoute == SignInRouteKind.SSO) {
                                        Button(
                                            onClick = {
                                                val discGen = selfHosted.discoveryGeneration
                                                val routeGen = selfHosted.routeGeneration
                                                val targetEmail = selfHosted.email.trim()
                                                clearErrors()
                                                localBusy = true
                                                scope.launch {
                                                    try {
                                                        val authUrl = withContext(Dispatchers.IO) {
                                                            authApi.startEmailSso(settings.origin, targetEmail)
                                                        }
                                                        if (selfHosted.discoveryGeneration == discGen && selfHosted.routeGeneration == routeGen) {
                                                            if (onOpenBrowserUrl(authUrl)) {
                                                                onBrowserSsoOpened()
                                                                selectedTab = SignInTab.PAIR
                                                            } else {
                                                                localError = noBrowserError
                                                            }
                                                        }
                                                    } catch (e: Exception) {
                                                        if (selfHosted.discoveryGeneration == discGen && selfHosted.routeGeneration == routeGen) {
                                                            localError = e.message ?: "Could not start SSO sign-in."
                                                        }
                                                    } finally {
                                                        localBusy = false
                                                    }
                                                }
                                            },
                                            enabled = !busy,
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text(stringResource(R.string.signin_open_sso, BuildConfig.ACCOUNT_BRAND_NAME))
                                        }
                                        TextButton(
                                            onClick = {
                                                clearErrors()
                                                selfHosted = selfHosted.useLocalPasswordFallback()
                                                password = ""
                                            },
                                            enabled = !busy,
                                        ) {
                                            Text(stringResource(R.string.signin_use_password))
                                        }
                                        TextButton(
                                            onClick = {
                                                clearErrors()
                                                selfHosted = selfHosted.resetAccountRoute()
                                                password = ""
                                            },
                                            enabled = !busy,
                                        ) {
                                            Text(stringResource(R.string.signin_back))
                                        }
                                    } else {
                                        OutlinedTextField(
                                            value = selfHosted.username,
                                            onValueChange = { selfHosted = selfHosted.onUsernameChanged(it) },
                                            enabled = !busy,
                                            label = { Text(stringResource(R.string.signin_username_label)) },
                                            singleLine = true,
                                            modifier = Modifier.fillMaxWidth(),
                                        )
                                        OutlinedTextField(
                                            value = password,
                                            onValueChange = { password = it },
                                            enabled = !busy,
                                            label = { Text(stringResource(R.string.signin_password_label)) },
                                            singleLine = true,
                                            visualTransformation = PasswordVisualTransformation(),
                                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                                            modifier = Modifier.fillMaxWidth(),
                                        )
                                        Button(
                                            onClick = {
                                                val verifiedOrigin = selfHosted.verifiedPasswordOrigin()
                                                if (verifiedOrigin == null) {
                                                    localError = "Server URL changed; continue to re-verify the server before signing in."
                                                    return@Button
                                                }
                                                clearErrors()
                                                val chars = password.toCharArray()
                                                password = ""
                                                onPasswordSignIn(verifiedOrigin, selfHosted.username, chars)
                                            },
                                            enabled = !busy && selfHosted.username.isNotBlank() && password.isNotEmpty(),
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Text(stringResource(R.string.signin_action))
                                        }
                                        if (settings.signInMode == SignInMode.EMAIL) {
                                            TextButton(
                                                onClick = {
                                                    clearErrors()
                                                    selfHosted = selfHosted.resetAccountRoute()
                                                    password = ""
                                                },
                                                enabled = !busy,
                                            ) {
                                                Text(stringResource(R.string.signin_back))
                                            }
                                        }
                                        if (settings.ssoEnabled) {
                                            OutlinedButton(
                                                onClick = {
                                                    clearErrors()
                                                    val ssoUrl = authApi.hostedSsoUrl(settings.origin)
                                                    if (onOpenBrowserUrl(ssoUrl)) {
                                                        onBrowserSsoOpened()
                                                        selectedTab = SignInTab.PAIR
                                                    } else {
                                                        localError = noBrowserError
                                                    }
                                                },
                                                enabled = !busy,
                                                modifier = Modifier.fillMaxWidth(),
                                            ) {
                                                Text(stringResource(R.string.signin_open_sso, BuildConfig.ACCOUNT_BRAND_NAME))
                                            }
                                        }
                                    }
                                }
                            }

                            SignInTab.PAIR -> {
                                OutlinedButton(
                                    onClick = {
                                        clearErrors()
                                        onRequestScanQr()
                                    },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
                                    Spacer(modifier = Modifier.widthIn(min = 8.dp))
                                    Text(stringResource(R.string.signin_scan_qr))
                                }
                                OutlinedTextField(
                                    value = pairPayloadText,
                                    onValueChange = { pairPayloadText = it },
                                    enabled = !busy,
                                    label = {
                                        Text(
                                            stringResource(
                                                if (BuildConfig.DEFAULT_HOSTED) {
                                                    R.string.signin_enter_code
                                                } else {
                                                    R.string.signin_pair_payload_label
                                                },
                                            ),
                                        )
                                    },
                                    placeholder = {
                                        Text(
                                            stringResource(
                                                if (BuildConfig.DEFAULT_HOSTED) {
                                                    R.string.signin_pair_code_placeholder
                                                } else {
                                                    R.string.signin_pair_payload_placeholder
                                                },
                                            ),
                                        )
                                    },
                                    minLines = 2,
                                    maxLines = 4,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                                Button(
                                    onClick = {
                                        clearErrors()
                                        onSubmitManualPairing(pairPayloadText)
                                    },
                                    enabled = !busy && pairPayloadText.isNotBlank(),
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.signin_pair_button))
                                }
                                if (SignInTab.SELF_HOSTED !in tabs) {
                                    TextButton(onClick = { clearErrors(); selectedTab = SignInTab.HOSTED }, enabled = !busy) {
                                        Text(stringResource(R.string.signin_back_to_account))
                                    }
                                }
                            }
                        }

                        if (busy) {
                            Spacer(modifier = Modifier.height(4.dp))
                            CircularProgressIndicator(modifier = Modifier.align(Alignment.CenterHorizontally))
                            if (restoring) {
                                Text(
                                    text = stringResource(R.string.restore_running),
                                    style = MaterialTheme.typography.bodyMedium,
                                    textAlign = TextAlign.Center,
                                    modifier = Modifier.fillMaxWidth(),
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

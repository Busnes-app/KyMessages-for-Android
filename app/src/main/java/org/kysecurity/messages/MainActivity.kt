package org.kysecurity.messages

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import org.kysecurity.messages.ui.AppShell
import org.kysecurity.messages.ui.KyMessagesTheme
import org.kysecurity.messages.ui.SettingsScreen
import org.kysecurity.messages.ui.SignInScreen
import org.kysecurity.messages.ui.TopDestination

class MainActivity : ComponentActivity() {
    private var scannedPairPayload by mutableStateOf<String?>(null)

    private val qrLauncher = registerForActivityResult(ScanContract()) { result ->
        val contents = result.contents
        if (!contents.isNullOrBlank()) {
            scannedPairPayload = contents
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        if (!BuildConfig.ALLOW_SCREENSHOTS) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        window.setHideOverlayWindows(true)
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        val app = application as KyMessagesApp
        var themeSelection by mutableStateOf(app.preferencesStore.themeSelection())
        var railOnRight by mutableStateOf(app.preferencesStore.railOnRight())

        setContent {
            KyMessagesTheme(selection = themeSelection) {
                var showSettings by rememberSaveable { mutableStateOf(false) }
                var destination by rememberSaveable { mutableStateOf(TopDestination.CHATS) }
                val active = app.signInController.account.collectAsState().value
                val signInBusy by app.signInController.busy.collectAsState()
                val signInError by app.signInController.error.collectAsState()
                val awaitingSsoPair by app.signInController.awaitingSsoPair.collectAsState()
                val pendingMfa by app.signInController.pendingMfa.collectAsState()
                BackHandler(enabled = active != null && showSettings) {
                    showSettings = false
                }
                when {
                    active == null -> SignInScreen(
                        authApi = app.authApi,
                        signInBusy = signInBusy,
                        signInError = signInError,
                        awaitingSsoPair = awaitingSsoPair,
                        pendingMfa = pendingMfa,
                        pendingScannedPayload = scannedPairPayload,
                        onClearScannedPayload = { scannedPairPayload = null },
                        onClearSignInError = { app.signInController.clearError() },
                        onCancelMfa = { app.signInController.cancelMfa() },
                        onRequestScanQr = { launchQrScanner() },
                        onOpenBrowserUrl = { url -> openExternalHttps(url) },
                        onBrowserSsoOpened = { app.signInController.markBrowserSsoOpened() },
                        onPasswordSignIn = { origin, username, pw ->
                            app.signInController.signInWithPassword(origin, username, pw)
                        },
                        onSubmitMfa = { code, isRecovery ->
                            app.signInController.submitMfa(code, isRecovery)
                        },
                        onPairDevice = { payload ->
                            val label = listOf(Build.MANUFACTURER, Build.MODEL)
                                .filter { it.isNotBlank() }
                                .joinToString(" ")
                                .ifBlank { "Android" }
                            app.signInController.pairDevice(payload, label)
                        },
                    )

                    showSettings -> SettingsScreen(
                        account = active,
                        themeSelection = themeSelection,
                        railOnRight = railOnRight,
                        onSelectTheme = { next ->
                            themeSelection = next
                            app.preferencesStore.setThemeSelection(next)
                        },
                        onSelectRailOnRight = { onRight ->
                            railOnRight = onRight
                            app.preferencesStore.setRailOnRight(onRight)
                        },
                        onBack = { showSettings = false },
                    )

                    else -> AppShell(
                        account = active,
                        destination = destination,
                        onSelectDestination = { destination = it },
                        railOnRight = railOnRight,
                        onOpenSettings = { showSettings = true },
                        onSignOut = {
                            showSettings = false
                            destination = TopDestination.CHATS
                            app.signInController.signOut()
                        },
                    )
                }
            }
        }
    }

    private fun launchQrScanner() {
        val options = ScanOptions().apply {
            setCaptureActivity(SecureCaptureActivity::class.java)
            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            setBeepEnabled(false)
            setOrientationLocked(false)
        }
        qrLauncher.launch(options)
    }

    private fun openExternalHttps(url: String): Boolean {
        val uri = Uri.parse(url)
        if (!uri.scheme.equals("https", ignoreCase = true) || uri.host.isNullOrBlank()) return false
        return try {
            startActivity(Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE))
            true
        } catch (_: ActivityNotFoundException) {
            false
        }
    }
}

package org.kysecurity.messages

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.messages.core.chat.ChatEngine
import org.kysecurity.messages.core.crypto.AttachmentCipher
import org.kysecurity.messages.core.crypto.FileAttachmentDescriptor
import org.kysecurity.messages.ui.AppShell
import org.kysecurity.messages.ui.KyMessagesTheme
import org.kysecurity.messages.ui.SettingsScreen
import org.kysecurity.messages.ui.SignInScreen
import org.kysecurity.messages.ui.TopDestination

class MainActivity : ComponentActivity() {
    private enum class QrTarget { SIGN_IN_PAIRING, E2EE_VERIFY }

    private sealed interface EngineLoadState {
        data object Loading : EngineLoadState
        data class Ready(val engine: ChatEngine) : EngineLoadState
        data class Failed(val message: String?) : EngineLoadState
    }

    private var qrTarget = QrTarget.SIGN_IN_PAIRING
    private var scannedPairPayload by mutableStateOf<String?>(null)
    private var scannedE2eeQr by mutableStateOf<String?>(null)

    private var pendingUploadTarget: Pair<String, String?>? = null
    private var pendingDownloadDescriptor: FileAttachmentDescriptor? = null
    private var pendingDownloadAttachmentId: String? = null
    private var notificationPermissionRequested = false

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (!granted) return@registerForActivityResult
            val app = application as KyMessagesApp
            val active = app.signInController.account.value ?: return@registerForActivityResult
            lifecycleScope.launch {
                val unread = withContext(Dispatchers.IO) {
                    runCatching {
                        val engine = app.chatEngineFor(active)
                        engine.cachedRooms().sumOf { it.unreadCount.coerceAtLeast(0) }
                    }.getOrDefault(0)
                }
                if (unread > 0) {
                    app.messageNotifier.showUnreadSummary(unread)
                }
            }
        }

    private val qrLauncher = registerForActivityResult(ScanContract()) { result ->
        val contents = result.contents
        if (!contents.isNullOrBlank()) {
            when (qrTarget) {
                QrTarget.SIGN_IN_PAIRING -> scannedPairPayload = contents
                QrTarget.E2EE_VERIFY -> scannedE2eeQr = contents
            }
        }
    }

    private val openAttachmentLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val target = pendingUploadTarget
        pendingUploadTarget = null
        if (uri == null || target == null) return@registerForActivityResult
        uploadSelectedAttachment(uri, target.first, target.second)
    }

    private val saveAttachmentLauncher = registerForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
        val desc = pendingDownloadDescriptor
        val attachmentId = pendingDownloadAttachmentId
        pendingDownloadDescriptor = null
        pendingDownloadAttachmentId = null
        if (uri == null) return@registerForActivityResult
        if (desc != null) {
            downloadAndSaveAttachment(uri, desc)
        } else if (!attachmentId.isNullOrBlank()) {
            downloadAndSaveAttachmentById(uri, attachmentId)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putString(STATE_QR_TARGET, qrTarget.name)
        pendingUploadTarget?.let { (roomId, replyToId) ->
            outState.putString(STATE_PENDING_UPLOAD_ROOM, roomId)
            outState.putString(STATE_PENDING_UPLOAD_REPLY, replyToId)
        }
        // Persist only the opaque attachment ID (never the per-file AES key) across recreation.
        (pendingDownloadAttachmentId ?: pendingDownloadDescriptor?.blob?.attachmentId)?.let { id ->
            outState.putString(STATE_PENDING_DOWNLOAD_ATTACHMENT_ID, id)
        }
        outState.putBoolean(STATE_NOTIFICATION_PERM_REQUESTED, notificationPermissionRequested)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        if (!BuildConfig.ALLOW_SCREENSHOTS) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        window.setHideOverlayWindows(true)
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        savedInstanceState?.let { state ->
            state.getString(STATE_QR_TARGET)?.let { raw ->
                qrTarget = QrTarget.entries.firstOrNull { it.name == raw } ?: QrTarget.SIGN_IN_PAIRING
            }
            val uploadRoom = state.getString(STATE_PENDING_UPLOAD_ROOM)
            if (!uploadRoom.isNullOrBlank()) {
                pendingUploadTarget = uploadRoom to state.getString(STATE_PENDING_UPLOAD_REPLY)
            }
            pendingDownloadAttachmentId = state.getString(STATE_PENDING_DOWNLOAD_ATTACHMENT_ID)
            notificationPermissionRequested = state.getBoolean(STATE_NOTIFICATION_PERM_REQUESTED, false)
        }

        val app = application as KyMessagesApp
        var themeSelection by mutableStateOf(app.preferencesStore.themeSelection())
        var railOnRight by mutableStateOf(app.preferencesStore.railOnRight())

        setContent {
            KyMessagesTheme(selection = themeSelection) {
                var showSettings by rememberSaveable { mutableStateOf(false) }
                var destination by rememberSaveable { mutableStateOf(TopDestination.CHATS) }
                var selectedRoomId by rememberSaveable { mutableStateOf<String?>(null) }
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
                        onRequestScanQr = { launchQrScanner(QrTarget.SIGN_IN_PAIRING) },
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

                    else -> {
                        var engineInitAttempt by remember(active.origin, active.userId, active.sessionToken) {
                            mutableIntStateOf(0)
                        }
                        val engineState by produceState<EngineLoadState>(
                            initialValue = app.peekChatEngine(active)
                                ?.let { EngineLoadState.Ready(it) }
                                ?: EngineLoadState.Loading,
                            key1 = Triple(active.origin, active.userId, active.sessionToken),
                            key2 = engineInitAttempt,
                        ) {
                            val cached = app.peekChatEngine(active)
                            if (cached != null) {
                                value = EngineLoadState.Ready(cached)
                            } else {
                                value = EngineLoadState.Loading
                                value = try {
                                    EngineLoadState.Ready(
                                        withContext(Dispatchers.IO) { app.chatEngineFor(active) },
                                    )
                                } catch (e: CancellationException) {
                                    throw e
                                } catch (err: Exception) {
                                    EngineLoadState.Failed(err.message)
                                }
                            }
                        }
                        when (val state = engineState) {
                            EngineLoadState.Loading -> Surface(modifier = Modifier.fillMaxSize()) {
                                Box(
                                    modifier = Modifier.fillMaxSize(),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    CircularProgressIndicator()
                                }
                            }

                            is EngineLoadState.Failed -> Surface(modifier = Modifier.fillMaxSize()) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .padding(24.dp),
                                    verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                ) {
                                    Text(
                                        text = state.message?.takeIf { it.isNotBlank() }
                                            ?: stringResource(R.string.chat_engine_init_failed),
                                        style = MaterialTheme.typography.bodyLarge,
                                        color = MaterialTheme.colorScheme.error,
                                    )
                                    Button(onClick = { engineInitAttempt += 1 }) {
                                        Text(stringResource(R.string.chat_engine_retry))
                                    }
                                }
                            }

                            is EngineLoadState.Ready -> {
                        val chatEngine = state.engine
                        val pendingRecoveryKey by app.pendingRecoveryKey.collectAsState()
                        val roomDrafts by app.roomDrafts.collectAsState()
                        val sendingRoomIds by app.sendingRoomIds.collectAsState()
                        val pendingQrVerification by app.pendingQrVerification.collectAsState()
                        val visibleRoomId = if (!showSettings && destination == TopDestination.CHATS) {
                            selectedRoomId
                        } else {
                            null
                        }
                        val currentVisibleRoomId by rememberUpdatedState(visibleRoomId)
                        DisposableEffect(chatEngine) {
                            var refreshJob: Job? = null
                            val unsubscribe = chatEngine.addCacheListener {
                                lifecycleScope.launch {
                                    refreshJob?.cancel()
                                    refreshJob = lifecycleScope.launch {
                                        val unread = withContext(Dispatchers.IO) {
                                            runCatching {
                                                chatEngine.cachedRooms().sumOf { it.unreadCount.coerceAtLeast(0) }
                                            }.getOrDefault(0)
                                        }
                                        app.messageNotifier.showUnreadSummary(unread)
                                    }
                                }
                            }
                            onDispose {
                                unsubscribe()
                                refreshJob?.cancel()
                            }
                        }
                        LaunchedEffect(chatEngine) {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                                !notificationPermissionRequested &&
                                ContextCompat.checkSelfPermission(
                                    this@MainActivity,
                                    Manifest.permission.POST_NOTIFICATIONS,
                                ) != PackageManager.PERMISSION_GRANTED
                            ) {
                                notificationPermissionRequested = true
                                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                            }
                            withContext(Dispatchers.IO) {
                                runCatching { chatEngine.crypto.publishKeys() }
                            }
                            lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
                                while (isActive) {
                                    withContext(Dispatchers.IO) {
                                        runCatching {
                                            val rooms = chatEngine.syncBootstrap()
                                            val unread = rooms.sumOf { it.unreadCount.coerceAtLeast(0) }
                                            app.messageNotifier.showUnreadSummary(unread)
                                        }
                                        val activeRoom = currentVisibleRoomId
                                        if (activeRoom != null) {
                                            runCatching { chatEngine.syncRoomPage(activeRoom, markRead = false) }
                                        }
                                    }
                                    delay(FOREGROUND_REFRESH_INTERVAL_MS)
                                }
                            }
                        }
                        if (showSettings) {
                            SettingsScreen(
                                account = active,
                                crypto = chatEngine.crypto,
                                themeSelection = themeSelection,
                                railOnRight = railOnRight,
                                pendingRecoveryKey = pendingRecoveryKey,
                                onSetupIdentity = { app.setupIdentity(chatEngine.crypto) },
                                onAcknowledgeRecoveryKey = { app.clearPendingRecoveryKey() },
                                pendingQrVerification = pendingQrVerification,
                                onStartQrOffer = { app.startQrVerificationOffer(chatEngine.crypto) },
                                onPollQrPeer = { offer -> app.pollQrVerificationPeer(chatEngine.crypto, offer) },
                                onApproveQrPeer = { offer, peer ->
                                    app.approveQrVerification(chatEngine.crypto, offer, peer)
                                },
                                onJoinQrVerification = { raw -> app.joinQrVerification(chatEngine.crypto, raw) },
                                onPollFinishQrJoin = { join ->
                                    app.pollAndFinishQrVerification(chatEngine.crypto, join)
                                },
                                onCancelQrVerification = { app.cancelQrVerification(chatEngine.crypto) },
                                scannedQrText = scannedE2eeQr,
                                onClearScannedQr = { scannedE2eeQr = null },
                                onRequestScanQr = { launchQrScanner(QrTarget.E2EE_VERIFY) },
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
                        } else {
                            AppShell(
                                account = active,
                                chatEngine = chatEngine,
                                destination = destination,
                                onSelectDestination = { destination = it },
                                selectedRoomId = selectedRoomId,
                                onSelectRoom = { selectedRoomId = it },
                                roomDrafts = roomDrafts,
                                sendingRoomIds = sendingRoomIds,
                                onUpdateRoomDraft = { rid, draft -> app.updateRoomDraft(rid, draft) },
                                onSendTextMessage = { rid, text, replyId ->
                                    app.sendRoomTextMessage(chatEngine, rid, text, replyId)
                                },
                                railOnRight = railOnRight,
                                onOpenSettings = { showSettings = true },
                                onSignOut = {
                                    showSettings = false
                                    destination = TopDestination.CHATS
                                    selectedRoomId = null
                                    app.messageNotifier.showUnreadSummary(0)
                                    app.signInController.signOut()
                                },
                                onRequestPickAttachment = { roomId, replyToId ->
                                    pendingUploadTarget = roomId to replyToId
                                    openAttachmentLauncher.launch(arrayOf("*/*"))
                                },
                                onDownloadAttachment = { descriptor ->
                                    if (!ChatEngine.isWithinInMemoryAttachmentLimit(descriptor)) {
                                        val limitMiB = minOf(
                                            AttachmentCipher.maxPlaintextBytes(),
                                            ChatEngine.MAX_IN_MEMORY_ATTACHMENT_BYTES,
                                        ) / (1024 * 1024)
                                        Toast.makeText(
                                            this@MainActivity,
                                            "Attachment exceeds the $limitMiB MiB in-memory download limit.",
                                            Toast.LENGTH_LONG,
                                        ).show()
                                    } else {
                                        pendingDownloadDescriptor = descriptor
                                        pendingDownloadAttachmentId = descriptor.blob.attachmentId
                                        saveAttachmentLauncher.launch(descriptor.name.ifBlank { "attachment" })
                                    }
                                },
                            )
                        }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun uploadSelectedAttachment(uri: Uri, roomId: String, replyToId: String?) {
        val app = application as KyMessagesApp
        val active = app.signInController.account.value ?: return
        lifecycleScope.launch {
            try {
                val engine = withContext(Dispatchers.IO) { app.chatEngineFor(active) }
                app.sendRoomAttachment(engine, roomId, uri, replyToId)
            } catch (e: CancellationException) {
                throw e
            } catch (err: Exception) {
                Toast.makeText(
                    this@MainActivity,
                    err.message ?: getString(R.string.chat_attachment_upload_failed),
                    Toast.LENGTH_LONG,
                ).show()
            }
        }
    }

    private fun downloadAndSaveAttachmentById(uri: Uri, attachmentId: String) {
        val app = application as KyMessagesApp
        val active = app.signInController.account.value ?: return
        lifecycleScope.launch {
            val descriptor = withContext(Dispatchers.IO) {
                runCatching {
                    app.chatEngineFor(active).findAttachmentDescriptor(attachmentId)
                }.getOrNull()
            }
            if (descriptor == null) {
                Toast.makeText(
                    this@MainActivity,
                    getString(R.string.chat_attachment_download_failed),
                    Toast.LENGTH_LONG,
                ).show()
                return@launch
            }
            downloadAndSaveAttachment(uri, descriptor)
        }
    }

    private fun downloadAndSaveAttachment(uri: Uri, descriptor: FileAttachmentDescriptor) {
        val app = application as KyMessagesApp
        val active = app.signInController.account.value ?: return
        lifecycleScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val engine = app.chatEngineFor(active)
                    val plaintext = engine.downloadAndDecryptAttachment(descriptor)
                    contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(plaintext)
                        out.flush()
                    } ?: error("Could not open destination file")
                }
            }
            result.onSuccess {
                Toast.makeText(
                    this@MainActivity,
                    getString(R.string.chat_attachment_saved, descriptor.name),
                    Toast.LENGTH_SHORT,
                ).show()
            }.onFailure { err ->
                Toast.makeText(
                    this@MainActivity,
                    err.message ?: getString(R.string.chat_attachment_download_failed),
                    Toast.LENGTH_LONG,
                ).show()
            }
        }
    }

    private fun launchQrScanner(target: QrTarget) {
        qrTarget = target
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

    private companion object {
        const val STATE_QR_TARGET = "qr_target"
        const val STATE_PENDING_UPLOAD_ROOM = "pending_upload_room"
        const val STATE_PENDING_UPLOAD_REPLY = "pending_upload_reply"
        const val STATE_PENDING_DOWNLOAD_ATTACHMENT_ID = "pending_download_attachment_id"
        const val STATE_NOTIFICATION_PERM_REQUESTED = "notification_perm_requested"
        const val FOREGROUND_REFRESH_INTERVAL_MS = 10_000L
    }
}

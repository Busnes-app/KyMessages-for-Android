package org.kysecurity.messages

import android.Manifest
import android.app.PictureInPictureParams
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.util.Rational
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
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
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
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.kysecurity.messages.calls.CallManager
import org.kysecurity.messages.core.NewDocument
import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.calls.CallSnapshot
import org.kysecurity.messages.core.chat.ChatEngine
import org.kysecurity.messages.core.crypto.AttachmentCipher
import org.kysecurity.messages.core.crypto.FileAttachmentDescriptor
import org.kysecurity.messages.core.keyring.BrowserAllowList
import org.kysecurity.messages.core.keyring.HostedKeyringAccessGate
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.SessionShellGate
import org.kysecurity.messages.core.keyring.lifecycle.SignInRequest
import org.kysecurity.messages.core.keyring.toAdvert
import org.kysecurity.messages.core.session.AppReset
import org.kysecurity.messages.core.session.AccessState
import org.kysecurity.messages.keyring.AndroidAppLinkPreflight
import org.kysecurity.messages.keyring.CustomTabsBrowserResolver
import org.kysecurity.messages.notifications.UnreadPollScheduler
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.ui.AppDialog
import org.kysecurity.messages.ui.AppShell
import org.kysecurity.messages.ui.CallScreen
import org.kysecurity.messages.ui.FirstUseDialog
import org.kysecurity.messages.ui.KeyringLockScreen
import org.kysecurity.messages.ui.hasWayBack
import org.kysecurity.messages.ui.KyMessagesTheme
import org.kysecurity.messages.ui.RemoveFromPhoneButton
import org.kysecurity.messages.ui.SettingsScreen
import org.kysecurity.messages.ui.SignInScreen
import org.kysecurity.messages.ui.TopDestination

class MainActivity : ComponentActivity() {
    private enum class QrTarget { SIGN_IN_PAIRING, E2EE_VERIFY }

    private sealed interface EngineLoadState {
        data object Loading : EngineLoadState
        data class Ready(val engine: ChatEngine, val callManager: CallManager) : EngineLoadState
        data class Failed(val message: String?) : EngineLoadState
    }

    private var qrTarget = QrTarget.SIGN_IN_PAIRING
    private var scannedPairPayload by mutableStateOf<String?>(null)
    private var scannedE2eeQr by mutableStateOf<String?>(null)

    private var pendingUploadTarget: Pair<String, String?>? = null
    private var pendingDownloadDescriptor: FileAttachmentDescriptor? = null
    private var pendingDownloadAttachmentId: String? = null
    private var notificationPermissionRequested = false
    private var inPictureInPicture by mutableStateOf(false)

    /** Goes up each time the screen comes back: the phone may have slept for days. */
    private var starts by mutableIntStateOf(0)

    /** Over the chats from a return until the server has answered, when its last confirmation is old. */
    private val returnCover = org.kysecurity.messages.ui.ReturnCover(this)
    private var showCallScreen by mutableStateOf(true)
    private var pendingOpenRoomId by mutableStateOf<String?>(null)
    private val callPermissionSlot = org.kysecurity.messages.core.ring.CallPermissionSlot()
    private var permissionPromptClosedSeq by mutableIntStateOf(0)
    private var pendingEnableVideo = false

    /** The account, and its stretch of access, whose first call waits in [callPermissionSlot] for its address notice. */
    private var callAddressNoticeFor by mutableStateOf<String?>(null)

    /** After a pause this is another one, so nobody is asked about an old call. */
    private fun noticeKey(account: org.kysecurity.messages.storage.StoredAccount, accessEpoch: Long) =
        account.origin + "\n" + account.userId + "\n" + accessEpoch

    private fun isRingAnswerCurrent(ringId: String): Boolean =
        (application as? KyMessagesApp)?.ringController?.isRingAnswerStillCurrent(ringId) == true

    private val callPermissionsLauncher =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { results ->
            handleCallPermissionsResult(results)
        }

    internal fun handleCallPermissionsResult(results: Map<String, Boolean>) {
        val pending = callPermissionSlot.consumeForResult(::isRingAnswerCurrent)
        permissionPromptClosedSeq++
        val enableVideoAfterGrant = pendingEnableVideo
        pendingEnableVideo = false

        if (pending != null) {
            val pendingRingId = pending.ringId
            val now = (application as KyMessagesApp).sessionOwner.current()
            if (pending.account != null && pending.account != now.account?.let { noticeKey(it, now.accessEpoch) }) {
                pendingRingId?.let(::declineAnsweredRing)
                return
            }
            val micGranted = results[Manifest.permission.RECORD_AUDIO] == true ||
                ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
            if (!micGranted) {
                pendingRingId?.let(::declineAnsweredRing)
                Toast.makeText(this, getString(R.string.call_permission_mic_required), Toast.LENGTH_LONG).show()
                return
            }
            val camGranted = results[Manifest.permission.CAMERA] == true ||
                ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
            val wantVideo = pending.video && camGranted
            if (pending.video && !camGranted) {
                Toast.makeText(this, getString(R.string.call_permission_cam_required), Toast.LENGTH_SHORT).show()
            }
            startCallWithPermissions(pending.roomId, wantVideo, pendingRingId, pending.protectIp)
            return
        }
        if (enableVideoAfterGrant) {
            val camGranted = results[Manifest.permission.CAMERA] == true ||
                ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
            if (camGranted) {
                val app = application as KyMessagesApp
                val snap = app.sessionOwner.current()
                val active = snap.account ?: return
                if (!snap.isActive) return
                val startEpoch = snap.accessEpoch
                lifecycleScope.launch {
                    callManagerOrToast(active, startEpoch)?.toggleVideo()
                }
            } else {
                Toast.makeText(this, getString(R.string.call_permission_cam_required), Toast.LENGTH_SHORT).show()
            }
        }
    }

    internal fun setPendingCallLaunchForTest(roomId: String, video: Boolean, ringId: String?, account: String? = null, protectIp: Boolean = false) {
        callPermissionSlot.setForTest(
            org.kysecurity.messages.core.ring.PendingCallPermission(
                roomId = roomId,
                video = video,
                ringId = ringId,
                account = account,
                protectIp = protectIp,
            ),
        )
    }

    internal fun tryAcquireCallPermissionForTest(roomId: String, video: Boolean, ringId: String?): Boolean =
        callPermissionSlot.tryAcquire(
            org.kysecurity.messages.core.ring.PendingCallPermission(
                roomId = roomId,
                video = video,
                ringId = ringId,
            ),
        )

    internal fun hasPendingCallLaunchForTest(): Boolean = callPermissionSlot.current != null

    internal fun isPendingCallLaunchCancelledForTest(): Boolean = callPermissionSlot.current?.cancelled == true

    internal fun pendingCallLaunchRingIdForTest(): String? = callPermissionSlot.current?.ringId

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (!granted) return@registerForActivityResult
            val app = application as KyMessagesApp
            val snap = app.sessionOwner.current()
            val active = snap.account ?: return@registerForActivityResult
            if (!snap.isActive) return@registerForActivityResult
            val startEpoch = snap.accessEpoch
            lifecycleScope.launch {
                val unread = withContext(Dispatchers.IO) {
                    runCatching {
                        val engine = app.chatEngineFor(active, expectedEpoch = startEpoch)
                        engine.cachedRooms().sumOf { it.unreadCount.coerceAtLeast(0) }
                    }.getOrDefault(0)
                }
                if (unread > 0) {
                    app.messageNotifier.showUnreadSummary(unread, expectedEpoch = startEpoch)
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
        saveAttachment(uri, desc, attachmentId)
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
        outState.putBoolean(STATE_SHOW_CALL_SCREEN, showCallScreen)
        callPermissionSlot.current?.let { launch ->
            outState.putString(STATE_PENDING_CALL_ROOM, launch.roomId)
            outState.putBoolean(STATE_PENDING_CALL_VIDEO, launch.video)
            launch.ringId?.let { outState.putString(STATE_PENDING_CALL_RING_ID, it) }
            outState.putBoolean(STATE_PENDING_CALL_CANCELLED, launch.cancelled)
            outState.putString(STATE_PENDING_CALL_ACCOUNT, launch.account)
            outState.putBoolean(STATE_PENDING_CALL_PROTECT_IP, launch.protectIp)
        }
        outState.putBoolean(STATE_PENDING_ENABLE_VIDEO, pendingEnableVideo)
        outState.putString(STATE_CALL_ADDRESS_NOTICE, callAddressNoticeFor)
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
            showCallScreen = state.getBoolean(STATE_SHOW_CALL_SCREEN, true)
            val callRoom = state.getString(STATE_PENDING_CALL_ROOM)
            if (!callRoom.isNullOrBlank()) {
                callPermissionSlot.restore(
                    org.kysecurity.messages.core.ring.PendingCallPermission(
                        roomId = callRoom,
                        video = state.getBoolean(STATE_PENDING_CALL_VIDEO, false),
                        ringId = state.getString(STATE_PENDING_CALL_RING_ID),
                        cancelled = state.getBoolean(STATE_PENDING_CALL_CANCELLED, false),
                        account = state.getString(STATE_PENDING_CALL_ACCOUNT),
                        protectIp = state.getBoolean(STATE_PENDING_CALL_PROTECT_IP, false),
                    ),
                    ::isRingAnswerCurrent,
                )
            }
            pendingEnableVideo = state.getBoolean(STATE_PENDING_ENABLE_VIDEO, false)
            callAddressNoticeFor = state.getString(STATE_CALL_ADDRESS_NOTICE)
        }

        val app = application as KyMessagesApp
        consumeOpenRoomExtra(intent)
        lifecycleScope.launch {
            app.ringController.endedRingEvents.collect { endedRingId ->
                callPermissionSlot.markRingEnded(endedRingId)
                closeEndedCallAddressNotice()
            }
        }
        closeEndedCallAddressNotice() // its ring may have ended while the app was not running
        lifecycleScope.launch {
            var opened = false
            app.sessionOwner.snapshot.collect { snap ->
                opened = opened || snap.isActive
                // Android restarted the app and the keys aren't open yet: that is no pause.
                if (callAddressNoticeFor == null || (!opened && snap.access == AccessState.CLASSIFYING)) return@collect
                if (!snap.isActive || callAddressNoticeFor != snap.account?.let { noticeKey(it, snap.accessEpoch) }) {
                    // Also a ring of the session before, which no longer counts as current.
                    val ringId = callPermissionSlot.current?.ringId
                    closeCallAddressNotice()
                    ringId?.let(::declineAnsweredRing)
                }
            }
        }
        if (BuildConfig.ALLOW_SCREENSHOTS &&
            intent?.getBooleanExtra("demo_mode", false) == true &&
            app.signInController.account.value == null
        ) {
            app.signInController.enterDemo()
        }
        var themeSelection by mutableStateOf(app.preferencesStore.themeSelection())
        var railOnRight by mutableStateOf(app.preferencesStore.railOnRight())
        var requireDeviceLockForKeyring by mutableStateOf(app.preferencesStore.requireDeviceLockForKeyring())

        setContent {
            CompositionLocalProvider(org.kysecurity.messages.ui.LocalReturnCover provides returnCover) { KyMessagesTheme(selection = themeSelection) {
                val sessionSnap by app.sessionOwner.snapshot.collectAsState()
                val active = app.signInController.account.collectAsState().value
                // Whatever ends an account, its open screens end with it and never open for the next one.
                var showSettings by rememberSaveable(active?.origin, active?.userId) { mutableStateOf(false) }
                var destination by rememberSaveable(active?.origin, active?.userId) { mutableStateOf(TopDestination.CHATS) }
                var selectedRoomId by rememberSaveable(active?.origin, active?.userId) { mutableStateOf<String?>(null) }
                val signInBusy by app.signInController.busy.collectAsState()
                val signInError by app.signInController.error.collectAsState()
                val resetting by app.resetting.collectAsState()
                val accountEnded by app.accountEndedNotice.collectAsState()
                val awaitingSsoPair by app.signInController.awaitingSsoPair.collectAsState()
                val pendingMfa by app.signInController.pendingMfa.collectAsState()
                val lifecycleState by app.keyring.state.collectAsState()
                var clockReads by remember { mutableIntStateOf(0) }
                // Read from the clock on every start and change, so nothing shows after the limit.
                val overdue = remember(starts, lifecycleState, sessionSnap, clockReads) {
                    lifecycleState is KeyringUiState.Ready && !app.keyring.isConfirmed()
                }
                if (lifecycleState is KeyringUiState.Ready) {
                    LaunchedEffect(starts, lifecycleState, overdue) {
                        while (true) {
                            delay(if (overdue) 250L else app.keyring.nextClockReadMs())
                            clockReads++
                        }
                    }
                }
                // Access that opens on an old confirmation waits for a new one, for a few seconds at most.
                val ready = lifecycleState is KeyringUiState.Ready
                var openedAnswered by remember(ready) { mutableStateOf(!ready || !app.keyring.isCheckDue()) }
                LaunchedEffect(starts, ready) {
                    if (ready && app.keyring.isCheckDue()) app.keyring.awaitDueCheck()
                    app.signInController.awaitDueCheck()
                    openedAnswered = true
                    if (returnCover.isUp) {
                        // What the answer changed is drawn first, so the chats never show in between.
                        repeat(2) { withFrameNanos { } }
                        returnCover.lift()
                    }
                }
                val handOverRefusal = app.signInController.handOverRefusal.collectAsState().value
                    ?.takeIf { it.appliesTo(sessionSnap) }
                // Between two tries the lifecycle is idle for a moment; the reason stays on the screen.
                val keyringState = when {
                    overdue || !openedAnswered -> KeyringUiState.Unlocking
                    handOverRefusal != null && lifecycleState is KeyringUiState.Idle ->
                        KeyringUiState.Locked(reason = handOverRefusal.reason, origin = active?.origin)
                    else -> lifecycleState
                }
                val hasCachedSubkey by app.keyring.hasCachedSubkey.collectAsState()
                LaunchedEffect(keyringState) {
                    val stepUp = keyringState as? KeyringUiState.StepUpRequired ?: return@LaunchedEffect
                    startKeyringSignIn(
                        origin = stepUp.origin,
                        settings = null,
                        fresh = true,
                        isRetry = true,
                        pin = active?.pin,
                    )
                }
                BackHandler(enabled = active != null && showSettings) {
                    showSettings = false
                }
                val signInRestoring by app.signInRestoring.collectAsState(initial = false)
                val firstUse by app.firstUseQuestion.pending.collectAsState()
                firstUse?.let { question -> FirstUseDialog(onAnswer = question::answer, account = question.account) }
                when {
                    resetting != null -> Surface(modifier = Modifier.fillMaxSize()) {
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(24.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            Text(
                                text = stringResource(R.string.signin_account_ended),
                                style = MaterialTheme.typography.titleMedium,
                            )
                            if (resetting == AppReset.Step.RESET) {
                                Text(
                                    text = stringResource(R.string.reset_after_access_ended),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                    sessionSnap.access == AccessState.STORAGE_ERROR -> Surface(modifier = Modifier.fillMaxSize()) {
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(24.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
                            horizontalAlignment = Alignment.CenterHorizontally,
                        ) {
                            Text(
                                text = stringResource(R.string.storage_recovery_title),
                                style = MaterialTheme.typography.titleLarge,
                            )
                            Text(
                                text = sessionSnap.storageErrorReason.orEmpty(),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Button(onClick = { app.retryUnverifiedWipes() }) {
                                Text(stringResource(R.string.storage_recovery_retry))
                            }
                            if (sessionSnap.unverifiedWipeSealedAccount == null) {
                                TextButton(onClick = { app.recoverUnreadableFilesForSignIn() }) {
                                    Text(stringResource(R.string.storage_recovery_sign_in_again))
                                }
                                if (app.sessionOwner.savedSessionUnread) {
                                    Text(
                                        text = stringResource(R.string.storage_recovery_earlier_sign_in),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                RemoveFromPhoneButton(onRemove = { app.removeEverythingFromPhone() })
                            }
                        }
                    }

                    active == null -> SignInScreen(
                        authApi = app.authApi,
                        signInBusy = signInBusy,
                        signInError = signInError,
                        accountEnded = accountEnded,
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
                        onSubmitManualPairing = { raw ->
                            app.signInController.submitManualPairing(raw, deviceLabel())
                        },
                        onEnterDemo = {
                            app.signInController.enterDemo()
                        },
                        keyringState = keyringState,
                        restoring = signInRestoring,
                        onStartKeyringSignIn = { origin, settings, fresh ->
                            startKeyringSignIn(origin, settings, fresh)
                        },
                        onRetryKeyringSignIn = { origin, fresh ->
                            startKeyringSignIn(origin, settings = null, fresh = fresh, isRetry = true)
                        },
                        onPickKeyringBrowser = { browser ->
                            app.keyring.launchPickedBrowser(browser) { _, url ->
                                CustomTabsBrowserResolver.launchCustomTab(this@MainActivity, url, browser)
                            }
                        },
                        onOpenAppLinkSettings = { pkg -> openAppLinkSettings(pkg) },
                        onDismissKeyringState = { app.keyring.resetToIdle() },
                    )

                    active.authMode == AuthMode.DEMO -> {
                        val demoSession = remember { app.demoChatSession() }
                        val scopedDrafts by app.scopedRoomDrafts.collectAsState()
                        val roomDrafts = scopedDrafts.draftsFor(app.draftScopeFor(active))
                        var demoCall by remember { mutableStateOf<CallSnapshot?>(null) }
                        var demoSpeaker by remember { mutableStateOf(false) }
                        val exitDemo: () -> Unit = {
                            demoCall = null
                            demoSpeaker = false
                            showSettings = false
                            showCallScreen = true
                            destination = TopDestination.CHATS
                            selectedRoomId = null
                            app.signInController.signOut()
                        }
                        val activeDemoCall = demoCall
                        if (activeDemoCall != null && showCallScreen) {
                            val callRoomName = remember(activeDemoCall.roomId, demoSession) {
                                demoSession.cachedRooms().firstOrNull { it.id == activeDemoCall.roomId }?.name
                                    .orEmpty().ifBlank { activeDemoCall.roomId }
                            }
                            BackHandler { showCallScreen = false }
                            CallScreen(
                                roomName = callRoomName,
                                snapshot = activeDemoCall,
                                renderState = null,
                                inPictureInPicture = false,
                                speakerphoneOverride = demoSpeaker,
                                onToggleAudio = {
                                    val nextAudio = !activeDemoCall.audio
                                    demoCall = activeDemoCall.copy(
                                        audio = nextAudio,
                                        tiles = activeDemoCall.tiles.map { t ->
                                            if (t.isLocal) t.copy(audio = nextAudio) else t
                                        },
                                    )
                                },
                                onToggleVideo = {
                                    val nextVideo = !activeDemoCall.video
                                    demoCall = activeDemoCall.copy(
                                        video = nextVideo,
                                        tiles = activeDemoCall.tiles.map { t ->
                                            if (t.isLocal) t.copy(video = nextVideo) else t
                                        },
                                    )
                                },
                                onSwitchCamera = {},
                                onToggleSpeakerphone = { demoSpeaker = !demoSpeaker },
                                onToggleProtectIp = {
                                    demoCall = activeDemoCall.copy(protectIp = !activeDemoCall.protectIp)
                                },
                                onAllowWithoutE2EE = {},
                                onEnterPip = { showCallScreen = false },
                                onMinimize = { showCallScreen = false },
                                onLeave = {
                                    demoCall = null
                                    demoSpeaker = false
                                    showCallScreen = true
                                },
                            )
                        } else if (showSettings) {
                            SettingsScreen(
                                account = active,
                                crypto = null,
                                themeSelection = themeSelection,
                                railOnRight = railOnRight,
                                pendingRecoveryKey = null,
                                onSetupIdentity = {},
                                onAcknowledgeRecoveryKey = {},
                                pendingQrVerification = PendingQrVerification(),
                                onStartQrOffer = { error("Unavailable in demo mode") },
                                onPollQrPeer = { null },
                                onApproveQrPeer = { _, _ -> },
                                onJoinQrVerification = { error("Unavailable in demo mode") },
                                onPollFinishQrJoin = { null },
                                onCancelQrVerification = {},
                                scannedQrText = null,
                                onClearScannedQr = {},
                                onRequestScanQr = {},
                                onSelectTheme = { next -> themeSelection = next },
                                onSelectRailOnRight = { onRight -> railOnRight = onRight },
                                onExitDemo = exitDemo,
                                onBack = { showSettings = false },
                            )
                        } else {
                            val miniRoomName = remember(activeDemoCall?.roomId, demoSession) {
                                val rid = activeDemoCall?.roomId ?: return@remember ""
                                demoSession.cachedRooms().firstOrNull { it.id == rid }?.name
                                    .orEmpty().ifBlank { rid }
                            }
                            AppShell(
                                account = active,
                                chatSession = demoSession,
                                destination = destination,
                                onSelectDestination = { destination = it },
                                selectedRoomId = selectedRoomId,
                                onSelectRoom = { selectedRoomId = it },
                                roomDrafts = roomDrafts,
                                sendingRoomIds = emptySet(),
                                activeCallsByRoom = emptyMap(),
                                minimizedCall = activeDemoCall,
                                minimizedCallRoomName = miniRoomName,
                                onExpandActiveCall = { showCallScreen = true },
                                onLeaveActiveCall = {
                                    demoCall = null
                                    demoSpeaker = false
                                    showCallScreen = true
                                },
                                onStartCall = { roomId, video ->
                                    demoCall = demoSession.startDemoCall(roomId, video)
                                    showCallScreen = true
                                },
                                onUpdateRoomDraft = { rid, draft -> app.updateRoomDraft(active, rid, draft) },
                                onSendTextMessage = { rid, text, replyId ->
                                    demoSession.sendTextMessage(rid, text, replyId)
                                    app.updateRoomDraft(active, rid, RoomComposerDraft())
                                },
                                railOnRight = railOnRight,
                                onOpenSettings = { showSettings = true },
                                onSignOut = exitDemo,
                                onRequestPickAttachment = { _, _ ->
                                    Toast.makeText(
                                        this@MainActivity,
                                        getString(R.string.demo_attachment_disabled),
                                        Toast.LENGTH_SHORT,
                                    ).show()
                                },
                                onDownloadAttachment = {},
                            )
                        }
                    }

                    else -> {
                        val isSigningOut = sessionSnap.access == AccessState.SIGNING_OUT ||
                            active.sessionState == org.kysecurity.messages.core.keyring.SavedSessionState.SIGNING_OUT
                        val shellGate = when {
                            isSigningOut -> SessionShellGate.SESSION_SIGNING_OUT
                            // The server wants keyring sign-in: the same screen as for a hosted account, with the reason.
                            handOverRefusal != null -> HostedKeyringAccessGate.evaluate(
                                hostedKeyring = true,
                                unverifiedBuild = false,
                                keyringState = keyringState,
                            )
                            sessionSnap.access == AccessState.PAUSED && !active.hostedKeyring -> SessionShellGate.SESSION_PAUSED
                            else -> HostedKeyringAccessGate.evaluate(
                                hostedKeyring = active.hostedKeyring,
                                unverifiedBuild = active.keyringUnverifiedBuild,
                                keyringState = keyringState,
                                reauthRequired = active.reauthRequired || !active.pendingRevocationEndpoint.isNullOrBlank(),
                                signingOut = false,
                            )
                        }
                        if (active.hostedKeyring && !isSigningOut) {
                            LaunchedEffect(
                                active.origin,
                                active.userId,
                                active.sessionToken,
                                active.keyringUnverifiedBuild,
                            ) {
                                if (app.keyring.state.value is KeyringUiState.Idle) app.keyring.unlock()
                            }
                        }

                        if (shellGate != SessionShellGate.ALLOW_APP_SHELL) {
                            var showPausedSignOutDialog by rememberSaveable(active.origin, active.userId) {
                                mutableStateOf(false)
                            }
                            var showLosesKeysDialog by rememberSaveable(active.origin, active.userId) {
                                mutableStateOf(false)
                            }
                            val signOutScope = rememberCoroutineScope()
                            val signOutFromLock: () -> Unit = {
                                showPausedSignOutDialog = false
                                showLosesKeysDialog = false
                                showSettings = false
                                showCallScreen = true
                                destination = TopDestination.CHATS
                                selectedRoomId = null
                                app.messageNotifier.showUnreadSummary(0)
                                app.signInController.signOut()
                            }
                            if (showLosesKeysDialog) LosesKeysDialog(onSignOut = signOutFromLock, onDismiss = { showLosesKeysDialog = false })
                            if (showPausedSignOutDialog) {
                                AppDialog(
                                    onDismissRequest = { showPausedSignOutDialog = false },
                                    title = { Text(stringResource(R.string.ordinary_sign_out_dialog_title)) },
                                    text = { Text(stringResource(R.string.ordinary_sign_out_dialog_body)) },
                                    confirmButton = {
                                        TextButton(onClick = signOutFromLock) {
                                            Text(stringResource(R.string.action_sign_out))
                                        }
                                    },
                                    dismissButton = {
                                        TextButton(onClick = { showPausedSignOutDialog = false }) {
                                            Text(stringResource(R.string.action_cancel))
                                        }
                                    },
                                )
                            }
                            if (showSettings) {
                                SettingsScreen(
                                    account = active,
                                    crypto = null,
                                    themeSelection = themeSelection,
                                    railOnRight = railOnRight,
                                    pendingRecoveryKey = null,
                                    onSetupIdentity = {},
                                    onAcknowledgeRecoveryKey = {},
                                    pendingQrVerification = PendingQrVerification(),
                                    onStartQrOffer = { error("Unavailable while keyring is locked") },
                                    onPollQrPeer = { null },
                                    onApproveQrPeer = { _, _ -> },
                                    onJoinQrVerification = { error("Unavailable while keyring is locked") },
                                    onPollFinishQrJoin = { null },
                                    onCancelQrVerification = {},
                                    scannedQrText = null,
                                    onClearScannedQr = {},
                                    onRequestScanQr = {},
                                    onSelectTheme = { next ->
                                        themeSelection = next
                                        app.preferencesStore.setThemeSelection(next)
                                    },
                                    onSelectRailOnRight = { onRight ->
                                        railOnRight = onRight
                                        app.preferencesStore.setRailOnRight(onRight)
                                    },
                                    keyringState = keyringState,
                                    requireDeviceLockForKeyring = requireDeviceLockForKeyring,
                                    onOpenUrl = { url -> openExternalHttps(url) },
                                    onToggleRequireDeviceLockForKeyring = { required ->
                                        if (app.setRequireDeviceLockForKeyring(required)) {
                                            requireDeviceLockForKeyring = required
                                        } else {
                                            Toast.makeText(
                                                this@MainActivity,
                                                getString(R.string.keyring_device_lock_unavailable),
                                                Toast.LENGTH_LONG,
                                            ).show()
                                        }
                                    },
                                    onUnlockKeyring = {
                                        showSettings = false
                                        val locked = keyringState as? KeyringUiState.Locked
                                        if (locked?.requiresDeviceAuth == true && hasCachedSubkey) {
                                            app.keyring.unlock()
                                        } else {
                                            startKeyringSignIn(
                                                origin = active.origin,
                                                settings = null,
                                                fresh = false,
                                                isRetry = true,
                                                pin = active.pin,
                                            )
                                        }
                                    },
                                    onBack = { showSettings = false },
                                )
                            } else {
                                val lockScopedDrafts by app.scopedRoomDrafts.collectAsState()
                                val lockRoomDrafts = lockScopedDrafts.draftsFor(app.draftScopeFor(active))
                                KeyringLockScreen(
                                    account = active,
                                    gate = shellGate,
                                    keyringState = keyringState,
                                    restoring = signInRestoring,
                                    hasCachedSubkey = hasCachedSubkey,
                                    hasUnsentDrafts = lockRoomDrafts.isNotEmpty(),
                                    onRetryPausedConnection = {
                                        if (active.hostedKeyring) {
                                            app.keyring.refreshProfile()
                                        } else {
                                            app.signInController.validateRestoredSession()
                                        }
                                    },
                                    onRetrySignOut = {
                                        app.signInController.retryPendingSignOut()
                                    },
                                    onReauthenticatePaused = signOutFromLock,
                                    onUnlockWithDeviceLock = {
                                        app.keyring.unlock()
                                    },
                                    onReauthenticate = { fresh ->
                                        startKeyringSignIn(
                                            origin = active.origin,
                                            settings = null,
                                            fresh = fresh,
                                            isRetry = true,
                                            pin = active.pin,
                                        )
                                    },
                                    onPickBrowser = { browser ->
                                        app.keyring.launchPickedBrowser(browser) { _, url ->
                                            CustomTabsBrowserResolver.launchCustomTab(this@MainActivity, url, browser)
                                        }
                                    },
                                    onOpenInstallUrl = { url -> openExternalHttps(url) },
                                    onOpenAppLinkSettings = { pkg -> openAppLinkSettings(pkg) },
                                    onOpenSettings = { showSettings = true },
                                    onSignOut = {
                                        if (active.hostedKeyring) {
                                            signOutScope.launch {
                                                val ask = hasWayBack(active, shellGate, keyringState, hasCachedSubkey) &&
                                                    app.signOutLosesKeys(active)
                                                if (ask) showLosesKeysDialog = true else signOutFromLock()
                                            }
                                        } else {
                                            showPausedSignOutDialog = true
                                        }
                                    },
                                )
                            }
                        } else {
                        var engineInitAttempt by remember(active.origin, active.userId, active.sessionToken) {
                            mutableIntStateOf(0)
                        }
                        fun opened(): EngineLoadState.Ready? {
                            val engine = app.peekChatEngine(active) ?: return null
                            return app.peekCallManager(active)?.let { EngineLoadState.Ready(engine, it) }
                        }
                        // key: another session starts from nothing. Kept, the value would still be the last one's for a moment.
                        val engineState by key(active.origin, active.userId, active.sessionToken) {
                            produceState<EngineLoadState>(
                                initialValue = opened() ?: EngineLoadState.Loading,
                                key1 = engineInitAttempt,
                                // Reload by itself once the server is classified as non-keyring.
                                key2 = active.keyringClassified,
                            ) {
                                val cached = opened()
                                if (cached != null) {
                                    value = cached
                                } else {
                                    value = EngineLoadState.Loading
                                    value = try {
                                        // The lifecycle says Ready a moment before it publishes the engine.
                                        if (active.hostedKeyring) {
                                            withTimeoutOrNull(HOSTED_ENGINE_WAIT_MS) {
                                                while (app.peekChatEngine(active) == null) delay(50)
                                            }
                                        }
                                        val engine = withContext(Dispatchers.IO) { app.chatEngineFor(active) }
                                        // Here and not while the screen is drawn: a pause in between is a message, not a crash.
                                        EngineLoadState.Ready(engine, app.callManagerFor(active, engine))
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (err: Exception) {
                                        EngineLoadState.Failed(err.message)
                                    }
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
                        val callManager = state.callManager
                        val activeEpoch = sessionSnap.accessEpoch
                        val activeCall by callManager.activeCall.collectAsState()
                        val activeCallsByRoom by callManager.activeCallsByRoom.collectAsState()
                        val callRenderState by callManager.renderState.collectAsState()
                        val callError by callManager.callError.collectAsState()
                        val pendingRecoveryKey by app.pendingRecoveryKey.collectAsState()
                        val scopedDrafts by app.scopedRoomDrafts.collectAsState()
                        val roomDrafts = scopedDrafts.draftsFor(app.draftScopeFor(active))
                        val sendingRoomIds by app.sendingRoomIds.collectAsState()
                        var showOrdinarySignOutDialog by rememberSaveable(active.origin, active.userId) {
                            mutableStateOf(false)
                        }
                        var showLosesKeysDialog by rememberSaveable(active.origin, active.userId) {
                            mutableStateOf(false)
                        }
                        val pendingQrVerification by app.pendingQrVerification.collectAsState()
                        val pendingAnswerSeq by app.ringController.pendingAnswerSeq.collectAsState()
                        val deviceUnlockedSeq by app.deviceUnlockedSeq.collectAsState()
                        val visibleRoomId = if (!showSettings && destination == TopDestination.CHATS) {
                            selectedRoomId
                        } else {
                            null
                        }
                        val currentVisibleRoomId by rememberUpdatedState(visibleRoomId)

                        LaunchedEffect(chatEngine, callManager, pendingAnswerSeq, permissionPromptClosedSeq) {
                            if (callPermissionSlot.hasActivePrompt()) {
                                return@LaunchedEffect
                            }
                            val pending = app.ringController.consumePendingAnswerIfStillCurrent()
                                ?: return@LaunchedEffect
                            destination = TopDestination.CHATS
                            selectedRoomId = pending.roomId
                            showSettings = false
                            requestStartCall(
                                roomId = pending.roomId,
                                video = pending.video,
                                ringId = pending.ringId,
                            )
                        }

                        LaunchedEffect(chatEngine, pendingOpenRoomId) {
                            val openRoom = pendingOpenRoomId ?: return@LaunchedEffect
                            pendingOpenRoomId = null
                            destination = TopDestination.CHATS
                            selectedRoomId = openRoom
                            showSettings = false
                        }

                        LaunchedEffect(callError) {
                            val err = callError ?: return@LaunchedEffect
                            Toast.makeText(this@MainActivity, err, Toast.LENGTH_LONG).show()
                            callManager.clearError()
                        }
                        LaunchedEffect(activeCall != null, showCallScreen) {
                            updateAutoPipParams(activeCall != null && showCallScreen)
                        }
                        DisposableEffect(chatEngine, activeEpoch) {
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
                                        app.messageNotifier.showUnreadSummary(unread, expectedEpoch = activeEpoch)
                                    }
                                }
                            }
                            onDispose {
                                unsubscribe()
                                refreshJob?.cancel()
                            }
                        }
                        val backupFull by chatEngine.crypto.backupFull.collectAsState()
                        val restoreUnfinished by chatEngine.crypto.restoreUnfinished.collectAsState()
                        var showDeviceReregisteredNotice by remember(chatEngine) {
                            mutableStateOf(false)
                        }
                        LaunchedEffect(chatEngine, callManager, activeEpoch) {
                            UnreadPollScheduler.schedule(this@MainActivity)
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
                                val noticed = runCatching { chatEngine.crypto.reregisteredNoticePending() }
                                    .getOrDefault(false)
                                if (noticed) {
                                    withContext(Dispatchers.Main) { showDeviceReregisteredNotice = true }
                                }
                                runCatching { callManager.ensureSocketConnected() }
                            }
                            lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
                                while (isActive) {
                                    withContext(Dispatchers.IO) {
                                        runCatching {
                                            val rooms = chatEngine.syncBootstrap()
                                            callManager.updateBootstrapCalls(
                                                chatEngine.lastBootstrapCalls,
                                                chatEngine.lastBootstrapSfuAvailable,
                                            )
                                            val unread = rooms.sumOf { it.unreadCount.coerceAtLeast(0) }
                                            app.messageNotifier.showUnreadSummary(unread, expectedEpoch = activeEpoch)
                                        }
                                        val activeRoom = currentVisibleRoomId
                                        if (activeRoom != null) {
                                            runCatching { chatEngine.syncRoomPage(activeRoom, markRead = false) }
                                            runCatching { callManager.refreshRoomCallState(activeRoom) }
                                        }
                                    }
                                    delay(FOREGROUND_REFRESH_INTERVAL_MS)
                                }
                            }
                        }
                        if (callAddressNoticeFor == noticeKey(active, activeEpoch)) CallAddressNotice(active)
                        val lostCall by callManager.lostCall.collectAsState()
                        val rooms = remember(lostCall, chatEngine) {
                            if (lostCall == null) emptyList() else runCatching { chatEngine.cachedRooms() }.getOrDefault(emptyList())
                        }
                        val lostRoom = rooms.firstOrNull { it.id == lostCall?.roomId }
                        // A room that is closed, or that they are no longer in, has no call to go back to.
                        val roomIsOver = lostRoom?.closed ?: rooms.isNotEmpty()
                        lostCall?.takeIf { !returnCover.isUp && activeCall == null && !roomIsOver }?.let { lost ->
                            AppDialog(
                                onDismissRequest = { callManager.clearLostCall() },
                                title = { Text(stringResource(R.string.call_lost_title)) },
                                text = {
                                    val name = lostRoom?.name.orEmpty()
                                    Text(if (lost.roomId == visibleRoomId || name.isBlank()) lost.why else "${lost.why} ($name)")
                                },
                                confirmButton = {
                                    TextButton(
                                        onClick = {
                                            callManager.clearLostCall()
                                            requestStartCall(lost.roomId, lost.video, protectIp = lost.protectIp)
                                        },
                                    ) { Text(stringResource(R.string.call_lost_join_again)) }
                                },
                                dismissButton = {
                                    TextButton(onClick = { callManager.clearLostCall() }) {
                                        Text(stringResource(R.string.call_lost_dismiss))
                                    }
                                },
                            )
                        }
                        val callSnapshot = activeCall
                        if (callSnapshot != null && (showCallScreen || inPictureInPicture)) {
                            val callRoomName = remember(callSnapshot.roomId, chatEngine) {
                                runCatching {
                                    chatEngine.cachedRooms().firstOrNull { it.id == callSnapshot.roomId }?.name
                                }.getOrNull().orEmpty().ifBlank { callSnapshot.roomId }
                            }
                            BackHandler(enabled = !inPictureInPicture) {
                                showCallScreen = false
                            }
                            CallScreen(
                                roomName = callRoomName,
                                snapshot = callSnapshot,
                                renderState = callRenderState,
                                inPictureInPicture = inPictureInPicture,
                                onToggleAudio = { lifecycleScope.launch { callManager.toggleAudio() } },
                                onToggleVideo = {
                                    if (!callSnapshot.video &&
                                        ContextCompat.checkSelfPermission(this@MainActivity, Manifest.permission.CAMERA) !=
                                        PackageManager.PERMISSION_GRANTED
                                    ) {
                                        pendingEnableVideo = true
                                        callPermissionsLauncher.launch(arrayOf(Manifest.permission.CAMERA))
                                    } else {
                                        lifecycleScope.launch { callManager.toggleVideo() }
                                    }
                                },
                                onSwitchCamera = { lifecycleScope.launch { callManager.switchCamera() } },
                                onToggleSpeakerphone = { callManager.toggleSpeakerphone() },
                                onToggleProtectIp = { lifecycleScope.launch { callManager.toggleProtectIp() } },
                                onAllowWithoutE2EE = { lifecycleScope.launch { callManager.allowWithoutE2EE() } },
                                onEnterPip = { enterCallPictureInPicture() },
                                onMinimize = { showCallScreen = false },
                                onLeave = {
                                    showCallScreen = true
                                    lifecycleScope.launch { callManager.leaveCall() }
                                },
                            )
                        } else if (showSettings) {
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
                                keyringState = keyringState,
                                requireDeviceLockForKeyring = requireDeviceLockForKeyring,
                                onOpenUrl = { url -> openExternalHttps(url) },
                                onToggleRequireDeviceLockForKeyring = { required ->
                                    if (app.setRequireDeviceLockForKeyring(required)) {
                                        requireDeviceLockForKeyring = required
                                    } else {
                                        Toast.makeText(
                                            this@MainActivity,
                                            getString(R.string.keyring_device_lock_unavailable),
                                            Toast.LENGTH_LONG,
                                        ).show()
                                    }
                                },
                                onUnlockKeyring = {
                                    val locked = keyringState as? KeyringUiState.Locked
                                    if (locked?.requiresDeviceAuth == true && hasCachedSubkey) {
                                        app.keyring.unlock()
                                    } else {
                                        startKeyringSignIn(
                                            origin = active.origin,
                                            settings = null,
                                            fresh = false,
                                            isRetry = true,
                                            pin = active.pin,
                                        )
                                    }
                                },
                                onBack = { showSettings = false },
                            )
                        } else {
                            val miniRoomName = remember(callSnapshot?.roomId, chatEngine) {
                                val rid = callSnapshot?.roomId ?: return@remember ""
                                runCatching {
                                    chatEngine.cachedRooms().firstOrNull { it.id == rid }?.name
                                }.getOrNull().orEmpty().ifBlank { rid }
                            }
                            val lockedBanner = when {
                                active.hostedKeyring && active.keyringUnverifiedBuild -> {
                                    val host = KeyringOriginPolicy.hostOf(active.origin).orEmpty()
                                        .ifBlank { KeyringOriginPolicy.hostOf(BuildConfig.HOSTED_ORIGIN).orEmpty() }
                                    stringResource(R.string.keyring_unverified_build_body, host, BuildConfig.BRAND_NAME)
                                }
                                active.hostedKeyring && keyringState is KeyringUiState.Locked ->
                                    (keyringState as KeyringUiState.Locked).reason
                                else -> null
                            }
                            val signOutScope = rememberCoroutineScope()
                            val executeSignOut: () -> Unit = {
                                showOrdinarySignOutDialog = false
                                showLosesKeysDialog = false
                                showSettings = false
                                showCallScreen = true
                                destination = TopDestination.CHATS
                                selectedRoomId = null
                                app.messageNotifier.showUnreadSummary(0)
                                app.signInController.signOut()
                            }
                            if (showLosesKeysDialog) LosesKeysDialog(onSignOut = executeSignOut, onDismiss = { showLosesKeysDialog = false })
                            if (showOrdinarySignOutDialog) {
                                AppDialog(
                                    onDismissRequest = { showOrdinarySignOutDialog = false },
                                    title = { Text(stringResource(R.string.ordinary_sign_out_dialog_title)) },
                                    text = { Text(stringResource(R.string.ordinary_sign_out_dialog_body)) },
                                    confirmButton = {
                                        TextButton(onClick = executeSignOut) {
                                            Text(stringResource(R.string.action_sign_out))
                                        }
                                    },
                                    dismissButton = {
                                        TextButton(onClick = { showOrdinarySignOutDialog = false }) {
                                            Text(stringResource(R.string.action_cancel))
                                        }
                                    },
                                )
                            }
                            AppShell(
                                account = active,
                                chatSession = chatEngine,
                                destination = destination,
                                onSelectDestination = { destination = it },
                                selectedRoomId = selectedRoomId,
                                onSelectRoom = { selectedRoomId = it },
                                roomDrafts = roomDrafts,
                                sendingRoomIds = sendingRoomIds,
                                activeCallsByRoom = activeCallsByRoom,
                                minimizedCall = callSnapshot,
                                minimizedCallRoomName = miniRoomName,
                                onExpandActiveCall = { showCallScreen = true },
                                onLeaveActiveCall = {
                                    showCallScreen = true
                                    lifecycleScope.launch { callManager.leaveCall() }
                                },
                                onStartCall = { roomId, video ->
                                    requestStartCall(roomId, video)
                                },
                                onUpdateRoomDraft = { rid, draft -> app.updateRoomDraft(active, rid, draft) },
                                onSendTextMessage = { rid, text, replyId ->
                                    app.sendRoomTextMessage(active, chatEngine, rid, text, replyId)
                                },
                                railOnRight = railOnRight,
                                onOpenSettings = { showSettings = true },
                                onSignOut = {
                                    if (active.hostedKeyring) {
                                        signOutScope.launch {
                                            if (app.signOutLosesKeys(active)) showLosesKeysDialog = true else executeSignOut()
                                        }
                                    } else {
                                        showOrdinarySignOutDialog = true
                                    }
                                },
                                onRequestPickAttachment = { roomId, replyToId ->
                                    pendingUploadTarget = roomId to replyToId
                                    openAttachmentLauncher.launch(arrayOf("*/*"))
                                },
                                onRetryPendingAttachment = { roomId, pending ->
                                    uploadSelectedAttachment(
                                        uri = Uri.parse(pending.uriString),
                                        roomId = roomId,
                                        replyToId = pending.replyToId,
                                        existingIdempotencyKey = pending.idempotencyKey,
                                    )
                                },
                                onClearPendingAttachment = { roomId ->
                                    app.clearPendingRoomAttachment(active, roomId)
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
                                keyringLockedBanner = lockedBanner,
                                serverModeNoticeBanner = if (sessionSnap.serverModeNotice && !active.hostedKeyring) {
                                    stringResource(R.string.server_mode_changed_notice, BuildConfig.BRAND_NAME)
                                } else {
                                    null
                                },
                                onServerModeSignIn = {
                                    startKeyringSignIn(
                                        origin = active.origin,
                                        settings = null,
                                        fresh = false,
                                        isRetry = false,
                                        pin = active.pin,
                                    )
                                },
                                syncPaused = false,
                                onRetrySyncConnection = { app.signInController.validateRestoredSession() },
                                onReauthenticatePaused = executeSignOut,
                                cacheRetrySignal = deviceUnlockedSeq,
                                restoreUnfinishedBanner = if (restoreUnfinished) stringResource(R.string.restore_unfinished) else null,
                                backupFullBanner = when {
                                    !backupFull -> null
                                    active.hostedKeyring -> stringResource(R.string.backup_full_banner_hosted)
                                    else -> stringResource(R.string.backup_full_banner)
                                },
                                deviceReregisteredBanner = if (showDeviceReregisteredNotice) {
                                    stringResource(R.string.e2ee_device_reregistered_banner)
                                } else {
                                    null
                                },
                                onDismissDeviceReregisteredBanner = {
                                    showDeviceReregisteredNotice = false
                                    lifecycleScope.launch(Dispatchers.IO) {
                                        runCatching { chatEngine.crypto.dismissReregisteredNotice() }
                                    }
                                },
                            )
                        }
                            }
                        }
                        }
                    }
                }
            } }
        }
    }

    override fun onStart() {
        super.onStart()
        starts++
        val app = application as? KyMessagesApp ?: return
        if (app.keyring.state.value is KeyringUiState.Ready && app.keyring.isCheckDue() || app.signInController.isCheckDue()) {
            returnCover.put()
        }
        app.setActiveActivity(this)
    }

    override fun onStop() {
        (application as? KyMessagesApp)?.clearActiveActivity(this)
        super.onStop()
    }

    override fun onResume() {
        super.onResume()
        val app = application as? KyMessagesApp ?: return
        app.notifyDeviceUnlocked()
        app.keyring.onHostActivityResumed()
        app.pendingLogoutQueue.flush(resetBackoff = true)
        app.signInController.retryPendingPausePersistence()
        app.signInController.retryPendingSignOut()
        val snap = app.sessionOwner.snapshot.value
        if (snap.unverifiedWipeSealedAccount != null || snap.access == AccessState.STORAGE_ERROR) {
            app.retryUnverifiedWipes()
        }
        val currentAccount = app.signInController.account.value
        if (currentAccount != null && !currentAccount.hostedKeyring && currentAccount.authMode != AuthMode.DEMO &&
            currentAccount.sessionState != org.kysecurity.messages.core.keyring.SavedSessionState.SIGNING_OUT &&
            snap.access != AccessState.SIGNING_OUT &&
            (
                currentAccount.reauthRequired || !currentAccount.pendingRevocationEndpoint.isNullOrBlank() ||
                    app.signInController.handOverRefusal.value?.appliesTo(snap) == true
                )
        ) {
            app.signInController.validateRestoredSession()
        }
        // Back from installing a browser: try the same sign-in again.
        (app.keyring.state.value as? KeyringUiState.BrowserInstallRequired)?.let { waiting ->
            startKeyringSignIn(waiting.origin, settings = null, fresh = waiting.fresh, isRetry = true, pin = app.signInController.account.value?.pin)
        }
    }

    override fun onPictureInPictureModeChanged(
        isInPictureInPictureMode: Boolean,
        newConfig: Configuration,
    ) {
        super.onPictureInPictureModeChanged(isInPictureInPictureMode, newConfig)
        inPictureInPicture = isInPictureInPictureMode
    }

    private fun updateAutoPipParams(enabled: Boolean) {
        if (!packageManager.hasSystemFeature(PackageManager.FEATURE_PICTURE_IN_PICTURE)) return
        runCatching {
            val params = PictureInPictureParams.Builder()
                .setAspectRatio(Rational(9, 16))
                .setAutoEnterEnabled(enabled)
                .build()
            setPictureInPictureParams(params)
        }
    }

    private fun enterCallPictureInPicture() {
        if (!packageManager.hasSystemFeature(PackageManager.FEATURE_PICTURE_IN_PICTURE)) return
        runCatching {
            val params = PictureInPictureParams.Builder()
                .setAspectRatio(Rational(9, 16))
                .setAutoEnterEnabled(true)
                .build()
            enterPictureInPictureMode(params)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        consumeOpenRoomExtra(intent)
    }

    private fun consumeOpenRoomExtra(incoming: Intent?) {
        val roomId = incoming
            ?.getStringExtra(org.kysecurity.messages.ring.RingNotificationManager.EXTRA_OPEN_ROOM_ID)
            ?.takeIf { it.isNotBlank() }
            ?: return
        incoming.removeExtra(org.kysecurity.messages.ring.RingNotificationManager.EXTRA_OPEN_ROOM_ID)
        pendingOpenRoomId = roomId
    }

    /**
     * Sends a durable decline so the caller and other devices do not keep ringing until expiry;
     * falls back to local teardown if the ring is no longer active.
     */
    private fun declineAnsweredRing(ringId: String) {
        val controller = (application as? KyMessagesApp)?.ringController ?: return
        if (!controller.onDeclineByRingId(ringId)) controller.finishAnsweredOrEndedRing(ringId)
    }

    private fun closeEndedCallAddressNotice() {
        if (callAddressNoticeFor == null) return
        val call = callPermissionSlot.current
        if (call == null || call.cancelled || call.ringId?.let { !isRingAnswerCurrent(it) } == true) closeCallAddressNotice()
    }

    /** Frees the slot and returns the call that waited for the notice, unless its ring has ended. */
    private fun closeCallAddressNotice(): org.kysecurity.messages.core.ring.PendingCallPermission? {
        callAddressNoticeFor = null
        val pending = callPermissionSlot.consumeForResult(::isRingAnswerCurrent)
        permissionPromptClosedSeq++
        return pending
    }

    /** Asked once per account on this device, before its first call. */
    @Composable
    private fun CallAddressNotice(account: org.kysecurity.messages.storage.StoredAccount) {
        val cancel = { closeCallAddressNotice()?.ringId?.let(::declineAnsweredRing); Unit }
        // "Hide IP" exists only where the server has a call server.
        val canHide by produceState(false, account.origin, account.userId) {
            val app = application as KyMessagesApp
            var manager = app.peekCallManager(account)
            while (manager == null) {
                delay(200)
                manager = app.peekCallManager(account)
            }
            manager.sfuAvailable.collect { value = it }
        }
        AppDialog(
            onDismissRequest = cancel,
            title = { Text(stringResource(R.string.call_first_title)) },
            text = {
                val told = stringResource(R.string.call_first_address)
                Text(if (canHide) told + " " + stringResource(R.string.call_first_address_hide) else told)
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        (application as KyMessagesApp).preferencesStore.rememberCallAddressTold(account.origin, account.userId)
                        closeCallAddressNotice()?.let { requestStartCall(it.roomId, it.video, it.ringId, it.protectIp) }
                    },
                ) { Text(stringResource(R.string.call_join_active)) }
            },
            dismissButton = {
                TextButton(onClick = cancel) { Text(stringResource(R.string.action_cancel)) }
            },
        )
    }

    private fun requestStartCall(roomId: String, video: Boolean, ringId: String? = null, protectIp: Boolean = false) {
        val app = application as KyMessagesApp
        if (ringId != null && !isRingAnswerCurrent(ringId)) return
        val snap = app.sessionOwner.current()
        val account = snap.account
        if (account == null) {
            ringId?.let(::declineAnsweredRing)
            return
        }
        val key = noticeKey(account, snap.accessEpoch)
        if (!app.preferencesStore.callAddressTold(account.origin, account.userId)) {
            // The slot keeps the call, so a competing ring cannot take this notice's answer.
            val call = org.kysecurity.messages.core.ring.PendingCallPermission(
                roomId, video, ringId, account = key, protectIp = protectIp,
            )
            if (callPermissionSlot.tryAcquire(call)) callAddressNoticeFor = key
            closeEndedCallAddressNotice() // it may have ended just now
            return
        }
        val needed = ArrayList<String>()
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            needed += Manifest.permission.RECORD_AUDIO
        }
        if (video &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            needed += Manifest.permission.CAMERA
        }
        if (needed.isNotEmpty()) {
            // Keep the slot occupied while any permission dialog is open so a competing ring
            // cannot claim the slot and receive the open dialog's result.
            if (!callPermissionSlot.tryAcquire(
                    org.kysecurity.messages.core.ring.PendingCallPermission(
                        roomId = roomId,
                        video = video,
                        ringId = ringId,
                        account = key,
                        protectIp = protectIp,
                    ),
                )
            ) {
                return
            }
            try {
                callPermissionsLauncher.launch(needed.toTypedArray())
            } catch (_: Throwable) {
                callPermissionSlot.releaseOnLaunchFailure()
                permissionPromptClosedSeq++
            }
            return
        }
        startCallWithPermissions(roomId, video, ringId, protectIp)
    }

    /** Null, with the reason on screen, when the session was paused or ended meanwhile. */
    private suspend fun callManagerOrToast(
        account: org.kysecurity.messages.storage.StoredAccount,
        epoch: Long,
    ): org.kysecurity.messages.calls.CallManager? {
        val app = application as KyMessagesApp
        return try {
            val engine = withContext(Dispatchers.IO) { app.chatEngineFor(account, expectedEpoch = epoch) }
            app.callManagerFor(account, engine, expectedEpoch = epoch)
        } catch (e: IllegalStateException) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            Toast.makeText(this, e.message, Toast.LENGTH_LONG).show()
            null
        }
    }

    private fun startCallWithPermissions(roomId: String, video: Boolean, ringId: String?, protectIp: Boolean) {
        val app = application as KyMessagesApp
        if (ringId != null && !app.ringController.isRingAnswerStillCurrent(ringId)) {
            return
        }
        val snap = app.sessionOwner.current()
        val active = snap.account
        if (active == null || !snap.isActive) {
            ringId?.let(::declineAnsweredRing)
            return
        }
        val startEpoch = snap.accessEpoch
        showCallScreen = true
        lifecycleScope.launch {
            val mgr = callManagerOrToast(active, startEpoch)
            if (ringId != null && !app.ringController.isRingAnswerStillCurrent(ringId)) {
                return@launch
            }
            if (mgr == null) {
                ringId?.let(::declineAnsweredRing)
                return@launch
            }
            mgr.startOrJoinCall(
                roomId = roomId,
                video = video,
                protectIp = protectIp,
                ringId = ringId,
                isRingStillCurrent = ringId?.let { rid -> { app.ringController.isRingAnswerStillCurrent(rid) } },
                onRingJoinSettled = { settledRingId, joined ->
                    app.ringController.finishAnsweredOrEndedRing(
                        ringId = settledRingId,
                        keepTelecomActive = joined,
                    )
                },
                onRingCallEnded = { endedRingId ->
                    app.ringController.onAnsweredCallEnded(endedRingId)
                },
            )
        }
    }

    private fun uploadSelectedAttachment(
        uri: Uri,
        roomId: String,
        replyToId: String?,
        existingIdempotencyKey: String? = null,
    ) {
        val app = application as KyMessagesApp
        val snap = app.sessionOwner.current()
        val active = snap.account ?: return
        if (!snap.isActive) return
        val startEpoch = snap.accessEpoch
        lifecycleScope.launch {
            try {
                val engine = withContext(Dispatchers.IO) { app.chatEngineFor(active, expectedEpoch = startEpoch) }
                app.sendRoomAttachment(active, engine, roomId, uri, replyToId, existingIdempotencyKey)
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

    private fun saveAttachment(uri: Uri, known: FileAttachmentDescriptor?, attachmentId: String?) {
        val app = application as KyMessagesApp
        val snap = app.sessionOwner.current()
        val active = snap.account?.takeIf { snap.isActive }
        val startEpoch = snap.accessEpoch
        val document = NewDocument(
            size = {
                contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { it.documentSize() }
            },
            delete = { DocumentsContract.deleteDocument(contentResolver, uri) },
        )
        // Undispatched, so that a cancellation can't come before the document is looked after.
        val job = lifecycleScope.launch(start = CoroutineStart.UNDISPATCHED) {
            val result = runCatching {
                document.keepOnlyIfSaved(Dispatchers.IO) {
                    if (active == null) return@keepOnlyIfSaved false
                    withContext(Dispatchers.IO) {
                        val engine = app.chatEngineFor(active, expectedEpoch = startEpoch)
                        val descriptor = known
                            ?: attachmentId?.takeIf { it.isNotBlank() }?.let { engine.findAttachmentDescriptor(it) }
                            ?: return@withContext false
                        val plaintext = engine.downloadAndDecryptAttachment(descriptor)
                        try {
                            if (!app.sessionOwner.isActive(startEpoch)) {
                                throw CancellationException("Session access changed before writing attachment.")
                            }
                            contentResolver.openOutputStream(uri, "wt")?.use { out ->
                                if (!app.sessionOwner.isActive(startEpoch)) {
                                    throw CancellationException("Session access changed before writing attachment.")
                                }
                                out.write(plaintext)
                                out.flush()
                            } ?: error("Could not open destination file")
                        } finally {
                            plaintext.fill(0)
                        }
                        true
                    }
                }
            }
            val err = result.exceptionOrNull()
            if (err is CancellationException) return@launch
            if (result.getOrNull() == true) {
                Toast.makeText(this@MainActivity, getString(R.string.chat_attachment_saved), Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(
                    this@MainActivity,
                    getString(R.string.chat_attachment_download_failed),
                    Toast.LENGTH_LONG,
                ).show()
            }
        }
        app.trackAttachmentExport(job)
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

    private fun deviceLabel(): String = listOf(Build.MANUFACTURER, Build.MODEL)
        .filter { it.isNotBlank() }
        .joinToString(" ")
        .ifBlank { "Android" }

    private fun startKeyringSignIn(
        origin: String,
        settings: ServerSettings?,
        fresh: Boolean,
        isRetry: Boolean = false,
        pin: String? = null,
    ): Boolean {
        val app = application as KyMessagesApp
        val host = KeyringOriginPolicy.hostOf(origin) ?: return false
        val preflight = AndroidAppLinkPreflight.check(this, host)
        val selection = CustomTabsBrowserResolver.resolve(this)
        return app.keyring.beginSignIn(
            SignInRequest(
                origin = origin,
                advert = settings?.toAdvert(),
                preflight = preflight,
                browsers = selection,
                deviceName = deviceLabel(),
                pin = pin,
                fresh = fresh,
                isRetry = isRetry,
                launcher = { pkg, url ->
                    val allowed = BrowserAllowList.findByPackage(pkg)
                    allowed != null && CustomTabsBrowserResolver.launchCustomTab(this, url, allowed)
                },
            ),
        )
    }

    private fun openAppLinkSettings(targetPackageName: String) {
        val intent = AndroidAppLinkPreflight.openByDefaultSettingsIntent(targetPackageName)
        runCatching { startActivity(intent) }.onFailure {
            Toast.makeText(this, getString(R.string.keyring_link_handling_disabled_title), Toast.LENGTH_LONG).show()
        }
    }

    private fun openExternalHttps(url: String): Boolean {
        // Every browser launch: HTTPS, canonical host, never a denied origin.
        val uri = Uri.parse(KeyringOriginPolicy.browserUrlFor(url, BuildConfig.IS_STAGING) ?: return false)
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
        const val STATE_SHOW_CALL_SCREEN = "show_call_screen"
        const val STATE_PENDING_CALL_ROOM = "pending_call_room"
        const val STATE_PENDING_CALL_VIDEO = "pending_call_video"
        const val STATE_PENDING_CALL_RING_ID = "pending_call_ring_id"
        const val STATE_PENDING_CALL_CANCELLED = "pending_call_cancelled"
        const val STATE_PENDING_CALL_ACCOUNT = "pending_call_account"
        const val STATE_PENDING_CALL_PROTECT_IP = "pending_call_protect_ip"
        const val STATE_CALL_ADDRESS_NOTICE = "call_address_notice"
        const val STATE_PENDING_ENABLE_VIDEO = "pending_enable_video"
        const val FOREGROUND_REFRESH_INTERVAL_MS = 10_000L
        const val HOSTED_ENGINE_WAIT_MS = 5_000L
    }
}

/** Asked before a sign-out that may delete keys no backup has. */
@Composable
private fun LosesKeysDialog(onSignOut: () -> Unit, onDismiss: () -> Unit) {
    AppDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.sign_out_loses_keys_title)) },
        text = { Text(stringResource(R.string.sign_out_loses_keys_body)) },
        confirmButton = { TextButton(onClick = onSignOut) { Text(stringResource(R.string.action_sign_out)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.action_cancel)) } },
    )
}

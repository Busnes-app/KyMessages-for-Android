package org.kysecurity.messages.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.VolumeUp
import androidx.compose.material.icons.rounded.CallEnd
import androidx.compose.material.icons.rounded.Cameraswitch
import androidx.compose.material.icons.rounded.Hearing
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.Mic
import androidx.compose.material.icons.rounded.MicOff
import androidx.compose.material.icons.rounded.PictureInPictureAlt
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Videocam
import androidx.compose.material.icons.rounded.VideocamOff
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.hideFromAccessibility
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import io.livekit.android.renderer.TextureViewRenderer
import kotlinx.coroutines.delay
import livekit.org.webrtc.EglBase
import livekit.org.webrtc.RendererCommon
import livekit.org.webrtc.VideoTrack
import org.kysecurity.messages.R
import org.kysecurity.messages.calls.CallVideoRenderState
import org.kysecurity.messages.core.calls.CallConsent
import org.kysecurity.messages.core.calls.CallEncryption
import org.kysecurity.messages.core.calls.CallMode
import org.kysecurity.messages.core.calls.CallParticipantTile
import org.kysecurity.messages.core.calls.CallSnapshot
import org.kysecurity.messages.core.calls.DirectLinkState

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CallScreen(
    roomName: String,
    snapshot: CallSnapshot,
    renderState: CallVideoRenderState?,
    inPictureInPicture: Boolean,
    speakerphoneOverride: Boolean? = null,
    onToggleAudio: () -> Unit,
    onToggleVideo: () -> Unit,
    onSwitchCamera: () -> Unit,
    onToggleSpeakerphone: () -> Unit,
    onToggleProtectIp: () -> Unit,
    onAllowWithoutE2EE: () -> Unit,
    onEnterPip: () -> Unit,
    onMinimize: () -> Unit,
    onLeave: () -> Unit,
) {
    var elapsedSec by remember(snapshot.callId) {
        mutableLongStateOf(((System.currentTimeMillis() - snapshot.startedAtMs).coerceAtLeast(0L)) / 1000L)
    }
    LaunchedEffect(snapshot.callId, snapshot.startedAtMs) {
        while (true) {
            elapsedSec = ((System.currentTimeMillis() - snapshot.startedAtMs).coerceAtLeast(0L)) / 1000L
            delay(1_000L)
        }
    }

    if (inPictureInPicture) {
        PipCallContent(snapshot = snapshot, renderState = renderState)
        return
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = onMinimize) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = stringResource(R.string.call_minimize),
                        )
                    }
                },
                title = {
                    Column {
                        Text(
                            text = roomName.ifBlank { snapshot.roomId },
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            style = MaterialTheme.typography.titleMedium,
                        )
                        val modeLabel = if (snapshot.mode == CallMode.SFU_LIVEKIT) {
                            stringResource(R.string.call_mode_relay)
                        } else {
                            stringResource(R.string.call_mode_direct)
                        }
                        Text(
                            text = "${formatCallDuration(elapsedSec)} · $modeLabel · ${snapshot.tiles.size}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                actions = {
                    IconButton(onClick = onEnterPip) {
                        Icon(
                            imageVector = Icons.Rounded.PictureInPictureAlt,
                            contentDescription = stringResource(R.string.call_pip),
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface,
                ),
            )
        },
        bottomBar = {
            CallControlsBar(
                snapshot = snapshot,
                speakerphoneEnabled = speakerphoneOverride ?: (renderState?.speakerphoneEnabled == true),
                onToggleAudio = onToggleAudio,
                onToggleVideo = onToggleVideo,
                onSwitchCamera = onSwitchCamera,
                onToggleSpeakerphone = onToggleSpeakerphone,
                onToggleProtectIp = onToggleProtectIp,
                onLeave = onLeave,
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 12.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            CallEncryptionBanner(encryption = snapshot.encryption)

            if (snapshot.notice.isNotBlank()) CallNotice(snapshot.notice)
            if (snapshot.tiles.all { it.isLocal }) {
                CallNotice(stringResource(R.string.call_alone), isProblem = false)
            }
            val unlinked = snapshot.unlinkedNames
            if (unlinked.isNotEmpty()) {
                CallNotice(stringResource(R.string.call_unlinked, unlinked.joinToString(", ")))
            }

            if (snapshot.unrostered.isNotEmpty()) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    val warning = unrosteredWarning(snapshot)!!
                    val args = warning.args.toTypedArray()
                    Text(
                        text = if (warning.quantity == null) {
                            stringResource(warning.id, *args)
                        } else {
                            pluralStringResource(warning.id, warning.quantity, *args)
                        },
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }

            if (snapshot.consent != null) {
                GuestConsentCard(
                    consent = snapshot.consent,
                    guestNames = snapshot.guestNames,
                    onContinueWithoutE2EE = onAllowWithoutE2EE,
                    onLeave = onLeave,
                )
            }

            val remoteTiles = snapshot.tiles.filter { !it.isLocal }
            val localTile = snapshot.tiles.firstOrNull { it.isLocal }
            Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                if (remoteTiles.size == 1 && localTile != null) {
                    // One-to-one layout: large remote tile + inset self preview.
                    val remote = remoteTiles.first()
                    ParticipantTileCard(
                        tile = remote,
                        videoTrack = selectTileVideoTrack(remote, renderState),
                        eglBaseContext = renderState?.eglBaseContext,
                        mirror = false,
                        modifier = Modifier.fillMaxSize(),
                    )
                    Box(
                        modifier = Modifier
                            .align(Alignment.BottomEnd)
                            .padding(12.dp)
                            .size(width = 112.dp, height = 152.dp),
                    ) {
                        ParticipantTileCard(
                            tile = localTile,
                            videoTrack = selectTileVideoTrack(localTile, renderState),
                            eglBaseContext = renderState?.eglBaseContext,
                            mirror = renderState?.usingFrontCamera != false,
                            modifier = Modifier.fillMaxSize(),
                        )
                    }
                } else {
                    val columns = if (snapshot.tiles.size <= 1) 1 else 2
                    LazyVerticalGrid(
                        columns = GridCells.Fixed(columns),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.fillMaxSize(),
                    ) {
                        items(snapshot.tiles, key = { it.id }) { tile ->
                            ParticipantTileCard(
                                tile = tile,
                                videoTrack = selectTileVideoTrack(tile, renderState),
                                eglBaseContext = renderState?.eglBaseContext,
                                mirror = tile.isLocal && (renderState?.usingFrontCamera != false),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .aspectRatio(if (columns == 1) 0.85f else 0.8f),
                            )
                        }
                    }
                }
            }
        }
    }
}

private fun selectTileVideoTrack(
    tile: CallParticipantTile,
    renderState: CallVideoRenderState?,
): VideoTrack? {
    if (renderState == null) return null
    if (tile.isLocal) {
        return renderState.localVideoTrack.takeIf { tile.video }
    }
    val screen = renderState.remoteScreenTracks[tile.id].takeIf { tile.screenShare }
    val camera = renderState.remoteVideoTracks[tile.id].takeIf { tile.video }
    return screen ?: camera
}

@Composable
private fun PipCallContent(
    snapshot: CallSnapshot,
    renderState: CallVideoRenderState?,
) {
    val primary = snapshot.tiles.firstOrNull { !it.isLocal } ?: snapshot.tiles.firstOrNull()
    val track = primary?.let { selectTileVideoTrack(it, renderState) }
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.surfaceVariant),
    ) {
        if (primary != null) {
            ParticipantTileCard(
                tile = primary,
                videoTrack = track,
                eglBaseContext = renderState?.eglBaseContext,
                mirror = primary.isLocal && (renderState?.usingFrontCamera != false),
                modifier = Modifier.fillMaxSize(),
            )
        }
        Surface(
            color = MaterialTheme.colorScheme.surface.copy(alpha = 0.82f),
            shape = RoundedCornerShape(8.dp),
            modifier = Modifier
                .align(Alignment.TopStart)
                .padding(6.dp),
        ) {
            Icon(
                imageVector = if (snapshot.encryption == CallEncryption.E2EE) {
                    Icons.Rounded.Lock
                } else {
                    Icons.Rounded.LockOpen
                },
                contentDescription = snapshot.encryption.label,
                tint = if (snapshot.encryption == CallEncryption.E2EE) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.error
                },
                modifier = Modifier.padding(4.dp).size(14.dp),
            )
        }
    }
}

@Composable
private fun CallNotice(text: String, isProblem: Boolean = true) {
    val colors = MaterialTheme.colorScheme
    Surface(
        color = if (isProblem) colors.errorContainer else colors.surfaceVariant,
        shape = RoundedCornerShape(10.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            text = text,
            color = if (isProblem) colors.onErrorContainer else colors.onSurfaceVariant,
            style = MaterialTheme.typography.bodySmall,
            modifier = Modifier.padding(12.dp),
        )
    }
}

@Composable
private fun CallEncryptionBanner(encryption: CallEncryption) {
    val isE2ee = encryption == CallEncryption.E2EE
    Surface(
        color = if (isE2ee) {
            MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f)
        } else {
            MaterialTheme.colorScheme.errorContainer
        },
        shape = RoundedCornerShape(10.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Icon(
                imageVector = if (isE2ee) Icons.Rounded.Lock else Icons.Rounded.LockOpen,
                contentDescription = null,
                tint = if (isE2ee) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                modifier = Modifier.size(18.dp),
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = encryption.label,
                    style = MaterialTheme.typography.labelLarge,
                    color = if (isE2ee) {
                        MaterialTheme.colorScheme.onPrimaryContainer
                    } else {
                        MaterialTheme.colorScheme.onErrorContainer
                    },
                )
                Text(
                    text = encryption.detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (isE2ee) {
                        MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.85f)
                    } else {
                        MaterialTheme.colorScheme.onErrorContainer
                    },
                )
            }
        }
    }
}

@Composable
private fun GuestConsentCard(
    consent: CallConsent,
    guestNames: List<String>,
    onContinueWithoutE2EE: () -> Unit,
    onLeave: () -> Unit,
) {
    val names = guestNames.joinToString(", ").ifBlank { "Someone" }
    val detail = if (consent == CallConsent.RELAY) {
        stringResource(R.string.call_consent_relay_detail, names)
    } else {
        stringResource(R.string.call_consent_guests_detail, names)
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = stringResource(R.string.call_consent_title),
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onErrorContainer,
            )
            Text(
                text = detail,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onErrorContainer,
            )
            Text(
                text = stringResource(R.string.call_address_guests),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onErrorContainer,
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = onContinueWithoutE2EE,
                    modifier = Modifier.weight(1f),
                ) {
                    Text(
                        text = stringResource(R.string.call_consent_continue),
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Button(
                    onClick = onLeave,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text(stringResource(R.string.call_leave))
                }
            }
        }
    }
}

@Composable
private fun ParticipantTileCard(
    tile: CallParticipantTile,
    videoTrack: VideoTrack?,
    eglBaseContext: EglBase.Context?,
    mirror: Boolean,
    modifier: Modifier = Modifier,
) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        tonalElevation = 2.dp,
        modifier = modifier.clip(RoundedCornerShape(14.dp)),
    ) {
        Box(modifier = Modifier.fillMaxSize()) {
            if (videoTrack != null && eglBaseContext != null) {
                WebRtcVideoSurface(
                    track = videoTrack,
                    eglBaseContext = eglBaseContext,
                    mirror = mirror,
                    modifier = Modifier.fillMaxSize(),
                )
            } else {
                val initials = tile.displayName
                    .trim()
                    .split(Regex("\\s+"))
                    .take(2)
                    .mapNotNull { it.firstOrNull()?.uppercaseChar() }
                    .joinToString("")
                    .ifBlank { "?" }
                Box(
                    modifier = Modifier
                        .size(64.dp)
                        .align(Alignment.Center)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.primaryContainer),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = initials,
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                }
            }

            Column(
                modifier = Modifier
                    .align(Alignment.BottomStart)
                    .padding(8.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.78f))
                    .padding(horizontal = 8.dp, vertical = 4.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        text = tile.displayName,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        // A long name gives way to what stands beside it.
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (tile.isGuest) {
                        Text(
                            text = stringResource(R.string.call_guest_badge),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                    if (!tile.audio) {
                        Icon(
                            imageVector = Icons.Rounded.MicOff,
                            contentDescription = stringResource(R.string.call_mute),
                            tint = MaterialTheme.colorScheme.error,
                            modifier = Modifier.size(14.dp),
                        )
                    }
                }
                // On its own line, so that no name can push it out of the tile.
                tile.link?.let { link ->
                    Text(
                        text = stringResource(
                            if (link == DirectLinkState.FAILED) R.string.call_link_failed else R.string.call_link_connecting,
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                    )
                }
            }
        }
    }
}

@Composable
private fun WebRtcVideoSurface(
    track: VideoTrack,
    eglBaseContext: EglBase.Context,
    mirror: Boolean,
    modifier: Modifier = Modifier,
) {
    key(eglBaseContext) {
        var renderer by remember { mutableStateOf<TextureViewRenderer?>(null) }

        DisposableEffect(renderer, track) {
            val view = renderer
            if (view != null) {
                runCatching { track.addSink(view) }
            }
            onDispose {
                if (view != null) {
                    runCatching { track.removeSink(view) }
                }
            }
        }

        AndroidView(
            modifier = modifier,
            factory = { ctx ->
                TextureViewRenderer(ctx).apply {
                    init(eglBaseContext, null)
                    setScalingType(RendererCommon.ScalingType.SCALE_ASPECT_FILL)
                    setMirror(mirror)
                    setEnableHardwareScaler(true)
                    renderer = this
                }
            },
            update = { view ->
                view.setMirror(mirror)
            },
            onRelease = { view ->
                if (renderer === view) {
                    renderer = null
                }
                runCatching { view.release() }
            },
        )
    }
}

@Composable
private fun CallControlsBar(
    snapshot: CallSnapshot,
    speakerphoneEnabled: Boolean,
    onToggleAudio: () -> Unit,
    onToggleVideo: () -> Unit,
    onSwitchCamera: () -> Unit,
    onToggleSpeakerphone: () -> Unit,
    onToggleProtectIp: () -> Unit,
    onLeave: () -> Unit,
) {
    Surface(
        color = MaterialTheme.colorScheme.surface,
        tonalElevation = 3.dp,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 14.dp),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.Top,
        ) {
            FilledTonalIconButton(
                onClick = onToggleAudio,
                colors = if (!snapshot.audio) {
                    IconButtonDefaults.filledTonalIconButtonColors(
                        containerColor = MaterialTheme.colorScheme.errorContainer,
                        contentColor = MaterialTheme.colorScheme.onErrorContainer,
                    )
                } else {
                    IconButtonDefaults.filledTonalIconButtonColors()
                },
            ) {
                Icon(
                    imageVector = if (snapshot.audio) Icons.Rounded.Mic else Icons.Rounded.MicOff,
                    contentDescription = stringResource(
                        if (snapshot.audio) R.string.call_mute else R.string.call_unmute,
                    ),
                )
            }

            FilledTonalIconButton(
                onClick = onToggleVideo,
                colors = if (snapshot.video) {
                    IconButtonDefaults.filledTonalIconButtonColors(
                        containerColor = MaterialTheme.colorScheme.primaryContainer,
                        contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                } else {
                    IconButtonDefaults.filledTonalIconButtonColors()
                },
            ) {
                Icon(
                    imageVector = if (snapshot.video) Icons.Rounded.Videocam else Icons.Rounded.VideocamOff,
                    contentDescription = stringResource(
                        if (snapshot.video) R.string.call_camera_off else R.string.call_camera_on,
                    ),
                )
            }

            FilledTonalIconButton(
                onClick = onSwitchCamera,
                enabled = snapshot.video,
            ) {
                Icon(
                    imageVector = Icons.Rounded.Cameraswitch,
                    contentDescription = stringResource(R.string.call_switch_camera),
                )
            }

            FilledTonalIconButton(
                onClick = onToggleSpeakerphone,
                colors = if (speakerphoneEnabled) {
                    IconButtonDefaults.filledTonalIconButtonColors(
                        containerColor = MaterialTheme.colorScheme.primaryContainer,
                        contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                } else {
                    IconButtonDefaults.filledTonalIconButtonColors()
                },
            ) {
                Icon(
                    imageVector = if (speakerphoneEnabled) {
                        Icons.AutoMirrored.Rounded.VolumeUp
                    } else {
                        Icons.Rounded.Hearing
                    },
                    contentDescription = stringResource(
                        if (speakerphoneEnabled) R.string.call_speaker_on else R.string.call_speaker_off,
                    ),
                )
            }

            if (snapshot.sfuAvailable) {
                val label = stringResource(if (snapshot.protectIpPending) R.string.call_hide_ip_pending else R.string.call_hide_ip)
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    FilledTonalIconButton(
                        onClick = onToggleProtectIp,
                        enabled = !snapshot.protectIpPending,
                        colors = if (snapshot.protectIp) {
                            IconButtonDefaults.filledTonalIconButtonColors(
                                containerColor = MaterialTheme.colorScheme.primaryContainer,
                                contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                            )
                        } else {
                            IconButtonDefaults.filledTonalIconButtonColors()
                        },
                    ) {
                        Icon(imageVector = Icons.Rounded.Shield, contentDescription = label)
                    }
                    // The button already says it to a screen reader.
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelSmall,
                        maxLines = 1,
                        modifier = Modifier.semantics { hideFromAccessibility() },
                    )
                }
            }

            FilledIconButton(
                onClick = onLeave,
                colors = IconButtonDefaults.filledIconButtonColors(
                    containerColor = MaterialTheme.colorScheme.error,
                    contentColor = MaterialTheme.colorScheme.onError,
                ),
            ) {
                Icon(
                    imageVector = Icons.Rounded.CallEnd,
                    contentDescription = stringResource(R.string.call_leave),
                )
            }
        }
    }
}

@Composable
fun ActiveCallMiniBar(
    snapshot: CallSnapshot,
    roomName: String,
    onExpand: () -> Unit,
    onLeave: () -> Unit,
) {
    val isE2ee = snapshot.encryption == CallEncryption.E2EE
    Surface(
        color = if (isE2ee) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.errorContainer,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onExpand),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Icon(
                imageVector = if (isE2ee) Icons.Rounded.Lock else Icons.Rounded.LockOpen,
                contentDescription = snapshot.encryption.label,
                tint = if (isE2ee) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
                modifier = Modifier.size(18.dp),
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "${stringResource(R.string.call_return_to_call)} · ${roomName.ifBlank { snapshot.roomId }}",
                    style = MaterialTheme.typography.labelLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = "${snapshot.encryption.label} · ${snapshot.tiles.size}",
                    style = MaterialTheme.typography.bodySmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            Spacer(modifier = Modifier.width(4.dp))
            IconButton(onClick = onLeave) {
                Icon(
                    imageVector = Icons.Rounded.CallEnd,
                    contentDescription = stringResource(R.string.call_leave),
                    tint = MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

private fun formatCallDuration(totalSeconds: Long): String {
    val hrs = totalSeconds / 3600L
    val mins = (totalSeconds % 3600L) / 60L
    val secs = totalSeconds % 60L
    return if (hrs > 0L) {
        "%d:%02d:%02d".format(hrs, mins, secs)
    } else {
        "%02d:%02d".format(mins, secs)
    }
}

/** A string resource [id] with [args]; a plurals resource when [quantity] is set. */
internal data class UnrosteredWarning(val id: Int, val quantity: Int?, val args: List<Any>)

/**
 * The warning for SFU connections the roster does not name, or null when there are none. On an
 * end-to-end encrypted call they hold no key; on any other call they may receive the media, and
 * the text says so and never claims otherwise.
 */
internal fun unrosteredWarning(snapshot: CallSnapshot): UnrosteredWarning? {
    val who = snapshot.unrostered
    if (who.isEmpty()) return null
    val names = who.joinToString(", ")
    return if (snapshot.encryption == CallEncryption.E2EE) {
        UnrosteredWarning(R.string.call_unrostered, null, listOf(names))
    } else {
        UnrosteredWarning(R.plurals.call_unrostered_relay, who.size, listOf(names, who.size))
    }
}

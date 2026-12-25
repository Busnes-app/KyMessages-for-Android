package org.kysecurity.messages.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Logout
import androidx.compose.material.icons.rounded.ChatBubble
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.kysecurity.messages.R
import org.kysecurity.messages.PendingRoomAttachment
import org.kysecurity.messages.RoomComposerDraft
import org.kysecurity.messages.core.calls.CallSnapshot
import org.kysecurity.messages.core.calls.CallState
import org.kysecurity.messages.core.chat.ChatSession
import org.kysecurity.messages.core.crypto.FileAttachmentDescriptor
import org.kysecurity.messages.storage.StoredAccount

enum class TopDestination { CHATS, SEARCH }

/**
 * Adaptive Material 3 shell: bottom bar on phones, navigation rail on wide foldables (`>= 600.dp`)
 * placed on the right by default with a left/right preference in Settings → Appearance.
 *
 * The account footer displays the user's name and role on the left, with icon-only Settings and
 * Sign-out buttons on the right (never visible "Sign out" text).
 */
@Composable
fun AppShell(
    account: StoredAccount,
    chatSession: ChatSession,
    destination: TopDestination,
    onSelectDestination: (TopDestination) -> Unit,
    selectedRoomId: String?,
    onSelectRoom: (String?) -> Unit,
    roomDrafts: Map<String, RoomComposerDraft>,
    sendingRoomIds: Set<String>,
    activeCallsByRoom: Map<String, CallState>,
    minimizedCall: CallSnapshot?,
    minimizedCallRoomName: String,
    onExpandActiveCall: () -> Unit,
    onLeaveActiveCall: () -> Unit,
    onStartCall: (roomId: String, video: Boolean) -> Unit,
    onUpdateRoomDraft: (roomId: String, RoomComposerDraft) -> Unit,
    onSendTextMessage: suspend (roomId: String, text: String, replyToId: String?) -> Unit,
    railOnRight: Boolean,
    onOpenSettings: () -> Unit,
    onSignOut: () -> Unit,
    onRequestPickAttachment: (roomId: String, replyToId: String?) -> Unit,
    onRetryPendingAttachment: (roomId: String, PendingRoomAttachment) -> Unit = { _, _ -> },
    onClearPendingAttachment: (roomId: String) -> Unit = {},
    onDownloadAttachment: (FileAttachmentDescriptor) -> Unit,
    keyringLockedBanner: String? = null,
    serverModeNoticeBanner: String? = null,
    onServerModeSignIn: () -> Unit = {},
    syncPaused: Boolean = false,
    onRetrySyncConnection: () -> Unit = {},
    onReauthenticatePaused: () -> Unit = {},
    cacheRetrySignal: Long = 0L,
    backupFullBanner: String? = null,
    deviceReregisteredBanner: String? = null,
    onDismissDeviceReregisteredBanner: () -> Unit = {},
) {
    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val wide = maxWidth >= 600.dp
        if (wide) {
            Surface(color = MaterialTheme.colorScheme.background, modifier = Modifier.fillMaxSize()) {
                Row(modifier = Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
                    if (!railOnRight) {
                        AppRail(
                            destination = destination,
                            onSelect = onSelectDestination,
                            onOpenSettings = onOpenSettings,
                            onSignOut = onSignOut,
                        )
                        VerticalDivider(color = MaterialTheme.colorScheme.outline)
                    }
                    Column(modifier = Modifier.weight(1f).fillMaxHeight()) {
                        if (syncPaused) {
                            SyncPausedBanner(
                                onRetry = onRetrySyncConnection,
                                onSignInAgain = onReauthenticatePaused,
                            )
                        }
                        if (!keyringLockedBanner.isNullOrBlank()) {
                            Surface(
                                color = MaterialTheme.colorScheme.surfaceVariant,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = keyringLockedBanner,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                                )
                            }
                        }
                        if (!serverModeNoticeBanner.isNullOrBlank()) {
                            ServerModeNoticeBanner(
                                message = serverModeNoticeBanner,
                                onSignIn = onServerModeSignIn,
                            )
                        }
                        if (!backupFullBanner.isNullOrBlank()) {
                            BackupFullBanner(backupFullBanner)
                        }
                        if (!deviceReregisteredBanner.isNullOrBlank()) {
                            DeviceReregisteredBanner(
                                message = deviceReregisteredBanner,
                                onDismiss = onDismissDeviceReregisteredBanner,
                            )
                        }
                        if (minimizedCall != null) {
                            ActiveCallMiniBar(
                                snapshot = minimizedCall,
                                roomName = minimizedCallRoomName,
                                onExpand = onExpandActiveCall,
                                onLeave = onLeaveActiveCall,
                            )
                        }
                        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                            DestinationContent(
                                destination = destination,
                                chatSession = chatSession,
                                selectedRoomId = selectedRoomId,
                                onSelectRoom = {
                                    onSelectRoom(it)
                                    if (it != null) onSelectDestination(TopDestination.CHATS)
                                },
                                roomDrafts = roomDrafts,
                                sendingRoomIds = sendingRoomIds,
                                activeCallsByRoom = activeCallsByRoom,
                                onUpdateRoomDraft = onUpdateRoomDraft,
                                onSendTextMessage = onSendTextMessage,
                                onRequestPickAttachment = onRequestPickAttachment,
                                onRetryPendingAttachment = onRetryPendingAttachment,
                                onClearPendingAttachment = onClearPendingAttachment,
                                onDownloadAttachment = onDownloadAttachment,
                                onStartCall = onStartCall,
                                syncPaused = syncPaused,
                                cacheRetrySignal = cacheRetrySignal,
                            )
                        }
                        AccountFooter(
                            account = account,
                            onOpenSettings = onOpenSettings,
                            onSignOut = onSignOut,
                        )
                    }
                    if (railOnRight) {
                        VerticalDivider(color = MaterialTheme.colorScheme.outline)
                        AppRail(
                            destination = destination,
                            onSelect = onSelectDestination,
                            onOpenSettings = onOpenSettings,
                            onSignOut = onSignOut,
                        )
                    }
                }
            }
        } else {
            Scaffold(
                containerColor = MaterialTheme.colorScheme.background,
                bottomBar = {
                    Column {
                        AccountFooter(
                            account = account,
                            onOpenSettings = onOpenSettings,
                            onSignOut = onSignOut,
                        )
                        NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                            NavigationBarItem(
                                selected = destination == TopDestination.CHATS,
                                onClick = { onSelectDestination(TopDestination.CHATS) },
                                icon = { Icon(Icons.Rounded.ChatBubble, contentDescription = null) },
                                label = { Text(stringResource(R.string.nav_chats)) },
                            )
                            NavigationBarItem(
                                selected = destination == TopDestination.SEARCH,
                                onClick = { onSelectDestination(TopDestination.SEARCH) },
                                icon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                                label = { Text(stringResource(R.string.nav_search)) },
                            )
                        }
                    }
                },
            ) { innerPadding ->
                // The screens inside have their own Scaffold; without consuming, they would add the bars again.
                Column(modifier = Modifier.fillMaxSize().padding(innerPadding).consumeWindowInsets(innerPadding)) {
                    if (syncPaused) {
                        SyncPausedBanner(
                            onRetry = onRetrySyncConnection,
                            onSignInAgain = onReauthenticatePaused,
                        )
                    }
                    if (!keyringLockedBanner.isNullOrBlank()) {
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceVariant,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                text = keyringLockedBanner,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
                            )
                        }
                    }
                    if (!serverModeNoticeBanner.isNullOrBlank()) {
                        ServerModeNoticeBanner(
                            message = serverModeNoticeBanner,
                            onSignIn = onServerModeSignIn,
                        )
                    }
                    if (!backupFullBanner.isNullOrBlank()) {
                        BackupFullBanner(backupFullBanner)
                    }
                    if (!deviceReregisteredBanner.isNullOrBlank()) {
                        DeviceReregisteredBanner(
                            message = deviceReregisteredBanner,
                            onDismiss = onDismissDeviceReregisteredBanner,
                        )
                    }
                    if (minimizedCall != null) {
                        ActiveCallMiniBar(
                            snapshot = minimizedCall,
                            roomName = minimizedCallRoomName,
                            onExpand = onExpandActiveCall,
                            onLeave = onLeaveActiveCall,
                        )
                    }
                    Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                        DestinationContent(
                            destination = destination,
                            chatSession = chatSession,
                            selectedRoomId = selectedRoomId,
                            onSelectRoom = {
                                onSelectRoom(it)
                                if (it != null) onSelectDestination(TopDestination.CHATS)
                            },
                            roomDrafts = roomDrafts,
                            sendingRoomIds = sendingRoomIds,
                            activeCallsByRoom = activeCallsByRoom,
                            onUpdateRoomDraft = onUpdateRoomDraft,
                            onSendTextMessage = onSendTextMessage,
                            onRequestPickAttachment = onRequestPickAttachment,
                            onRetryPendingAttachment = onRetryPendingAttachment,
                            onClearPendingAttachment = onClearPendingAttachment,
                            onDownloadAttachment = onDownloadAttachment,
                            onStartCall = onStartCall,
                            syncPaused = syncPaused,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SyncPausedBanner(
    onRetry: () -> Unit,
    onSignInAgain: () -> Unit,
) {
    Surface(
        color = MaterialTheme.colorScheme.errorContainer,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
        ) {
            Text(
                text = stringResource(R.string.session_paused_banner),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onErrorContainer,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = onRetry) {
                Text(stringResource(R.string.keyring_try_again))
            }
            TextButton(onClick = onSignInAgain) {
                Text(stringResource(R.string.session_paused_sign_in_again))
            }
        }
    }
}

@Composable
private fun ServerModeNoticeBanner(
    message: String,
    onSignIn: () -> Unit,
) {
    Surface(
        color = MaterialTheme.colorScheme.secondaryContainer,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
        ) {
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSecondaryContainer,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = onSignIn) {
                Text(stringResource(R.string.server_mode_changed_action))
            }
        }
    }
}

@Composable
private fun BackupFullBanner(message: String) {
    Surface(
        color = MaterialTheme.colorScheme.secondaryContainer,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Text(
            text = message,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSecondaryContainer,
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
        )
    }
}

@Composable
private fun DeviceReregisteredBanner(
    message: String,
    onDismiss: () -> Unit,
) {
    Surface(
        color = MaterialTheme.colorScheme.secondaryContainer,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
        ) {
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSecondaryContainer,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.e2ee_device_reregistered_dismiss))
            }
        }
    }
}

@Composable
private fun AppRail(
    destination: TopDestination,
    onSelect: (TopDestination) -> Unit,
    onOpenSettings: () -> Unit,
    onSignOut: () -> Unit,
) {
    NavigationRail(
        containerColor = MaterialTheme.colorScheme.surface,
        windowInsets = WindowInsets(0, 0, 0, 0),
    ) {
        NavigationRailItem(
            selected = destination == TopDestination.CHATS,
            onClick = { onSelect(TopDestination.CHATS) },
            icon = { Icon(Icons.Rounded.ChatBubble, contentDescription = null) },
            label = { Text(stringResource(R.string.nav_chats)) },
        )
        NavigationRailItem(
            selected = destination == TopDestination.SEARCH,
            onClick = { onSelect(TopDestination.SEARCH) },
            icon = { Icon(Icons.Rounded.Search, contentDescription = null) },
            label = { Text(stringResource(R.string.nav_search)) },
        )
        Spacer(modifier = Modifier.weight(1f))
        IconButton(onClick = onOpenSettings) {
            Icon(
                imageVector = Icons.Rounded.Settings,
                contentDescription = stringResource(R.string.action_settings),
            )
        }
        IconButton(onClick = onSignOut) {
            Icon(
                imageVector = Icons.AutoMirrored.Rounded.Logout,
                contentDescription = stringResource(R.string.action_sign_out),
            )
        }
    }
}

@Composable
private fun DestinationContent(
    destination: TopDestination,
    chatSession: ChatSession,
    selectedRoomId: String?,
    onSelectRoom: (String?) -> Unit,
    roomDrafts: Map<String, RoomComposerDraft>,
    sendingRoomIds: Set<String>,
    activeCallsByRoom: Map<String, CallState>,
    onUpdateRoomDraft: (roomId: String, RoomComposerDraft) -> Unit,
    onSendTextMessage: suspend (roomId: String, text: String, replyToId: String?) -> Unit,
    onRequestPickAttachment: (roomId: String, replyToId: String?) -> Unit,
    onRetryPendingAttachment: (roomId: String, PendingRoomAttachment) -> Unit = { _, _ -> },
    onClearPendingAttachment: (roomId: String) -> Unit = {},
    onDownloadAttachment: (FileAttachmentDescriptor) -> Unit,
    onStartCall: (roomId: String, video: Boolean) -> Unit,
    syncPaused: Boolean = false,
    cacheRetrySignal: Long = 0L,
) {
    when (destination) {
        TopDestination.CHATS -> ChatsTabContent(
            chatEngine = chatSession,
            selectedRoomId = selectedRoomId,
            onSelectRoom = onSelectRoom,
            roomDrafts = roomDrafts,
            sendingRoomIds = sendingRoomIds,
            activeCallsByRoom = activeCallsByRoom,
            onUpdateRoomDraft = onUpdateRoomDraft,
            onSendTextMessage = onSendTextMessage,
            onRequestPickAttachment = onRequestPickAttachment,
            onRetryPendingAttachment = onRetryPendingAttachment,
            onClearPendingAttachment = onClearPendingAttachment,
            onDownloadAttachment = onDownloadAttachment,
            onStartCall = onStartCall,
            syncPaused = syncPaused,
            cacheRetrySignal = cacheRetrySignal,
        )
        TopDestination.SEARCH -> OnDeviceSearchScreen(
            chatEngine = chatSession,
            onOpenRoom = { roomId -> onSelectRoom(roomId) },
        )
    }
}

@Composable
private fun AccountFooter(
    account: StoredAccount,
    onOpenSettings: () -> Unit,
    onSignOut: () -> Unit,
) {
    HorizontalDivider(color = MaterialTheme.colorScheme.outline)
    Surface(color = MaterialTheme.colorScheme.surface) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = account.displayName.ifBlank {
                        account.username.ifBlank { account.origin.removePrefix("https://") }
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = account.role,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            IconButton(onClick = onOpenSettings) {
                Icon(
                    imageVector = Icons.Rounded.Settings,
                    contentDescription = stringResource(R.string.action_settings),
                )
            }
            IconButton(onClick = onSignOut) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.Logout,
                    contentDescription = stringResource(R.string.action_sign_out),
                )
            }
        }
    }
}

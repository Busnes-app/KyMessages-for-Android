package org.kysecurity.messages.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AttachFile
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Videocam
import androidx.compose.material3.Badge
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.kysecurity.messages.R
import org.kysecurity.messages.PendingRoomAttachment
import org.kysecurity.messages.RoomComposerDraft
import org.kysecurity.messages.core.calls.CallState
import org.kysecurity.messages.core.chat.CachedMessage
import org.kysecurity.messages.core.chat.ChatSession
import org.kysecurity.messages.core.chat.DecryptState
import org.kysecurity.messages.core.chat.DirectoryUser
import org.kysecurity.messages.core.chat.ReadAckResult
import org.kysecurity.messages.core.chat.RoomSummary
import org.kysecurity.messages.core.chat.SenderIdentityFormat
import org.kysecurity.messages.core.crypto.FileAttachmentDescriptor

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatsTabContent(
    chatEngine: ChatSession,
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
    val scope = rememberCoroutineScope()
    var rooms by remember(chatEngine) { mutableStateOf<List<RoomSummary>>(emptyList()) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var cacheUnreadableError by remember(chatEngine) { mutableStateOf<String?>(null) }
    var showCreateDialog by remember { mutableStateOf(false) }
    var directory by remember { mutableStateOf<List<DirectoryUser>>(emptyList()) }

    DisposableEffect(chatEngine) {
        val unsubscribe = chatEngine.addCacheListener {
            scope.launch {
                try {
                    rooms = withContext(Dispatchers.IO) { chatEngine.cachedRooms() }
                    cacheUnreadableError = null
                } catch (e: org.kysecurity.messages.core.chat.ChatCacheUnreadableException) {
                    cacheUnreadableError = e.message ?: "Could not open local messages right now."
                }
            }
        }
        onDispose { unsubscribe() }
    }

    fun refresh() {
        if (syncPaused) {
            busy = false
            return
        }
        busy = true
        error = null
        scope.launch {
            try {
                rooms = withContext(Dispatchers.IO) { chatEngine.syncBootstrap() }
                cacheUnreadableError = null
            } catch (e: org.kysecurity.messages.core.chat.ChatCacheUnreadableException) {
                cacheUnreadableError = e.message ?: "Could not open local messages right now."
            } catch (e: Exception) {
                error = e.message ?: "Could not refresh chats."
            } finally {
                busy = false
            }
        }
    }

    LaunchedEffect(chatEngine, syncPaused) {
        try {
            rooms = withContext(Dispatchers.IO) { chatEngine.cachedRooms() }
            cacheUnreadableError = null
        } catch (e: org.kysecurity.messages.core.chat.ChatCacheUnreadableException) {
            cacheUnreadableError = e.message ?: "Could not open local messages right now."
        }
        if (!syncPaused) refresh()
    }

    LaunchedEffect(cacheRetrySignal) {
        if (cacheRetrySignal > 0L && cacheUnreadableError != null && !syncPaused) {
            refresh()
        }
    }

    if (selectedRoomId != null) {
        val room = rooms.firstOrNull { it.id == selectedRoomId }
        RoomConversationScreen(
            chatEngine = chatEngine,
            roomId = selectedRoomId,
            roomName = room?.name ?: selectedRoomId,
            composerDraft = roomDrafts[selectedRoomId] ?: RoomComposerDraft(),
            isSending = selectedRoomId in sendingRoomIds,
            activeCall = activeCallsByRoom[selectedRoomId],
            onUpdateDraft = { next -> onUpdateRoomDraft(selectedRoomId, next) },
            onSendTextMessage = { text, replyId -> onSendTextMessage(selectedRoomId, text, replyId) },
            onBack = { onSelectRoom(null) },
            onRequestPickAttachment = { replyId -> onRequestPickAttachment(selectedRoomId, replyId) },
            onRetryPendingAttachment = { att -> onRetryPendingAttachment(selectedRoomId, att) },
            onClearPendingAttachment = { onClearPendingAttachment(selectedRoomId) },
            onDownloadAttachment = onDownloadAttachment,
            onStartCall = { video -> onStartCall(selectedRoomId, video) },
            syncPaused = syncPaused,
            cacheRetrySignal = cacheRetrySignal,
        )
        return
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = { Text(stringResource(R.string.nav_chats)) },
                actions = {
                    IconButton(onClick = { refresh() }, enabled = !busy && !syncPaused) {
                        Icon(Icons.Rounded.Refresh, contentDescription = stringResource(R.string.action_refresh))
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface,
                ),
            )
        },
        floatingActionButton = {
            if (!syncPaused) {
                FloatingActionButton(
                    onClick = {
                        showCreateDialog = true
                        scope.launch {
                            directory = runCatching {
                                withContext(Dispatchers.IO) { chatEngine.listDirectoryUsers() }
                            }.getOrDefault(emptyList())
                        }
                    },
                ) {
                    Icon(Icons.Rounded.Add, contentDescription = stringResource(R.string.chat_new_room))
                }
            }
        },
    ) { innerPadding ->
        Column(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
            if (error != null) {
                Surface(
                    color = MaterialTheme.colorScheme.error.copy(alpha = 0.12f),
                    modifier = Modifier.fillMaxWidth().padding(12.dp),
                    shape = MaterialTheme.shapes.small,
                ) {
                    Text(
                        text = error!!,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(10.dp),
                    )
                }
            }
            if (cacheUnreadableError != null && rooms.isEmpty()) {
                Column(
                    modifier = Modifier.fillMaxSize().padding(24.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        text = stringResource(R.string.chat_cache_unreadable_title),
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = stringResource(R.string.chat_cache_unreadable_body),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Button(onClick = { refresh() }, enabled = !busy) {
                        Text(stringResource(R.string.keyring_try_again))
                    }
                }
            } else if (rooms.isEmpty() && !busy) {
                Column(
                    modifier = Modifier.fillMaxSize().padding(24.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        text = stringResource(R.string.chat_empty_rooms),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else {
                LazyColumn(modifier = Modifier.fillMaxSize()) {
                    items(rooms, key = { it.id }) { room ->
                        RoomRow(
                            room = room,
                            activeCall = activeCallsByRoom[room.id],
                            unreadable = chatEngine.isRoomUnreadable(room.id),
                            onClick = { onSelectRoom(room.id) },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.4f))
                    }
                }
            }
        }
    }

    if (showCreateDialog) {
        NewChatDialog(
            selfUserId = chatEngine.userId,
            users = directory,
            onDismiss = { showCreateDialog = false },
            onCreateChannel = { name ->
                showCreateDialog = false
                scope.launch {
                    try {
                        val created = withContext(Dispatchers.IO) { chatEngine.createChannel(name) }
                        rooms = withContext(Dispatchers.IO) { chatEngine.cachedRooms() }
                        onSelectRoom(created.id)
                    } catch (e: Exception) {
                        error = e.message ?: "Could not create channel."
                    }
                }
            },
            onStartDm = { userId ->
                showCreateDialog = false
                scope.launch {
                    try {
                        val dm = withContext(Dispatchers.IO) { chatEngine.startDm(userId) }
                        rooms = withContext(Dispatchers.IO) { chatEngine.cachedRooms() }
                        onSelectRoom(dm.id)
                    } catch (e: Exception) {
                        error = e.message ?: "Could not start direct message."
                    }
                }
            },
        )
    }
}

@Composable
private fun RoomRow(
    room: RoomSummary,
    activeCall: CallState?,
    unreadable: Boolean = false,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            if (unreadable) {
                Text(
                    text = stringResource(R.string.chat_room_unreadable_title),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error,
                )
            }
            val prefix = if (room.kind == "dm") "" else "# "
            Text(
                text = prefix + room.name,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onBackground,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (room.topic.isNotBlank()) {
                Text(
                    text = room.topic,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        if (activeCall != null && activeCall.active && !activeCall.ended && activeCall.peers.isNotEmpty()) {
            Icon(
                imageVector = Icons.Rounded.Call,
                contentDescription = stringResource(R.string.call_active_banner, activeCall.peers.size),
                tint = MaterialTheme.colorScheme.primary,
            )
        }
        if (room.unreadCount > 0) {
            Badge { Text(room.unreadCount.toString()) }
        }
    }
}

@Composable
private fun NewChatDialog(
    selfUserId: String,
    users: List<DirectoryUser>,
    onDismiss: () -> Unit,
    onCreateChannel: (String) -> Unit,
    onStartDm: (String) -> Unit,
) {
    var channelName by remember { mutableStateOf("") }
    var userQuery by remember { mutableStateOf("") }
    AppDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.chat_new_room)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = channelName,
                    onValueChange = { channelName = it },
                    label = { Text(stringResource(R.string.chat_channel_name_label)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                val allOthers = remember(users, selfUserId) {
                    users.filter { it.id != selfUserId }
                }
                if (allOthers.isNotEmpty()) {
                    Text(
                        text = stringResource(R.string.chat_start_dm_heading),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = userQuery,
                        onValueChange = { userQuery = it },
                        label = { Text(stringResource(R.string.chat_filter_users_label)) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    val filtered = remember(allOthers, userQuery) {
                        val q = userQuery.trim().lowercase()
                        if (q.isEmpty()) {
                            allOthers
                        } else {
                            allOthers.filter {
                                it.displayName.lowercase().contains(q) || it.username.lowercase().contains(q)
                            }
                        }
                    }
                    LazyColumn(
                        modifier = Modifier.fillMaxWidth().heightIn(max = 220.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        items(filtered, key = { it.id }) { user ->
                            OutlinedButton(
                                onClick = { onStartDm(user.id) },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(user.displayName.ifBlank { user.username })
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = { onCreateChannel(channelName.trim()) },
                enabled = channelName.isNotBlank(),
            ) {
                Text(stringResource(R.string.chat_create_channel))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text(stringResource(R.string.action_cancel))
            }
        },
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun RoomConversationScreen(
    chatEngine: ChatSession,
    roomId: String,
    roomName: String,
    composerDraft: RoomComposerDraft,
    isSending: Boolean,
    activeCall: CallState?,
    onUpdateDraft: (RoomComposerDraft) -> Unit,
    onSendTextMessage: suspend (text: String, replyToId: String?) -> Unit,
    onBack: () -> Unit,
    onRequestPickAttachment: (replyToId: String?) -> Unit,
    onRetryPendingAttachment: (PendingRoomAttachment) -> Unit,
    onClearPendingAttachment: () -> Unit,
    onDownloadAttachment: (FileAttachmentDescriptor) -> Unit,
    onStartCall: (video: Boolean) -> Unit,
    syncPaused: Boolean = false,
    cacheRetrySignal: Long = 0L,
) {
    val scope = rememberCoroutineScope()
    val listState = rememberLazyListState()
    BackHandler(onBack = onBack)
    var messages by remember(roomId) { mutableStateOf<List<CachedMessage>>(emptyList()) }
    var hasMore by remember(roomId) { mutableStateOf(false) }
    var syncedSeq by remember(roomId) { mutableStateOf(0L) }
    var loadingOlder by remember(roomId) { mutableStateOf(false) }
    var positionedForRoom by remember(roomId) { mutableStateOf(false) }
    var lastLatestMessageId by remember(roomId) { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    var roomUnreadableError by remember(roomId) { mutableStateOf<String?>(null) }
    var dmPeerUnverified by remember(roomId) { mutableStateOf(false) }
    var verifying by remember(roomId) { mutableStateOf(false) }
    if (verifying) {
        VerifyKeysDialog(chatEngine, roomId) {
            verifying = false
            scope.launch {
                dmPeerUnverified = withContext(Dispatchers.IO) { chatEngine.isDmPeerUnverified(roomId) }
            }
        }
    }

    fun sync() {
        if (syncPaused) {
            busy = false
            return
        }
        busy = true
        error = null
        scope.launch {
            try {
                val page = withContext(Dispatchers.IO) { chatEngine.syncRoomPage(roomId, markRead = false) }
                messages = page.messages
                hasMore = page.hasMore
                syncedSeq = page.syncedSeq
                roomUnreadableError = null
                dmPeerUnverified = withContext(Dispatchers.IO) { chatEngine.isDmPeerUnverified(roomId) }
            } catch (e: org.kysecurity.messages.core.chat.ChatCacheUnreadableException) {
                roomUnreadableError = e.message ?: "This conversation can't be opened at the moment."
            } catch (e: Exception) {
                error = e.message ?: "Could not load messages."
            } finally {
                busy = false
            }
        }
    }

    val lifecycleOwner = LocalLifecycleOwner.current
    val messagesById = remember(messages) { messages.associateBy { it.id } }
    val maxVisibleSeq by remember(messagesById, listState) {
        derivedStateOf {
            listState.layoutInfo.visibleItemsInfo
                .mapNotNull { item -> (item.key as? String)?.let { messagesById[it]?.seq } }
                .maxOrNull() ?: 0L
        }
    }
    val displayedSyncedSeq = minOf(maxVisibleSeq, syncedSeq)
    LaunchedEffect(chatEngine, roomId, displayedSyncedSeq, lifecycleOwner, syncPaused) {
        if (syncPaused || displayedSyncedSeq <= 0L) return@LaunchedEffect
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            val retryDelay = org.kysecurity.messages.core.RetryDelay(firstMs = 2_000L, capMs = 30_000L)
            var attempt = 0
            while (isActive) {
                val outcome = withContext(Dispatchers.IO) {
                    chatEngine.acknowledgeRoomReadUpToSynced(roomId, maxSeq = displayedSyncedSeq)
                }
                if (outcome != ReadAckResult.FAILED) break
                delay(retryDelay.forAttempt(attempt++))
            }
        }
    }

    fun loadOlder() {
        if (syncPaused || loadingOlder || !hasMore) return
        loadingOlder = true
        error = null
        scope.launch {
            try {
                val page = withContext(Dispatchers.IO) { chatEngine.loadOlderMessages(roomId) }
                messages = page.messages
                hasMore = page.hasMore
                syncedSeq = page.syncedSeq
            } catch (e: Exception) {
                error = e.message ?: "Could not load older messages."
            } finally {
                loadingOlder = false
            }
        }
    }

    DisposableEffect(chatEngine, roomId) {
        val unsubscribe = chatEngine.addCacheListener {
            scope.launch {
                try {
                    val page = withContext(Dispatchers.IO) { chatEngine.cachedRoomPage(roomId) }
                    messages = page.messages
                    hasMore = page.hasMore
                    syncedSeq = page.syncedSeq
                    roomUnreadableError = null
                    dmPeerUnverified = withContext(Dispatchers.IO) { chatEngine.isDmPeerUnverified(roomId) }
                } catch (e: org.kysecurity.messages.core.chat.ChatCacheUnreadableException) {
                    roomUnreadableError = e.message ?: "This conversation can't be opened at the moment."
                }
            }
        }
        onDispose { unsubscribe() }
    }

    LaunchedEffect(roomId, syncPaused) {
        try {
            val cached = withContext(Dispatchers.IO) { chatEngine.cachedRoomPage(roomId) }
            messages = cached.messages
            hasMore = cached.hasMore
            syncedSeq = cached.syncedSeq
            roomUnreadableError = null
            dmPeerUnverified = withContext(Dispatchers.IO) { chatEngine.isDmPeerUnverified(roomId) }
        } catch (e: org.kysecurity.messages.core.chat.ChatCacheUnreadableException) {
            roomUnreadableError = e.message ?: "This conversation can't be opened at the moment."
        }
        if (!syncPaused) sync()
    }

    LaunchedEffect(cacheRetrySignal) {
        if (cacheRetrySignal > 0L && roomUnreadableError != null && !syncPaused) {
            sync()
        }
    }

    LaunchedEffect(roomId, messages, hasMore) {
        if (messages.isEmpty()) return@LaunchedEffect
        val bottomIndex = (if (hasMore) 2 else 1) + messages.lastIndex
        val latest = messages.last()
        if (!positionedForRoom) {
            listState.scrollToItem(bottomIndex)
            positionedForRoom = true
            lastLatestMessageId = latest.id
        } else if (latest.id != lastLatestMessageId) {
            val totalItems = listState.layoutInfo.totalItemsCount
            val lastVisible = listState.layoutInfo.visibleItemsInfo.lastOrNull()?.index ?: -1
            val nearBottom = totalItems == 0 || lastVisible >= totalItems - 3
            lastLatestMessageId = latest.id
            if (nearBottom || latest.senderId == chatEngine.userId) {
                listState.animateScrollToItem(bottomIndex)
            }
        }
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = { Text(roomName, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = stringResource(R.string.action_back))
                    }
                },
                actions = {
                    IconButton(onClick = { verifying = true }) {
                        Icon(Icons.Rounded.VerifiedUser, contentDescription = stringResource(R.string.verify_keys_action))
                    }
                    IconButton(onClick = { onStartCall(false) }, enabled = !syncPaused) {
                        Icon(Icons.Rounded.Call, contentDescription = stringResource(R.string.call_start_voice))
                    }
                    IconButton(onClick = { onStartCall(true) }, enabled = !syncPaused) {
                        Icon(Icons.Rounded.Videocam, contentDescription = stringResource(R.string.call_start_video))
                    }
                    IconButton(onClick = { sync() }, enabled = !busy && !syncPaused) {
                        Icon(Icons.Rounded.Refresh, contentDescription = stringResource(R.string.action_refresh))
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface,
                ),
            )
        },
    ) { innerPadding ->
        Column(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
            if (activeCall != null && activeCall.active && !activeCall.ended && activeCall.peers.isNotEmpty()) {
                Surface(
                    color = MaterialTheme.colorScheme.primaryContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 14.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Call,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                        )
                        Text(
                            text = stringResource(R.string.call_active_banner, activeCall.peers.size),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                            modifier = Modifier.weight(1f),
                        )
                        Button(onClick = { onStartCall(false) }) {
                            Text(stringResource(R.string.call_join_active))
                        }
                    }
                }
            }
            if (dmPeerUnverified) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier.fillMaxWidth().padding(10.dp),
                    shape = MaterialTheme.shapes.small,
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.dm_peer_unverified_after_key_loss),
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = { verifying = true }) {
                            Text(stringResource(R.string.verify_keys_action))
                        }
                    }
                }
            }
            if (roomUnreadableError != null) {
                Column(
                    modifier = Modifier.weight(1f).fillMaxWidth().padding(24.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp, Alignment.CenterVertically),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        text = stringResource(R.string.chat_room_unreadable_title),
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = stringResource(R.string.chat_room_unreadable_body),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Button(onClick = { sync() }, enabled = !busy) {
                        Text(stringResource(R.string.keyring_try_again))
                    }
                }
            } else {
            if (error != null) {
                Surface(
                    color = MaterialTheme.colorScheme.error.copy(alpha = 0.12f),
                    modifier = Modifier.fillMaxWidth().padding(10.dp),
                    shape = MaterialTheme.shapes.small,
                ) {
                    Text(
                        text = error!!,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(10.dp),
                    )
                }
            }

            LazyColumn(
                state = listState,
                modifier = Modifier.weight(1f).fillMaxWidth().padding(horizontal = 12.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                item { Spacer(modifier = Modifier.height(6.dp)) }
                if (hasMore) {
                    item(key = "load_older") {
                        OutlinedButton(
                            onClick = { loadOlder() },
                            enabled = !loadingOlder && !busy,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(stringResource(R.string.chat_load_older))
                        }
                    }
                }
                items(messages, key = { it.id }) { msg ->
                    val parent = msg.replyToId?.let { rid -> messages.firstOrNull { it.id == rid } }
                    MessageBubble(
                        message = msg,
                        parentMessage = parent,
                        isMine = msg.senderId == chatEngine.userId,
                        onReply = {
                            onUpdateDraft(
                                composerDraft.copy(
                                    replyToId = msg.id,
                                    replyToSenderName = SenderIdentityFormat
                                        .format(msg.senderId, msg.senderName)
                                        .inlineLabel(),
                                    pendingRef = null,
                                ),
                            )
                        },
                        onDelete = {
                            scope.launch {
                                try {
                                    withContext(Dispatchers.IO) { chatEngine.deleteMessage(roomId, msg.id) }
                                    messages = withContext(Dispatchers.IO) { chatEngine.cachedMessages(roomId) }
                                } catch (e: Exception) {
                                    error = e.message ?: "Could not delete message."
                                }
                            }
                        },
                        onDownloadAttachment = onDownloadAttachment,
                    )
                }
                item { Spacer(modifier = Modifier.height(6.dp)) }
            }
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline)

            val replyId = composerDraft.replyToId
            if (replyId != null) {
                val replySender = composerDraft.replyToSenderName
                    ?: messages.firstOrNull { it.id == replyId }?.let {
                        SenderIdentityFormat.format(it.senderId, it.senderName).inlineLabel()
                    }
                    ?: ""
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "${stringResource(R.string.chat_replying_to)} $replySender".trim(),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.weight(1f),
                    )
                    IconButton(
                        onClick = {
                            onUpdateDraft(
                                composerDraft.copy(
                                    replyToId = null,
                                    replyToSenderName = null,
                                    pendingRef = null,
                                ),
                            )
                        },
                    ) {
                        Icon(Icons.Rounded.Close, contentDescription = stringResource(R.string.action_cancel))
                    }
                }
            }

            val pendingAttachment = composerDraft.pendingAttachment
            if (pendingAttachment != null) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = stringResource(R.string.chat_unsent_attachment, pendingAttachment.displayName),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.error,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(
                        onClick = { onRetryPendingAttachment(pendingAttachment) },
                        enabled = !busy && !isSending && !syncPaused,
                    ) {
                        Text(stringResource(R.string.keyring_try_again))
                    }
                    IconButton(
                        onClick = onClearPendingAttachment,
                        enabled = !isSending,
                    ) {
                        Icon(Icons.Rounded.Close, contentDescription = stringResource(R.string.action_cancel))
                    }
                }
            }

            val composerDisabled = busy || isSending || syncPaused || roomUnreadableError != null
            Row(
                modifier = Modifier.fillMaxWidth().padding(8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                IconButton(
                    onClick = { onRequestPickAttachment(composerDraft.replyToId) },
                    enabled = !composerDisabled,
                ) {
                    Icon(Icons.Rounded.AttachFile, contentDescription = stringResource(R.string.chat_attach_file))
                }
                OutlinedTextField(
                    value = composerDraft.text,
                    onValueChange = { onUpdateDraft(composerDraft.copy(text = it, pendingRef = null)) },
                    enabled = !composerDisabled,
                    placeholder = { Text(stringResource(R.string.chat_message_placeholder)) },
                    modifier = Modifier.weight(1f),
                    maxLines = 4,
                )
                IconButton(
                    onClick = {
                        if (isSending) return@IconButton
                        val text = composerDraft.text.trim()
                        if (text.isEmpty()) return@IconButton
                        val currentReplyId = composerDraft.replyToId
                        error = null
                        scope.launch {
                            try {
                                onSendTextMessage(text, currentReplyId)
                                messages = withContext(Dispatchers.IO) { chatEngine.cachedMessages(roomId) }
                            } catch (e: Exception) {
                                error = e.message ?: "Could not send message."
                            }
                        }
                    },
                    enabled = !composerDisabled && composerDraft.text.isNotBlank(),
                ) {
                    Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = stringResource(R.string.chat_send))
                }
            }
        }
    }
}

@Composable
private fun MessageBubble(
    message: CachedMessage,
    parentMessage: CachedMessage?,
    isMine: Boolean,
    onReply: () -> Unit,
    onDelete: () -> Unit,
    onDownloadAttachment: (FileAttachmentDescriptor) -> Unit,
) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(
            containerColor = if (isMine) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surface,
        ),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            val formattedSender = SenderIdentityFormat.format(message.senderId, message.senderName)
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Text(
                            text = formattedSender.verifiedId,
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.primary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        if (message.authenticated) {
                            Icon(
                                imageVector = Icons.Rounded.Lock,
                                contentDescription = stringResource(R.string.chat_encrypted_verified),
                                tint = MaterialTheme.colorScheme.primary,
                            )
                        }
                    }
                    if (formattedSender.unverifiedDisplayName != null) {
                        Text(
                            text = stringResource(
                                R.string.chat_unverified_display_name,
                                formattedSender.unverifiedDisplayName,
                            ),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                if (message.state == DecryptState.DECRYPTED) {
                    TextButton(onClick = onReply) {
                        Text(stringResource(R.string.chat_reply))
                    }
                    if (isMine) {
                        IconButton(onClick = onDelete) {
                            Icon(Icons.Rounded.Delete, contentDescription = stringResource(R.string.chat_delete))
                        }
                    }
                }
            }

            if (parentMessage != null) {
                val parentSender = SenderIdentityFormat
                    .format(parentMessage.senderId, parentMessage.senderName)
                    .inlineLabel()
                Surface(
                    color = MaterialTheme.colorScheme.background.copy(alpha = 0.5f),
                    shape = MaterialTheme.shapes.extraSmall,
                ) {
                    Text(
                        text = if (parentMessage.refused) {
                            stringResource(R.string.chat_quote_not_shown)
                        } else {
                            "$parentSender: ${parentMessage.body.take(80)}"
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.fillMaxWidth().padding(6.dp),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            val displayText = when (message.state) {
                DecryptState.DECRYPTED -> message.body
                DecryptState.DELETED -> stringResource(R.string.chat_message_deleted)
                DecryptState.WAITING_FOR_KEY -> message.errorReason ?: stringResource(R.string.chat_waiting_key)
                DecryptState.FAILED -> message.errorReason ?: stringResource(R.string.chat_decrypt_failed)
            }
            if (displayText.isNotEmpty()) {
                Text(
                    text = displayText,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }

            val files = remember(message) { message.files() }
            for (att in files.sealed) {
                OutlinedButton(
                    onClick = { onDownloadAttachment(att) },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text("${att.name} (${att.blob.plaintextSize} B)")
                }
            }
            val notes = listOfNotNull(stringResource(R.string.chat_message_lost).takeIf { message.lost }) +
                files.missing.map { stringResource(R.string.chat_file_missing, it.name) } +
                files.plain.map { stringResource(R.string.chat_file_not_encrypted, it) } +
                listOfNotNull(
                    files.unreadable?.let { reason ->
                        val what = files.unreadableCount
                            ?.let { pluralStringResource(R.plurals.chat_files_unavailable, it, it) }
                            ?: stringResource(R.string.chat_files_unavailable_unknown)
                        "$what $reason"
                    },
                    files.unnamed.takeIf { it > 0 }?.let { pluralStringResource(R.plurals.chat_files_hidden, it, it) },
                )
            for (note in notes) {
                Text(
                    text = note,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

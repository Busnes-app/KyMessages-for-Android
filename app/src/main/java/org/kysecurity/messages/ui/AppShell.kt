package org.kysecurity.messages.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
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
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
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
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.R
import org.kysecurity.messages.storage.StoredAccount

private enum class TopDestination { CHATS, SEARCH }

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
    railOnRight: Boolean,
    onOpenSettings: () -> Unit,
    onSignOut: () -> Unit,
) {
    var destination by rememberSaveable { mutableStateOf(TopDestination.CHATS) }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val wide = maxWidth >= 600.dp
        if (wide) {
            Surface(color = MaterialTheme.colorScheme.background, modifier = Modifier.fillMaxSize()) {
                Row(modifier = Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing)) {
                    if (!railOnRight) {
                        AppRail(
                            destination = destination,
                            onSelect = { destination = it },
                            onOpenSettings = onOpenSettings,
                            onSignOut = onSignOut,
                        )
                        VerticalDivider(color = MaterialTheme.colorScheme.outline)
                    }
                    Column(modifier = Modifier.weight(1f).fillMaxHeight()) {
                        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
                            DestinationContent(destination = destination)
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
                            onSelect = { destination = it },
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
                                onClick = { destination = TopDestination.CHATS },
                                icon = { Icon(Icons.Rounded.ChatBubble, contentDescription = null) },
                                label = { Text(stringResource(R.string.nav_chats)) },
                            )
                            NavigationBarItem(
                                selected = destination == TopDestination.SEARCH,
                                onClick = { destination = TopDestination.SEARCH },
                                icon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                                label = { Text(stringResource(R.string.nav_search)) },
                            )
                        }
                    }
                },
            ) { innerPadding ->
                Box(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
                    DestinationContent(destination = destination)
                }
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
private fun DestinationContent(destination: TopDestination) {
    Column(
        modifier = Modifier.fillMaxSize().padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            text = when (destination) {
                TopDestination.CHATS -> stringResource(R.string.nav_chats)
                TopDestination.SEARCH -> stringResource(R.string.nav_search)
            },
            style = MaterialTheme.typography.headlineSmall,
            color = MaterialTheme.colorScheme.onBackground,
        )
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        ) {
            Column(
                modifier = Modifier.padding(18.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = stringResource(R.string.home_placeholder_title, BuildConfig.BRAND_NAME),
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = when (destination) {
                        TopDestination.CHATS -> stringResource(R.string.home_placeholder_body)
                        TopDestination.SEARCH -> stringResource(R.string.search_placeholder_body)
                    },
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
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

package org.kysecurity.messages.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import org.kysecurity.messages.BuildConfig

val LocalThemeHalf = staticCompositionLocalOf {
    Themes.resolve(
        ThemeSelection(BuildConfig.DEFAULT_THEME_PAIR, ThemeMode.SYSTEM),
        systemDark = false,
        brandProfile = BuildConfig.BRAND_PROFILE,
    )
}

@Composable
fun KyMessagesTheme(
    selection: ThemeSelection,
    content: @Composable () -> Unit,
) {
    val half = Themes.resolve(selection, isSystemInDarkTheme(), BuildConfig.BRAND_PROFILE)
    val scheme = if (half.dark) {
        darkColorScheme(
            primary = Color(half.accent),
            onPrimary = Color(half.onAccent),
            primaryContainer = Color(half.accentSoft),
            onPrimaryContainer = Color(half.inkStrong),
            secondary = Color(half.accent),
            onSecondary = Color(half.onAccent),
            secondaryContainer = Color(half.accentSoft),
            onSecondaryContainer = Color(half.inkStrong),
            background = Color(half.bg),
            onBackground = Color(half.inkStrong),
            surface = Color(half.panel),
            onSurface = Color(half.inkStrong),
            surfaceVariant = Color(half.bg),
            onSurfaceVariant = Color(half.ink),
            outline = Color(half.line),
            outlineVariant = Color(half.line),
            error = Color(half.danger),
        )
    } else {
        lightColorScheme(
            primary = Color(half.accent),
            onPrimary = Color(half.onAccent),
            primaryContainer = Color(half.accentSoft),
            onPrimaryContainer = Color(half.inkStrong),
            secondary = Color(half.accent),
            onSecondary = Color(half.onAccent),
            secondaryContainer = Color(half.accentSoft),
            onSecondaryContainer = Color(half.inkStrong),
            background = Color(half.bg),
            onBackground = Color(half.inkStrong),
            surface = Color(half.panel),
            onSurface = Color(half.inkStrong),
            surfaceVariant = Color(half.bg),
            onSurfaceVariant = Color(half.ink),
            outline = Color(half.line),
            outlineVariant = Color(half.line),
            error = Color(half.danger),
        )
    }
    CompositionLocalProvider(LocalThemeHalf provides half) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}

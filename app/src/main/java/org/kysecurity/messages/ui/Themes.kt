package org.kysecurity.messages.ui

/**
 * Suite theme catalog from ky-ui (`src/themes.js` and `src/tokens.css`).
 * Pure Kotlin (no Android imports) so JVM unit tests verify brand defaults and palettes.
 */
data class ThemeHalf(
    val id: String,
    val name: String,
    val dark: Boolean,
    val bg: Long,
    val panel: Long,
    val ink: Long,
    val inkStrong: Long,
    val accent: Long,
    val accentSoft: Long,
    val line: Long,
    val onAccent: Long,
    val danger: Long,
    val success: Long,
)

data class ThemePair(
    val id: String,
    val name: String,
    val light: ThemeHalf,
    val dark: ThemeHalf,
    val brand: String? = null,
)

enum class ThemeMode(val id: String, val label: String) {
    SYSTEM("system", "System default"),
    LIGHT("light", "Light"),
    DARK("dark", "Dark"),
}

data class ThemeSelection(val pairId: String, val mode: ThemeMode)

object Themes {
    private fun hex(value: String): Long {
        val clean = value.removePrefix("#")
        return when (clean.length) {
            6 -> 0xFF000000L or clean.toLong(16)
            8 -> clean.toLong(16)
            else -> error("Invalid hex color: $value")
        }
    }

    private fun half(
        id: String,
        name: String,
        dark: Boolean,
        bg: String,
        panel: String,
        ink: String,
        inkStrong: String,
        accent: String,
        accentSoft: String,
        line: String,
        onAccent: String,
        danger: String = if (dark) "#ff8fb1" else "#a8174e",
        success: String = if (dark) "#8cd48c" else "#1f6f3b",
    ): ThemeHalf = ThemeHalf(
        id = id,
        name = name,
        dark = dark,
        bg = hex(bg),
        panel = hex(panel),
        ink = hex(ink),
        inkStrong = hex(inkStrong),
        accent = hex(accent),
        accentSoft = hex(accentSoft),
        line = hex(line),
        onAccent = hex(onAccent),
        danger = hex(danger),
        success = hex(success),
    )

    val allPairs: List<ThemePair> = listOf(
        ThemePair(
            id = "busnes-pair",
            name = "Busnes",
            light = half("busnes-light", "Busnes Light", false, "#f8f6f0", "#ffffff", "#566461", "#182326", "#bf3f18", "#fbf0ec", "#cccfcf", "#ffffff"),
            dark = half("busnes-dark", "Busnes Dark", true, "#182326", "#1f2b2e", "#b3bcb8", "#f2efe8", "#f5865f", "#2b2622", "#525a5b", "#182326"),
            brand = "ky",
        ),
        ThemePair(
            id = "heather-pair",
            name = "Heather",
            light = half("heather-light", "Heather Light", false, "#f3f4f7", "#ffffff", "#4c5061", "#1b1e2b", "#5b4482", "#ece8f5", "#c8cbd6", "#ffffff"),
            dark = half("heather-dark", "Heather Dark", true, "#1e212b", "#282c38", "#bcc1d4", "#eff1f7", "#baa6e3", "#35314a", "#43485c", "#1e212b"),
            brand = "krotri",
        ),
        ThemePair(
            id = "matter-pair",
            name = "Matter",
            light = half("light-matter", "Matter Light", false, "#f5efe5", "#fff8ee", "#4c3d32", "#2d1f15", "#805a39", "#e2d0b8", "#d4c7b5", "#ffffff"),
            dark = half("dark-matter", "Matter Dark", true, "#1d1b19", "#292725", "#cfc6bb", "#f0e9df", "#c29a72", "#49392c", "#45403a", "#24170f"),
        ),
        ThemePair(
            id = "keystone-pair",
            name = "Keystone",
            light = half("keystone-light", "Keystone Light", false, "#f4f4f9", "#ffffff", "#4b4d63", "#181926", "#4c42b3", "#eae8fa", "#cacad9", "#ffffff"),
            dark = half("keystone-dark", "Keystone Dark", true, "#13141f", "#1c1e2e", "#b5b8cf", "#eff0fa", "#a59eff", "#28284a", "#383a54", "#13141f"),
        ),
        ThemePair(
            id = "forest-pair",
            name = "Forest",
            light = half("forest-light", "Forest Light", false, "#f3f6ef", "#fcfdf9", "#435342", "#203322", "#4b6b37", "#e2ebda", "#c5d0bc", "#ffffff", success = "#00737a"),
            dark = half("forest", "Forest Dark", true, "#142018", "#1f2f24", "#c7dbc7", "#e3f0df", "#8faa74", "#3a5837", "#4f694f", "#12200f", success = "#6ee0d0"),
        ),
        ThemePair(
            id = "damson-pair",
            name = "Damson",
            light = half("damson-light", "Damson Light", false, "#f5f4f6", "#ffffff", "#504b57", "#1f1b24", "#882c5b", "#f6e5ee", "#cfc9d4", "#ffffff", danger = "#bd2315"),
            dark = half("damson-dark", "Damson Dark", true, "#1d1d26", "#272733", "#c2bfd0", "#f2f0f7", "#e391c2", "#412a3b", "#454457", "#1d1d26", danger = "#ff9173"),
        ),
        ThemePair(
            id = "nord-pair",
            name = "Nord",
            light = half("paper", "Paper", false, "#eceff4", "#ffffff", "#4c566a", "#2e3440", "#4a6a94", "#dbe4ef", "#c5cdd9", "#ffffff"),
            dark = half("nord", "Nord", true, "#2e3440", "#3b4252", "#d8dee9", "#eceff4", "#88c0d0", "#4a5b6b", "#4c566a", "#0d0f14", danger = "#ecc4c8", success = "#bcd4aa"),
        ),
    )

    fun pairsForBrand(brandProfile: String): List<ThemePair> =
        allPairs.filter { it.brand == null || it.brand == brandProfile }

    fun defaultPairId(brandProfile: String): String =
        if (brandProfile == "krotri") "heather-pair" else "busnes-pair"

    fun pair(id: String?, brandProfile: String): ThemePair {
        val available = pairsForBrand(brandProfile)
        return available.firstOrNull { it.id == id }
            ?: available.firstOrNull { it.id == defaultPairId(brandProfile) }
            ?: available.first()
    }

    fun mode(id: String?): ThemeMode =
        ThemeMode.entries.firstOrNull { it.id == id } ?: ThemeMode.SYSTEM

    fun resolve(selection: ThemeSelection, systemDark: Boolean, brandProfile: String): ThemeHalf {
        val pair = pair(selection.pairId, brandProfile)
        val dark = when (selection.mode) {
            ThemeMode.SYSTEM -> systemDark
            ThemeMode.LIGHT -> false
            ThemeMode.DARK -> true
        }
        return if (dark) pair.dark else pair.light
    }
}

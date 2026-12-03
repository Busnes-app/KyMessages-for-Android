package org.kysecurity.messages.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThemesTest {
    @Test
    fun krotriDefaultsToHeatherAndExcludesBusnes() {
        val pairs = Themes.pairsForBrand("krotri")
        assertTrue(pairs.any { it.id == "heather-pair" })
        assertFalse(pairs.any { it.id == "busnes-pair" })
        assertEquals("heather-pair", Themes.defaultPairId("krotri"))

        val light = Themes.resolve(ThemeSelection("heather-pair", ThemeMode.LIGHT), systemDark = true, brandProfile = "krotri")
        assertEquals("heather-light", light.id)
        assertEquals(0xFF5B4482L, light.accent)

        val dark = Themes.resolve(ThemeSelection("heather-pair", ThemeMode.DARK), systemDark = false, brandProfile = "krotri")
        assertEquals("heather-dark", dark.id)
        assertEquals(0xFFBAA6E3L, dark.accent)
    }

    @Test
    fun kyDefaultsToBusnesAndExcludesHeather() {
        val pairs = Themes.pairsForBrand("ky")
        assertTrue(pairs.any { it.id == "busnes-pair" })
        assertFalse(pairs.any { it.id == "heather-pair" })
        assertEquals("busnes-pair", Themes.defaultPairId("ky"))

        val light = Themes.resolve(ThemeSelection("unknown-id", ThemeMode.SYSTEM), systemDark = false, brandProfile = "ky")
        assertEquals("busnes-light", light.id)
        assertEquals(0xFFBF3F18L, light.accent)

        val dark = Themes.resolve(ThemeSelection("busnes-pair", ThemeMode.SYSTEM), systemDark = true, brandProfile = "ky")
        assertEquals("busnes-dark", dark.id)
        assertEquals(0xFFF5865FL, dark.accent)
    }
}

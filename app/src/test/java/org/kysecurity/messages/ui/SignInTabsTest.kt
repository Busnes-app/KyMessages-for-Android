package org.kysecurity.messages.ui

import org.junit.Assert.assertEquals
import org.junit.Test
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.core.AuthApi

/** Krotri builds never offer address entry; Ky builds still do, on the tab they open on. */
class SignInTabsTest {
    private val krotri = BuildConfig.BRAND_PROFILE == "krotri"

    @Test
    fun onlyKyBuildsOfferASelfHostedAddress() {
        assertEquals(krotri, BuildConfig.DEFAULT_HOSTED)
        val tabs = signInTabs(BuildConfig.DEFAULT_HOSTED)
        if (krotri) {
            assertEquals(listOf(SignInTab.HOSTED, SignInTab.PAIR), tabs)
        } else {
            assertEquals(listOf(SignInTab.HOSTED, SignInTab.SELF_HOSTED, SignInTab.PAIR), tabs)
        }
    }

    @Test
    fun krotriServerAndLegalPagesAreBuiltIn() {
        assertEquals("https://chat.krotri.app", AuthApi.HOSTED_ORIGIN)
        val urls = listOf(BuildConfig.EULA_URL, BuildConfig.PRIVACY_URL)
        assertEquals(if (krotri) listOf("https://krotri.com/eula.html", "https://krotri.com/privacy.html") else listOf("", "https://busnes.app/privacy.html"), urls)
        val review = listOf(BuildConfig.REVIEW_PAIR_URL, BuildConfig.REVIEW_APP_ORIGIN)
        assertEquals(
            if (krotri) listOf("https://id.demo.krotri.app/review/pair", "https://chat.demo.krotri.app") else listOf("", ""),
            review,
        )
    }
}

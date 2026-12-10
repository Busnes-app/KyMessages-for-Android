package org.kysecurity.messages.core.keyring

/**
 * Cert-pinned allow-list of vetted Custom Tabs browsers (owner decision 10 Dec, spec §2.2).
 *
 * Security invariants:
 * - Browsers are pinned by `(packageName, certSha256s)` — NEVER by package name alone.
 * - `hasMultipleSigners()` fails closed unless EVERY signer matches an approved digest.
 * - Never fall back to a generic `ACTION_VIEW` on an unlisted browser.
 * - Only browsers empirically spike-tested on real hardware (`Moto G Play 2024` API 34) with
 *   verified release signing-certificate SHA-256 digests ship in [ENTRIES]:
 *   - Chrome (`com.android.chrome`, spike-verified v158.0.8127.107)
 *   - Firefox (`org.mozilla.firefox`, spike-verified v147.0)
 *   The remaining 7 candidate browsers (Edge, Brave, Samsung Internet, Vivaldi, DuckDuckGo,
 *   Fennec F-Droid, Cromite) are omitted until device-verified in `0c`.
 */
data class AllowedBrowser(
    val packageName: String,
    val displayName: String,
    val certSha256s: Set<String>,
    val playStoreUrl: String,
    val fdroidOrWebUrl: String,
)

sealed class BrowserSelection {
    data class Direct(val browser: AllowedBrowser) : BrowserSelection()
    data class Picker(val browsers: List<AllowedBrowser>) : BrowserSelection()
    data class InstallRequired(val candidates: List<InstallCandidate>) : BrowserSelection()
}

data class InstallCandidate(
    val packageName: String,
    val displayName: String,
    val installUrl: String,
)

object BrowserAllowList {
    // Verified from Moto G Play 2024 release APKs via apksigner --print-certs (uppercase hex, no colons).
    // Chrome Google release signing certificate SHA-256:
    const val CHROME_CERT_SHA256 = "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83"
    // Firefox Mozilla release signing certificate SHA-256:
    const val FIREFOX_CERT_SHA256 = "A78B62A5165B4494B2FEAD9E76A280D22D937FEE6251AECE599446B2EA319B04"

    val ENTRIES: List<AllowedBrowser> = listOf(
        AllowedBrowser(
            packageName = "com.android.chrome",
            displayName = "Google Chrome",
            certSha256s = setOf(CHROME_CERT_SHA256),
            playStoreUrl = "https://play.google.com/store/apps/details?id=com.android.chrome",
            fdroidOrWebUrl = "https://www.google.com/chrome/",
        ),
        AllowedBrowser(
            packageName = "org.mozilla.firefox",
            displayName = "Mozilla Firefox",
            certSha256s = setOf(FIREFOX_CERT_SHA256),
            playStoreUrl = "https://play.google.com/store/apps/details?id=org.mozilla.firefox",
            fdroidOrWebUrl = "https://www.mozilla.org/firefox/browsers/mobile/android/",
        ),
    )

    fun normalizeSha256(raw: String): String =
        raw.trim().replace(":", "").uppercase()

    fun findByPackage(packageName: String, entries: List<AllowedBrowser> = ENTRIES): AllowedBrowser? =
        entries.firstOrNull { it.packageName == packageName }

    /**
     * Verifies signing certificates reported by Android `PackageManager.GET_SIGNING_CERTIFICATES`.
     * Fails closed if [signerSha256s] is empty, or if [hasMultipleSigners] is true and ANY signer
     * is not pinned in [entry.certSha256s].
     */
    fun verifySigners(
        signerSha256s: List<String>,
        hasMultipleSigners: Boolean,
        entry: AllowedBrowser,
    ): Boolean {
        if (signerSha256s.isEmpty()) return false
        val normalized = signerSha256s.map(::normalizeSha256)
        if (hasMultipleSigners) {
            return normalized.all { it in entry.certSha256s }
        }
        return normalized.size == 1 && normalized[0] in entry.certSha256s
    }

    /**
     * The signer digests to pin: the package's current signer set (`apkContentsSigners`).
     * Rotation history lists the ORIGINAL certificate first and the current one last, so its
     * first entry is never the signer to trust; it is used only if the signer set is empty.
     */
    fun currentSignerDigests(apkContentsSigners: List<String>, signingCertificateHistory: List<String>): List<String> =
        apkContentsSigners.ifEmpty { listOfNotNull(signingCertificateHistory.lastOrNull()) }

    /**
     * Pure browser selection policy (spec §2.2):
     * 1. If the user's default browser is in [installedAllowListed], return [BrowserSelection.Direct].
     * 2. Else if any allow-listed browser is installed, return [BrowserSelection.Picker].
     * 3. Else return [BrowserSelection.InstallRequired] with channel-appropriate install links:
     *    - Play Store (`play` channel only, `BuildConfig.IS_PLAY_CHANNEL = true`) -> [AllowedBrowser.playStoreUrl].
     *    - Non-Play channels (GitHub Releases and F-Droid builds, whether Krotri or Ky branded,
     *      `BuildConfig.IS_PLAY_CHANNEL = false`) -> [AllowedBrowser.fdroidOrWebUrl] (official
     *      vendor web download pages, never the Play Store; F-Droid entries slot in with `0c`).
     *    NEVER falls back to an unlisted browser.
     */
    fun selectBrowser(
        defaultBrowserPackage: String?,
        installedAllowListed: List<AllowedBrowser>,
        isPlayChannel: Boolean,
        allEntries: List<AllowedBrowser> = ENTRIES,
    ): BrowserSelection {
        if (!defaultBrowserPackage.isNullOrBlank()) {
            installedAllowListed.firstOrNull { it.packageName == defaultBrowserPackage }?.let {
                return BrowserSelection.Direct(it)
            }
        }
        if (installedAllowListed.isNotEmpty()) {
            return BrowserSelection.Picker(installedAllowListed)
        }
        val candidates = allEntries.map { entry ->
            InstallCandidate(
                packageName = entry.packageName,
                displayName = entry.displayName,
                installUrl = if (isPlayChannel) entry.playStoreUrl else entry.fdroidOrWebUrl,
            )
        }
        return BrowserSelection.InstallRequired(candidates)
    }
}

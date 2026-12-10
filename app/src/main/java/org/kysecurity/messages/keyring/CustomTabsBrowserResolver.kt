package org.kysecurity.messages.keyring

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.browser.customtabs.CustomTabsIntent
import androidx.browser.customtabs.CustomTabsService
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.core.keyring.AllowedBrowser
import org.kysecurity.messages.core.keyring.BrowserAllowList
import org.kysecurity.messages.core.keyring.BrowserSelection
import java.security.MessageDigest

/**
 * Resolves and launches Custom Tabs strictly against [BrowserAllowList], verifying each browser's
 * signing certificate SHA-256 via `PackageManager.GET_SIGNING_CERTIFICATES` and requiring
 * `CustomTabsService`. Never falls back to an unlisted browser or generic `ACTION_VIEW`.
 */
object CustomTabsBrowserResolver {
    private const val PROBE_HTTPS_URL = "https://id.krotri.app/"

    fun installedVerifiedBrowsers(
        context: Context,
        entries: List<AllowedBrowser> = BrowserAllowList.ENTRIES,
    ): List<AllowedBrowser> {
        val pm = context.packageManager
        return entries.filter { entry -> isPackageAllowedAndSupportsCustomTabs(pm, entry) }
    }

    fun resolve(context: Context): BrowserSelection {
        val pm = context.packageManager
        val installedVerified = installedVerifiedBrowsers(context)
        val defaultPkg = resolveDefaultHttpsBrowser(pm)
        val isPlayChannel = BuildConfig.BRAND_PROFILE == "krotri"
        return BrowserAllowList.selectBrowser(
            defaultBrowserPackage = defaultPkg,
            installedAllowListed = installedVerified,
            isPlayChannel = isPlayChannel,
        )
    }

    @Suppress("DEPRECATION")
    fun isPackageAllowedAndSupportsCustomTabs(pm: PackageManager, entry: AllowedBrowser): Boolean {
        val pkgInfo = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    entry.packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else {
                pm.getPackageInfo(entry.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            }
        } catch (_: Exception) {
            return false
        }
        val signingInfo = pkgInfo.signingInfo ?: return false
        val signers = if (signingInfo.hasMultipleSigners()) {
            signingInfo.apkContentsSigners
        } else {
            signingInfo.signingCertificateHistory
        }
        if (signers.isNullOrEmpty()) return false
        // When there is a single signer with rotation history, check the current (first) signer.
        val toCheck = if (signingInfo.hasMultipleSigners()) signers.toList() else listOf(signers[0])
        val digests = toCheck.map { sig -> sha256Hex(sig.toByteArray()) }
        if (!BrowserAllowList.verifySigners(digests, signingInfo.hasMultipleSigners(), entry)) {
            return false
        }
        val serviceIntent = Intent(CustomTabsService.ACTION_CUSTOM_TABS_CONNECTION)
            .setPackage(entry.packageName)
        val services = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.queryIntentServices(serviceIntent, PackageManager.ResolveInfoFlags.of(0L))
        } else {
            pm.queryIntentServices(serviceIntent, 0)
        }
        return services.isNotEmpty()
    }

    fun launchCustomTab(context: Context, url: String, browser: AllowedBrowser): Boolean {
        if (!isPackageAllowedAndSupportsCustomTabs(context.packageManager, browser)) {
            return false
        }
        return try {
            val customTabsIntent = CustomTabsIntent.Builder()
                .setShowTitle(true)
                .build()
            customTabsIntent.intent.setPackage(browser.packageName)
            customTabsIntent.launchUrl(context, Uri.parse(url))
            true
        } catch (_: Exception) {
            false
        }
    }

    @Suppress("DEPRECATION")
    private fun resolveDefaultHttpsBrowser(pm: PackageManager): String? {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(PROBE_HTTPS_URL))
            .addCategory(Intent.CATEGORY_BROWSABLE)
        val resolved = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.resolveActivity(
                intent,
                PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY.toLong()),
            )
        } else {
            pm.resolveActivity(intent, PackageManager.MATCH_DEFAULT_ONLY)
        }
        return resolved?.activityInfo?.packageName?.takeIf { it.isNotBlank() && it != "android" }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString("") { "%02X".format(it) }
}

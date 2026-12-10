package org.kysecurity.messages.keyring

import android.content.Context
import android.content.Intent
import android.content.pm.verify.domain.DomainVerificationManager
import android.net.Uri
import android.provider.Settings
import org.kysecurity.messages.core.keyring.AppLinkPreflightResult
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy

/**
 * Android API 31+ (`minSdk = 31`) App Link pre-flight using [DomainVerificationManager].
 * Requires BOTH `DOMAIN_STATE_VERIFIED` (2) AND `isLinkHandlingAllowed == true`.
 */
object AndroidAppLinkPreflight {
    fun check(context: Context, host: String): AppLinkPreflightResult {
        val normalizedHost = host.trim().lowercase()
        val mgr = context.getSystemService(DomainVerificationManager::class.java)
            ?: return AppLinkPreflightResult.UnverifiedBuild(normalizedHost)
        val userState = try {
            mgr.getDomainVerificationUserState(context.packageName)
        } catch (_: Exception) {
            return AppLinkPreflightResult.UnverifiedBuild(normalizedHost)
        } ?: return AppLinkPreflightResult.UnverifiedBuild(normalizedHost)

        val stateForHost = userState.hostToStateMap[normalizedHost]
        return KeyringOriginPolicy.evaluateAppLinkPreflight(
            domainState = stateForHost,
            isLinkHandlingAllowed = userState.isLinkHandlingAllowed,
            host = normalizedHost,
            packageName = context.packageName,
        )
    }

    fun openByDefaultSettingsIntent(packageName: String): Intent = Intent(
        Settings.ACTION_APP_OPEN_BY_DEFAULT_SETTINGS,
        Uri.parse("package:$packageName"),
    )
}

package org.kysecurity.messages.core.keyring

import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.SignInMode
import java.net.URI

/**
 * Result of Android `DomainVerificationManager` pre-flight check (API 31+, spec §2.3 step 1).
 */
sealed class AppLinkPreflightResult {
    /** Host is `DOMAIN_STATE_VERIFIED` (2) AND `isLinkHandlingAllowed == true`. */
    data object Verified : AppLinkPreflightResult()

    /**
     * Host passed Digital Asset Links verification (`DOMAIN_STATE_VERIFIED`), but the user turned
     * off "Open supported links" for this app in Android settings. Do NOT start the flow (which
     * would dead-end on the browser fallback page); point the user to Open-by-default settings.
     */
    data class LinkHandlingDisabled(val host: String, val packageName: String) : AppLinkPreflightResult()

    /**
     * Host is NOT `DOMAIN_STATE_VERIFIED` (e.g. `DOMAIN_STATE_NONE` (0) on an unlisted F-Droid
     * signature, or `DOMAIN_STATE_SELECTED` (1) which is not OS-verified). Do NOT send `keyring_pk`;
     * route through the non-keyring QR/paired-device sign-in path and show the clear locked state.
     */
    data class UnverifiedBuild(val host: String) : AppLinkPreflightResult()
}

/**
 * Compiled-in hosted origin pins and server-mode keyring activation policy (spec §2.3 step 1, §8).
 *
 * Keyring activation is decided by server mode + verified App Link signature (never brand flavour),
 * EXCEPT compiled-in hosted Krotri origins ALWAYS pin keyring mode ON locally so an unauthenticated
 * server config response can never downgrade them.
 */
object KeyringOriginPolicy {
    const val PROD_CHAT_ORIGIN = "https://chat.krotri.app"
    const val PROD_ISSUER_ORIGIN = "https://id.krotri.app"
    const val STAGING_CHAT_ORIGIN = "https://chat.staging.krotri.app"
    const val STAGING_ISSUER_ORIGIN = "https://id.staging.krotri.app"
    const val DEMO_CHAT_ORIGIN = "https://chat.demo.krotri.app"
    const val DEFAULT_CLIENT_ID = "kymessages"

    // Mirrors android.content.pm.verify.domain.DomainVerificationUserState constants for pure JVM tests.
    const val DOMAIN_STATE_NONE = 0
    const val DOMAIN_STATE_SELECTED = 1
    const val DOMAIN_STATE_VERIFIED = 2

    fun normalizeOrigin(origin: String): String = origin.trim().trimEnd('/').lowercase()

    fun isPinnedHostedOrigin(origin: String, stagingEnabled: Boolean = false): Boolean {
        val norm = normalizeOrigin(origin)
        if (norm == PROD_CHAT_ORIGIN) return true
        if (stagingEnabled && norm == STAGING_CHAT_ORIGIN) return true
        return false
    }

    fun pinnedIssuerForOrigin(origin: String, stagingEnabled: Boolean = false): String? {
        val norm = normalizeOrigin(origin)
        return when {
            norm == PROD_CHAT_ORIGIN -> PROD_ISSUER_ORIGIN
            stagingEnabled && norm == STAGING_CHAT_ORIGIN -> STAGING_ISSUER_ORIGIN
            else -> null
        }
    }

    /**
     * Returns whether keyring mode is active for [origin] given public [settings].
     * - Compiled-in hosted origins ALWAYS return `true` (immune to unauthenticated config downgrade).
     * - `https://chat.demo.krotri.app` (`KR-` store-reviewer path) is NOT pinned and returns `false`
     *   when the demo server does not advertise hosted keyring mode.
     * - Any other origin returns `true` iff the server advertises `sign_in_mode == "hosted"` and a
     *   valid `keyring` config block.
     */
    fun shouldUseKeyring(
        origin: String,
        settings: ServerSettings?,
        stagingEnabled: Boolean = false,
    ): Boolean {
        if (isPinnedHostedOrigin(origin, stagingEnabled)) return true
        if (settings == null) return false
        return settings.signInMode == SignInMode.HOSTED &&
            settings.keyring != null &&
            settings.keyring.issuer.isNotBlank() &&
            settings.keyring.clientId.isNotBlank()
    }

    fun expectedIssuer(
        origin: String,
        settings: ServerSettings?,
        stagingEnabled: Boolean = false,
    ): String? = pinnedIssuerForOrigin(origin, stagingEnabled)
        ?: settings?.keyring?.issuer?.trimEnd('/')?.takeIf { it.isNotEmpty() }

    fun expectedClientId(settings: ServerSettings?): String =
        settings?.keyring?.clientId?.takeIf { it.isNotBlank() } ?: DEFAULT_CLIENT_ID

    fun hostOf(origin: String): String? = try {
        URI(origin).host?.lowercase()
    } catch (_: Exception) {
        null
    }

    /**
     * Evaluates the Android `DomainVerificationUserState` for [host] (spec §2.3 step 1).
     * Requires BOTH `DOMAIN_STATE_VERIFIED` (`2`) AND `isLinkHandlingAllowed == true`.
     */
    fun evaluateAppLinkPreflight(
        domainState: Int?,
        isLinkHandlingAllowed: Boolean,
        host: String,
        packageName: String,
    ): AppLinkPreflightResult {
        if (domainState != DOMAIN_STATE_VERIFIED) {
            return AppLinkPreflightResult.UnverifiedBuild(host)
        }
        if (!isLinkHandlingAllowed) {
            return AppLinkPreflightResult.LinkHandlingDisabled(host, packageName)
        }
        return AppLinkPreflightResult.Verified
    }
}

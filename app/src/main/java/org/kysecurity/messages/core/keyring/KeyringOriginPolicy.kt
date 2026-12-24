package org.kysecurity.messages.core.keyring

import org.kysecurity.messages.core.PairPayload
import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.SignInMode
import org.kysecurity.messages.core.keyring.lifecycle.KeyringAdvert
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

    /**
     * The one canonical origin form, used for every origin comparison and key: `scheme://host[:port]`
     * with the scheme lowercased, the host in [PairPayload.canonicalHost] form (so `chat.krotri.app.`
     * is `chat.krotri.app`), a default port (443 for https, 80 for http) dropped, and any path or
     * trailing slash removed. Unparsable input falls back to a trimmed, lowercased string, which
     * matches no real origin and is never connectable.
     */
    fun normalizeOrigin(origin: String): String {
        val trimmed = origin.trim()
        val uri = runCatching { URI(trimmed) }.getOrNull()
        val scheme = uri?.scheme?.lowercase()
        val (host, rawPort) = uri?.let(PairPayload::hostPort) ?: (null to -1)
        if (scheme == null || host == null) return trimmed.trimEnd('/').lowercase()
        val port = when {
            rawPort == -1 || (scheme == "https" && rawPort == 443) || (scheme == "http" && rawPort == 80) -> ""
            else -> ":$rawPort"
        }
        return "$scheme://$host$port"
    }

    /** A [canonical] origin without a port with its default port written out; null if it has a port. */
    fun withDefaultPort(canonical: String): String? {
        val uri = runCatching { URI(canonical) }.getOrNull() ?: return null
        val (_, port) = PairPayload.hostPort(uri) ?: return null
        if (port != -1) return null
        return when (uri.scheme) {
            "https" -> "$canonical:443"
            "http" -> "$canonical:80"
            else -> null
        }
    }

    /** Where the owner of a Krotri account deletes it; null on every other server. */
    fun accountPageFor(origin: String, stagingEnabled: Boolean): String? =
        pinnedIssuerForOrigin(origin, stagingEnabled)?.let { "$it/#/settings/account" }

    /** By canonical host, whatever the scheme, port or path: origins, browser URLs and call URLs alike. */
    fun isProductionOriginBlockedInStaging(origin: String, stagingEnabled: Boolean): Boolean {
        if (!stagingEnabled) return false
        val host = hostOf(origin) ?: return false
        return host == hostOf(PROD_CHAT_ORIGIN) || host == hostOf(PROD_ISSUER_ORIGIN)
    }

    /**
     * A server-supplied URL this build may open in a browser: HTTPS, rebuilt around its canonical
     * host, and never a denied origin. Null otherwise.
     */
    fun browserUrlFor(url: String, stagingEnabled: Boolean): String? =
        PairPayload.parseSafeBrowserUrl(url)?.takeUnless { isProductionOriginBlockedInStaging(it, stagingEnabled) }

    fun isPinnedHostedOrigin(origin: String, stagingEnabled: Boolean = false): Boolean {
        val norm = normalizeOrigin(origin)
        return if (stagingEnabled) norm == STAGING_CHAT_ORIGIN else norm == PROD_CHAT_ORIGIN
    }

    /** The one host this build's manifest receives the keyring App Link callback on. */
    fun callbackHost(stagingEnabled: Boolean): String? =
        hostOf(if (stagingEnabled) STAGING_CHAT_ORIGIN else PROD_CHAT_ORIGIN)

    fun pinnedIssuerForOrigin(origin: String, stagingEnabled: Boolean = false): String? {
        val norm = normalizeOrigin(origin)
        return if (stagingEnabled) {
            if (norm == STAGING_CHAT_ORIGIN) STAGING_ISSUER_ORIGIN else null
        } else {
            if (norm == PROD_CHAT_ORIGIN) PROD_ISSUER_ORIGIN else null
        }
    }

    /**
     * Returns whether keyring mode is active for [origin] given public [settings].
     * - Staging builds (`stagingEnabled = true`) pin ONLY [STAGING_CHAT_ORIGIN] and reject
     *   production Krotri origins/issuers.
     * - Non-staging builds pin [PROD_CHAT_ORIGIN] ON locally (immune to unauthenticated config downgrade).
     * - `https://chat.demo.krotri.app` (`KR-` store-reviewer path) is NOT pinned and returns `false`
     *   when the demo server does not advertise hosted keyring mode.
     * - Any other origin returns `true` iff the server advertises `sign_in_mode == "hosted"` and a
     *   valid `keyring` config block (whose issuer is not blocked in staging).
     */
    fun shouldUseKeyring(
        origin: String,
        settings: ServerSettings?,
        stagingEnabled: Boolean = false,
    ): Boolean = shouldUseKeyringFor(origin, settings?.toAdvert(), stagingEnabled)

    fun shouldUseKeyringFor(
        origin: String,
        advert: KeyringAdvert?,
        stagingEnabled: Boolean = false,
    ): Boolean {
        if (isProductionOriginBlockedInStaging(origin, stagingEnabled)) return false
        if (isPinnedHostedOrigin(origin, stagingEnabled)) return true
        if (advert == null) return false
        if (isProductionOriginBlockedInStaging(advert.issuer, stagingEnabled)) return false
        return advert.hostedMode && advert.issuer.isNotBlank() && advert.clientId.isNotBlank()
    }

    fun expectedIssuer(
        origin: String,
        settings: ServerSettings?,
        stagingEnabled: Boolean = false,
    ): String? = expectedIssuerFor(origin, settings?.toAdvert(), stagingEnabled)

    fun expectedIssuerFor(
        origin: String,
        advert: KeyringAdvert?,
        stagingEnabled: Boolean = false,
    ): String? {
        if (isProductionOriginBlockedInStaging(origin, stagingEnabled)) return null
        val issuer = pinnedIssuerForOrigin(origin, stagingEnabled)
            ?: advert?.issuer?.trimEnd('/')?.takeIf { it.isNotEmpty() }
            ?: return null
        if (isProductionOriginBlockedInStaging(issuer, stagingEnabled)) return null
        return issuer
    }

    fun expectedClientId(settings: ServerSettings?): String = expectedClientIdFor(settings?.toAdvert())

    fun expectedClientIdFor(advert: KeyringAdvert?): String =
        advert?.clientId?.takeIf { it.isNotBlank() } ?: DEFAULT_CLIENT_ID

    fun hostOf(origin: String): String? = try {
        PairPayload.hostPort(URI(origin.trim()))?.first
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

/** Maps this app's `/api/settings` to the lifecycle's server-neutral advert. */
fun ServerSettings.toAdvert(): KeyringAdvert = KeyringAdvert(
    hostedMode = signInMode == SignInMode.HOSTED && keyring != null,
    issuer = keyring?.issuer.orEmpty(),
    clientId = keyring?.clientId.orEmpty(),
)

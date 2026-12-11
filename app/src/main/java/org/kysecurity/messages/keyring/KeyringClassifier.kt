package org.kysecurity.messages.keyring

import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.toAdvert

/** A server's mode as this build may use it. [DENIED] is never ordinary: nothing is saved or opened. */
enum class ServerMode { KEYRING, ORDINARY, UNKNOWN, DENIED }

/** Every origin this device has ever seen in keyring mode. It only grows. */
interface KeyringOriginMemory {
    fun isKeyring(origin: String): Boolean
    fun remember(origin: String)
}

/**
 * Decides whether a session's server requires keyring sign-in.
 *
 * - **Monotonic:** a compiled-in hosted origin, or any origin once seen in keyring mode, is keyring
 *   for good; no later answer turns it back into an ordinary server.
 * - **Bound to the session's server:** the settings come fresh (never cached) over the session's
 *   own HTTPS origin and certificate pin, and an answer whose `app_url` names another origin is
 *   ignored.
 *
 * - **Denied:** a staging build never signs in to production, whatever the server answers.
 */
class KeyringClassifier(
    private val fetchSettings: (origin: String, pin: String?) -> ServerSettings,
    private val memory: KeyringOriginMemory,
    private val stagingEnabled: Boolean,
) {
    fun classify(origin: String, pin: String?): ServerMode {
        if (KeyringOriginPolicy.isProductionOriginBlockedInStaging(origin, stagingEnabled)) return ServerMode.DENIED
        if (KeyringOriginPolicy.isPinnedHostedOrigin(origin, stagingEnabled) || memory.isKeyring(origin)) return ServerMode.KEYRING
        val settings = runCatching { fetchSettings(origin, pin) }.getOrNull() ?: return ServerMode.UNKNOWN
        if (settings.appUrl.isNotBlank() && KeyringOriginPolicy.normalizeOrigin(settings.appUrl) != KeyringOriginPolicy.normalizeOrigin(origin)) return ServerMode.UNKNOWN
        if (KeyringOriginPolicy.isProductionOriginBlockedInStaging(settings.toAdvert().issuer, stagingEnabled)) return ServerMode.DENIED
        if (!KeyringOriginPolicy.shouldUseKeyring(origin, settings, stagingEnabled)) return ServerMode.ORDINARY
        memory.remember(origin)
        return ServerMode.KEYRING
    }
}

package org.kysecurity.messages.keyring

import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import java.net.URI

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
 * Returns true (keyring), false (ordinary, per this answer) or null (no usable answer).
 */
class KeyringClassifier(
    private val fetchSettings: (origin: String, pin: String?) -> ServerSettings,
    private val memory: KeyringOriginMemory,
    private val stagingEnabled: Boolean,
) {
    fun classify(origin: String, pin: String?): Boolean? {
        if (KeyringOriginPolicy.isPinnedHostedOrigin(origin, stagingEnabled) || memory.isKeyring(origin)) return true
        val settings = runCatching { fetchSettings(origin, pin) }.getOrNull() ?: return null
        if (settings.appUrl.isNotBlank() && originOf(settings.appUrl) != originOf(origin)) return null
        val keyring = KeyringOriginPolicy.shouldUseKeyring(origin, settings, stagingEnabled)
        if (keyring) memory.remember(origin)
        return keyring
    }

    private fun originOf(url: String): String? = runCatching {
        val u = URI(url.trim())
        val scheme = u.scheme?.lowercase() ?: return null
        val host = u.host?.lowercase() ?: return null
        val port = if (u.port == -1 || (scheme == "https" && u.port == 443) || (scheme == "http" && u.port == 80)) "" else ":${u.port}"
        "$scheme://$host$port"
    }.getOrNull()
}

package org.kysecurity.messages.core

import org.json.JSONException
import org.json.JSONObject
import java.net.URI
import java.net.URISyntaxException
import java.net.URLDecoder
import java.nio.charset.StandardCharsets

/**
 * Strict parser for KyMessages server origins and device-pairing payloads.
 *
 * Accepts two formats:
 * 1. KyMessages-Native JSON QR payload from `POST /api/devices/pair/init`:
 *    `{"action":"ky_pair","app_name":"...","app_url":"https://...","secret":"<48-hex>","expires":1700000000}`
 *    with optional `"pin":"sha256/<b64>"`.
 * 2. Manual pairing URI:
 *    `kymessages://pair?host=https://...&secret=<48-hex>[&pin=sha256/<b64>]`.
 *
 * Production callers require bare HTTPS origins with no userinfo, path, query, or fragment.
 * Loopback HTTP (`http://127.0.0.1:...`, `http://localhost:...`, `http://[::1]:...`) is accepted
 * only when a test caller explicitly passes [allowLoopbackHttp] = true.
 */
data class PairPayload(
    val origin: String,
    val secret: String,
    val pin: String? = null,
    val expiresAtEpochSec: Long? = null,
) {
    val host: String get() = origin.substringAfter("://")

    companion object {
        // KyMessages-Native InitPairing mints 24 random bytes encoded as 48 lowercase hex chars.
        private val SECRET_PATTERN = Regex("""^[0-9a-f]{48}$""")
        private val LOOPBACK_HOSTS = setOf("127.0.0.1", "localhost", "[::1]")
        private val ALLOWED_JSON_KEYS = setOf("action", "app_name", "app_url", "secret", "expires", "pin")
        private const val MAX_PAYLOAD_LENGTH = 2048

        fun parse(text: String, allowLoopbackHttp: Boolean = false): PairPayload? {
            val trimmed = text.trim()
            if (trimmed.isEmpty() || trimmed.length > MAX_PAYLOAD_LENGTH) return null
            return if (trimmed.startsWith("{")) {
                parseJson(trimmed, allowLoopbackHttp)
            } else {
                parseUriPayload(trimmed, allowLoopbackHttp)
            }
        }

        private fun parseJson(text: String, allowLoopbackHttp: Boolean): PairPayload? {
            val obj = try {
                JSONObject(text)
            } catch (_: JSONException) {
                return null
            }
            val keys = obj.keys().asSequence().toSet()
            if (keys.any { it !in ALLOWED_JSON_KEYS }) return null
            if (obj.optString("action", "") != "ky_pair") return null
            val rawUrl = obj.opt("app_url") as? String ?: return null
            val origin = parseOrigin(rawUrl, allowLoopbackHttp) ?: return null
            val rawSecret = obj.opt("secret") as? String ?: return null
            val secret = rawSecret.takeIf { SECRET_PATTERN.matches(it) } ?: return null
            val pin = if (obj.has("pin") && !obj.isNull("pin")) {
                val rawPin = obj.opt("pin") as? String ?: return null
                rawPin.takeIf { TlsPins.valid(it) } ?: return null
            } else {
                null
            }
            val expires = if (obj.has("expires") && !obj.isNull("expires")) {
                val rawExp = obj.opt("expires") ?: return null
                val value = when (rawExp) {
                    is Int -> rawExp.toLong()
                    is Long -> rawExp
                    else -> return null
                }
                if (value <= 0L) return null
                value
            } else {
                null
            }
            return PairPayload(
                origin = origin,
                secret = secret,
                pin = pin,
                expiresAtEpochSec = expires,
            )
        }

        private fun parseUriPayload(text: String, allowLoopbackHttp: Boolean): PairPayload? {
            val uri = parseUri(text) ?: return null
            if (uri.scheme != "kymessages" || uri.host != "pair" ||
                !uri.rawPath.isNullOrEmpty() || uri.rawFragment != null || uri.rawUserInfo != null
            ) {
                return null
            }
            val rawQuery = uri.rawQuery ?: return null
            val pairs = rawQuery.split('&').map { it.split('=', limit = 2) }
            if (pairs.any { it.size != 2 || it[0].isEmpty() }) return null
            val names = pairs.map { it[0] }.sorted()
            if (names != listOf("host", "secret") && names != listOf("host", "pin", "secret")) return null
            val values = try {
                pairs.associate { it[0] to URLDecoder.decode(it[1], StandardCharsets.UTF_8.name()) }
            } catch (_: IllegalArgumentException) {
                return null
            }
            val origin = parseOrigin(values.getValue("host"), allowLoopbackHttp) ?: return null
            val secret = values.getValue("secret").takeIf { SECRET_PATTERN.matches(it) } ?: return null
            val pin = values["pin"]?.let { if (TlsPins.valid(it)) it else return null }
            return PairPayload(origin = origin, secret = secret, pin = pin)
        }

        fun parseOrigin(text: String, allowLoopbackHttp: Boolean = false): String? {
            val trimmed = text.trim()
            if (trimmed.isEmpty() || trimmed.length > 512) return null
            val withScheme = if ("://" in trimmed) trimmed else "https://$trimmed"
            val uri = parseUri(withScheme) ?: return null
            val scheme = uri.scheme?.lowercase() ?: return null
            val host = uri.host?.lowercase() ?: return null
            if (uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) return null
            if (uri.rawPath.orEmpty() !in setOf("", "/")) return null
            if (uri.port != -1 && uri.port !in 1..65535) return null
            val allowedScheme = when (scheme) {
                "https" -> true
                "http" -> allowLoopbackHttp && host in LOOPBACK_HOSTS
                else -> false
            }
            if (!allowedScheme) return null
            return "$scheme://$host" + if (uri.port == -1) "" else ":${uri.port}"
        }

        /** Validates an SSO authorization redirect URL returned by the server. */
        fun parseSafeBrowserUrl(text: String, allowLoopbackHttp: Boolean = false): String? {
            val trimmed = text.trim()
            if (trimmed.isEmpty() || trimmed.length > 4096) return null
            val uri = parseUri(trimmed) ?: return null
            val scheme = uri.scheme?.lowercase() ?: return null
            val host = uri.host?.lowercase() ?: return null
            if (uri.rawUserInfo != null) return null
            val allowedScheme = when (scheme) {
                "https" -> true
                "http" -> allowLoopbackHttp && host in LOOPBACK_HOSTS
                else -> false
            }
            if (!allowedScheme) return null
            return trimmed
        }

        private fun parseUri(text: String): URI? = try {
            URI(text)
        } catch (_: URISyntaxException) {
            null
        }
    }
}

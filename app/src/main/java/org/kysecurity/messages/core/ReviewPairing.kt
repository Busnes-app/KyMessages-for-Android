package org.kysecurity.messages.core

import org.json.JSONObject
import java.net.URI
import java.net.URISyntaxException

/**
 * Store-reviewer pairing codes (`KR-XXXXX-XXXXX-XXXXX-XXXXX`, >= 20 Crockford base32 symbols =
 * 100+ bits of entropy). Pure JVM; no Android imports.
 */
object ReviewCode {
    private const val MIN_SYMBOLS = 20
    private val CROCKFORD = Regex("^[0-9A-HJKMNP-TV-Z]+$")

    fun looksLikeReviewCode(raw: String): Boolean = raw.trim().uppercase().startsWith("KR-")

    fun normalize(raw: String): String? {
        val trimmed = raw.trim().uppercase()
        if (!trimmed.startsWith("KR-")) return null
        val rest = trimmed.removePrefix("KR-")
        if (rest.isEmpty()) return null
        val sb = StringBuilder(rest.length)
        for (ch in rest) {
            if (ch == '-' || ch == ' ') continue
            sb.append(ch)
        }
        val symbols = sb.toString()
        if (symbols.length < MIN_SYMBOLS || !CROCKFORD.matches(symbols)) return null
        return "KR-" + symbols.chunked(5).joinToString("-")
    }
}

enum class ManualPairRejection {
    EMPTY,
    MALFORMED_REVIEW_CODE,
    REVIEW_UNAVAILABLE,
    DEMO_ORIGIN_REQUIRES_REVIEW_CODE,
    INVALID_PAIR_PAYLOAD,
}

sealed interface ManualPairRoute {
    data class Review(val code: String, val endpoint: String, val expectedOrigin: String) : ManualPairRoute {
        override fun toString(): String =
            "Review(endpoint=$endpoint, expectedOrigin=$expectedOrigin, code=<redacted>)"
    }

    data class Normal(val payload: PairPayload) : ManualPairRoute

    data class Rejected(val reason: ManualPairRejection) : ManualPairRoute
}

object ManualPairRouter {
    fun route(
        raw: String,
        reviewPairUrl: String,
        reviewAppOrigin: String,
        allowLoopbackHttp: Boolean = false,
    ): ManualPairRoute {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return ManualPairRoute.Rejected(ManualPairRejection.EMPTY)

        if (ReviewCode.looksLikeReviewCode(trimmed)) {
            val normalized = ReviewCode.normalize(trimmed)
                ?: return ManualPairRoute.Rejected(ManualPairRejection.MALFORMED_REVIEW_CODE)
            val endpoint = parseEndpoint(reviewPairUrl, allowLoopbackHttp)
                ?: return ManualPairRoute.Rejected(ManualPairRejection.REVIEW_UNAVAILABLE)
            val expected = PairPayload.parseOrigin(reviewAppOrigin, allowLoopbackHttp)
                ?: return ManualPairRoute.Rejected(ManualPairRejection.REVIEW_UNAVAILABLE)
            return ManualPairRoute.Review(
                code = normalized,
                endpoint = endpoint.first + endpoint.second,
                expectedOrigin = expected,
            )
        }

        val parsed = PairPayload.parse(trimmed, allowLoopbackHttp)
            ?: return ManualPairRoute.Rejected(ManualPairRejection.INVALID_PAIR_PAYLOAD)
        val demoOrigin = PairPayload.parseOrigin(reviewAppOrigin, allowLoopbackHttp)
        if (demoOrigin != null && parsed.origin.equals(demoOrigin, ignoreCase = true)) {
            return ManualPairRoute.Rejected(ManualPairRejection.DEMO_ORIGIN_REQUIRES_REVIEW_CODE)
        }
        return ManualPairRoute.Normal(parsed)
    }

    internal fun parseEndpoint(url: String, allowLoopbackHttp: Boolean = false): Pair<String, String>? {
        val uri = try {
            URI(url.trim())
        } catch (_: URISyntaxException) {
            return null
        }
        val scheme = uri.scheme?.lowercase() ?: return null
        val (host, port) = PairPayload.hostPort(uri) ?: return null
        val path = uri.rawPath.orEmpty()
        if (uri.rawUserInfo != null || uri.rawQuery != null || uri.rawFragment != null) return null
        if (path.isEmpty() || !path.startsWith("/") || path.startsWith("//")) return null
        val allowedScheme = scheme == "https" ||
            (allowLoopbackHttp && scheme == "http" && host in setOf("127.0.0.1", "localhost", "[::1]"))
        if (!allowedScheme) return null
        val origin = "$scheme://$host" + if (port == -1) "" else ":$port"
        return origin to path
    }
}

enum class ReviewFailure {
    INVALID_CODE,
    ORIGIN_MISMATCH,
    INVALID_RESPONSE,
    UNREACHABLE,
}

sealed interface ReviewExchangeResult {
    data class Ready(val payload: PairPayload) : ReviewExchangeResult
    data class Failed(val reason: ReviewFailure) : ReviewExchangeResult
}

object ReviewPairing {
    const val APP_ID = "kymessages"

    fun exchange(
        route: ManualPairRoute.Review,
        authApi: AuthApi,
        allowLoopbackHttp: Boolean = false,
    ): ReviewExchangeResult {
        val (endpointOrigin, path) = ManualPairRouter.parseEndpoint(route.endpoint, allowLoopbackHttp)
            ?: return ReviewExchangeResult.Failed(ReviewFailure.INVALID_RESPONSE)
        val json = try {
            authApi.exchangeReviewCode(endpointOrigin, path, route.code, APP_ID)
        } catch (e: AuthApiException) {
            return when (e.statusCode) {
                400, 404, 410, 422 -> ReviewExchangeResult.Failed(ReviewFailure.INVALID_CODE)
                else -> ReviewExchangeResult.Failed(ReviewFailure.UNREACHABLE)
            }
        } catch (_: Exception) {
            return ReviewExchangeResult.Failed(ReviewFailure.UNREACHABLE)
        }
        return parseResponse(json, route.expectedOrigin, allowLoopbackHttp)
    }

    fun parseResponse(
        json: JSONObject,
        expectedOrigin: String,
        allowLoopbackHttp: Boolean = false,
    ): ReviewExchangeResult {
        val expected = PairPayload.parseOrigin(expectedOrigin, allowLoopbackHttp)
            ?: return ReviewExchangeResult.Failed(ReviewFailure.ORIGIN_MISMATCH)
        val returnedOrigin = PairPayload.parseOrigin(json.optString("origin", ""), allowLoopbackHttp)
            ?: return ReviewExchangeResult.Failed(ReviewFailure.ORIGIN_MISMATCH)
        if (!returnedOrigin.equals(expected, ignoreCase = true)) {
            return ReviewExchangeResult.Failed(ReviewFailure.ORIGIN_MISMATCH)
        }
        val payloadRaw = json.optString("payload", "").trim()
        if (payloadRaw.isEmpty()) return ReviewExchangeResult.Failed(ReviewFailure.INVALID_RESPONSE)
        val parsed = PairPayload.parse(payloadRaw, allowLoopbackHttp)
            ?: return ReviewExchangeResult.Failed(ReviewFailure.INVALID_RESPONSE)
        if (!parsed.origin.equals(expected, ignoreCase = true)) {
            return ReviewExchangeResult.Failed(ReviewFailure.ORIGIN_MISMATCH)
        }
        if (json.has("deepLink") && !json.isNull("deepLink")) {
            val rawLink = json.optString("deepLink", "").trim()
            if (rawLink.isNotEmpty()) {
                val parsedLink = PairPayload.parse(rawLink, allowLoopbackHttp)
                    ?: return ReviewExchangeResult.Failed(ReviewFailure.INVALID_RESPONSE)
                if (!parsedLink.origin.equals(expected, ignoreCase = true)) {
                    return ReviewExchangeResult.Failed(ReviewFailure.ORIGIN_MISMATCH)
                }
            }
        }
        return ReviewExchangeResult.Ready(parsed)
    }
}

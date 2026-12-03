package org.kysecurity.messages.ui

import org.kysecurity.messages.core.PairPayload
import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.SignInMode
import org.kysecurity.messages.core.SignInRouteKind

/**
 * Pure state machine binding self-hosted discovery and email-first route results to the
 * currently displayed server URL and email address. Stale async responses whose request token
 * or normalized origin/email no longer match the active form state are discarded.
 */
data class SelfHostedSignInState(
    val serverUrl: String = "",
    val email: String = "",
    val discoveryGeneration: Long = 0L,
    val routeGeneration: Long = 0L,
    val discoveredSettings: ServerSettings? = null,
    val detectedRoute: SignInRouteKind? = null,
) {
    fun onServerUrlChanged(nextUrl: String): SelfHostedSignInState = copy(
        serverUrl = nextUrl,
        discoveryGeneration = discoveryGeneration + 1L,
        routeGeneration = routeGeneration + 1L,
        discoveredSettings = null,
        detectedRoute = null,
    )

    fun onEmailChanged(nextEmail: String): SelfHostedSignInState = copy(
        email = nextEmail,
        routeGeneration = routeGeneration + 1L,
        detectedRoute = null,
    )

    fun applyDiscovery(
        generation: Long,
        settings: ServerSettings,
        allowLoopbackHttp: Boolean = false,
    ): SelfHostedSignInState {
        if (generation != discoveryGeneration) return this
        val currentOrigin = PairPayload.parseOrigin(serverUrl, allowLoopbackHttp) ?: return this
        if (currentOrigin != settings.origin) return this
        return copy(
            discoveredSettings = settings,
            detectedRoute = if (settings.signInMode == SignInMode.PASSWORD) SignInRouteKind.PASSWORD else null,
            routeGeneration = routeGeneration + 1L,
        )
    }

    fun applySignInRoute(
        discoveryGen: Long,
        routeGen: Long,
        requestedOrigin: String,
        requestedEmail: String,
        route: SignInRouteKind,
        allowLoopbackHttp: Boolean = false,
    ): SelfHostedSignInState {
        if (discoveryGen != discoveryGeneration || routeGen != routeGeneration) return this
        val currentOrigin = PairPayload.parseOrigin(serverUrl, allowLoopbackHttp) ?: return this
        if (currentOrigin != requestedOrigin || discoveredSettings?.origin != requestedOrigin) return this
        if (email.trim() != requestedEmail.trim()) return this
        return copy(detectedRoute = route)
    }

    /** Returns to email-first entry after an email resolved to SSO or password. */
    fun resetAccountRoute(): SelfHostedSignInState = copy(
        routeGeneration = routeGeneration + 1L,
        detectedRoute = null,
    )

    /** Explicit local-password fallback when an email-first server allows it. */
    fun useLocalPasswordFallback(): SelfHostedSignInState = copy(
        routeGeneration = routeGeneration + 1L,
        detectedRoute = SignInRouteKind.PASSWORD,
    )

    /**
     * Validates that the discovered settings still match the currently displayed normalized
     * server URL and allow local password sign-in before any credentials can be submitted.
     */
    fun verifiedPasswordOrigin(allowLoopbackHttp: Boolean = false): String? {
        val settings = discoveredSettings ?: return null
        if (settings.signInMode == SignInMode.HOSTED) return null
        val currentOrigin = PairPayload.parseOrigin(serverUrl, allowLoopbackHttp) ?: return null
        return currentOrigin.takeIf { it == settings.origin }
    }
}

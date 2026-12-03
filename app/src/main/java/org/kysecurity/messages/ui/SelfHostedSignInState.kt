package org.kysecurity.messages.ui

import org.kysecurity.messages.core.PairPayload
import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.SignInMode
import org.kysecurity.messages.core.SignInRouteKind

/**
 * Pure state machine binding self-hosted discovery, email-first route results, and non-secret
 * form fields to the currently displayed server URL and email address. Stale async responses
 * whose request token or normalized origin/email no longer match the active form state are discarded.
 */
data class SelfHostedSignInState(
    val serverUrl: String = "",
    val email: String = "",
    val username: String = "",
    val discoveryGeneration: Long = 0L,
    val routeGeneration: Long = 0L,
    val discoveredSettings: ServerSettings? = null,
    val detectedRoute: SignInRouteKind? = null,
) {
    fun onServerUrlChanged(nextUrl: String): SelfHostedSignInState = copy(
        serverUrl = nextUrl,
        username = "",
        discoveryGeneration = discoveryGeneration + 1L,
        routeGeneration = routeGeneration + 1L,
        discoveredSettings = null,
        detectedRoute = null,
    )

    fun onEmailChanged(nextEmail: String): SelfHostedSignInState = copy(
        email = nextEmail,
        username = "",
        routeGeneration = routeGeneration + 1L,
        detectedRoute = null,
    )

    fun onUsernameChanged(nextUsername: String): SelfHostedSignInState = copy(
        username = nextUsername,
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
        val trimmedEmail = requestedEmail.trim()
        if (email.trim() != trimmedEmail) return this
        return copy(
            detectedRoute = route,
            username = if (route == SignInRouteKind.PASSWORD) trimmedEmail else "",
        )
    }

    /** Returns to email-first entry after an email resolved to SSO or password. */
    fun resetAccountRoute(): SelfHostedSignInState = copy(
        username = "",
        routeGeneration = routeGeneration + 1L,
        detectedRoute = null,
    )

    /** Explicit local-password fallback when an email-first server allows it. */
    fun useLocalPasswordFallback(): SelfHostedSignInState = copy(
        username = email.trim(),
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

    /** Serializes non-secret form and discovery state for Activity recreation (`rememberSaveable`). */
    fun toSavedList(): List<Any?> = listOf(
        serverUrl,
        email,
        username,
        discoveryGeneration,
        routeGeneration,
        discoveredSettings?.origin,
        discoveredSettings?.appName,
        discoveredSettings?.signInMode?.name,
        discoveredSettings?.ssoEnabled,
        discoveredSettings?.captchaProvider,
        detectedRoute?.name,
    )

    companion object {
        fun fromSavedList(saved: List<Any?>): SelfHostedSignInState {
            if (saved.size < 11) return SelfHostedSignInState()
            val savedOrigin = saved[5] as? String
            val savedAppName = saved[6] as? String ?: ""
            val savedMode = (saved[7] as? String)?.let { name ->
                SignInMode.entries.firstOrNull { it.name == name }
            }
            val savedSso = saved[8] as? Boolean ?: false
            val savedCaptcha = saved[9] as? String ?: ""
            val settings = if (savedOrigin != null && savedMode != null) {
                ServerSettings(
                    origin = savedOrigin,
                    appName = savedAppName,
                    signInMode = savedMode,
                    ssoEnabled = savedSso,
                    captchaProvider = savedCaptcha,
                )
            } else {
                null
            }
            val route = (saved[10] as? String)?.let { name ->
                SignInRouteKind.entries.firstOrNull { it.name == name }
            }
            return SelfHostedSignInState(
                serverUrl = saved[0] as? String ?: "",
                email = saved[1] as? String ?: "",
                username = saved[2] as? String ?: "",
                discoveryGeneration = saved[3] as? Long ?: 0L,
                routeGeneration = saved[4] as? Long ?: 0L,
                discoveredSettings = settings,
                detectedRoute = route,
            )
        }
    }
}

package org.kysecurity.messages.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.kysecurity.messages.core.ServerSettings
import org.kysecurity.messages.core.SignInMode
import org.kysecurity.messages.core.SignInRouteKind

class SelfHostedSignInStateTest {
    private val attackerSettings = ServerSettings(
        origin = "https://attacker.example",
        appName = "Attacker",
        signInMode = SignInMode.PASSWORD,
        ssoEnabled = false,
        captchaProvider = "none",
    )

    private val goodSettings = ServerSettings(
        origin = "https://chat.good.example",
        appName = "Good",
        signInMode = SignInMode.EMAIL,
        ssoEnabled = true,
        captchaProvider = "pow",
    )

    @Test
    fun discardsDelayedDiscoveryAfterServerUrlChangesAndBlocksSubmissionToPreviousOrigin() {
        val started = SelfHostedSignInState(serverUrl = "https://attacker.example")
        val staleGeneration = started.discoveryGeneration

        // User edits server URL before the delayed response arrives.
        val corrected = started.onServerUrlChanged("https://chat.good.example")
        val afterDelayedReply = corrected.applyDiscovery(staleGeneration, attackerSettings)

        assertNull("Delayed discovery for previous server must be discarded", afterDelayedReply.discoveredSettings)
        assertNull("Password submission must be blocked without matching discovery", afterDelayedReply.verifiedPasswordOrigin())

        // Even if settings somehow held another origin, verifiedPasswordOrigin refuses mismatch.
        val mismatched = afterDelayedReply.copy(discoveredSettings = attackerSettings)
        assertNull(mismatched.verifiedPasswordOrigin())

        // Fresh discovery matching current URL succeeds.
        val verified = corrected.applyDiscovery(corrected.discoveryGeneration, goodSettings)
        assertEquals("https://chat.good.example", verified.verifiedPasswordOrigin())
    }

    @Test
    fun discardsStaleEmailRouteAndResetsToEmailEntryOnAccountSwitch() {
        val discovered = SelfHostedSignInState(serverUrl = "https://chat.good.example")
            .let { it.applyDiscovery(it.discoveryGeneration, goodSettings) }
            .onEmailChanged("alice@corp.example")

        val staleRouteGen = discovered.routeGeneration
        val changedEmail = discovered.onEmailChanged("bob@other.example")
        val afterDelayedRoute = changedEmail.applySignInRoute(
            discoveryGen = changedEmail.discoveryGeneration,
            routeGen = staleRouteGen,
            requestedOrigin = "https://chat.good.example",
            requestedEmail = "alice@corp.example",
            route = SignInRouteKind.SSO,
        )
        assertNull(afterDelayedRoute.detectedRoute)

        val resolvedSso = changedEmail.applySignInRoute(
            discoveryGen = changedEmail.discoveryGeneration,
            routeGen = changedEmail.routeGeneration,
            requestedOrigin = "https://chat.good.example",
            requestedEmail = "bob@other.example",
            route = SignInRouteKind.SSO,
        )
        assertEquals(SignInRouteKind.SSO, resolvedSso.detectedRoute)

        val switched = resolvedSso.resetAccountRoute()
        assertNull("Change account must return to email-first entry", switched.detectedRoute)
        assertEquals("", switched.username)

        val fallback = resolvedSso.useLocalPasswordFallback()
        assertEquals(SignInRouteKind.PASSWORD, fallback.detectedRoute)
        assertEquals("bob@other.example", fallback.username)
    }

    @Test
    fun switchingAccountsUpdatesUsernameAndRoundTripsSavedState() {
        val discovered = SelfHostedSignInState(serverUrl = "https://chat.good.example")
            .let { it.applyDiscovery(it.discoveryGeneration, goodSettings) }
            .onEmailChanged("alice@corp.example")

        val alicePassword = discovered.applySignInRoute(
            discoveryGen = discovered.discoveryGeneration,
            routeGen = discovered.routeGeneration,
            requestedOrigin = "https://chat.good.example",
            requestedEmail = "alice@corp.example",
            route = SignInRouteKind.PASSWORD,
        )
        assertEquals("alice@corp.example", alicePassword.username)

        val bobEmail = alicePassword.resetAccountRoute().onEmailChanged("bob@corp.example")
        assertEquals("", bobEmail.username)

        val bobPassword = bobEmail.applySignInRoute(
            discoveryGen = bobEmail.discoveryGeneration,
            routeGen = bobEmail.routeGeneration,
            requestedOrigin = "https://chat.good.example",
            requestedEmail = "bob@corp.example",
            route = SignInRouteKind.PASSWORD,
        )
        assertEquals("bob@corp.example", bobPassword.username)

        val restored = SelfHostedSignInState.fromSavedList(bobPassword.toSavedList())
        assertEquals(bobPassword, restored)
    }
}

package org.kysecurity.messages.keyring

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.lifecycle.FakeApp
import org.kysecurity.messages.core.keyring.lifecycle.FakeServer
import org.kysecurity.messages.core.keyring.lifecycle.FakeVault
import org.kysecurity.messages.core.keyring.lifecycle.Fx
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount

/** A session saved before keyring support must not bypass the lifecycle after an upgrade. */
@OptIn(ExperimentalCoroutinesApi::class)
class KeyringMigrationTest {
    private fun saved(origin: String, mode: AuthMode = AuthMode.PAIRED_DEVICE) = StoredAccount(
        origin = origin,
        pin = null,
        authMode = mode,
        userId = "u-1",
        username = "alice",
        displayName = "Alice",
        role = "user",
        orgId = "org-1",
        sessionToken = "tok-old",
        deviceName = "Phone",
    )

    @Test
    fun preKeyringHostedSessionBecomesAHostedKeyringAccount() {
        assertTrue(saved(KeyringOriginPolicy.PROD_CHAT_ORIGIN).migratedToKeyring(stagingEnabled = false).hostedKeyring)
        assertTrue(saved(KeyringOriginPolicy.STAGING_CHAT_ORIGIN).migratedToKeyring(stagingEnabled = true).hostedKeyring)
        assertFalse("self-hosted is unchanged", saved("https://chat.example.org").migratedToKeyring(false).hostedKeyring)
        assertFalse("demo is unchanged", saved(KeyringOriginPolicy.PROD_CHAT_ORIGIN, AuthMode.DEMO).migratedToKeyring(false).hostedKeyring)
    }

    @Test
    fun stagingBuildNeverRestoresAProductionSession() {
        // Staging and production share the app id; a production session must stay out of staging.
        assertEquals(null, saved(KeyringOriginPolicy.PROD_CHAT_ORIGIN).restorableFor(stagingEnabled = true))
        assertEquals(null, saved(KeyringOriginPolicy.PROD_CHAT_ORIGIN, AuthMode.SESSION).restorableFor(stagingEnabled = true))
        assertTrue(saved(KeyringOriginPolicy.STAGING_CHAT_ORIGIN).restorableFor(stagingEnabled = true)!!.hostedKeyring)
        assertFalse(saved("https://chat.example.org").restorableFor(stagingEnabled = true)!!.hostedKeyring)
        assertTrue("production builds still restore it", saved(KeyringOriginPolicy.PROD_CHAT_ORIGIN).restorableFor(false)!!.hostedKeyring)
    }

    @Test
    fun migratedSessionStaysLockedAndConfirmedRevocationWipesItsStores() = runTest {
        val app = FakeApp()
        val vault = FakeVault()
        val server = FakeServer().apply {
            check = org.kysecurity.messages.core.keyring.lifecycle.SessionCheck.REVOKED
            profileResult = Fx.profile.copy(id = "u-1") // an answer about somebody else confirms nothing
        }
        val d = StandardTestDispatcher(testScheduler)
        val scope = CoroutineScope(d + SupervisorJob())
        val restored = saved(KeyringOriginPolicy.PROD_CHAT_ORIGIN).migratedToKeyring(false).toHostedSession()
        val lc = KeyringLifecycle(server, vault, app, restored, scope, d, d, callbackHosts = setOf("chat.krotri.app"), clock = { Fx.at(Fx.START_MS) })
        lc.unlock()
        advanceUntilIdle()
        assertTrue("no cached subkey or scope: locked until a keyring sign-in", lc.state.value is KeyringUiState.Locked)
        assertEquals(0, app.publishCount)

        val revoked = org.kysecurity.messages.core.keyring.AuthResponseClassifier.verifyHttpError(
            401,
            "application/json",
            """{"code":"session_revoked","error":"revoked"}""",
        )!!
        lc.onRejection(KeyringOriginPolicy.PROD_CHAT_ORIGIN, "tok-old", revoked, "/api/v1/rooms")
        advanceUntilIdle()
        assertEquals(listOf("u-1"), app.wipedStores)
        scope.cancel()
    }
}

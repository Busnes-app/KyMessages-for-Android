package org.kysecurity.messages.ui

import org.junit.Assert.assertEquals
import org.junit.Test
import org.kysecurity.messages.core.keyring.AuthResponseClassifier
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.SessionShellGate
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount

class HasWayBackTest {
    private val account = StoredAccount(
        origin = "https://chat.example.test", pin = null, authMode = AuthMode.SESSION, userId = "u-1", username = "alice",
        displayName = "Alice", role = "user", orgId = "org-1", sessionToken = "tok", deviceName = "TestPhone", hostedKeyring = true,
    )

    private fun locked(retry: Boolean, auth: Boolean = false, code: String? = null) =
        KeyringUiState.Locked(reason = "r", allowRetry = retry, requiresDeviceAuth = auth, errorCode = code)

    @Test
    fun aSignOutIsQuestionedOnlyWhereTheDataCanStillBeOpened() {
        fun check(expected: Boolean, state: KeyringUiState, cached: Boolean = false, of: StoredAccount = account) =
            assertEquals("$state", expected, hasWayBack(of, SessionShellGate.KEYRING_LOCKED, state, cached))

        check(true, locked(retry = true))
        check(true, locked(retry = false, auth = true), cached = true)
        check(false, locked(retry = false, auth = true))
        check(false, locked(retry = false))
        check(true, locked(retry = false, code = AuthResponseClassifier.ORG_NOT_ACTIVE))
        check(false, locked(retry = true), of = account.copy(keyringUnverifiedBuild = true))
        check(true, KeyringUiState.Idle)
    }
}

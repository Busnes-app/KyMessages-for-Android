package org.kysecurity.messages

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeout
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.core.keyring.KeyringUiState
import org.kysecurity.messages.core.keyring.lifecycle.HostedAppPort
import org.kysecurity.messages.core.keyring.lifecycle.HostedSession
import org.kysecurity.messages.core.keyring.lifecycle.KeyringAccount
import org.kysecurity.messages.core.keyring.lifecycle.KeyringLifecycle
import org.kysecurity.messages.core.keyring.lifecycle.KeyringProfile
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyLoadStart
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyOpenResult
import org.kysecurity.messages.core.keyring.lifecycle.SubkeyVault
import org.kysecurity.messages.core.keyring.lifecycle.VerifyOutcome
import org.kysecurity.messages.core.keyring.lifecycle.WriteFence
import org.kysecurity.messages.keyring.AuthApiKeyringServer
import org.kysecurity.messages.keyring.phoneTime
import org.kysecurity.messages.storage.KeyringSubkeyStore
import java.security.KeyStore

/** What the lifecycle does for one save: seal, then commit (or discard on failure). */
internal suspend fun SubkeyVault.saveForTest(scope: KeyringSubkeyScope, subkey: ByteArray) {
    val request = beginSeal(scope)
    try {
        commit(request.seal(subkey))
    } catch (e: Exception) {
        discard(request.ownerId)
        throw e
    }
}

/** A [SubkeyLoadStart] that is not Ready, or the [SubkeyOpenResult] of opening it. */
internal suspend fun SubkeyVault.loadForTest(account: KeyringAccount): Any =
    when (val start = beginLoad(account)) {
        is SubkeyLoadStart.Ready -> start.request.open()
        else -> start
    }

internal fun KeyringSubkeyScope.account() = KeyringAccount(issuer, orgId, userId, clientId)

/** Every subkey file and Keystore alias left on the device. */
internal fun keyringArtifacts(context: Context): List<String> {
    val files = context.noBackupFilesDir.list().orEmpty().filter { it.startsWith("keyring-subkey") }
    val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val aliases = ks.aliases().toList().filter { it.startsWith(KeyringSubkeyStore.SUBKEY_KEY_ALIAS) }
    return files + aliases
}

internal fun hostedSession(origin: String, token: String, scope: KeyringSubkeyScope, userId: String = "u-dev-1") = HostedSession(
    origin = origin,
    pin = null,
    token = token,
    profile = KeyringProfile(userId, "alice", "Alice", "user", "org-dev-1", "ready"),
    deviceName = "Android",
    account = scope.account(),
    keyringState = "ready",
    verified = testPhoneTime(),
)

internal fun testPhoneTime() = phoneTime(ApplicationProvider.getApplicationContext())

/** An app port that verifies nothing and records what the lifecycle asked of it. */
internal class RecordingPort(private val outcome: VerifyOutcome = VerifyOutcome.Verified(2)) : HostedAppPort {
    @Volatile var persisted: HostedSession? = null
    @Volatile var published: HostedSession? = null
    @Volatile var verifiedSubkey: ByteArray? = null
    @Volatile var wipedStores = 0

    override fun persistSession(session: HostedSession) {
        persisted = session
    }

    override fun clearSession() {
        persisted = null
    }

    override suspend fun verify(session: HostedSession, scope: KeyringSubkeyScope, subkey: ByteArray, fence: WriteFence, again: Boolean): VerifyOutcome {
        verifiedSubkey = subkey.copyOf()
        return outcome
    }

    override fun prepare(session: HostedSession) {
        published = session
    }

    override fun publish() = Unit

    override fun unpublish() {
        published = null
    }

    override fun wipeLocalStores(session: HostedSession) {
        wipedStores++
    }
}

internal fun deviceLifecycle(api: AuthApi, vault: SubkeyVault, port: HostedAppPort, restored: HostedSession? = null) =
    KeyringLifecycle(
        server = AuthApiKeyringServer { api },
        vault = vault,
        app = port,
        restored = restored,
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
        actorDispatcher = Dispatchers.IO.limitedParallelism(1),
        workDispatcher = Dispatchers.IO,
        // Loopback test servers stand in for the declared callback host.
        callbackHosts = setOf("127.0.0.1", "localhost"),
        clock = ::testPhoneTime,
    )

internal suspend fun KeyringLifecycle.awaitState(timeoutMs: Long = 10_000, pred: (KeyringUiState) -> Boolean): KeyringUiState =
    withTimeout(timeoutMs) {
        while (!pred(state.value)) delay(15)
        state.value
    }

internal suspend fun awaitTrue(timeoutMs: Long = 5_000, cond: () -> Boolean) = withTimeout(timeoutMs) {
    while (!cond()) delay(15)
}

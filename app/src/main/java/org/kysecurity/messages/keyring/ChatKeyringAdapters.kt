package org.kysecurity.messages.keyring

import org.kysecurity.messages.core.AccountProfile
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.AuthApiException
import org.kysecurity.messages.core.SessionCheckStatus
import org.kysecurity.messages.core.crypto.CryptoEngine
import org.kysecurity.messages.core.crypto.CryptoSnapshot
import org.kysecurity.messages.core.crypto.CryptoStorage
import org.kysecurity.messages.core.crypto.IdentityMismatchException
import org.kysecurity.messages.core.crypto.IdentityMissingException
import org.kysecurity.messages.core.crypto.IdentityNotFoundException
import org.kysecurity.messages.core.crypto.IdentityState
import org.kysecurity.messages.core.crypto.KeyServerStepUpException
import org.kysecurity.messages.core.crypto.LegacyKeyIdentityException
import org.kysecurity.messages.core.crypto.MessageVersion
import org.kysecurity.messages.core.crypto.NotVerifiedException
import org.kysecurity.messages.core.keyring.KeyringBinding
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.KeyringProtocol
import org.kysecurity.messages.core.keyring.KeyringSubkeyScope
import org.kysecurity.messages.core.keyring.lifecycle.ConfirmEndpoint
import org.kysecurity.messages.core.keyring.lifecycle.HostedSession
import org.kysecurity.messages.core.keyring.lifecycle.KeyringAccount
import org.kysecurity.messages.core.keyring.lifecycle.KeyringAdvert
import org.kysecurity.messages.core.keyring.lifecycle.KeyringProfile
import org.kysecurity.messages.core.keyring.lifecycle.KeyringServer
import org.kysecurity.messages.core.keyring.lifecycle.KeyringServerException
import org.kysecurity.messages.core.keyring.lifecycle.NativeExchange
import org.kysecurity.messages.core.keyring.lifecycle.NativeStart
import org.kysecurity.messages.core.keyring.lifecycle.SessionCheck
import org.kysecurity.messages.core.keyring.lifecycle.VerifyOutcome
import org.kysecurity.messages.core.keyring.lifecycle.WriteFence
import org.kysecurity.messages.core.keyring.toAdvert
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount

/** Chat's [AuthApi] as the lifecycle's [KeyringServer]. Blocking calls; the lifecycle runs them on its work dispatcher. */
class AuthApiKeyringServer(private val api: () -> AuthApi) : KeyringServer {
    override suspend fun advert(origin: String, pin: String?): KeyringAdvert? = api().fetchSettings(origin, pin).toAdvert()

    override suspend fun start(origin: String, keyringPk: String, codeChallenge: String, fresh: Boolean, pin: String?): NativeStart =
        mapped { api().startNativeKeyringSignIn(origin, keyringPk, codeChallenge, fresh, pin).let { NativeStart(it.authorizeUrl, it.state) } }

    override suspend fun exchange(
        origin: String,
        code: String,
        state: String,
        codeVerifier: String,
        keyringPk: String,
        pin: String?,
    ): NativeExchange = mapped {
        api().exchangeNativeKeyringCode(origin, code, state, codeVerifier, keyringPk, pin)
            .let { NativeExchange(it.token, it.userId, it.orgId, it.handoffExpected) }
    }

    override suspend fun profile(origin: String, token: String, pin: String?): KeyringProfile =
        mapped { api().fetchMe(origin, token, pin, notifyRejection = false).toKeyringProfile() }

    override suspend fun claimBinding(origin: String, token: String, pin: String?): KeyringBinding? =
        mapped { api().claimKeyringBinding(origin, token, pin) }

    override suspend fun checkSession(
        origin: String,
        token: String,
        pin: String?,
        endpoint: ConfirmEndpoint,
    ): SessionCheck =
        when (api().checkSessionStatus(origin, token, pin, endpoint.path)) {
            SessionCheckStatus.VALID -> SessionCheck.VALID
            SessionCheckStatus.REVOKED -> SessionCheck.REVOKED
            SessionCheckStatus.EXPIRED -> SessionCheck.EXPIRED
            SessionCheckStatus.UNAUTHENTICATED -> SessionCheck.UNAUTHENTICATED
            SessionCheckStatus.ORG_NOT_ACTIVE -> SessionCheck.ORG_NOT_ACTIVE
            SessionCheckStatus.TRANSIENT_ERROR -> SessionCheck.TRANSIENT_ERROR
        }

    override suspend fun logout(origin: String, token: String, pin: String?): Boolean =
        api().logout(origin, token, pin)

    private inline fun <T> mapped(block: () -> T): T = try {
        block()
    } catch (e: AuthApiException) {
        throw KeyringServerException(
            statusCode = e.statusCode,
            message = e.message ?: "Request failed (${e.statusCode}).",
            errorCode = e.errorCode,
            classification = e.classification,
            verifiedRejection = e.verifiedRejection,
        )
    }
}

fun AccountProfile.toKeyringProfile() = KeyringProfile(id, username, displayName, role, orgId, keyringState)

fun KeyringProfile.toAccountProfile() = AccountProfile(id, username, displayName, role, orgId, keyringState)

/**
 * A session saved before keyring support has no `hostedKeyring` flag. If it is for a compiled-in
 * hosted origin, it is a hosted account all the same: hand it to the keyring lifecycle, which
 * keeps it locked until a keyring sign-in (it has no cached subkey or scope).
 */
fun StoredAccount.migratedToKeyring(stagingEnabled: Boolean): StoredAccount =
    if (!hostedKeyring && authMode != AuthMode.DEMO && KeyringOriginPolicy.isPinnedHostedOrigin(origin, stagingEnabled)) {
        copy(hostedKeyring = true)
    } else {
        this
    }

/**
 * The session a build may restore. A staging build shares the production app id, so it never
 * restores a production session (left on disk for a production build); anything else is
 * migrated with [migratedToKeyring].
 */
fun StoredAccount.restorableFor(stagingEnabled: Boolean): StoredAccount? =
    if (stagingEnabled && KeyringOriginPolicy.isProductionOriginBlockedInStaging(origin, stagingEnabled)) {
        null
    } else {
        migratedToKeyring(stagingEnabled)
    }

fun StoredAccount.toHostedSession() = HostedSession(
    origin = origin,
    pin = pin,
    token = sessionToken,
    profile = KeyringProfile(userId, username, displayName, role, orgId, keyringState.ifBlank { null }),
    deviceName = deviceName,
    paired = authMode == AuthMode.PAIRED_DEVICE,
    unverifiedBuild = keyringUnverifiedBuild,
    account = if (keyringIssuer.isBlank()) null else KeyringAccount(keyringIssuer, keyringOrgId, keyringSubject, keyringClientId),
    keyringState = keyringState,
    reauthRequired = reauthRequired,
    pendingRevocationEndpoint = pendingRevocationEndpoint,
    sessionId = sessionId,
    storageNamespace = storageNamespace,
    sessionState = sessionState,
    pauseReason = pauseReason,
    verified = keyringVerified,
)

fun HostedSession.toStoredAccount() = StoredAccount(
    origin = origin,
    pin = pin,
    authMode = if (paired) AuthMode.PAIRED_DEVICE else AuthMode.SESSION,
    userId = profile.id,
    username = profile.username,
    displayName = profile.displayName,
    role = profile.role,
    orgId = profile.orgId,
    sessionToken = token,
    deviceName = deviceName,
    hostedKeyring = true,
    keyringUnverifiedBuild = unverifiedBuild,
    keyringIssuer = account?.issuer.orEmpty(),
    keyringOrgId = account?.orgId.orEmpty(),
    keyringSubject = account?.subject.orEmpty(),
    keyringClientId = account?.clientId.orEmpty(),
    keyringState = keyringState,
    reauthRequired = reauthRequired || sessionState != org.kysecurity.messages.core.keyring.SavedSessionState.ACTIVE,
    pendingRevocationEndpoint = pendingRevocationEndpoint,
    sessionId = sessionId,
    storageNamespace = storageNamespace,
    sessionState = sessionState,
    pauseReason = pauseReason,
    keyringVerified = verified,
)

/** A [CryptoStorage] whose every access goes through [fence], so nothing lands after a wipe. */
class FencedCryptoStorage(private val inner: CryptoStorage, private val fence: WriteFence) : CryptoStorage {
    override fun pickleKey(): ByteArray = fence.write { inner.pickleKey() }
    override fun load(): CryptoSnapshot = fence.write { inner.load() }
    override fun save(snapshot: CryptoSnapshot) = fence.write { inner.save(snapshot) }
    override fun saveBeside(snapshot: CryptoSnapshot, change: (CryptoSnapshot) -> Unit) =
        fence.write { inner.saveBeside(snapshot, change) }
    override fun isCurrent(snapshot: CryptoSnapshot): Boolean = fence.write { inner.isCurrent(snapshot) }
    override fun seenOwner(slot: String): String? = fence.write { inner.seenOwner(slot) }
    override fun shownVersion(key: String): MessageVersion? = fence.write { inner.shownVersion(key) }
    override fun recordShown(slot: String, messageId: String, key: String?, version: MessageVersion?) =
        fence.write { inner.recordShown(slot, messageId, key, version) }
    override fun clear() = fence.write { inner.clear() }
}

object ChatKeyringCrypto {
    /**
     * Derives Chat's `master` and `backup` wrap secrets from [subkey] and verifies, restores or
     * provisions the identity, zeroing both secrets. Spec D2: a verified local identity is still
     * checked against the server's keyring envelope, and a legacy one is never overwritten.
     * [usedBefore] asks the person before a first identity is made; after a yes, nothing is. A device that
     * was taken off the user's list stays off and unverified, unless this sign-in verifies it [again].
     */
    fun unlockOrProvision(
        crypto: CryptoEngine,
        scope: KeyringSubkeyScope,
        subkey: ByteArray,
        again: Boolean = false,
        usedBefore: () -> Boolean,
    ): Int {
        val secrets = KeyringProtocol.deriveChatWrapSecrets(
            subkey = subkey,
            orgId = scope.orgId,
            userId = scope.userId,
            keyVersion = scope.keyVersion,
        )
        try {
            val status = crypto.identityStatus()
            if (status.putBack) throw KeyServerStepUpException("The server needs this phone's encryption keys back. Confirm it's you to go on.")
            return when (status.state) {
                IdentityState.VERIFIED -> {
                    crypto.verifyKeyringEnvelope(masterSecret = secrets.master, backupSecret = secrets.backup)
                    0
                }
                IdentityState.NO_IDENTITY -> {
                    if (usedBefore()) throw IdentityNotFoundException()
                    // Cross-signing needs this device registered with the key server first.
                    crypto.publishKeys()
                    crypto.setupIdentityWithKeyring(masterSecret = secrets.master, backupSecret = secrets.backup, reset = false)
                    0
                }
                IdentityState.IDENTITY_MISSING -> throw IdentityMissingException()
                IdentityState.UNVERIFIED, IdentityState.IDENTITY_MOVED -> {
                    if (status.holdsIdentity) crypto.verifyKeyringEnvelope(masterSecret = secrets.master, backupSecret = secrets.backup)
                    try {
                        crypto.publishKeys()
                        crypto.restoreWithKeyring(masterSecret = secrets.master, backupSecret = secrets.backup, again = again).restoredSessions
                    } catch (_: NotVerifiedException) {
                        // Taken off the list: what it has stays readable, and Settings offers to verify it again.
                        0
                    } catch (e: IdentityMismatchException) {
                        // The device list or pin set the server shows is not usable. What this device holds stays
                        // readable; it shows as not verified, and every send makes the same check and refuses.
                        if (!status.holdsIdentity) throw e
                        0
                    }
                }
            }
        } finally {
            secrets.wipe()
        }
    }

    /** Runs [ChatKeyringCrypto.unlockOrProvision] on an engine opened by [open], always closing it. */
    fun verify(
        fence: WriteFence,
        open: () -> CryptoEngine,
        scope: KeyringSubkeyScope,
        subkey: ByteArray,
        again: Boolean = false,
        usedBefore: () -> Boolean,
    ): VerifyOutcome {
        val crypto = try {
            open()
        } catch (e: Exception) {
            return VerifyOutcome.Failed(e.message)
        }
        fence.onClose { crypto.close() }
        return try {
            VerifyOutcome.Verified(unlockOrProvision(crypto, scope, subkey, again, usedBefore))
        } catch (_: LegacyKeyIdentityException) {
            VerifyOutcome.LegacyKey
        } catch (_: KeyServerStepUpException) {
            VerifyOutcome.StepUp
        } catch (e: Exception) {
            VerifyOutcome.Failed(e.message)
        } finally {
            crypto.close()
        }
    }
}

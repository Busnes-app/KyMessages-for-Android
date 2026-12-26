package org.kysecurity.messages.ring

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.atomic.AtomicLong
import org.kysecurity.messages.BuildConfig
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.ring.NativePushRegistrationCache
import org.kysecurity.messages.core.ring.RingApiClient
import org.kysecurity.messages.core.ring.RingProtocol
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount
import org.unifiedpush.android.connector.UnifiedPush

/**
 * Coordinates `PUT`/`DELETE /api/v1/push/native` registration and local registration cache
 * (`2026-12-11-android-call-ringing-design.md` §4.1–§4.2, §5.1).
 *
 * Security invariants:
 * - Never registers a guest, demo, DENIED, or UNKNOWN session.
 * - Stores ONLY `{session_token_hash, transport, token_hash, registered_at}` in `kymessages_ui_prefs`
 *   (never the raw bearer session token or raw push token).
 * - Refreshes whenever session/transport/token changes OR `registered_at` is >24 h old
 *   (reconciling server-side 10-target eviction).
 * - Unregisters and wipes local cache on sign-out and Tier 1/2 wipes.
 */
class NativePushRegistrar(
    private val context: Context,
    private val ringApi: RingApiClient,
    private val channelPush: ChannelPushTransport = ChannelPush,
    private val nowMs: () -> Long = System::currentTimeMillis,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
) {
    private val prefs: SharedPreferences =
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val opMutex = Mutex()
    private val generation = AtomicLong(0L)

    @Volatile
    private var lastAccountForTokenRefresh: StoredAccount? = null

    @Volatile
    private var pendingUpEndpoint: Triple<String, String, String>? = null

    @Volatile
    private var lastUnregister: Job? = null

    fun loadCache(): NativePushRegistrationCache? {
        val sessHash = prefs.getString(KEY_SESSION_HASH, null) ?: return null
        val transport = prefs.getString(KEY_TRANSPORT, null) ?: return null
        val tokenHash = prefs.getString(KEY_TOKEN_HASH, null) ?: return null
        val regAt = prefs.getLong(KEY_REGISTERED_AT, 0L)
        if (regAt <= 0L) return null
        return NativePushRegistrationCache(sessHash, transport, tokenHash, regAt)
    }

    fun clearLocalRegistrationCache() {
        prefs.edit()
            .remove(KEY_SESSION_HASH)
            .remove(KEY_TRANSPORT)
            .remove(KEY_TOKEN_HASH)
            .remove(KEY_REGISTERED_AT)
            .apply()
    }

    /**
     * Ensures native push is registered for an eligible session:
     * - ordinary session ONLY after `keyringClassified == true` (`ServerMode.ORDINARY`);
     * - hosted keyring session ONLY once Ready.
     */
    fun ensureRegistered(account: StoredAccount, isHostedReady: Boolean) {
        if (account.authMode == AuthMode.DEMO || account.sessionToken.isBlank()) return
        if (account.hostedKeyring && !isHostedReady) return
        if (!account.hostedKeyring && !account.keyringClassified) return
        val opGen = generation.incrementAndGet()
        lastAccountForTokenRefresh = account

        scope.launch {
            opMutex.withLock {
                if (generation.get() != opGen || lastAccountForTokenRefresh !== account) return@withLock
                val sessHash = RingProtocol.sha256Hex(account.sessionToken)
                val useFcm = channelPush.hasFirebase &&
                    KeyringOriginPolicy.isPinnedHostedOrigin(account.origin, BuildConfig.IS_STAGING) &&
                    UnifiedPush.getAckDistributor(context) == null

                if (useFcm) {
                    val fcmToken = channelPush.fetchFcmToken(context) ?: return@withLock
                    if (generation.get() != opGen) return@withLock
                    registerIfNeeded(
                        account = account,
                        sessionTokenHash = sessHash,
                        transport = RingProtocol.TRANSPORT_FCM,
                        token = fcmToken,
                        p256dh = null,
                        auth = null,
                    )
                } else {
                    val up = pendingUpEndpoint
                    if (up != null) {
                        registerIfNeeded(
                            account = account,
                            sessionTokenHash = sessHash,
                            transport = RingProtocol.TRANSPORT_UNIFIEDPUSH,
                            token = up.first,
                            p256dh = up.second,
                            auth = up.third,
                        )
                    } else {
                        requestUnifiedPushEndpointIfNeeded(sessHash)
                    }
                }
            }
        }
    }

    /**
     * Selects an installed UnifiedPush distributor (if none is acknowledged yet) and triggers
     * `UnifiedPush.register(context)` whenever no fresh local registration cache exists for
     * [sessionTokenHash]. The distributor delivers the endpoint and WebPush keys via
     * [KyMessagesUnifiedPushService.onNewEndpoint], so raw push endpoints are never stored in prefs
     * yet cold-start and 24 h refreshes still work across process restarts.
     */
    private fun requestUnifiedPushEndpointIfNeeded(sessionTokenHash: String) {
        val cached = loadCache()
        val now = nowMs()
        val needsRefresh = cached == null ||
            cached.sessionTokenHash != sessionTokenHash ||
            cached.transport != RingProtocol.TRANSPORT_UNIFIEDPUSH ||
            (now - cached.registeredAtMs) >= RingProtocol.REGISTRATION_REFRESH_MS
        if (!needsRefresh) return

        val ack = runCatching { UnifiedPush.getAckDistributor(context) }.getOrNull()
        val distributor = ack ?: runCatching { UnifiedPush.getDistributors(context).firstOrNull() }.getOrNull()
            ?: return
        if (ack == null) {
            runCatching { UnifiedPush.saveDistributor(context, distributor) }
        }
        runCatching { UnifiedPush.register(context) }
    }

    /** Saves the chosen UnifiedPush distributor and requests an endpoint immediately. */
    fun registerUnifiedPushDistributor(distributor: String) {
        scope.launch {
            opMutex.withLock {
                runCatching {
                    UnifiedPush.saveDistributor(context, distributor)
                    UnifiedPush.register(context)
                }
            }
        }
    }

    fun onNewFcmToken(token: String) {
        val opGen = generation.get()
        val account = lastAccountForTokenRefresh ?: return
        if (account.authMode == AuthMode.DEMO || account.sessionToken.isBlank()) return
        if (!channelPush.hasFirebase) return
        if (!KeyringOriginPolicy.isPinnedHostedOrigin(account.origin, BuildConfig.IS_STAGING)) return
        scope.launch {
            opMutex.withLock {
                if (generation.get() != opGen || lastAccountForTokenRefresh !== account) return@withLock
                registerIfNeeded(
                    account = account,
                    sessionTokenHash = RingProtocol.sha256Hex(account.sessionToken),
                    transport = RingProtocol.TRANSPORT_FCM,
                    token = token,
                    p256dh = null,
                    auth = null,
                    force = true,
                )
            }
        }
    }

    fun onNewUnifiedPushEndpoint(endpointUrl: String, p256dh: String, auth: String) {
        val opGen = generation.get()
        scope.launch {
            opMutex.withLock {
                if (generation.get() != opGen) return@withLock
                pendingUpEndpoint = Triple(endpointUrl, p256dh, auth)
                val account = lastAccountForTokenRefresh ?: return@withLock
                if (account.authMode == AuthMode.DEMO || account.sessionToken.isBlank()) return@withLock
                registerIfNeeded(
                    account = account,
                    sessionTokenHash = RingProtocol.sha256Hex(account.sessionToken),
                    transport = RingProtocol.TRANSPORT_UNIFIEDPUSH,
                    token = endpointUrl,
                    p256dh = p256dh,
                    auth = auth,
                    force = true,
                )
            }
        }
    }

    /** Sign-out and Tier 1/2 teardown (§4.2, §5.1): deletes server target, unregisters provider, clears cache. */
    fun unregisterAndClear(account: StoredAccount?, unregisterProvider: Boolean) {
        generation.incrementAndGet()
        lastAccountForTokenRefresh = null
        if (unregisterProvider) {
            pendingUpEndpoint = null
        }
        clearLocalRegistrationCache()
        lastUnregister = scope.launch {
            opMutex.withLock {
                if (account != null && account.authMode != AuthMode.DEMO && account.sessionToken.isNotBlank()) {
                    runCatching { ringApi.deleteNativePush(account.origin, account.sessionToken, account.pin) }
                }
                if (unregisterProvider) {
                    if (channelPush.hasFirebase) {
                        channelPush.deleteFcmToken(context)
                    }
                    runCatching { UnifiedPush.unregister(context) }
                }
            }
        }
    }

    /** Suspends until the last [unregisterAndClear] is done. */
    suspend fun awaitUnregistered() {
        lastUnregister?.join()
    }

    private fun registerIfNeeded(
        account: StoredAccount,
        sessionTokenHash: String,
        transport: String,
        token: String,
        p256dh: String?,
        auth: String?,
        force: Boolean = false,
    ) {
        val now = nowMs()
        val tokenHash = RingProtocol.sha256Hex(token)
        val cached = loadCache()
        if (!force && cached != null && !cached.needsRegistration(sessionTokenHash, transport, tokenHash, now)) {
            return
        }
        val ok = ringApi.registerNativePush(
            origin = account.origin,
            sessionToken = account.sessionToken,
            transport = transport,
            token = token,
            p256dh = p256dh,
            auth = auth,
            pin = account.pin,
        )
        if (ok) {
            prefs.edit()
                .putString(KEY_SESSION_HASH, sessionTokenHash)
                .putString(KEY_TRANSPORT, transport)
                .putString(KEY_TOKEN_HASH, tokenHash)
                .putLong(KEY_REGISTERED_AT, now)
                .apply()
        }
    }

    companion object {
        private const val PREFS_NAME = "kymessages_ui_prefs"
        private const val KEY_SESSION_HASH = "push_reg_session_hash"
        private const val KEY_TRANSPORT = "push_reg_transport"
        private const val KEY_TOKEN_HASH = "push_reg_token_hash"
        private const val KEY_REGISTERED_AT = "push_reg_at_ms"
    }
}

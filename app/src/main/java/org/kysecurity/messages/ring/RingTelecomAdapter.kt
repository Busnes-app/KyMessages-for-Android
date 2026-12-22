package org.kysecurity.messages.ring

import android.content.Context
import android.net.Uri
import android.telecom.DisconnectCause
import androidx.core.telecom.CallAttributesCompat
import androidx.core.telecom.CallEndpointCompat
import androidx.core.telecom.CallsManager
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.kysecurity.messages.R
import org.kysecurity.messages.core.ring.ActiveRingRecord
import java.util.concurrent.ConcurrentHashMap

internal interface TelecomCallHandle : CoroutineScope {
    val currentCallEndpoint: Flow<CallEndpointCompat>
    val availableEndpoints: Flow<List<CallEndpointCompat>>
    suspend fun setActive()
    suspend fun disconnect(causeCode: Int)
    suspend fun requestEndpointChange(endpoint: CallEndpointCompat)
}

internal interface TelecomCallRegistrar {
    fun registerApp()
    suspend fun addCall(
        displayName: String,
        isVideo: Boolean,
        onAnswer: suspend (callType: Int) -> Unit,
        onDisconnect: suspend () -> Unit,
        onSetActive: suspend () -> Unit,
        onSetInactive: suspend () -> Unit,
        block: TelecomCallHandle.() -> Unit,
    )
}

private class AndroidTelecomCallRegistrar(appContext: Context) : TelecomCallRegistrar {
    private val callsManager = CallsManager(appContext)

    override fun registerApp() {
        callsManager.registerAppWithTelecom(
            CallsManager.CAPABILITY_BASELINE or
                CallsManager.CAPABILITY_SUPPORTS_VIDEO_CALLING,
        )
    }

    override suspend fun addCall(
        displayName: String,
        isVideo: Boolean,
        onAnswer: suspend (callType: Int) -> Unit,
        onDisconnect: suspend () -> Unit,
        onSetActive: suspend () -> Unit,
        onSetInactive: suspend () -> Unit,
        block: TelecomCallHandle.() -> Unit,
    ) {
        val callType = if (isVideo) {
            CallAttributesCompat.CALL_TYPE_VIDEO_CALL
        } else {
            CallAttributesCompat.CALL_TYPE_AUDIO_CALL
        }
        val attrs = CallAttributesCompat(
            displayName = displayName,
            address = Uri.parse("sip:krotri-call@invalid"),
            direction = CallAttributesCompat.DIRECTION_INCOMING,
            callType = callType,
        )
        callsManager.addCall(
            callAttributes = attrs,
            onAnswer = onAnswer,
            onDisconnect = { onDisconnect() },
            onSetActive = onSetActive,
            onSetInactive = onSetInactive,
        ) {
            val controlScope = this
            val handle = object : TelecomCallHandle, CoroutineScope by controlScope {
                override val currentCallEndpoint: Flow<CallEndpointCompat>
                    get() = controlScope.currentCallEndpoint
                override val availableEndpoints: Flow<List<CallEndpointCompat>>
                    get() = controlScope.availableEndpoints

                override suspend fun setActive() {
                    controlScope.setActive()
                }

                override suspend fun disconnect(causeCode: Int) {
                    controlScope.disconnect(DisconnectCause(causeCode))
                }

                override suspend fun requestEndpointChange(endpoint: CallEndpointCompat) {
                    controlScope.requestEndpointChange(endpoint)
                }
            }
            handle.block()
        }
    }
}

/**
 * Core-Telecom `CallsManager` adapter (`2026-12-11-android-call-ringing-design.md` §5.5).
 * Registers incoming VoIP rings with Android Telecom for system/Bluetooth audio routing,
 * watch/car surfaces, and cellular-call coexistence.
 */
class RingTelecomAdapter internal constructor(
    private val displayTitleProvider: () -> String,
    private val registrar: TelecomCallRegistrar,
    private val onTelecomAnswer: (ringId: String) -> Unit,
    private val onTelecomDecline: (ringId: String) -> Unit,
    private val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
) {
    constructor(
        context: Context,
        onTelecomAnswer: (ringId: String) -> Unit,
        onTelecomDecline: (ringId: String) -> Unit,
    ) : this(
        displayTitleProvider = {
            context.applicationContext.getString(R.string.incoming_call_generic_title)
        },
        registrar = AndroidTelecomCallRegistrar(context.applicationContext),
        onTelecomAnswer = onTelecomAnswer,
        onTelecomDecline = onTelecomDecline,
    )

    private val activeCalls = ConcurrentHashMap<String, ActiveTelecomCall>()

    private val _currentEndpoint = MutableStateFlow<CallEndpointCompat?>(null)
    val currentEndpoint: StateFlow<CallEndpointCompat?> = _currentEndpoint.asStateFlow()

    private val _availableEndpoints = MutableStateFlow<List<CallEndpointCompat>>(emptyList())
    val availableEndpoints: StateFlow<List<CallEndpointCompat>> = _availableEndpoints.asStateFlow()

    private class ActiveTelecomCall(
        val ready: CompletableDeferred<Boolean> = CompletableDeferred(),
        val endSignal: CompletableDeferred<Int> = CompletableDeferred(),
        @Volatile var handle: TelecomCallHandle? = null,
        @Volatile var setActiveRequested: Boolean = false,
    )

    @Volatile
    private var registered = false

    private fun ensureRegistered() {
        if (registered) return
        synchronized(this) {
            if (registered) return
            registrar.registerApp()
            registered = true
        }
    }

    /** Registers an incoming VoIP ring with Core-Telecom. Returns `true` if `addCall` succeeded. */
    suspend fun addIncomingCall(record: ActiveRingRecord): Boolean {
        val entry = ActiveTelecomCall()
        if (activeCalls.putIfAbsent(record.ringId, entry) != null) return true
        return try {
            ensureRegistered()
            // Always pass a generic display name to Telecom so system call UI, lockscreen,
            // and connected watches/headsets never expose caller identity before unlock.
            val displayName = displayTitleProvider()
            val job = scope.launch {
                try {
                    registrar.addCall(
                        displayName = displayName,
                        isVideo = record.video,
                        onAnswer = { onTelecomAnswer(record.ringId) },
                        onDisconnect = { onTelecomDecline(record.ringId) },
                        onSetActive = { },
                        onSetInactive = { },
                    ) {
                        // If teardown happened while addCall was registering, disconnect the newly
                        // created Telecom control scope immediately and leave no active entry.
                        if (entry.endSignal.isCompleted || activeCalls[record.ringId] !== entry) {
                            activeCalls.remove(record.ringId, entry)
                            if (!entry.ready.isCompleted) entry.ready.complete(false)
                            launch {
                                val causeCode = if (entry.endSignal.isCompleted) {
                                    entry.endSignal.await()
                                } else {
                                    DisconnectCause.LOCAL
                                }
                                runCatching { disconnect(causeCode) }
                            }
                            return@addCall
                        }
                        entry.handle = this
                        if (entry.setActiveRequested) {
                            launch { runCatching { setActive() } }
                        }
                        if (!entry.ready.isCompleted) entry.ready.complete(true)
                        val epJob = launch {
                            currentCallEndpoint.collect { _currentEndpoint.value = it }
                        }
                        val availJob = launch {
                            availableEndpoints.collect { _availableEndpoints.value = it }
                        }
                        launch {
                            try {
                                val causeCode = entry.endSignal.await()
                                runCatching { disconnect(causeCode) }
                            } finally {
                                epJob.cancel()
                                availJob.cancel()
                                activeCalls.remove(record.ringId, entry)
                            }
                        }
                    }
                } catch (_: Exception) {
                    activeCalls.remove(record.ringId, entry)
                    if (!entry.ready.isCompleted) entry.ready.complete(false)
                }
            }
            val ok = entry.ready.await()
            if (!ok && !entry.endSignal.isCompleted) {
                activeCalls.remove(record.ringId, entry)
                job.cancel()
            }
            ok
        } catch (_: Exception) {
            activeCalls.remove(record.ringId, entry)
            false
        }
    }

    /** Marks an answered Telecom call active so Bluetooth/car hang-up controls stay attached. */
    fun setActive(ringId: String) {
        val entry = activeCalls[ringId] ?: return
        entry.setActiveRequested = true
        val handle = entry.handle ?: return
        scope.launch {
            runCatching { handle.setActive() }
        }
    }

    fun disconnect(ringId: String, causeCode: Int = DisconnectCause.LOCAL) {
        val entry = activeCalls.remove(ringId) ?: return
        entry.endSignal.complete(causeCode)
        entry.ready.complete(false)
    }

    fun hasActiveTelecomCalls(): Boolean = activeCalls.isNotEmpty()

    /** Routes speaker/Bluetooth audio changes through Telecom `requestEndpointChange` (§5.5). */
    fun requestSpeakerToggle(ringId: String, speakerOn: Boolean) {
        val handle = activeCalls[ringId]?.handle ?: return
        val desiredType = if (speakerOn) {
            CallEndpointCompat.TYPE_SPEAKER
        } else {
            CallEndpointCompat.TYPE_EARPIECE
        }
        val target = _availableEndpoints.value.firstOrNull { it.type == desiredType } ?: return
        scope.launch {
            runCatching { handle.requestEndpointChange(target) }
        }
    }
}

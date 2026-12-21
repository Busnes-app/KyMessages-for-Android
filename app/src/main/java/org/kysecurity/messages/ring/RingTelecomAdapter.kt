package org.kysecurity.messages.ring

import android.content.Context
import android.net.Uri
import android.telecom.DisconnectCause
import androidx.core.telecom.CallAttributesCompat
import androidx.core.telecom.CallControlScope
import androidx.core.telecom.CallEndpointCompat
import androidx.core.telecom.CallsManager
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.kysecurity.messages.R
import org.kysecurity.messages.core.ring.ActiveRingRecord
import java.util.concurrent.ConcurrentHashMap

/**
 * Core-Telecom `CallsManager` adapter (`2026-12-11-android-call-ringing-design.md` §5.5).
 * Registers incoming VoIP rings with Android Telecom for system/Bluetooth audio routing,
 * watch/car surfaces, and cellular-call coexistence.
 */
class RingTelecomAdapter(
    context: Context,
    private val onTelecomAnswer: (ringId: String) -> Unit,
    private val onTelecomDecline: (ringId: String) -> Unit,
) {
    private val appContext = context.applicationContext
    private val callsManager = CallsManager(appContext)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val activeScopes = ConcurrentHashMap<String, ActiveTelecomCall>()

    private val _currentEndpoint = MutableStateFlow<CallEndpointCompat?>(null)
    val currentEndpoint: StateFlow<CallEndpointCompat?> = _currentEndpoint.asStateFlow()

    private val _availableEndpoints = MutableStateFlow<List<CallEndpointCompat>>(emptyList())
    val availableEndpoints: StateFlow<List<CallEndpointCompat>> = _availableEndpoints.asStateFlow()

    private data class ActiveTelecomCall(
        val controlScope: CallControlScope,
        val job: Job,
        val endSignal: CompletableDeferred<Int>,
    )

    @Volatile
    private var registered = false

    private fun ensureRegistered() {
        if (registered) return
        synchronized(this) {
            if (registered) return
            callsManager.registerAppWithTelecom(
                CallsManager.CAPABILITY_BASELINE or
                    CallsManager.CAPABILITY_SUPPORTS_VIDEO_CALLING,
            )
            registered = true
        }
    }

    /** Registers an incoming VoIP ring with Core-Telecom. Returns `true` if `addCall` succeeded. */
    suspend fun addIncomingCall(record: ActiveRingRecord): Boolean {
        if (activeScopes.containsKey(record.ringId)) return true
        return try {
            ensureRegistered()
            val callType = if (record.video) {
                CallAttributesCompat.CALL_TYPE_VIDEO_CALL
            } else {
                CallAttributesCompat.CALL_TYPE_AUDIO_CALL
            }
            val attrs = CallAttributesCompat(
                // Always pass a generic display name to Telecom so system call UI, lockscreen,
                // and connected watches/headsets never expose caller identity before unlock.
                displayName = appContext.getString(R.string.incoming_call_generic_title),
                address = Uri.parse("sip:krotri-call@invalid"),
                direction = CallAttributesCompat.DIRECTION_INCOMING,
                callType = callType,
            )
            val ready = CompletableDeferred<Boolean>()
            val endSignal = CompletableDeferred<Int>()
            val job = scope.launch {
                try {
                    callsManager.addCall(
                        callAttributes = attrs,
                        onAnswer = { onTelecomAnswer(record.ringId) },
                        onDisconnect = { onTelecomDecline(record.ringId) },
                        onSetActive = { },
                        onSetInactive = { },
                    ) {
                        val entry = ActiveTelecomCall(this, coroutineContext[Job]!!, endSignal)
                        activeScopes[record.ringId] = entry
                        ready.complete(true)
                        launch {
                            currentCallEndpoint.collect { _currentEndpoint.value = it }
                        }
                        launch {
                            availableEndpoints.collect { _availableEndpoints.value = it }
                        }
                        launch {
                            val causeCode = endSignal.await()
                            runCatching { disconnect(DisconnectCause(causeCode)) }
                            activeScopes.remove(record.ringId)
                        }
                    }
                } catch (_: Exception) {
                    activeScopes.remove(record.ringId)
                    if (!ready.isCompleted) ready.complete(false)
                }
            }
            val ok = ready.await()
            if (!ok) job.cancel()
            ok
        } catch (_: Exception) {
            false
        }
    }

    fun disconnect(ringId: String, causeCode: Int = DisconnectCause.LOCAL) {
        val entry = activeScopes.remove(ringId) ?: return
        entry.endSignal.complete(causeCode)
    }

    fun hasActiveTelecomCalls(): Boolean = activeScopes.isNotEmpty()

    /** Routes speaker/Bluetooth audio changes through Telecom `requestEndpointChange` (§5.5). */
    fun requestSpeakerToggle(ringId: String, speakerOn: Boolean) {
        val entry = activeScopes[ringId] ?: return
        val desiredType = if (speakerOn) {
            CallEndpointCompat.TYPE_SPEAKER
        } else {
            CallEndpointCompat.TYPE_EARPIECE
        }
        val target = _availableEndpoints.value.firstOrNull { it.type == desiredType } ?: return
        scope.launch {
            runCatching { entry.controlScope.requestEndpointChange(target) }
        }
    }
}

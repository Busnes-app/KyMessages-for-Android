package org.kysecurity.messages.ring

import android.telecom.DisconnectCause
import androidx.core.telecom.CallEndpointCompat
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.core.keyring.lifecycle.SessionIdentity
import org.kysecurity.messages.core.ring.ActiveRingRecord
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger

class RingTelecomAdapterTest {

    private fun sampleRecord(ringId: String = "ring-1") = ActiveRingRecord(
        ringId = ringId,
        roomId = "room-1",
        callerUserId = "u1",
        callerName = "Alice",
        video = false,
        expiresAtMs = 100_000L,
        guests = false,
        notificationId = 1001,
        requestCodeBase = 20000,
        identity = SessionIdentity("https://chat.krotri.app", "tok-1"),
        epoch = 1L,
    )

    @Test
    fun disconnectDuringPendingRegistrationClosesCallWhenScopeArrivesAndLeavesNoActiveEntry() = runBlocking {
        val addCallEntered = CompletableDeferred<Unit>()
        val allowScopeCreation = CompletableDeferred<Unit>()
        val scopeDisconnected = CompletableDeferred<Int>()
        val setActiveCalls = AtomicInteger(0)
        val seenDisplayNames = CopyOnWriteArrayList<String>()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

        val registrar = object : TelecomCallRegistrar {
            override fun registerApp() = Unit

            override suspend fun addCall(
                displayName: String,
                isVideo: Boolean,
                onAnswer: suspend (callType: Int) -> Unit,
                onDisconnect: suspend () -> Unit,
                onSetActive: suspend () -> Unit,
                onSetInactive: suspend () -> Unit,
                block: TelecomCallHandle.() -> Unit,
            ) {
                seenDisplayNames += displayName
                addCallEntered.complete(Unit)
                allowScopeCreation.await()
                val handle = object : TelecomCallHandle, CoroutineScope by scope {
                    override val currentCallEndpoint: Flow<CallEndpointCompat> = emptyFlow()
                    override val availableEndpoints: Flow<List<CallEndpointCompat>> = emptyFlow()
                    override suspend fun setActive() {
                        setActiveCalls.incrementAndGet()
                    }
                    override suspend fun disconnect(causeCode: Int) {
                        scopeDisconnected.complete(causeCode)
                    }
                    override suspend fun requestEndpointChange(endpoint: CallEndpointCompat) = Unit
                }
                handle.block()
            }
        }

        val adapter = RingTelecomAdapter(
            displayTitleProvider = { "Incoming call" },
            registrar = registrar,
            onTelecomAnswer = {},
            onTelecomDecline = {},
            scope = scope,
        )

        try {
            val addJob = launch(Dispatchers.Default) {
                val added = adapter.addIncomingCall(sampleRecord("ring-race-1"))
                assertFalse("torn-down registration must not report active", added)
            }
            withTimeout(5_000L) { addCallEntered.await() }

            // Ring ends while addCall is still registering.
            adapter.disconnect("ring-race-1", DisconnectCause.REJECTED)
            assertFalse("no active entry may remain after disconnect", adapter.hasActiveTelecomCalls())

            // Now Telecom finishes creating the control scope.
            allowScopeCreation.complete(Unit)
            val cause = withTimeout(5_000L) { scopeDisconnected.await() }
            withTimeout(5_000L) { addJob.join() }

            assertEquals(listOf("Incoming call"), seenDisplayNames.toList())
            assertEquals(DisconnectCause.REJECTED, cause)
            assertFalse("no active entry may remain after delayed scope closes", adapter.hasActiveTelecomCalls())
            assertEquals(0, setActiveCalls.get())
        } finally {
            allowScopeCreation.complete(Unit)
            scope.cancel()
        }
    }

    @Test
    fun answeredCallStaysRegisteredUntilMediaEndsAndForwardsHeadsetDisconnect() = runBlocking {
        val setActiveCalled = CompletableDeferred<Unit>()
        val scopeDisconnected = CompletableDeferred<Int>()
        val declinedRingIds = CopyOnWriteArrayList<String>()
        var triggerTelecomDisconnect: (suspend () -> Unit)? = null
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

        val registrar = object : TelecomCallRegistrar {
            override fun registerApp() = Unit

            override suspend fun addCall(
                displayName: String,
                isVideo: Boolean,
                onAnswer: suspend (callType: Int) -> Unit,
                onDisconnect: suspend () -> Unit,
                onSetActive: suspend () -> Unit,
                onSetInactive: suspend () -> Unit,
                block: TelecomCallHandle.() -> Unit,
            ) {
                triggerTelecomDisconnect = onDisconnect
                val handle = object : TelecomCallHandle, CoroutineScope by scope {
                    override val currentCallEndpoint: Flow<CallEndpointCompat> = emptyFlow()
                    override val availableEndpoints: Flow<List<CallEndpointCompat>> = emptyFlow()
                    override suspend fun setActive() {
                        setActiveCalled.complete(Unit)
                    }
                    override suspend fun disconnect(causeCode: Int) {
                        scopeDisconnected.complete(causeCode)
                    }
                    override suspend fun requestEndpointChange(endpoint: CallEndpointCompat) = Unit
                }
                handle.block()
            }
        }

        val adapter = RingTelecomAdapter(
            displayTitleProvider = { "Incoming call" },
            registrar = registrar,
            onTelecomAnswer = {},
            onTelecomDecline = { declinedRingIds += it },
            scope = scope,
        )

        try {
            assertTrue(adapter.addIncomingCall(sampleRecord("ring-live-1")))
            adapter.setActive("ring-live-1")
            withTimeout(5_000L) { setActiveCalled.await() }
            assertTrue("Telecom call must stay registered while media call is active", adapter.hasActiveTelecomCalls())

            // Headset hang-up invokes Telecom onDisconnect while the media session is live.
            triggerTelecomDisconnect!!.invoke()
            assertEquals(listOf("ring-live-1"), declinedRingIds.toList())

            // App ends media and disconnects Telecom.
            adapter.disconnect("ring-live-1", DisconnectCause.LOCAL)
            assertEquals(DisconnectCause.LOCAL, withTimeout(5_000L) { scopeDisconnected.await() })
            assertFalse(adapter.hasActiveTelecomCalls())
        } finally {
            scope.cancel()
        }
    }
}

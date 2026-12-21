package org.kysecurity.messages.calls

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CallForegroundServiceTest {

    private class FakeActions(
        private val fgsType: Int = 128,
        private val onLiveStart: () -> Unit = {},
        private val onFallbackStart: () -> Unit = {},
    ) : CallForegroundServiceLogic.ServiceActions {
        override var isForeground: Boolean = false
        val liveTypes = mutableListOf<Int>()
        var fallbackStarts = 0
        var stopFgRemoves = 0
        val stoppedStartIds = mutableListOf<Int>()

        override fun computeForegroundType(cameraActive: Boolean): Int = fgsType

        override fun startForegroundWithType(fgsType: Int) {
            liveTypes += fgsType
            onLiveStart()
        }

        override fun startForegroundFallback() {
            fallbackStarts++
            onFallbackStart()
        }

        override fun stopForegroundRemove() {
            stopFgRemoves++
        }

        override fun stopSelfForStart(startId: Int) {
            stoppedStartIds += startId
        }
    }

    @Test
    fun `stop while start is undelivered suppresses stopService and stale delivery cleans up`() {
        val controller = CallForegroundServiceController()
        val issued = mutableListOf<Long>()
        var stopServiceCalls = 0

        assertTrue(controller.requestStart(cameraActive = false) { gen, _ -> issued += gen; true })
        val gen1 = issued.single()
        assertTrue(controller.hasPendingStartDelivery())

        controller.requestStop { stopServiceCalls++ }
        assertEquals(0, stopServiceCalls)
        assertFalse(controller.hasActiveCall())
        assertTrue(controller.hasPendingStartDelivery())

        val actions = FakeActions()
        CallForegroundServiceLogic.handleStartCommand(
            controller = controller,
            generation = gen1,
            cameraActive = false,
            isStopAction = false,
            startId = 10,
            actions = actions,
        )

        assertTrue(actions.liveTypes.isEmpty())
        assertEquals(1, actions.fallbackStarts)
        assertEquals(1, actions.stopFgRemoves)
        assertEquals(listOf(10), actions.stoppedStartIds)
        assertFalse(actions.isForeground)
        assertFalse(controller.hasPendingStartDelivery())
    }

    @Test
    fun `stop after delivery completed calls stopService`() {
        val controller = CallForegroundServiceController()
        val issued = mutableListOf<Long>()
        var stopServiceCalls = 0

        assertTrue(controller.requestStart(cameraActive = true) { gen, _ -> issued += gen; true })
        val gen1 = issued.single()

        val actions = FakeActions(fgsType = 192)
        CallForegroundServiceLogic.handleStartCommand(
            controller = controller,
            generation = gen1,
            cameraActive = true,
            isStopAction = false,
            startId = 11,
            actions = actions,
        )

        assertEquals(listOf(192), actions.liveTypes)
        assertEquals(0, actions.fallbackStarts)
        assertTrue(actions.isForeground)
        assertFalse(controller.hasPendingStartDelivery())

        controller.requestStop { stopServiceCalls++ }
        assertEquals(1, stopServiceCalls)
        assertFalse(controller.hasActiveCall())
    }

    @Test
    fun `stop invoked inside startForegroundWithType suppresses stopService and post-check stops cleanly`() {
        val controller = CallForegroundServiceController()
        val issued = mutableListOf<Long>()
        var stopServiceCalls = 0

        assertTrue(controller.requestStart(cameraActive = false) { gen, _ -> issued += gen; true })
        val gen1 = issued.single()

        val actions = FakeActions(
            fgsType = 128,
            onLiveStart = { controller.requestStop { stopServiceCalls++ } },
        )
        CallForegroundServiceLogic.handleStartCommand(
            controller = controller,
            generation = gen1,
            cameraActive = false,
            isStopAction = false,
            startId = 21,
            actions = actions,
        )

        assertEquals(0, stopServiceCalls)
        assertEquals(listOf(128), actions.liveTypes)
        assertEquals(1, actions.stopFgRemoves)
        assertEquals(listOf(21), actions.stoppedStartIds)
        assertFalse(actions.isForeground)
        assertFalse(controller.hasPendingStartDelivery())
        assertFalse(controller.hasActiveCall())
    }

    @Test
    fun `stop invoked inside startForegroundFallback suppresses stopService and stops cleanly`() {
        val controller = CallForegroundServiceController()
        val issued = mutableListOf<Long>()
        var stopServiceCalls = 0

        assertTrue(controller.requestStart(cameraActive = false) { gen, _ -> issued += gen; true })
        val gen1 = issued.single()

        val actions = FakeActions(
            fgsType = 0,
            onFallbackStart = { controller.requestStop { stopServiceCalls++ } },
        )
        CallForegroundServiceLogic.handleStartCommand(
            controller = controller,
            generation = gen1,
            cameraActive = false,
            isStopAction = false,
            startId = 22,
            actions = actions,
        )

        assertEquals(0, stopServiceCalls)
        assertEquals(1, actions.fallbackStarts)
        assertEquals(1, actions.stopFgRemoves)
        assertEquals(listOf(22), actions.stoppedStartIds)
        assertFalse(actions.isForeground)
        assertFalse(controller.hasPendingStartDelivery())
        assertFalse(controller.hasActiveCall())
    }

    @Test
    fun `zero foreground type satisfies FGS contract via fallback before stopping`() {
        val controller = CallForegroundServiceController()
        val issued = mutableListOf<Long>()

        assertTrue(controller.requestStart(cameraActive = false) { gen, _ -> issued += gen; true })
        val gen1 = issued.single()

        val actions = FakeActions(fgsType = 0)
        CallForegroundServiceLogic.handleStartCommand(
            controller = controller,
            generation = gen1,
            cameraActive = false,
            isStopAction = false,
            startId = 30,
            actions = actions,
        )

        assertTrue(actions.liveTypes.isEmpty())
        assertEquals(1, actions.fallbackStarts)
        assertEquals(1, actions.stopFgRemoves)
        assertEquals(listOf(30), actions.stoppedStartIds)
        assertFalse(actions.isForeground)
        assertFalse(controller.hasActiveCall())
        assertFalse(controller.hasPendingStartDelivery())
    }

    @Test
    fun `SecurityException from startForegroundWithType falls back before stopping`() {
        val controller = CallForegroundServiceController()
        val issued = mutableListOf<Long>()

        assertTrue(controller.requestStart(cameraActive = true) { gen, _ -> issued += gen; true })
        val gen1 = issued.single()

        val actions = FakeActions(
            fgsType = 192,
            onLiveStart = { throw SecurityException("mic permission revoked") },
        )
        CallForegroundServiceLogic.handleStartCommand(
            controller = controller,
            generation = gen1,
            cameraActive = true,
            isStopAction = false,
            startId = 31,
            actions = actions,
        )

        assertEquals(listOf(192), actions.liveTypes)
        assertEquals(1, actions.fallbackStarts)
        assertEquals(1, actions.stopFgRemoves)
        assertEquals(listOf(31), actions.stoppedStartIds)
        assertFalse(actions.isForeground)
        assertFalse(controller.hasActiveCall())
        assertFalse(controller.hasPendingStartDelivery())
    }

    @Test
    fun `synchronous start failure does not count as pending delivery`() {
        val controller = CallForegroundServiceController()
        var stopServiceCalls = 0

        assertFalse(controller.requestStart(cameraActive = false) { _, _ -> false })
        assertFalse(controller.hasPendingStartDelivery())
        assertFalse(controller.hasActiveCall())

        controller.requestStop { stopServiceCalls++ }
        assertEquals(1, stopServiceCalls)
    }

    @Test
    fun `process restart null intent and ACTION_STOP satisfy FGS contract and stop cleanly`() {
        val controller = CallForegroundServiceController()

        val restartActions = FakeActions()
        CallForegroundServiceLogic.handleStartCommand(
            controller = controller,
            generation = 0L,
            cameraActive = false,
            isStopAction = false,
            startId = 40,
            actions = restartActions,
        )
        assertEquals(1, restartActions.fallbackStarts)
        assertEquals(1, restartActions.stopFgRemoves)
        assertEquals(listOf(40), restartActions.stoppedStartIds)

        val stopActions = FakeActions()
        CallForegroundServiceLogic.handleStartCommand(
            controller = controller,
            generation = 0L,
            cameraActive = false,
            isStopAction = true,
            startId = 41,
            actions = stopActions,
        )
        assertEquals(1, stopActions.fallbackStarts)
        assertEquals(1, stopActions.stopFgRemoves)
        assertEquals(listOf(41), stopActions.stoppedStartIds)
    }

    @Test
    fun `stale delivery with newer call active keeps service alive for newer delivery`() {
        val controller = CallForegroundServiceController()
        val issued = mutableListOf<Long>()

        assertTrue(controller.requestStart(cameraActive = false) { gen, _ -> issued += gen; true })
        controller.requestStop { error("stopService must be suppressed while gen1 pending") }
        assertTrue(controller.requestStart(cameraActive = true) { gen, _ -> issued += gen; true })
        val (gen1, gen2) = issued

        val actions = FakeActions(fgsType = 192)
        // Stale gen 1 arrives first while gen 2 is active and queued.
        CallForegroundServiceLogic.handleStartCommand(
            controller = controller,
            generation = gen1,
            cameraActive = false,
            isStopAction = false,
            startId = 50,
            actions = actions,
        )
        assertEquals(1, actions.fallbackStarts)
        assertEquals(0, actions.stopFgRemoves)
        assertTrue(actions.stoppedStartIds.isEmpty())
        assertTrue(actions.isForeground)
        assertTrue(controller.hasPendingStartDelivery())

        // Newer gen 2 arrives and takes over as live foreground.
        CallForegroundServiceLogic.handleStartCommand(
            controller = controller,
            generation = gen2,
            cameraActive = true,
            isStopAction = false,
            startId = 51,
            actions = actions,
        )
        assertEquals(listOf(192), actions.liveTypes)
        assertEquals(0, actions.stopFgRemoves)
        assertTrue(actions.isForeground)
        assertFalse(controller.hasPendingStartDelivery())
    }

    @Test
    fun `onServiceDestroyed preserves pending state when a newer start is queued`() {
        val controller = CallForegroundServiceController()
        val issued = mutableListOf<Long>()

        assertTrue(controller.requestStart(cameraActive = false) { gen, _ -> issued += gen; true })
        controller.onServiceDestroyed()
        assertTrue(controller.hasActiveCall())
        assertTrue(controller.hasPendingStartDelivery())
    }
}

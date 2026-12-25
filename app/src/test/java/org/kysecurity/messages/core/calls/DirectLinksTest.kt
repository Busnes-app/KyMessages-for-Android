package org.kysecurity.messages.core.calls

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** The times a direct link gets, what is said when it fails, and when none works any more. */
@OptIn(ExperimentalCoroutinesApi::class)
class DirectLinksTest {
    private class Host : DirectLinks.Host {
        var onAsked: () -> Unit = {}
        var onAskedDirect: () -> Unit = {}
        var direct = true
        var moving = false
        val said = ArrayList<String>()
        override fun isDirect(): Boolean {
            onAskedDirect()
            return direct
        }
        override fun isMoving(): Boolean {
            onAsked()
            return moving
        }
        override fun sendIceFailed() { said += "ice_failed" }
        override fun sendFailedTo(peerId: String) { said += "link_failed to $peerId" }
        override fun reportNeverWorked(peerId: String) { said += "never worked $peerId" }
        override fun onLinkChanged() = Unit
        override fun onLinkGivenUp() { said += "given up" }
    }

    private val host = Host()

    private fun rules(test: suspend TestScope.(DirectLinks) -> Unit) = runTest {
        test(DirectLinks(backgroundScope, DirectCallLimits(), host))
    }

    private fun TestScope.after(ms: Long) {
        advanceTimeBy(ms)
        runCurrent()
    }

    @Test
    fun aLinkWithoutAnAnswerIsReportedAfter45SecondsAndGivenUp5SecondsLater() = rules { links ->
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        after(44_999)
        assertEquals(emptyList<String>(), host.said)
        after(1)
        // Nobody answered, so there is no other side to tell and nothing to count.
        assertEquals(listOf("ice_failed"), host.said)
        after(4_999)
        assertEquals(DirectLinkState.CONNECTING, links.state("bob"))
        after(1)
        assertEquals(listOf("ice_failed", "given up"), host.said)
        assertEquals(DirectLinkState.FAILED, links.state("bob"))
        assertEquals(DirectCallTexts.CALL_NO_ANSWER, links.whyOver())
    }

    @Test
    fun anAnsweredLinkHas15SecondsAndTheOtherSideIsTold() = rules { links ->
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        after(40_000)
        links.onEvent("bob", 1, DirectLinkEvent.ANSWERED)
        after(14_999)
        assertEquals(emptyList<String>(), host.said)
        after(1)
        assertEquals(listOf("ice_failed", "link_failed to bob"), host.said)
        after(5_000)
        assertEquals(listOf("ice_failed", "link_failed to bob", "never worked bob", "given up"), host.said)
        assertEquals(DirectCallTexts.CALL_BLOCKED, links.whyOver())
    }

    @Test
    fun aLinkThatConnectsWhileItsTimeRunsOutIsNotGivenUp() = rules { links ->
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        links.onEvent("bob", 1, DirectLinkEvent.ANSWERED)
        host.onAsked = { links.onEvent("bob", 1, DirectLinkEvent.CONNECTED) }
        after(20_000)
        assertEquals(listOf("ice_failed", "link_failed to bob"), host.said)
        assertNull(links.state("bob"))
    }

    @Test
    fun aLinkThatConnectsJustBeforeItsReportIsNotReported() = rules { links ->
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        host.onAskedDirect = { links.onEvent("bob", 1, DirectLinkEvent.CONNECTED) }
        after(60_000)
        assertEquals(emptyList<String>(), host.said)
        assertNull(links.state("bob"))
    }

    @Test
    fun aSecondAnswerGivesNoMoreTime() = rules { links ->
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        links.onEvent("bob", 1, DirectLinkEvent.ANSWERED)
        after(10_000)
        links.onEvent("bob", 1, DirectLinkEvent.ANSWERED)
        after(5_000)
        assertEquals(listOf("ice_failed", "link_failed to bob"), host.said)
    }

    @Test
    fun aLinkThatWorkedAndFailedIsNotCountedAsNeverWorked() = rules { links ->
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        links.onEvent("bob", 1, DirectLinkEvent.ANSWERED)
        links.onEvent("bob", 1, DirectLinkEvent.CONNECTED)
        after(600_000)
        assertEquals(emptyList<String>(), host.said)
        assertNull(links.state("bob"))
        links.onEvent("bob", 1, DirectLinkEvent.FAILED)
        after(5_000)
        assertEquals(listOf("ice_failed", "link_failed to bob", "given up"), host.said)
        assertEquals(DirectCallTexts.CALL_LOST, links.whyOver())
    }

    @Test
    fun aLinkThatConnectsInItsLastSecondsIsKept() = rules { links ->
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        links.onEvent("bob", 1, DirectLinkEvent.ANSWERED)
        after(16_000)
        links.onEvent("bob", 1, DirectLinkEvent.CONNECTED)
        after(60_000)
        assertNull(links.state("bob"))
        assertNull(links.whyOver())
        assertEquals(listOf("ice_failed", "link_failed to bob"), host.said)
    }

    @Test
    fun aLinkIsNotGivenUpWhileTheCallMovesOrAsksTheUser() = rules { links ->
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        links.onEvent("bob", 1, DirectLinkEvent.FAILED)
        host.moving = true
        after(12_000)
        assertEquals(DirectLinkState.CONNECTING, links.state("bob"))
        host.moving = false
        after(5_000)
        assertEquals(DirectLinkState.FAILED, links.state("bob"))
    }

    @Test
    fun aLinkThatIsOnlyPreparedReportsNothing() = rules { links ->
        host.direct = false
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        links.onEvent("bob", 1, DirectLinkEvent.FAILED)
        after(60_000)
        assertEquals(emptyList<String>(), host.said)
        assertNull(links.whyOver())
        // Once the call does run over it, the failure counts.
        host.direct = true
        after(5_000)
        assertEquals(listOf("ice_failed"), host.said)
    }

    @Test
    fun oneWorkingLinkKeepsTheCall() = rules { links ->
        for ((id, peer) in listOf("bob", "carol").withIndex()) links.onEvent(peer, id.toLong(), DirectLinkEvent.OPENED)
        links.onEvent("carol", 1, DirectLinkEvent.CONNECTED)
        after(50_000)
        assertEquals(DirectLinkState.FAILED, links.state("bob"))
        assertNull(links.whyOver())
    }

    @Test
    fun aLateEventOfAReplacedLinkSaysNothingAboutTheNewOne() = rules { links ->
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        links.onEvent("bob", 1, DirectLinkEvent.CLOSED)
        links.onEvent("bob", 2, DirectLinkEvent.OPENED)
        links.onEvent("bob", 1, DirectLinkEvent.CONNECTED)
        links.onEvent("bob", 1, DirectLinkEvent.FAILED)
        assertEquals(DirectLinkState.CONNECTING, links.state("bob"))
        assertEquals(emptyList<String>(), host.said)
        // The old link's timer is gone too: the new one has its own full time.
        after(44_999)
        assertEquals(emptyList<String>(), host.said)
    }

    @Test
    fun whoLeavesBeforeTheLinkWorkedIsNoFailureUnlessASideHadReportedIt() = rules { links ->
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        links.onEvent("bob", 1, DirectLinkEvent.CLOSED)
        assertEquals(DirectLinks.Departure.NONE, links.takeDeparture(setOf("bob")))
        assertEquals(DirectLinks.Departure.NEVER_CONNECTED, links.takeDeparture(emptySet()))
        assertEquals("told once", DirectLinks.Departure.NONE, links.takeDeparture(emptySet()))

        links.onEvent("bob", 2, DirectLinkEvent.OPENED)
        links.onEvent("bob", 2, DirectLinkEvent.CLOSED)
        links.onReportedBy("bob") // read only after their leaving closed the link
        assertEquals(DirectLinks.Departure.BLOCKED, links.takeDeparture(emptySet()))

        links.onEvent("bob", 3, DirectLinkEvent.OPENED)
        links.onEvent("bob", 3, DirectLinkEvent.CONNECTED)
        links.onReportedBy("bob")
        links.onEvent("bob", 3, DirectLinkEvent.CLOSED)
        assertEquals(DirectLinks.Departure.NONE, links.takeDeparture(emptySet()))
    }

    @Test
    fun ourOwnReportCountsTooWhenTheyLeave() = rules { links ->
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        links.onEvent("bob", 1, DirectLinkEvent.ANSWERED)
        links.onEvent("bob", 1, DirectLinkEvent.FAILED)
        links.onEvent("bob", 1, DirectLinkEvent.CLOSED)
        assertEquals(DirectLinks.Departure.BLOCKED, links.takeDeparture(emptySet()))
    }

    @Test
    fun aReportOfTheOtherSideAloneFailsNothing() = rules { links ->
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        links.onReportedBy("bob")
        after(30_000)
        assertEquals(DirectLinkState.CONNECTING, links.state("bob"))
        assertEquals(emptyList<String>(), host.said)
    }

    @Test
    fun nothingRunsOnAfterTheCall() = rules { links ->
        links.onEvent("bob", 1, DirectLinkEvent.OPENED)
        links.close()
        after(120_000)
        assertEquals(emptyList<String>(), host.said)
    }
}

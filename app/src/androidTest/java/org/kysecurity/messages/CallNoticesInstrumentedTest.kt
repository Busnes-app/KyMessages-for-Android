package org.kysecurity.messages

import android.Manifest
import android.os.Build
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.util.concurrent.CopyOnWriteArrayList
import kotlinx.coroutines.flow.MutableStateFlow
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.calls.CallManager
import org.kysecurity.messages.core.calls.CallEncryption
import org.kysecurity.messages.core.calls.CallJoinResponse
import org.kysecurity.messages.core.calls.CallMode
import org.kysecurity.messages.core.calls.CallParticipantTile
import org.kysecurity.messages.core.calls.CallServerClient
import org.kysecurity.messages.core.calls.CallSnapshot
import org.kysecurity.messages.core.calls.CallStateResponse
import org.kysecurity.messages.core.calls.DirectLinkState
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.keyring.lifecycle.SessionIdentity
import org.kysecurity.messages.core.ring.ActiveRingRecord
import org.kysecurity.messages.core.ring.RingController
import org.kysecurity.messages.core.session.AccessState
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount

/** The question before an account's first call, and the window that says why a call ended. */
@RunWith(AndroidJUnit4::class)
class CallNoticesInstrumentedTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val app = ApplicationProvider.getApplicationContext<KyMessagesApp>()
    private val title = app.getString(R.string.call_first_title)
    private val prefs = app.getSharedPreferences("kymessages_ui_prefs", 0)

    @Before
    fun setUp() {
        // The app asks for this at its first start, and Android's question would cover ours.
        if (Build.VERSION.SDK_INT >= 33) {
            instrumentation.uiAutomation.grantRuntimePermission(app.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
        forgetNotice()
        signIn(account("u-1"))
    }

    @After
    fun tearDown() {
        signIn(null)
        forgetNotice()
    }

    @Test
    fun cancelledQuestionStartsNothingAndIsAskedAgain() = inApp { scenario ->
        scenario.call(ringId = null)
        waitUntil("the question") { shows(title) }
        assertTrue(shows(app.getString(R.string.call_first_address)))

        scenario.recreate()
        waitUntil("the question after a rotation") { shows(title) }
        tap(app.getString(R.string.action_cancel))
        waitUntil("the question closes") { !shows(title) }
        scenario.onActivity { assertFalse("slot is free again", it.hasPendingCallLaunchForTest()) }
        assertNull(app.peekCallManager(account())?.activeCall?.value)

        scenario.call(ringId = null)
        waitUntil("the question comes again") { shows(title) }
        tap(app.getString(R.string.action_cancel))
    }

    @Test
    fun questionNamesHideIpOnlyWithACallServer() = inApp { scenario ->
        val told = app.getString(R.string.call_first_address)
        val manager = manager()
        scenario.call(ringId = null)
        waitUntil("the question") { shows(told) }
        manager.show("_sfuAvailable", true)
        waitUntil("the sentence about Hide IP") { shows(told + " " + app.getString(R.string.call_first_address_hide)) }
        tap(app.getString(R.string.action_cancel))
    }

    @Test
    fun answeredQuestionIsNotAskedAgain() = inApp { scenario ->
        instrumentation.uiAutomation.grantRuntimePermission(app.packageName, Manifest.permission.RECORD_AUDIO)
        val joins = manager().recordJoins()
        scenario.call(ringId = null)
        waitUntil("the question") { shows(title) }
        tap(app.getString(R.string.call_join_active))
        waitUntil("the question closes") { !shows(title) }
        assertTrue(app.preferencesStore.callAddressTold(account().origin, account().userId))
        scenario.onActivity { assertFalse("slot is free again", it.hasPendingCallLaunchForTest()) }

        waitUntil("the call after the answer") { joins.size == 1 }
        scenario.call(ringId = null)
        waitUntil("the next call") { joins.size == 2 }
        assertFalse("asked only once", shows(title))
    }

    @Test
    fun questionClosesWithItsRing() = inApp { scenario ->
        ring("ring-ends")
        scenario.call(ringId = "ring-ends")
        waitUntil("the question") { shows(title) }
        app.ringController.onAnsweredCallEnded("ring-ends")
        waitUntil("the question closes with its ring") { !shows(title) }
        assertFalse(app.preferencesStore.callAddressTold(account().origin, account().userId))
    }

    @Test
    fun questionIsNotHandedToTheNextAccount() = inApp { scenario ->
        scenario.call(ringId = null)
        waitUntil("the question") { shows(title) }
        signIn(null)
        waitUntil("the question goes with its account") { !shows(title) }
        signIn(account("u-2"))
        waitUntil("the next account's call manager") { app.peekCallManager(account()) != null }
        SystemClock.sleep(1_000L)
        assertFalse("asked for somebody else's call", shows(title))
        scenario.onActivity { assertFalse("slot is free again", it.hasPendingCallLaunchForTest()) }
    }

    @Test
    fun oneAccountsAnswerDoesNotCountForAnotherOnTheSameServer() = inApp { scenario ->
        app.preferencesStore.rememberCallAddressTold(account().origin, account().userId)
        signIn(account("u-2"))
        assertFalse(app.preferencesStore.callAddressTold(account().origin, account().userId))
        scenario.call(ringId = null)
        waitUntil("the question for the second account") { shows(title) }
        tap(app.getString(R.string.action_cancel))
    }

    @Test
    fun questionClosesWhileTheSessionPauses() = inApp { scenario ->
        scenario.call(ringId = null)
        waitUntil("the question") { shows(title) }
        val account = account()
        instrumentation.runOnMainSync { app.sessionOwner.publishSession(account, AccessState.PAUSED) }
        waitUntil("the question closes") { !shows(title) }
        scenario.onActivity { assertFalse("slot is free again", it.hasPendingCallLaunchForTest()) }
        signIn(account)
        SystemClock.sleep(1_000L)
        assertFalse("no old question after the pause", shows(title))
        scenario.call(ringId = null)
        waitUntil("a new call asks") { shows(title) }
        tap(app.getString(R.string.action_cancel))
    }

    /** The microphone question of one account, answered after another one signed in. */
    @Test
    fun answerToAndroidsQuestionStartsNothingForTheNextAccount() = inApp { scenario ->
        app.preferencesStore.rememberCallAddressTold(account().origin, "u-1")
        app.preferencesStore.rememberCallAddressTold(account().origin, "u-2")
        val first = owner()
        scenario.onActivity { it.setPendingCallLaunchForTest("room-first-call", false, null, first) }
        signIn(account("u-2"))
        waitUntil("the next account's call manager") { app.peekCallManager(account()) != null }
        scenario.onActivity { it.handleCallPermissionsResult(mapOf(Manifest.permission.RECORD_AUDIO to true)) }
        SystemClock.sleep(1_000L)
        assertNull(app.peekCallManager(account())!!.callError.value)
        assertNull(app.peekCallManager(account())!!.activeCall.value)
        scenario.onActivity { assertFalse("slot is free again", it.hasPendingCallLaunchForTest()) }
    }

    @Test
    fun lostCallSaysWhyUntilClosed() = inApp {
        val why = "The connection to the call was lost, so the call ended."
        val manager = manager()
        manager.show("_lostCall", CallManager.LostCall("room-lost", video = false, protectIp = false, why = why))
        waitUntil("the reason") { shows(why) }
        assertTrue(shows(app.getString(R.string.call_lost_join_again)))
        tap(app.getString(R.string.call_lost_dismiss))
        waitUntil("the window closes") { !shows(why) }
        assertNull(manager.lostCall.value)
    }

    /** The ways back into a call that go through the screen; CallManagerTest has the others. */
    @Test
    fun joiningAgainKeepsHideIpAsItWas() = inApp { scenario ->
        instrumentation.uiAutomation.grantRuntimePermission(app.packageName, Manifest.permission.RECORD_AUDIO)
        val manager = manager()
        val joins = manager.recordJoins()
        val expected = mutableListOf<Boolean>()
        val why = "The connection to the call was lost, so the call ended."
        fun joinAgain(hidden: Boolean) {
            manager.show("_lostCall", CallManager.LostCall("room-lost", video = false, protectIp = hidden, why = why))
            waitUntil("the reason") { shows(why) }
            tap(app.getString(R.string.call_lost_join_again))
        }
        fun joined(how: String, hidden: Boolean) {
            expected += hidden
            waitUntil("$how, Hide IP $hidden: $joins") { joins.toList() == expected }
        }
        for (hidden in listOf(true, false)) {
            forgetNotice()
            joinAgain(hidden)
            waitUntil("the question") { shows(title) }
            scenario.recreate()
            waitUntil("the question after a rotation") { shows(title) }
            tap(app.getString(R.string.call_join_active))
            joined("after our question", hidden)

            joinAgain(hidden)
            joined("at once", hidden)

            scenario.onActivity { it.setPendingCallLaunchForTest("room-lost", false, null, owner(), protectIp = hidden) }
            scenario.recreate()
            scenario.onActivity { it.handleCallPermissionsResult(mapOf(Manifest.permission.RECORD_AUDIO to true)) }
            joined("after Android's question", hidden)
        }
    }

    @Test
    fun aRingWhoseQuestionIsCancelledIsDeclined() = inApp { scenario ->
        ring("ring-cancel")
        scenario.call(ringId = "ring-cancel")
        waitUntil("the question") { shows(title) }
        tap(app.getString(R.string.action_cancel))
        waitUntil("the ring is declined") { !app.ringController.hasActiveRings() }
    }

    @Test
    fun aRingEndsWithTheStretchOfAccessItsQuestionBelongsTo() = inApp { scenario ->
        ring("ring-pause")
        scenario.call(ringId = "ring-pause")
        waitUntil("the question") { shows(title) }
        val account = account()
        instrumentation.runOnMainSync { app.sessionOwner.publishSession(account, AccessState.PAUSED) }
        waitUntil("the question closes") { !shows(title) }
        waitUntil("the ring ends") { !app.ringController.hasActiveRings() }
    }

    @Test
    fun aRingThatHasEndedAsksNothing() = inApp { scenario ->
        scenario.call(ringId = "ring-gone")
        SystemClock.sleep(1_000L)
        assertFalse(shows(title))
        scenario.onActivity { assertFalse("slot is free", it.hasPendingCallLaunchForTest()) }
    }

    @Test
    fun callScreenNamesWhoIsNotConnected() = inApp {
        val manager = manager()
        // The first two share the first row; a small screen shows no second one without scrolling.
        val tiles = listOf(
            tile("p1", "Alice Example", link = DirectLinkState.FAILED),
            tile("p2", "Bob Example", link = DirectLinkState.CONNECTING),
            tile("me", "Me", isLocal = true),
        )
        try {
            manager.show("_activeCall", snapshot(tiles))
            waitUntil("who is not connected") { shows(app.getString(R.string.call_unlinked, "Alice Example")) }
            waitUntil("the tile not connected") { shows(app.getString(R.string.call_link_failed)) }
            waitUntil("the tile connecting") { shows(app.getString(R.string.call_link_connecting)) }
            assertFalse(shows(app.getString(R.string.call_alone)))

            manager.show("_activeCall", snapshot(tiles.takeLast(1)))
            waitUntil("alone in the call") { shows(app.getString(R.string.call_alone)) }
        } finally {
            manager.show("_activeCall", null)
        }
    }

    private fun manager(): CallManager {
        waitUntil("the call manager") { app.peekCallManager(account()) != null }
        return app.peekCallManager(account())!!
    }

    /** The account and stretch of access a waiting call belongs to, as MainActivity writes it. */
    private fun owner() = app.sessionOwner.current().let { "${it.account!!.origin}\n${it.account!!.userId}\n${it.accessEpoch}" }

    /** A ring that was answered in this session and still waits for its call. */
    @Suppress("UNCHECKED_CAST")
    private fun ring(id: String) = instrumentation.runOnMainSync {
        val now = app.sessionOwner.current()
        val account = now.account!!
        val record = ActiveRingRecord(
            ringId = id, roomId = "room-first-call", callerUserId = "u-9", callerName = "Bob", video = false, guests = false,
            expiresAtMs = System.currentTimeMillis() + 60_000L, notificationId = 7_101, requestCodeBase = 71_010,
            identity = SessionIdentity(KeyringOriginPolicy.normalizeOrigin(account.origin), account.sessionToken),
            epoch = now.accessEpoch,
        )
        val rings = RingController::class.java.getDeclaredField("activeByRingId").apply { isAccessible = true }.get(app.ringController)
        (rings as MutableMap<String, ActiveRingRecord>)[id] = record
        assertTrue("the ring counts", app.ringController.isRingAnswerStillCurrent(id))
    }

    /** What each join asked for as Hide IP. No join succeeds. */
    private fun CallManager.recordJoins(): List<Boolean> {
        val joins = CopyOnWriteArrayList<Boolean>()
        val api = object : CallServerClient {
            override fun getCallState(roomId: String) = CallStateResponse(call = null, sfuAvailable = false, iceServers = emptyList())
            override fun joinCall(
                roomId: String, audio: Boolean, video: Boolean, screenShare: Boolean, protectIp: Boolean,
            ): CallJoinResponse {
                joins += protectIp
                throw java.io.IOException("no server")
            }
            override fun leaveCall(roomId: String) = Unit
            override fun escalateCall(roomId: String, reason: String) = null
        }
        CallManager::class.java.getDeclaredField("callApi").apply { isAccessible = true }.set(this, api)
        return joins
    }

    /** Puts [value] on screen without a server. */
    @Suppress("UNCHECKED_CAST")
    private fun CallManager.show(field: String, value: Any?) {
        val state = CallManager::class.java.getDeclaredField(field).apply { isAccessible = true }.get(this)
        (state as MutableStateFlow<Any?>).value = value
    }

    private fun tile(id: String, name: String, isLocal: Boolean = false, link: DirectLinkState? = null) = CallParticipantTile(
        id = id, userId = "u-$id", displayName = name, isLocal = isLocal, isGuest = false,
        audio = true, video = false, screenShare = false, link = link,
    )

    private fun snapshot(tiles: List<CallParticipantTile>) = CallSnapshot(
        callId = "call", roomId = "room", myPeerId = "me", mode = CallMode.P2P_MESH, sfuSticky = false,
        sfuAvailable = false, migrating = false, migrationReason = "", audio = true, video = false,
        screenShare = false, protectIp = false, protectIpPending = false, startedAtMs = System.currentTimeMillis(),
        notice = "", encryption = CallEncryption.E2EE, consent = null, tiles = tiles,
    )

    /** The session and the account on screen, as after a sign-in or a sign-out. */
    @Suppress("UNCHECKED_CAST")
    private fun signIn(account: StoredAccount?) = instrumentation.runOnMainSync {
        if (account == null) app.sessionOwner.finishToNone(null) else app.sessionOwner.publishSession(account, AccessState.ACTIVE)
        val shown = app.signInController.javaClass.getDeclaredField("_account").apply { isAccessible = true }.get(app.signInController)
        (shown as MutableStateFlow<StoredAccount?>).value = account
    }

    private fun account() = checkNotNull(app.sessionOwner.current().account)

    /** Its server does not exist, so everything it asks for fails and nothing is ended. */
    private fun account(userId: String) = StoredAccount(
        origin = "https://chat.example.test", pin = null, authMode = AuthMode.SESSION, userId = userId, username = userId,
        displayName = "Alice", role = "user", orgId = "org-1", sessionToken = "tok-$userId", deviceName = "TestPhone",
        sessionId = "call-notices-$userId", keyringClassified = true,
    )

    private fun forgetNotice() {
        prefs.edit().apply { prefs.all.keys.filter { it.startsWith("call_address_told_") }.forEach(::remove) }.commit()
    }

    private fun inApp(block: (ActivityScenario<MainActivity>) -> Unit) =
        ActivityScenario.launch(MainActivity::class.java).use(block)

    private fun ActivityScenario<MainActivity>.call(ringId: String?) = onActivity { activity ->
        MainActivity::class.java
            .getDeclaredMethod("requestStartCall", String::class.java, Boolean::class.java, String::class.java, Boolean::class.java)
            .apply { isAccessible = true }
            .invoke(activity, "room-first-call", false, ringId, false)
    }

    private fun shows(text: String) = find(instrumentation.uiAutomation.rootInActiveWindow, text) != null

    private fun find(node: AccessibilityNodeInfo?, wanted: String): AccessibilityNodeInfo? {
        if (node == null || node.text?.toString() == wanted) return node
        return (0 until node.childCount).firstNotNullOfOrNull { find(node.getChild(it), wanted) }
    }

    private fun tap(text: String) {
        var node = find(instrumentation.uiAutomation.rootInActiveWindow, text)
        while (node != null && !node.isClickable) node = node.parent
        assertTrue("button $text", node?.performAction(AccessibilityNodeInfo.ACTION_CLICK) == true)
    }

    /** Whose window has the focus and its texts, for the message of a failed test. */
    private fun onScreen(): String {
        val root = instrumentation.uiAutomation.rootInActiveWindow ?: return "no window to read"
        val texts = mutableListOf<CharSequence>()
        fun walk(node: AccessibilityNodeInfo) {
            node.text?.let(texts::add)
            for (i in 0 until node.childCount) node.getChild(i)?.let(::walk)
        }
        walk(root)
        return "${root.packageName} $texts"
    }

    private fun waitUntil(what: String, condition: () -> Boolean) {
        val deadline = SystemClock.uptimeMillis() + 15_000L
        while (!condition()) {
            check(SystemClock.uptimeMillis() < deadline) { "timed out: $what. On the screen: ${onScreen()}" }
            SystemClock.sleep(100L)
        }
    }
}

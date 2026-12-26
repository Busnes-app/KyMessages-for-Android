package org.kysecurity.messages

import android.Manifest
import android.app.NotificationManager
import android.content.Context
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.concurrent.atomic.AtomicInteger
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.core.crypto.CryptoSnapshot
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.session.AccessState
import org.kysecurity.messages.core.session.AppReset
import org.kysecurity.messages.core.session.LocalRemoval
import org.kysecurity.messages.storage.AndroidChatStorage
import org.kysecurity.messages.storage.AndroidCryptoStorage
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.PendingLogoutEntry
import org.kysecurity.messages.storage.PendingLogoutStore
import org.kysecurity.messages.storage.SessionLoadResult
import org.kysecurity.messages.storage.SessionStore
import org.kysecurity.messages.storage.StoredAccount

/** When the real app asks Android to reset it, and when it leaves that alone. Android itself is stood in for. */
@RunWith(AndroidJUnit4::class)
class AppResetDeviceTest {
    private val app = ApplicationProvider.getApplicationContext<KyMessagesApp>()
    private val origin = "https://chat.example.test"
    private val asked = AtomicInteger()
    private val marker = File(app.filesDir, AppReset.FILENAME)
    private val stores = LocalRemoval.STORE_DIRS.associate { File(app.filesDir, it) to File(app.filesDir, "$it.aside") }
    private val session = File(app.filesDir, SessionStore.FILENAME)
    private val sessionAside = File(app.filesDir, "${SessionStore.FILENAME}.aside")
    private val prefs = app.getSharedPreferences("kymessages_ui_prefs", Context.MODE_PRIVATE)
    private val servers = "keyring_origins"
    private var serversBefore: Set<String>? = null
    private var before: (Context) -> Boolean = PhoneReset.clear

    @Before
    fun setUp() {
        assertNull("these tests need a phone without an account", app.signInController.account.value)
        before = PhoneReset.clear
        PhoneReset.clear = { asked.incrementAndGet(); false }
        // What other tests, or an account signed out on this phone, left behind: back in place afterwards.
        stores.forEach { (dir, aside) -> if (dir.exists()) assertTrue(dir.renameTo(aside)) }
        stores.keys.forEach { it.mkdirs() }
        if (session.exists()) assertTrue(session.renameTo(sessionAside))
        assertEquals("a saved session counts as another account", SessionLoadResult.Empty, app.sessionStore.peekResult())
        PendingLogoutStore(app).saveAll(emptyList())
        serversBefore = prefs.getStringSet(servers, null)?.toSet()
        assertTrue(prefs.edit().remove(servers).commit())
    }

    @After
    fun tearDown() {
        PhoneReset.clear = before
        assertTrue(prefs.edit().putStringSet(servers, serversBefore).commit())
        app.appReset.drop()
        AndroidCryptoStorage(app, origin, "u-reset").clear()
        AndroidChatStorage(app, origin, "u-reset").clear()
        PendingLogoutStore(app).saveAll(emptyList())
        if (sessionAside.exists()) sessionAside.renameTo(session)
        stores.forEach { (dir, aside) ->
            if (aside.exists()) {
                dir.deleteRecursively()
                aside.renameTo(dir)
            }
        }
    }

    private fun storeFiles() = stores.keys.flatMap { dir -> dir.walk().filter { it.isFile }.map { it.name } }

    private fun recordAndFinish() {
        app.appReset.record()
        assertTrue("written before anything is deleted", marker.exists())
        runBlocking { withTimeout(60_000) { app.launchBackgroundUnreadPoll {}.join() } }
        assertFalse("done, or refused by Android: the app goes on", app.appReset.owed)
        assertFalse(marker.exists())
    }

    @Test
    fun nothingOfAnotherAccountMeansTheWholeAppIsReset() {
        recordAndFinish()
        assertEquals(1, asked.get())
    }

    @Test
    fun theWipedAccountsOwnStoresDontHoldItUp() {
        AndroidCryptoStorage(app, origin, "u-reset").apply { load(); save(CryptoSnapshot()) }
        assertTrue(AppReset.hasAccountFiles(app.filesDir))
        assertTrue(AndroidCryptoStorage.wipeVerified(app, origin, "u-reset"))
        assertTrue(AndroidChatStorage.wipeVerified(app, origin, "u-reset"))
        assertEquals(emptyList<String>(), storeFiles())
        assertFalse(AppReset.hasAccountFiles(app.filesDir))
        recordAndFinish()
        assertEquals(1, asked.get())
    }

    @Test
    fun anotherAccountsStoreStaysAndNothingIsReset() {
        val other = AndroidCryptoStorage(app, origin, "u-reset").apply { load(); save(CryptoSnapshot(backupQueue = linkedSetOf("r\ns\ni"))) }
        recordAndFinish()
        assertEquals(0, asked.get())
        assertEquals(setOf("r\ns\ni"), other.load().backupQueue)
    }

    @Test
    fun theBuiltInServerAloneIsNoReasonToKeepTheApp() {
        val builtIn = if (BuildConfig.IS_STAGING) KeyringOriginPolicy.STAGING_CHAT_ORIGIN else KeyringOriginPolicy.PROD_CHAT_ORIGIN
        app.preferencesStore.keyringOrigins.remember(builtIn)
        recordAndFinish()
        assertEquals(1, asked.get())
    }

    @Test
    fun aRememberedServerStaysAndNothingIsReset() {
        app.preferencesStore.keyringOrigins.remember(origin)
        recordAndFinish()
        assertEquals(0, asked.get())
        assertTrue(app.preferencesStore.keyringOrigins.isKeyring(origin))
    }

    @Test
    fun aServerListThatCannotBeReadStaysAndNothingIsReset() {
        assertTrue(prefs.edit().putString(servers, "not a list").commit())
        recordAndFinish()
        assertEquals(0, asked.get())
    }

    @Test
    fun aSignOutItsServerHasNotHeardOfStays() {
        val entry = PendingLogoutEntry(origin = "https://127.0.0.1:9", pin = null, token = "t", queuedAtMs = System.currentTimeMillis())
        assertTrue(PendingLogoutStore(app).saveAllChecked(listOf(entry)))
        recordAndFinish()
        assertEquals(0, asked.get())
        assertEquals(listOf(entry), PendingLogoutStore(app).loadAll())
    }

    @Test
    fun nothingIsShownBetweenTheMarkerAndTheReset() {
        InstrumentationRegistry.getInstrumentation().uiAutomation.also {
            if (Build.VERSION.SDK_INT >= 33) it.grantRuntimePermission(app.packageName, Manifest.permission.POST_NOTIFICATIONS)
        }
        val notifications = app.getSystemService(NotificationManager::class.java)
        fun missedCallShows(id: String): Boolean {
            app.ringNotificationManager.postMissedCall(id, "Bob", null)
            for (i in 1..20) {
                if (notifications.activeNotifications.any { id in it.tag.orEmpty() }) return true
                Thread.sleep(100)
            }
            return false
        }
        app.sessionOwner.publishSession(
            StoredAccount(origin, null, AuthMode.DEMO, "u-reset", "me", "Me", "member", "org", "", "Test", sessionId = "reset-test"),
            AccessState.ACTIVE,
        )
        try {
            assertTrue(missedCallShows("before"))
            app.appReset.record()
            assertFalse(missedCallShows("after"))
        } finally {
            app.ringNotificationManager.cancelAllMissedCalls()
            app.sessionOwner.finishToNone(null)
        }
    }
}

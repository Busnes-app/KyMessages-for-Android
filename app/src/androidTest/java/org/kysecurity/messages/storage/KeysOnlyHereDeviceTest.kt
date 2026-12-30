package org.kysecurity.messages.storage

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.KyMessagesApp
import org.kysecurity.messages.core.crypto.CryptoSnapshot

/** The mark beside the real, sealed store. */
@RunWith(AndroidJUnit4::class)
class KeysOnlyHereDeviceTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val origin = "https://chat.example.test"
    private val storage = AndroidCryptoStorage(context, origin, "u-only-here")

    private fun marked() = AndroidCryptoStorage.hasKeysOnlyHere(context.filesDir, origin, "u-only-here")

    @After
    fun clear() = storage.clear()

    @Test
    fun theMarkFollowsTheStoreAlsoOneOfAnEarlierVersion() {
        storage.save(CryptoSnapshot(backupQueue = linkedSetOf("room\nsender\nsession")))
        assertTrue(marked())

        val prefix = AndroidCryptoStorage.filePrefix(origin, "u-only-here", "")
        assertTrue(File(File(context.filesDir, "e2ee"), "$prefix.only-here").delete())
        assertTrue("an earlier version left no mark, so nobody knows", marked())
        assertTrue(storage.load().hasKeysOnlyHere)
        assertTrue(marked())

        storage.save(storage.load().apply { backupQueue.clear() })
        assertFalse(marked())
    }

    /** What the lock screen asks before a sign-out: nothing is open, and the stores can't be read. */
    @Test
    fun aHostedSignOutAsksAboutEveryStoreItErases() {
        val app = context.applicationContext as KyMessagesApp
        val account = StoredAccount(
            origin = origin, pin = null, authMode = AuthMode.SESSION, userId = "u-only-here", username = "a", displayName = "A",
            role = "user", orgId = "o", sessionToken = "t", deviceName = "d", hostedKeyring = true, storageNamespace = "keyring",
        )
        fun loses(of: StoredAccount = account) = runBlocking { app.signOutLosesKeys(of) }
        assertFalse(loses())
        for ((at, namespace) in listOf(origin to "keyring", origin to "", "$origin:443" to "")) {
            val store = File(File(context.filesDir, "e2ee"), AndroidCryptoStorage.filePrefix(at, "u-only-here", namespace) + ".state.sealed")
            store.writeText("of an earlier version")
            try {
                assertTrue("$at '$namespace'", loses())
                assertFalse("a self-hosted sign-out keeps the stores", loses(account.copy(hostedKeyring = false)))
            } finally {
                store.delete()
            }
        }
        assertFalse(loses())
    }
}

package org.kysecurity.messages.storage

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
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
        assertFalse(marked())
        assertTrue(storage.load().hasKeysOnlyHere)
        assertTrue("an earlier version left no mark", marked())

        storage.save(CryptoSnapshot())
        assertFalse(marked())
    }
}

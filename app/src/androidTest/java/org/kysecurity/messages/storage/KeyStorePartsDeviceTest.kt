package org.kysecurity.messages.storage

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.core.crypto.CryptoSnapshot
import org.kysecurity.messages.core.crypto.CryptoStoreDamagedException
import org.kysecurity.messages.core.crypto.InboundRoomSession
import java.io.File

/** The key store in parts, sealed by the real Keystore. */
@RunWith(AndroidJUnit4::class)
class KeyStorePartsDeviceTest {
    private val context = InstrumentationRegistry.getInstrumentation().targetContext
    private val origin = "https://chat.example.test"
    private val user = "u-parts"
    private val prefix = AndroidCryptoStorage.filePrefix(origin, user)
    private val dir = File(context.filesDir, "e2ee")
    private val keys = (0 until 40).associate { "room\nsender\ns-$it" to InboundRoomSession("p$it", "room", "u", "d", "k", it.toLong(), true) }

    private fun storage() = AndroidCryptoStorage(context, origin, user)
    private fun files() = dir.list().orEmpty().filter { it.startsWith("$prefix.") }

    @After
    fun wipe() = AndroidCryptoStorage.wipe(context, origin, user)

    private fun writeAsEarlierVersion() {
        dir.mkdirs()
        val text = CryptoSnapshot(deviceId = "dev", inboundSessions = LinkedHashMap(keys)).toJsonString().toByteArray()
        val aad = "org.kysecurity.messages/e2ee-state/v1/${AndroidCryptoStorage.accountHash(origin, user)}".toByteArray()
        File(dir, "$prefix.state.sealed").writeBytes(KeystoreCipher(AndroidCryptoStorage.keyAlias(origin, user)).seal(text, aad))
    }

    @Test
    fun theStoreOfAnEarlierVersionIsMovedOverAndGoesOn() {
        writeAsEarlierVersion()
        val storage = storage()
        val snapshot = storage.load()
        assertEquals("dev", snapshot.deviceId)
        assertEquals(keys, HashMap(snapshot.inboundSessions))
        assertTrue(files().any { ".part." in it })

        snapshot.inboundSessions["new"] = keys.values.first()
        storage.save(snapshot)
        assertEquals(keys + ("new" to keys.values.first()), HashMap(storage().load().inboundSessions))
    }

    @Test
    fun aMissingPartIsRefusedAndAWipeTakesEveryFile() {
        writeAsEarlierVersion()
        storage().load()
        assertTrue(File(dir, files().first { ".part." in it }).delete())
        assertThrows(CryptoStoreDamagedException::class.java) { storage().load() }

        assertTrue(AndroidCryptoStorage.wipeVerified(context, origin, user))
        assertEquals(emptyList<String>(), files())
        assertFalse(AndroidCryptoStorage.hasStoredData(context.filesDir, origin, user))
    }
}

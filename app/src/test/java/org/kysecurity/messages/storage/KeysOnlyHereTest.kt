package org.kysecurity.messages.storage

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class KeysOnlyHereTest {
    @get:Rule val tmp = TemporaryFolder()

    @Test
    fun theMarkerBelongsToOneStoreAndGoesWithIt() {
        val files = tmp.root
        val origin = "https://chat.example.test"
        val dir = File(files, "e2ee").apply { mkdirs() }
        File(dir, AndroidCryptoStorage.filePrefix(origin, "usr_a", "hosted") + ".only-here").createNewFile()

        assertTrue(AndroidCryptoStorage.hasKeysOnlyHere(files, origin, "usr_a", "hosted"))
        assertFalse(AndroidCryptoStorage.hasKeysOnlyHere(files, origin, "usr_a", ""))
        assertFalse(AndroidCryptoStorage.hasKeysOnlyHere(files, origin, "usr_b", "hosted"))
        assertFalse("the marker alone is no stored data", AndroidCryptoStorage.hasStoredData(files, origin, "usr_a", "hosted"))

        assertTrue(AndroidCryptoStorage.wipeVerifiedAt(files, origin, "usr_a", "hosted", {}, { false }))
        assertFalse(AndroidCryptoStorage.hasKeysOnlyHere(files, origin, "usr_a", "hosted"))
    }
}

package org.kysecurity.messages.storage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.kysecurity.messages.core.session.WipeJournalExecutor
import java.io.File
import java.io.IOException

class KeysOnlyHereTest {
    @get:Rule val tmp = TemporaryFolder()

    private val origin = "https://chat.example.test"
    private val dir by lazy { File(tmp.root, "e2ee").apply { mkdirs() } }

    private fun file(suffix: String, user: String = "usr_a", ns: String = "hosted", at: String = origin) =
        File(dir, AndroidCryptoStorage.filePrefix(at, user, ns) + suffix)

    private fun asks(user: String = "usr_a", ns: String = "hosted", at: String = origin) =
        AndroidCryptoStorage.hasKeysOnlyHere(tmp.root, at, user, ns)

    @Test
    fun theMarkBelongsToOneStoreAndGoesWithIt() {
        assertFalse("no store, no mark", asks())
        file(".only-here").writeText("1")
        assertTrue(asks())
        assertFalse(asks(ns = ""))
        assertFalse(asks(user = "usr_b"))
        assertFalse("the mark alone is no stored data", AndroidCryptoStorage.hasStoredData(tmp.root, origin, "usr_a", "hosted"))

        assertTrue(AndroidCryptoStorage.wipeVerifiedAt(tmp.root, origin, "usr_a", "hosted", {}, { false }))
        assertFalse(asks())
    }

    @Test
    fun aWipeTakesEveryPartAndLeftoverOfOneStoreOnly() {
        val names = listOf(".state.sealed", ".state.sealed.tmp", ".part.b7.00ff", ".part.lists.00aa", ".picklekey.sealed", ".seen.log", ".only-here")
        val others = listOf(file(".part.b7.00ff", user = "usr_b"), file(".part.b7.00ff", ns = ""))
        others.forEach { it.writeText("another store") }
        names.forEach { file(it).writeText("x") }
        assertTrue(AndroidCryptoStorage.wipeVerifiedAt(tmp.root, origin, "usr_a", "hosted", {}, { false }))
        assertEquals(others.map { it.name }.toSet(), dir.list().orEmpty().toSet())

        file(".part.b7.00ff").writeText("left alone")
        assertTrue("a part alone is stored data", AndroidCryptoStorage.hasStoredData(tmp.root, origin, "usr_a", "hosted"))
    }

    @Test
    fun aWipeThatCouldNotDeleteAPartSaysSo() {
        file(".part.b7.00ff").apply { mkdirs() }.resolve("in the way").writeText("x")
        assertFalse(AndroidCryptoStorage.wipeVerifiedAt(tmp.root, origin, "usr_a", "hosted", {}, { false }))
    }

    /** It can't be read while the keys are locked, so nobody knows. */
    @Test
    fun aStoreOfAnEarlierVersionAsksUntilItWasRead() {
        file(".state.sealed").writeText("sealed")
        assertTrue(asks())
        file(".only-here").writeText("")
        assertTrue("an interrupted write", asks())
        file(".only-here").writeText("0")
        assertFalse(asks())
    }

    @Test
    fun aSignOutAsksAboutEveryStoreItErases() {
        fun loses() = WipeJournalExecutor.storesToWipeFor(origin, "hosted", hostedKeyring = true).any { (at, ns) -> asks(ns = ns, at = at) }
        assertFalse(loses())
        for ((at, ns) in listOf(origin to "hosted", origin to "", "$origin:443" to "hosted", "$origin:443" to "")) {
            val mark = file(".only-here", ns = ns, at = at)
            mark.writeText("1")
            assertTrue("$at '$ns'", loses())
            mark.delete()
        }
        file(".only-here", ns = "").writeText("1")
        assertFalse(
            "another session uses the ordinary stores, so they stay",
            WipeJournalExecutor.storesToWipeFor(origin, "hosted", hostedKeyring = true, keepOrdinaryStores = true)
                .any { (at, ns) -> asks(ns = ns, at = at) },
        )
    }

    @Test
    fun anInterruptedSaveLeavesTheMarkSet() {
        val mark = File(tmp.root, "x.only-here")
        fun save(onlyHere: Boolean, write: () -> Unit = {}) = AndroidCryptoStorage.markKeysOnlyHere(mark, onlyHere, write)
        val fails: () -> Unit = { throw IOException("full") }

        assertThrows(IOException::class.java) { save(onlyHere = true, fails) }
        assertEquals("set before the keys are stored", "1", mark.readText())
        assertThrows(IOException::class.java) { save(onlyHere = false, fails) }
        assertEquals("cleared only once their upload is stored", "1", mark.readText())
        save(onlyHere = false)
        assertEquals("0", mark.readText())
        save(onlyHere = true)
        save(onlyHere = true)
        assertEquals("1", mark.readText())
    }
}

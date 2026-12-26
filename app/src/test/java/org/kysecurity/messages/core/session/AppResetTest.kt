package org.kysecurity.messages.core.session

import java.io.File
import java.io.IOException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import org.kysecurity.messages.core.session.AppReset.Step

class AppResetTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val marker get() = File(folder.root, AppReset.FILENAME)

    @Test
    fun theWholeAppIsResetOnlyWhenNothingElseIsHere() {
        assertEquals(Step.RESET, AppReset.decide(wipePending = false, accountOpen = false) { false })
        assertEquals(Step.KEEP_OTHERS, AppReset.decide(wipePending = false, accountOpen = false) { true })
        assertEquals("nobody can tell", Step.KEEP_OTHERS, AppReset.decide(false, false) { throw IOException("unreadable") })
        assertEquals("its own wipe comes first", Step.WAIT, AppReset.decide(wipePending = true, accountOpen = false) { false })
        assertEquals(Step.WAIT, AppReset.decide(wipePending = false, accountOpen = true) { false })
    }

    @Test
    fun anyFileOfAnAccountCountsAndEmptyFoldersDont() {
        assertFalse(AppReset.hasAccountFiles(folder.root))
        for (dir in LocalRemoval.STORE_DIRS) {
            val sub = File(folder.root, "$dir/account").apply { mkdirs() }
            assertFalse(dir, AppReset.hasAccountFiles(folder.root))
            val file = File(sub, "x").apply { writeText("x") }
            assertTrue(dir, AppReset.hasAccountFiles(folder.root))
            file.delete()
        }
    }

    @Test
    fun aRememberedServerThatIsNotBuiltInKeepsTheAppFromBeingReset() {
        fun step(vararg origins: String, staging: Boolean = false) =
            AppReset.decide(false, false) { AppReset.knowsOtherServers(origins.toSet(), staging) }
        assertEquals(Step.KEEP_OTHERS, step("https://chat.example.test"))
        assertEquals(Step.KEEP_OTHERS, step(KeyringOriginPolicy.PROD_CHAT_ORIGIN, "https://chat.example.test"))
        assertEquals("not this build's own", Step.KEEP_OTHERS, step(KeyringOriginPolicy.STAGING_CHAT_ORIGIN))
        assertEquals("not even an address", Step.KEEP_OTHERS, step(""))
    }

    @Test
    fun theBuiltInServerAloneDoesNotHoldTheResetUp() {
        assertFalse(AppReset.knowsOtherServers(emptySet(), stagingEnabled = false))
        assertFalse(AppReset.knowsOtherServers(setOf(KeyringOriginPolicy.PROD_CHAT_ORIGIN, "https://chat.krotri.app:443/"), stagingEnabled = false))
        assertFalse(AppReset.knowsOtherServers(setOf(KeyringOriginPolicy.STAGING_CHAT_ORIGIN), stagingEnabled = true))
    }

    @Test
    fun itIsStillOwedAfterARestartUntilItIsDropped() {
        AppReset(marker).record()
        val next = AppReset(marker)
        assertTrue(next.owed)
        next.drop()
        assertFalse(next.owed)
        assertFalse(AppReset(marker).owed)
    }

    @Test
    fun aPhoneIsNotResetForEver() {
        AppReset(marker).record()
        // Each try is a new process: a reset ends the old one.
        repeat(AppReset.MAX_TRIES) { assertTrue(AppReset(marker).nextTry()) }
        AppReset(marker).record()
        assertFalse(AppReset(marker).nextTry())
    }

    @Test
    fun withoutASavedCountThereIsNoReset() {
        val writes = listOf<(File, ByteArray) -> Boolean>({ _, _ -> throw IOException("full") }, { _, _ -> false })
        for (write in writes) {
            val reset = AppReset(marker, write)
            reset.record()
            assertTrue("this process still knows", reset.owed)
            assertFalse(reset.nextTry())
        }
    }

    @Test
    fun theMarkerIsThereBeforeTheWipeIsEvenWrittenDown() {
        val file = File(folder.root, WipeJournal.FILENAME)
        val reset = AppReset(marker)
        var journalAtMarker: Boolean? = null
        val journal = WipeJournal(file, beforeAccessEnded = {
            journalAtMarker = file.exists()
            reset.record()
        })
        val entry = WipeJournalEntry(sessionId = "s", origin = "https://chat.example.test", userId = "u", storageNamespace = "",
            hostedKeyring = true, stage = WipeStage.INTENDED, reason = "sign_out", createdAtMs = 1L)
        assertTrue(journal.recordIntended(entry))
        assertFalse("an ordinary sign-out resets nothing", reset.owed)
        file.delete()
        assertTrue(journal.recordIntended(entry.copy(reason = WipeJournal.REASON_ACCESS_ENDED)))
        assertEquals(false, journalAtMarker)
        assertTrue(marker.exists())
    }
}

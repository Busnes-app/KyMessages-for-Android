package org.kysecurity.messages.core.session

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.kysecurity.messages.storage.AndroidChatStorage
import org.kysecurity.messages.storage.AndroidCryptoStorage
import org.kysecurity.messages.storage.SessionStore
import java.io.File

class LocalRemovalTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private val origin = "https://chat.example.test"

    @Test
    fun everyAccountsFilesAndKeysGoAndNothingElse() {
        val dir = tmp.newFolder("files")
        fun put(path: String) = File(dir, path).apply { parentFile!!.mkdirs(); writeText("x") }
        val keys = mutableListOf("org.kysecurity.messages.session.v1", "org.kysecurity.messages.pending_logout.v1", "org.kysecurity.messages.ring_wakes.v1")
        for (user in listOf("alice", "bob")) for (namespace in listOf("", "hosted")) {
            put("chat/${AndroidChatStorage.dirName(origin, user, namespace)}/meta.sealed")
            put("e2ee/${AndroidCryptoStorage.filePrefix(origin, user, namespace)}.state.sealed")
            keys += AndroidChatStorage.keyAlias(origin, user, namespace)
            keys += AndroidCryptoStorage.keyAlias(origin, user, namespace)
        }
        for (end in listOf("", ".new", ".bak", ".corrupt.17")) put(SessionStore.FILENAME + end)
        put(WipeJournal.FILENAME + ".corrupt.17")
        val others = listOf(put("kymessages_pending_logout.sealed"), put("something_else"))

        var stuck = keys.last()
        fun erase() = LocalRemoval.eraseAccountFiles(dir, { keys.toList() }) { if (it != stuck) keys -= it }
        assertFalse("one key is left", erase())
        stuck = ""
        assertTrue(erase())
        assertEquals(others.map { it.name }.toSet(), dir.list()!!.toSet())
        assertEquals("what is owed to the server stays", 2, keys.size)
        assertTrue(keys.none { ".chat." in it || ".e2ee." in it || ".session." in it })
    }

    @Test
    fun itIsOverOnlyWhenAllIsGone() {
        val marker = File(tmp.root, "remove")
        var works = false
        val removal = LocalRemoval(marker, { check(works); true })
        assertTrue("nothing was asked for", removal.finish())
        assertTrue(removal.record())
        assertFalse(removal.finish())
        assertTrue("still recorded after a restart", LocalRemoval(marker, { true }).recorded)
        works = true
        assertTrue(removal.finish())
        assertFalse(marker.exists())
    }
}

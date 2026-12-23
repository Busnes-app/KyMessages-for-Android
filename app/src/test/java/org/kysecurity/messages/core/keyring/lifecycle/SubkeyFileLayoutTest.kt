package org.kysecurity.messages.core.keyring.lifecycle

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.util.UUID

/** Invariant 4 on the real file layout: each save owns its files, the pointer flips atomically, crashes recover. */
class SubkeyFileLayoutTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private class Aliases : SubkeyAliases {
        val live = LinkedHashSet<String>()
        var legacyDeleted = 0
        var legacyPresent = false
        var failDelete = false
        var failLegacyDelete = false
        override fun delete(ownerId: String) {
            if (!failDelete) live.remove(ownerId)
        }
        override fun ownerIds(): List<String> = live.toList()
        override fun deleteLegacy() {
            legacyDeleted++
            if (!failLegacyDelete) legacyPresent = false
        }
        override fun hasLegacyAlias(): Boolean = legacyPresent
    }

    private class Crash : RuntimeException()

    private val aliases = Aliases()
    private fun id() = UUID.randomUUID().toString()
    private fun dir(): File = tmp.root
    private fun names() = dir().list()!!.sorted()

    /** A save as the store makes it: its alias exists before the prompt, its files only at commit. */
    private fun save(layout: SubkeyFileLayout, record: Byte): String {
        val owner = id()
        aliases.live += owner
        layout.commit(owner, byteArrayOf(record), byteArrayOf(record, record))
        return owner
    }

    @Test
    fun commitSwitchesTheActiveOwnerAndDeletesTheOldOne() {
        val layout = SubkeyFileLayout(dir(), aliases)
        val a = save(layout, 1)
        val b = save(layout, 2)
        assertEquals(b, layout.activeOwner())
        assertArrayEquals(byteArrayOf(2, 2), layout.readActive()!!.third)
        assertEquals(setOf(b), aliases.live)
        assertTrue(names().none { it.contains(a) })
    }

    @Test
    fun crashBetweenArtifactWriteAndPointerWriteRecoversToTheOldSave() {
        val old = save(SubkeyFileLayout(dir(), aliases), 1)
        val newOwner = id()
        aliases.live += newOwner
        val crashing = SubkeyFileLayout(dir(), aliases) { if (it == SubkeyFileLayout.AFTER_ARTIFACTS) throw Crash() }
        runCatching { crashing.commit(newOwner, byteArrayOf(9), byteArrayOf(9, 9)) }

        val restarted = SubkeyFileLayout(dir(), aliases)
        restarted.reconcile()
        assertEquals(old, restarted.activeOwner())
        assertArrayEquals(byteArrayOf(1, 1), restarted.readActive()!!.third)
        assertTrue("the half-written save is gone", names().none { it.contains(newOwner) })
        assertEquals(setOf(old), aliases.live)
    }

    @Test
    fun crashRightAfterThePointerWriteRecoversToTheNewSave() {
        val old = save(SubkeyFileLayout(dir(), aliases), 1)
        val newOwner = id()
        aliases.live += newOwner
        val crashing = SubkeyFileLayout(dir(), aliases) { if (it == SubkeyFileLayout.AFTER_POINTER) throw Crash() }
        runCatching { crashing.commit(newOwner, byteArrayOf(9), byteArrayOf(9, 9)) }

        val restarted = SubkeyFileLayout(dir(), aliases)
        restarted.reconcile()
        assertEquals(newOwner, restarted.activeOwner())
        assertArrayEquals(byteArrayOf(9, 9), restarted.readActive()!!.third)
        assertTrue(names().none { it.contains(old) })
        assertEquals(setOf(newOwner), aliases.live)
    }

    @Test
    fun crashMidPromptLeavesOnlyAnOrphanAliasThatReconcileDeletes() {
        val active = save(SubkeyFileLayout(dir(), aliases), 1)
        aliases.live += id() // the process died while the prompt was open
        SubkeyFileLayout(dir(), aliases).reconcile()
        assertEquals(setOf(active), aliases.live)
    }

    @Test
    fun aStaleDiscardNeverDeletesTheActiveSave() {
        val layout = SubkeyFileLayout(dir(), aliases)
        val active = save(layout, 1)
        layout.discard(active)
        assertEquals(active, layout.activeOwner())
        assertTrue(active in aliases.live)

        val stale = id()
        aliases.live += stale
        layout.discard(stale)
        assertEquals(setOf(active), aliases.live)
    }

    @Test
    fun pointerToMissingFilesIsTreatedAsNoCache() {
        val layout = SubkeyFileLayout(dir(), aliases)
        val active = save(layout, 1)
        File(dir(), "${SubkeyFileLayout.PREFIX}$active.bin").delete()
        assertNull(layout.readActive())
        layout.reconcile()
        assertNull(layout.activeOwner())
        assertTrue(aliases.live.isEmpty())
    }

    @Test
    fun wipeDeletesEverySaveAndLegacyFiles() {
        val layout = SubkeyFileLayout(dir(), aliases)
        save(layout, 1)
        aliases.live += id()
        File(dir(), "keyring-subkey.bin").writeBytes(byteArrayOf(1))
        assertTrue(layout.wipe())
        assertNull(layout.activeOwner())
        assertTrue(aliases.live.isEmpty())
        assertTrue(names().isEmpty())
        assertTrue(aliases.legacyDeleted > 0)
    }

    @Test
    fun wipeReturnsFalseWhenAliasOrLegacyAliasSurvives() {
        val layout = SubkeyFileLayout(dir(), aliases)
        save(layout, 1)
        aliases.legacyPresent = true
        aliases.failDelete = true
        org.junit.Assert.assertFalse("surviving owner alias must fail wipe verification", layout.wipe())

        aliases.failDelete = false
        aliases.legacyPresent = true
        aliases.failLegacyDelete = true
        org.junit.Assert.assertFalse("surviving legacy alias must fail wipe verification", layout.wipe())

        aliases.failLegacyDelete = false
        assertTrue("once all aliases and files are deleted, wipe returns true", layout.wipe())
        assertTrue(aliases.live.isEmpty())
        assertTrue(names().isEmpty())
    }
}

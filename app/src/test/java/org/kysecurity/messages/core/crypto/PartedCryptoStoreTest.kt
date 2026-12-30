package org.kysecurity.messages.core.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.io.IOException
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class PartedCryptoStoreTest {
    @get:Rule val tmp = TemporaryFolder()
    private val key = SecretKeySpec(ByteArray(32) { 7 }, "AES")
    private lateinit var dir: File

    @Before fun setUp() { dir = tmp.newFolder("e2ee") }

    // The same form as KeystoreCipher: the IV's length, the IV, the ciphertext.
    private fun seal(plain: ByteArray, aad: ByteArray): ByteArray {
        val iv = ByteArray(12).also(SecureRandom()::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        return byteArrayOf(12) + iv + cipher.doFinal(plain)
    }

    private fun open(sealed: ByteArray, aad: ByteArray): ByteArray {
        val buffer = ByteBuffer.wrap(sealed)
        require(buffer.get().toInt() == 12) { "Invalid IV length" }
        val iv = ByteArray(12).also(buffer::get)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        return cipher.doFinal(ByteArray(buffer.remaining()).also(buffer::get))
    }

    private fun store(files: StoreFiles = StoreFiles.Disk, name: String = NAME, at: File = dir) =
        PartedCryptoStore(at, name, name, ::seal, ::open, files)

    private val root get() = File(dir, "$NAME.state.sealed")
    private fun parts(at: File = dir) = at.listFiles().orEmpty().filter { "$NAME.part." in it.name }.sortedBy { it.name }

    private fun session(index: Int, step: Int = 0) =
        InboundRoomSession("pickle-$index-$step", "room-${index % 7}", "u", "d", "k", step.toLong(), index % 2 == 0)

    private fun keyOf(index: Int) = "room-${index % 7}\nsender\nsession-$index"

    /** Everything the store holds, as one comparable value. */
    private fun contentOf(snapshot: CryptoSnapshot) = listOf(
        snapshot.deviceId, snapshot.accountPickle, snapshot.outboundSessions.toMap(), snapshot.pinsMarks.toMap(),
        HashMap(snapshot.inboundSessions), HashMap(snapshot.backupCovers), snapshot.backupQueue.toSet(),
        snapshot.backupRefused.toSet(), snapshot.backupRefill.toSet(), snapshot.seenIndices.toMap(),
    )

    private fun example(keys: Int = 600) = CryptoSnapshot(deviceId = "dev-0", accountPickle = "account-0").apply {
        for (i in 0 until keys) inboundSessions[keyOf(i)] = session(i)
        for (i in 0 until keys step 50) backupCovers[keyOf(i)] = session(i, 9)
        for (i in 0 until keys step 40) backupQueue += keyOf(i)
        seenIndices["slot"] = "message"
        pinsMarks["u"] = 4
    }

    /** The file of an earlier version. */
    private fun writeFirstFormat(snapshot: CryptoSnapshot, at: File = dir) = File(at, "$NAME.state.sealed").writeBytes(
        seal(snapshot.toJsonString().toByteArray(), "org.kysecurity.messages/e2ee-state/v1/$NAME".toByteArray()),
    )

    /** One of everything a save can do: a key changed, one added, one removed, a cover, the lists, the state. */
    private fun change(snapshot: CryptoSnapshot) = snapshot.apply {
        deviceId = "dev-1"
        accountPickle = "account-1"
        inboundSessions[keyOf(3)] = session(3, 1)
        inboundSessions["new\nkey\nhere"] = session(1, 1)
        inboundSessions.remove(keyOf(5))
        backupCovers.remove(keyOf(50))
        backupQueue += "new\nkey\nhere"
        pinsMarks["u"] = 5
    }

    /** The process ends in step [last]: with [half], a file it was creating is only partly there. */
    private class Stopping(private val last: Int, private val half: Boolean) : StoreFiles {
        class Stopped : Error()
        var steps = 0
        val stopped get() = steps > last

        private fun step(at: () -> Unit = {}, action: () -> Unit) {
            if (stopped) throw Stopped()
            if (steps++ == last) {
                at()
                throw Stopped()
            }
            action()
        }

        override fun create(file: File, bytes: ByteArray) = step(
            { if (half) file.writeBytes(bytes.copyOf(bytes.size / 2)) },
        ) { StoreFiles.Disk.create(file, bytes) }

        override fun syncDir(of: File) = step { StoreFiles.Disk.syncDir(of) }
        override fun move(from: File, to: File) = step { StoreFiles.Disk.move(from, to) }
        override fun delete(file: File) = step { StoreFiles.Disk.delete(file) }
    }

    /**
     * Runs [action] on a copy of the store again and again, stopping it one file step later each time, and
     * gives what is there afterwards to [check]. Ends once it ran through.
     */
    private fun stopEverywhere(action: (PartedCryptoStore) -> Unit, check: (File) -> Unit): Int {
        for (half in listOf(false, true)) {
            var last = 0
            while (true) {
                val at = File(tmp.root, "stopped-$half-$last").also { dir.copyRecursively(it) }
                val files = Stopping(last, half)
                try {
                    action(store(files, at = at))
                } catch (_: Stopping.Stopped) {
                }
                check(at)
                at.deleteRecursively()
                if (!files.stopped) break
                last++
            }
            if (half) return last
        }
        error("unreachable")
    }

    private fun assertNoLeftovers(at: File) {
        val before = at.list().orEmpty().toSet()
        val named = store(at = at).load().let { contentOf(it); at.list().orEmpty().toSet() }
        assertEquals(before, named)
        assertFalse(named.any { it.endsWith(".tmp") })
    }

    @Test
    fun aStoreGivesBackWhatWasSaved() {
        store().save(example())
        assertEquals(contentOf(example()), contentOf(store().load()))
        val snapshot = store().load()
        assertEquals(600, snapshot.inboundSessions.size)
        assertNull(snapshot.inboundSessions["none"])
    }

    @Test
    fun nothingStoredIsAnEmptyState() {
        assertEquals(contentOf(CryptoSnapshot()), contentOf(store().load()))
        assertEquals(emptyList<String>(), dir.list().orEmpty().toList())
    }

    @Test
    fun aSaveWritesOnlyWhatChangedAndALoadReadsNoKeys() {
        store().save(example())
        var opened = 0
        var created = 0
        val counting = object : StoreFiles by StoreFiles.Disk {
            override fun create(file: File, bytes: ByteArray) { created++; StoreFiles.Disk.create(file, bytes) }
        }
        val store = PartedCryptoStore(dir, NAME, NAME, ::seal, { sealed, aad -> opened++; open(sealed, aad) }, counting)

        val snapshot = store.load()
        assertEquals("the root and the lists", 2, opened)
        snapshot.deviceId = "other"
        store.save(snapshot)
        assertEquals("the root", 1, created)
        assertEquals(2, opened)

        snapshot.inboundSessions[keyOf(3)] = session(3, 1)
        store.save(snapshot)
        assertEquals("the root and one part", 3, created)
        assertEquals("the part that changed", 3, opened)
        assertEquals(session(3, 1), store().load().inboundSessions[keyOf(3)])
    }

    @Test
    fun whetherAKeyIsOnlyHereIsKnownWithoutReadingTheKeys() {
        fun saved(index: Int) = session(index).copy(verified = true)
        store().save(CryptoSnapshot().apply {
            for (i in 0 until 600) inboundSessions[keyOf(i)] = saved(i)
            for (i in 0 until 600 step 50) backupCovers[keyOf(i)] = saved(i)
        })
        var opened = 0
        val store = PartedCryptoStore(dir, NAME, NAME, ::seal, { sealed, aad -> opened++; open(sealed, aad) })

        val snapshot = store.load()
        val before = opened
        assertFalse(snapshot.hasKeysOnlyHere)
        assertEquals("no part was read", before, opened)

        snapshot.inboundSessions[keyOf(3)] = saved(3).copy(outside = true)
        assertTrue(snapshot.hasKeysOnlyHere)
        store.save(snapshot)
        assertTrue(snapshot.hasKeysOnlyHere)
        val again = store.load()
        val afterLoad = opened
        assertTrue(again.hasKeysOnlyHere)
        assertEquals(afterLoad, opened)

        again.inboundSessions[keyOf(3)] = saved(3).copy(outside = false)
        assertFalse(again.hasKeysOnlyHere)
        assertEquals("the one part that changed", afterLoad + 1, opened)
        store.save(again)
        assertFalse(store.load().hasKeysOnlyHere)

        val covered = store.load()
        covered.backupCovers[keyOf(50)] = saved(50).copy(verified = false)
        assertTrue(covered.hasKeysOnlyHere)
        store.save(covered)
        val beforeCover = opened
        val withCover = store.load()
        assertTrue("also a key kept beside another one", withCover.hasKeysOnlyHere)
        assertEquals("only the root", beforeCover + 1, opened)
        withCover.backupCovers.remove(keyOf(50))
        store.save(withCover)
        assertFalse(store.load().hasKeysOnlyHere)
    }

    @Test
    fun aStoreThatDoesNotSayWhetherAKeyIsOnlyHereIsRead() {
        val count = Regex(",\"(onlyHere|coversOnlyHere)\":\\d+|\"(onlyHere|coversOnlyHere)\":\\d+,")
        var left = 0
        val earlier = PartedCryptoStore(dir, NAME, NAME, { plain, aad ->
            val text = String(plain)
            left += count.findAll(text).count()
            seal(text.replace(count, "").toByteArray(), aad)
        }, ::open)
        fun keys(outside: Boolean) = CryptoSnapshot().apply {
            for (i in 0 until 20) inboundSessions[keyOf(i)] = session(i).copy(verified = true, outside = outside && i == 7)
        }
        earlier.save(keys(outside = false))
        assertEquals("both left out for each part", 2 * parts().size, left)
        assertFalse(store().load().hasKeysOnlyHere)
        store().clear()
        earlier.save(keys(outside = true))
        var opened = 0
        val store = PartedCryptoStore(dir, NAME, NAME, ::seal, { sealed, aad -> opened++; open(sealed, aad) })
        val snapshot = store.load()
        assertTrue(snapshot.hasKeysOnlyHere)
        snapshot.inboundSessions[keyOf(7)] = session(7).copy(verified = true, outside = false)
        assertFalse(snapshot.hasKeysOnlyHere)
        store.save(snapshot)
        opened = 0
        assertFalse(store.load().hasKeysOnlyHere)
        assertEquals("the next save has noted it", 1, opened)

        store().clear()
        earlier.save(keys(outside = false).apply { backupCovers[keyOf(7)] = session(7).copy(verified = false) })
        assertTrue("also a key kept beside another one", store().load().hasKeysOnlyHere)

        store().clear()
        earlier.save(keys(outside = false))
        val damaged = store().load()
        parts().forEach { it.writeBytes(ByteArray(it.length().toInt())) }
        assertTrue("what can't be read may be only here", damaged.hasKeysOnlyHere)
    }

    @Test
    fun aSaveStoppedAnywhereLeavesTheOldStateOrTheNewOne() {
        store().save(example())
        val old = contentOf(example())
        val new = contentOf(change(example()))
        val seen = ArrayList<Any>()
        stopEverywhere({ store -> store.save(change(store.load())) }) { at ->
            val now = contentOf(store(at = at).load())
            assertTrue("neither the old state nor the new one", now == old || now == new)
            seen.add(now)
            assertNoLeftovers(at)
            // And it goes on from there.
            store(at = at).let { it.save(change(it.load())) }
            assertEquals(new, contentOf(store(at = at).load()))
        }
        assertTrue(old in seen && new in seen)
    }

    @Test
    fun aStoppedSaveNeverGoesBackBehindOneThatReturned() {
        val store = store()
        val snapshot = store.load()
        for (step in 1..5) {
            snapshot.outboundSessions.clear()
            snapshot.deviceId = "dev-$step"
            snapshot.inboundSessions[keyOf(1)] = session(1, step)
            store.save(snapshot)
            stopEverywhere({ s -> s.load().let { it.deviceId = "next"; it.inboundSessions[keyOf(1)] = session(1, 99); s.save(it) } }) { at ->
                val now = store(at = at).load()
                val index = now.inboundSessions.getValue(keyOf(1)).firstIndex
                assertTrue(now.deviceId == "dev-$step" && index == step.toLong() || now.deviceId == "next" && index == 99L)
            }
        }
    }

    @Test
    fun theFirstSaveStoppedAnywhereLeavesNothingOrAllOfIt() {
        stopEverywhere({ it.save(example(60)) }) { at ->
            val now = contentOf(store(at = at).load())
            assertTrue(now == contentOf(CryptoSnapshot()) || now == contentOf(example(60)))
            assertNoLeftovers(at)
        }
    }

    @Test
    fun theFileOfAnEarlierVersionIsMovedOverWhole() {
        writeFirstFormat(example())
        assertEquals(contentOf(example()), contentOf(store().load()))
        assertEquals("a root that names parts", 2.toByte(), root.readBytes().first())
        assertTrue(parts().isNotEmpty())
        assertEquals(contentOf(example()), contentOf(store().load()))
    }

    @Test
    fun aMoveStoppedAnywhereStartsAgainFromTheOldFile() {
        writeFirstFormat(example(60))
        val old = root.readBytes()
        var untouched = 0
        stopEverywhere({ it.load() }) { at ->
            val there = File(at, root.name).readBytes()
            if (there.first() == 2.toByte()) {
                assertEquals(contentOf(example(60)), contentOf(store(at = at).load()))
            } else {
                assertTrue("the old file is as it was", there.contentEquals(old))
                untouched++
            }
            assertEquals(contentOf(example(60)), contentOf(store(at = at).load()))
            assertNoLeftovers(at)
        }
        assertTrue(untouched > 10)
    }

    @Test
    fun theOldFileStaysIfWhatWasWrittenDoesNotReadBackTheSame() {
        writeFirstFormat(example())
        val old = root.readBytes()
        val damaging = object : StoreFiles by StoreFiles.Disk {
            var done = false
            override fun create(file: File, bytes: ByteArray) {
                if (!done && ".part." in file.name) { bytes[bytes.size - 1] = (bytes.last() + 1).toByte(); done = true }
                StoreFiles.Disk.create(file, bytes)
            }
        }
        assertThrows(Exception::class.java) { store(damaging).load() }
        assertTrue(root.readBytes().contentEquals(old))
        assertEquals(contentOf(example()), contentOf(store().load()))
    }

    @Test
    fun theOldFileIsNotWrittenOverBeforeItWasRead() {
        writeFirstFormat(example())
        assertThrows(IOException::class.java) { store().save(CryptoSnapshot()) }
        assertEquals(contentOf(example()), contentOf(store().load()))
    }

    @Test
    fun aBackupFileOfAnEarlierVersionIsReadFirst() {
        writeFirstFormat(example())
        root.renameTo(File(dir, "$NAME.state.sealed.bak"))
        root.writeText("half written")
        assertEquals(contentOf(example()), contentOf(store().load()))
        assertFalse(File(dir, "$NAME.state.sealed.bak").exists())
    }

    @Test
    fun aBackupFileOfAnEarlierVersionDoesNotComeBackAfterClearing() {
        val backup = File(dir, "$NAME.state.sealed.bak")
        for (withStore in listOf(false, true)) {
            writeFirstFormat(example())
            root.renameTo(backup)
            val old = backup.readBytes()
            if (withStore) {
                backup.delete()
                store().save(example())
                backup.writeBytes(old)
            }
            store().clear()
            assertEquals(emptyList<File>(), dir.listFiles().orEmpty().toList())
            assertEquals(contentOf(CryptoSnapshot()), contentOf(store().load()))
        }
    }

    @Test
    fun anEarlierVersionRefusesTheNewStore() {
        store().save(example())
        val aad = "org.kysecurity.messages/e2ee-state/v1/$NAME".toByteArray()
        assertThrows(IllegalArgumentException::class.java) { open(root.readBytes(), aad) }
        assertThrows(GeneralSecurityException::class.java) { open(root.readBytes().drop(1).toByteArray(), aad) }
    }

    private fun assertRefused(reading: () -> Unit) {
        assertThrows(CryptoStoreDamagedException::class.java) { reading() }
    }

    @Test
    fun aMissingPartIsRefusedAndNothingIsWrittenOverIt() {
        store().save(example())
        for (part in parts()) {
            val bytes = part.readBytes()
            part.delete()
            assertRefused { store().load() }
            part.writeBytes(bytes)
        }
        val loaded = store().load()
        parts().forEach { it.delete() }
        assertRefused { loaded.inboundSessions[keyOf(1)] }
        assertRefused { loaded.inboundSessions.size }
        assertRefused { loaded.inboundSessions[keyOf(1)] = session(1, 1) }
    }

    @Test
    fun aDamagedPartIsRefused() {
        store().save(example())
        for (part in parts().take(20) + parts().last()) {
            val bytes = part.readBytes()
            part.writeBytes(bytes.copyOf().also { it[it.size / 2] = (it[it.size / 2] + 1).toByte() })
            assertRefused { contentOf(store().load()) }
            part.writeBytes(bytes)
        }
    }

    @Test
    fun swappedPartsAreRefused() {
        store().save(example())
        val (one, two) = parts().take(2)
        val bytes = one.readBytes()
        one.writeBytes(two.readBytes())
        two.writeBytes(bytes)
        assertRefused { contentOf(store().load()) }
    }

    @Test
    fun anOlderPartIsRefused() {
        val store = store()
        store.save(example())
        val before = parts().associate { it.name to it.readBytes() }
        store.save(store.load().apply { inboundSessions[keyOf(3)] = session(3, 1) })
        val replaced = before.keys - parts().map { it.name }.toSet()
        assertEquals(1, replaced.size)
        val bucket = replaced.single().substringAfter(".part.").substringBefore('.')
        parts().single { it.name.startsWith("$NAME.part.$bucket.") }.writeBytes(before.getValue(replaced.single()))
        assertRefused { contentOf(store().load()) }
    }

    @Test
    fun aChangeStoredBesideOthersLeavesThemForTheNextSave() {
        val store = store()
        // The first time there is no store yet, and so no buckets.
        for (round in 0..1) {
            val mine = store.load()
            mine.inboundSessions[keyOf(50 + round)] = session(50 + round, 1)
            mine.takenOff = "mine$round"
            store.saveBeside(mine) { it.signedAgainFor = "beside$round" }

            val between = store().load()
            assertEquals("beside$round", between.signedAgainFor)
            assertFalse(keyOf(50 + round) in between.inboundSessions)
            assertNotEquals("mine$round", between.takenOff)
            assertEquals("beside$round", mine.signedAgainFor)
            assertTrue(store.isCurrent(mine))

            store.save(mine)
            val after = store().load()
            assertEquals("beside$round", after.signedAgainFor)
            assertEquals("mine$round", after.takenOff)
            assertEquals(session(50 + round, 1), after.inboundSessions[keyOf(50 + round)])
            assertEquals(1 + round, after.inboundSessions.size)
        }
    }

    @Test
    fun aChangeBesideAnOldSnapshotIsRefused() {
        val store = store()
        store.save(example())
        val old = store.load()
        store.save(store.load().apply { takenOff = "newer" })
        assertThrows(IOException::class.java) { store.saveBeside(old) { it.signedAgainFor = "beside" } }
        assertNotEquals("beside", old.signedAgainFor)
        assertNotEquals("beside", store().load().signedAgainFor)
        assertThrows(IOException::class.java) { store.save(old) }
    }

    @Test
    fun thePartsOfAnotherAccountAreRefused() {
        store().save(example())
        store(name = "other").save(example())
        val foreign = dir.listFiles().orEmpty().filter { it.name.startsWith("other.part.b") }.associateBy { it.name.split('.')[2] }
        val swapped = parts().filter { it.name.split('.')[2] in foreign }
        assertTrue(swapped.isNotEmpty())
        for (part in swapped) foreign.getValue(part.name.split('.')[2]).copyTo(part, overwrite = true)
        assertRefused { contentOf(store().load()) }
        File(dir, "other.state.sealed").copyTo(root, overwrite = true)
        assertThrows(GeneralSecurityException::class.java) { store().load() }
    }

    @Test
    fun partsWithoutARootAreRefused() {
        store().save(example())
        root.delete()
        assertRefused { store().load() }
        assertTrue(parts().isNotEmpty())
    }

    @Test
    fun aStateReadBeforeAnotherSaveIsNotWritten() {
        store().save(example())
        val changes = listOf<(CryptoSnapshot) -> Unit>(
            { it.outboundSessions.clear() },
            { it.pinsMarks["u"] = 9 },
            { it.inboundSessions[keyOf(1)] = session(1, 1) },
        )
        for (change in changes) for (sameInstance in listOf(true, false)) {
            val store = store()
            val earlier = store.load().apply { deviceId = "earlier" }
            assertTrue(store.isCurrent(earlier))
            val between = if (sameInstance) store else store()
            val newer = between.load().also(change).also { it.deviceId += "+" }
            val expected = contentOf(newer)
            between.save(newer)
            assertTrue(between.isCurrent(newer))
            assertFalse(store.isCurrent(earlier))
            for (writer in listOf(store, store())) assertThrows(IOException::class.java) { writer.save(earlier) }
            assertThrows(IOException::class.java) { store.save(example()) }
            assertEquals(expected, contentOf(store().load()))
            assertNoLeftovers(dir)
        }
        val earlier = store().load()
        store().clear()
        assertThrows(IOException::class.java) { store().save(earlier) }
        assertEquals(emptyList<File>(), dir.listFiles().orEmpty().toList())
    }

    @Test
    fun aKeyThatWasReadIsNotGivenOutOnceItsPartIsGone() {
        store().save(example())
        val snapshot = store().load()
        assertEquals(session(1), snapshot.inboundSessions[keyOf(1)])
        parts().forEach { it.delete() }
        assertRefused { snapshot.inboundSessions[keyOf(1)] }
        assertRefused { snapshot.inboundSessions.containsKey(keyOf(1)) }
    }

    /** Neither a save nor a later read may rely on a root that may be gone after a power cut. */
    @Test
    fun aRootThatMayNotBeOnDiskIsSyncedBeforeAnythingReliesOnIt() {
        store().save(example())
        var refuse = false
        var synced = 0
        val files = object : StoreFiles by StoreFiles.Disk {
            override fun syncDir(of: File) {
                if (refuse) throw IOException("no sync")
                synced++
            }
        }
        val store = store(files)
        // Changes no part, so the only sync is the one after the root was replaced.
        val changed = store.load().apply { deviceId = "changed" }
        refuse = true
        assertThrows(IOException::class.java) { store.save(changed) }
        assertFalse(store.isCurrent(changed))
        assertThrows(IOException::class.java) { store.load() }
        assertThrows(IOException::class.java) { store(files).load() }
        refuse = false
        synced = 0
        val now = store(files).load()
        assertEquals("changed", now.deviceId)
        assertEquals(1, synced)
        store.load()
        assertEquals("once is enough", 1, synced)
        assertEquals(contentOf(example())[1], contentOf(now)[1])
    }

    @Test
    fun aFolderThatCannotBeSyncedIsNotTakenForSynced() {
        assertThrows(IOException::class.java) { StoreFiles.Disk.syncDir(File(dir, "missing/file")) }
        StoreFiles.Disk.syncDir(File(dir, "file"))
    }

    @Test
    fun whatFailedSavesLeftGoesWithTheNextOne() {
        store().save(example())
        var refuse = false
        val store = store(object : StoreFiles by StoreFiles.Disk {
            override fun move(from: File, to: File) = if (refuse) throw IOException("full") else StoreFiles.Disk.move(from, to)
        })
        val snapshot = store.load().apply { inboundSessions[keyOf(1)] = session(1, 1) }
        val before = parts().size
        refuse = true
        repeat(3) {
            assertThrows(IOException::class.java) { store.save(snapshot) }
            assertEquals("only what the last one left", before + 1, parts().size)
        }
        refuse = false
        store.save(snapshot)
        assertNoLeftovers(dir)
        assertEquals(session(1, 1), store().load().inboundSessions[keyOf(1)])
    }

    @Test
    fun whichPartAKeyIsInDiffersFromStoreToStore() {
        fun together(name: String): Set<Set<String>> {
            val at = File(tmp.root, name).apply { mkdirs() }
            store(at = at).save(example(60))
            val stored = store(at = at).load().inboundSessions
            assertEquals(contentOf(example(60)), contentOf(store(at = at).load()))
            return stored.keys.groupBy((stored as RoomKeyMap).stored::bucketOf).values.map { it.toSet() }.toSet()
        }
        assertNotEquals(together("one"), together("two"))
    }

    @Test
    fun keysAreChangedAndRemovedWhileWalkingThem() {
        store().save(example(100))
        val snapshot = store().load()
        val walk = snapshot.inboundSessions.entries.iterator()
        while (walk.hasNext()) {
            val entry = walk.next()
            if (entry.value.verified) walk.remove() else entry.setValue(entry.value.copy(firstIndex = 3))
        }
        val expected = (1 until 100 step 2).associate { keyOf(it) to session(it).copy(firstIndex = 3) }
        assertEquals(expected, HashMap(snapshot.inboundSessions))
        store().save(snapshot)
        assertEquals(expected, HashMap(store().load().inboundSessions))
    }

    @Test
    fun clearingLeavesNoFileAndStoppedAnywhereNoBrokenStore() {
        store().save(example(60))
        File(dir, "other.state.sealed").writeText("another account")
        stopEverywhere({ it.clear() }) { at ->
            val now = contentOf(store(at = at).load())
            assertTrue(now == contentOf(example(60)) || now == contentOf(CryptoSnapshot()))
        }
        store().clear()
        assertEquals(listOf("other.state.sealed"), dir.list().orEmpty().toList())
    }

    private companion object {
        const val NAME = "ab12"
    }
}

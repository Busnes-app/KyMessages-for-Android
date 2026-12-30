package org.kysecurity.messages.core.chat

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import org.kysecurity.messages.core.crypto.MessageVersion

/** The rules of `edit_versions.json`, KyMessages-Native `agent-skill/tests`; `ChatEngineTest` runs its `opens`. */
class EditVersionsTest {
    private val vectors = JSONObject(
        requireNotNull(javaClass.getResourceAsStream("/edits/edit_versions.json")).use { it.readBytes().toString(Charsets.UTF_8) },
    )

    private fun each(part: String, count: Int, run: (String, JSONObject) -> Unit) {
        val rows: JSONArray = vectors.getJSONArray(part)
        assertEquals(part, count, rows.length())
        for (i in 0 until rows.length()) rows.getJSONObject(i).let { run("$part $i ${it.optString("name")}", it) }
    }

    private fun JSONObject.version() = MessageVersion(optLong("revision", 0L), getString("hash"))
        .let { if (it.revision == 0L) MessageVersion.ORIGINAL else it }

    private fun JSONObject.kept() = optJSONObject("kept")?.version()

    @Test
    fun aVersionIsItsNumberAndTheHashOfItsCiphertext() {
        each("hashes", 4) { name, v ->
            assertEquals(name, MessageVersion(1, v.getString("sha256")), MessageVersion.of(1, v.getString("ciphertext")))
            assertEquals(name, MessageVersion.ORIGINAL, MessageVersion.of(0, v.getString("ciphertext")))
        }
        each("revisions", 10) { name, v ->
            val revision = MessageVersion.revisionIn(JSONObject("""{"revision":${v.getString("json")}}""").opt("revision"))
            assertEquals("$name ${v.getString("json")}", v.getBoolean("valid"), revision != null)
        }
        each("originals", 27) { name, v ->
            assertEquals("$name ${v.opt("original")}", v.getBoolean("valid"), Provenance.parse(v.opt("original")?.toString()) != null)
        }
    }

    @Test
    fun aNewEditIsNumberedPastWhatItWasMadeFromAndTheNewestOneShown() = each("next", 6) { name, v ->
        val kept = if (v.isNull("kept")) null else MessageVersion(v.getLong("kept"), "00")
        val next = { MessageVersion.next(kept, v.getLong("shown")) }
        if (v.isNull("next")) assertThrows(name, IllegalStateException::class.java) { next() } else assertEquals(name, v.getLong("next"), next())
    }

    @Test
    fun anOlderVersionIsNeverShownAfterANewerOne() = each("sequences", 11) { name, v ->
        var kept: MessageVersion? = null
        val steps = v.getJSONArray("steps")
        for (i in 0 until steps.length()) {
            val step = steps.getJSONObject(i)
            val shown = step.optBoolean("complete", true) && MessageVersion.mayShow(kept, step.version())
            assertEquals("$name, step $i", step.getBoolean("shown"), shown)
            if (shown) kept = MessageVersion.keptAfter(kept, step.version(), step.getBoolean("proven"))
            assertEquals("$name, step $i", step.kept(), kept)
        }
    }

    private fun copy(v: JSONObject, body: String, editedAtMs: Long, backup: Boolean) = CachedMessage(
        id = "m1", roomId = "rm_1", seq = 1, senderId = "usr_alice", senderName = "Alice", body = body, replyToId = null,
        createdAtMs = 1, editedAtMs = editedAtMs, state = DecryptState.DECRYPTED,
        authenticated = v.getBoolean("proven") && !backup, restoredFromBackup = v.getBoolean("proven") && backup,
        version = v.version(),
    )

    /** The server's times and the kind of proof decide nothing. */
    private val stays = { name: String, v: JSONObject ->
        for ((held, incoming) in listOf(1L to 2L, 2L to 1L)) for (backup in listOf(false, true)) {
            val a = copy(v.getJSONObject("held"), "held", held, backup)
            val b = copy(v.getJSONObject("incoming"), "incoming", incoming, !backup)
            assertEquals("$name, $held, $backup", v.getString("stays"), if (b.replaces(a)) b.body else a.body)
        }
    }

    @Test
    fun ofTwoOpenedCopiesTheProvenThenTheNewerOneStays() {
        each("list", 9, stays)
        each("late", 3, stays)
        val same = copy(JSONObject("""{"revision":2,"hash":"aa","proven":true}"""), "same", 5, false)
        assertEquals(true, same.copy(editedAtMs = 5).replaces(same))
        assertEquals(false, same.copy(editedAtMs = 4).replaces(same))
    }

    @Test
    fun aStoredTextIsComparedWithTheNewestVersionShown() = each("index", 8) { name, v ->
        val held = v.optJSONObject("held")?.version() ?: MessageVersion.ORIGINAL
        assertEquals(name, v.getBoolean("shown"), MessageVersion.mayShow(v.kept(), held))
    }

    @Test
    fun theCacheKeepsTheVersionAndReadsAMessageWithoutOneAsTheOriginal() {
        val m = copy(JSONObject("""{"revision":7,"hash":"ab","proven":true}"""), "text", 2, false)
        val snap = ChatSnapshot().apply { messagesByRoom["rm_1"] = linkedMapOf("m1" to m) }
        assertEquals(m, ChatSnapshot.fromJsonString(snap.toJsonString()).messagesByRoom.getValue("rm_1").getValue("m1"))
        assertEquals(MessageVersion.ORIGINAL, m.tombstone().version)
        assertNull(m.tombstone().filesJson)
    }

    @Test
    fun aTextFromAKeyThatProvesNothingStaysUnprovenInTheCacheAndNeverReplacesAProvenOne() {
        val old = copy(JSONObject("""{"revision":1,"hash":"ab","proven":true}"""), "old", 1, true)
        val new = copy(JSONObject("""{"revision":9,"hash":"cd","proven":true}"""), "new", 2, true).copy(restoredUnproven = true)
        val snap = ChatSnapshot().apply { messagesByRoom["rm_1"] = linkedMapOf("m1" to new) }
        val back = ChatSnapshot.fromJsonString(snap.toJsonString()).messagesByRoom.getValue("rm_1").getValue("m1")
        assertEquals(new, back)
        assertEquals(listOf(true, false), listOf(old.proven, back.proven))
        assertEquals(listOf(false, true), listOf(back.replaces(old), old.replaces(back)))
    }
}

package org.kysecurity.messages.core.chat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Test
import org.kysecurity.messages.core.crypto.RoomMessageInner

/** The rules of `messageFiles` in KyMessages-Native `web/src/crypto/attachments.ts`. */
class MessageFilesTest {
    private fun edit(original: String?) = RoomMessageInner("rm_1", "edit", "new", messageId = "m1", originalJson = original)

    private fun files(inner: RoomMessageInner, attached: List<String> = emptyList()) =
        MessageFiles.of(inner, attached) { fail("no first envelope should be opened"); null }

    @Test
    fun anEditWithoutFilesNeverOpensAnOriginal() {
        val m = files(edit("""{"kind":"e5","ref":"ref_12345","files":0}"""), listOf("att_1"))!!
        assertEquals(Provenance.E5("ref_12345", 0), m.provenance)
        assertNull(m.filesJson)
        assertNull(m.note)
        assertEquals(Provenance.Legacy(listOf("att_1")), files(edit("""{"kind":"legacy","rows":["att_1"]}"""))!!.provenance)
    }

    @Test
    fun aMalformedOriginalIsADamagedMessage() {
        for (bad in listOf(
            "null", "7", "{}", """{"kind":"e5"}""", """{"kind":"e5","ref":"short","files":1}""",
            """{"kind":"e5","ref":"ref_12345","files":11}""", """{"kind":"e5","ref":"ref_12345","files":-1}""",
            """{"kind":"e5","ref":"ref_12345","files":"1"}""", """{"kind":"legacy","rows":"att_1"}""",
            """{"kind":"legacy","rows":["att_1","att_1"]}""", """{"kind":"legacy","rows":[1]}""",
        )) {
            assertNull(bad, files(edit(bad)))
        }
    }

    @Test
    fun anOlderEditVouchesForNoFiles() {
        for (old in listOf(null, """{"kind":"legacy"}""")) {
            val m = files(edit(old), listOf("att_1"))!!
            assertEquals(MessageFiles.UNVERIFIED, m.note)
            assertNull("not offered for editing again", m.provenance)
            assertNull(files(edit(old))!!.note)
        }
    }

    @Test
    fun aMessageSaysWhatAnEditOfItMustCarry() {
        fun of(type: String, filesJson: String?, ref: String?, attached: List<String> = emptyList()) =
            files(RoomMessageInner("rm_1", type, "x", ref = ref, filesJson = filesJson), attached)
        assertEquals(Provenance.E5("ref_12345", 0), of("text", "[]", "ref_12345")!!.provenance)
        assertEquals(Provenance.Legacy(emptyList()), of("text", null, null, listOf("att_1"))!!.provenance)
        assertEquals(Provenance.Legacy(listOf("att_1")), of("attachment", null, null, listOf("att_1"))!!.provenance)
        assertNull(of("reply", null, null, listOf("att_1"))!!.provenance)
        assertNotNull(of("reply", null, null)!!.provenance)
        assertNull("files without a sender ID", of("text", "[]", null))
        assertNull("a malformed file", of("attachment", "[{}]", "ref_12345"))
    }

    @Test
    fun provenanceSurvivesStorage() {
        for (p in listOf(Provenance.E5("ref_12345", 3), Provenance.Legacy(listOf("a", "b")), Provenance.Legacy(null))) {
            assertEquals(p, Provenance.parse(p.toJson().toString()))
        }
    }
}

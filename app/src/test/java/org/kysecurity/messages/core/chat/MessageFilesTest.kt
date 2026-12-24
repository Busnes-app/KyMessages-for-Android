package org.kysecurity.messages.core.chat

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Test
import org.kysecurity.messages.core.crypto.AttachmentBlobKind
import org.kysecurity.messages.core.crypto.AttachmentCipher
import org.kysecurity.messages.core.crypto.FileAttachmentDescriptor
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
        assertEquals("[]", m.filesJson)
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

    private fun descriptor(id: String, thumb: String? = null) =
        AttachmentCipher.encryptBlob("x".toByteArray(), AttachmentBlobKind.FILE).second.let {
            FileAttachmentDescriptor(it.copy(attachmentId = id), "$id.txt", "text/plain").toJson()
        }.apply { thumb?.let { put("thumb", preview(it)) } }

    private fun preview(id: String) = AttachmentCipher.encryptBlob("p".toByteArray(), AttachmentBlobKind.THUMB).second
        .copy(attachmentId = id).toJson().put("mime_type", "image/webp").put("width", 400).put("height", 1)

    private fun message(vararg files: JSONObject, listed: List<String>) = CachedMessage(
        "m1", "rm_1", 1, "usr_a", "A", "x", filesJson = JSONArray(files.toList()).toString(), serverAttachmentIds = listed,
    )

    @Test
    fun aFileIsShownOnlyWithItsServerRowAndSaidToBeMissingWithoutOne() {
        val two = arrayOf(descriptor("att_1", thumb = "att_t"), descriptor("att_2"))
        fun view(vararg listed: String) = message(*two, listed = listed.toList()).files()
        fun names(files: List<FileAttachmentDescriptor>) = files.map { it.name }

        view("att_1", "att_t", "att_2").let {
            assertEquals(listOf("att_1.txt", "att_2.txt"), names(it.sealed))
            assertEquals(FilesView(sealed = it.sealed), it)
        }
        view("att_2").let {
            assertEquals(listOf("att_2.txt"), names(it.sealed))
            assertEquals(listOf("att_1.txt"), names(it.missing))
        }
        // An empty list is no permission to show them all.
        assertEquals(listOf("att_1.txt", "att_2.txt"), names(view().missing))
        assertEquals(emptyList<FileAttachmentDescriptor>(), message(*two, listed = emptyList()).attachments())
        assertEquals(2, view("att_1", "att_2", "att_x", "att_y").unnamed)
        assertEquals(2, message(listed = listOf("att_x", "att_y")).files().unnamed)
    }

    @Test
    fun aPreviewThatRepeatsAnotherUploadDamagesTheMessage() {
        val raw = JSONArray().put(descriptor("att_1", thumb = "att_2")).put(descriptor("att_2")).toString()
        assertNull(files(RoomMessageInner("rm_1", "attachment", "x", ref = "ref_12345", filesJson = raw)))
    }

    @Test
    fun anOlderMessagesEditShowsTheUploadsItNamesAndCountsTheOthers() {
        fun view(rows: String, vararg listed: String): FilesView {
            val f = files(edit("""{"kind":"legacy","rows":$rows}"""), listed.toList())!!
            return CachedMessage(
                "m1", "rm_1", 1, "usr_a", "A", "new", filesJson = f.filesJson, filesNote = f.note, plainIds = f.plainIds,
                serverAttachmentIds = listed.toList(), serverAttachmentNames = mapOf("att_1" to "plan.pdf"),
            ).files()
        }
        assertEquals(FilesView(plain = listOf("plan.pdf")), view("""["att_1"]""", "att_1"))
        assertEquals(
            FilesView(plain = listOf("plan.pdf"), unnamed = 1, unreadable = MessageFiles.GONE, unreadableCount = 2),
            view("""["att_1","att_2","att_3"]""", "att_1", "att_x"),
        )
        assertEquals(FilesView(unnamed = 1), view("[]", "att_1"))
    }

    @Test
    fun aDeletedMessageKeepsNothingOfItsUploads() {
        val m = message(descriptor("att_1"), listed = listOf("att_1"))
            .copy(plainIds = listOf("att_1"), serverAttachmentNames = mapOf("att_1" to "plan.pdf"))
        val gone = m.tombstone()
        assertEquals(CachedMessage("m1", "rm_1", 1, "usr_a", "A", "", state = DecryptState.DELETED), gone)
        // One an earlier version of the app stored.
        val snap = ChatSnapshot().apply {
            messagesByRoom["rm_1"] = linkedMapOf("m1" to gone.copy(serverAttachmentIds = listOf("att_1")), "m2" to m.copy(id = "m2"))
        }
        // And one it stored with everything a deleted message must not keep.
        snap.messagesByRoom.getValue("rm_1")["m3"] = m.copy(id = "m3", state = DecryptState.DELETED, provenanceJson = "{}", rawOriginal = "x", rawEnvelope = "y")
        assertEquals(gone.copy(id = "m3"), ChatSnapshot.fromJsonString(snap.toJsonString()).messagesByRoom.getValue("rm_1")["m3"])
        val read = ChatSnapshot.fromJsonString(snap.toJsonString()).messagesByRoom.getValue("rm_1")
        assertEquals(gone, read["m1"])
        assertEquals(m.copy(id = "m2"), read["m2"])
    }

    @Test
    fun provenanceSurvivesStorage() {
        for (p in listOf(Provenance.E5("ref_12345", 3), Provenance.Legacy(listOf("a", "b")), Provenance.Legacy(null))) {
            assertEquals(p, Provenance.parse(p.toJson().toString()))
        }
    }
}

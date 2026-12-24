package org.kysecurity.messages.core.chat

import org.json.JSONArray
import org.json.JSONObject
import org.kysecurity.messages.core.crypto.AttachmentCipher
import org.kysecurity.messages.core.crypto.DecryptedMessageResult
import org.kysecurity.messages.core.crypto.RoomMessageInner

/**
 * What an edit says the message it edits holds (`original`): the sender's message ID and how many
 * files it was sent with, or a message from before encrypted files and the uploads it had. Read only
 * from the message's own envelope or its latest edit, never from the server's kept original.
 */
sealed interface Provenance {
    data class E5(val ref: String, val files: Int) : Provenance

    /** [rows] is null on an edit sealed before rows were named. */
    data class Legacy(val rows: List<String>?) : Provenance

    fun toJson(): JSONObject = when (this) {
        is E5 -> JSONObject().put("kind", "e5").put("ref", ref).put("files", files)
        is Legacy -> JSONObject().put("kind", "legacy").apply { rows?.let { put("rows", JSONArray(it)) } }
    }

    companion object {
        private val ID = Regex("^[A-Za-z0-9_-]{1,128}$")

        /** Null when malformed. */
        fun parse(raw: String?): Provenance? {
            val v = runCatching { JSONObject(raw ?: return null) }.getOrNull() ?: return null
            return when (v.opt("kind")) {
                "legacy" -> {
                    if (!v.has("rows")) return Legacy(null)
                    val rows = v.optJSONArray("rows") ?: return null
                    val ids = (0 until rows.length()).map { rows.opt(it) as? String ?: return null }
                    Legacy(ids).takeIf { ids.size <= MessageFiles.MAX_FILES && ids.toSet().size == ids.size && ids.all(ID::matches) }
                }
                "e5" -> {
                    val ref = v.opt("ref") as? String ?: return null
                    val files = AttachmentCipher.intIn(v.opt("files"), 0..MessageFiles.MAX_FILES) ?: return null
                    E5(ref, files).takeIf { MessageFiles.REF.matches(ref) }
                }
                else -> null
            }
        }
    }
}

/**
 * A message's files once it is opened, by the rules of the web client (`messageFiles` in
 * `web/src/crypto/attachments.ts`, KyMessages-Native e2ee design §5 "Inner provenance").
 *
 * An edit carries no file keys. Its files are in the message's first envelope, which the server keeps
 * as `original_body` and which must be the one the edit names. Anything withheld, substituted or
 * unverifiable reads as unavailable ([note]), never as fewer files.
 */
data class MessageFiles(
    val filesJson: String? = null,
    /** Uploads from before encrypted files that the message vouches for; the server must still list them. */
    val plainIds: List<String>? = null,
    /** Why the message's files can't be shown. */
    val note: String? = null,
    /** The first envelope didn't open, and may later: its key or an earlier one can still arrive. */
    val retry: Boolean = false,
    /** What an edit of this message must carry; null when it can't be edited safely. */
    val provenance: Provenance? = null,
) {
    companion object {
        const val MAX_FILES = 10
        internal val REF = Regex("^[A-Za-z0-9_-]{8,128}$")

        const val WAITING = "Waiting for the key to this message's files."
        const val GONE = "This message's files are not available."
        const val REPLACED = "This message's files were replaced or damaged, so they are not shown."
        const val UNVERIFIED = "This message was edited by an older version, so its files cannot be verified."

        /**
         * The files of [inner], or null when the message is damaged. [openOriginal] opens the server's
         * kept first envelope (null when it sent none); it is called only for an edit that names files.
         */
        fun of(
            inner: RoomMessageInner,
            attached: List<String>,
            openOriginal: (Provenance.E5) -> DecryptedMessageResult?,
        ): MessageFiles? {
            if (inner.type != "edit") {
                val raw = inner.filesJson
                    // From before encrypted files. A reply's envelope didn't say whether it carried any.
                    ?: return if (inner.type == "reply" && attached.isNotEmpty()) {
                        MessageFiles(plainIds = attached)
                    } else {
                        val rows = if (inner.type == "attachment") attached else emptyList()
                        MessageFiles(plainIds = attached, provenance = Provenance.Legacy(rows).takeIf { rows.size <= MAX_FILES })
                    }
                val ref = inner.ref?.takeIf(REF::matches) ?: return null
                val count = countFiles(raw) ?: return null
                return MessageFiles(filesJson = raw, provenance = Provenance.E5(ref, count))
            }
            val unverified = if (attached.isEmpty()) MessageFiles(filesJson = "[]") else MessageFiles(note = UNVERIFIED)
            if (inner.originalJson == null) return unverified
            return when (val prov = Provenance.parse(inner.originalJson) ?: return null) {
                is Provenance.Legacy -> if (prov.rows == null) unverified else MessageFiles(plainIds = prov.rows, provenance = prov)
                is Provenance.E5 ->
                    if (prov.files == 0) MessageFiles(filesJson = "[]", provenance = prov) else fromOriginal(prov, openOriginal(prov))
            }
        }

        /** The files an edit names, from its message's first envelope as [original] opened. */
        fun fromOriginal(prov: Provenance.E5, original: DecryptedMessageResult?): MessageFiles {
            val none = MessageFiles(provenance = prov)
            return when (original) {
                null -> none.copy(note = GONE)
                is DecryptedMessageResult.WaitingForKey -> none.copy(note = WAITING, retry = true)
                is DecryptedMessageResult.Failed -> none.copy(note = original.reason, retry = original.reason != REPLACED)
                is DecryptedMessageResult.Decrypted ->
                    if (refuseOriginal(prov, original.inner) == null) {
                        none.copy(filesJson = original.inner.filesJson)
                    } else {
                        none.copy(note = REPLACED)
                    }
            }
        }

        /** Why [inner] can't be the first envelope [prov] names, or null when it is that one. */
        fun refuseOriginal(prov: Provenance.E5, inner: RoomMessageInner): String? =
            REPLACED.takeUnless {
                inner.type != "edit" && inner.ref == prov.ref && inner.filesJson?.let(::countFiles) == prov.files
            }

        /** How many files [raw] lists, or null when one of them is malformed or repeated. */
        private fun countFiles(raw: String): Int? {
            val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return null
            if (arr.length() > MAX_FILES) return null
            val ids = HashSet<String>()
            for (i in 0 until arr.length()) {
                val file = arr.optJSONObject(i)?.let(AttachmentCipher::parseFileDescriptor) ?: return null
                if (!ids.add(file.blob.attachmentId)) return null
                if (file.thumbAttachmentId?.let(ids::add) == false) return null
            }
            return arr.length()
        }
    }
}

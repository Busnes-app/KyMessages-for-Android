package org.kysecurity.messages.core.crypto

import java.security.MessageDigest
import java.util.Base64

/**
 * Which version of a message a text is: the [revision] its sender sealed (0 for the original and for an
 * edit without a number) and the SHA-256 of its ciphertext, empty for revision 0. The rules are those of
 * `versionAfter` in the web's `records.ts`, fixed by `edit_versions.json`.
 */
data class MessageVersion(val revision: Long, val hash: String) {
    companion object {
        val ORIGINAL = MessageVersion(0L, "")
        const val MAX_REVISION = (1L shl 53) - 1

        /** Why a version older than one already shown isn't. */
        const val OLDER = "This is an older version of this message."

        fun of(revision: Long, ciphertext: String): MessageVersion {
            if (revision == 0L) return ORIGINAL
            val digest = MessageDigest.getInstance("SHA-256").digest(Base64.getDecoder().decode(ciphertext))
            return MessageVersion(revision, digest.joinToString("") { "%02x".format(it) })
        }

        /** A sealed `revision`: a whole number from 1 to [MAX_REVISION], or null. */
        fun revisionIn(value: Any?): Long? {
            val n = (value as? Number)?.toDouble() ?: return null
            return n.toLong().takeIf { it.toDouble() == n && it in 1..MAX_REVISION }
        }

        /** The record's key for a message: its number means nothing for another sender or room. */
        fun keyOf(roomId: String, senderId: String, messageId: String) = "$roomId\n$senderId\n$messageId"

        /** The number of a new edit, past the one it was [madeFrom] and the newest one shown. */
        fun next(kept: MessageVersion?, madeFrom: Long): Long {
            val next = maxOf(madeFrom, kept?.revision ?: 0L) + 1
            check(next <= MAX_REVISION) { "This message cannot be edited any more." }
            return next
        }

        /** Whether [v] may be shown once [kept] was. */
        fun mayShow(kept: MessageVersion?, v: MessageVersion): Boolean =
            kept == null || v.revision > kept.revision || (v.revision == kept.revision && v.hash >= kept.hash)

        /** What is kept after [v] was shown. One that isn't [proven] never counts as the newest. */
        fun keptAfter(kept: MessageVersion?, v: MessageVersion, proven: Boolean): MessageVersion? =
            if (v.revision > 0L && proven && mayShow(kept, v)) v else kept
    }
}

package org.kysecurity.messages.core.chat

/**
 * Separates a message's cryptographically authenticated sender identity ([verifiedId], bound to
 * the Olm/Megolm session) from the server-supplied display name ([unverifiedDisplayName], which
 * is unauthenticated metadata and must never be presented as verified).
 */
data class FormattedSender(
    val verifiedId: String,
    val unverifiedDisplayName: String?,
) {
    /**
     * Compact single-line representation for reply previews and search hits that always leads
     * with the authenticated [verifiedId] and appends any distinct server display name only as
     * secondary context.
     */
    fun inlineLabel(): String = if (unverifiedDisplayName != null) {
        "$verifiedId ($unverifiedDisplayName)"
    } else {
        verifiedId
    }
}

object SenderIdentityFormat {
    /** The same words as on the web. */
    const val UNKNOWN_SENDER = "Unknown sender"

    /** A name out of the directory ([CachedMessage.nameFromDirectory]) stands alone; without one the sender is unknown. */
    fun format(m: CachedMessage): FormattedSender =
        if (m.nameFromDirectory) FormattedSender(m.senderName.trim().ifEmpty { UNKNOWN_SENDER }, null) else format(m.senderId, m.senderName)

    private fun format(senderId: String, senderName: String): FormattedSender {
        val verified = senderId.trim()
        val unverified = senderName.trim().takeIf { it.isNotEmpty() && it != verified }
        return FormattedSender(verifiedId = verified, unverifiedDisplayName = unverified)
    }
}

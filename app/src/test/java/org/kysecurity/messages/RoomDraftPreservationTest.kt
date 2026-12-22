package org.kysecurity.messages

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RoomDraftPreservationTest {
    @Test
    fun pausePreservesDraftTextPendingRefAndPendingAttachmentWhileWipeClearsThem() {
        val app = KyMessagesApp()
        val attachment = PendingRoomAttachment(
            uriString = "content://org.kysecurity.messages.test/photo.jpg",
            displayName = "photo.jpg",
            replyToId = "msg-1",
            idempotencyKey = "idem-att-42",
        )
        val draft = RoomComposerDraft(
            text = "unsent message during outage",
            replyToId = "msg-1",
            replyToSenderName = "Alice",
            pendingRef = "idem-text-99",
            pendingAttachment = attachment,
        )
        app.updateRoomDraft("room-1", draft)
        assertEquals(draft, app.roomDrafts.value["room-1"])

        // Pause / unpublish clears active send jobs without discarding drafts or idempotency keys.
        app.clearInFlightUiState(clearDrafts = false)
        val afterPause = app.roomDrafts.value["room-1"]
        assertNotNull("draft must survive pause", afterPause)
        assertEquals("unsent message during outage", afterPause!!.text)
        assertEquals("idem-text-99", afterPause.pendingRef)
        assertEquals("idem-att-42", afterPause.pendingAttachment?.idempotencyKey)
        assertEquals("photo.jpg", afterPause.pendingAttachment?.displayName)

        // Dismissing only the pending attachment leaves the text draft intact.
        app.clearPendingRoomAttachment("room-1")
        assertNull(app.roomDrafts.value["room-1"]?.pendingAttachment)
        assertEquals("unsent message during outage", app.roomDrafts.value["room-1"]?.text)

        // Confirmed revocation / explicit sign-out wipes drafts completely.
        app.clearInFlightUiState(clearDrafts = true)
        assertTrue(app.roomDrafts.value.isEmpty())
    }
}

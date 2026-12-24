package org.kysecurity.messages

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.kysecurity.messages.storage.AuthMode
import org.kysecurity.messages.storage.StoredAccount

class RoomDraftPreservationTest {
    private fun account(userId: String) = StoredAccount(
        origin = "https://chat.example.test",
        pin = null,
        authMode = AuthMode.SESSION,
        userId = userId,
        username = userId,
        displayName = userId,
        role = "user",
        orgId = "",
        sessionToken = "tok-$userId",
        deviceName = "Android",
    )

    @Test
    fun pausePreservesDraftTextPendingRefAndPendingAttachmentWhileWipeClearsThem() {
        val app = KyMessagesApp()
        val acct = account("user-1")
        val scope = app.draftScopeFor(acct)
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
        app.updateRoomDraft(acct, "room-1", draft)
        assertEquals(draft, app.scopedRoomDrafts.value.draftsFor(scope)["room-1"])

        // Pause / unpublish clears active send jobs without discarding drafts or idempotency keys.
        app.clearInFlightUiState(clearDrafts = false)
        val afterPause = app.scopedRoomDrafts.value.draftsFor(scope)["room-1"]
        assertNotNull("draft must survive pause", afterPause)
        assertEquals("unsent message during outage", afterPause!!.text)
        assertEquals("idem-text-99", afterPause.pendingRef)
        assertEquals("idem-att-42", afterPause.pendingAttachment?.idempotencyKey)
        assertEquals("photo.jpg", afterPause.pendingAttachment?.displayName)

        // Another account sharing the exact same room-1 sees no draft from user-1.
        val otherAcct = account("user-2")
        assertTrue(app.scopedRoomDrafts.value.draftsFor(app.draftScopeFor(otherAcct)).isEmpty())

        // Dismissing only the pending attachment leaves the text draft intact.
        app.clearPendingRoomAttachment(acct, "room-1")
        assertNull(app.scopedRoomDrafts.value.draftsFor(scope)["room-1"]?.pendingAttachment)
        assertEquals("unsent message during outage", app.scopedRoomDrafts.value.draftsFor(scope)["room-1"]?.text)

        // Confirmed revocation / explicit sign-out wipes drafts completely.
        app.clearInFlightUiState(clearDrafts = true)
        assertTrue(app.scopedRoomDrafts.value.draftsFor(scope).isEmpty())
    }
}

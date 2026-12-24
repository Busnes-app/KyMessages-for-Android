package org.kysecurity.messages.core.chat

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy

/** Canonical `(origin, userId)` scope that owns in-memory room drafts and pending sends. */
data class DraftAccountScope(
    val origin: String,
    val userId: String,
) {
    companion object {
        fun of(origin: String, userId: String): DraftAccountScope =
            DraftAccountScope(KeyringOriginPolicy.normalizeOrigin(origin), userId)
    }
}

data class ScopedDraftState<T>(
    val owner: DraftAccountScope? = null,
    val draftsByRoom: Map<String, T> = emptyMap(),
) {
    fun draftsFor(scope: DraftAccountScope?): Map<String, T> =
        if (scope != null && owner == scope) draftsByRoom else emptyMap()
}

/**
 * Pure-Kotlin holder binding per-room drafts, reply targets, and pending attachment refs to a
 * single [DraftAccountScope] so switching accounts can never leak a draft across two accounts
 * that share the same room ID.
 */
class ScopedRoomDraftStore<T>(
    private val isEmpty: (T) -> Boolean,
) {
    private val lock = Any()
    private val _state = MutableStateFlow(ScopedDraftState<T>())
    val state: StateFlow<ScopedDraftState<T>> = _state.asStateFlow()
    private val attachmentRefs = HashMap<String, String>()

    fun currentOwner(): DraftAccountScope? = synchronized(lock) { _state.value.owner }

    fun draftsFor(scope: DraftAccountScope?): Map<String, T> = synchronized(lock) {
        _state.value.draftsFor(scope)
    }

    /**
     * Switches the active draft owner to [nextOwner]. If [nextOwner] differs from the previous
     * owner, all prior drafts and pending attachment refs are cleared immediately before the new
     * owner is published. Switching to the same owner preserves existing drafts.
     */
    fun switchOwner(nextOwner: DraftAccountScope?) {
        synchronized(lock) {
            val current = _state.value
            if (current.owner == nextOwner) return
            attachmentRefs.clear()
            _state.value = ScopedDraftState(owner = nextOwner, draftsByRoom = emptyMap())
        }
    }

    fun clearAll() {
        synchronized(lock) {
            attachmentRefs.clear()
            _state.value = ScopedDraftState(owner = _state.value.owner, draftsByRoom = emptyMap())
        }
    }

    fun update(scope: DraftAccountScope, roomId: String, transform: (T?) -> T?): Boolean = synchronized(lock) {
        val current = _state.value
        val activeOwner = current.owner
        if (activeOwner != null && activeOwner != scope) return@synchronized false
        val nextMap = current.draftsByRoom.toMutableMap()
        val updated = transform(nextMap[roomId])
        if (updated == null || isEmpty(updated)) {
            nextMap.remove(roomId)
        } else {
            nextMap[roomId] = updated
        }
        _state.value = ScopedDraftState(owner = scope, draftsByRoom = nextMap)
        true
    }

    fun getOrPutAttachmentRef(scope: DraftAccountScope, key: String, create: () -> String): String? = synchronized(lock) {
        val current = _state.value
        if (current.owner != null && current.owner != scope) return@synchronized null
        if (current.owner == null) {
            _state.value = ScopedDraftState(owner = scope, draftsByRoom = current.draftsByRoom)
        }
        attachmentRefs.getOrPut(key, create)
    }

    fun putAttachmentRef(scope: DraftAccountScope, key: String, ref: String): Boolean = synchronized(lock) {
        val current = _state.value
        if (current.owner != null && current.owner != scope) return@synchronized false
        if (current.owner == null) {
            _state.value = ScopedDraftState(owner = scope, draftsByRoom = current.draftsByRoom)
        }
        attachmentRefs[key] = ref
        true
    }

    fun removeAttachmentRef(scope: DraftAccountScope, key: String) {
        synchronized(lock) {
            if (_state.value.owner != scope) return
            attachmentRefs.remove(key)
        }
    }

    fun clearAttachmentRefs() {
        synchronized(lock) {
            attachmentRefs.clear()
        }
    }
}

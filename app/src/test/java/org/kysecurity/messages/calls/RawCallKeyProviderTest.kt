package org.kysecurity.messages.calls

import io.livekit.android.e2ee.E2EEManager
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Modifier

class RawCallKeyProviderTest {
    // syncRoomLocalSendKeyIndex can only move live sender cryptors to a rotated key index
    // through this private LiveKit map; a LiveKit bump that renames it must fail here.
    @Test
    fun liveKitStillHoldsSenderCryptorsInTheReflectedMap() {
        val field = E2EEManager::class.java.getDeclaredField(RawCallKeyProvider.FRAME_CRYPTORS_FIELD)
        assertTrue(Map::class.java.isAssignableFrom(field.type))
        assertTrue(!Modifier.isStatic(field.modifiers))
    }
}

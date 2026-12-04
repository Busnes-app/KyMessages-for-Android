package org.kysecurity.messages.core.calls

import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Verifies [CallFrameFormat] and [CallFrameCipher] against the checked-in `KyMessages-Native`
 * E6 PR 2 interop test vectors (`web/src/rtc/call-frame-vectors.json`), proving byte-for-byte
 * LiveKit FrameCryptor compatibility and fail-closed media boundaries.
 */
class CallFrameVectorsTest {

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0)
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    @Test
    fun checkedInInteropVectorsMatchByteForByteBothDirections() {
        val stream = requireNotNull(
            javaClass.classLoader?.getResourceAsStream("calls/call-frame-vectors.json"),
        ) { "Missing calls/call-frame-vectors.json test resource" }
        val root = JSONObject(stream.bufferedReader().use { it.readText() })
        assertEquals(CallFrameFormat.FRAME_SALT, root.getString("salt"))
        assertEquals(CallFrameFormat.KEY_BITS, root.getInt("key_bits"))
        assertEquals(CallFrameFormat.IV_BYTES, root.getInt("iv_bytes"))
        assertEquals(CallFrameFormat.KEY_RING, root.getInt("key_ring"))

        val vectors = root.getJSONArray("vectors")
        assertEquals(3, vectors.length())

        for (i in 0 until vectors.length()) {
            val v = vectors.getJSONObject(i)
            val name = v.getString("name")
            val kind = if (v.getString("kind") == "audio") CallMediaKind.AUDIO else CallMediaKind.VIDEO
            val frameType = when (v.optString("frame_type", "")) {
                "key" -> VideoFrameType.KEY
                "delta" -> VideoFrameType.DELTA
                "empty" -> VideoFrameType.EMPTY
                else -> null
            }
            val clearBytes = v.getInt("clear_bytes")
            val generation = v.getInt("generation")
            val keyIndex = v.getInt("key_index")
            val callKey = hexToBytes(v.getString("call_key"))
            val expectedFrameKey = v.getString("frame_key")
            val iv = hexToBytes(v.getString("iv"))
            assertEquals("IV must be ${CallFrameFormat.IV_BYTES} bytes for $name", CallFrameFormat.IV_BYTES, iv.size)
            val plaintext = hexToBytes(v.getString("plaintext"))
            val expectedFrame = hexToBytes(v.getString("frame"))

            assertEquals(name, clearBytes, CallFrameFormat.clearBytes(kind, frameType, plaintext.size))
            assertEquals(name, keyIndex, Math.floorMod(generation, CallFrameFormat.KEY_RING))

            val derived = CallFrameFormat.deriveFrameKey(callKey)
            assertEquals("derived frame key mismatch for $name", expectedFrameKey, bytesToHex(derived))

            // Encrypt with checked-in IV -> must equal checked-in LiveKit/PWA frame byte-for-byte.
            val sealed = CallFrameFormat.sealFrame(derived, generation, plaintext, clearBytes, iv)
            assertArrayEquals("sealed frame mismatch for $name", expectedFrame, sealed)

            // Decrypt checked-in vector frame -> must equal exact plaintext.
            val opened = CallFrameFormat.openFrame(
                keyForIndex = { idx -> if (idx == keyIndex) derived else null },
                frame = expectedFrame,
                clearBytes = clearBytes,
            )
            assertNotNull("failed to open vector frame for $name", opened)
            assertArrayEquals("opened plaintext mismatch for $name", plaintext, opened)

            // Stateful CallFrameCipher round-trips both ways (vector -> Android, Android -> vector).
            val androidReceiver = CallFrameCipher()
            androidReceiver.setPeerKey("p_web", generation, callKey)
            val fromVector = androidReceiver.decryptIncoming("p_web", kind, expectedFrame, frameType)
            assertArrayEquals("CallFrameCipher failed to open vector $name", plaintext, fromVector)

            val androidSender = CallFrameCipher()
            androidSender.setSendKey(generation, callKey)
            val androidSealed = androidSender.encryptOutgoing(kind, plaintext, frameType)
            assertNotNull("CallFrameCipher refused valid send for $name", androidSealed)
            assertEquals(CallFrameFormat.IV_BYTES, androidSealed!![androidSealed.size - 2].toInt() and 0xFF)
            assertEquals(keyIndex, androidSealed[androidSealed.size - 1].toInt() and 0xFF)
            val reopenedByVectorKey = CallFrameFormat.openFrame(
                keyForIndex = { idx -> if (idx == keyIndex) derived else null },
                frame = androidSealed,
                clearBytes = clearBytes,
            )
            assertArrayEquals("vector key failed to open Android frame $name", plaintext, reopenedByVectorKey)
        }
    }

    @Test
    fun failClosedWhenNoSendKeyOrSuspendedOrWrongKeyOrTampered() {
        val cipher = CallFrameCipher()
        val sample = ByteArray(40) { (it * 7 + 3).toByte() }
        val keyA = ByteArray(32) { (it + 1).toByte() }
        val keyB = ByteArray(32) { (it + 99).toByte() }

        // No send key -> frame dropped (never plaintext).
        assertNull(cipher.encryptOutgoing(CallMediaKind.AUDIO, sample))

        cipher.setSendKey(1, keyA)
        val sealed = cipher.encryptOutgoing(CallMediaKind.AUDIO, sample)
        assertNotNull(sealed)

        // After suspendSend() -> frame dropped until next setSendKey.
        cipher.suspendSend()
        assertNull(cipher.encryptOutgoing(CallMediaKind.AUDIO, sample))

        // Unknown peer or wrong key -> frame dropped.
        assertNull(cipher.decryptIncoming("p_other", CallMediaKind.AUDIO, sealed!!))
        cipher.setPeerKey("p_other", 1, keyB)
        assertNull(cipher.decryptIncoming("p_other", CallMediaKind.AUDIO, sealed))

        // Correct key opens it; tampering header (AAD), ciphertext, IV, or trailer fails closed.
        cipher.setPeerKey("p_other", 1, keyA)
        assertArrayEquals(sample, cipher.decryptIncoming("p_other", CallMediaKind.AUDIO, sealed))

        for (flipPos in listOf(0, 5, sealed.size - 10, sealed.size - 2, sealed.size - 1)) {
            val tampered = sealed.copyOf()
            tampered[flipPos] = (tampered[flipPos].toInt() xor 0x01).toByte()
            assertNull("tampered byte at $flipPos must be dropped", cipher.decryptIncoming("p_other", CallMediaKind.AUDIO, tampered))
        }

        // dropPeer clears keys immediately.
        cipher.dropPeer("p_other")
        assertNull(cipher.decryptIncoming("p_other", CallMediaKind.AUDIO, sealed))
    }

    @Test
    fun p2pVideoRefusesNonVp8MimeAndPassesEmptyDtxFrames() {
        val cipher = CallFrameCipher()
        val key = ByteArray(32) { (it + 5).toByte() }
        cipher.setSendKey(2, key)
        cipher.setPeerKey("p_peer", 2, key)

        val videoPlain = ByteArray(64) { it.toByte() }
        assertNull(cipher.encryptOutgoing(CallMediaKind.VIDEO, videoPlain, VideoFrameType.KEY, mimeType = "video/H264"))
        assertNull(cipher.encryptOutgoing(CallMediaKind.VIDEO, videoPlain, VideoFrameType.DELTA, mimeType = "video/AV1"))

        val vp8 = cipher.encryptOutgoing(CallMediaKind.VIDEO, videoPlain, VideoFrameType.KEY, mimeType = "video/VP8")
        assertNotNull(vp8)
        assertNull(cipher.decryptIncoming("p_peer", CallMediaKind.VIDEO, vp8!!, VideoFrameType.KEY, mimeType = "video/H264"))
        assertArrayEquals(videoPlain, cipher.decryptIncoming("p_peer", CallMediaKind.VIDEO, vp8, VideoFrameType.KEY, mimeType = "video/VP8"))

        // Empty (DTX) frame passes as-is even without keys.
        val emptyCipher = CallFrameCipher()
        assertArrayEquals(ByteArray(0), emptyCipher.encryptOutgoing(CallMediaKind.AUDIO, ByteArray(0)))
        assertArrayEquals(ByteArray(0), emptyCipher.decryptIncoming("p_none", CallMediaKind.AUDIO, ByteArray(0)))
    }
}

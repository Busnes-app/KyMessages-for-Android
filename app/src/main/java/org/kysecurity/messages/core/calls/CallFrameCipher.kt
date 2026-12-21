package org.kysecurity.messages.core.calls

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters
import java.security.SecureRandom
import java.util.concurrent.locks.ReentrantLock
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.withLock

enum class CallMediaKind { AUDIO, VIDEO }
enum class VideoFrameType { KEY, DELTA, EMPTY }

/**
 * Pure-JVM implementation of LiveKit's `FrameCryptor` wire format (`kymessages.call_key.v3`,
 * spec §7, matching `KyMessages-Native/web/src/rtc/frameCrypto.ts` and `livekit-android`
 * `FrameCryptor` with `KeyDerivationAlgorithm.HKDF`, `BITS_256`, `ratchetSalt="LKFrameEncryptionKey"`,
 * `ratchetWindowSize=0`, `failureTolerance=-1`, `keyRingSize=16`).
 *
 * Frame layout:
 * `clearHeader | ciphertext+tag (16) | IV (12) | 0x0C (1) | keyIndex (1)`
 * with AAD = `clearHeader` only.
 */
object CallFrameFormat {
    const val FRAME_SALT = "LKFrameEncryptionKey"
    const val KEY_RING = 16
    const val KEY_BITS = 256
    const val KEY_BYTES = 32
    const val IV_BYTES = 12
    const val TAG_BYTES = 16
    const val KEPT_KEYS = 4

    /**
     * Rotation v2: our own key's slot. Generation 1's, which every later generation (+16) keeps,
     * so a sender's key index never moves.
     */
    const val SEND_SLOT = 1

    /**
     * The slot for send generation [generation]. Throws for any other slot than [SEND_SLOT]: a
     * code path stepping by 1 fails loudly instead of sending frames under an index the
     * receivers' key messages do not name (rotation v2 §1.7, §5.1 test 3).
     */
    fun sendSlot(generation: Int): Int {
        val slot = Math.floorMod(generation, KEY_RING)
        check(slot == SEND_SLOT) { "Send key generation $generation is not in slot $SEND_SLOT" }
        return slot
    }

    private val SALT_BYTES = FRAME_SALT.toByteArray(Charsets.UTF_8)
    private val INFO_BYTES = ByteArray(128) // 128 zero bytes, matching LiveKit HKDF derivation
    private val random = SecureRandom()

    /**
     * Derives the 256-bit AES-GCM frame key from a 32-byte call key using HKDF-SHA256
     * (salt = `"LKFrameEncryptionKey"`, info = 128 zero bytes).
     */
    fun deriveFrameKey(callKey: ByteArray): ByteArray {
        require(callKey.size == KEY_BYTES) { "Call key must be $KEY_BYTES bytes" }
        val gen = HKDFBytesGenerator(SHA256Digest())
        gen.init(HKDFParameters(callKey, SALT_BYTES, INFO_BYTES))
        val out = ByteArray(KEY_BYTES)
        gen.generateBytes(out, 0, out.size)
        return out
    }

    /**
     * Unencrypted codec header bytes kept clear so RTP packetizers and depacketizers work:
     * Opus TOC = 1 byte, VP8 keyframe = 10 bytes, VP8 delta = 3 bytes, empty = 0 bytes.
     */
    fun clearBytes(kind: CallMediaKind, frameType: VideoFrameType?, length: Int): Int {
        val n = when (kind) {
            CallMediaKind.AUDIO -> 1
            CallMediaKind.VIDEO -> when (frameType) {
                VideoFrameType.KEY -> 10
                VideoFrameType.EMPTY -> 0
                else -> 3
            }
        }
        return minOf(n, length)
    }

    /**
     * Seals one encoded media frame. [iv] is explicit only for deterministic vector tests;
     * production frames use fresh cryptographic random IVs (or LiveKit's SSRC||ts||counter IV).
     */
    fun sealFrame(
        frameKey: ByteArray,
        keyIndex: Int,
        plaintext: ByteArray,
        clearBytes: Int,
        iv: ByteArray = ByteArray(IV_BYTES).also { random.nextBytes(it) },
    ): ByteArray {
        require(frameKey.size == KEY_BYTES) { "Frame key must be $KEY_BYTES bytes" }
        require(iv.size == IV_BYTES) { "IV must be $IV_BYTES bytes" }
        val clear = clearBytes.coerceIn(0, plaintext.size)
        val header = plaintext.copyOfRange(0, clear)
        val body = plaintext.copyOfRange(clear, plaintext.size)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(frameKey, "AES"), GCMParameterSpec(TAG_BYTES * 8, iv))
        cipher.updateAAD(header)
        val sealed = cipher.doFinal(body)

        val out = ByteArray(clear + sealed.size + IV_BYTES + 2)
        System.arraycopy(header, 0, out, 0, clear)
        System.arraycopy(sealed, 0, out, clear, sealed.size)
        System.arraycopy(iv, 0, out, clear + sealed.size, IV_BYTES)
        out[out.size - 2] = IV_BYTES.toByte()
        out[out.size - 1] = Math.floorMod(keyIndex, KEY_RING).toByte()
        return out
    }

    /**
     * Opens one encoded media frame under the key selected by its trailing key index.
     * Returns `null` on any truncation, bad trailer, unknown key, or GCM authentication failure
     * (fail-closed: never returns plaintext).
     */
    fun openFrame(
        keyForIndex: (Int) -> ByteArray?,
        frame: ByteArray,
        clearBytes: Int,
    ): ByteArray? {
        val clear = clearBytes.coerceAtLeast(0)
        if (frame.size < clear + TAG_BYTES + IV_BYTES + 2) return null
        if ((frame[frame.size - 2].toInt() and 0xFF) != IV_BYTES) return null
        val index = frame[frame.size - 1].toInt() and 0xFF
        val key = keyForIndex(index) ?: return null
        if (key.size != KEY_BYTES) return null
        val end = frame.size - 2 - IV_BYTES
        val header = frame.copyOfRange(0, clear)
        val ciphertext = frame.copyOfRange(clear, end)
        val iv = frame.copyOfRange(end, end + IV_BYTES)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BYTES * 8, iv))
            cipher.updateAAD(header)
            val plain = cipher.doFinal(ciphertext)
            ByteArray(clear + plain.size).also { out ->
                System.arraycopy(header, 0, out, 0, clear)
                System.arraycopy(plain, 0, out, clear, plain.size)
            }
        } catch (_: Exception) {
            null
        }
    }
}

/**
 * Stateful, thread-safe fail-closed frame cipher implementing [CallKeySink] for JVM tests,
 * vector checks, and headless interop verification.
 */
class CallFrameCipher : CallKeySink {
    private val lock = ReentrantLock()
    private var sendKey: Pair<Int, ByteArray>? = null
    private val peerKeys = HashMap<String, LinkedHashMap<Int, ByteArray>>()

    override fun setSendKey(index: Int, rawCallKey: ByteArray) {
        val derived = CallFrameFormat.deriveFrameKey(rawCallKey)
        val slot = Math.floorMod(index, CallFrameFormat.KEY_RING)
        lock.withLock {
            sendKey = slot to derived
        }
    }

    override fun suspendSend() {
        lock.withLock {
            sendKey = null
        }
    }

    override fun setPeerKey(peerId: String, index: Int, rawCallKey: ByteArray) {
        val derived = CallFrameFormat.deriveFrameKey(rawCallKey)
        val slot = Math.floorMod(index, CallFrameFormat.KEY_RING)
        lock.withLock {
            val map = peerKeys.getOrPut(peerId) { LinkedHashMap() }
            map.remove(slot)
            map[slot] = derived
            while (map.size > CallFrameFormat.KEPT_KEYS) {
                val oldest = map.keys.iterator().next()
                map.remove(oldest)
            }
        }
    }

    override fun dropPeer(peerId: String) {
        lock.withLock {
            peerKeys.remove(peerId)
        }
    }

    /**
     * Encrypts an outgoing frame; returns `null` (drop frame) if no send key is installed or
     * a non-VP8 video MIME type is passed. Empty frames (DTX) pass unchanged as in LiveKit.
     */
    fun encryptOutgoing(
        kind: CallMediaKind,
        plaintext: ByteArray,
        frameType: VideoFrameType? = null,
        mimeType: String? = null,
    ): ByteArray? {
        if (plaintext.isEmpty()) return plaintext
        if (kind == CallMediaKind.VIDEO && mimeType != null && !mimeType.equals("video/vp8", ignoreCase = true)) {
            return null
        }
        val active = lock.withLock { sendKey } ?: return null
        val clear = CallFrameFormat.clearBytes(kind, frameType, plaintext.size)
        return CallFrameFormat.sealFrame(active.second, active.first, plaintext, clear)
    }

    /**
     * Decrypts an incoming frame from [peerId]; returns `null` (drop frame) if no matching key
     * opens it or a non-VP8 video MIME type is passed. Empty frames (DTX) pass unchanged.
     */
    fun decryptIncoming(
        peerId: String,
        kind: CallMediaKind,
        frame: ByteArray,
        frameType: VideoFrameType? = null,
        mimeType: String? = null,
    ): ByteArray? {
        if (frame.isEmpty()) return frame
        if (kind == CallMediaKind.VIDEO && mimeType != null && !mimeType.equals("video/vp8", ignoreCase = true)) {
            return null
        }
        val snapshot = lock.withLock { peerKeys[peerId]?.toMap() } ?: return null
        val clear = CallFrameFormat.clearBytes(kind, frameType, frame.size)
        return CallFrameFormat.openFrame({ idx -> snapshot[idx] }, frame, clear)
    }
}

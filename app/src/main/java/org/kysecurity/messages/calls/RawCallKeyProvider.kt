package org.kysecurity.messages.calls

import io.livekit.android.e2ee.KeyProvider
import livekit.org.webrtc.FrameCryptorFactory
import livekit.org.webrtc.FrameCryptorKeyDerivationAlgorithm
import livekit.org.webrtc.FrameCryptorKeyProvider
import org.kysecurity.messages.core.calls.CallFrameFormat
import org.kysecurity.messages.core.calls.CallKeySink
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * LiveKit [KeyProvider] + [CallKeySink] feeding raw 32-byte `kymessages.call_key.v3` bytes directly
 * into native `FrameCryptorKeyProvider.setKey(participantId, index, bytes)` (never UTF-8-encoding
 * strings) with the exact E6 PR 2 / spec §7 parameters:
 *
 * - `sharedKey = false` (per-participant sender keys, LiveKit identity = peer ID)
 * - `ratchetSalt = "LKFrameEncryptionKey"`
 * - `ratchetWindowSize = 0` (no ratcheting; rotation mints a new key in the same slot)
 * - `failureTolerance = -1` (drop any frame that fails authentication; never write off a key)
 * - `keyRingSize = 16`
 * - `discardFrameWhenCryptorNotReady = true` (fail closed: never emit plaintext before a key is set)
 * - `keyDerivationAlgorithm = HKDF`
 * - `keySize = 256` (AES-256-GCM)
 *
 * Rotation v2 (same-slot overwrite): our own key only ever sits in [SEND_SLOT]. Every sender
 * cryptor (LiveKit's, which takes its index from [getLatestKeyIndex] when a track is published,
 * and our P2P ones) encrypts under that slot for the whole call, so a rotation is one native
 * `setKey` on the same index, in effect before it returns. Nothing moves a sender's key index,
 * and nothing reaches into LiveKit's private state.
 */
class RawCallKeyProvider(
    private val selfPeerId: String,
) : KeyProvider, CallKeySink {

    private val random = SecureRandom()
    private val disposed = AtomicBoolean(false)
    private val latestIndices = ConcurrentHashMap<String, Int>()
    private val knownPeers = ConcurrentHashMap.newKeySet<String>()

    override var enableSharedKey: Boolean = false

    override val rtcKeyProvider: FrameCryptorKeyProvider = FrameCryptorFactory.createFrameCryptorKeyProvider(
        false,
        CallFrameFormat.FRAME_SALT.toByteArray(Charsets.UTF_8),
        0,
        DEFAULT_SIF_TRAILER.toByteArray(Charsets.UTF_8),
        -1,
        CallFrameFormat.KEY_RING,
        true, // discardFrameWhenCryptorNotReady: never leak plaintext
        FrameCryptorKeyDerivationAlgorithm.HKDF,
        CallFrameFormat.KEY_BITS,
    )

    /**
     * Overwrites our key in [SEND_SLOT]. Refuses (throws, and `CallKeys` ends the call) any
     * generation that maps to another slot: a code path stepping by 1 fails loudly instead of
     * sending frames under an index the receivers' key messages do not name.
     */
    override fun setSendKey(index: Int, rawCallKey: ByteArray) {
        if (disposed.get()) return
        require(rawCallKey.size == CallFrameFormat.KEY_BYTES) {
            "Call key must be ${CallFrameFormat.KEY_BYTES} bytes"
        }
        val slot = CallFrameFormat.sendSlot(index)
        check(rtcKeyProvider.setKey(selfPeerId, slot, rawCallKey)) { "The send key could not be set" }
    }

    /**
     * LiveKit's native FrameCryptor cannot erase a key or pause sending, so suspending overwrites
     * our send slot with a random throwaway key nobody holds (matching `sfuE2EE.ts`).
     */
    override fun suspendSend() {
        if (disposed.get()) return
        val junk = ByteArray(CallFrameFormat.KEY_BYTES).also { random.nextBytes(it) }
        check(rtcKeyProvider.setKey(selfPeerId, SEND_SLOT, junk)) { "Sending could not be suspended" }
    }

    override fun setPeerKey(peerId: String, index: Int, rawCallKey: ByteArray) {
        if (disposed.get()) return
        require(rawCallKey.size == CallFrameFormat.KEY_BYTES) {
            "Call key must be ${CallFrameFormat.KEY_BYTES} bytes"
        }
        val slot = Math.floorMod(index, CallFrameFormat.KEY_RING)
        knownPeers += peerId
        latestIndices[peerId] = slot
        rtcKeyProvider.setKey(peerId, slot, rawCallKey)
    }

    /**
     * Overwrites every slot in [peerId]'s keyring with a random key nobody holds so departed peers'
     * keys can never decrypt another frame.
     */
    override fun dropPeer(peerId: String) {
        if (disposed.get()) return
        val junk = ByteArray(CallFrameFormat.KEY_BYTES).also { random.nextBytes(it) }
        for (slot in 0 until CallFrameFormat.KEY_RING) {
            rtcKeyProvider.setKey(peerId, slot, junk)
        }
        latestIndices.remove(peerId)
        knownPeers.remove(peerId)
    }

    fun dispose() {
        if (!disposed.compareAndSet(false, true)) return
        val junk = ByteArray(CallFrameFormat.KEY_BYTES).also { random.nextBytes(it) }
        for (slot in 0 until CallFrameFormat.KEY_RING) {
            runCatching { rtcKeyProvider.setKey(selfPeerId, slot, junk) }
        }
        for (peer in knownPeers.toList()) {
            for (slot in 0 until CallFrameFormat.KEY_RING) {
                runCatching { rtcKeyProvider.setKey(peer, slot, junk) }
            }
        }
        knownPeers.clear()
        latestIndices.clear()
        runCatching { rtcKeyProvider.dispose() }
    }

    // --- KeyProvider overrides (string-key APIs refused to prevent accidental UTF-8 encoding) ---

    override fun setSharedKey(key: String, keyIndex: Int?): Boolean {
        throw UnsupportedOperationException("Shared string keys are forbidden; use RawCallKeyProvider.setSendKey.")
    }

    override fun ratchetSharedKey(keyIndex: Int?): ByteArray {
        throw UnsupportedOperationException("Key ratcheting is disabled by KyMessages E6 spec §7.")
    }

    override fun exportSharedKey(keyIndex: Int?): ByteArray = ByteArray(0)

    override fun setKey(key: String, participantId: String?, keyIndex: Int?) {
        throw UnsupportedOperationException("String keys are forbidden; pass raw 32-byte call keys via CallKeySink.")
    }

    override fun ratchetKey(participantId: String, keyIndex: Int?): ByteArray {
        throw UnsupportedOperationException("Key ratcheting is disabled by KyMessages E6 spec §7.")
    }

    override fun exportKey(participantId: String, keyIndex: Int?): ByteArray =
        rtcKeyProvider.exportKey(participantId, keyIndex ?: getLatestKeyIndex(participantId))

    override fun setSifTrailer(trailer: ByteArray) {
        if (!disposed.get()) {
            rtcKeyProvider.setSifTrailer(trailer)
        }
    }

    override fun getLatestKeyIndex(participantId: String): Int =
        if (participantId == selfPeerId) SEND_SLOT else latestIndices[participantId] ?: 0

    companion object {
        private const val DEFAULT_SIF_TRAILER = "LK-ROCKS"

        /** Our send key's slot: generation 1's, which every later generation (+16) keeps. */
        const val SEND_SLOT = CallFrameFormat.SEND_SLOT
    }
}

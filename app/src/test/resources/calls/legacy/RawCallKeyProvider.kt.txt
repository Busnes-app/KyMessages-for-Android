package org.kysecurity.messages.calls

import io.livekit.android.e2ee.E2EEManager
import io.livekit.android.e2ee.KeyProvider
import io.livekit.android.room.Room
import livekit.org.webrtc.FrameCryptor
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
 * - `ratchetWindowSize = 0` (no ratcheting; rotation mints a new key)
 * - `failureTolerance = -1` (drop any frame that fails authentication; never write off a key)
 * - `keyRingSize = 16`
 * - `discardFrameWhenCryptorNotReady = true` (fail closed: never emit plaintext before a key is set)
 * - `keyDerivationAlgorithm = HKDF`
 * - `keySize = 256` (AES-256-GCM)
 */
class RawCallKeyProvider(
    private val selfPeerId: String,
    private val onSendKeyIndexChanged: (Int) -> Unit = {},
) : KeyProvider, CallKeySink {

    private val random = SecureRandom()
    private val disposed = AtomicBoolean(false)
    private val latestIndices = ConcurrentHashMap<String, Int>()
    private val knownPeers = ConcurrentHashMap.newKeySet<String>()

    @Volatile
    private var currentSendSlot: Int = 0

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

    fun currentSendIndex(): Int = currentSendSlot

    override fun setSendKey(index: Int, rawCallKey: ByteArray) {
        if (disposed.get()) return
        require(rawCallKey.size == CallFrameFormat.KEY_BYTES) {
            "Call key must be ${CallFrameFormat.KEY_BYTES} bytes"
        }
        val slot = Math.floorMod(index, CallFrameFormat.KEY_RING)
        currentSendSlot = slot
        latestIndices[selfPeerId] = slot
        rtcKeyProvider.setKey(selfPeerId, slot, rawCallKey)
        onSendKeyIndexChanged(slot)
    }

    /**
     * LiveKit's native FrameCryptor cannot erase a key or pause sending, so suspending overwrites
     * our active send slot with a random throwaway key nobody holds (matching `sfuE2EE.ts`).
     */
    override fun suspendSend() {
        if (disposed.get()) return
        val junk = ByteArray(CallFrameFormat.KEY_BYTES).also { random.nextBytes(it) }
        rtcKeyProvider.setKey(selfPeerId, currentSendSlot, junk)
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
        latestIndices[participantId] ?: 0

    companion object {
        private const val DEFAULT_SIF_TRAILER = "LK-ROCKS"

        /**
         * Updates the `keyIndex` on all local sender [FrameCryptor]s owned by LiveKit's
         * [E2EEManager] after a send-key rotation. `livekit-android` sets `keyIndex` only when a
         * track is initially published, so without this update rotated generations would continue
         * encrypting under the initial slot.
         *
         * Never disables encryption (`setEnabled(false)` is never called).
         */
        fun syncRoomLocalSendKeyIndex(room: Room, selfPeerId: String, slot: Int) {
            val manager = room.e2eeManager ?: return
            if (!manager.enabled) {
                manager.enableE2EE(true)
            }
            val updatedDirectly = try {
                val field = E2EEManager::class.java.getDeclaredField("frameCryptors")
                field.isAccessible = true
                @Suppress("UNCHECKED_CAST")
                val map = field.get(manager) as? Map<Pair<String, Any?>, FrameCryptor>
                if (map != null) {
                    var anyUpdated = false
                    for ((key, cryptor) in map) {
                        val identityStr = key.second?.toString()
                        // Participant.Identity inline value class boxes as Identity(value=...) or raw String.
                        if (identityStr == selfPeerId || identityStr == "Identity(value=$selfPeerId)") {
                            cryptor.setKeyIndex(slot)
                            if (!cryptor.isEnabled) cryptor.setEnabled(true)
                            anyUpdated = true
                        }
                    }
                    anyUpdated
                } else {
                    false
                }
            } catch (_: Throwable) {
                false
            }
            if (!updatedDirectly) {
                // Atomic fallback: re-attach published tracks (replaces RtpSender FrameEncryptor with
                // enabled=true and the new keyIndex from getLatestKeyIndex without ever disabling E2EE).
                val local = room.localParticipant
                for ((_, pub) in local.trackPublications) {
                    val track = pub.track ?: continue
                    runCatching { manager.addPublishedTrack(track, pub, local, room) }
                }
            }
        }
    }
}

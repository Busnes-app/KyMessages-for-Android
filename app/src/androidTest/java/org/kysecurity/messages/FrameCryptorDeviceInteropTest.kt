package org.kysecurity.messages

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import livekit.org.webrtc.EglBase
import livekit.org.webrtc.FrameCryptorAlgorithm
import livekit.org.webrtc.FrameCryptorFactory
import livekit.org.webrtc.MediaConstraints
import livekit.org.webrtc.PeerConnection
import livekit.org.webrtc.PeerConnectionFactory
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.kysecurity.messages.calls.RawCallKeyProvider
import org.kysecurity.messages.core.calls.CallFrameCipher
import org.kysecurity.messages.core.calls.CallFrameFormat
import org.kysecurity.messages.core.calls.CallMediaKind
import org.kysecurity.messages.core.calls.VideoFrameType

/**
 * On-device verification of LiveKit's native WebRTC `FrameCryptorKeyProvider` and `FrameCryptor`
 * bindings (`io.livekit:livekit-android:2.31.0` / `android-prefixed:150.7871.04`) using the exact
 * E6 PR 2 (`kymessages.call_key.v3`) vector keys and parameters.
 */
@RunWith(AndroidJUnit4::class)
class FrameCryptorDeviceInteropTest {

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }

    @Test
    fun nativeFrameCryptorKeyProviderAcceptsRawVectorKeysAndEnforcesInvariants() {
        val ctx = InstrumentationRegistry.getInstrumentation().targetContext
        PeerConnectionFactory.initialize(
            PeerConnectionFactory.InitializationOptions.builder(ctx).createInitializationOptions(),
        )
        val egl = EglBase.create()
        val factory = PeerConnectionFactory.builder().createPeerConnectionFactory()
        val provider = RawCallKeyProvider(selfPeerId = "p_android")
        try {
            // Checked-in E6 PR 2 vector 1 (opus audio, generation 1, key_index 1).
            val vectorCallKey = hexToBytes("00070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9")
            val vectorPlain = hexToBytes("030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d14")
            val vectorFrame = hexToBytes(
                "03fa913d9d12d79ea14f5ea4eaa319682915caa27d06e170b5b8854cb19f4a0515fe12db3a51656e3728e4ad4519c61473a2ad0745cc1fcc646b727980878e959ca3aab10c01",
            )

            // Verify the exact same key bytes install cleanly into native C++ FrameCryptorKeyProvider.
            provider.setSendKey(1, vectorCallKey)
            assertEquals(1, provider.getLatestKeyIndex("p_android"))
            assertArrayEquals(vectorCallKey, provider.exportKey("p_android", 1))
            // Rotation v2: generation 17 overwrites the same slot; any other slot is refused.
            val next = ByteArray(32) { (it + 1).toByte() }
            provider.setSendKey(17, next)
            assertEquals(1, provider.getLatestKeyIndex("p_android"))
            assertArrayEquals(next, provider.exportKey("p_android", 1))
            assertTrue(runCatching { provider.setSendKey(2, next) }.isFailure)
            assertArrayEquals(next, provider.exportKey("p_android", 1))
            provider.setSendKey(1, vectorCallKey)

            provider.setPeerKey("p_web", 17, vectorCallKey)
            assertEquals(1, provider.getLatestKeyIndex("p_web"))
            assertArrayEquals(vectorCallKey, provider.exportKey("p_web", 1))

            // Verify CallFrameCipher opens the checked-in vector on Android runtime as well.
            val cipher = CallFrameCipher()
            cipher.setPeerKey("p_web", 1, vectorCallKey)
            assertArrayEquals(vectorPlain, cipher.decryptIncoming("p_web", CallMediaKind.AUDIO, vectorFrame))
            cipher.setSendKey(17, vectorCallKey)
            val sealedOnDevice = cipher.encryptOutgoing(CallMediaKind.VIDEO, vectorPlain, VideoFrameType.KEY)
            assertNotNull(sealedOnDevice)
            assertEquals(1, sealedOnDevice!![sealedOnDevice.size - 1].toInt() and 0xFF)
            assertEquals(CallFrameFormat.IV_BYTES, sealedOnDevice[sealedOnDevice.size - 2].toInt() and 0xFF)

            // Verify string-key and shared-key entry points are refused.
            try {
                provider.setKey("not-allowed", "p_web", 1)
                fail("String key API must be refused")
            } catch (_: UnsupportedOperationException) {
                // Expected.
            }
            try {
                provider.setSharedKey("not-allowed", 0)
                fail("Shared key API must be refused")
            } catch (_: UnsupportedOperationException) {
                // Expected.
            }

            // Verify native FrameCryptor attaches to an RtpSender and RtpReceiver on PeerConnection.
            val pc = factory.createPeerConnection(
                PeerConnection.RTCConfiguration(emptyList()).apply {
                    sdpSemantics = PeerConnection.SdpSemantics.UNIFIED_PLAN
                },
                object : PeerConnection.Observer {
                    override fun onSignalingChange(s: PeerConnection.SignalingState?) = Unit
                    override fun onIceConnectionChange(s: PeerConnection.IceConnectionState?) = Unit
                    override fun onIceConnectionReceivingChange(b: Boolean) = Unit
                    override fun onIceGatheringChange(s: PeerConnection.IceGatheringState?) = Unit
                    override fun onIceCandidate(c: livekit.org.webrtc.IceCandidate?) = Unit
                    override fun onIceCandidatesRemoved(c: Array<out livekit.org.webrtc.IceCandidate>?) = Unit
                    override fun onAddStream(s: livekit.org.webrtc.MediaStream?) = Unit
                    override fun onRemoveStream(s: livekit.org.webrtc.MediaStream?) = Unit
                    override fun onDataChannel(d: livekit.org.webrtc.DataChannel?) = Unit
                    override fun onRenegotiationNeeded() = Unit
                    override fun onAddTrack(r: livekit.org.webrtc.RtpReceiver?, s: Array<out livekit.org.webrtc.MediaStream>?) = Unit
                },
            )
            assertNotNull(pc)
            val audioSrc = factory.createAudioSource(MediaConstraints())
            val audioTrack = factory.createAudioTrack("test-audio", audioSrc)
            pc!!.addTrack(audioTrack, listOf("test-stream"))
            val transceiver = pc.transceivers.first()
            val senderFc = FrameCryptorFactory.createFrameCryptorForRtpSender(
                factory,
                transceiver.sender,
                "p_android",
                FrameCryptorAlgorithm.AES_GCM,
                provider.rtcKeyProvider,
            )
            val receiverFc = FrameCryptorFactory.createFrameCryptorForRtpReceiver(
                factory,
                transceiver.receiver,
                "p_web",
                FrameCryptorAlgorithm.AES_GCM,
                provider.rtcKeyProvider,
            )
            assertNotNull(senderFc)
            assertNotNull(receiverFc)
            senderFc.setKeyIndex(1)
            senderFc.setEnabled(true)
            receiverFc.setEnabled(true)
            assertTrue(senderFc.isEnabled)
            assertEquals(1, senderFc.keyIndex)
            assertTrue(receiverFc.isEnabled)

            // suspendSend and dropPeer must overwrite keys with fresh random material (never leaving vector key).
            provider.suspendSend()
            assertFalse(vectorCallKey.contentEquals(provider.exportKey("p_android", 1)))
            provider.dropPeer("p_web")
            assertFalse(vectorCallKey.contentEquals(provider.exportKey("p_web", 1)))

            senderFc.dispose()
            receiverFc.dispose()
            pc.close()
            pc.dispose()
            audioTrack.dispose()
            audioSrc.dispose()
        } finally {
            provider.dispose()
            factory.dispose()
            egl.release()
        }
    }
}

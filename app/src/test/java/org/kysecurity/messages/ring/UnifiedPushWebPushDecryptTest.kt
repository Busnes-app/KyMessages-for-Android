package org.kysecurity.messages.ring

import com.google.crypto.tink.apps.fixed_webpush.WebPushHybridDecrypt
import com.google.crypto.tink.apps.fixed_webpush.WebPushHybridEncrypt
import org.junit.Assert.assertEquals
import org.junit.Test
import org.kysecurity.messages.core.ring.RingProtocol
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * Verifies that `org.unifiedpush.android:connector`'s RFC 8291 WebPush decryption path
 * (`WebPushHybridDecrypt`, backed by `com.google.crypto.tink:tink-android`) resolves and decrypts
 * a wake payload cleanly on the app runtime classpath without `NoClassDefFoundError`.
 */
class UnifiedPushWebPushDecryptTest {

    @Test
    fun `webpush rfc8291 encrypt and decrypt round trips wake payload with tink-android`() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val keyPair = kpg.generateKeyPair()
        val authSecret = ByteArray(16).also { SecureRandom().nextBytes(it) }

        val wakeId = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg"
        val plaintext = """{"w":"$wakeId"}""".toByteArray(StandardCharsets.UTF_8)

        val encryptor = WebPushHybridEncrypt.Builder()
            .withAuthSecret(authSecret)
            .withRecipientPublicKey(keyPair.public as ECPublicKey)
            .build()
        val ciphertext = encryptor.encrypt(plaintext, null)

        val decryptor = WebPushHybridDecrypt.Builder()
            .withAuthSecret(authSecret)
            .withRecipientPublicKey(keyPair.public as ECPublicKey)
            .withRecipientPrivateKey(keyPair.private as ECPrivateKey)
            .build()
        val decrypted = decryptor.decrypt(ciphertext, null)

        assertEquals(
            wakeId,
            RingProtocol.parseWakePayload(String(decrypted, StandardCharsets.UTF_8)),
        )
    }
}

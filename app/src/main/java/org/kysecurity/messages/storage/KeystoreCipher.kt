package org.kysecurity.messages.storage

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.nio.ByteBuffer
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Thrown by [KeystoreCipher] ONLY when the Android Keystore itself loaded cleanly and the
 * requested alias is genuinely absent (distinct from transient lock or Keystore provider errors).
 */
class KeystoreKeyMissingException(alias: String) : IllegalStateException("Keystore key missing: $alias")

/**
 * Seals small secrets under a hardware-backed AES-256-GCM key in the Android Keystore.
 * Requests StrongBox when available and falls back to the platform TEE otherwise.
 */
class KeystoreCipher(
    private val alias: String,
    private val unlockedDeviceRequired: Boolean = false,
    private val userAuthenticationRequired: Boolean = false,
) {
    fun seal(plaintext: ByteArray, aad: ByteArray): ByteArray {
        val cipher = initEncryptCipher()
        return finishSeal(cipher, plaintext, aad)
    }

    fun initEncryptCipher(): Cipher {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        return cipher
    }

    fun finishSeal(cipher: Cipher, plaintext: ByteArray, aad: ByteArray): ByteArray {
        cipher.updateAAD(aad)
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext)
        return packSealed(iv, ciphertext)
    }

    fun packSealed(iv: ByteArray, ciphertext: ByteArray): ByteArray {
        require(iv.size == IV_BYTES) { "Invalid IV length" }
        return ByteBuffer.allocate(1 + iv.size + ciphertext.size)
            .put(iv.size.toByte())
            .put(iv)
            .put(ciphertext)
            .array()
    }

    fun open(sealed: ByteArray, aad: ByteArray): ByteArray {
        val (cipher, ciphertext) = initDecryptCipher(sealed)
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }

    fun initDecryptCipher(sealed: ByteArray): Pair<Cipher, ByteArray> {
        require(sealed.size > 1 + IV_BYTES + TAG_BYTES) { "Sealed blob truncated" }
        val ivLen = sealed[0].toInt() and 0xFF
        require(ivLen == IV_BYTES && sealed.size > 1 + ivLen + TAG_BYTES) { "Invalid IV length" }
        val iv = sealed.copyOfRange(1, 1 + ivLen)
        val ciphertext = sealed.copyOfRange(1 + ivLen, sealed.size)
        val key = existingKey() ?: throw KeystoreKeyMissingException(alias)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BYTES * 8, iv))
        return cipher to ciphertext
    }

    fun hasKey(): Boolean {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        return ks.containsAlias(alias)
    }

    /**
     * True only if the key certainly doesn't exist. A Keystore that is out of order can also report a key as
     * absent, so it first has to create another one and find it.
     */
    fun isKeyVerifiablyGone(): Boolean = runCatching {
        if (hasKey()) return@runCatching false
        val probe = KeystoreCipher("$alias.probe")
        try {
            probe.generateKey(strongBox = false)
            probe.hasKey() && !hasKey()
        } finally {
            runCatching { probe.deleteKey() }
        }
    }.getOrDefault(false)

    fun deleteKey() {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        if (ks.containsAlias(alias)) ks.deleteEntry(alias)
    }

    private fun existingKey(): SecretKey? {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        return ks.getKey(alias, null) as? SecretKey
    }

    private fun getOrCreateKey(): SecretKey {
        existingKey()?.let { return it }
        return try {
            generateKey(strongBox = true)
        } catch (_: StrongBoxUnavailableException) {
            generateKey(strongBox = false)
        }
    }

    private fun generateKey(strongBox: Boolean): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setIsStrongBoxBacked(strongBox)
        if (unlockedDeviceRequired) {
            builder.setUnlockedDeviceRequired(true)
        }
        if (userAuthenticationRequired) {
            builder.setUserAuthenticationRequired(true)
            builder.setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
            )
        }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER).run {
            init(builder.build())
            generateKey()
        }
    }

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val IV_BYTES = 12
        private const val TAG_BYTES = 16
    }
}

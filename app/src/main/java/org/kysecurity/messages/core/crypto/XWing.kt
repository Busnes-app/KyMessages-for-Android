package org.kysecurity.messages.core.crypto

import org.bouncycastle.crypto.AsymmetricCipherKeyPair
import org.bouncycastle.crypto.hpke.HPKE
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Post-quantum hybrid X-Wing (ML-KEM-768 + X25519, HPKE KEM 0x647A) sealing matching
 * `github.com/Busnes-app/ky-primitives/xwing`:
 *
 * Wire format: `version (0x01) || enc (1120 B) || AES-256-GCM ciphertext (len(msg) + 16 B)`.
 */
object XWing {
    const val SEED_BYTES = 32
    const val PUBLIC_KEY_BYTES = 1184 + 32
    const val ENCAPSULATION_BYTES = 1088 + 32
    const val VERSION: Byte = 1
    const val OVERHEAD = 1 + ENCAPSULATION_BYTES + 16

    private val ID_LABEL = "ky/xwing/1/key-id\u0000".toByteArray(Charsets.UTF_8)
    private val random = SecureRandom()

    private fun newHpke(): HPKE = HPKE(
        HPKE.mode_base,
        HPKE.kem_X_WING,
        HPKE.kdf_HKDF_SHA256,
        HPKE.aead_AES_GCM256,
    )

    class PrivateKey internal constructor(
        private val seedBytes: ByteArray,
        internal val keyPair: AsymmetricCipherKeyPair,
    ) {
        val seed: ByteArray get() = seedBytes.clone()
        val publicKey: PublicKey get() = PublicKey(newHpke().serializePublicKey(keyPair.public))
    }

    class PublicKey internal constructor(private val encoded: ByteArray) {
        val bytes: ByteArray get() = encoded.clone()

        val id: String
            get() {
                val md = MessageDigest.getInstance("SHA-256")
                md.update(ID_LABEL)
                md.update(encoded)
                return md.digest().joinToString("") { "%02x".format(it) }
            }
    }

    fun generate(): PrivateKey {
        val seed = ByteArray(SEED_BYTES)
        random.nextBytes(seed)
        return fromSeed(seed)
    }

    fun fromSeed(seed: ByteArray): PrivateKey {
        require(seed.size == SEED_BYTES) { "xwing: seed must be exactly $SEED_BYTES bytes" }
        val priv = XWingPrivateKeyParameters(seed)
        val kp = AsymmetricCipherKeyPair(priv.publicKeyParameters, priv)
        return PrivateKey(seed.clone(), kp)
    }

    fun parsePublicKey(bytes: ByteArray): PublicKey {
        require(bytes.size == PUBLIC_KEY_BYTES) { "xwing: public key must be exactly $PUBLIC_KEY_BYTES bytes" }
        // Validate encoding through BouncyCastle's X-Wing parser.
        XWingPublicKeyParameters(bytes)
        return PublicKey(bytes.clone())
    }

    fun seal(publicKey: PublicKey, info: ByteArray, aad: ByteArray?, plaintext: ByteArray): ByteArray {
        require(info.isNotEmpty() && info[0] != 0.toByte()) { "xwing: info must start with a non-empty caller label" }
        val hpke = newHpke()
        val pubParam = hpke.deserializePublicKey(publicKey.bytes)
        val ctx = hpke.setupBaseS(pubParam, info)
        val ct = ctx.seal(aad ?: ByteArray(0), plaintext)
        val enc = ctx.encapsulation
        require(enc.size == ENCAPSULATION_BYTES) { "xwing: unexpected encapsulation size ${enc.size}" }
        val out = ByteArray(1 + enc.size + ct.size)
        out[0] = VERSION
        System.arraycopy(enc, 0, out, 1, enc.size)
        System.arraycopy(ct, 0, out, 1 + enc.size, ct.size)
        return out
    }

    fun open(privateKey: PrivateKey, info: ByteArray, aad: ByteArray?, sealed: ByteArray): ByteArray {
        require(info.isNotEmpty() && info[0] != 0.toByte()) { "xwing: info must start with a non-empty caller label" }
        require(sealed.size >= OVERHEAD && sealed[0] == VERSION) { "xwing: message does not open" }
        val enc = sealed.copyOfRange(1, 1 + ENCAPSULATION_BYTES)
        val ct = sealed.copyOfRange(1 + ENCAPSULATION_BYTES, sealed.size)
        return try {
            val hpke = newHpke()
            val ctx = hpke.setupBaseR(enc, privateKey.keyPair, info)
            ctx.open(aad ?: ByteArray(0), ct)
        } catch (_: Exception) {
            throw IllegalArgumentException("xwing: message does not open")
        }
    }
}

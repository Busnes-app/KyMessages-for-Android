package org.kysecurity.messages.core.crypto

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.MLDSAParameters
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.crypto.signers.MLDSASigner
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Post-quantum hybrid signature (`mldsa65+ed25519`) matching `github.com/Busnes-app/ky-primitives/hybridsig`:
 *
 * Both ML-DSA-65 (empty context) and pure Ed25519 sign `SHA-256(label || 0x00 || message)`.
 * Encodings are `"mldsa65+ed25519\u0000" || ML-DSA-65 half || Ed25519 half`.
 */
object HybridSig {
    const val ALG = "mldsa65+ed25519"
    const val SEED_BYTES = 32
    const val MLDSA65_PUBLIC_KEY_BYTES = 1952
    const val ED25519_PUBLIC_KEY_BYTES = 32
    const val MLDSA65_SIGNATURE_BYTES = 3309
    const val ED25519_SIGNATURE_BYTES = 64

    private val TAG = "$ALG\u0000".toByteArray(Charsets.UTF_8)
    private val ID_LABEL = "ky/hybridsig/1/key-id\u0000".toByteArray(Charsets.UTF_8)

    val PUBLIC_KEY_BYTES: Int = TAG.size + MLDSA65_PUBLIC_KEY_BYTES + ED25519_PUBLIC_KEY_BYTES
    val SIGNATURE_BYTES: Int = TAG.size + MLDSA65_SIGNATURE_BYTES + ED25519_SIGNATURE_BYTES

    private val random = SecureRandom()

    class PrivateKey internal constructor(
        private val mldsaSeedBytes: ByteArray,
        private val edSeedBytes: ByteArray,
        private val mldsaPrivate: MLDSAPrivateKeyParameters,
        private val edPrivate: Ed25519PrivateKeyParameters,
    ) {
        val mldsaSeed: ByteArray get() = mldsaSeedBytes.clone()
        val edSeed: ByteArray get() = edSeedBytes.clone()

        val publicKey: PublicKey
            get() = PublicKey(
                mldsaPublic = mldsaPrivate.publicKeyParameters,
                edPublic = edPrivate.generatePublicKey(),
            )

        fun sign(label: String, message: ByteArray): ByteArray {
            val d = digest(label, message)
            val mSigner = MLDSASigner()
            mSigner.init(true, mldsaPrivate)
            mSigner.update(d, 0, d.size)
            val mSig = mSigner.generateSignature()
            require(mSig.size == MLDSA65_SIGNATURE_BYTES) { "hybridsig: unexpected ML-DSA-65 signature size" }

            val eSigner = Ed25519Signer()
            eSigner.init(true, edPrivate)
            eSigner.update(d, 0, d.size)
            val eSig = eSigner.generateSignature()
            require(eSig.size == ED25519_SIGNATURE_BYTES) { "hybridsig: unexpected Ed25519 signature size" }

            val out = ByteArray(SIGNATURE_BYTES)
            System.arraycopy(TAG, 0, out, 0, TAG.size)
            System.arraycopy(mSig, 0, out, TAG.size, mSig.size)
            System.arraycopy(eSig, 0, out, TAG.size + mSig.size, eSig.size)
            return out
        }
    }

    class PublicKey internal constructor(
        private val mldsaPublic: MLDSAPublicKeyParameters,
        private val edPublic: Ed25519PublicKeyParameters,
    ) {
        val bytes: ByteArray
            get() {
                val m = mldsaPublic.encoded
                val e = edPublic.encoded
                val out = ByteArray(PUBLIC_KEY_BYTES)
                System.arraycopy(TAG, 0, out, 0, TAG.size)
                System.arraycopy(m, 0, out, TAG.size, m.size)
                System.arraycopy(e, 0, out, TAG.size + m.size, e.size)
                return out
            }

        val id: String
            get() {
                val md = MessageDigest.getInstance("SHA-256")
                md.update(ID_LABEL)
                md.update(bytes)
                return "$ALG:" + md.digest().joinToString("") { "%02x".format(it) }
            }

        fun verify(label: String, message: ByteArray, signature: ByteArray): Boolean {
            if (label.isEmpty() || label.indexOf('\u0000') >= 0) return false
            if (signature.size != SIGNATURE_BYTES) return false
            for (i in TAG.indices) {
                if (signature[i] != TAG[i]) return false
            }
            val d = digest(label, message)
            val mSig = signature.copyOfRange(TAG.size, TAG.size + MLDSA65_SIGNATURE_BYTES)
            val eSig = signature.copyOfRange(TAG.size + MLDSA65_SIGNATURE_BYTES, SIGNATURE_BYTES)

            val mVerifier = MLDSASigner()
            mVerifier.init(false, mldsaPublic)
            mVerifier.update(d, 0, d.size)
            val okM = try {
                mVerifier.verifySignature(mSig)
            } catch (_: Exception) {
                false
            }

            val eVerifier = Ed25519Signer()
            eVerifier.init(false, edPublic)
            eVerifier.update(d, 0, d.size)
            val okE = try {
                eVerifier.verifySignature(eSig)
            } catch (_: Exception) {
                false
            }
            return okM && okE
        }
    }

    fun generate(): PrivateKey {
        val mSeed = ByteArray(SEED_BYTES)
        val eSeed = ByteArray(SEED_BYTES)
        random.nextBytes(mSeed)
        random.nextBytes(eSeed)
        return fromSeeds(mSeed, eSeed)
    }

    fun fromSeeds(mldsaSeed: ByteArray, edSeed: ByteArray): PrivateKey {
        require(mldsaSeed.size == SEED_BYTES && edSeed.size == SEED_BYTES) { "hybridsig: wrong seed length" }
        val mPriv = MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, mldsaSeed)
        val ePriv = Ed25519PrivateKeyParameters(edSeed, 0)
        return PrivateKey(mldsaSeed.clone(), edSeed.clone(), mPriv, ePriv)
    }

    fun parsePublicKey(bytes: ByteArray): PublicKey {
        require(bytes.size == PUBLIC_KEY_BYTES) { "hybridsig: wrong public key length" }
        for (i in TAG.indices) {
            require(bytes[i] == TAG[i]) { "hybridsig: algorithm is not $ALG" }
        }
        val mBytes = bytes.copyOfRange(TAG.size, TAG.size + MLDSA65_PUBLIC_KEY_BYTES)
        val eBytes = bytes.copyOfRange(TAG.size + MLDSA65_PUBLIC_KEY_BYTES, PUBLIC_KEY_BYTES)
        return PublicKey(
            mldsaPublic = MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, mBytes),
            edPublic = Ed25519PublicKeyParameters(eBytes, 0),
        )
    }

    private fun digest(label: String, message: ByteArray): ByteArray {
        require(label.isNotEmpty() && label.indexOf('\u0000') < 0) {
            "hybridsig: label must be non-empty and contain no 0x00"
        }
        val md = MessageDigest.getInstance("SHA-256")
        md.update(label.toByteArray(Charsets.UTF_8))
        md.update(0)
        md.update(message)
        return md.digest()
    }
}

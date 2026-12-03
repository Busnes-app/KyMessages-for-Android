package org.kysecurity.messages.core

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.Security
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date

class CertFloorTest {
    init {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(BouncyCastleProvider())
        }
    }

    private fun selfSigned(
        alg: String,
        keySizeOrCurve: Any,
        sigAlg: String,
        subject: String = "CN=chat.example.com",
        issuer: String = subject,
    ): X509Certificate {
        val kpg = KeyPairGenerator.getInstance(alg, BouncyCastleProvider.PROVIDER_NAME)
        when (keySizeOrCurve) {
            is Int -> kpg.initialize(keySizeOrCurve)
            is String -> kpg.initialize(ECGenParameterSpec(keySizeOrCurve))
        }
        val kp = kpg.generateKeyPair()
        val now = Date()
        val later = Date(now.time + 86_400_000L)
        val builder = JcaX509v3CertificateBuilder(
            X500Name(issuer),
            BigInteger.ONE,
            now,
            later,
            X500Name(subject),
            kp.public,
        )
        val signer = JcaContentSignerBuilder(sigAlg).setProvider(BouncyCastleProvider.PROVIDER_NAME).build(kp.private)
        return JcaX509CertificateConverter().setProvider(BouncyCastleProvider.PROVIDER_NAME).getCertificate(builder.build(signer))
    }

    @Test
    fun acceptsRsa2048AndEcP256WithSha256() {
        CertFloor.check(listOf(selfSigned("RSA", 2048, "SHA256withRSA")))
        CertFloor.check(listOf(selfSigned("EC", "secp256r1", "SHA256withECDSA")))
        CertFloor.check(listOf(selfSigned("RSA", 2048, "SHA256withRSAandMGF1", issuer = "CN=CA")))
    }

    @Test
    fun rejectsWeakKeysAndSha1Signatures() {
        assertThrows(CertificateException::class.java) {
            CertFloor.check(listOf(selfSigned("RSA", 1024, "SHA256withRSA")))
        }
        assertThrows(CertificateException::class.java) {
            CertFloor.check(listOf(selfSigned("EC", "secp192r1", "SHA256withECDSA")))
        }
        assertThrows(CertificateException::class.java) {
            CertFloor.check(listOf(selfSigned("RSA", 2048, "SHA1withRSA", issuer = "CN=CA")))
        }
        assertThrows(CertificateException::class.java) {
            CertFloor.check(listOf(selfSigned("RSA", 2048, "SHA1withRSAandMGF1", issuer = "CN=CA")))
        }
    }

    @Test
    fun leafPinMatchesAndRejectsMismatch() {
        val certA = selfSigned("EC", "secp256r1", "SHA256withECDSA")
        val certB = selfSigned("EC", "secp256r1", "SHA256withECDSA")
        val pinA = TlsPins.ofLeaf(certA)
        assertTrue(TlsPins.valid(pinA))
        assertTrue(TlsPins.matches(certA, pinA))
        assertFalse(TlsPins.matches(certB, pinA))
        assertFalse(TlsPins.matches(certA, "sha256/not-valid"))
    }
}

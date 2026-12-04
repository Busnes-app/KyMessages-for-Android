package org.kysecurity.messages.core

import java.security.AlgorithmParameters
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager

/** Settles how one HTTPS connection is trusted, before anything is sent over it. */
fun interface Tls {
    fun secure(conn: HttpsURLConnection, pin: String?)
}

/**
 * Certificate strength floor matching KyDrive-for-Android and KyNotes-for-Android:
 * RSA >= 2048 bits, EC >= 256 bits, and SHA-2 or stronger signature on every verified certificate.
 * Unmeasurable key types (DSA, unnamed curves, unknown digests) are refused.
 */
object CertFloor {
    const val RSA_BITS = 2048
    const val EC_BITS = 256

    private val SHA2_OR_BETTER = Regex("""SHA-?(224|256|384|512|3-\d+)""")

    fun check(chain: List<X509Certificate>) {
        if (chain.isEmpty()) throw CertificateException("Server sent no certificate chain")
        for ((index, cert) in chain.withIndex()) {
            checkKey(cert)
            if (index != chain.lastIndex || cert.subjectX500Principal != cert.issuerX500Principal) {
                checkDigest(cert)
            }
        }
    }

    private fun checkKey(cert: X509Certificate) {
        when (val key = cert.publicKey) {
            is RSAPublicKey -> {
                val bits = key.modulus.bitLength()
                if (bits < RSA_BITS) refuse(cert, "an RSA key of $bits bits")
            }
            is ECPublicKey -> {
                val params = key.params ?: refuse(cert, "an elliptic-curve key without parameters")
                val bits = minOf(params.order.bitLength(), params.curve.field.fieldSize)
                if (bits < EC_BITS) refuse(cert, "an elliptic-curve key of $bits bits")
            }
            else -> refuse(cert, "a ${key.algorithm} key the certificate floor does not measure")
        }
    }

    private fun checkDigest(cert: X509Certificate) {
        val name = cert.sigAlgName.uppercase()
        if (SHA2_OR_BETTER.containsMatchIn(name)) return
        if (name == "RSASSA-PSS" || cert.sigAlgOID == "1.2.840.113549.1.1.10") {
            val encoded = cert.sigAlgParams ?: refuse(cert, "an RSASSA-PSS signature without parameters (defaults to SHA-1)")
            val spec = try {
                AlgorithmParameters.getInstance("RSASSA-PSS").run {
                    init(encoded)
                    getParameterSpec(PSSParameterSpec::class.java)
                }
            } catch (_: Exception) {
                refuse(cert, "an RSASSA-PSS signature with unreadable parameters")
            }
            val digestOk = SHA2_OR_BETTER.containsMatchIn(spec.digestAlgorithm.uppercase())
            val mgfSpec = spec.mgfParameters as? MGF1ParameterSpec
            val mgfOk = mgfSpec != null && SHA2_OR_BETTER.containsMatchIn(mgfSpec.digestAlgorithm.uppercase())
            if (digestOk && mgfOk) return
            refuse(cert, "an RSASSA-PSS signature with digest ${spec.digestAlgorithm}")
        }
        refuse(cert, "a ${cert.sigAlgName} signature")
    }

    private fun refuse(cert: X509Certificate, what: String): Nothing =
        throw CertificateException("Refusing ${cert.subjectX500Principal.name}: $what")
}

/**
 * Wraps the platform trust manager with [CertFloor] and optional leaf certificate pinning.
 * A different [pin] uses a distinct [SSLContext] so resumed TLS sessions cannot cross pins.
 */
fun floorTls(
    base: X509TrustManager,
    validate: (Array<X509Certificate>, String) -> List<X509Certificate>,
): Tls = object : Tls {
    @Volatile
    private var last: Pair<String?, SSLSocketFactory>? = null

    override fun secure(conn: HttpsURLConnection, pin: String?) {
        val factory = last?.takeIf { it.first == pin }?.second ?: floorSocketFactory(base, validate, pin).first.also {
            last = pin to it
        }
        conn.sslSocketFactory = factory
    }
}

/**
 * Builds an [SSLSocketFactory] and [X509TrustManager] pair enforcing [CertFloor] and optional
 * leaf certificate pinning, suitable for `OkHttpClient.Builder.sslSocketFactory` (WebSocket
 * signalling and LiveKit SFU connections).
 */
fun floorSocketFactory(
    base: X509TrustManager,
    validate: (Array<X509Certificate>, String) -> List<X509Certificate>,
    pin: String? = null,
): Pair<SSLSocketFactory, X509TrustManager> {
    val tm = FloorTrustManager(base, validate, pin)
    val factory = SSLContext.getInstance("TLS").run {
        init(null, arrayOf(tm), null)
        socketFactory
    }
    return factory to tm
}

private class FloorTrustManager(
    private val base: X509TrustManager,
    private val validate: (Array<X509Certificate>, String) -> List<X509Certificate>,
    private val pin: String?,
) : X509TrustManager {
    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String): Unit =
        throw CertificateException("Client certificates are not presented")

    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
        val validated = validate(chain, authType)
        CertFloor.check(validated)
        if (pin != null && !TlsPins.matches(validated.first(), pin)) {
            throw CertificateException("Server leaf certificate does not match pinned key")
        }
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = base.acceptedIssuers
}

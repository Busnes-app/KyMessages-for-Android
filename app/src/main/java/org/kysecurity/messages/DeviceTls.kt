package org.kysecurity.messages

import android.net.http.X509TrustManagerExtensions
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.floorTls
import java.security.KeyStore
import java.security.cert.CertificateException
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Single production [AuthApi] factory enforcing the platform trust store plus [CertFloor]
 * per target host so `X509TrustManagerExtensions` always validates the real host chain.
 */
object DeviceTls {
    private val byHost = ConcurrentHashMap<String, Tls>()

    private fun ofHost(host: String): Tls = byHost.computeIfAbsent(host.lowercase()) { h ->
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        val base = tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
            ?: throw CertificateException("No system X509TrustManager available")
        val ext = X509TrustManagerExtensions(base)
        floorTls(base) { chain, authType -> ext.checkServerTrusted(chain, authType, h) }
    }

    fun authApi(): AuthApi {
        val tls = Tls { conn: HttpsURLConnection, pin: String? ->
            val host = conn.url.host.takeIf { it.isNotBlank() }
                ?: throw CertificateException("Missing target host for TLS validation")
            ofHost(host).secure(conn, pin)
        }
        return AuthApi(tls = tls, allowLoopbackHttp = false)
    }
}

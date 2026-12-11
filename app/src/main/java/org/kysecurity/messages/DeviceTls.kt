package org.kysecurity.messages

import android.net.http.X509TrustManagerExtensions
import okhttp3.OkHttpClient
import org.kysecurity.messages.core.AuthApi
import org.kysecurity.messages.core.Tls
import org.kysecurity.messages.core.floorSocketFactory
import org.kysecurity.messages.core.floorTls
import org.kysecurity.messages.core.keyring.KeyringOriginPolicy
import java.security.KeyStore
import java.security.cert.CertificateException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Single production [AuthApi] and [OkHttpClient] factory enforcing the platform trust store plus
 * [CertFloor] per target host so `X509TrustManagerExtensions` always validates the real host chain.
 */
object DeviceTls {
    private val byHost = ConcurrentHashMap<String, Tls>()

    private fun systemTrustManager(): X509TrustManager {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        return tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
            ?: throw CertificateException("No system X509TrustManager available")
    }

    private fun ofHost(host: String): Tls = byHost.computeIfAbsent(host.lowercase()) { h ->
        val base = systemTrustManager()
        val ext = X509TrustManagerExtensions(base)
        floorTls(base) { chain, authType -> ext.checkServerTrusted(chain, authType, h) }
    }

    fun authApi(): AuthApi {
        val tls = Tls { conn: HttpsURLConnection, pin: String? ->
            val host = conn.url.host.takeIf { it.isNotBlank() }
                ?: throw CertificateException("Missing target host for TLS validation")
            ofHost(host).secure(conn, pin)
        }
        return AuthApi(
            tls = tls,
            allowLoopbackHttp = false,
            deniesOrigin = { KeyringOriginPolicy.isProductionOriginBlockedInStaging(it, BuildConfig.IS_STAGING) },
        )
    }

    /**
     * Builds an [OkHttpClient] bound to [host] with [CertFloor], optional leaf [pin], and redirects
     * disabled. Used for authenticated call WebSockets and LiveKit SFU connections.
     */
    fun okHttpClientForHost(host: String, pin: String? = null): OkHttpClient {
        val normalizedHost = host.trim().lowercase()
        if (normalizedHost.isEmpty()) {
            throw CertificateException("Missing target host for TLS validation")
        }
        val base = systemTrustManager()
        val ext = X509TrustManagerExtensions(base)
        val (factory, tm) = floorSocketFactory(base, { chain, authType ->
            ext.checkServerTrusted(chain, authType, normalizedHost)
        }, pin)
        return OkHttpClient.Builder()
            .sslSocketFactory(factory, tm)
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS)
            .pingInterval(25, TimeUnit.SECONDS)
            .build()
    }
}

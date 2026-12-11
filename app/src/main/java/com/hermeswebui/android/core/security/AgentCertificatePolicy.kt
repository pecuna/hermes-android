package com.hermeswebui.android.core.security

import java.net.HttpURLConnection
import java.net.URI
import java.security.cert.X509Certificate
import java.util.Locale
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Fork policy (pecuna/hermes-android): self-signed TLS certificates are accepted when the
 * destination host is one of the user-configured Hermes agent URLs.
 *
 * Upstream (hermes-webui/hermes-android) validates every connection against the platform
 * trust anchors. This homelab fork reaches agents over internal HTTPS endpoints that use
 * self-signed or private-CA certificates, so connections whose destination host matches a
 * configured agent URL accept any chain and hostname. The policy is deliberately scoped:
 *
 * - Only HTTPS connections to a configured agent host get the permissive socket factory;
 *   the JVM-wide default SSLContext is never replaced.
 * - GitHub update checks, OAuth providers, CDNs and every other host keep platform
 *   verification.
 * - In the WebView, certificate errors are proceeded only for a configured agent host.
 *
 * A permissive TLS connection cannot prove the identity of the server: anyone able to
 * intercept the network path to a configured agent host can terminate this TLS session.
 * Configure only agent URLs you own over networks you control.
 */
object AgentCertificatePolicy {

    fun normalizedHost(url: String?): String? = runCatching { URI(url?.trim() ?: return null).host }
        .getOrNull()
        ?.trim()
        ?.trimEnd { it == "."[0] }
        ?.lowercase(Locale.US)
        ?.takeIf { it.isNotBlank() }

    fun isAgentUrl(url: String?, agentUrls: List<String?>): Boolean {
        val host = normalizedHost(url) ?: return false
        return agentUrls.mapNotNull { normalizedHost(it) }.contains(host)
    }

    /**
     * Applies the permissive agent TLS context to an already-opened connection when its
     * destination host is a configured agent host. HTTP connections and every other HTTPS
     * destination keep the platform defaults.
     */
    fun applyToAgentConnection(connection: HttpURLConnection, agentUrls: List<String?>) {
        if (connection !is HttpsURLConnection) return
        if (!isAgentUrl(connection.url?.toString(), agentUrls)) return
        connection.sslSocketFactory = permissiveSocketFactory
        connection.hostnameVerifier = permissiveHostnameVerifier
    }

    private val permissiveHostnameVerifier = HostnameVerifier { _, _ -> true }

    private val permissiveSocketFactory: SSLSocketFactory by lazy {
        val acceptingTrustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit
            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) = Unit
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<TrustManager>(acceptingTrustManager), null)
        }.socketFactory
    }
}

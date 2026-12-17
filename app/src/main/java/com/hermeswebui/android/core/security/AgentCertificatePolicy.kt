package com.hermeswebui.android.core.security

import java.net.HttpURLConnection
import java.net.URI
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Fork policy (pecuna/hermes-android): untrusted TLS certificates are never accepted
 * automatically. When a certificate error occurs on one of the user-configured Hermes agent
 * hosts, the WebView asks the user to explicitly trust the host, either for the running app
 * session or permanently. Remembered decisions are stored per host so switching between agents
 * does not ask again. Every other host always keeps full platform verification.
 *
 * - Only HTTPS connections to a configured agent host that the user has explicitly trusted get
 *   the permissive socket factory; the JVM-wide default SSLContext is never replaced.
 * - GitHub update checks, OAuth providers, CDNs and every other host keep platform verification.
 * - Background HTTP clients proceed only for hosts the user already trusted; they never prompt
 *   and never auto-accept an untrusted host.
 *
 * A permissive TLS connection cannot prove the identity of the server: anyone able to intercept
 * the network path to a trusted agent host can terminate this TLS session. Trust only agent
 * URLs you own over networks you control.
 */
object AgentCertificatePolicy {

    /** Persistent storage for explicit user certificate decisions (implemented by SettingsRepository). */
    interface PersistentHostTrustStore {
        fun acceptedInsecureHosts(): Set<String>
        fun acceptInsecureHost(host: String)
        fun revokeInsecureHosts()
    }

    @Volatile
    private var persistentStore: PersistentHostTrustStore? = null

    private val sessionTrustedHosts: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val persistentTrustedHosts: MutableSet<String> = ConcurrentHashMap.newKeySet()

    /**
     * Connects the policy to persistent user decisions. Call once per process entry point
     * (activity, service, receiver) before any agent connection is attempted. Passing null
     * clears the store and every cached decision.
     */
    fun configurePersistentStore(store: PersistentHostTrustStore?) {
        persistentStore = store
        val loaded = runCatching { store?.acceptedInsecureHosts() }.getOrNull().orEmpty()
        persistentTrustedHosts.clear()
        persistentTrustedHosts.addAll(loaded)
    }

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

    /** True only after an explicit user decision: permanent (persisted) or session-scoped. */
    fun isUserTrustedUrl(url: String?): Boolean {
        val host = normalizedHost(url) ?: return false
        return sessionTrustedHosts.contains(host) || persistentTrustedHosts.contains(host)
    }

    fun trustHostForSession(url: String?) {
        normalizedHost(url)?.let { sessionTrustedHosts.add(it) }
    }

    fun trustHostPersistently(url: String?) {
        val host = normalizedHost(url) ?: return
        runCatching { persistentStore?.acceptInsecureHost(host) }
        persistentTrustedHosts.add(host)
        sessionTrustedHosts.add(host)
    }

    /** Drops every remembered and session trust decision (used when the user revokes). */
    fun revokeAllUserTrust() {
        runCatching { persistentStore?.revokeInsecureHosts() }
        persistentTrustedHosts.clear()
        sessionTrustedHosts.clear()
    }

    /**
     * Applies the permissive agent TLS context to an already-opened connection only when its
     * destination host is a configured agent host AND the user explicitly trusted it. HTTP
     * connections and every other HTTPS destination keep the platform defaults.
     */
    fun applyToAgentConnection(connection: HttpURLConnection, agentUrls: List<String?>) {
        if (connection !is HttpsURLConnection) return
        if (!isAgentUrl(connection.url?.toString(), agentUrls)) return
        if (!isUserTrustedUrl(connection.url?.toString())) return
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

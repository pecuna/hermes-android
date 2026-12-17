package com.hermeswebui.android.core.security

import android.app.Activity
import android.app.AlertDialog
import java.net.URL
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Locale
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509ExtendedTrustManager

/**
 * Shows the certificate chain presented by an agent host so the user can
 * inspect it before deciding whether to trust it. The chain is read over a
 * dedicated handshake probe used only to observe the TLS session; it carries
 * no user data and grants no trust. If the probe cannot connect, the dialog
 * states that the chain is unavailable.
 */
object CertificateViewer {

    private val probeTrustManager = object : X509ExtendedTrustManager() {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
        override fun checkClientTrusted(
            chain: Array<X509Certificate>, authType: String, engine: javax.net.ssl.SSLEngine
        ) {
        }

        override fun checkClientTrusted(
            chain: Array<X509Certificate>, authType: String, socket: java.net.Socket
        ) {
        }

        override fun checkServerTrusted(
            chain: Array<X509Certificate>, authType: String, engine: javax.net.ssl.SSLEngine
        ) {
        }

        override fun checkServerTrusted(
            chain: Array<X509Certificate>, authType: String, socket: java.net.Socket
        ) {
        }

        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }

    fun show(activity: Activity, url: String?, host: String) {
        Thread {
            val chain = runCatching { fetchChain(url, host) }.getOrNull()
            activity.runOnUiThread {
                if (chain != null && chain.isNotEmpty()) {
                    showDetails(activity, "Certificate chain for " + host, summaryText(chain))
                } else {
                    showDetails(
                        activity,
                        "Certificate for " + host,
                        "The live certificate chain could not be retrieved from " + host +
                            ". Check that the agent is reachable and try again."
                    )
                }
            }
        }.start()
    }

    private fun fetchChain(url: String?, host: String): Array<X509Certificate>? {
        val parsed = runCatching { url?.let { URL(it) } }.getOrNull()
        val targetHost = parsed?.host?.takeIf { it.isNotBlank() } ?: host
        val targetPort = parsed?.port?.takeIf { it > 0 } ?: 443
        val context = SSLContext.getInstance("TLS")
        context.init(null, arrayOf(probeTrustManager), null)
        val socket = context.socketFactory.createSocket(targetHost, targetPort) as SSLSocket
        return try {
            socket.startHandshake()
            socket.session.peerCertificates
                .filterIsInstance<X509Certificate>()
                .toTypedArray()
                .takeIf { it.isNotEmpty() }
        } finally {
            runCatching { socket.close() }
        }
    }

    fun summaryText(chain: Array<X509Certificate>): String {
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm z", Locale.US)
        val sb = StringBuilder()
        chain.forEachIndexed { index, cert ->
            val san = runCatching {
                cert.subjectAlternativeNames.orEmpty()
                    .filter { it.size > 1 }
                    .joinToString(", ") { entry ->
                        val value = entry[1]
                        if (value is String) value else value.toString()
                    }
            }.getOrDefault("")
            val digest = runCatching {
                java.security.MessageDigest.getInstance("SHA-256")
                    .digest(cert.encoded)
                    .joinToString(":") { b -> String.format("%02X", b) }
            }.getOrDefault("unavailable")
            if (index > 0) sb.append("\n\n")
            sb.append("#").append(index + 1)
            if (index == 0) sb.append(" (leaf)")
            sb.append("\nSubject: ").append(cert.subjectX500Principal.name)
            sb.append("\nIssuer: ").append(cert.issuerX500Principal.name)
            sb.append("\nSerial: ").append(cert.serialNumber.toString(16))
            if (san.isNotEmpty()) sb.append("\nSANs: ").append(san)
            sb.append("\nValid: ").append(fmt.format(cert.notBefore))
                .append(" to ").append(fmt.format(cert.notAfter))
            sb.append("\nSHA-256: ").append(digest)
        }
        if (chain.size == 1) {
            sb.append(
                "\n\nNote: the server presented only its leaf certificate; the issuing CA\n"
                    + "certificate was not sent by the server, so the rest of the chain is\n"
                    + "not visible here."
            )
        }
        return sb.toString()
    }

    private fun showDetails(activity: Activity, title: String, body: String) {
        val scroll = android.widget.ScrollView(activity)
        val text = android.widget.TextView(activity)
        text.setTextIsSelectable(true)
        text.setPadding(48, 24, 48, 24)
        text.textSize = 12f
        text.typeface = android.graphics.Typeface.MONOSPACE
        text.text = body
        scroll.addView(text)
        runCatching {
            AlertDialog.Builder(activity)
                .setTitle(title)
                .setView(scroll)
                .setPositiveButton("Close", null)
                .show()
        }
    }
}

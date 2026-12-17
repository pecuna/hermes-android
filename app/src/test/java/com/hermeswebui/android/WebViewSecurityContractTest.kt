package com.hermeswebui.android

import com.google.common.truth.Truth.assertThat
import com.google.common.truth.Truth.assertWithMessage
import java.io.File
import org.junit.Test

/**
 * Source-level guards for invariants that otherwise live only in AGENTS.md prose. These are
 * deliberately blunt: they fail on the shape of the code, not on behavior, so a future change
 * that reintroduces a documented regression is stopped before it reaches a device.
 *
 * - Issue #127 (fork-adjusted): WebView certificate acceptance is scoped by
 *   AgentCertificatePolicy to the user-configured agent host; every other host
 *   is still cancelled.
 * - Fork identity: applicationId tech.iskren.hermeswebui.android so this build
 *   installs alongside the official app.
 * - Issue #7: Android never writes the WebUI dashboard configuration.
 * - Issues #6 / #35: no long-press interception that would break text selection.
 * - Declared permissions that WebUI voice, notifications and LAN access depend on.
 */
class WebViewSecurityContractTest {
    private val mainDir: File = listOf(File("src/main"), File("app/src/main"))
        .firstOrNull { it.isDirectory }
        ?: error("Run from the repository root or the app module")

    private val manifest: String = File(mainDir, "AndroidManifest.xml").readText()

    private val kotlinSources: Map<String, String> = File(mainDir, "java")
        .walkTopDown()
        .filter { it.isFile && it.extension == "kt" }
        .associate { it.relativeTo(mainDir).invariantSeparatorsPath to it.readText() }

    /** Sources with `//` and block comments removed so prose that mentions a rule cannot trip it. */
    private val codeOnly: Map<String, String> = kotlinSources.mapValues { (_, text) -> stripComments(text) }

    @Test
    fun `sources were found so the guards cannot pass vacuously`() {
        assertThat(kotlinSources.keys.any { it.endsWith("MainActivity.kt") }).isTrue()
        assertThat(kotlinSources.size).isGreaterThan(20)
    }

    @Test
    fun `the hosted webview is attached match_parent so viewport units are not zero`() {
        // Issue #184: a null/WRAP_CONTENT layout height makes Chromium lay out the main frame at
        // zero height, so vh/dvh/svh/lvh and html{height:100%} all resolve to 0.
        val shell = codeOnly.entries.single { it.key.endsWith("ui/web/WebShell.kt") }.value
        val factory = shell.substringAfter("AndroidView(").substringBefore("PullRefreshIndicator")
        assertThat(factory).contains("layoutParams")
        assertThat(factory).contains("MATCH_PARENT")
        assertThat(factory).doesNotContain("WRAP_CONTENT")
    }

    @Test
    fun `ssl errors require an explicit user trust decision`() {
        // Fork policy (pecuna/hermes-android): certificate errors on configured agent hosts
        // are never accepted automatically. The user is asked once per host; a remembered
        // decision (persistent or session-scoped) gates every later proceed, so switching
        // between agents does not ask again.
        val overrides = codeOnly.flatMap { (path, text) ->
            bodiesOf(text, "override fun onReceivedSslError(").map { path to it }
        }
        assertThat(overrides).isNotEmpty()
        overrides.forEach { (path, body) ->
            assertWithMessage(path + " onReceivedSslError").that(body).contains("cancel()")
            val proceedCalls = body.split(".proceed()").size - 1
            assertWithMessage(path + " onReceivedSslError").that(proceedCalls).isAtMost(1)
            if (proceedCalls == 1) {
                assertWithMessage(path + " proceed must stay scoped to configured agent hosts")
                    .that(body).contains("AgentCertificatePolicy.isAgentUrl(")
                assertWithMessage(path + " proceed must require an explicit user decision")
                    .that(body).contains("AgentCertificatePolicy.isUserTrustedUrl(")
                assertWithMessage(path + " untrusted agent certificate errors must prompt the user")
                    .that(body).contains("promptUntrustedAgentCertificate(")
                assertWithMessage(path + " user-trust guard must precede proceed")
                    .that(body.indexOf("AgentCertificatePolicy.isUserTrustedUrl("))
                    .isLessThan(body.indexOf(".proceed()"))
            }
        }
        val mainActivity = codeOnly.entries.first { it.key.endsWith("MainActivity.kt") }.value
        val prompt = bodiesOf(mainActivity, "fun showAgentCertificateDecisionDialog(").single()
        assertWithMessage("prompt must offer persistent trust, session trust and rejection")
            .that(prompt)
            .contains("setPositiveButton(")
        assertThat(prompt).contains("setNeutralButton(")
        assertThat(prompt).contains("setNegativeButton(")
        assertThat(prompt).contains("AgentCertificatePolicy.trustHostPersistently(")
        assertThat(prompt).contains("AgentCertificatePolicy.trustHostForSession(")
        assertWithMessage("process entry points must configure the persistent trust store")
            .that(mainActivity)
            .contains("AgentCertificatePolicy.configurePersistentStore(")
    }

    @Test
    fun `the ssl error handler type is only used by the cancelling override`() {
        // Any other use of SslErrorHandler could call proceed() from somewhere this guard does not see.
        val uses = codeOnly.values.sumOf { text ->
            text.lines()
                .filterNot { it.trimStart().startsWith("import ") }
                .sumOf { Regex("""\bSslErrorHandler\b""").findAll(it).count() }
        }
        val overrides = codeOnly.values.sumOf { Regex("""override fun onReceivedSslError\(""").findAll(it).count() }
        val promptHelpers = codeOnly.values.sumOf { it.split("private fun promptUntrustedAgentCertificate(").size - 1 }
        assertThat(uses).isEqualTo(overrides + promptHelpers)
    }

    @Test
    fun `android never touches the WebUI dashboard config endpoint`() {
        codeOnly.forEach { (path, text) ->
            assertWithMessage(path).that(text).doesNotContain("dashboard/config")
        }
    }

    @Test
    fun `no long click interception or synthesized context menu`() {
        val forbidden = listOf(
            "setOnLongClickListener",
            "OnLongClickListener",
            "startActionMode",
            "onCreateActionMode",
            "contextmenu",
            "touchcancel"
        )
        codeOnly.forEach { (path, text) ->
            forbidden.forEach { token ->
                assertWithMessage("$path must not use $token").that(text).doesNotContain(token)
            }
        }
        val mainActivity = codeOnly.entries.single { it.key.endsWith("/MainActivity.kt") }.value
        assertThat(mainActivity).contains("isLongClickable = true")
    }

    @Test
    fun `main and popup WebViews handle HTTP authentication through the trusted-host prompt`() {
        val mainActivity = codeOnly.entries.single { it.key.endsWith("/MainActivity.kt") }.value
        assertThat(Regex("""override fun onReceivedHttpAuthRequest\(""").findAll(mainActivity).count())
            .isEqualTo(2)
        assertThat(Regex("""showHttpAuthPrompt\(handler, host, realm\)""").findAll(mainActivity).count())
            .isEqualTo(2)
        val popupFactory = bodiesOf(mainActivity, "private fun createPopupWindow(").single()
        assertThat(popupFactory).contains("webViewClient = buildPopupWebViewClient(this)")
        val popupClient = bodiesOf(mainActivity, "private fun buildPopupWebViewClient(").single()
        assertThat(popupClient).contains("override fun onReceivedHttpAuthRequest(")
        assertThat(popupClient).contains("showHttpAuthPrompt(handler, host, realm)")
        val prompt = bodiesOf(mainActivity, "private fun showHttpAuthPrompt(").single()
        assertThat(prompt).contains("if (!currentWebTrustPolicy().isTrustedHttpAuthHost(host)) {")
        val untrusted = bodiesOf(prompt, "if (!currentWebTrustPolicy().isTrustedHttpAuthHost(host))").single()
        assertThat(untrusted).contains("handler.cancel()")
        assertThat(untrusted).contains("return")
        assertThat(untrusted.indexOf("handler.cancel()")).isLessThan(untrusted.indexOf("return"))
        assertThat(prompt.indexOf("isTrustedHttpAuthHost(host)"))
            .isLessThan(prompt.indexOf("PendingHttpAuthPrompt(handler, authHost, remember = true)"))
        // Fork adjustment: per-host encrypted credential storage replaces the upstream
        // never-persist contract. A silent proceed is permitted only for credentials read back
        // from the encrypted store, after the trusted-host gate has already returned.
        assertThat(prompt).contains("getHttpAuthCredentials(authHost)?.let { stored ->")
        assertThat(Regex("""handler\.proceed\(""").findAll(prompt).count()).isEqualTo(1)
        assertThat(prompt).contains("handler.proceed(stored.first, stored.second)")
        assertThat(prompt).contains("setOnClickListener")
        assertThat(prompt.indexOf("setOnClickListener"))
            .isLessThan(prompt.indexOf("proceedHttpAuthPrompt(prompt, enteredUsername, enteredPassword)"))
        listOf(
            "getHttpAuthCredential(",
            "saveHttpAuthCredential(",
            "useHttpAuthUsernamePassword(",
            "getHttpAuthUsernamePassword(",
            "setHttpAuthUsernamePassword("
        ).forEach { forbidden ->
            codeOnly.forEach { (path, text) ->
                assertWithMessage("$path must not use $forbidden").that(text).doesNotContain(forbidden)
            }
        }
        val proceed = bodiesOf(mainActivity, "private fun proceedHttpAuthPrompt(").single()
        assertThat(proceed).contains("prompt.handler.proceed(username, password)")
        val cancel = bodiesOf(mainActivity, "private fun cancelHttpAuthPrompt(").single()
        assertThat(cancel).contains("prompt.handler.cancel()")
        val destroy = bodiesOf(mainActivity, "override fun onDestroy()").single()
        assertThat(destroy).contains("cancelHttpAuthPrompt(prompt)")
        assertThat(destroy).contains("prompt.dialog?.dismiss()")
    }

    @Test
    fun `clipboard and image input stay on scoped message bridges with no javascript interface`() {
        // Issue #180: the clipboard fallback must use the trust-checked WebMessageListener, never
        // addJavascriptInterface, and image input must be advertised only for the configured route.
        codeOnly.forEach { (path, text) ->
            assertWithMessage("$path must not use addJavascriptInterface")
                .that(text).doesNotContain("addJavascriptInterface")
        }
        val coordinator = codeOnly.entries
            .single { it.key.endsWith("HermesClipboardBridgeCoordinator.kt") }.value
        assertThat(coordinator).contains("isTrustedSource(sourceOrigin, isMainFrame)")
        assertThat(coordinator.indexOf("isTrustedSource(sourceOrigin, isMainFrame)"))
            .isLessThan(coordinator.indexOf("primaryClip"))

        val mainActivity = codeOnly.entries.single { it.key.endsWith("MainActivity.kt") }.value
        assertThat(mainActivity).contains("acceptsImageInput = { matchesConfiguredWebUiRoute(url) }")
        val delivery = bodiesOf(mainActivity, "private fun deliverCommittedImage(").single()
        assertThat(delivery).contains("matchesConfiguredWebUiRoute(webView.url)")
        assertThat(delivery).contains("buildOriginGuardedRuntimeScript(")
    }

    @Test
    fun `switching servers wipes the old session before loading the new host`() {
        // A session from one server must never carry over to another: cookies, web storage, cache,
        // form data and history are all cleared, and the wipe runs before the profile changes.
        val mainActivity = codeOnly.entries.single { it.key.endsWith("MainActivity.kt") }.value
        val wipe = bodiesOf(mainActivity, "private fun clearWebViewStateForServerSwitch(").single()
        listOf(
            "removeAllCookies(",
            "WebStorage.getInstance().deleteAllData()",
            "clearHistory()",
            "clearCache(true)",
            "clearFormData()"
        ).forEach { call -> assertWithMessage("server-switch wipe").that(wipe).contains(call) }

        val switchBody = bodiesOf(mainActivity, "private fun performServerProfileSwitch(").single()
        val wipeAt = switchBody.indexOf("clearWebViewStateForServerSwitch()")
        val switchAt = switchBody.indexOf("viewModel.switchServerProfile(")
        assertThat(wipeAt).isAtLeast(0)
        assertThat(switchAt).isGreaterThan(wipeAt)
    }

    @Test
    fun `sign in with chrome launches only a verified auth tab and returns only verified callbacks`() {
        // Issue #184: an unsupported browser silently opens a plain Custom Tab that can never return
        // the callback, so Auth Tab support is checked and the browser pinned before launching.
        val mainActivity = codeOnly.entries.single { it.key.endsWith("MainActivity.kt") }.value
        val launch = bodiesOf(mainActivity, "private fun launchBrowserSignIn(").single()
        val launchAt = launch.indexOf("authTab.launch(")
        listOf(
            "isBrowserSignInEnabled()",
            "BrowserSignIn.authTabCallback(",
            "CustomTabsClient.isAuthTabSupported(",
            "intent.setPackage(browserPackage)"
        ).forEach { guard ->
            assertWithMessage("launchBrowserSignIn guard $guard").that(launch.indexOf(guard)).isAtLeast(0)
            assertWithMessage("launchBrowserSignIn guard $guard").that(launch.indexOf(guard)).isLessThan(launchAt)
        }
        val result = bodiesOf(mainActivity, "private fun onBrowserSignInResult(").single()
        assertThat(result).contains("isBrowserSignInStillTrusted(pending)")
        assertThat(result).contains("pending.flow.isVerifiedCallbackUrl(callbackUrl)")
        assertThat(manifest).contains("android.support.customtabs.action.CustomTabsService")
    }

    @Test
    fun `manifest declares the permissions WebUI features depend on`() {
        val declared = Regex("""<uses-permission[^>]*android:name="([^"]+)"""")
            .findAll(manifest)
            .map { it.groupValues[1] }
            .toSet()
        listOf(
            "android.permission.INTERNET",
            "android.permission.RECORD_AUDIO",
            "android.permission.MODIFY_AUDIO_SETTINGS",
            "android.permission.POST_NOTIFICATIONS",
            "android.permission.ACCESS_LOCAL_NETWORK"
        ).forEach { assertWithMessage(it).that(declared).contains(it) }
    }

    @Test
    fun `manifest does not request broad storage access`() {
        // Downloads use the shared Download folder through DownloadManager (Issue #130).
        val declared = Regex("""<uses-permission[^>]*android:name="([^"]+)"""")
            .findAll(manifest)
            .map { it.groupValues[1] }
            .toSet()
        assertThat(declared).containsNoneOf(
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
            "android.permission.MANAGE_EXTERNAL_STORAGE"
        )
    }

    private fun stripComments(text: String): String {
        val noBlock = Regex("""/\*.*?\*/""", RegexOption.DOT_MATCHES_ALL).replace(text, "")
        // Skip `://` so URLs inside string literals survive.
        return Regex("""(?<!:)//[^\n]*""").replace(noBlock, "")
    }

    /** Returns the brace-balanced bodies of every function that starts with [signature]. */
    private fun bodiesOf(text: String, signature: String): List<String> {
        val bodies = mutableListOf<String>()
        var from = 0
        while (true) {
            val start = text.indexOf(signature, from)
            if (start < 0) break
            val open = text.indexOf('{', start)
            if (open < 0) break
            var depth = 0
            var end = open
            while (end < text.length) {
                when (text[end]) {
                    '{' -> depth++
                    '}' -> {
                        depth--
                        if (depth == 0) break
                    }
                }
                end++
            }
            bodies += text.substring(open, minOf(end + 1, text.length))
            from = end
        }
        return bodies
    }

    @Test
    fun httpAuthCredentialsAutoFillPerHostAndPersistOnlyAfterPageLoad() {
        val main = codeOnly.getValue("java/com/hermeswebui/android/MainActivity.kt")
        val promptSection = main.substringAfter("private fun showHttpAuthPrompt")
            .substringBefore("private fun cancelHttpAuthPrompt")
        assertWithMessage("stored HTTP auth credentials must be offered before prompting")
            .that(promptSection.contains("settingsRepository.getHttpAuthCredentials("))
            .isTrue()
        assertWithMessage("rejected stored credentials must be purged so a stale password cannot loop")
            .that(promptSection.contains("settingsRepository.clearHttpAuthCredentials("))
            .isTrue()
        val proceedSection = main.substringAfter("private fun proceedHttpAuthPrompt")
            .substringBefore("private fun")
        assertWithMessage("sign-in must not write credentials before the page load confirms them")
            .that(proceedSection.contains("settingsRepository.saveHttpAuthCredentials("))
            .isFalse()
        val settings = codeOnly.getValue("java/com/hermeswebui/android/data/SettingsRepository.kt")
        assertWithMessage("HTTP auth credentials must live in the encrypted preferences store")
            .that(settings.contains("EncryptedSharedPreferences.create("))
            .isTrue()
    }

    @Test
    fun webUiLoginPageAutofillIsTrustedOriginGatedAndBridgeSafe() {
        val main = codeOnly.getValue("java/com/hermeswebui/android/MainActivity.kt")
        val scopeFn = main.substringAfter("private fun webUiLoginScope").substringBefore("private fun injectWebUiLoginHelper")
        assertWithMessage("login autofill must run only for trusted configured agent origins")
            .that(scopeFn.contains("isTrustedHttpAuthHost(host)"))
            .isTrue()
        val inject = main.substringAfter("private fun injectWebUiLoginHelper").substringBefore("private fun installWebUiLoginBridgeIfNeeded")
        assertWithMessage("login helper must submit only from the login route")
            .that(inject.contains("endsWith("))
            .isTrue()
        val bridge = main.substringAfter("private fun installWebUiLoginBridgeIfNeeded").substringBefore("private val webUiLoginHelperScript")
        assertWithMessage("login bridge must use the WebMessageListener pattern only")
            .that(bridge.contains("addWebMessageListener"))
            .isTrue()
        assertWithMessage("login bridge must re-check the trusted host on every message")
            .that(bridge.contains("isTrustedHttpAuthHost(host)"))
            .isTrue()
        val helper = java.io.File("src/main/assets/webui_login_helper.js").readText()
        assertWithMessage("the login helper asset must submit to the auth endpoint and report through the bridge")
            .that(helper.contains("api/auth/login") && helper.contains("HermesWebUiLoginBridge"))
            .isTrue()
        assertWithMessage("the login helper asset must drive the login password field")
            .that(helper.contains("getElementById("))
            .isTrue()
    }

    @Test
    fun consentDialogLinksToCertificateViewer() {
        val main = kotlinSources.entries.first { it.key.endsWith("MainActivity.kt") }.value
        assertWithMessage("consent dialog must offer a tappable certificate viewer link")
            .that(
                main.contains("ClickableSpan") &&
                    main.contains("CertificateViewer.show(") &&
                    main.contains("LinkMovementMethod")
            )
            .isTrue()
    }

    @Test
    fun certificateViewerExposesChainDetailsAndFallback() {
        val viewer = kotlinSources.entries.first { it.key.endsWith("CertificateViewer.kt") }.value
        assertWithMessage("viewer must read the real chain and show identity, validity and fingerprints")
            .that(
                viewer.contains("peerCertificates") &&
                    viewer.contains("runOnUiThread") &&
                    viewer.contains("SHA-256") &&
                    viewer.contains("subjectAlternativeNames") &&
                    viewer.contains("summaryText")
            )
            .isTrue()
    }

    @Test
    fun linkMovementIsArmedBeforeDialogShows() {
        val main = kotlinSources.entries.first { it.key.endsWith("MainActivity.kt") }.value
        val consent = main.substringAfter("private fun promptUntrustedAgentCertificate")
        val listener = consent.indexOf("setOnShowListener")
        val shown = consent.indexOf("dialog.show()")
        val appliedAfter = consent.indexOf("movementMethod", shown + 1)
        assertWithMessage(
            "the link movement method must be armed before show() and applied again after show(); " +
                "a listener attached after show() never fires and the certificate link stays dead"
        )
            .that(listener in 1 until shown && appliedAfter > shown)
            .isTrue()
    }

    @Test
    fun tlsConsentRequiredRoutesThroughCertificateDialogOnAllValidationPaths() {
        val main = kotlinSources.entries.first { it.key.endsWith("MainActivity.kt") }.value
        val coordinator =
            kotlinSources.entries.first { it.key.endsWith("HermesServerProfileCoordinator.kt") }.value
        val client = kotlinSources.entries.first { it.key.endsWith("HermesApiClient.kt") }.value
        assertWithMessage("untrusted-agent TLS must surface a dedicated consent status")
            .that(client.contains("TLS_CONSENT_REQUIRED") && client.contains("isUserTrustedUrl(baseUrl)"))
            .isTrue()
        assertWithMessage(
            "server validation, switch, save, edit and startup flows must all route TLS consent " +
                "through the shared certificate dialog instead of a blind proceed-anyway button"
        )
            .that(
                main.contains("TLS_CONSENT_REQUIRED") &&
                    main.contains("showAgentCertificateDecisionDialog") &&
                    coordinator.contains("TLS_CONSENT_REQUIRED") &&
                    coordinator.contains("showAgentCertificateDecisionDialog") &&
                    coordinator.contains("tlsConsentRetry")
            )
            .isTrue()
    }

    @Test
    fun singleCertificateChainExplainsMissingIssuer() {
        val viewer =
            kotlinSources.entries.first { it.key.endsWith("CertificateViewer.kt") }.value
        assertWithMessage("the viewer must explain when only the leaf certificate was presented")
            .that(viewer.contains("chain.size == 1") && viewer.contains("only its leaf certificate"))
            .isTrue()
    }
}

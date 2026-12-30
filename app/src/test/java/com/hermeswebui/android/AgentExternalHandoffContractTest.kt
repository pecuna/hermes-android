package com.hermeswebui.android

import com.google.common.truth.Truth.assertThat
import com.google.common.truth.Truth.assertWithMessage
import java.io.File
import org.junit.Test

/**
 * Source-level guards for the dead-agent browser-loop fix: a faulty or unreachable agent must
 * never cause endless external browser launches, and the in-app error screen with the
 * Edit-server-URL action must remain the user recovery path.
 */
class AgentExternalHandoffContractTest {
    private val mainDir: File = listOf(File("src/main"), File("app/src/main"))
        .firstOrNull { it.isDirectory }
        ?: error("Run from the repository root or the app module")

    private val kotlinSources: Map<String, String> = File(mainDir, "java")
        .walkTopDown()
        .filter { it.isFile && it.extension == "kt" }
        .associate { it.relativeTo(mainDir).invariantSeparatorsPath to it.readText() }

    private val mainActivity: String =
        kotlinSources.entries.first { it.key.endsWith("MainActivity.kt") }.value

    private fun bodyOf(text: String, signature: String): String {
        val start = text.indexOf(signature)
        assertThat(start).isAtLeast(0)
        val end = text.indexOf("\n    private ", start + signature.length)
        return text.substring(start, if (end < 0) text.length else end)
    }

    @Test
    fun automaticExternalHandoffIsRateLimitedAndRaisesErrorScreen() {
        val guard = bodyOf(mainActivity, "private fun automaticExternalHandoff(")
        assertWithMessage("server-driven handoffs must be rate-limited per host")
            .that(guard.contains("autoHandoffLaunchHost") && guard.contains("10_000L"))
            .isTrue()
        assertWithMessage("a suppressed handoff must raise the in-app error screen without auto-retry")
            .that(guard.contains("viewModel.onPageError(") && guard.contains("retryAutomatically = false"))
            .isTrue()
    }

    @Test
    fun automaticNavigationPathsNeverOpenBrowsersDirectly() {
        val nav = bodyOf(mainActivity, "private fun handleMainWebViewNavigation(")
        assertThat(nav).contains("automaticExternalHandoff(target)")
        assertThat(nav).doesNotContain("openInExternalBrowser(target)")
        assertThat(nav).doesNotContain("openDashboardInCustomTab(target)")

        val win = bodyOf(mainActivity, "private fun handleNewWindowUrl(")
        assertThat(win).contains("automaticExternalHandoff(url)")
        assertThat(win).doesNotContain("openInExternalBrowser(url)")
        assertThat(win).doesNotContain("openDashboardInCustomTab(url)")
    }

    @Test
    fun selectedAgentOriginNeverBouncesToCustomTab() {
        val nav = bodyOf(mainActivity, "private fun handleMainWebViewNavigation(")
        val sameOrigin = nav.indexOf("hasSameOrigin(target, viewModel.uiState.value.settings.serverUrl, ignoreScheme = true)")
        val tab = nav.indexOf("openDashboardInCustomTab")
        assertWithMessage("the selected agent route must stay in the WebView before any Custom Tab branch")
            .that(sameOrigin >= 0 && tab >= 0 && sameOrigin < tab)
            .isTrue()
    }

    @Test
    fun savedProfilesAreAllowedHosts() {
        val settings =
            kotlinSources.entries.first { it.key.endsWith("data/SettingsRepository.kt") }.value
        assertWithMessage("every saved agent host must be in the navigation allowlist")
            .that(settings.contains("getProfiles().mapNotNull { UrlOrigins.hostFrom(it.url) }"))
            .isTrue()
    }

    @Test
    fun explicitUserHandoffsRemainUnguarded() {
        val start = mainActivity.indexOf("onOpenExternal = {")
        assertThat(start).isAtLeast(0)
        val region = mainActivity.substring(start, start + 320)
        assertWithMessage("the error-screen browser button must stay a direct one-tap open")
            .that(region.contains("openInExternalBrowser(") && !region.contains("automaticExternalHandoff"))
            .isTrue()
    }
}

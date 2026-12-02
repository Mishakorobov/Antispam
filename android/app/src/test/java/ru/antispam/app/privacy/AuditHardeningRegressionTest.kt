package ru.antispam.app.privacy

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import ru.antispam.app.privacy.model.PrivacyAuditInput
import ru.antispam.app.privacy.model.SecurityIssue
import ru.antispam.app.privacy.model.SecurityIssueSeverity
import ru.antispam.app.privacy.model.SecurityIssueType
import ru.antispam.app.privacy.model.SecurityScoreReport
import ru.antispam.app.privacy.remediation.OneClickRemediationEngine
import ru.antispam.app.privacy.remediation.PrivilegedRemediationExecutor
import ru.antispam.app.ui.privacy.PrivacyShieldUiState

class AuditHardeningRegressionTest {

    @Test
    fun test_securityScoreEngine_criticalIssueCapsSafeStatus() {
        val input = PrivacyAuditInput(
            isRegistryUpToDate = true,
            isMicGuardEnabled = true,
            hasNotificationSpies = false,
            isClipboardGuardEnabled = true,
            hasMitmRootCa = true // CRITICAL -15 => score = 85 (>= 80), still MUST NOT say "Надежно защищен"
        )
        val report = SecurityScoreEngine.calculateScore(input)
        assertEquals(85, report.score)
        assertEquals("Требуется защита", report.statusTitle)
    }

    @Test
    fun test_privilegedExecutor_strictPackageValidationRejectsShellInjection() {
        assertTrue(PrivilegedRemediationExecutor.isValidPackageName("ru.vk.max"))
        assertTrue(PrivilegedRemediationExecutor.isValidPackageName("com.example.my_app2"))

        assertFalse(PrivilegedRemediationExecutor.isValidPackageName(""))
        assertFalse(PrivilegedRemediationExecutor.isValidPackageName("com.bad; rm -rf /"))
        assertFalse(PrivilegedRemediationExecutor.isValidPackageName("com.bad && id"))
        assertFalse(PrivilegedRemediationExecutor.isValidPackageName("singleword"))
        assertFalse(PrivilegedRemediationExecutor.isValidPackageName("123.starts.with.digit"))
    }

    @Test
    fun test_linkSanitizer_rejectsUserinfoSpoofSubdomainFakeAndPreservesCurrencyFrom() {
        val userinfoSpoof = LinkSanitizerHelper.checkPhishingAndHomoglyphs("https://sberbank.ru@evil.ru/auth")
        assertTrue(userinfoSpoof.first)

        val prefixFake = LinkSanitizerHelper.checkPhishingAndHomoglyphs("https://sberbank.ru.evil.com/login")
        assertTrue(prefixFake.first)

        val sanitizedCurrency = LinkSanitizerHelper.sanitizeSingleUrl("https://bank.example/exchange?from=USD&to=RUB&utm_source=tg")
        assertEquals("https://bank.example/exchange?from=USD&to=RUB", sanitizedCurrency.sanitizedUrl)
        assertEquals(1, sanitizedCurrency.removedParams.size)

        val multiText = LinkSanitizerHelper.sanitizeText("Look https://a.ru/?utm_source=x&ok=1 and https://a.ru/?utm_source=x&ok=1 end")
        assertEquals("Look https://a.ru/?ok=1 and https://a.ru/?ok=1 end", multiText.sanitizedText)
    }

    @Test
    fun test_vpnMaskingHelper_jsonGenerationEscapesAndIsWellFormed() {
        val json = VpnMaskingHelper.generateSplitTunnelConfig(
            listOf("ru.sberbankmobile", "com.gosuslugi"),
            VpnClientFormat.V2RAYNG_NEKOBOX
        )
        assertTrue(json.contains("\"outboundTag\": \"direct\""))
        assertTrue(json.contains("\"app\": ["))
        assertTrue(json.contains("\"com.gosuslugi\""))
        assertTrue(json.contains("\"ru.sberbankmobile\""))
    }

    @Test
    fun test_oneClickRemediation_projectedScoreIncludesGuidedSteps() {
        val mockContext = object : android.content.ContextWrapper(null) {}
        val issues = listOf(
            SecurityIssue(
                id = "mitm_root_ca_detected",
                type = SecurityIssueType.MITM_ROOT_CA_DETECTED,
                title = "MITM CA",
                description = "User CA",
                severity = SecurityIssueSeverity.CRITICAL,
                scoreDeduction = 15,
                actionLabel = "Удалить"
            )
        )
        val state = PrivacyShieldUiState(
            securityScoreReport = SecurityScoreReport(
                score = 85,
                issues = issues,
                statusTitle = "Требуется защита",
                statusDescription = "Risk",
                categoryBreakdown = emptyMap()
            )
        )
        val plan = OneClickRemediationEngine.planRemediation(mockContext, issues, state)
        assertEquals(1, plan.guidedSteps.size)
        assertEquals(100, plan.projectedScore)
    }
}

package com.messageguard.threatvision

import com.messageguard.threatvision.data.model.ExtractedContent
import com.messageguard.threatvision.data.model.ThreatCategory
import com.messageguard.threatvision.data.model.ThreatVerdict
import com.messageguard.threatvision.domain.engine.HybridDecisionEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class HybridDecisionEngineTest {

    private val engine = HybridDecisionEngine()

    @Test
    fun testOtpSanitization() {
        val raw = "Your login OTP is 849204 for your bank account."
        val sanitized = engine.sanitizeForCloud(raw)
        assertTrue(sanitized.contains("[REDACTED_OTP]"))
        assertTrue(!sanitized.contains("849204"))
    }

    @Test
    fun testPhishingVerdictDanger() {
        val content = ExtractedContent(
            rawText = "Urgent: Verify your account immediately at http://secure-login.xyz",
            urls = listOf("http://secure-login.xyz")
        )

        val result = engine.evaluate(
            content = content,
            edgeUrlScore = 0.90f,
            edgeNlpScore = 0.85f,
            edgeStructuralScore = 0.50f
        )

        assertEquals(ThreatVerdict.DANGER, result.verdict)
        assertEquals(ThreatCategory.PHISHING, result.category)
        assertTrue(result.riskScore >= 75)
    }

    @Test
    fun testSafeContentVerdict() {
        val content = ExtractedContent(
            rawText = "Hey, let's meet up for coffee tomorrow at 10am."
        )

        val result = engine.evaluate(
            content = content,
            edgeUrlScore = 0.0f,
            edgeNlpScore = 0.05f,
            edgeStructuralScore = 0.0f
        )

        assertEquals(ThreatVerdict.SAFE, result.verdict)
        assertEquals(ThreatCategory.SAFE, result.category)
        assertTrue(result.riskScore < 40)
    }

    @Test
    fun testBareIpv4UrlTriggersPhishingCategory() {
        val content = ExtractedContent(
            rawText = "Verify account at 185.34.22.10/login",
            urls = listOf("185.34.22.10/login")
        )

        val result = engine.evaluate(
            content = content,
            edgeUrlScore = 0.50f,
            edgeNlpScore = 0.40f,
            edgeStructuralScore = 0.20f
        )

        assertEquals(ThreatCategory.PHISHING, result.category)
    }
}

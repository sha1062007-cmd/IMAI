package com.messageguard.threatvision.domain.engine

import com.messageguard.threatvision.data.model.ComponentStatus
import com.messageguard.threatvision.data.model.ExtractedContent
import com.messageguard.threatvision.data.model.RiskAssessment
import com.messageguard.threatvision.data.model.ScoreComponent
import com.messageguard.threatvision.data.model.ThreatCategory
import com.messageguard.threatvision.data.model.ThreatReport
import com.messageguard.threatvision.data.model.ThreatThresholds
import com.messageguard.threatvision.data.model.ThreatVerdict
import com.messageguard.threatvision.domain.ocr.MlKitTextRecognizer

class HybridDecisionEngine {

    /**
     * Sanitizes sensitive information (like 4-8 digit OTPs, PINs, and Passwords)
     * from raw text before transmitting to external Cloud APIs.
     */
    fun sanitizeForCloud(text: String): String {
        var sanitized = text
        // Mask 4 to 8 digit OTP numbers
        sanitized = sanitized.replace(Regex("""\b\d{4,8}\b"""), "[REDACTED_OTP]")
        // Mask explicit password/PIN assignments
        sanitized = sanitized.replace(Regex("""(?i)(password|pin|cvv|code)\s*[:=]\s*\S+"""), "$1: [REDACTED]")
        return sanitized
    }

    /**
     * Evaluates extracted screen content using edge scores (URL, NLP, Structural) and optional Cloud AI score.
     */
    fun evaluate(
        content: ExtractedContent,
        edgeUrlScore: Float = 0f,
        edgeNlpScore: Float = 0f,
        edgeStructuralScore: Float = 0f,
        typosquatScore: Float = 0f,
        geminiCloudScore: Int? = null,
        geminiReason: String? = null
    ): RiskAssessment {
        android.util.Log.d("ThreatVisionLog", "HybridDecisionEngine: evaluate() called — edgeUrl=$edgeUrlScore, edgeNlp=$edgeNlpScore, edgeStructural=$edgeStructuralScore, geminiCloud=$geminiCloudScore")

        val rawLower = content.rawText.lowercase()

        // 1. Dedicated UPI Collect Fraud Detector (`upi://pay` with `mode=collect` or `collect`)
        val upiCollectPattern = Regex("""(?i)upi://pay\?[^\s]*mode=collect|(?i)upi://pay\?[^\s]*pa=|[^\s]*collect[^\s]*""")
        val isUpiCollectFraud = rawLower.contains("upi://pay") && (rawLower.contains("mode=collect") || rawLower.contains("collect") || rawLower.contains("request"))
        val upiScore = if (isUpiCollectFraud) 95 else if (rawLower.contains("upi://pay")) 40 else 0

        // 2. Component Scores calculation & Dynamic Weight Normalization
        val urlScoreInt = (edgeUrlScore * 100).toInt().coerceIn(0, 100)
        val nlpScoreInt = (edgeNlpScore * 100).toInt().coerceIn(0, 100)
        val structScoreInt = (edgeStructuralScore * 100).toInt().coerceIn(0, 100)
        val typoScoreInt = (typosquatScore * 100).toInt().coerceIn(0, 100)

        val components = mutableListOf<ScoreComponent>()
        val hasUrls = content.urls.isNotEmpty()

        // Specific typosquat domain extraction for detail text
        val flaggedTyposquatDomain = content.urls.firstOrNull() ?: "untrusted link"

        if (upiScore > 0) {
            components.add(
                ScoreComponent(
                    label = "UPI Collect Detector",
                    score = upiScore,
                    weight = 0.30,
                    status = if (upiScore >= 70) ComponentStatus.DANGER else ComponentStatus.WARNING,
                    detail = if (isUpiCollectFraud) "upi://pay fake collect request disguised as payment" else "UPI deep link detected"
                )
            )
        }

        if (hasUrls) {
            components.add(
                ScoreComponent(
                    label = "URL Forensic (CNN)",
                    score = urlScoreInt,
                    weight = 0.30,
                    status = if (urlScoreInt >= 70) ComponentStatus.DANGER else if (urlScoreInt >= 40) ComponentStatus.WARNING else ComponentStatus.SAFE,
                    detail = if (urlScoreInt >= 40) "Suspicious link structure/shortener pattern" else "Links appear clean"
                )
            )
        } else {
            components.add(
                ScoreComponent(
                    label = "URL Forensic (CNN)",
                    score = 0,
                    weight = 0.0, // Excluded from weighted sum (N/A)
                    status = ComponentStatus.SAFE,
                    detail = "N/A — No links extracted from message"
                )
            )
        }

        components.add(
            ScoreComponent(
                label = "Text Pattern (NLP)",
                score = nlpScoreInt,
                weight = 0.40,
                status = if (nlpScoreInt >= 70) ComponentStatus.DANGER else if (nlpScoreInt >= 40) ComponentStatus.WARNING else ComponentStatus.SAFE,
                detail = if (nlpScoreInt >= 40) "Social engineering / urgency phrasing" else "Language pattern verified safe"
            )
        )

        components.add(
            ScoreComponent(
                label = "Heuristic Core (BODMAS)",
                score = structScoreInt,
                weight = 0.20,
                status = if (structScoreInt >= 70) ComponentStatus.DANGER else if (structScoreInt >= 40) ComponentStatus.WARNING else ComponentStatus.SAFE,
                detail = if (structScoreInt >= 40) "Structural payload anomaly" else "Payload structure normal"
            )
        )

        if (typoScoreInt > 0) {
            components.add(
                ScoreComponent(
                    label = "Typosquat & Homograph",
                    score = typoScoreInt,
                    weight = 0.20,
                    status = if (typoScoreInt >= 50) ComponentStatus.DANGER else ComponentStatus.SAFE,
                    detail = if (typoScoreInt >= 50) "Domain '$flaggedTyposquatDomain' mimics protected official brand" else "No domain impersonation"
                )
            )
        }

        if (geminiCloudScore != null) {
            components.add(
                ScoreComponent(
                    label = "Cloud AI (Gemini)",
                    score = geminiCloudScore,
                    weight = 0.40,
                    status = if (geminiCloudScore >= 70) ComponentStatus.DANGER else if (geminiCloudScore >= 40) ComponentStatus.WARNING else ComponentStatus.SAFE,
                    detail = geminiReason ?: "Cloud forensic analysis complete"
                )
            )
        }

        // 3. Overall Blended Score with Exact Dynamic Weight Normalization (sum of active weights)
        var totalWeight = 0.0
        var weightedSum = 0.0
        components.filter { it.label != "Cloud AI (Gemini)" && it.weight > 0.0 }.forEach { comp ->
            weightedSum += comp.score * comp.weight
            totalWeight += comp.weight
        }
        
        val edgeScorePercent = if (totalWeight > 0) (weightedSum / totalWeight).toInt().coerceIn(0, 100) else 0

        var blended = if (geminiCloudScore != null) {
            ((edgeScorePercent * 0.60f) + (geminiCloudScore * 0.40f)).toInt().coerceIn(0, 100)
        } else {
            edgeScorePercent
        }

        // Strict Override Rule for UPI Collect Scams (Forces DANGER threshold directly)
        if (isUpiCollectFraud) {
            blended = blended.coerceAtLeast(85)
        }

        val maxComponentScore = components.maxOfOrNull { it.score } ?: 0
        val effectiveScore = if (maxComponentScore >= 85) {
            maxOf(blended, (maxComponentScore * 0.9f).toInt())
        } else {
            maxOf(blended, maxComponentScore)
        }
        val finalRiskScore = effectiveScore

        val verdict = when {
            isUpiCollectFraud || effectiveScore >= ThreatThresholds.DANGER_THRESHOLD -> ThreatVerdict.DANGER
            effectiveScore >= 30 -> ThreatVerdict.WARNING
            else -> ThreatVerdict.SAFE
        }

        // 5. Determine Threat Category
        val category = when {
            isUpiCollectFraud || content.rawText.contains(Regex("(?i)\\b(upi|pin|paytm|phonepe|gpay)\\b")) && finalRiskScore >= 50 -> ThreatCategory.OTP_FRAUD
            edgeUrlScore > 0.60f || content.urls.any { isSuspiciousUrl(it) } -> ThreatCategory.PHISHING
            content.rawText.contains(Regex("(?i)\\b(otp|pin|aadhaar|pan|bank|cvv)\\b")) -> ThreatCategory.OTP_FRAUD
            content.rawText.contains(Regex("(?i)\\b(job|salary|internship|hiring|earn daily)\\b")) && finalRiskScore >= ThreatThresholds.WARNING_THRESHOLD -> ThreatCategory.FAKE_JOB
            edgeNlpScore > 0.50f -> ThreatCategory.SCAM
            verdict != ThreatVerdict.SAFE -> ThreatCategory.SUSPICIOUS
            else -> ThreatCategory.SAFE
        }

        // 6. Generate Risk Factors & Explanation
        val riskFactors = mutableListOf<String>()
        if (isUpiCollectFraud) riskFactors.add("UPI collect-request disguised as money receipt")
        if (urlScoreInt >= 40) riskFactors.add("Suspicious URL structure / unverified link")
        if (nlpScoreInt >= 40) riskFactors.add("Urgency & credentials-seeking language pattern")
        if (typoScoreInt >= 50) riskFactors.add("Domain typosquatting mimicking official brand")
        if (geminiCloudScore != null && geminiCloudScore >= 40) riskFactors.add("Cloud AI flagged threat signatures")

        val summary = geminiReason ?: when (verdict) {
            ThreatVerdict.DANGER -> if (isUpiCollectFraud) "Fake UPI collect link detected — do not enter PIN" else "High risk threat detected — matches phishing patterns"
            ThreatVerdict.WARNING -> "Suspicious elements detected in selected area — exercise caution"
            ThreatVerdict.SAFE -> "No malicious markers or suspicious links identified"
        }

        val recommendations = when (verdict) {
            ThreatVerdict.DANGER -> listOf(
                "Do not tap links or enter UPI PIN.",
                "Never share OTPs, passwords, or bank details.",
                "Block sender and delete message."
            )
            ThreatVerdict.WARNING -> listOf(
                "Verify sender through official channels.",
                "Avoid entering credentials on unverified pages."
            )
            ThreatVerdict.SAFE -> listOf(
                "Content verified normal. Stay vigilant."
            )
        }

        val report = ThreatReport(
            overallVerdict = verdict,
            overallScore = finalRiskScore,
            summary = summary,
            components = components,
            riskFactors = if (riskFactors.isEmpty()) listOf("No high risk anomalies detected") else riskFactors,
            recommendation = recommendations.firstOrNull() ?: "Stay vigilant"
        )

        return RiskAssessment(
            riskScore = finalRiskScore,
            verdict = verdict,
            category = category,
            reason = summary,
            recommendations = recommendations,
            report = report
        )
    }

    private fun isSuspiciousUrl(url: String): Boolean {
        val lower = url.lowercase()
        return lower.contains("bit.ly") ||
               lower.contains("tinyurl") ||
               lower.contains(".xyz") ||
               lower.endsWith(".top") ||
               lower.contains(".top/") ||
               MlKitTextRecognizer.IPV4_PATTERN.containsMatchIn(lower)
    }
}


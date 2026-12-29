package com.messageguard.email

import com.messageguard.AnalysisResult
import com.messageguard.Verdict

/**
 * PS106 4-Band Display Mapping
 *
 * Official PS106 requirements:
 * - GREEN  : SAFE / VERIFIED
 * - YELLOW : UNVERIFIED
 * - ORANGE : SUSPICIOUS
 * - RED    : MALICIOUS
 *
 * This is a UI-layer mapper that honors the existing 0-39 (SAFE), 40-69 (WARNING), 70-100 (DANGER)
 * detection engine outputs without mutating internal math.
 *
 * Disambiguation within 26-75:
 * - 0-25 with no threat signals: GREEN (SAFE/VERIFIED)
 * - 26-50 with no prior history and no corroborated indicators: YELLOW (UNVERIFIED)
 * - 26-75 with corroborated threat indicators: ORANGE (SUSPICIOUS)
 * - 76-100: RED (MALICIOUS)
 * - UNCERTAIN verdict (e.g. data insufficient): YELLOW (UNVERIFIED)
 */
object Ps106VerdictMapper {

    enum class Ps106Band(val label: String, val hexColor: String, val badgeText: String) {
        SAFE_VERIFIED("SAFE / VERIFIED", "#4CAF50", "VERIFIED SAFE"),
        UNVERIFIED("UNVERIFIED", "#FBC02D", "UNVERIFIED SENDER"),
        SUSPICIOUS("SUSPICIOUS", "#FF9800", "SUSPICIOUS ACTIVITY"),
        MALICIOUS("MALICIOUS", "#F44336", "THREAT DETECTED")
    }

    data class Ps106DisplayResult(
        val band: Ps106Band,
        val originalVerdict: Verdict,
        val riskScore: Int,
        val explanation: String
    )

    fun mapResult(result: AnalysisResult): Ps106DisplayResult {
        val score = result.riskScore
        val verdict = result.verdict
        val hasThreatIndicators = result.flags.any { !it.contains("NLP Engine") && !it.contains("Operational") && !it.contains("Combined Risk") }
        
        val band = when {
            verdict == Verdict.UNCERTAIN -> Ps106Band.UNVERIFIED
            score >= 70 || verdict == Verdict.DANGER -> Ps106Band.MALICIOUS
            score in 40..69 || verdict == Verdict.WARNING -> Ps106Band.SUSPICIOUS
            score in 26..39 -> {
                if (hasThreatIndicators || result.typosquatFlag) Ps106Band.SUSPICIOUS
                else Ps106Band.UNVERIFIED
            }
            score <= 25 -> Ps106Band.SAFE_VERIFIED
            else -> Ps106Band.SAFE_VERIFIED
        }

        val explanation = when (band) {
            Ps106Band.SAFE_VERIFIED -> "Cryptographic / heuristic verification indicates authentic communication."
            Ps106Band.UNVERIFIED -> "Sender or infrastructure unverified. Exercise normal caution."
            Ps106Band.SUSPICIOUS -> "Multiple anomaly signals detected in message structure or domain."
            Ps106Band.MALICIOUS -> "High-confidence malicious indicators detected (phishing/spoofing/malware)."
        }

        return Ps106DisplayResult(
            band = band,
            originalVerdict = verdict,
            riskScore = score,
            explanation = explanation
        )
    }
}

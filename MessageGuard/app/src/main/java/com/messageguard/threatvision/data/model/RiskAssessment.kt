package com.messageguard.threatvision.data.model

enum class ComponentStatus {
    SAFE, WARNING, DANGER
}

data class ScoreComponent(
    val label: String,
    val score: Int,
    val weight: Double,
    val status: ComponentStatus,
    val detail: String? = null
)

data class ThreatReport(
    val overallVerdict: ThreatVerdict,
    val overallScore: Int,
    val summary: String,
    val components: List<ScoreComponent>,
    val riskFactors: List<String>,
    val recommendation: String
)

data class RiskAssessment(
    val riskScore: Int, // 0 to 100
    val verdict: ThreatVerdict,
    val category: ThreatCategory,
    val reason: String,
    val recommendations: List<String>,
    val report: ThreatReport? = null,
    /** False when OCR did not produce readable text; this is not a SAFE verdict. */
    val isComplete: Boolean = true,
    /** Used only to choose the result language. It does not change the verdict. */
    val isTamilContent: Boolean = false
)

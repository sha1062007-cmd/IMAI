package com.messageguard.threatvision.domain.usecase

import android.graphics.Bitmap
import com.messageguard.threatvision.data.local.ThreatDao
import com.messageguard.threatvision.data.local.entity.ThreatScanEntity
import com.messageguard.threatvision.data.model.ExtractedContent
import com.messageguard.threatvision.data.model.RiskAssessment
import com.messageguard.threatvision.domain.engine.HybridDecisionEngine
import com.messageguard.threatvision.domain.ocr.MlKitTextRecognizer

class AnalyzeSelectedRegionUseCase(
    private val textRecognizer: MlKitTextRecognizer,
    private val hybridDecisionEngine: HybridDecisionEngine,
    private val threatDao: ThreatDao,
    private val context: android.content.Context
) {

    suspend fun execute(croppedBitmap: Bitmap, geminiCloudScore: Int? = null, geminiReason: String? = null): RiskAssessment {
        // 1. Run ML Kit OCR to extract text & entities
        val content: ExtractedContent = textRecognizer.extractTextFromBitmap(croppedBitmap)

        if (content.rawText.isBlank()) {
            return RiskAssessment(
                riskScore = 0,
                verdict = com.messageguard.threatvision.data.model.ThreatVerdict.WARNING,
                category = com.messageguard.threatvision.data.model.ThreatCategory.SUSPICIOUS,
                reason = "Could not analyze text in selected area. Please try re-selecting a clearer image region.",
                recommendations = listOf("Ensure the selected screen region contains readable text.", "Try circling the message text again.")
            )
        }

        // 2. Sanitize content before any optional cloud API transmission
        val sanitizedTextForCloud = hybridDecisionEngine.sanitizeForCloud(content.rawText)

        // 3. Evaluate Edge ML & Hybrid decision using SpamAnalyzer models
        val spamAnalyzer = com.messageguard.SpamAnalyzer(context)
        val indicators = mutableListOf<String>()
        val explainability = mutableListOf<com.messageguard.SpamAnalyzer.ExplainabilityItem>()

        val domainRes = content.urls.firstOrNull()?.let { com.messageguard.SpamAnalyzer.analyzeDomain(it) }
        val typosquatScore = if (domainRes?.isTyposquat == true || domainRes?.isHomograph == true) 0.95f else 0.0f

        val mlResult = spamAnalyzer.runMlPipelinePublic(
            message = content.rawText,
            urls = content.urls,
            indicators = indicators,
            explainabilityItems = explainability,
            reputationScore = 0.0f
        )

        // Try Cloud AI (Gemini) forensic analysis for non-empty text
        var finalGeminiScore = geminiCloudScore
        var finalGeminiReason = geminiReason

        if (finalGeminiScore == null) {
            val aiDecision = kotlinx.coroutines.withTimeoutOrNull(8000) {
                spamAnalyzer.requestGeminiDirectPublic(content.rawText, indicators)
            }
            if (aiDecision != null && aiDecision.score != -1) {
                finalGeminiScore = aiDecision.score
                finalGeminiReason = aiDecision.summary.ifBlank { aiDecision.reason }
            }
        }

        val assessment = hybridDecisionEngine.evaluate(
            content = content,
            edgeUrlScore = mlResult.urlScore,
            edgeNlpScore = mlResult.nlpScore,
            edgeStructuralScore = mlResult.bodmasScore,
            typosquatScore = typosquatScore,
            geminiCloudScore = finalGeminiScore,
            geminiReason = finalGeminiReason
        )

        // 4. Persist scan result to local Room DB (ONLY user-selected text)
        val entity = ThreatScanEntity(
            extractedText = content.rawText,
            extractedUrls = content.urls.joinToString(","),
            riskScore = assessment.riskScore,
            verdict = assessment.verdict.name,
            threatCategory = assessment.category.name,
            detectionReason = assessment.reason,
            recommendedActions = assessment.recommendations.joinToString("|"),
            timestamp = System.currentTimeMillis()
        )
        threatDao.insertScan(entity)

        return assessment
    }
}

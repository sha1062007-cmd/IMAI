package com.messageguard

import ai.onnxruntime.OnnxTensor
import ai.onnxruntime.OrtEnvironment
import ai.onnxruntime.OrtSession
import android.content.Context
import android.util.Log
import com.google.gson.*
import kotlinx.coroutines.*
import okhttp3.*
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.logging.HttpLoggingInterceptor
import org.json.JSONObject
import org.tensorflow.lite.Interpreter
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Locale
import java.util.concurrent.TimeUnit
import kotlin.math.*

class SpamAnalyzer(context: Context) : AutoCloseable {

    data class AnalysisOutcome(
        val result: AnalysisResult,
        val analysisTriggered: Boolean
    )

    data class MlResult(
        val urlScore: Float, 
        val nlpScore: Float, 
        val bodmasScore: Float, 
        val typosquatScore: Float,
        val reputationScore: Float,
        val finalScore: Float
    )
    
    data class ClaudeDecision(val verdict: Verdict, val reason: String, val summary: String, val score: Int)

    private val appContext = context.applicationContext
    private val gson = Gson()
    private val emailManager = EmailAlertManager(context)
    private val analyzerScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    private var urlInterpreter: Interpreter? = null
    private var nlpInterpreter: Interpreter? = null
    private var ortEnvironment: OrtEnvironment? = null
    private var ortSession: OrtSession? = null
    private var onnxInputName: String? = null

    private val urlLock   = Any()
    private val nlpLock   = Any()
    private val onnxLock  = Any()

    private var tfidfVocab: Map<String, Int> = emptyMap()

    private val geminiClient = OkHttpClient.Builder()
        .addInterceptor(HttpLoggingInterceptor { Log.d("ULTRA_AI", it) }.apply {
            level = HttpLoggingInterceptor.Level.BODY
        })
        .callTimeout(45, TimeUnit.SECONDS)
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .build()

    companion object {
        private val JSON_TYPE = "application/json".toMediaType()
        private const val NLP_MAX_LEN = 60
        private const val NLP_VOCAB_SIZE = 8000
        private const val NLP_OOV_TOKEN_ID = 1
        private const val W_URL        = Constants.DEFAULT_WEIGHT_URL
        private const val W_NLP        = Constants.DEFAULT_WEIGHT_NLP
        private const val W_BODMAS     = Constants.DEFAULT_WEIGHT_BODMAS
        private const val W_TYPOSQUAT  = Constants.DEFAULT_WEIGHT_TYPOSQUAT
        private const val W_REPUTATION = Constants.DEFAULT_WEIGHT_REPUTATION
        private const val DANGER_THRESHOLD  = 70
        private const val WARNING_THRESHOLD = 40 

        // UPDATED MODEL CHAIN: Including latest confirmed available models from Google API diagnostic log
        private val MODEL_FALLBACK_CHAIN = listOf(
            "gemini-3.6-flash",        // Next-gen ultra fast
            "gemini-3.5-flash",        // High reasoning flash
            "gemini-3.5-flash-lite",   // Low latency flash lite
            "gemini-omni-flash-preview",// Multimodal omni preview
            "gemini-2.5-flash",        // Confirmed stable next-gen
            "gemini-flash-latest"      // Verified alias fallback
        )
        
        private val permanentlyDeadModels = mutableSetOf<String>()
        private val quotaExhaustedUntil = mutableMapOf<String, Long>()
        private var hasLoggedAvailableModels = false

        data class DomainAnalysisResult(
            val isTyposquat: Boolean = false,
            val isHomograph: Boolean = false
        )

        fun analyzeDomain(urlOrHost: String): DomainAnalysisResult {
            val rawHost = if (urlOrHost.contains("://")) extractDomain(urlOrHost) else urlOrHost.trim().lowercase()
            if (rawHost.isBlank()) return DomainAnalysisResult()

            // 1. Decode Punycode to Unicode (e.g. xn--pple-43d.com -> аpple.com)
            val unicodeHost = try {
                java.net.IDN.toUnicode(rawHost)
            } catch (_: Exception) {
                rawHost
            }

            val officialDomains = setOf(
                "google.com", "internshala.com", "github.com", "sbi.co.in", "onlinesbi.sbi",
                "hdfcbank.com", "hdfc.com", "linkedin.com", "microsoft.com", "apple.com",
                "amazon.in", "amazon.com", "flipkart.com", "paypal.com", "facebook.com", "netflix.com"
            )

            val protectedBrands = listOf(
                "google", "internshala", "github", "sbi", "onlinesbi",
                "hdfcbank", "hdfc", "linkedin", "microsoft", "apple",
                "amazon", "flipkart", "paypal", "netflix", "facebook"
            )

            // 2. Parse eTLD+1 (registrable root domain) and subdomain prefix
            val (rootDomain, subdomainPrefix) = parseEtldPlusOne(unicodeHost)

            // Rule: If root domain is an official brand root domain (e.g. paypal.com, google.com),
            // subdomains like mail.paypal.com or accounts.google.com are LEGITIMATE (NOT FLAGGED).
            if (officialDomains.contains(rootDomain.lowercase())) {
                return DomainAnalysisResult(isTyposquat = false, isHomograph = false)
            }

            // 3. IDN Homograph & Mixed Script Detection
            var homographDetected = false
            val labels = unicodeHost.split(".")
            for (label in labels) {
                if (hasMixedScripts(label)) {
                    homographDetected = true
                    break
                }
            }

            // Normalize homoglyphs (e.g. Cyrillic 'а', 'е', 'о', 'р', 'с', 'х', 'у' -> Latin equivalents)
            val normalizedUnicodeHost = normalizeHomoglyphs(unicodeHost)
            val (normRootDomain, normSubdomainPrefix) = parseEtldPlusOne(normalizedUnicodeHost)

            // 4. Typosquatting / Brand Mimicry Detection
            var typosquatDetected = false

            // A) Root domain is untrusted. Check if root label itself is a typosquat of a protected brand (e.g. paypa1.com)
            val rootLabel = normRootDomain.substringBefore(".")
            for (brand in protectedBrands) {
                if (rootLabel.length >= 4 && brand.length >= 4 && rootLabel != brand) {
                    if (levenshteinDistance(rootLabel, brand) in 1..2) {
                        typosquatDetected = true
                        break
                    }
                }
            }

            // B) Root domain is untrusted. Check if brand name appears in subdomain prefix (e.g. paypal.com.attacker.xyz)
            if (!typosquatDetected && normSubdomainPrefix.isNotBlank()) {
                for (brand in protectedBrands) {
                    if (normSubdomainPrefix.contains(brand)) {
                        typosquatDetected = true
                        break
                    }
                }
            }

            // C) Check if homoglyph-normalized root matches a protected brand (e.g. xn--pple-43d.com -> аpple.com -> apple.com)
            if (rawHost.startsWith("xn--") || homographDetected || normRootDomain != rootDomain) {
                val normRootLabel = normRootDomain.substringBefore(".")
                for (brand in protectedBrands) {
                    if (normRootLabel == brand || (normRootLabel.length >= 4 && levenshteinDistance(normRootLabel, brand) <= 2)) {
                        homographDetected = true
                    }
                }
            }

            return DomainAnalysisResult(
                isTyposquat = typosquatDetected,
                isHomograph = homographDetected
            )
        }

        private fun parseEtldPlusOne(host: String): Pair<String, String> {
            val parts = host.lowercase().split(".")
            if (parts.size <= 2) {
                return Pair(host.lowercase(), "")
            }

            // Multi-level TLDs
            val multiLevelTlds = setOf(
                "co.uk", "org.uk", "me.uk", "gov.uk", "ac.uk",
                "co.in", "net.in", "org.in", "gov.in", "ac.in",
                "com.au", "net.au", "org.au",
                "co.jp", "ne.jp", "or.jp",
                "com.br", "co.za", "onlinesbi.sbi"
            )

            val lastTwo = "${parts[parts.size - 2]}.${parts[parts.size - 1]}"
            return if (multiLevelTlds.contains(lastTwo) && parts.size >= 3) {
                val root = "${parts[parts.size - 3]}.$lastTwo"
                val prefix = parts.subList(0, parts.size - 3).joinToString(".")
                Pair(root, prefix)
            } else {
                val root = "${parts[parts.size - 2]}.${parts[parts.size - 1]}"
                val prefix = parts.subList(0, parts.size - 2).joinToString(".")
                Pair(root, prefix)
            }
        }

        fun hasMixedScripts(label: String): Boolean {
            var hasLatin = false
            var hasOther = false
            for (cp in label.codePoints().toArray()) {
                val script = Character.UnicodeScript.of(cp)
                if (script == Character.UnicodeScript.LATIN) {
                    hasLatin = true
                } else if (script == Character.UnicodeScript.CYRILLIC || 
                           script == Character.UnicodeScript.GREEK || 
                           script == Character.UnicodeScript.ARABIC) {
                    hasOther = true
                }
            }
            return hasLatin && hasOther
        }

        fun normalizeHomoglyphs(text: String): String {
            val sb = StringBuilder()
            for (ch in text) {
                val replacement = when (ch) {
                    'а', '\u0430' -> 'a'
                    'е', '\u0435' -> 'e'
                    'о', '\u043e' -> 'o'
                    'р', '\u0440' -> 'p'
                    'с', '\u0441' -> 'c'
                    'х', '\u0445' -> 'x'
                    'у', '\u0443' -> 'y'
                    'і', '\u0456' -> 'i'
                    'ѕ', '\u0455' -> 's'
                    'ј', '\u0458' -> 'j'
                    'ԁ', '\u0501' -> 'd'
                    'ԛ', '\u051B' -> 'q'
                    'ԝ', '\u051D' -> 'w'
                    'ο', '\u03BF' -> 'o'
                    'ν', '\u03BD' -> 'v'
                    else -> ch
                }
                sb.append(replacement)
            }
            return sb.toString()
        }

        private fun extractDomain(url: String): String {
            return try {
                val uri = java.net.URL(url)
                uri.host.lowercase()
            } catch (_: Exception) {
                ""
            }
        }

        fun levenshteinDistance(s1: String, s2: String): Int {
            val dp = IntArray(s2.length + 1) { it }
            for (i in 1..s1.length) {
                var prev = i - 1
                dp[0] = i
                for (j in 1..s2.length) {
                    val temp = dp[j]
                    if (s1[i - 1] == s2[j - 1]) {
                        dp[j] = prev
                    } else {
                        dp[j] = minOf(dp[j] + 1, dp[j - 1] + 1, prev + 1)
                    }
                    prev = temp
                }
            }
            return dp[s2.length]
        }
    }

    init {
        try {
            urlInterpreter = Interpreter(loadAssetBuffer(appContext, "url_cnn_model.tflite"), Interpreter.Options())
        } catch (e: Exception) {
            Log.e("SpamAnalyzer", "Failed to init URL TFLite model: ${e.message}")
        }
        try {
            nlpInterpreter = Interpreter(loadAssetBuffer(appContext, "text_nlp_model.tflite"), Interpreter.Options().apply { numThreads = 2 })
        } catch (e: Exception) {
            Log.e("SpamAnalyzer", "Failed to init NLP TFLite model: ${e.message}")
        }
        try {
            ortEnvironment = OrtEnvironment.getEnvironment()
            val bytes = loadAssetBytes(appContext, "full_bodmas.onnx")
            ortSession = ortEnvironment?.createSession(bytes, OrtSession.SessionOptions())
            onnxInputName = ortSession?.inputNames?.firstOrNull()
        } catch (e: Exception) {
            Log.e("SpamAnalyzer", "Failed to init ONNX BODMAS model: ${e.message}")
        }
        try {
            tfidfVocab = loadVocab(appContext)
        } catch (e: Exception) {
            Log.e("SpamAnalyzer", "Failed to init Vocab: ${e.message}")
        }
    }

    suspend fun analyze(
        appSource: String, sender: String, subject: String, messageBody: String
    ): AnalysisOutcome = withContext(Dispatchers.IO) {

        val rawMessage = listOf(subject, messageBody)
            .filter { it.isNotBlank() }
            .joinToString(" ")
            .ifBlank { messageBody }
            .trim()

        if (rawMessage.length < 30 || isGenericUi(rawMessage)) {
            return@withContext AnalysisOutcome(
                result = AnalysisResult(
                    verdict = Verdict.SAFE, 
                    summary = "Scanning: Ready for dynamic content analysis.",
                    messageSnippet = rawMessage.take(200),
                    explainabilityJson = "",
                    typosquatFlag = false,
                    senderReputationScore = 0.0f
                ),
                analysisTriggered = false
            )
        }

        val urls = extractUrls(rawMessage)
        val normalizedSender = normalizeSender(sender)

        val db = AnalysisHistoryDatabase.getInstance(appContext)
        val pastScans = db.dao().getBySender(normalizedSender)
        val reputationScore = if (pastScans.isEmpty()) {
            0.0f
        } else {
            val threatSum = pastScans.sumOf {
                when (it.verdict) {
                    Verdict.DANGER -> 1.0
                    Verdict.WARNING -> 0.5
                    Verdict.SAFE -> 0.0
                }
            }
            (threatSum / pastScans.size).toFloat().coerceIn(0f, 1f)
        }

        val indicators = mutableListOf<String>()
        val explainabilityList = mutableListOf<ExplainabilityItem>()
        if (reputationScore > 0.4f) {
            indicators.add("Sender Reputation Alert")
            explainabilityList.add(ExplainabilityItem(normalizedSender, "Sender Reputation: High threat ratio history (${(reputationScore * 100).toInt()}%)"))
        }

        val ml = runMlPipeline(rawMessage, urls, indicators, explainabilityList, reputationScore)
        val mlPct = (ml.finalScore * 100).toInt().coerceIn(0, 100)

        // Try AI Cloud Forensic (Only for non-trusted messages)
        val aiDecision = withTimeoutOrNull(40_000) { requestGeminiDirect(rawMessage, indicators) }

        val finalVerdict: Verdict
        val finalRiskScore: Int
        val aiScore = aiDecision?.score ?: -1 

        if (aiScore == -1) {
            // AI OFFLINE: Use ML score with a slight penalty for lack of cloud verification
            finalRiskScore = (mlPct * 1.1).toInt().coerceIn(0, 100)
            finalVerdict = computeVerdict(finalRiskScore)
        } else {
            // CLOUD ONLINE: Weight cloud analysis more heavily (65%)
            finalRiskScore = (mlPct * 0.35 + aiScore * 0.65).toInt().coerceIn(0, 100)
            finalVerdict = computeVerdict(finalRiskScore)
        }

        val firedModels = mutableListOf<String>()
        val signals = mutableListOf<String>()
        if (ml.nlpScore > 0.80f) {
            firedModels.add("Text NLP")
            signals.add("Social engineering pattern")
        }
        if (ml.urlScore > 0.85f) {
            firedModels.add("URL CNN")
            signals.add("Suspicious link pattern")
        }
        if (ml.bodmasScore > 0.85f) {
            firedModels.add("Heuristic Core")
            signals.add("Structural anomaly")
        }
        if (ml.typosquatScore > 0.5f) {
            firedModels.add("Brand Impersonation")
            signals.add("Mimicked brand domain")
        }
        if (ml.reputationScore > 0.4f) {
            firedModels.add("Sender Reputation")
            signals.add("Historical spam activity")
        }
        if (aiScore >= 40) {
            firedModels.add("Cloud AI")
            aiDecision?.reason?.let { signals.add(it) }
        }

        Log.d("SpamAnalyzer", "URL=${ml.urlScore} NLP=${ml.nlpScore} BODMAS=${ml.bodmasScore} Gemini=$aiScore Final=$finalVerdict")

        val whyFlagged = when {
            firedModels.isEmpty() -> "Flagged due to cumulative low-confidence signals (Combined Risk: $mlPct%)."
            else -> {
                val modelText = if (firedModels.size == 1) "1 model" else "${firedModels.size} models"
                val signalsText = if (signals.isNotEmpty()) " [Signal: ${signals.joinToString("; ")}]" else ""
                "Flagged by $modelText (${firedModels.joinToString(", ")})$signalsText."
            }
        }

        val explainabilityJson = gson.toJson(explainabilityList)

        val result = AnalysisResult(
            appSource = appSource, sender = normalizedSender, subject = subject,
            verdict = finalVerdict, riskScore = finalRiskScore,
            category = if (finalVerdict == Verdict.SAFE) "legitimate" else "phishing",
            senderTrust = if (finalVerdict == Verdict.DANGER) "high-risk" else "unknown",
            summary = aiDecision?.summary ?: generateHeuristicSummary(finalVerdict, indicators),
            flags = listOf(
                "NLP Engine     : ${formatPercent(ml.nlpScore)}",
                "URL Forensic   : ${formatPercent(ml.urlScore)}",
                "Heuristic Core : ${formatPercent(ml.bodmasScore)}",
                "Typosquatting  : ${formatPercent(ml.typosquatScore)}",
                "Reputation     : ${formatPercent(ml.reputationScore)}",
                "Combined Risk  : ${formatPercent(finalRiskScore/100f)}",
                "Cloud Forensic : ${if (aiScore != -1) "Operational" else "Waiting for API Link..."}",
                "__why_flagged:$whyFlagged"
            ),
            action = aiDecision?.reason ?: "Message verified by local edge sentinel.",
            mlScore = mlPct,
            aiScore = aiScore,
            messageSnippet = rawMessage.take(200),
            flaggedUrls = urls.joinToString("\n"),
            explainabilityJson = explainabilityJson,
            typosquatFlag = ml.typosquatScore > 0.5f,
            senderReputationScore = ml.reputationScore
        )

        if (finalVerdict != Verdict.SAFE) { emailManager.sendAlertIfQualified(result) }
        AnalysisOutcome(result = result, analysisTriggered = true)
    }

    private fun generateHeuristicSummary(verdict: Verdict, indicators: List<String>): String {
        if (verdict == Verdict.SAFE) return "Local Scan: Message context matches non-malicious profiles."
        val signals = indicators.joinToString(", ").take(150)
        return "AI Offline Fallback Check: Identified threat patterns ($signals). Status: UNVERIFIED Risk."
    }

    private fun computeVerdict(score: Int) = when {
        score >= DANGER_THRESHOLD -> Verdict.DANGER
        score >= WARNING_THRESHOLD -> Verdict.WARNING
        else -> Verdict.SAFE
    }

    fun runMlPipelinePublic(
        message: String,
        urls: List<String>,
        indicators: MutableList<String>,
        explainabilityItems: MutableList<ExplainabilityItem>,
        reputationScore: Float
    ) = runMlPipeline(message, urls, indicators, explainabilityItems, reputationScore)

    private fun runMlPipeline(
        message: String, 
        urls: List<String>, 
        indicators: MutableList<String>,
        explainabilityItems: MutableList<ExplainabilityItem>,
        reputationScore: Float
    ): MlResult {
        val lower = message.lowercase()
        val keywords = mapOf(
            "blocked" to "Heuristic: Account status alarm",
            "suspended" to "Heuristic: Account status alarm",
            "aadhaar" to "Heuristic: Identity data request",
            "pan card" to "Heuristic: Identity data request",
            "otp" to "Heuristic: Identity data request"
        )
        for ((word, reason) in keywords) {
            if (lower.contains(word)) {
                indicators.add(reason.substringAfter(": "))
                val regex = Regex("(?i)\\b$word\\b|(?i)$word")
                regex.findAll(message).forEach { match ->
                    explainabilityItems.add(ExplainabilityItem(match.value, reason))
                }
            }
        }
        
        urls.forEach { url ->
            val uL = url.lowercase()
            if (uL.contains("bit.ly") || uL.contains("tinyurl") || uL.contains("t.co")) {
                indicators.add("URL Shortener mask")
                explainabilityItems.add(ExplainabilityItem(url, "Heuristic: URL Shortener mask"))
            }
        }

        val (isTyposquat, isHomograph) = checkTyposquattingAndHomographs(urls, indicators, explainabilityItems)
        val tS = if (isTyposquat || isHomograph) 1.0f else 0.0f

        addHeuristicSignals(message, urls, indicators, explainabilityItems)

        val uS = scoreUrlModel(urls, indicators, explainabilityItems)
        val nS = scoreNlpModel(message, indicators, explainabilityItems)
        val bS = scoreBodmasModel(message, urls, indicators, explainabilityItems)

        val weights = getEnsembleWeights()
        val wUrl = weights[0]
        val wNlp = weights[1]
        val wBodmas = weights[2]
        val wTypo = weights[3]
        val wRep = weights[4]

        val rawWeightedSum = (uS * wUrl + nS * wNlp + bS * wBodmas + tS * wTypo + reputationScore * wRep)
        val totalWeights = (wUrl + wNlp + wBodmas + wTypo + wRep).coerceAtLeast(0.01f)
        val ensemble = (rawWeightedSum / totalWeights).coerceIn(0f, 1f)

        return MlResult(urlScore = uS, nlpScore = nS, bodmasScore = bS, typosquatScore = tS, reputationScore = reputationScore, finalScore = ensemble)
    }

    private fun addHeuristicSignals(
        message: String,
        urls: List<String>,
        indicators: MutableList<String>,
        explainabilityItems: MutableList<ExplainabilityItem>
    ) {
        val lower = message.lowercase(Locale.getDefault())

        val phishingTriggers = mapOf(
            "verify your account" to "Account verification request",
            "confirm your password" to "Credential validation prompt",
            "update your payment" to "Billing information change request",
            "unauthorized login attempt" to "Login security alert",
            "click here" to "Direct click-through request",
            "your account has been suspended" to "Account suspension threat",
            "payment failed" to "Payment failure scam pattern",
            "urgent action required" to "Urgency phishing signal"
        )

        for ((phrase, reason) in phishingTriggers) {
            if (lower.contains(phrase)) {
                indicators.add(reason)
                explainabilityItems.add(ExplainabilityItem(phrase, reason))
            }
        }

        val urgencySignals = listOf("urgent", "immediately", "as soon as possible", "without delay", "verify now", "secure your account")
        val urgencyCount = urgencySignals.count { lower.contains(it) }
        if (urgencyCount >= 1) {
            indicators.add("Urgency language detected")
            explainabilityItems.add(ExplainabilityItem("Urgency phrase detected", "Phishing urgency pattern"))
        }

        val requestActions = listOf("click here", "open now", "tap here", "review now", "update now")
        if (requestActions.any { lower.contains(it) }) {
            indicators.add("Direct action request")
            explainabilityItems.add(ExplainabilityItem(requestActions.first { lower.contains(it) }, "Action-oriented phishing wording"))
        }

        // Item 4: UPI Deep Link & Payment Scam Detection
        val upiTriggers = mapOf(
            "upi://pay" to "UPI Deep Link Detected",
            "enter pin to receive" to "UPI Fraud: Fake PIN refund trap",
            "claim refund" to "UPI Fraud: Fake refund incentive",
            "send money to receive" to "UPI Fraud: Payment collect scam",
            "scratch card won" to "UPI Fraud: Lottery/reward lure"
        )
        for ((trigger, reason) in upiTriggers) {
            if (lower.contains(trigger)) {
                indicators.add(reason)
                explainabilityItems.add(ExplainabilityItem(trigger, reason))
            }
        }

        // UPI deep link parameter check (e.g. upi://pay?...&mode=collect)
        if (lower.contains("upi://pay") && (lower.contains("collect") || lower.contains("request"))) {
            indicators.add("UPI Fake Collect Request")
            explainabilityItems.add(ExplainabilityItem("upi://pay...collect", "High Threat: Fake UPI collect request disguised as payment"))
        }

        // Item 5: Voice / Call-back Scam Phrasing Detection (Requires explicit urgency/threat context)
        val callbackScamPatterns = listOf(
            Regex("(?i)call\\s+(immediately|urgently|now\\s+to)\\s*\\+?\\d{10,12}"),
            Regex("(?i)call\\s+toll\\s*free\\s*\\d+\\s+to\\s+(verify|prevent|stop|unblock)"),
            Regex("(?i)contact\\s+(support|helpdesk|executive)\\s+(at|on)\\s+\\+?\\d+\\s+to\\s+(verify|unblock)"),
            Regex("(?i)dial\\s+\\+?\\d{10,12}\\s+to\\s+(stop|prevent|unblock)")
        )

        for (pattern in callbackScamPatterns) {
            val match = pattern.find(message)
            if (match != null) {
                indicators.add("Voice/Call-back Scam Pattern")
                explainabilityItems.add(ExplainabilityItem(match.value, "Voice Scam: Phishing message urges direct phone callback"))
                break
            }
        }

        if (urls.isNotEmpty() && urls.none { isTrustedDomain(it) }) {
            indicators.add("Untrusted link detected")
            explainabilityItems.add(ExplainabilityItem(urls.first(), "Untrusted link pattern"))
        }
    }

    private fun isTrustedDomain(url: String): Boolean {
        val safeHosts = setOf(
            "google.com", "linkedin.com", "microsoft.com", "apple.com", "amazon.com", "facebook.com",
            "github.com", "netflix.com", "paypal.com", "flipkart.com", "sbi.co.in", "hdfcbank.com"
        )
        val host = extractDomain(url)
        return safeHosts.any { host == it || host.endsWith(".$it") }
    }

    suspend fun requestGeminiDirectPublic(msg: String, mlIndicators: List<String>): ClaudeDecision? =
        requestGeminiDirect(msg, mlIndicators)

    private suspend fun requestGeminiDirect(msg: String, mlIndicators: List<String>): ClaudeDecision? {
        val key = BuildConfig.GEMINI_API_KEY.trim()
        if (key.isBlank()) return null

        // Instant Connectivity Check — skip cloud network wait when offline
        val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
        val activeNetwork = cm?.activeNetworkInfo
        val isConnected = activeNetwork != null && activeNetwork.isConnected
        if (!isConnected) {
            Log.d("ULTRA_AI", "Device is offline — skipping Gemini Cloud call immediately without timeout delay.")
            return null
        }

        // Diagnostic: List models one time if we keep getting 404s
        if (!hasLoggedAvailableModels) {
            hasLoggedAvailableModels = true
            scopeLogAvailableModels(key)
        }

        val prompt = buildPrecisionPrompt(msg, mlIndicators)
        val bodyData = JsonObject().apply { add("contents", gson.toJsonTree(listOf(mapOf("parts" to listOf(mapOf("text" to prompt)))))) }.toString()
        val requestBody = bodyData.toRequestBody(JSON_TYPE)

        // Triple-fallback strategy across v1beta and v1 versions
        for (verId in listOf("v1beta", "v1")) {
            for (model in MODEL_FALLBACK_CHAIN) {
                val fullModelId = "$verId/$model"
                if (permanentlyDeadModels.contains(fullModelId)) continue
                
                val exhaustsAt = quotaExhaustedUntil[fullModelId] ?: 0L
                if (System.currentTimeMillis() < exhaustsAt) continue

                val url = "https://generativelanguage.googleapis.com/$verId/models/$model:generateContent?key=$key"
                try {
                    val response = geminiClient.newCall(Request.Builder().url(url).post(requestBody).build()).execute()
                    val code = response.code
                    val rawBody = response.body?.string()
                    response.close()

                    if (code == 200 && rawBody != null) {
                        val text = gson.fromJson(rawBody, JsonObject::class.java).getAsJsonArray("candidates")?.get(0)?.asJsonObject
                            ?.getAsJsonObject("content")?.getAsJsonArray("parts")?.get(0)?.asJsonObject?.get("text")?.asString ?: ""
                        return parseForensicResponse(text)
                    } else if (code == 429) {
                        Log.w("ULTRA_AI", "429 Rate Limit on $fullModelId — cooling 60s.")
                        quotaExhaustedUntil[fullModelId] = System.currentTimeMillis() + 60_000L
                    } else if (code == 404) {
                        Log.e("ULTRA_AI", "404 Not Found on $fullModelId — skipping.")
                        permanentlyDeadModels.add(fullModelId)
                    } else {
                        Log.e("ULTRA_AI", "API Error $code on $fullModelId: $rawBody")
                    }
                } catch (e: Exception) { Log.e("ULTRA_AI", "Network failure on $model: ${e.message}") }
            }
        }
        return null
    }

    private fun scopeLogAvailableModels(key: String) {
        analyzerScope.launch {
            try {
                val listUrl = "https://generativelanguage.googleapis.com/v1beta/models?key=$key"
                val resp = geminiClient.newCall(Request.Builder().url(listUrl).get().build()).execute()
                Log.d("ULTRA_AI", "DIAGNOSTIC - Available Models: ${resp.body?.string()}")
                resp.close()
            } catch (e: Exception) { Log.e("ULTRA_AI", "Failed to list models: ${e.message}") }
        }
    }

    private fun buildPrecisionPrompt(content: String, mlIndicators: List<String>): String {
        val indicatorText = if (mlIndicators.isEmpty()) "Heuristically clean." else mlIndicators.joinToString("\n  - ", prefix = "  - ")
        return """
            You are a Cybersecurity forensic engine. Analyze the following MESSAGE content.
            CRITICAL: Ignore the presence of system buttons like 'Reply', 'Forward', 'Inbox', or 'Save to Drive'. These are part of the Gmail app, not the message.
            
            TRUST DIRECTIVE: If the message is about internships, training updates, or recruitment from domains like 'internshala.com', 'google.com', or 'linkedin.com', it is SAFE.
            
            ML SIGNALS: $indicatorText
            CONTENT TO ANALYZE: ${content.take(800)}
            
            Return JSON ONLY:
            {
              "verdict": "SAFE" | "WARNING" | "DANGER",
              "score": <0-100>,
              "reason": "<1 sentence explanation>",
              "summary": "<2 precise sentences of context>"
            }
        """.trimIndent()
    }

    private fun parseForensicResponse(rawText: String): ClaudeDecision? {
        val f = rawText.indexOf('{'); val l = rawText.lastIndexOf('}')
        if (f < 0 || l <= f) return null
        return try {
            val json = gson.fromJson(rawText.substring(f, l + 1), JsonObject::class.java)
            ClaudeDecision(
                verdict = when (json.get("verdict")?.asString?.uppercase()) { "DANGER" -> Verdict.DANGER; "WARNING" -> Verdict.WARNING; else -> Verdict.SAFE },
                reason  = json.get("reason")?.asString ?: "Verified",
                summary = json.get("summary")?.asString ?: "Scan finalized.",
                score   = json.get("score")?.asInt      ?: 0
            )
        } catch (_: Exception) { null }
    }

    private fun scoreUrlModel(
        urls: List<String>, 
        indicators: MutableList<String>,
        explainabilityItems: MutableList<ExplainabilityItem>
    ): Float {
        val interpreter = urlInterpreter ?: return 0f
        if (urls.isEmpty()) return 0f
        var maxScore = 0f
        val out = Array(1) { FloatArray(1) }
        urls.forEach { url ->
            val inp = Array(1) { IntArray(200).apply {
                val chars = url.lowercase()
                for (i in 0 until minOf(chars.length, 200)) this[i] = chars[i].code.coerceIn(1, 127)
            }}
            synchronized(urlLock) { interpreter.run(inp, out) }
            val prob = toProb(out[0][0])
            if (prob > 0.85) {
                indicators.add("CNN Pattern: Suspicious link structure")
                explainabilityItems.add(ExplainabilityItem(url, "URL CNN Model: Suspicious patterns"))
            } else {
                explainabilityItems.add(ExplainabilityItem(url, "Extracted URL (Scanned Safe)"))
            }
            maxScore = max(maxScore, prob)
        }
        return maxScore
    }

    /**
     * Must exactly match the Python clean_text() used during training:
     *   text.lower() -> replace URLs with "<url>" -> strip everything
     *   except [a-z0-9 <>] -> trim
     */
    private fun cleanText(text: String): String {
        var cleaned = text.lowercase()
        cleaned = cleaned.replace(Regex("http\\S+"), "<url>")
        cleaned = cleaned.replace(Regex("[^a-z0-9\\s<>]"), "")
        return cleaned.trim()
    }

    private fun tokenizeAndPad(text: String, vocab: Map<String, Int>): IntArray {
        val cleaned = cleanText(text)
        val words = cleaned.split(Regex("\\s+")).filter { it.isNotEmpty() }

        val tokenIds = words.map { word ->
            val id = vocab[word] ?: NLP_OOV_TOKEN_ID
            if (id >= NLP_VOCAB_SIZE) NLP_OOV_TOKEN_ID else id
        }

        // padding='post': real tokens first, zero-padding after
        val result = IntArray(NLP_MAX_LEN)
        for (i in 0 until NLP_MAX_LEN) {
            result[i] = if (i < tokenIds.size) tokenIds[i] else 0
        }
        return result
    }

    private fun runNlpInference(
        text: String,
        vocab: Map<String, Int>,
        interpreter: Interpreter
    ): Float {
        val tokens = tokenizeAndPad(text, vocab)
        val inputBuffer = Array(1) { FloatArray(NLP_MAX_LEN) }
        for (i in 0 until NLP_MAX_LEN) inputBuffer[0][i] = tokens[i].toFloat()

        val output = Array(1) { FloatArray(1) }
        synchronized(nlpLock) {
            interpreter.run(inputBuffer, output)
        }
        return output[0][0] // spam probability, 0.0–1.0
    }

    private fun scoreNlpModel(
        message: String, 
        indicators: MutableList<String>,
        explainabilityItems: MutableList<ExplainabilityItem>
    ): Float {
        val interpreter = nlpInterpreter ?: return 0f
        if (tfidfVocab.isEmpty()) return 0f
        val prob = runNlpInference(message, tfidfVocab, interpreter)
        if (prob > 0.80) {
            indicators.add("NLP Pattern: Social engineering signal")

            val words = message.lowercase()
                .replace(Regex("[^a-z0-9\\s]"), " ")
                .split(Regex("\\s+"))
                .filter { it.length > 2 }
                .distinct()
            for (word in words) {
                if (tfidfVocab.containsKey(word)) {
                    val regex = Regex("(?i)\\b$word\\b")
                    regex.findAll(message).forEach { match ->
                        explainabilityItems.add(ExplainabilityItem(match.value, "NLP Feature: Model Vocabulary Token"))
                    }
                }
            }
        }
        return prob
    }

    private fun scoreBodmasModel(
        msg: String, 
        urls: List<String>, 
        indicators: MutableList<String>,
        explainabilityItems: MutableList<ExplainabilityItem>
    ): Float {
        val session = ortSession ?: return 0f
        val env = ortEnvironment ?: return 0f
        val input = onnxInputName ?: return 0f
        val feat = FloatArray(2381).apply { this[0] = msg.length.toFloat(); this[5] = urls.size.toFloat() }
        var result = 0f
        OnnxTensor.createTensor(env, arrayOf(feat)).use { t ->
            synchronized(onnxLock) {
                session.run(mapOf(input to t)).use { res ->
                    val m = (res[1].value as? List<*>)?.firstOrNull() as? Map<*, *>
                    result = (m?.get(1L) as? Number)?.toFloat() ?: 0f
                }
            }
        }
        if (result > 0.85) indicators.add("Structural Anomaly detected")
        return result
    }

    private fun loadVocab(context: Context): Map<String, Int> {
        return try {
            val json = context.assets.open("tfidf_vocab.json").bufferedReader().use { it.readText() }
            val jsonObject = JSONObject(json)
            val vocab = HashMap<String, Int>(jsonObject.length())
            jsonObject.keys().forEach { key -> vocab[key] = jsonObject.getInt(key) }
            vocab
        } catch (e: Exception) {
            Log.e("SpamAnalyzer", "Failed to load flat vocabulary JSON: ${e.message}")
            emptyMap()
        }
    }

    private fun isGenericUi(text: String): Boolean = listOf("media grid", "see full report", "metadata:").any { text.lowercase().contains(it) }
    


    private fun formatPercent(s: Float) = String.format(Locale.US, "%.1f%%", s * 100f)
    private fun extractUrls(text: String) = Regex("""(?i)https?://[^\s<>"']+""").findAll(text).map { it.value.trimEnd('.', ',', ';') }.distinct().toList()
    private fun toProb(r: Float) = if (r.isNaN()) 0f else if (r in 0f..1f) r else (1.0 / (1.0 + exp(-r.toDouble()))).toFloat()
    private fun loadAssetBuffer(c: Context, a: String): ByteBuffer {
        val bytes = loadAssetBytes(c, a)
        return ByteBuffer.allocateDirect(bytes.size).order(ByteOrder.nativeOrder()).put(bytes).apply { rewind() }
    }
    private fun loadAssetBytes(c: Context, a: String) = c.assets.open(a).use { it.readBytes() }
    override fun close() { 
        analyzerScope.cancel()
        urlInterpreter?.close(); nlpInterpreter?.close(); ortSession?.close() 
    }

    data class ExplainabilityItem(val span: String, val reason: String)

    private fun getEnsembleWeights(): FloatArray {
        val prefs = appContext.getSharedPreferences(Constants.PREFS_NAME, Context.MODE_PRIVATE)
        val wUrl = prefs.getFloat(Constants.KEY_WEIGHT_URL, W_URL)
        val wNlp = prefs.getFloat(Constants.KEY_WEIGHT_NLP, W_NLP)
        val wBodmas = prefs.getFloat(Constants.KEY_WEIGHT_BODMAS, W_BODMAS)
        val wTypo = prefs.getFloat(Constants.KEY_WEIGHT_TYPOSQUAT, W_TYPOSQUAT)
        val wRep = prefs.getFloat(Constants.KEY_WEIGHT_REPUTATION, W_REPUTATION)
        return floatArrayOf(wUrl, wNlp, wBodmas, wTypo, wRep)
    }

    private fun checkTyposquattingAndHomographs(
        urls: List<String>,
        indicators: MutableList<String>,
        explainabilityItems: MutableList<ExplainabilityItem>
    ): Pair<Boolean, Boolean> {
        if (urls.isEmpty()) return Pair(false, false)
        var typosquatFound = false
        var homographFound = false

        for (url in urls) {
            val res = analyzeDomain(url)
            if (res.isHomograph) {
                homographFound = true
                indicators.add("Homograph/IDN spoofing detected")
                explainabilityItems.add(ExplainabilityItem(url, "Homograph/IDN spoofing detected: Domain uses mixed-script or visual homoglyph mimicry"))
            }
            if (res.isTyposquat) {
                typosquatFound = true
                indicators.add("Impersonation threat")
                explainabilityItems.add(ExplainabilityItem(url, "Impersonation Warning: Domain mimics a protected brand"))
            }
        }

        return Pair(typosquatFound, homographFound)
    }

    private fun normalizeSender(sender: String): String {
        val trimmed = sender.trim()
        if (trimmed.contains("@")) {
            return trimmed.lowercase()
        }
        val digitsOnly = trimmed.filter { it.isDigit() }
        if (digitsOnly.length >= 10) {
            // Note: takeLast(10) canonicalizes across prefix/country code differences, accepting small collision risk
            return digitsOnly.takeLast(10)
        }
        return trimmed.lowercase()
    }
}

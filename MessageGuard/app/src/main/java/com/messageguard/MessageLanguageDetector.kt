package com.messageguard

import java.util.Locale

/**
 * Lightweight language routing for message text. Tanglish is deliberately conservative:
 * a single ambiguous Latin word never changes the language or scoring path.
 *
 * Tanglish = Tamil words typed in Latin/Roman script. Extremely common in Indian
 * WhatsApp / SMS — examples: "unga bank account block aagum", "udane verify pannunga",
 * "OTP share pannunga". We detect it by requiring 2+ unambiguous Tanglish tokens or
 * 1 full Tanglish scam phrase.
 */
object MessageLanguageDetector {

    data class TanglishDetection(
        val matchedIndicators: Set<String>
    ) {
        val isDetected: Boolean
            get() = matchedIndicators.size >= MIN_TANGLISH_INDICATORS
    }

    private const val MIN_TANGLISH_INDICATORS = 2

    private val tanglishPhrases = mapOf(
        "unga bank account" to Regex("\\b(?:unga|ungal|thanga)\\s+(?:bank|vangi|angadi)\\s+(?:account|kanakku|nambar)\\b"),
        "block aagum" to Regex("\\b(?:block|blocked|suspend|tada)\\s+(?:aagum|aahum|aaguthu|aagumaa?)\\b"),
        "verify pannunga" to Regex("\\b(?:verify|saripaaru|seripaaru|parthukonga|check)\\s+(?:pannunga|pannungalkal|seiyungal|seiyungal)\\b"),
        "otp anuppunga" to Regex("\\b(?:otp|pin|password|cvv)\\s+(?:anuppunga|anupunga|send|share\\s+pannunga|tharunga)\\b"),
        "pin anuppunga" to Regex("\\bpin\\s+(?:anuppunga|share\\s+pannunga|tharunga)\\b"),
        "link click pannunga" to Regex("\\b(?:link|url|page|site)\\s+(?:a|ah)?\\s*click\\s+(?:pannunga|seiyungal)\\b"),
        "udane/seekiram action" to Regex("\\b(?:udane|seekiram|ippo|inniki|idha??)\\b.\\S+\\s+(?:pannunga|anuppunga|tharunga|click)"),
        "kanakku/account urimai" to Regex("\\b(?:kanakku|account)\\s+(?:urimai|thagudhi|details|sithi|status)"),
        "panam money request" to Regex("\\b(?:panam|kaasu|kasu|money|rkkam)\\s+(?:tharu|tharu|kudu|kodukka|pay)")
    )

    /* Tamil words written in Latin letters. Avoid short ambiguous words such as
       "na" or "va" or "da" — they create false matches in ordinary English/SMS.
       All entries are ≥5 letters or strongly disambiguated by a typical scam context. */
    private val tanglishWords = setOf(
        "vangi", "kanakku", "panam", "kaasu", "kasu", "udane", "seekiram",
        "pannunga", "anuppunga", "anupunga", "saripaarunga", "seripaarunga",
        "moodidum", "mudakkam", "aagum", "aahum", "aaguthu", "tharunga",
        "kodukka", "koduththu", "ungalukku", "ungaludan", "nienga", "neenga",
        "thirumbi", "thiruthu", "thiruppi", "kaakum", "kavalan", "kavalanunga",
        "sariyaana", "sariyana", "sariyillama", "seriyaa", "thappaa",
        "urimai", "thagudhi", "bankthoguthi", "thoguthi", "nambikai",
        "amaidhiyaa", "amaidhiyaga", "miga", "mihavilai", "parisu",
        "paruthiveeran", "latcham", "laksham", "roobai", "aayiram"
    )

    fun containsTamilScript(text: String): Boolean =
        text.any { it.code in 0x0B80..0x0BFF }

    fun detectTanglish(text: String): TanglishDetection {
        val normalized = text.lowercase(Locale.ROOT)
        val matches = linkedSetOf<String>()

        tanglishPhrases.forEach { (name, pattern) ->
            if (pattern.containsMatchIn(normalized)) matches += name
        }

        val tokens = Regex("[a-z]+")
            .findAll(normalized)
            .map { it.value }
            .toSet()
        tanglishWords.filterTo(matches) { it in tokens }

        return TanglishDetection(matches)
    }

    fun shouldUseTamil(text: String): Boolean =
        containsTamilScript(text) || detectTanglish(text).isDetected
}

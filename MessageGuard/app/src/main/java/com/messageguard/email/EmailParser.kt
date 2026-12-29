package com.messageguard.email

import android.util.Log

/**
 * Structured result of parsing a raw email (.eml or "Show original" text).
 *
 * headersAvailable = false means raw headers were not accessible (Android Gmail
 * Accessibility path only exposes rendered text — OS limitation, not a code bug).
 * When false, spfResult/dkimResult/dmarcResult/receivedChain will be null/empty
 * and the forensic report must document this gap honestly.
 */
data class EmailParseResult(
    val headersAvailable: Boolean,
    val from: String?,
    val replyTo: String?,
    val returnPath: String?,
    val to: String?,
    val subject: String?,
    val messageId: String?,
    val date: String?,
    val receivedChain: List<ReceivedHop>,
    val authResults: RawAuthResults?,
    val spfResult: AuthResult,
    val dkimResult: AuthResult,
    val dmarcResult: AuthResult,
    val bodyText: String,
    val urls: List<String>,
    val attachmentNames: List<String>,
    val rawHeaderBlock: String,
    val parseWarnings: List<String>
)

data class ReceivedHop(
    val raw: String,
    val from: String?,
    val by: String?,
    val withProtocol: String?,
    val timestamp: String?,
    val extractedIp: String?
)

data class RawAuthResults(
    val domain: String?,
    val rawValue: String
)

enum class AuthResult {
    PASS, FAIL, SOFTFAIL, NEUTRAL, NONE, UNKNOWN;

    val isPass get() = this == PASS
    val isFail get() = this == FAIL || this == SOFTFAIL

    companion object {
        fun fromString(s: String?): AuthResult = when {
            s == null -> UNKNOWN
            s.contains("pass", ignoreCase = true) -> PASS
            s.contains("fail", ignoreCase = true) && s.contains("soft", ignoreCase = true) -> SOFTFAIL
            s.contains("fail", ignoreCase = true) -> FAIL
            s.contains("neutral", ignoreCase = true) -> NEUTRAL
            s.contains("none", ignoreCase = true) -> NONE
            else -> UNKNOWN
        }
    }
}

/**
 * Parses raw email content (.eml format or "Show original" text from Gmail Web).
 *
 * LIMITATION: Cannot be called from the Android Gmail app Accessibility path because
 * raw headers are not exposed there. Used by:
 *   1. The browser extension backend (receives Show-original text)
 *   2. The "Open with MessageGuard" file sandbox (receives .eml files)
 *   3. The Android Email Scan screen when user pastes raw headers
 */
object EmailParser {

    private const val TAG = "EmailParser"
    private val IP_REGEX = Regex("""(\d{1,3}\.){3}\d{1,3}""")
    private val URL_REGEX = Regex("""https?://[^\s<>"]+""")

    fun parse(raw: String): EmailParseResult {
        val warnings = mutableListOf<String>()
        val looksLikeRawEmail = raw.contains(
            Regex("""^(From|To|Subject|Received|Date|Message-ID):\s""", RegexOption.MULTILINE)
        )
        if (!looksLikeRawEmail) {
            warnings.add("Input lacks RFC 2822 headers. Raw header analysis unavailable (Android Accessibility limitation).")
            return EmailParseResult(
                headersAvailable = false,
                from = null, replyTo = null, returnPath = null, to = null,
                subject = null, messageId = null, date = null,
                receivedChain = emptyList(), authResults = null,
                spfResult = AuthResult.UNKNOWN, dkimResult = AuthResult.UNKNOWN,
                dmarcResult = AuthResult.UNKNOWN,
                bodyText = raw, urls = extractUrls(raw), attachmentNames = emptyList(),
                rawHeaderBlock = "", parseWarnings = warnings
            )
        }
        val splitIdx = raw.indexOf("\r\n\r\n").takeIf { it >= 0 }
            ?: raw.indexOf("\n\n").takeIf { it >= 0 } ?: raw.length
        val headerBlock = raw.substring(0, splitIdx)
        val bodyRaw = if (splitIdx < raw.length) raw.substring(splitIdx).trimStart() else ""
        val headers = parseHeaders(unfoldHeaders(headerBlock))
        val from = headers["from"]?.firstOrNull()?.trimQuotes()
        val replyTo = headers["reply-to"]?.firstOrNull()?.trimQuotes()
        val returnPath = headers["return-path"]?.firstOrNull()?.trimAngle()
        val to = headers["to"]?.firstOrNull()?.trimQuotes()
        val subject = headers["subject"]?.firstOrNull()
        val messageId = headers["message-id"]?.firstOrNull()?.trimAngle()
        val date = headers["date"]?.firstOrNull()
        val receivedChain = headers["received"]?.reversed()?.map { parseReceivedHop(it) } ?: emptyList()
        if (receivedChain.isEmpty()) warnings.add("No Received: headers — relay chain unavailable.")
        val authResultsRaw = headers["authentication-results"]?.firstOrNull()
        val rawAuthResults = authResultsRaw?.let {
            val domain = it.substringBefore(";").trim()
                .takeIf { d -> d.isNotBlank() && !d.contains("=") }
            RawAuthResults(domain = domain, rawValue = it)
        }
        val spfResult = parseAuthComponent(authResultsRaw, "spf")
        val dkimResult = parseAuthComponent(authResultsRaw, "dkim")
        val dmarcResult = parseAuthComponent(authResultsRaw, "dmarc")
        if (rawAuthResults == null) warnings.add("No Authentication-Results — SPF/DKIM/DMARC unknown.")
        val contentType = headers["content-type"]?.firstOrNull() ?: ""
        val bodyText = extractBodyText(bodyRaw, contentType)
        val urls = extractUrls(bodyText)
        val attachmentNames = extractAttachmentNames(bodyRaw)
        Log.d(TAG, "Parsed: from=$from subj=$subject hops=${receivedChain.size} spf=$spfResult dkim=$dkimResult dmarc=$dmarcResult urls=${urls.size}")
        return EmailParseResult(
            headersAvailable = true, from = from, replyTo = replyTo, returnPath = returnPath,
            to = to, subject = subject, messageId = messageId, date = date,
            receivedChain = receivedChain, authResults = rawAuthResults,
            spfResult = spfResult, dkimResult = dkimResult, dmarcResult = dmarcResult,
            bodyText = bodyText, urls = urls, attachmentNames = attachmentNames,
            rawHeaderBlock = headerBlock, parseWarnings = warnings
        )
    }

    private fun unfoldHeaders(block: String) =
        block.replace(Regex("""\r\n([ \t])"""), " ").replace(Regex("""\n([ \t])"""), " ")

    private fun parseHeaders(unfolded: String): Map<String, List<String>> {
        val map = mutableMapOf<String, MutableList<String>>()
        for (line in unfolded.lines()) {
            val ci = line.indexOf(':')
            if (ci <= 0) continue
            val name = line.substring(0, ci).trim().lowercase()
            val value = line.substring(ci + 1).trim()
            if (name.isNotBlank() && value.isNotBlank())
                map.getOrPut(name) { mutableListOf() }.add(value)
        }
        return map
    }

    private fun parseReceivedHop(raw: String): ReceivedHop {
        val lower = raw.lowercase()
        return ReceivedHop(
            raw = raw,
            from = Regex("""from\s+([^\s;]+)""").find(lower)?.groupValues?.getOrNull(1),
            by = Regex("""by\s+([^\s;]+)""").find(lower)?.groupValues?.getOrNull(1),
            withProtocol = Regex("""with\s+([^\s;]+)""").find(lower)?.groupValues?.getOrNull(1),
            timestamp = Regex(""";\s*(.+)$""").find(raw)?.groupValues?.getOrNull(1)?.trim(),
            extractedIp = IP_REGEX.find(raw)?.value
        )
    }

    private fun parseAuthComponent(auth: String?, component: String): AuthResult {
        if (auth == null) return AuthResult.UNKNOWN
        val m = Regex("""${Regex.escape(component)}=([a-z]+)""", RegexOption.IGNORE_CASE).find(auth)
            ?: return AuthResult.UNKNOWN
        return AuthResult.fromString(m.groupValues[1])
    }

    private fun extractBodyText(bodyRaw: String, contentType: String): String = when {
        contentType.contains("multipart", ignoreCase = true) -> {
            val boundary = Regex("""boundary="?([^";]+)"?""", RegexOption.IGNORE_CASE)
                .find(contentType)?.groupValues?.getOrNull(1)
            if (boundary != null) extractMultipartPlain(bodyRaw, boundary) else bodyRaw.take(4000)
        }
        contentType.contains("text/html", ignoreCase = true) -> stripHtml(bodyRaw).take(4000)
        else -> bodyRaw.take(4000)
    }

    private fun extractMultipartPlain(body: String, boundary: String): String {
        for (part in body.split("--$boundary")) {
            if (!part.contains("text/plain", ignoreCase = true)) continue
            val bi = part.indexOf("\r\n\r\n").takeIf { it >= 0 } ?: part.indexOf("\n\n").takeIf { it >= 0 } ?: continue
            return part.substring(bi).trim().take(4000)
        }
        for (part in body.split("--$boundary")) {
            if (!part.contains("text/html", ignoreCase = true)) continue
            val bi = part.indexOf("\r\n\r\n").takeIf { it >= 0 } ?: part.indexOf("\n\n").takeIf { it >= 0 } ?: continue
            return stripHtml(part.substring(bi).trim()).take(4000)
        }
        return body.take(4000)
    }

    private fun stripHtml(html: String) = html
        .replace(Regex("<style[^>]*>.*?</style>", RegexOption.DOT_MATCHES_ALL), "")
        .replace(Regex("<script[^>]*>.*?</script>", RegexOption.DOT_MATCHES_ALL), "")
        .replace(Regex("<[^>]+>"), " ")
        .replace("&nbsp;", " ").replace("&amp;", "&").replace("&lt;", "<")
        .replace("&gt;", ">").replace("&quot;", "\"")
        .replace(Regex("""\s{2,}"""), " ").trim()

    private fun extractAttachmentNames(body: String): List<String> {
        return Regex("""Content-Disposition:\s*attachment[^;]*;\s*filename="?([^"\r\n]+)"?""", RegexOption.IGNORE_CASE)
            .findAll(body).map { it.groupValues[1].trim() }.toList()
    }

    fun extractUrls(text: String): List<String> =
        URL_REGEX.findAll(text).map { it.value.trimEnd('.', ',', ')') }.distinct().toList()

    /** 0.0-1.0 risk contribution from SPF/DKIM/DMARC auth failures */
    fun computeHeaderAuthRisk(spf: AuthResult, dkim: AuthResult, dmarc: AuthResult): Float {
        if (spf == AuthResult.UNKNOWN && dkim == AuthResult.UNKNOWN && dmarc == AuthResult.UNKNOWN)
            return 0f  // Headers not available — neutral, not suspicious
        var risk = 0f
        if (dmarc.isFail) risk += 0.40f
        if (spf.isFail)   risk += 0.30f
        if (dkim.isFail)  risk += 0.30f
        if (dmarc.isPass) risk -= 0.20f  // DMARC pass is a strong positive signal
        return risk.coerceIn(0f, 1f)
    }

    /** Returns true when From vs Reply-To/Return-Path domain mismatch detected (BEC indicator). */
    fun detectFromReplyToMismatch(from: String?, replyTo: String?, returnPath: String?): Boolean {
        val fromDomain = extractEmailDomain(from) ?: return false
        val replyToDomain = extractEmailDomain(replyTo)
        val returnPathDomain = extractEmailDomain(returnPath)
        if (replyToDomain != null && !domainsMatch(fromDomain, replyToDomain)) return true
        if (returnPathDomain != null && !domainsMatch(fromDomain, returnPathDomain)) return true
        return false
    }

    private fun extractEmailDomain(addr: String?): String? =
        Regex("""[\w.+-]+@([\w.-]+)""").find(addr ?: "")?.groupValues?.getOrNull(1)?.lowercase()

    private fun domainsMatch(a: String, b: String) = a == b || a.endsWith(".$b") || b.endsWith(".$a")

    private fun String.trimQuotes() = trim().removeSurrounding("\"").removeSurrounding("'")
    private fun String.trimAngle() = trim().removeSurrounding("<", ">")
}

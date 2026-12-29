package com.messageguard.email

import android.view.accessibility.AccessibilityNodeInfo
import java.util.regex.Pattern

/**
 * Extracts email fields from Android AccessibilityNodeInfo tree.
 *
 * Designed specifically for email clients (Gmail, Outlook, etc.).
 *
 * HONEST ARCHITECTURE RULE:
 * The Android Accessibility tree ONLY exposes rendered UI elements. Raw MIME headers
 * (Authentication-Results, Received chain, DKIM signatures) are NOT present in the
 * Gmail app's accessibility node tree.
 *
 * This extractor extracts what IS available:
 * - Sender address/name from sender views
 * - Subject from subject views
 * - Visible body text
 * - Any visible URLs or links
 * And cleanly marks headersAvailable = false so downstream pipelines know that
 * cryptographic SPF/DKIM/DMARC headers must be evaluated via browser extension or .eml upload.
 */
object EmailHeaderExtractor {

    private val EMAIL_PATTERN = Pattern.compile("[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}")
    private val URL_PATTERN = Pattern.compile("https?://[a-zA-Z0-9.-]+(?:/[^\\s]*)?")

    data class ExtractedEmailFields(
        val sender: String,
        val subject: String,
        val body: String,
        val urls: List<String>,
        val headersAvailable: Boolean = false,
        val extractionMethod: String = "accessibility_tree"
    )

    /**
     * Traverses the node tree looking for known email UI components or semantic text positions.
     */
    fun extractFromNode(rootNode: AccessibilityNodeInfo?): ExtractedEmailFields {
        if (rootNode == null) {
            return ExtractedEmailFields(
                sender = "Unknown",
                subject = "",
                body = "",
                urls = emptyList(),
                headersAvailable = false
            )
        }

        val allTexts = mutableListOf<String>()
        val foundUrls = mutableListOf<String>()
        var extractedSender: String? = null
        var extractedSubject: String? = null

        fun traverse(node: AccessibilityNodeInfo, depth: Int) {
            if (depth > 25) return
            val viewId = node.viewIdResourceName?.lowercase() ?: ""
            val text = node.text?.toString()?.trim()
            val desc = node.contentDescription?.toString()?.trim()

            val effectiveText = when {
                !text.isNullOrBlank() -> text
                !desc.isNullOrBlank() -> desc
                else -> null
            }

            if (!effectiveText.isNullOrBlank()) {
                allTexts.add(effectiveText)

                // Match URLs
                val matcher = URL_PATTERN.matcher(effectiveText)
                while (matcher.find()) {
                    foundUrls.add(matcher.group())
                }

                // Check view ID heuristics (e.g. Gmail id names like "sender_name", "subject", "conversation_header")
                if (extractedSender == null) {
                    if (viewId.contains("sender") || viewId.contains("from") || EMAIL_PATTERN.matcher(effectiveText).find()) {
                        extractedSender = effectiveText
                    }
                }

                if (extractedSubject == null) {
                    if (viewId.contains("subject") || viewId.contains("header_title")) {
                        extractedSubject = effectiveText
                    }
                }
            }

            for (i in 0 until node.childCount) {
                node.getChild(i)?.let { child ->
                    traverse(child, depth + 1)
                    child.recycle()
                }
            }
        }

        traverse(rootNode, 0)

        // Fallback heuristics if specific view IDs were not matched
        val nonBlankLines = allTexts.filter { it.isNotBlank() }
        val finalSender = extractedSender ?: nonBlankLines.firstOrNull { line ->
            EMAIL_PATTERN.matcher(line).find() || (line.contains("<") && line.contains(">"))
        } ?: nonBlankLines.firstOrNull() ?: "Unknown"

        val finalSubject = extractedSubject ?: nonBlankLines.getOrNull(1) ?: ""

        val bodyLines = nonBlankLines.filter { line ->
            line != finalSender && line != finalSubject &&
            !line.equals("Reply", ignoreCase = true) &&
            !line.equals("Reply all", ignoreCase = true) &&
            !line.equals("Forward", ignoreCase = true) &&
            !line.startsWith("to ", ignoreCase = true)
        }

        val finalBody = bodyLines.joinToString("\n").take(4000)

        return ExtractedEmailFields(
            sender = finalSender,
            subject = finalSubject,
            body = finalBody,
            urls = foundUrls.distinct(),
            headersAvailable = false,
            extractionMethod = "accessibility_tree"
        )
    }
}

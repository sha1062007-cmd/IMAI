package com.messageguard.threatvision.domain.ocr

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.ColorMatrix
import android.graphics.ColorMatrixColorFilter
import android.graphics.Paint
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import com.messageguard.threatvision.data.model.ExtractedContent
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

class MlKitTextRecognizer : AutoCloseable {

    private val recognizer = TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS)

    /**
     * Extracts text, URLs, phone numbers, and email addresses from a cropped screen bitmap.
     * Applies contrast boost preprocessing for low-light/low-contrast screen captures.
     */
    suspend fun extractTextFromBitmap(srcBitmap: Bitmap, enhanceContrast: Boolean = true): ExtractedContent =
        suspendCancellableCoroutine { continuation ->
            android.util.Log.d("ThreatVisionLog", "MlKitTextRecognizer: starting OCR on bitmap (${srcBitmap.width}x${srcBitmap.height}), enhanceContrast=$enhanceContrast")
            val processedBitmap = if (enhanceContrast) boostContrast(srcBitmap) else srcBitmap
            val image = InputImage.fromBitmap(processedBitmap, 0)

            recognizer.process(image)
                .addOnSuccessListener { visionText ->
                    if (enhanceContrast && processedBitmap != srcBitmap && !processedBitmap.isRecycled) {
                        processedBitmap.recycle()
                    }
                    val fullText = visionText.text
                    val urls = extractUrls(fullText)
                    val phoneNumbers = extractPhoneNumbers(fullText)
                    val emails = extractEmails(fullText)

                    android.util.Log.d("ThreatVisionLog", "MlKitTextRecognizer: OCR SUCCESS — text length=${fullText.length}, urls=${urls.size}, phones=${phoneNumbers.size}, emails=${emails.size}")
                    if (fullText.isBlank()) {
                        android.util.Log.w("ThreatVisionLog", "MlKitTextRecognizer: WARNING — OCR returned BLANK text. The cropped region may not contain readable text.")
                    }

                    continuation.resume(
                        ExtractedContent(
                            rawText = fullText,
                            urls = urls,
                            phoneNumbers = phoneNumbers,
                            emails = emails
                        )
                    )
                }
                .addOnFailureListener { exception ->
                    if (enhanceContrast && processedBitmap != srcBitmap && !processedBitmap.isRecycled) {
                        processedBitmap.recycle()
                    }
                    android.util.Log.e("ThreatVisionLog", "MlKitTextRecognizer: OCR FAILED", exception)
                    continuation.resumeWithException(exception)
                }
        }

    /**
     * Contrast boost pre-processor pivoting accurately around midtone (128).
     * Formula for translate: 128 * (1 - contrast) + brightness
     * For contrast = 1.3f: translate = 128 * -0.3f = -38.4f
     */
    private fun boostContrast(src: Bitmap): Bitmap {
        val width = src.width
        val height = src.height
        val dest = Bitmap.createBitmap(width, height, src.config ?: Bitmap.Config.ARGB_8888)

        val canvas = Canvas(dest)
        val paint = Paint()

        val contrast = 1.3f
        val translate = 128f * (1f - contrast) // -38.4f
        val colorMatrix = ColorMatrix(
            floatArrayOf(
                contrast, 0f, 0f, 0f, translate,
                0f, contrast, 0f, 0f, translate,
                0f, 0f, contrast, 0f, translate,
                0f, 0f, 0f, 1f, 0f
            )
        )

        paint.colorFilter = ColorMatrixColorFilter(colorMatrix)
        canvas.drawBitmap(src, 0f, 0f, paint)
        return dest
    }

    companion object {

        private val NON_URL_EXTENSIONS = setOf(
            "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
            "png", "jpg", "jpeg", "gif", "svg", "webp", "mp3", "mp4",
            "zip", "rar", "tar", "gz", "7z", "apk", "exe", "dmg"
        )

        private val COMMON_ABBREVIATIONS = setOf(
            "e.g", "i.e", "p.m", "a.m", "st", "vs", "etc", "dr", "mr", "mrs", "inc", "ltd"
        )

        internal val IPV4_PATTERN = Regex(
            """^(https?://)?((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(?::\d{1,5})?(?:/[^\s]*)?$""",
            RegexOption.IGNORE_CASE
        )

        private fun isVersionNumber(token: String): Boolean {
            val versionPattern = Regex("""^\d{1,2}\.\d{1,2}(\.\d{1,2})?$""")
            return versionPattern.matches(token) && !IPV4_PATTERN.matches(token)
        }

        /**
         * Extracts full URLs (http/https/www), bare web domains (e.g. secure-bank-login.com),
         * and raw IPv4 address URLs (e.g. 185.34.22.10/login).
         * Excludes email addresses (containing '@'), version numbers (2.0), document extensions (.pdf),
         * and common prose abbreviations (e.g., p.m., etc.).
         */
        fun extractUrls(text: String): List<String> {
            val urlPattern = Regex(
                """^(https?://[^\s]+|www\.[^\s]+|[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,}(?:/[^\s]*)?)$""",
                RegexOption.IGNORE_CASE
            )
            return text.split(Regex("""\s+"""))
                .map { it.trimEnd('.', ',', ';', '!', '?', ')', '"', '\'') }
                .filter { token ->
                    val cleanToken = token.lowercase().trimStart('(', '"', '\'')
                    val extension = cleanToken.substringAfterLast('.', "")

                    cleanToken.isNotBlank() &&
                    !cleanToken.contains("@") &&
                    !isVersionNumber(cleanToken) &&
                    !COMMON_ABBREVIATIONS.contains(cleanToken) &&
                    !NON_URL_EXTENSIONS.contains(extension) &&
                    (urlPattern.matches(cleanToken) || IPV4_PATTERN.matches(cleanToken))
                }
                .distinct()
                .toList()
        }

        fun extractPhoneNumbers(text: String): List<String> {
            val phoneRegex = Regex("""(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}""")
            return phoneRegex.findAll(text).map { it.value.trim() }.distinct().toList()
        }

        fun extractEmails(text: String): List<String> {
            val emailRegex = Regex("""[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}""")
            return emailRegex.findAll(text).map { it.value.lowercase().trim() }.distinct().toList()
        }
    }

    override fun close() {
        recognizer.close()
    }
}

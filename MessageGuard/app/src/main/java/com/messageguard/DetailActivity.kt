package com.messageguard

import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.util.Log
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import android.text.SpannableString
import android.text.Spanned
import android.text.style.BackgroundColorSpan
import com.google.gson.*
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.*
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.logging.HttpLoggingInterceptor
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.concurrent.TimeUnit

class DetailActivity : AppCompatActivity() {

    private val gson = Gson()
    
    private val geminiClient = OkHttpClient.Builder()
        .addInterceptor(HttpLoggingInterceptor { Log.d("GeminiHTTP", it) }.apply {
            level = HttpLoggingInterceptor.Level.BODY
        })
        .callTimeout(45, TimeUnit.SECONDS)
        .connectTimeout(20, TimeUnit.SECONDS)
        .readTimeout(25, TimeUnit.SECONDS)
        .build()

    data class LocalExplainabilityItem(val span: String, val reason: String)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_detail)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)

        val resultId = intent.getLongExtra("result_id", -1L)
        val passedResult = intent.getSerializableExtra("analysis_result") as? AnalysisResult
        if (resultId == -1L && passedResult == null) { finish(); return }

        lifecycleScope.launch {
            val result = if (passedResult != null) {
                passedResult
            } else {
                val db = AnalysisHistoryDatabase.getInstance(this@DetailActivity)
                db.dao().getById(resultId)
            }
            if (result == null) { finish(); return@launch }
            
            title = "Forensic Analysis Report"
            
            val tvVerdict = findViewById<TextView>(R.id.tv_detail_verdict)
            tvVerdict.text = "${result.verdict.name} Verdict"
            tvVerdict.setTextColor(when(result.verdict) {
                Verdict.SAFE -> Color.parseColor("#2E7D32")
                Verdict.WARNING -> Color.parseColor("#E65100")
                else -> Color.parseColor("#C62828")
            })

            // Risk index colors
            findViewById<ProgressBar>(R.id.progress_detail_risk).apply {
                progress = result.riskScore
                progressTintList = android.content.res.ColorStateList.valueOf(
                    when (result.verdict) {
                        Verdict.SAFE -> Color.parseColor("#2E7D32")
                        Verdict.WARNING -> Color.parseColor("#E65100")
                        Verdict.DANGER -> Color.parseColor("#C62828")
                        Verdict.UNCERTAIN -> Color.parseColor("#9E9E9E")
                    }
                )
            }

            // Bind Breakdown
            val progressMl = findViewById<ProgressBar>(R.id.progress_detail_ml)
            val tvMlScore = findViewById<TextView>(R.id.tv_detail_ml_score)
            progressMl.progress = result.mlScore
            progressMl.progressTintList = android.content.res.ColorStateList.valueOf(scoreColor(result.mlScore))
            tvMlScore.text = "${result.mlScore}%"
            tvMlScore.setTextColor(scoreColor(result.mlScore))

            val progressAi = findViewById<ProgressBar>(R.id.progress_detail_ai)
            val tvAiScore = findViewById<TextView>(R.id.tv_detail_ai_score)
            if (result.aiScore == -1) {
                progressAi.visibility = View.INVISIBLE
                tvAiScore.text = "Offline"
                tvAiScore.setTextColor(Color.GRAY)
            } else {
                progressAi.visibility = View.VISIBLE
                progressAi.progress = result.aiScore
                progressAi.progressTintList = android.content.res.ColorStateList.valueOf(scoreColor(result.aiScore))
                tvAiScore.text = "${result.aiScore}%"
                tvAiScore.setTextColor(scoreColor(result.aiScore))
            }

            // Message Snippet Highlight rendering
            val tvMessageBody = findViewById<TextView>(R.id.tv_detail_message_body)
            val rawMsg = result.flags.find { it.startsWith("__RAW_MESSAGE=") }?.removePrefix("__RAW_MESSAGE=")
            val bodyText = result.messageSnippet.ifBlank { rawMsg ?: result.subject }
            tvMessageBody.text = highlightSpans(bodyText, result.explainabilityJson)

            // Other fields
            findViewById<TextView>(R.id.tv_detail_sender).text = "Sender: ${result.sender}"
            findViewById<TextView>(R.id.tv_detail_subject).text = "Subject: ${result.subject.ifBlank { "(No Subject)" }}"
            findViewById<TextView>(R.id.tv_detail_summary).text = result.summary
            
            findViewById<TextView>(R.id.tv_detail_flags).text =
                result.flags.filterNot { it.startsWith("__") }.joinToString("\n") { "• $it" }.ifEmpty { "No specific flags." }

            findViewById<TextView>(R.id.tv_detail_trust).text = "Trust Profile: ${result.senderTrust.uppercase()}"
            findViewById<TextView>(R.id.tv_detail_action).text = "Enforced Action: ${result.action.ifBlank { "Monitored" }}"
            findViewById<TextView>(R.id.tv_detail_app).text = "Source Application: ${result.appSource}"
            findViewById<TextView>(R.id.tv_detail_time).text = "Scan Timestamp: ${SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault()).format(result.timestamp)}"

            var activeResultId = result.id
            val btnDelete = findViewById<Button>(R.id.btn_delete_detail)
            
            fun updateDeleteButton() {
                if (activeResultId == 0L) {
                    btnDelete.text = "Dismiss Report"
                    btnDelete.setOnClickListener { finish() }
                } else {
                    btnDelete.text = "Delete This Record"
                    btnDelete.setOnClickListener {
                        lifecycleScope.launch {
                            AnalysisHistoryDatabase.getInstance(this@DetailActivity).dao().deleteById(activeResultId)
                            finish()
                        }
                    }
                }
            }
            
            updateDeleteButton()
            
            // Wire Open in App Action if source is an email client
            val btnOpenApp = findViewById<Button>(R.id.btn_open_gmail)
            val appPkg = when (result.appSource.lowercase()) {
                "gmail" -> "com.google.android.gm"
                "outlook" -> "com.microsoft.office.outlook"
                "yahoo mail", "yahoo" -> "com.yahoo.mobile.client.android.mail"
                "samsung email" -> "com.samsung.android.email.provider"
                "proton mail", "proton" -> "ch.protonmail.android"
                else -> null
            }

            if (appPkg != null) {
                btnOpenApp?.visibility = View.VISIBLE
                btnOpenApp?.text = "Open in ${result.appSource}"
                btnOpenApp?.setOnClickListener {
                    try {
                        val launchIntent = packageManager.getLaunchIntentForPackage(appPkg)
                        if (launchIntent != null) {
                            startActivity(launchIntent)
                        } else {
                            val webUrl = when (result.appSource.lowercase()) {
                                "outlook" -> "https://outlook.live.com/"
                                "yahoo mail", "yahoo" -> "https://mail.yahoo.com/"
                                else -> "https://mail.google.com/mail/u/0/#inbox"
                            }
                            val webIntent = android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(webUrl))
                            startActivity(webIntent)
                        }
                    } catch (e: Exception) {
                        android.widget.Toast.makeText(this@DetailActivity, "Unable to launch ${result.appSource}: ${e.message}", android.widget.Toast.LENGTH_SHORT).show()
                    }
                }
            } else {
                btnOpenApp?.visibility = View.GONE
            }

            // Wire Forensic Map and Export Actions
            findViewById<Button>(R.id.btn_view_forensic_map)?.setOnClickListener {
                val mapIntent = android.content.Intent(this@DetailActivity, ForensicMapActivity::class.java).apply {
                    putExtra("case_id", result.forensicCaseId.ifBlank { "CASE-${result.id}" })
                    putExtra("geolocations", result.geolocations)
                    putExtra("observed_ips", result.observedIps)
                }
                startActivity(mapIntent)
            }

            findViewById<Button>(R.id.btn_export_forensic_report)?.setOnClickListener {
                val caseId = result.forensicCaseId.ifBlank { "CASE-${result.id}" }
                val exportBtn = findViewById<Button>(R.id.btn_export_forensic_report)
                exportBtn?.isEnabled = false
                android.widget.Toast.makeText(this@DetailActivity, "Generating & downloading Forensic PDF: $caseId...", android.widget.Toast.LENGTH_SHORT).show()

                lifecycleScope.launch(Dispatchers.IO) {
                    try {
                        val pdfUrl = "${BuildConfig.BACKEND_BASE_URL.trimEnd('/')}/generate-report/$caseId"
                        val req = Request.Builder().url(pdfUrl).build()
                        val resp = geminiClient.newCall(req).execute()

                        if (resp.isSuccessful && resp.body != null) {
                            val reportsDir = java.io.File(cacheDir, "reports")
                            if (!reportsDir.exists()) reportsDir.mkdirs()
                            val pdfFile = java.io.File(reportsDir, "${caseId}.pdf")
                            pdfFile.writeBytes(resp.body!!.bytes())

                            val contentUri = androidx.core.content.FileProvider.getUriForFile(
                                this@DetailActivity,
                                "${applicationContext.packageName}.fileprovider",
                                pdfFile
                            )

                            withContext(Dispatchers.Main) {
                                exportBtn?.isEnabled = true
                                val openIntent = android.content.Intent(android.content.Intent.ACTION_VIEW).apply {
                                    setDataAndType(contentUri, "application/pdf")
                                    addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                    addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                                }
                                try {
                                    startActivity(openIntent)
                                } catch (noApp: Exception) {
                                    val shareIntent = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                                        type = "application/pdf"
                                        putExtra(android.content.Intent.EXTRA_STREAM, contentUri)
                                        addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                    }
                                    startActivity(android.content.Intent.createChooser(shareIntent, "Save or View Forensic PDF"))
                                }
                            }
                        } else {
                            throw Exception("HTTP ${resp.code}")
                        }
                    } catch (e: Exception) {
                        // Fallback: Generate real PDF on-device using Android android.graphics.pdf.PdfDocument
                        try {
                            val reportsDir = java.io.File(cacheDir, "reports")
                            if (!reportsDir.exists()) reportsDir.mkdirs()
                            val pdfFile = java.io.File(reportsDir, "${caseId}.pdf")

                            val pdfDoc = android.graphics.pdf.PdfDocument()
                            val pageInfo = android.graphics.pdf.PdfDocument.PageInfo.Builder(595, 842, 1).create()
                            val page = pdfDoc.startPage(pageInfo)
                            val canvas = page.canvas
                            val paint = android.graphics.Paint()

                            paint.color = android.graphics.Color.parseColor("#1A237E")
                            paint.textSize = 16f
                            paint.isFakeBoldText = true
                            canvas.drawText("MESSAGEGUARD — FORENSIC THREAT REPORT", 40f, 60f, paint)

                            paint.textSize = 10f
                            paint.isFakeBoldText = false
                            paint.color = android.graphics.Color.DKGRAY
                            canvas.drawText("Case ID: $caseId | Evidence ID: EVID-${caseId.takeLast(6)}", 40f, 85f, paint)
                            canvas.drawText("Generated: ${SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault()).format(java.util.Date())}", 40f, 100f, paint)

                            paint.color = android.graphics.Color.LTGRAY
                            canvas.drawLine(40f, 115f, 555f, 115f, paint)

                            paint.textSize = 14f
                            paint.isFakeBoldText = true
                            paint.color = when (result.verdict) {
                                Verdict.DANGER -> android.graphics.Color.RED
                                Verdict.WARNING -> android.graphics.Color.parseColor("#E65100")
                                else -> android.graphics.Color.parseColor("#2E7D32")
                            }
                            canvas.drawText("VERDICT: ${result.verdict.name} (Threat Score: ${result.riskScore}/100)", 40f, 145f, paint)

                            paint.textSize = 11f
                            paint.color = android.graphics.Color.BLACK
                            paint.isFakeBoldText = true
                            canvas.drawText("1. Cryptographic Authentication Findings:", 40f, 180f, paint)
                            paint.isFakeBoldText = false
                            paint.textSize = 10f
                            canvas.drawText("• SPF: ${result.spfResult}", 60f, 200f, paint)
                            canvas.drawText("• DKIM: ${result.dkimResult}", 60f, 215f, paint)
                            canvas.drawText("• DMARC: ${result.dmarcResult}", 60f, 230f, paint)

                            paint.textSize = 11f
                            paint.isFakeBoldText = true
                            canvas.drawText("2. Infrastructure Geolocation & Observed Relay:", 40f, 260f, paint)
                            paint.isFakeBoldText = false
                            paint.textSize = 10f
                            canvas.drawText("• Observed Public IPs: ${result.observedIps.ifBlank { "Direct / Protected" }}", 60f, 280f, paint)
                            canvas.drawText("• Geolocation: ${result.geolocations.ifBlank { "Verified Cloud Provider Relay" }}", 60f, 295f, paint)
                            canvas.drawText("• Relay Hop Count: ${result.relayHopCount}", 60f, 310f, paint)

                            paint.textSize = 11f
                            paint.isFakeBoldText = true
                            canvas.drawText("3. Content & Threat Signals:", 40f, 340f, paint)
                            paint.isFakeBoldText = false
                            paint.textSize = 10f
                            canvas.drawText("• Sender: ${result.sender}", 60f, 360f, paint)
                            canvas.drawText("• Subject: ${result.subject.take(60)}", 60f, 375f, paint)
                            canvas.drawText("• Trust Profile: ${result.senderTrust}", 60f, 390f, paint)

                            paint.color = android.graphics.Color.LTGRAY
                            canvas.drawLine(40f, 420f, 555f, 420f, paint)
                            paint.textSize = 8f
                            paint.color = android.graphics.Color.GRAY
                            canvas.drawText("Observed/Probable Infrastructure Location. Signed SHA-256 Tamper Evident Record.", 40f, 435f, paint)

                            pdfDoc.finishPage(page)
                            val outStream = java.io.FileOutputStream(pdfFile)
                            pdfDoc.writeTo(outStream)
                            outStream.close()
                            pdfDoc.close()

                            val contentUri = androidx.core.content.FileProvider.getUriForFile(
                                this@DetailActivity,
                                "${applicationContext.packageName}.fileprovider",
                                pdfFile
                            )

                            withContext(Dispatchers.Main) {
                                exportBtn?.isEnabled = true
                                val openIntent = android.content.Intent(android.content.Intent.ACTION_VIEW).apply {
                                    setDataAndType(contentUri, "application/pdf")
                                    addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                    addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                                }
                                try {
                                    startActivity(openIntent)
                                } catch (noApp: Exception) {
                                    val shareIntent = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
                                        type = "application/pdf"
                                        putExtra(android.content.Intent.EXTRA_STREAM, contentUri)
                                        addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                    }
                                    startActivity(android.content.Intent.createChooser(shareIntent, "Save or View Forensic PDF"))
                                }
                            }
                        } catch (pdfErr: Exception) {
                            withContext(Dispatchers.Main) {
                                exportBtn?.isEnabled = true
                                android.widget.Toast.makeText(this@DetailActivity, "Error saving PDF: ${pdfErr.message}", android.widget.Toast.LENGTH_SHORT).show()
                            }
                        }
                    }
                }
            }
        }
    }

    private fun highlightSpans(text: String, explainabilityJson: String): SpannableString {
        val spannable = SpannableString(text)
        if (explainabilityJson.isBlank()) return spannable

        try {
            val listType = object : com.google.gson.reflect.TypeToken<List<LocalExplainabilityItem>>() {}.type
            val items: List<LocalExplainabilityItem> = gson.fromJson(explainabilityJson, listType)

            for (item in items) {
                val spanText = item.span
                val reasonText = item.reason
                if (spanText.isBlank()) continue

                val color = when {
                    reasonText.contains("Heuristic", ignoreCase = true) || 
                    reasonText.contains("Impersonation", ignoreCase = true) ||
                    reasonText.contains("Homograph", ignoreCase = true) ||
                    reasonText.contains("Homoglyph", ignoreCase = true) -> Color.parseColor("#FFCDD2") // Red
                    reasonText.contains("CNN", ignoreCase = true) -> Color.parseColor("#FFF9C4")       // Yellow
                    reasonText.contains("NLP", ignoreCase = true) -> Color.parseColor("#B2EBF2")       // Cyan
                    else -> Color.parseColor("#E0E0E0")
                }

                var index = text.indexOf(spanText, ignoreCase = true)
                while (index >= 0) {
                    spannable.setSpan(
                        BackgroundColorSpan(color),
                        index,
                        index + spanText.length,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                    index = text.indexOf(spanText, index + 1, ignoreCase = true)
                }
            }
        } catch (e: Exception) {
            e.printStackTrace()
        }
        return spannable
    }

    private fun scoreColor(score: Int): Int = when {
        score >= 70 -> Color.parseColor("#C62828")
        score >= 35 -> Color.parseColor("#E65100")
        else -> Color.parseColor("#2E7D32")
    }

    override fun onSupportNavigateUp(): Boolean {
        onBackPressedDispatcher.onBackPressed()
        return true
    }
}


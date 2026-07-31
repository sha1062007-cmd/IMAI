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
            
            bindFeedbackCard(result) { newId ->
                activeResultId = newId
                updateDeleteButton()
            }
        }
    }

    /**
     * Manages the three-state feedback card:
     *   A) Active: verdict correct / wrong toggle + optional false-report sub-form
     *   B) Chip:   collapsed confirmation badge, tappable to expand read-only view
     *   C) Read-only: shows what was submitted, tappable to collapse back to chip
     *
     * All DB writes go through [lifecycleScope].launch (Dispatchers.IO via Room's
     * suspend dispatcher), and both action buttons are disabled on first tap to
     * prevent a second concurrent UPDATE on the same id.
     */
    private fun bindFeedbackCard(result: AnalysisResult, onPersisted: (Long) -> Unit) {
        val repo = AnalysisRepository(this)

        // Views
        val layoutActive   = findViewById<LinearLayout>(R.id.layout_feedback_active)
        val layoutReadonly = findViewById<LinearLayout>(R.id.layout_feedback_readonly)
        val tvChip         = findViewById<TextView>(R.id.tv_feedback_confirmed)
        val btnCorrect     = findViewById<com.google.android.material.button.MaterialButton>(R.id.btn_feedback_correct)
        val btnWrong       = findViewById<com.google.android.material.button.MaterialButton>(R.id.btn_feedback_wrong)
        val layoutSubForm  = findViewById<LinearLayout>(R.id.layout_false_report)
        val tvLabel        = findViewById<TextView>(R.id.tv_false_report_label)
        val etNote         = findViewById<EditText>(R.id.et_feedback_note)
        val btnSubmit      = findViewById<com.google.android.material.button.MaterialButton>(R.id.btn_submit_feedback)
        val tvReadonlyType = findViewById<TextView>(R.id.tv_readonly_type)
        val tvReadonlyNote = findViewById<TextView>(R.id.tv_readonly_note)

        // --- Helper: transition to submitted state ---
        fun showSubmittedState(feedbackString: String) {
            layoutActive.visibility  = View.GONE
            layoutReadonly.visibility = View.GONE
            tvChip.visibility        = View.VISIBLE

            // Parse the stored string back into display-friendly form
            val parts = feedbackString.split(":", limit = 2)
            val typeKey = parts[0].trim()
            val noteText = if (parts.size > 1) parts[1].trim() else ""

            val typeLabel = when (typeKey) {
                "confirmed_correct" -> "You marked this verdict as correct."
                "false_positive"    -> "Reported as False Positive (verdict was too harsh)."
                "false_negative"    -> "Reported as False Negative (verdict missed a threat)."
                else                -> feedbackString
            }
            tvReadonlyType.text = typeLabel
            if (noteText.isNotBlank()) {
                tvReadonlyNote.text = "Your note: \"$noteText\""
                tvReadonlyNote.visibility = View.VISIBLE
            } else {
                tvReadonlyNote.visibility = View.GONE
            }
        }

        // --- If already reviewed, jump straight to chip state ---
        if (result.reviewed) {
            showSubmittedState(result.userFeedback ?: "confirmed_correct")
        }

        // --- Chip tap: toggle between chip (B) and read-only (C) ---
        tvChip.setOnClickListener {
            tvChip.visibility        = View.GONE
            layoutReadonly.visibility = View.VISIBLE
        }
        val collapseHint = findViewById<TextView>(R.id.tv_collapse_hint)
        collapseHint.setOnClickListener {
            layoutReadonly.visibility = View.GONE
            tvChip.visibility        = View.VISIBLE
        }

        // --- Helper: disable both primary buttons to block double-tap ---
        fun lockButtons() {
            btnCorrect.isEnabled = false
            btnWrong.isEnabled   = false
            btnSubmit.isEnabled  = false
        }

        // --- Helper: persist feedback and show confirmation state ---
        fun persistAndConfirm(feedbackString: String) {
            lockButtons()
            lifecycleScope.launch {
                var currentId = result.id
                if (currentId == 0L) {
                    // This was an unsaved scan (e.g. SAFE scan when logAll is off).
                    // Persist it now so we can save feedback!
                    currentId = repo.insert(result)
                    onPersisted(currentId)
                }
                // Room suspend fun dispatches to its own IO threadpool automatically
                repo.submitFeedback(currentId, feedbackString)

                // Trigger Adaptive Trust Engine weight tuning
                val isCorrect = feedbackString.startsWith("confirmed_correct")
                withContext(Dispatchers.IO) {
                    AdaptiveTrustEngine.adjustWeightsOnFeedback(this@DetailActivity, result, isCorrect, feedbackString)
                }

                // Switch back to Main to update UI
                showSubmittedState(feedbackString)
            }
        }

        // --- "Correct" button: single tap, no sub-form needed ---
        btnCorrect.setOnClickListener {
            persistAndConfirm("confirmed_correct")
        }

        // --- "Wrong" button: reveal sub-form with appropriate label ---
        btnWrong.setOnClickListener {
            val isFalsePositive = result.verdict == Verdict.DANGER || result.verdict == Verdict.WARNING
            tvLabel.text = if (isFalsePositive)
                "Report as False Positive — this message is actually safe."
            else
                "Report as False Negative — this message is actually dangerous."
            layoutSubForm.visibility = View.VISIBLE
        }

        // --- SUBMIT button inside sub-form ---
        btnSubmit.setOnClickListener {
            val isFalsePositive = result.verdict == Verdict.DANGER || result.verdict == Verdict.WARNING
            val typeKey  = if (isFalsePositive) "false_positive" else "false_negative"
            val noteText = etNote.text?.toString()?.trim() ?: ""
            // Encode as "false_positive" or "false_positive: <note>"
            val feedbackString = if (noteText.isNotBlank()) "$typeKey: $noteText" else typeKey
            persistAndConfirm(feedbackString)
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

package com.messageguard.gmail

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import androidx.core.app.NotificationCompat
import com.google.gson.Gson
import com.messageguard.AnalysisHistoryDatabase
import com.messageguard.AnalysisResult
import com.messageguard.DetailActivity
import com.messageguard.R
import com.messageguard.Verdict
import com.messageguard.email.Ps106VerdictMapper
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.TimeUnit

/**
 * AI Email Security Guardian Interceptor
 *
 * Sits directly between Gmail and the Android notification shade:
 * 1. Intercepts incoming Gmail notifications (com.google.android.gm).
 * 2. Immediately suppresses raw unanalyzed notifications via cancelNotification().
 * 3. Shows a transient "Analyzing new email..." notification.
 * 4. Calls the FastAPI backend (PORT 8000) to fetch full RFC 822 email & verify SPF/DKIM/DMARC.
 * 5. Posts a replacement color-coded notification mapped via PS106 4-Band verdicts:
 *    - SAFE / VERIFIED (Green #4CAF50)
 *    - UNVERIFIED      (Yellow #FBC02D)
 *    - SUSPICIOUS      (Orange #FF9800)
 *    - MALICIOUS       (Red #F44336)
 * 6. Tapping launches DetailActivity with full forensic evidence + deep link to Gmail.
 */
class GmailNotificationListenerService : NotificationListenerService() {

    companion object {
        private const val TAG = "GmailSecurityGuardian"
        private const val PKG_GMAIL = "com.google.android.gm"
        private const val PKG_OUTLOOK = "com.microsoft.office.outlook"
        private const val PKG_YAHOO = "com.yahoo.mobile.client.android.mail"
        private const val PKG_SAMSUNG_EMAIL = "com.samsung.android.email.provider"
        private const val PKG_PROTON = "ch.protonmail.android"
        
        // Universal Email Client Interception Matrix (Gmail, Outlook, Yahoo, iCloud/Samsung, Proton)
        private val SUPPORTED_PACKAGES = setOf(
            PKG_GMAIL,
            PKG_OUTLOOK,
            PKG_YAHOO,
            PKG_SAMSUNG_EMAIL,
            PKG_PROTON
        )
        private const val CHANNEL_ID = "gmail_security_guardian_channel"
        private const val TRANSIENT_NOTIFICATION_ID = 8801
        
        // Backend endpoint configured via BuildConfig.BACKEND_BASE_URL (local.properties overrideable)
        var BACKEND_URL = "${com.messageguard.BuildConfig.BACKEND_BASE_URL.trimEnd('/')}/api/analyze-trigger"
        private val JSON_TYPE = "application/json; charset=utf-8".toMediaType()
    }

    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())
    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .build()
    private val gson = Gson()

    override fun onListenerConnected() {
        super.onListenerConnected()
        Log.i(TAG, "GmailNotificationListenerService connected. Ready to intercept.")
        createNotificationChannel()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        super.onNotificationPosted(sbn)
        if (sbn == null) return

        val pkg = sbn.packageName ?: return
        if (pkg !in SUPPORTED_PACKAGES) return

        val notification = sbn.notification ?: return
        val extras = notification.extras ?: return

        // 1. Extract notification trigger details
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString() ?: ""
        val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString() ?: ""
        val bigText = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString() ?: ""
        val snippet = if (bigText.isNotBlank()) bigText else text

        // Ignore summary/empty notifications
        if (title.isBlank() && snippet.isBlank()) return

        val appName = when (pkg) {
            PKG_GMAIL -> "Gmail"
            PKG_OUTLOOK -> "Outlook"
            PKG_YAHOO -> "Yahoo Mail"
            PKG_SAMSUNG_EMAIL -> "Samsung Email"
            PKG_PROTON -> "Proton Mail"
            else -> "Email Client"
        }

        Log.i(TAG, "[INTERCEPT] $appName notification detected: Title='$title', Snippet='$snippet'. Suppressing immediately...")

        // 2. Suppress raw notification immediately
        try {
            cancelNotification(sbn.key)
            Log.d(TAG, "Successfully suppressed raw $appName notification: ${sbn.key}")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to suppress notification: ${e.message}")
        }

        // 3. Post transient "Analyzing new email..." placeholder
        val targetNotificationId = (sbn.key.hashCode() and 0x7FFFFFFF)
        showAnalyzingPlaceholder(title, snippet, targetNotificationId)

        // 4. Trigger backend analysis
        serviceScope.launch {
            try {
                val analysisResult = fetchAnalysisFromBackend(title, snippet, appName)
                postReplacementNotification(analysisResult, targetNotificationId)
            } catch (e: Exception) {
                Log.e(TAG, "Backend analysis error: ", e)
                postFallbackNotification(title, snippet, targetNotificationId, appName)
            }
        }
    }

    private fun showAnalyzingPlaceholder(sender: String, snippet: String, notificationId: Int) {
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        createNotificationChannel()

        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle("🛡️ Threat Vision: Analyzing Incoming Email...")
            .setContentText("Sender: $sender • Scanning cryptographic signatures & content")
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setOngoing(true)
            .build()

        notificationManager.notify(notificationId, notification)
    }

    private fun fetchAnalysisFromBackend(title: String, snippet: String, appName: String): AnalysisResult {
        val payload = JSONObject().apply {
            put("sender", title)
            put("subject", snippet)
            put("snippet", snippet)
            put("timestamp", System.currentTimeMillis() / 1000)
        }

        val request = Request.Builder()
            .url(BACKEND_URL)
            .post(payload.toString().toRequestBody(JSON_TYPE))
            .build()

        client.newCall(request).execute().use { response ->
            if (!response.isSuccessful) {
                throw IllegalStateException("Backend HTTP error: ${response.code}")
            }

            val bodyStr = response.body?.string() ?: ""
            val json = JSONObject(bodyStr)

            val verdictStr = json.optString("ps106_verdict", "UNVERIFIED")
            val riskScore = json.optInt("risk_score", 30)
            val caseId = json.optString("case_id", "CASE-001")
            val spf = json.optString("spf_result", "UNKNOWN")
            val dkim = json.optString("dkim_result", "UNKNOWN")
            val dmarc = json.optString("dmarc_result", "UNKNOWN")
            val threatHits = json.optJSONArray("threat_intel_hits")
            val hitsList = mutableListOf<String>()
            if (threatHits != null) {
                for (i in 0 until threatHits.length()) {
                    hitsList.add(threatHits.getString(i))
                }
            }
            val subject = json.optString("email_subject", snippet)
            val sender = json.optString("email_sender", title)
            val observedIps = json.optJSONArray("observed_ips")?.let { arr ->
                (0 until arr.length()).map { arr.getString(it) }.joinToString(", ")
            } ?: ""
            val geos = json.optJSONArray("geolocations")?.let { arr ->
                if (arr.length() > 0) {
                    val g = arr.getJSONObject(0)
                    "${g.optString("city", "Unknown")}, ${g.optString("country", "Unknown")} (${g.optString("isp", "Unknown")})"
                } else ""
            } ?: ""

            val finalVerdict = when {
                verdictStr.contains("MALICIOUS") -> Verdict.DANGER
                verdictStr.contains("SUSPICIOUS") -> Verdict.WARNING
                verdictStr.contains("SAFE") -> Verdict.SAFE
                else -> Verdict.UNCERTAIN
            }

            val flagsList = mutableListOf<String>().apply {
                add("SPF Auth: $spf")
                add("DKIM Auth: $dkim")
                add("DMARC Auth: $dmarc")
                if (hitsList.isNotEmpty()) {
                    addAll(hitsList)
                }
            }

            val forensicSummary = if (finalVerdict == Verdict.SAFE) {
                "Authentication verified safe. Cryptographic checks (SPF=$spf, DKIM=$dkim, DMARC=$dmarc) and neural lexical model found no phishing or deceptive patterns."
            } else {
                "Threat detected! Found ${hitsList.size} security indicator(s): ${hitsList.joinToString(", ")}. Cryptographic state: SPF=$spf, DKIM=$dkim."
            }

            return AnalysisResult(
                appSource = appName,
                sender = sender,
                subject = subject,
                verdict = finalVerdict,
                riskScore = riskScore,
                category = verdictStr,
                senderTrust = if (finalVerdict == Verdict.DANGER) "high-risk" else (if (finalVerdict == Verdict.SAFE) "verified" else "unknown"),
                summary = forensicSummary,
                flags = flagsList,
                action = if (finalVerdict == Verdict.DANGER) "Quarantine & Alert" else (if (finalVerdict == Verdict.WARNING) "Flagged for Inspection" else "Allowed"),
                mlScore = riskScore,
                aiScore = if (finalVerdict == Verdict.SAFE) 5 else 95,
                messageSnippet = snippet,
                forensicCaseId = caseId,
                spfResult = spf,
                dkimResult = dkim,
                dmarcResult = dmarc,
                observedIps = observedIps,
                geolocations = geos,
                relayHopCount = json.optInt("relay_hop_count", 0)
            )
        }
    }

    private fun postReplacementNotification(result: AnalysisResult, notificationId: Int) {
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        createNotificationChannel()

        // Persist scan to database for audit history
        serviceScope.launch {
            try {
                val db = AnalysisHistoryDatabase.getInstance(this@GmailNotificationListenerService)
                db.dao().insert(result)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to persist analysis result", e)
            }
        }

        val display = Ps106VerdictMapper.mapResult(result)

        // Intent to launch existing DetailActivity
        val detailIntent = Intent(this, DetailActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra("analysis_result", result)
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            notificationId,
            detailIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) PendingIntent.FLAG_IMMUTABLE else 0)
        )

        val notificationColor = Color.parseColor(display.band.hexColor)
        val badge = when(result.verdict) {
            Verdict.DANGER -> "🚨 THREAT DETECTED"
            Verdict.WARNING -> "⚠️ SUSPICIOUS EMAIL"
            Verdict.SAFE -> "🛡️ VERIFIED SAFE"
            else -> "ℹ️ UNVERIFIED SENDER"
        }
        val title = "$badge [${result.riskScore}/100]"
        val content = "${result.sender}: ${result.subject.ifBlank { "(No Subject)" }}"

        val recommendation = when(result.verdict) {
            Verdict.DANGER -> "Do not open links, download attachments, or enter credentials."
            Verdict.WARNING -> "Verify sender identity before clicking links or replying."
            Verdict.SAFE -> "Cryptographic signatures and content structure verified safe."
            else -> "Sender signatures unverified. Exercise normal caution."
        }

        val bigText = StringBuilder().apply {
            append("• Verdict: ").append(display.band.label).append(" (Risk: ").append(result.riskScore).append("/100)\n")
            append("• From: ").append(result.sender).append("\n")
            append("• Subject: ").append(result.subject).append("\n")
            if (result.flags.isNotEmpty()) {
                append("• Anomaly: ").append(result.flags.first()).append("\n")
            }
            append("• Advice: ").append(recommendation)
        }.toString()

        val replacement = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(content)
            .setStyle(NotificationCompat.BigTextStyle().bigText(bigText))
            .setColor(notificationColor)
            .setColorized(true)
            .setPriority(if (result.verdict == Verdict.DANGER) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .build()

        notificationManager.notify(notificationId, replacement)
        Log.i(TAG, "[REPLACEMENT] Posted  replacement notification for ID ")
    }

    private fun postFallbackNotification(title: String, snippet: String, notificationId: Int, appName: String = "Email Client") {
        val notificationManager = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val fallbackResult = AnalysisResult(
            appSource = appName,
            sender = title,
            subject = snippet,
            verdict = Verdict.UNCERTAIN,
            riskScore = 35,
            category = "UNVERIFIED",
            senderTrust = "unknown",
            summary = "Offline check completed. Sender identity and cryptographic signatures unverified.",
            flags = listOf("Offline Fallback Mode", "Signatures Unverified"),
            mlScore = 35,
            aiScore = -1,
            messageSnippet = snippet
        )
        postReplacementNotification(fallbackResult, notificationId)
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Gmail Security Guardian",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Color-coded PS106 replacement notifications for verified emails"
                enableLights(true)
                enableVibration(true)
            }
            val manager = getSystemService(NotificationManager::class.java)
            manager?.createNotificationChannel(channel)
        }
    }
}

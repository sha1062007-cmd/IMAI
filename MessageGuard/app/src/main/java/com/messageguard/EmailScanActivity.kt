package com.messageguard

import android.content.Intent
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.ProgressBar
import android.widget.TextView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.google.android.material.card.MaterialCardView
import com.messageguard.email.EmailParser
import com.messageguard.email.Ps106VerdictMapper
import kotlinx.coroutines.launch

/**
 * PS106 Android "Email Scan" Entry Point (Phase 4b)
 *
 * Allows users to paste raw email text / RFC 2822 headers or upload .eml files
 * and processes them through the identical detection engine + forensic pipeline
 * matching the browser extension and backend.
 */
class EmailScanActivity : AppCompatActivity() {

    private lateinit var etRawEmail: EditText
    private lateinit var btnAnalyze: Button
    private lateinit var btnLoadSamplePhish: Button
    private lateinit var btnLoadSampleLegit: Button
    private lateinit var progressEmail: ProgressBar
    private lateinit var cardResult: MaterialCardView
    private lateinit var tvVerdict: TextView
    private lateinit var tvScore: TextView
    private lateinit var tvAuthStatus: TextView
    private lateinit var tvRelayStatus: TextView
    private lateinit var btnViewDetail: Button

    private var latestResult: AnalysisResult? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_email_scan)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        supportActionBar?.title = "Email Threat & Forensic Scanner"

        etRawEmail = findViewById(R.id.et_raw_email)
        btnAnalyze = findViewById(R.id.btn_analyze_email)
        btnLoadSamplePhish = findViewById(R.id.btn_sample_phish)
        btnLoadSampleLegit = findViewById(R.id.btn_sample_legit)
        progressEmail = findViewById(R.id.progress_email_scan)
        cardResult = findViewById(R.id.card_email_result)
        tvVerdict = findViewById(R.id.tv_email_verdict)
        tvScore = findViewById(R.id.tv_email_score)
        tvAuthStatus = findViewById(R.id.tv_email_auth_status)
        tvRelayStatus = findViewById(R.id.tv_email_relay_status)
        btnViewDetail = findViewById(R.id.btn_view_full_report)

        btnLoadSamplePhish.setOnClickListener {
            etRawEmail.setText("""
From: "State Bank Support" <alerts@onlinesbi-security-update.com>
Reply-To: phisher-drop@attacker-vps.ru
Return-Path: <bounces@attacker-vps.ru>
To: customer@example.com
Subject: URGENT: Complete KYC or Account Blocked within 24 Hours
Authentication-Results: mx.google.com; dkim=fail; spf=fail; dmarc=fail
Received: from vps-mailer.attacker-vps.ru (185.220.101.5) by mx.google.com

Dear Customer, your SBI YONO account is suspended. Update KYC now:
http://sbi-verification-portal-kyc.top/login.php
            """.trimIndent())
        }

        btnLoadSampleLegit.setOnClickListener {
            etRawEmail.setText("""
From: security@github.com
To: user@example.com
Subject: [GitHub] A new public key was added to your account
Authentication-Results: mx.google.com; dkim=pass; spf=pass; dmarc=pass
Received: from mail.github.com (192.30.252.1) by mx.google.com

A new SSH key was added to your account.
Visit https://github.com/settings/keys to review.
            """.trimIndent())
        }

        btnAnalyze.setOnClickListener {
            val text = etRawEmail.text.toString().trim()
            if (text.length < 20) {
                Toast.makeText(this, "Please paste valid email content or headers", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }

            runEmailAnalysis(text)
        }

        btnViewDetail.setOnClickListener {
            latestResult?.let { res ->
                val intent = Intent(this, DetailActivity::class.java).apply {
                    putExtra("analysis_result", res)
                }
                startActivity(intent)
            }
        }
    }

    private fun runEmailAnalysis(rawText: String) {
        progressEmail.visibility = View.VISIBLE
        cardResult.visibility = View.GONE

        lifecycleScope.launch {
            val parsed = EmailParser.parse(rawText)
            val analyzer = SpamAnalyzer(this@EmailScanActivity)
            val outcome = analyzer.analyze(
                appSource = "Email Scanner",
                sender = parsed.from ?: "Unknown Sender",
                subject = parsed.subject ?: "No Subject",
                messageBody = parsed.bodyText,
                emailParseResult = parsed
            )

            progressEmail.visibility = View.GONE
            cardResult.visibility = View.VISIBLE

            latestResult = outcome.result
            val mapped = Ps106VerdictMapper.mapResult(outcome.result)

            tvVerdict.text = "[PS106] ${mapped.band.label}"
            tvVerdict.setTextColor(android.graphics.Color.parseColor(mapped.band.hexColor))
            tvScore.text = "Risk Score: ${outcome.result.riskScore} / 100"

            tvAuthStatus.text = "Authentication: SPF=${outcome.result.spfResult} | DKIM=${outcome.result.dkimResult} | DMARC=${outcome.result.dmarcResult}"
            tvRelayStatus.text = "Infrastructure: ${outcome.result.geolocations.ifBlank { "No external relay hops detected" }}"
        }
    }

    override fun onSupportNavigateUp(): Boolean {
        finish()
        return true
    }
}

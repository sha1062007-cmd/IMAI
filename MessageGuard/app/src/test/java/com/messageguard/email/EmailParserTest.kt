package com.messageguard.email

import com.messageguard.AnalysisResult
import com.messageguard.Verdict
import org.junit.Assert.*
import org.junit.Test

class EmailParserTest {

    @Test
    fun testLegitimateEmailParsing() {
        val rawLegitEml = """
From: security@github.com
To: dev@example.com
Subject: [GitHub] A new public key was added to your account
Date: Wed, 10 Sep 2026 10:00:00 +0000
Message-ID: <123456789.github@github.com>
Authentication-Results: mx.google.com;
       dkim=pass header.i=@github.com header.s=s20150108;
       spf=pass (google.com: domain of security@github.com designates 192.30.252.0 as permitted sender) smtp.mailfrom=security@github.com;
       dmarc=pass (p=REJECT sp=REJECT dis=NONE) header.from=github.com
Received: from mail.github.com (192.30.252.1) by mx.google.com with ESMTPS; Wed, 10 Sep 2026 10:00:01 +0000

Hello Developer,
A new SSH public key was added to your account.
If this was you, you can safely ignore this email.
Otherwise, please visit https://github.com/settings/keys immediately.
""".trimIndent()

        val parsed = EmailParser.parse(rawLegitEml)
        assertTrue(parsed.headersAvailable)
        assertEquals(AuthResult.PASS, parsed.spfResult)
        assertEquals(AuthResult.PASS, parsed.dkimResult)
        assertEquals(AuthResult.PASS, parsed.dmarcResult)
        assertEquals(1, parsed.receivedChain.size)
        assertEquals("192.30.252.1", parsed.receivedChain[0].extractedIp)
        assertEquals(1, parsed.urls.size)
        assertEquals("https://github.com/settings/keys", parsed.urls[0])

        val authRisk = EmailParser.computeHeaderAuthRisk(parsed.spfResult, parsed.dkimResult, parsed.dmarcResult)
        assertEquals(0.0f, authRisk, 0.01f)

        val becMismatch = EmailParser.detectFromReplyToMismatch(parsed.from, parsed.replyTo, parsed.returnPath)
        assertFalse(becMismatch)

        // Validate 4-Band Display Mapping for legitimate result
        val mockSafeResult = AnalysisResult(
            riskScore = 12,
            verdict = Verdict.SAFE,
            flags = listOf("NLP Engine: 0%", "Combined Risk: 12%")
        )
        val display = Ps106VerdictMapper.mapResult(mockSafeResult)
        assertEquals(Ps106VerdictMapper.Ps106Band.SAFE_VERIFIED, display.band)
    }

    @Test
    fun testPhishingEmailParsingWithAuthFailures() {
        val rawPhishEml = """
From: "State Bank Support" <alerts@onlinesbi-security-update.com>
Reply-To: phisher-drop@attacker-vps.ru
Return-Path: <bounces@attacker-vps.ru>
To: victim@example.com
Subject: URGENT: Complete KYC or Account Blocked within 24 Hours
Date: Thu, 11 Sep 2026 14:20:00 +0000
Message-ID: <evil-id-999@attacker-vps.ru>
Authentication-Results: mx.google.com;
       dkim=fail (bad signature);
       spf=fail (google.com: domain of bounces@attacker-vps.ru does not designate 185.220.101.5 as permitted sender);
       dmarc=fail action=none header.from=onlinesbi-security-update.com
Received: from vps-mailer.attacker-vps.ru (185.220.101.5) by mx.google.com with ESMTP; Thu, 11 Sep 2026 14:20:02 +0000

Dear Customer,
Your SBI Yono banking account has been suspended due to pending KYC verification.
Please update your PAN immediately by visiting:
http://sbi-verification-portal-kyc.top/login.php
Failure to comply will lead to permanent blockage.
""".trimIndent()

        val parsed = EmailParser.parse(rawPhishEml)
        assertTrue(parsed.headersAvailable)
        assertEquals(AuthResult.FAIL, parsed.spfResult)
        assertEquals(AuthResult.FAIL, parsed.dkimResult)
        assertEquals(AuthResult.FAIL, parsed.dmarcResult)
        assertEquals(1, parsed.receivedChain.size)
        assertEquals("185.220.101.5", parsed.receivedChain[0].extractedIp)
        assertEquals(1, parsed.urls.size)
        assertEquals("http://sbi-verification-portal-kyc.top/login.php", parsed.urls[0])

        val authRisk = EmailParser.computeHeaderAuthRisk(parsed.spfResult, parsed.dkimResult, parsed.dmarcResult)
        assertTrue(authRisk >= 0.8f)

        val becMismatch = EmailParser.detectFromReplyToMismatch(parsed.from, parsed.replyTo, parsed.returnPath)
        assertTrue(becMismatch)

        // Validate 4-Band Display Mapping for malicious result
        val mockDangerResult = AnalysisResult(
            riskScore = 88,
            verdict = Verdict.DANGER,
            flags = listOf("SPF/DKIM/DMARC failure", "BEC Domain Spoofing")
        )
        val display = Ps106VerdictMapper.mapResult(mockDangerResult)
        assertEquals(Ps106VerdictMapper.Ps106Band.MALICIOUS, display.band)
    }

    @Test
    fun testHonestFallbackWhenHeadersNotAvailable() {
        val renderedSnippet = "Dear customer, your order has arrived. Thank you for shopping with us."
        val parsed = EmailParser.parse(renderedSnippet)

        assertFalse(parsed.headersAvailable)
        assertEquals(AuthResult.UNKNOWN, parsed.spfResult)
        assertEquals(AuthResult.UNKNOWN, parsed.dkimResult)
        assertEquals(AuthResult.UNKNOWN, parsed.dmarcResult)
        assertTrue(parsed.receivedChain.isEmpty())
        assertTrue(parsed.parseWarnings.any { it.contains("lacks RFC 2822 headers") })

        val authRisk = EmailParser.computeHeaderAuthRisk(parsed.spfResult, parsed.dkimResult, parsed.dmarcResult)
        assertEquals(0.0f, authRisk, 0.0f)

        // Validate unverified mapping for unknown sender without threat signals
        val mockUncertainResult = AnalysisResult(
            riskScore = 32,
            verdict = Verdict.SAFE,
            flags = emptyList()
        )
        val display = Ps106VerdictMapper.mapResult(mockUncertainResult)
        assertEquals(Ps106VerdictMapper.Ps106Band.UNVERIFIED, display.band)
    }
}

package com.messageguard

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ThreatSignalPolicyTest {

    @Test
    fun `legitimate OTP safety advice is not a scam signal`() {
        val signals = ThreatSignalPolicy.analyze(
            "Your Google verification code is 482910. Do not share this code with anyone."
        )

        assertEquals(0, signals.count)
        assertFalse(signals.isCorroborated)
    }

    @Test
    fun `blocked maintenance notice is one signal not a threat verdict`() {
        val signals = ThreatSignalPolicy.analyze(
            "Your debit card is blocked for scheduled maintenance until 3 PM."
        )

        assertEquals(1, signals.count)
        assertFalse(signals.isCorroborated)
    }

    @Test
    fun `urgent request to share OTP is corroborated`() {
        val signals = ThreatSignalPolicy.analyze(
            "Urgent: share your OTP immediately to restore access."
        )

        assertTrue(signals.hasUrgency)
        assertTrue(signals.hasCredentialRequest)
        assertTrue(signals.isCorroborated)
    }
}

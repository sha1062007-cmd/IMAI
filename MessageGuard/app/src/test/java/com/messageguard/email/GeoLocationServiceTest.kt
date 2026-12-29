package com.messageguard.email

import org.junit.Assert.*
import org.junit.Test

class GeoLocationServiceTest {

    @Test
    fun testAttributionLabelConsistency() {
        // PS106 Critical Rule: Never claim IP is attacker's physical location
        assertEquals(
            "Observed/Probable Infrastructure Location",
            GeoLocationService.ATTRIBUTION_LABEL
        )
    }

    @Test
    fun testPrivateIpHandling() {
        val privateGeo = GeoLocationService.GeoResult(
            ip = "192.168.1.1",
            status = "private",
            attributionLabel = "Local / Private Network Hop",
            confidencePct = 100
        )
        val risk = GeoLocationService.computeIpInfraRisk(privateGeo)
        assertEquals(0.0f, risk, 0.01f)
    }

    @Test
    fun testHostingAndVpnRiskComputation() {
        val bulletproofGeo = GeoLocationService.GeoResult(
            ip = "185.220.101.5",
            status = "success",
            country = "Netherlands",
            city = "Amsterdam",
            isp = "Tor Exit Node M247 Europe",
            org = "M247 Ltd Hosting",
            isHostingOrVpn = true,
            confidencePct = 90
        )
        val risk = GeoLocationService.computeIpInfraRisk(bulletproofGeo)
        assertTrue("High risk expected for bulletproof/Tor/M247 relay host", risk >= 0.70f)
    }
}

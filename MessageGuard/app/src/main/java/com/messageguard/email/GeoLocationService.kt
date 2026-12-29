package com.messageguard.email

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

/**
 * IP Geolocation & Infrastructure Attribution Service.
 *
 * CRITICAL PS106 RULE:
 * Never claim an IP address is the attacker's physical location.
 * Always label it explicitly as:
 * "Observed/Probable Infrastructure Location"
 *
 * When offline or when rate limited, provides honest fallback:
 * {"status": "unable_to_verify", "reason": "lookup_failed"}
 */
object GeoLocationService {

    private const val TAG = "GeoLocationService"
    const val ATTRIBUTION_LABEL = "Observed/Probable Infrastructure Location"

    data class GeoResult(
        val ip: String,
        val status: String,
        val country: String? = null,
        val countryCode: String? = null,
        val regionName: String? = null,
        val city: String? = null,
        val lat: Double? = null,
        val lon: Double? = null,
        val isp: String? = null,
        val org: String? = null,
        val asNumber: String? = null,
        val isHostingOrVpn: Boolean = false,
        val attributionLabel: String = ATTRIBUTION_LABEL,
        val confidencePct: Int = 85,
        val failureReason: String? = null
    ) {
        val isSuccess: Boolean get() = status == "success"
    }

    /**
     * Look up geolocation and ASN details for an observed IP address.
     * Uses public ip-api.com with conservative timeout and fallback.
     */
    suspend fun lookupIp(ip: String): GeoResult = withContext(Dispatchers.IO) {
        if (isPrivateOrLocalIp(ip)) {
            return@withContext GeoResult(
                ip = ip,
                status = "private",
                attributionLabel = "Local / Private Network Hop",
                confidencePct = 100,
                failureReason = "Private RFC1918 / loopback address"
            )
        }

        try {
            val endpoint = "http://ip-api.com/json/$ip?fields=status,message,country,countryCode,regionName,city,lat,lon,isp,org,as,hosting"
            val conn = (URL(endpoint).openConnection() as HttpURLConnection).apply {
                connectTimeout = 3000
                readTimeout = 3000
                requestMethod = "GET"
            }

            if (conn.responseCode == 200) {
                val reader = BufferedReader(InputStreamReader(conn.inputStream))
                val jsonStr = reader.readText()
                reader.close()

                val obj = JSONObject(jsonStr)
                if (obj.optString("status") == "success") {
                    val isp = obj.optString("isp")
                    val org = obj.optString("org")
                    val isHosting = obj.optBoolean("hosting", false) ||
                            isp.contains("host", ignoreCase = true) ||
                            isp.contains("cloud", ignoreCase = true) ||
                            isp.contains("digitalocean", ignoreCase = true) ||
                            isp.contains("ovh", ignoreCase = true) ||
                            isp.contains("hetzner", ignoreCase = true)

                    return@withContext GeoResult(
                        ip = ip,
                        status = "success",
                        country = obj.optString("country"),
                        countryCode = obj.optString("countryCode"),
                        regionName = obj.optString("regionName"),
                        city = obj.optString("city"),
                        lat = obj.optDouble("lat"),
                        lon = obj.optDouble("lon"),
                        isp = isp,
                        org = org,
                        asNumber = obj.optString("as"),
                        isHostingOrVpn = isHosting,
                        attributionLabel = ATTRIBUTION_LABEL,
                        confidencePct = if (isHosting) 90 else 80
                    )
                } else {
                    return@withContext GeoResult(
                        ip = ip,
                        status = "unable_to_verify",
                        failureReason = obj.optString("message", "Provider returned fail")
                    )
                }
            } else {
                return@withContext GeoResult(
                    ip = ip,
                    status = "unable_to_verify",
                    failureReason = "HTTP ${conn.responseCode} - lookup unavailable"
                )
            }
        } catch (e: Exception) {
            Log.w(TAG, "Geo lookup failed for $ip: ${e.message}")
            return@withContext GeoResult(
                ip = ip,
                status = "unable_to_verify",
                failureReason = e.message ?: "Network timeout or offline"
            )
        }
    }

    /**
     * Compute risk contribution for an observed IP (0.0 to 1.0).
     * High risk if originating relay is in a bulletproof hoster / datacenter or high-risk ASN.
     */
    fun computeIpInfraRisk(geo: GeoResult?): Float {
        if (geo == null || !geo.isSuccess) return 0.0f
        var risk = 0.0f
        if (geo.isHostingOrVpn) {
            risk += 0.35f
        }
        val orgUpper = (geo.org ?: "") + " " + (geo.isp ?: "")
        val highRiskKeywords = listOf("tor", "exit", "proxy", "vpn", "bulletproof", "m247", "hostkey", "selectel")
        if (highRiskKeywords.any { orgUpper.contains(it, ignoreCase = true) }) {
            risk += 0.40f
        }
        return risk.coerceIn(0.0f, 1.0f)
    }

    private fun isPrivateOrLocalIp(ip: String): Boolean {
        if (ip == "127.0.0.1" || ip == "localhost" || ip.startsWith("::1")) return true
        if (ip.startsWith("10.")) return true
        if (ip.startsWith("192.168.")) return true
        if (ip.startsWith("172.")) {
            val second = ip.split(".").getOrNull(1)?.toIntOrNull()
            if (second != null && second in 16..31) return true
        }
        return false
    }
}

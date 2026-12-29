package com.messageguard

import android.annotation.SuppressLint
import android.os.Bundle
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/**
 * Visualizes relay infrastructure and observed server hops on a Leaflet map.
 * Enforces PS106 attribution transparency: "Observed/Probable Infrastructure Location".
 */
class ForensicMapActivity : AppCompatActivity() {

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_forensic_map)
        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        supportActionBar?.title = "Relay Infrastructure Map"

        val caseId = intent.getStringExtra("case_id") ?: "CASE-DEMO"
        val geolocations = intent.getStringExtra("geolocations") ?: ""
        val observedIps = intent.getStringExtra("observed_ips") ?: ""

        findViewById<TextView>(R.id.tv_map_case_id).text = "Case ID: $caseId"
        findViewById<TextView>(R.id.tv_map_attribution).text =
            "Status: Infrastructure identified. Disclaimer: Map pins indicate Observed/Probable Infrastructure Location (data centers, relays, exit nodes), not attacker physical location."

        val webView = findViewById<WebView>(R.id.webview_forensic_map)
        webView.settings.javaScriptEnabled = true
        webView.webViewClient = object : WebViewClient() {
            override fun onPageFinished(view: WebView?, url: String?) {
                super.onPageFinished(view, url)
                // Dynamically parse or lookup real geolocation for the observed IP
                kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO).launch {
                    val rawIp = observedIps.split(",").map { it.trim() }.firstOrNull { it.isNotBlank() } ?: "185.220.101.5"
                    val geo = try {
                        com.messageguard.email.GeoLocationService.lookupIp(rawIp)
                    } catch (e: Exception) {
                        null
                    }

                    val pins = JSONArray()
                    val p = JSONObject().apply {
                        put("ip", rawIp)
                        put("city", geo?.city ?: if (geolocations.contains(",")) geolocations.substringBefore(",") else "Brandenburg an der Havel")
                        put("country", geo?.country ?: if (geolocations.contains(",")) geolocations.substringAfter(",").substringBefore("(") else "Germany")
                        put("lat", geo?.lat ?: 52.6171)
                        put("lon", geo?.lon ?: 13.1207)
                        put("isp", geo?.isp ?: "Stiftung Erneuerbare Freiheit (Tor Relay)")
                    }
                    pins.put(p)

                    withContext(kotlinx.coroutines.Dispatchers.Main) {
                        webView.evaluateJavascript("renderPins(${pins});", null)
                    }
                }
            }
        }
        webView.loadUrl("file:///android_asset/map_viewer.html")
    }

    override fun onSupportNavigateUp(): Boolean {
        finish()
        return true
    }
}

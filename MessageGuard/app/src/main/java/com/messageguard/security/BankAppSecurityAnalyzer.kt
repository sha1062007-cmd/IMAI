package com.messageguard.security

import android.accessibilityservice.AccessibilityServiceInfo
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import android.util.Log
import android.view.accessibility.AccessibilityManager
import java.security.MessageDigest

/**
 * Security analyzer module focused on high-risk banking fraud vectors in Android apps.
 * Sub-step 2a: Rule-based Permission Combo Scorer.
 * Sub-step 2b: Sideloaded Bank App Detector & Scaffolding for Certificate SHA-256 Verification.
 */
class BankAppSecurityAnalyzer(private val context: Context) {

    companion object {
        private const val TAG = "BankAppSecurityAnalyzer"

        const val PERM_RECEIVE_SMS = "android.permission.RECEIVE_SMS"
        const val PERM_READ_SMS = "android.permission.READ_SMS"
        const val PERM_SYSTEM_ALERT_WINDOW = "android.permission.SYSTEM_ALERT_WINDOW"
        const val PERM_BIND_ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"

        private val PLAY_STORE_PACKAGES = setOf(
            "com.android.vending",
            "com.google.android.feedback"
        )

        // Known legitimate applications that use overlay / SMS / accessibility for non-malicious features
        private val KNOWN_LEGIT_ALLOWLIST = setOf(
            "com.whatsapp",
            "com.whatsapp.w4b",
            "com.truecaller",
            "com.bitwarden.mainservice",
            "com.dashlane",
            "com.1password.1password",
            "com.lastpass.lpandroid",
            "com.google.android.marvin.talkback",
            "com.google.android.accessibility.soundamplifier"
        )

        // Keywords identifying Indian banking & financial payment application identities
        // Internal so AccessibilityEngineService can reuse this list directly (no duplicate)
        internal val KNOWN_BANK_KEYWORDS = setOf(
            "yono", "sbi", "hdfc", "icici", "imobile", "axis bank", "axis mobile",
            "paytm", "phonepe", "gpay", "google pay", "bhim", "kotak", "indusind",
            "bob world", "pnb one", "canara", "union bank", "bank of baroda", "cred"
        )

        /**
         * Scaffolding Map for verified official signing certificate SHA-256 hashes.
         * TODO: User will supply verified Play-Store extracted certificate hashes.
         * CRITICAL RULE: A missing key in this map returns CERT_UNVERIFIED and MUST NOT
         * default to "flag as fake", preventing false-positive flags on legitimate bank apps.
         */
        private val VERIFIED_BANK_CERT_MAP = mapOf<String, String>(
            // Example format:
            // "com.sbi.lotusintouch" to "SHA256_HASH_HERE",
            // "com.hdfcbank.payzapp" to "SHA256_HASH_HERE"
        )
    }

    enum class RiskLevel {
        SAFE,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    enum class CertStatus {
        UNVERIFIED_MISSING_HASH, // Missing from map -> NOT flagged
        MATCH_VERIFIED,          // Hash matches official bank key -> Safe
        MISMATCH_SUSPICIOUS      // Hash present in map but differs -> CRITICAL
    }

    data class InstalledAppRisk(
        val packageName: String,
        val appName: String,
        val isClaimsBankIdentity: Boolean,
        val isSideloaded: Boolean,
        val installerPackageName: String?,
        val requestedPermissions: List<String>,
        val dangerousPermissionsFound: List<String>,
        val isAccessibilityActive: Boolean,
        val isAllowlisted: Boolean,
        val certSha256: String?,
        val certStatus: CertStatus,
        val comboCount: Int,
        val riskScore: Int,
        val riskLevel: RiskLevel,
        val shouldAlertUser: Boolean,
        val riskFactors: List<String>
    )

    /**
     * Scans installed applications for:
     * 1. Sideloaded apps claiming banking/UPI identities.
     * 2. Certificate SHA-256 mismatches against verified bank keys.
     * 3. Dangerous permission combinations (RECEIVE_SMS + READ_SMS + SYSTEM_ALERT_WINDOW + ACCESSIBILITY_SERVICE).
     */
    fun analyzeInstalledPermissionCombos(): List<InstalledAppRisk> {
        val pm = context.packageManager
        val results = mutableListOf<InstalledAppRisk>()

        val enabledAccessibilityPackages = getActiveAccessibilityPackages()

        val packages: List<PackageInfo> = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS.toLong()))
            } else {
                @Suppress("DEPRECATION")
                pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error querying installed packages from PackageManager", e)
            return emptyList()
        }

        for (pkg in packages) {
            val appInfo = pkg.applicationInfo ?: continue

            // Skip system apps without updates and skip self
            val isSystemApp = (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            val isUpdatedSystemApp = (appInfo.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
            if ((isSystemApp && !isUpdatedSystemApp) || pkg.packageName == context.packageName) {
                continue
            }

            val appName = try {
                pm.getApplicationLabel(appInfo).toString()
            } catch (e: Exception) {
                pkg.packageName
            }
            val lowerAppName = appName.lowercase()
            val lowerPkgName = pkg.packageName.lowercase()

            val isClaimsBankIdentity = KNOWN_BANK_KEYWORDS.any { lowerAppName.contains(it) || lowerPkgName.contains(it) }
            val requestedPerms = pkg.requestedPermissions?.toList() ?: emptyList()

            val isAccessibilityActive = enabledAccessibilityPackages.contains(pkg.packageName)
            val isAllowlisted = KNOWN_LEGIT_ALLOWLIST.contains(pkg.packageName)

            val installer = getInstallerPackage(pkg.packageName)
            val isSideloaded = installer == null || !PLAY_STORE_PACKAGES.contains(installer)

            // Sub-step 2b: Certificate SHA-256 Extraction & Scaffolding Matcher
            val certSha256 = getAppCertificateSha256(pkg.packageName)
            val certStatus = checkCertificateStatus(pkg.packageName, certSha256)

            val dangerousFound = mutableListOf<String>()
            if (requestedPerms.contains(PERM_RECEIVE_SMS)) dangerousFound.add("RECEIVE_SMS")
            if (requestedPerms.contains(PERM_READ_SMS)) dangerousFound.add("READ_SMS")
            if (requestedPerms.contains(PERM_SYSTEM_ALERT_WINDOW)) dangerousFound.add("SYSTEM_ALERT_WINDOW")
            
            if (isAccessibilityActive) {
                dangerousFound.add("ACCESSIBILITY_SERVICE_ENABLED")
            } else if (requestedPerms.contains(PERM_BIND_ACCESSIBILITY)) {
                dangerousFound.add("ACCESSIBILITY_SERVICE_DECLARED")
            }

            val comboCount = dangerousFound.size
            if (comboCount == 0 && !isSideloaded && !isClaimsBankIdentity) continue

            val riskFactors = mutableListOf<String>()
            var baseScore = when {
                comboCount >= 4 -> 85
                comboCount == 3 -> 65
                comboCount == 2 -> 45
                comboCount == 1 -> 20
                else -> 0
            }

            // Sub-step 2b Rule #1: Sideloaded Bank App Identity Check
            if (isClaimsBankIdentity && isSideloaded) {
                baseScore = 95
                riskFactors.add("CRITICAL: App claims banking/UPI identity ('${appName}') but was sideloaded outside Play Store (Source: ${installer ?: "APK Sideload"})")
            } else if (isClaimsBankIdentity) {
                riskFactors.add("Identified as banking/UPI financial service app")
            }

            // Sub-step 2b Rule #2: Certificate Mismatch Check (ONLY if hash present in VERIFIED_BANK_CERT_MAP)
            if (certStatus == CertStatus.MISMATCH_SUSPICIOUS) {
                baseScore = 100
                riskFactors.add("CRITICAL: Certificate SHA-256 signature mismatch against official bank signing key!")
            }

            if (isAccessibilityActive) {
                baseScore += 15
                riskFactors.add("Accessibility Service is ACTIVELY ENABLED by user in Settings")
            } else if (requestedPerms.contains(PERM_BIND_ACCESSIBILITY)) {
                riskFactors.add("Declares Accessibility Service in manifest (not currently enabled)")
            }

            if (comboCount >= 3) {
                riskFactors.add("Requests dangerous OTP + Overlay + Accessibility permission combo ($comboCount/4)")
            } else if (comboCount > 0) {
                riskFactors.add("Holds partial SMS/Overlay trojan permissions ($comboCount/4)")
            }

            if (isSideloaded && !isClaimsBankIdentity) {
                baseScore += 15
                riskFactors.add("App installed outside Google Play Store (Source: ${installer ?: "Unknown/APK Sideload"})")
            }

            if (isAllowlisted && !isSideloaded) {
                baseScore -= 30
                riskFactors.add("Verified legitimate utility allowlist entry (${appName})")
            }

            val finalScore = baseScore.coerceIn(0, 100)
            val riskLevel = when {
                finalScore >= 80 -> RiskLevel.CRITICAL
                finalScore >= 60 -> RiskLevel.HIGH
                finalScore >= 40 -> RiskLevel.MEDIUM
                else -> RiskLevel.SAFE
            }

            val shouldAlert = (riskLevel == RiskLevel.HIGH || riskLevel == RiskLevel.CRITICAL) && !isAllowlisted

            if (riskLevel != RiskLevel.SAFE || isClaimsBankIdentity) {
                results.add(
                    InstalledAppRisk(
                        packageName = pkg.packageName,
                        appName = appName,
                        isClaimsBankIdentity = isClaimsBankIdentity,
                        isSideloaded = isSideloaded,
                        installerPackageName = installer,
                        requestedPermissions = requestedPerms,
                        dangerousPermissionsFound = dangerousFound,
                        isAccessibilityActive = isAccessibilityActive,
                        isAllowlisted = isAllowlisted,
                        certSha256 = certSha256,
                        certStatus = certStatus,
                        comboCount = comboCount,
                        riskScore = finalScore,
                        riskLevel = riskLevel,
                        shouldAlertUser = shouldAlert,
                        riskFactors = riskFactors
                    )
                )
            }
        }

        return results.sortedByDescending { it.riskScore }
    }

    /**
     * Checks certificate SHA-256 against scaffolding map.
     * Returns UNVERIFIED_MISSING_HASH if hash is absent, avoiding false positives.
     */
    private fun checkCertificateStatus(packageName: String, appCertSha256: String?): CertStatus {
        val expectedHash = VERIFIED_BANK_CERT_MAP[packageName] ?: return CertStatus.UNVERIFIED_MISSING_HASH
        if (appCertSha256 == null) return CertStatus.UNVERIFIED_MISSING_HASH
        return if (expectedHash.equals(appCertSha256, ignoreCase = true)) {
            CertStatus.MATCH_VERIFIED
        } else {
            CertStatus.MISMATCH_SUSPICIOUS
        }
    }

    /**
     * Helper to compute SHA-256 signature fingerprint of installed app package.
     */
    private fun getAppCertificateSha256(packageName: String): String? {
        return try {
            val pm = context.packageManager
            val signatures: Array<Signature>? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val pkgInfo = pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                val signingInfo = pkgInfo.signingInfo ?: return null
                if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory
                }
            } else {
                @Suppress("DEPRECATION")
                val pkgInfo = pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
                @Suppress("DEPRECATION")
                pkgInfo.signatures
            }

            val firstSig = signatures?.firstOrNull() ?: return null
            val md = MessageDigest.getInstance("SHA-256")
            val digest = md.digest(firstSig.toByteArray())
            digest.joinToString(":") { "%02X".format(it) }
        } catch (e: Exception) {
            Log.w(TAG, "Failed to compute certificate SHA-256 for $packageName", e)
            null
        }
    }

    private fun getActiveAccessibilityPackages(): Set<String> {
        return try {
            val am = context.getSystemService(Context.ACCESSIBILITY_SERVICE) as? AccessibilityManager
            val enabledServices = am?.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK) ?: emptyList()
            enabledServices.mapNotNull { it.resolveInfo?.serviceInfo?.packageName }.toSet()
        } catch (e: Exception) {
            Log.w(TAG, "Failed to retrieve enabled accessibility service list", e)
            emptySet()
        }
    }

    private fun getInstallerPackage(packageName: String): String? {
        val pm = context.packageManager
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                try {
                    val installInfo = pm.getInstallSourceInfo(packageName)
                    installInfo.installingPackageName ?: installInfo.initiatingPackageName
                } catch (e: Exception) {
                    @Suppress("DEPRECATION")
                    pm.getInstallerPackageName(packageName)
                }
            } else {
                @Suppress("DEPRECATION")
                pm.getInstallerPackageName(packageName)
            }
        } catch (e: Exception) {
            Log.d(TAG, "getInstallerPackage failed for $packageName: ${e.message}")
            null
        }
    }
}

package com.messageguard.threatvision.data.model

enum class ThreatCategory {
    SAFE,
    PHISHING,
    SCAM,
    OTP_FRAUD,
    FAKE_JOB,
    SUSPICIOUS
}

enum class ThreatVerdict {
    SAFE,
    WARNING,
    DANGER
}

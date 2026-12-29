import re
import urllib.parse
from typing import Dict, Any, List, Tuple

# High-threat psychological urgency & threat patterns
CRITICAL_PHISHING_PATTERNS = [
    r"\b(urgent|immediately|action required|account alert|security notice)\b",
    r"\b(suspended|suspension|blocked|deactivated|restricted|frozen|disabled)\b",
    r"\b(verify your (account|identity|pan|kyc)|update your (kyc|pan|details))\b",
    r"\b(unauthorized login|compromised|fraudulent activity|unusual activity)\b",
    r"\b(password reset|temporary password|reset your password)\b",
    r"\b(lottery|winner|prize|inherited|millions of dollars|crypto transfer)\b"
]

# High-value targets for brand spoofing / impersonation
FINANCIAL_AND_SERVICE_BRANDS = [
    "sbi", "yono", "hdfc", "icici", "axis", "kotak", "paypal", "paytm", "gpay", "phonepe",
    "income tax", "gst", "incometax", "aadhaar", "npci", "rbi",
    "apple", "netflix", "amazon", "microsoft", "google security", "instagram support"
]

# Suspicious / free / bulletproof TLDs used in phishing
SUSPICIOUS_TLDS = [
    ".xyz", ".top", ".club", ".icu", ".work", ".site", ".ru", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".buzz", ".loan", ".racing", ".live", ".space", ".online", ".website", ".info"
]

# Shortener services that mask malicious payloads
URL_SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "buff.ly", "ow.ly", "cutt.ly", "goo.gl"
]

# Highly trusted institution domains
LEGIT_DOMAINS = [
    "google.com", "gmail.com", "microsoft.com", "outlook.com", "apple.com", "github.com",
    "amazon.com", "kongu.edu", ".ac.in", ".edu", ".gov.in", ".gov"
]

def extract_domain(text: str) -> str:
    """Extracts clean domain name from email or url."""
    if "@" in text:
        return text.split("@")[-1].strip(" >)\"']").lower()
    if "://" in text:
        parsed = urllib.parse.urlparse(text)
        return parsed.netloc.lower()
    return text.strip().lower()

def analyze_generic_content(sender: str, subject: str, snippet: str, urls: List[str]) -> Tuple[int, List[str], str]:
    """
    High-Accuracy Multi-Factor Phishing & Threat Analysis:
    Combines lexical urgency, domain mismatch, lookalike TLDs, and URL structure.
    Returns (risk_score: 0-100, threat_hits: List[str], summary: str)
    """
    risk = 0
    threat_hits = []
    
    sender_lower = sender.lower()
    subject_lower = subject.lower()
    snippet_lower = (snippet or "").lower()
    full_text = f"{sender_lower} {subject_lower} {snippet_lower}"

    # Extract all URLs from body/snippet if urls list was empty
    if not urls:
        urls = re.findall(r'https?://[^\s<>"\)\]\}]+', snippet)

    sender_domain = extract_domain(sender)

    # 1. PSYCHOLOGICAL COERCION / URGENCY MATCH (Weight: up to 40%)
    matched_urgency = []
    for pattern in CRITICAL_PHISHING_PATTERNS:
        m = re.search(pattern, full_text)
        if m:
            matched_urgency.append(m.group(0))
            
    if matched_urgency:
        risk += min(45, len(matched_urgency) * 20)
        threat_hits.append(f"Urgent Threat Tone Detected: '{matched_urgency[0].title()}'")

    # 2. BRAND SPOOFING / FINANCIAL IMPERSONATION (Weight: up to 50%)
    claimed_brands = [b for b in FINANCIAL_AND_SERVICE_BRANDS if b in full_text]
    if claimed_brands:
        for brand in claimed_brands:
            # If email claims brand in display/subject, check if actual sender domain belongs to it
            is_authentic_domain = (
                f"{brand}.com" in sender_domain or 
                f"{brand}.co.in" in sender_domain or 
                f"{brand}.org" in sender_domain
            )
            if not is_authentic_domain:
                risk += 45
                threat_hits.append(f"Deceptive Brand Impersonation: Claims {brand.upper()} from '{sender_domain}'")
                break

    # 3. URL STRUCTURE & DESTINATION INTEL (Weight: up to 55%)
    for u in urls:
        u_lower = u.lower()
        domain = extract_domain(u)

        # Raw IP address as hostname (e.g. http://192.168.1.5/login)
        if re.search(r'https?://[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}', u_lower):
            risk += 50
            threat_hits.append(f"Direct IP Navigation Link: {domain}")
            break

        # Lookalike / Suspicious TLD
        if any(u_lower.endswith(tld) or f"{tld}/" in u_lower for tld in SUSPICIOUS_TLDS):
            risk += 40
            threat_hits.append(f"Suspicious Phishing TLD Link: {domain}")
            break

        # URL Shortener hiding destination
        if any(short in domain for short in URL_SHORTENERS):
            risk += 35
            threat_hits.append(f"Obfuscated Shortened Link: {domain}")
            break

        # Sensitive keywords in URL path (credential harvesting)
        if any(k in u_lower for k in ["login", "signin", "verify", "secure", "update", "bank", "account", "kyc", "yono"]):
            # If domain isn't verified banking domain
            if not any(ld in domain for ld in ["sbi.co.in", "hdfcbank.com", "icicibank.com", "google.com", "microsoft.com"]):
                risk += 40
                threat_hits.append(f"Credential Harvesting Link Pattern: {u[:45]}")
                break

    # 4. SENDER IDENTITY & TRUST CALIBRATION
    is_trusted = any(td in sender_domain for td in LEGIT_DOMAINS)
    if is_trusted:
        # If trusted domain and no phishing links/coercion
        if risk <= 20:
            risk = 5
        else:
            # Compromised or spoofed account possibility
            risk = max(10, risk - 30)

    # Cap between 0 and 100
    risk = min(100, max(0, risk))

    if not threat_hits:
        threat_hits.append("Standard Communications Profile (Clean)")
        summary = "No anomalous indicators identified. Sender domain structure and body content appear authentic."
    else:
        summary = f"Detected {len(threat_hits)} security anomaly signals: {'; '.join(threat_hits)}."

    return risk, threat_hits, summary

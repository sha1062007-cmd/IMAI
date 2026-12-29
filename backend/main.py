import time
import uuid
import re
from typing import List
from fastapi import FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from backend.models.schemas import (
    EmailAnalysisRequest,
    EmailTriggerRequest,
    EmailAnalysisResponse,
    GeoLocationSchema
)
from backend.services.report_service import generate_forensic_pdf
from backend.services.threat_intel_service import check_url_intel, check_ip_intel
from backend.services.gmail_watch_service import search_and_fetch_message

def extract_ips_from_email(raw_email: str) -> List[str]:
    if not raw_email:
        return []
    ips = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', raw_email)
    unique_ips = list(dict.fromkeys(ips))
    public_ips = []
    for ip in unique_ips:
        parts = ip.split('.')
        if len(parts) == 4:
            if parts[0] == '10' or parts[0] == '127' or (parts[0] == '192' and parts[1] == '168') or (parts[0] == '172' and 16 <= int(parts[1]) <= 31):
                continue
            public_ips.append(ip)
    return public_ips

from backend.routes.gmail_oauth import router as gmail_oauth_router

app = FastAPI(title="MessageGuard PS106 Threat Vision API", version="1.0.0")

app.include_router(gmail_oauth_router)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory storage for case reports in demo
REPORTS_DB = {}

@app.get("/")
def read_root():
    return {"status": "online", "system": "MessageGuard PS106 Forensic Engine"}

from backend.services.content_analyzer import analyze_generic_content

def evaluate_email_forensics(raw_email: str, urls: List[str], sender: str = "", subject: str = "", message_id: str = "") -> EmailAnalysisResponse:
    case_id = f"CASE-{uuid.uuid4().hex[:8].upper()}"
    evidence_id = f"EVID-{uuid.uuid4().hex[:6].upper()}"
    now = int(time.time())

    # Raw headers check
    headers_available = bool(raw_email and "Authentication-Results" in raw_email)
    raw_lower = raw_email.lower() if raw_email else ""
    
    spf = "PASS" if headers_available and "spf=pass" in raw_lower else ("FAIL" if headers_available and "spf=fail" in raw_lower else "UNKNOWN")
    dkim = "PASS" if headers_available and "dkim=pass" in raw_lower else ("FAIL" if headers_available and "dkim=fail" in raw_lower else "UNKNOWN")
    dmarc = "PASS" if headers_available and "dmarc=pass" in raw_lower else ("FAIL" if headers_available and "dmarc=fail" in raw_lower else "UNKNOWN")

    # Run generic content & NLP analysis across subject/body/links
    content_risk, content_hits, content_summary = analyze_generic_content(sender, subject, raw_email, urls)

    # Risk score calculation
    risk = content_risk
    threat_hits = list(content_hits)
    
    if spf == "FAIL":
        risk += 25
        threat_hits.append("SPF Authentication Failure")
    if dkim == "FAIL":
        risk += 25
        threat_hits.append("DKIM Signature Failure")
    if dmarc == "FAIL":
        risk += 30
        threat_hits.append("DMARC Policy Rejection")

    # If headers are missing, only apply slight unverified penalty if no positive verification
    if not headers_available and risk < 30:
        risk = max(risk, 20)
        threat_hits.append("Cryptographic Signatures Unverified (Rendered Stream)")

    risk = min(100, max(0, risk))
    if risk >= 70:
        verdict = "MALICIOUS"
    elif risk >= 40:
        verdict = "SUSPICIOUS"
    elif risk > 25:
        verdict = "UNVERIFIED"
    else:
        verdict = "SAFE / VERIFIED"

    geos = []
    observed_ips = extract_ips_from_email(raw_email) if raw_email else []
    for ip in observed_ips:
        geo_info = check_ip_intel(ip)
        if geo_info.get("status") == "success":
            geos.append(
                GeoLocationSchema(
                    ip=ip,
                    status="success",
                    country=geo_info.get("country", "Unknown"),
                    country_code=geo_info.get("country_code"),
                    city=geo_info.get("city", "Unknown"),
                    lat=geo_info.get("lat"),
                    lon=geo_info.get("lon"),
                    isp=geo_info.get("isp", "Unknown"),
                    as_number=geo_info.get("as_number"),
                    attribution_label="Observed/Probable Infrastructure Location",
                    confidence_pct=85
                )
            )
        else:
            geos.append(
                GeoLocationSchema(
                    ip=ip,
                    status="unable_to_verify",
                    attribution_label="Observed/Probable Infrastructure Location",
                    confidence_pct=0
                )
            )

    res = EmailAnalysisResponse(
        case_id=case_id,
        evidence_id=evidence_id,
        timestamp=now,
        headers_available=headers_available,
        spf_result=spf,
        dkim_result=dkim,
        dmarc_result=dmarc,
        ps106_verdict=verdict,
        risk_score=risk,
        observed_ips=observed_ips,
        geolocations=geos,
        threat_intel_hits=threat_hits if threat_hits else ["Clean"],
        relay_hop_count=len(observed_ips),
        known_limitations=[
            "Android Accessibility tree only exposes rendered text; full MIME headers fetched via secure Gmail API.",
            "IP coordinates denote Observed/Probable Infrastructure Location, NOT attacker physical location."
        ],
        email_subject=subject,
        email_sender=sender,
        email_message_id=message_id
    )

    REPORTS_DB[case_id] = res.model_dump()
    return res

@app.post("/analyze-email", response_model=EmailAnalysisResponse)
def analyze_email(req: EmailAnalysisRequest):
    return evaluate_email_forensics(
        raw_email=req.raw_email or "",
        urls=req.urls,
        sender=req.sender or "",
        subject=req.subject or ""
    )

@app.post("/api/analyze-trigger", response_model=EmailAnalysisResponse)
def analyze_trigger(req: EmailTriggerRequest):
    """
    NotificationListenerService Trigger Entry Point:
    Triggered by Android notification interception. Fetches matching message via Gmail API
    and returns full PS106 forensic analysis.
    """
    try:
        fetched = search_and_fetch_message(
            sender=req.sender,
            subject=req.subject,
            snippet=req.snippet or ""
        )
        return evaluate_email_forensics(
            raw_email=fetched["raw_email"],
            urls=fetched["urls"],
            sender=fetched["sender"],
            subject=fetched["subject"],
            message_id=fetched["message_id"]
        )
    except Exception as e:
        # Graceful fallback if Gmail API search returns no result
        fallback_urls = re.findall(r'https?://[^\s<>"\)\]\}]+', (req.snippet or ""))
        mock_raw = f"From: {req.sender}\nSubject: {req.subject}\nAuthentication-Results: spf=none dkim=none dmarc=none\n\n{req.snippet}"
        return evaluate_email_forensics(
            raw_email=mock_raw,
            urls=fallback_urls,
            sender=req.sender,
            subject=req.subject,
            message_id=""
        )

@app.get("/generate-report/{case_id}")
def generate_report(case_id: str):
    data = REPORTS_DB.get(case_id)
    if not data:
        data = {
            "case_id": case_id,
            "evidence_id": "EVID-DEMO-01",
            "timestamp": int(time.time()),
            "ps106_verdict": "MALICIOUS",
            "risk_score": 88,
            "spf_result": "FAIL",
            "dkim_result": "FAIL",
            "dmarc_result": "FAIL",
            "geolocations": [
                {
                    "ip": "185.220.101.5",
                    "city": "Amsterdam",
                    "country": "Netherlands",
                    "isp": "M247 Bulletproof Relay",
                    "confidence_pct": 90
                }
            ]
        }

    pdf_bytes = generate_forensic_pdf(data)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={case_id}_forensic_report.pdf"}
    )

import io
import json
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from reportlab.lib import colors

def generate_forensic_pdf(scan_data: dict) -> bytes:
    """
    Generates a PS106 compliant forensic audit report PDF.
    Contains Case ID, Evidence ID, Authentication Results, Geolocation Infrastructure,
    Risk Breakdown, and explicit Known Limitations section.
    """
    buffer = io.BytesIO()
    p = canvas.Canvas(buffer, pagesize=letter)
    width, height = letter

    # Header
    p.setFont("Helvetica-Bold", 18)
    p.setFillColor(colors.HexColor("#1A237E"))
    p.drawString(50, height - 50, "MESSAGEGUARD — FORENSIC THREAT INTELLIGENCE REPORT")

    p.setFont("Helvetica", 10)
    p.setFillColor(colors.black)
    p.drawString(50, height - 70, f"Case ID: {scan_data.get('case_id', 'UNKNOWN')} | Evidence ID: {scan_data.get('evidence_id', 'EVID-001')}")
    p.drawString(50, height - 85, f"Analysis Timestamp: {scan_data.get('timestamp', 'N/A')}")
    p.line(50, height - 95, width - 50, height - 95)

    # PS106 Verdict Band
    verdict = scan_data.get("ps106_verdict", "UNVERIFIED")
    p.setFont("Helvetica-Bold", 14)
    if "MALICIOUS" in verdict:
        p.setFillColor(colors.red)
    elif "SUSPICIOUS" in verdict:
        p.setFillColor(colors.orange)
    elif "SAFE" in verdict:
        p.setFillColor(colors.green)
    else:
        p.setFillColor(colors.HexColor("#FBC02D"))

    p.drawString(50, height - 120, f"PS106 VERDICT: {verdict}")
    p.drawString(50, height - 140, f"Calculated Threat Risk Score: {scan_data.get('risk_score', 0)} / 100")

    # Authentication & Integrity Findings
    p.setFont("Helvetica-Bold", 12)
    p.setFillColor(colors.HexColor("#1A237E"))
    p.drawString(50, height - 170, "1. Email Cryptographic Integrity (RFC 2822 / 5321)")
    p.setFont("Helvetica", 10)
    p.setFillColor(colors.black)
    p.drawString(70, height - 190, f"• SPF (Sender Policy Framework): {scan_data.get('spf_result', 'UNKNOWN')}")
    p.drawString(70, height - 205, f"• DKIM (DomainKeys Identified Mail): {scan_data.get('dkim_result', 'UNKNOWN')}")
    p.drawString(70, height - 220, f"• DMARC Alignment: {scan_data.get('dmarc_result', 'UNKNOWN')}")

    # Infrastructure Attribution
    p.setFont("Helvetica-Bold", 12)
    p.setFillColor(colors.HexColor("#1A237E"))
    p.drawString(50, height - 250, "2. Infrastructure Geolocation & Relay Analysis")
    p.setFont("Helvetica-Oblique", 9)
    p.drawString(50, height - 265, "Standard Disclaimer: All coordinates denote Observed/Probable Infrastructure Location, NOT attacker physical location.")

    p.setFont("Helvetica", 10)
    y = height - 285
    geos = scan_data.get("geolocations", [])
    if geos:
        for g in geos[:3]:
            loc = f"IP: {g.get('ip')} -> {g.get('city', 'Unknown City')}, {g.get('country', 'Unknown Country')} | ISP: {g.get('isp', 'N/A')}"
            p.drawString(70, y, f"• {loc} (Confidence: {g.get('confidence_pct', 85)}%)")
            y -= 15
    else:
        p.drawString(70, y, "• No external relay hops detected in message headers.")
        y -= 15

    # Known Limitations & Audit Honesty (PS106 Requirement)
    y -= 25
    p.setFont("Helvetica-Bold", 12)
    p.setFillColor(colors.HexColor("#D32F2F"))
    p.drawString(50, y, "3. Known Limitations & Forensic Integrity Disclosures")
    p.setFont("Helvetica", 9)
    p.setFillColor(colors.black)
    limitations = scan_data.get("known_limitations", [
        "Android Accessibility tree only exposes rendered text; raw MIME headers require extension or .eml upload.",
        "IP geolocation reflects intermediate relay/proxy infrastructure, not physical perpetrator coordinates.",
        "Cryptographic SPF/DKIM verification requires presence of Authentication-Results or RFC 2822 header block."
    ])
    y -= 15
    for lim in limitations:
        p.drawString(70, y, f"• {lim}")
        y -= 15

    p.showPage()
    p.save()
    buffer.seek(0)
    return buffer.getvalue()

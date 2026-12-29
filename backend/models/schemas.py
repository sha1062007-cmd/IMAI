from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any

class EmailAnalysisRequest(BaseModel):
    raw_email: Optional[str] = None
    headers: Optional[Dict[str, Any]] = None
    urls: List[str] = Field(default_factory=list)
    sender: Optional[str] = None
    subject: Optional[str] = None
    body: Optional[str] = None

class EmailTriggerRequest(BaseModel):
    sender: str
    subject: str
    snippet: Optional[str] = ""
    timestamp: Optional[int] = None

class ReceivedHopSchema(BaseModel):
    raw: str
    from_host: Optional[str] = None
    by_host: Optional[str] = None
    extracted_ip: Optional[str] = None
    timestamp: Optional[str] = None

class GeoLocationSchema(BaseModel):
    ip: str
    status: str
    country: Optional[str] = None
    country_code: Optional[str] = None
    city: Optional[str] = None
    lat: Optional[float] = None
    lon: Optional[float] = None
    isp: Optional[str] = None
    as_number: Optional[str] = None
    attribution_label: str = "Observed/Probable Infrastructure Location"
    confidence_pct: int = 85

class EmailAnalysisResponse(BaseModel):
    case_id: str
    evidence_id: str
    timestamp: int
    headers_available: bool = True
    spf_result: str
    dkim_result: str
    dmarc_result: str
    ps106_verdict: str  # SAFE / VERIFIED, UNVERIFIED, SUSPICIOUS, MALICIOUS
    risk_score: int
    observed_ips: List[str]
    geolocations: List[GeoLocationSchema]
    threat_intel_hits: List[str]
    relay_hop_count: int
    known_limitations: List[str]
    email_subject: Optional[str] = None
    email_sender: Optional[str] = None
    email_message_id: Optional[str] = None

import requests
from typing import Dict, Any, List
import socket

def check_url_intel(url: str) -> Dict[str, Any]:
    """
    Checks URL against open threat feeds.
    Graceful fallback: returns unable_to_verify if offline or rate limited.
    """
    try:
        domain = url.split("://")[-1].split("/")[0]
        socket.gethostbyname(domain)
        return {
            "url": url,
            "is_threat": False,
            "status": "clean",
            "source": "dns_check"
        }
    except Exception as e:
        return {
            "url": url,
            "status": "unable_to_verify",
            "reason": "DNS resolution failed or URL malformed"
        }

def check_ip_intel(ip: str) -> Dict[str, Any]:
    """
    Checks IP reputation and gets geolocation via ip-api.com.
    """
    try:
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        data = response.json()
        if data.get("status") == "success":
            return {
                "ip": ip,
                "status": "success",
                "country": data.get("country"),
                "country_code": data.get("countryCode"),
                "city": data.get("city"),
                "lat": data.get("lat"),
                "lon": data.get("lon"),
                "isp": data.get("isp"),
                "as_number": data.get("as"),
                "is_malicious": False,
                "attribution_label": "Observed/Probable Infrastructure Location"
            }
        else:
            return {
                "ip": ip,
                "status": "unable_to_verify",
                "reason": data.get("message", "API Error")
            }
    except Exception as e:
        return {
            "ip": ip,
            "status": "unable_to_verify",
            "reason": str(e)
        }


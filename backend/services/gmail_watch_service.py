import os
import base64
import email
from email import policy
import re
from typing import Optional, Dict, Any, List, Tuple
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
from dotenv import load_dotenv

load_dotenv()

CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")
REFRESH_TOKEN = os.getenv("GMAIL_REFRESH_TOKEN")
USER_EMAIL = os.getenv("GMAIL_USER_EMAIL", "me")

def get_gmail_client():
    if not CLIENT_ID or not CLIENT_SECRET or not REFRESH_TOKEN:
        raise ValueError("Missing Google OAuth2 credentials in .env")
    
    creds = Credentials(
        token=None,
        refresh_token=REFRESH_TOKEN,
        token_uri="https://oauth2.googleapis.com/token",
        client_id=CLIENT_ID,
        client_secret=CLIENT_SECRET
    )
    return build("gmail", "v1", credentials=creds)

def fetch_message_raw(message_id: str) -> Tuple[str, email.message.Message]:
    """Fetches raw RFC 822 message from Gmail and parses into python email Message."""
    service = get_gmail_client()
    msg_data = service.users().messages().get(userId="me", id=message_id, format="raw").execute()
    raw_b64 = msg_data.get("raw", "")
    # Base64url decode
    decoded_bytes = base64.urlsafe_b64decode(raw_b64.encode("ASCII"))
    raw_email_str = decoded_bytes.decode("utf-8", errors="replace")
    parsed_email = email.message_from_string(raw_email_str, policy=policy.default)
    return raw_email_str, parsed_email

def extract_body_and_urls(parsed_email: email.message.Message) -> Tuple[str, List[str]]:
    body_text = ""
    if parsed_email.is_multipart():
        for part in parsed_email.walk():
            content_type = part.get_content_type()
            content_disposition = str(part.get("Content-Disposition", ""))
            if "attachment" not in content_disposition:
                if content_type in ["text/plain", "text/html"]:
                    try:
                        payload = part.get_payload(decode=True)
                        if payload:
                            body_text += " " + payload.decode("utf-8", errors="replace")
                    except Exception:
                        pass
    else:
        try:
            payload = parsed_email.get_payload(decode=True)
            if payload:
                body_text = payload.decode("utf-8", errors="replace")
            else:
                body_text = str(parsed_email.get_payload())
        except Exception:
            body_text = str(parsed_email.get_payload())

    # Extract URLs from body text
    url_pattern = r'https?://[^\s<>"\)\]\}]+'
    urls = re.findall(url_pattern, body_text)
    unique_urls = list(dict.fromkeys(urls))
    return body_text.strip(), unique_urls

def search_and_fetch_message(sender: str = "", subject: str = "", snippet: str = "") -> Dict[str, Any]:
    """
    Searches Gmail for the recent message matching notification metadata,
    fetches the full raw RFC 822 payload, and extracts forensic details.
    """
    service = get_gmail_client()
    
    # Construct query: clean sender email if in format 'Name <email@...>'
    clean_sender = sender
    sender_match = re.search(r'<([^>]+)>', sender)
    if sender_match:
        clean_sender = sender_match.group(1)
    
    query_parts = []
    if clean_sender:
        query_parts.append(f'from:"{clean_sender}"')
    if subject:
        # Take first 4 words of subject to avoid exact punctuation mismatches
        clean_subj = " ".join(re.findall(r'\w+', subject)[:4])
        if clean_subj:
            query_parts.append(f'subject:"{clean_subj}"')
            
    query = " ".join(query_parts) if query_parts else "newer_than:1d"
    
    # List latest matching messages
    results = service.users().messages().list(userId="me", q=query, maxResults=3).execute()
    messages = results.get("messages", [])
    
    if not messages:
        raise ValueError("No messages found in Gmail account matching trigger.")
        
    target_msg_id = messages[0]["id"]
    raw_email_str, parsed_msg = fetch_message_raw(target_msg_id)
    body_text, urls = extract_body_and_urls(parsed_msg)
    
    return {
        "message_id": target_msg_id,
        "raw_email": raw_email_str,
        "sender": parsed_msg.get("From", sender),
        "subject": parsed_msg.get("Subject", subject),
        "to": parsed_msg.get("To", ""),
        "date": parsed_msg.get("Date", ""),
        "body": body_text,
        "urls": urls
    }

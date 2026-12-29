import os
import sys
from fastapi import APIRouter, Request, HTTPException
from fastapi.responses import RedirectResponse, HTMLResponse
import requests
from dotenv import load_dotenv

router = APIRouter(prefix="/api/gmail", tags=["gmail-auth"])

env_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env")
load_dotenv(env_path)

CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")
REDIRECT_URI = os.getenv("GOOGLE_REDIRECT_URI", "http://localhost:8000/api/gmail/oauth2callback")

@router.get("/login")
def login():
    """Redirects user to Google OAuth consent with matching REDIRECT_URI."""
    if not CLIENT_ID or not CLIENT_SECRET:
        raise HTTPException(status_code=500, detail="Missing GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET in .env")
    
    scope = "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.modify"
    auth_url = (
        f"https://accounts.google.com/o/oauth2/v2/auth?"
        f"client_id={CLIENT_ID}&"
        f"redirect_uri={REDIRECT_URI}&"
        f"response_type=code&"
        f"scope={scope}&"
        f"access_type=offline&"
        f"prompt=consent"
    )
    return RedirectResponse(url=auth_url)

@router.get("/oauth2callback")
def oauth2callback(code: str = None, error: str = None):
    """Exchanges code for tokens and updates backend/.env directly."""
    if error:
        return HTMLResponse(f"<h3>OAuth Error: {error}</h3>", status_code=400)
    if not code:
        return HTMLResponse("<h3>Error: No authorization code received</h3>", status_code=400)
    
    token_url = "https://oauth2.googleapis.com/token"
    data = {
        "code": code,
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "redirect_uri": REDIRECT_URI,
        "grant_type": "authorization_code"
    }
    
    res = requests.post(token_url, data=data)
    token_json = res.json()
    
    refresh_token = token_json.get("refresh_token")
    if not refresh_token:
        return HTMLResponse(
            f"<h3>No refresh token returned</h3><p>Tokens: {token_json}</p><p>Make sure prompt=consent is used.</p>",
            status_code=400
        )
        
    # Auto-update .env
    with open(env_path, "r", encoding="utf-8") as f:
        content = f.read()
    
    import re
    content = re.sub(r"GMAIL_REFRESH_TOKEN=.*", f"GMAIL_REFRESH_TOKEN={refresh_token}", content)
    content = re.sub(r"GMAIL_USER_EMAIL=.*", "GMAIL_USER_EMAIL=sha1062007@gmail.com", content)
    
    with open(env_path, "w", encoding="utf-8") as f:
        f.write(content)
        
    return HTMLResponse(f"""
    <html>
        <body style="font-family: sans-serif; padding: 40px; background: #0f172a; color: #f8fafc; text-align: center;">
            <div style="max-width: 500px; margin: 0 auto; background: #1e293b; padding: 30px; border-radius: 12px; border: 1px solid #334155;">
                <h2 style="color: #22c55e;"> Authentication Successful!</h2>
                <p>New Refresh Token generated for <b>sha1062007@gmail.com</b></p>
                <p style="background: #0f172a; padding: 10px; border-radius: 6px; word-break: break-all; font-family: monospace; color: #38bdf8;">
                    {refresh_token}
                </p>
                <p style="color: #94a3b8;">Your <code>backend/.env</code> file has been automatically updated!</p>
                <p>You can now close this tab.</p>
            </div>
        </body>
    </html>
    """)

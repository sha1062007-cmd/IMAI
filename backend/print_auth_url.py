import os
import urllib.parse
from dotenv import load_dotenv

env_path = os.path.join(os.path.dirname(__file__), ".env")
load_dotenv(env_path)

CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")

# Google's standard redirect URI for installed apps / copy-paste code
REDIRECT_URI = "urn:ietf:wg:oauth:2.0:oob"
SCOPES = "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/gmail.modify"

auth_params = {
    "client_id": CLIENT_ID,
    "redirect_uri": REDIRECT_URI,
    "response_type": "code",
    "scope": SCOPES,
    "access_type": "offline",
    "prompt": "consent"
}

auth_url = "https://accounts.google.com/o/oauth2/auth?" + urllib.parse.urlencode(auth_params)

print("=" * 70)
print("GOOGLE AUTHORIZATION WITHOUT REDIRECT MISMATCH")
print("=" * 70)
print("\nStep 1: Open this URL in your browser:\n")
print(auth_url)
print("\nStep 2: Sign in with sha1062007@gmail.com and click 'Allow'.")
print("Step 3: Google will give you an authorization code.")
print("=" * 70)

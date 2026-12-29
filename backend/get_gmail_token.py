import os
from google_auth_oauthlib.flow import InstalledAppFlow
from dotenv import load_dotenv

# Load existing client ID and Secret from backend/.env
env_path = os.path.join(os.path.dirname(__file__), ".env")
load_dotenv(env_path)

CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")

if not CLIENT_ID or not CLIENT_SECRET:
    print("Error: GOOGLE_CLIENT_ID or GOOGLE_CLIENT_SECRET missing in backend/.env")
    exit(1)

SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.modify"
]

client_config = {
    "installed": {
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
        "token_uri": "https://oauth2.googleapis.com/token",
        "redirect_uris": [
            "http://localhost:8080/",
            "http://127.0.0.1:8080/",
            "http://localhost"
        ]
    }
}

print("=" * 60)
print("Launching Google Authentication in your browser...")
print("Sign in with sha1062007@gmail.com and click 'Continue' / 'Allow'.")
print("=" * 60)

flow = InstalledAppFlow.from_client_config(client_config, SCOPES)
creds = flow.run_local_server(host="localhost", port=8080, prompt="consent")

print("\n" + "=" * 60)
print("SUCCESS! HERE IS YOUR NEW REFRESH TOKEN:")
print("=" * 60)
print(creds.refresh_token)
print("=" * 60)

# Ask if user wants to auto-update backend/.env
if creds.refresh_token:
    with open(env_path, "r", encoding="utf-8") as f:
        content = f.read()

    import re
    content = re.sub(r"GMAIL_REFRESH_TOKEN=.*", f"GMAIL_REFRESH_TOKEN={creds.refresh_token}", content)
    content = re.sub(r"GMAIL_USER_EMAIL=.*", "GMAIL_USER_EMAIL=sha1062007@gmail.com", content)

    with open(env_path, "w", encoding="utf-8") as f:
        f.write(content)

    print("\n Automatically updated backend/.env with your new token and email!")
else:
    print("\nNote: No refresh token returned. (Account may already have granted access. Make sure prompt='consent' was used).")

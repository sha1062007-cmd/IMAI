import os
from dotenv import load_dotenv
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build

load_dotenv("backend/.env")

client_id = os.getenv("GOOGLE_CLIENT_ID")
client_secret = os.getenv("GOOGLE_CLIENT_SECRET")
refresh_token = os.getenv("GMAIL_REFRESH_TOKEN")
user_email = os.getenv("GMAIL_USER_EMAIL")

print("=" * 50)
print(f"Testing Gmail API Connection for: {user_email}")
print("=" * 50)

try:
    creds = Credentials(
        token=None,
        refresh_token=refresh_token,
        token_uri="https://oauth2.googleapis.com/token",
        client_id=client_id,
        client_secret=client_secret
    )
    service = build("gmail", "v1", credentials=creds)
    profile = service.users().getProfile(userId="me").execute()
    print("[SUCCESS] Gmail API is ACTIVE & WORKING!")
    print(f"Connected Account: {profile.get('emailAddress')}")
    print(f"Total Messages:    {profile.get('messagesTotal')}")
    print("=" * 50)
except Exception as e:
    print(f"[FAILED] Error: {e}")
    print("=" * 50)

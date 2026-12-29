file_path = r'c:\algo\MessageGuard\app\src\main\java\com\messageguard\gmail\GmailNotificationListenerService.kt'
with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
    text = f.read()

# Expand to universal email ecosystem: Gmail, Outlook, Yahoo Mail, Samsung Email, ProtonMail
old_packages = '''        private const val PKG_GMAIL = "com.google.android.gm"
        private const val PKG_OUTLOOK = "com.microsoft.office.outlook"
        private val SUPPORTED_PACKAGES = setOf(PKG_GMAIL, PKG_OUTLOOK)'''

new_packages = '''        private const val PKG_GMAIL = "com.google.android.gm"
        private const val PKG_OUTLOOK = "com.microsoft.office.outlook"
        private const val PKG_YAHOO = "com.yahoo.mobile.client.android.mail"
        private const val PKG_SAMSUNG_EMAIL = "com.samsung.android.email.provider"
        private const val PKG_PROTON = "ch.protonmail.android"
        
        // Universal Email Client Interception Matrix (Gmail, Outlook, Yahoo, iCloud/Samsung, Proton)
        private val SUPPORTED_PACKAGES = setOf(
            PKG_GMAIL,
            PKG_OUTLOOK,
            PKG_YAHOO,
            PKG_SAMSUNG_EMAIL,
            PKG_PROTON
        )'''

if old_packages in text:
    text = text.replace(old_packages, new_packages)
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write(text)
    print("Successfully added Yahoo Mail, iCloud (Samsung/Generic Mail), and ProtonMail support!")
else:
    print("Package definition pattern not found, checking existing content...")

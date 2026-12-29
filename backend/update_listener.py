file_path = r'c:\algo\MessageGuard\app\src\main\java\com\messageguard\gmail\GmailNotificationListenerService.kt'
with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
    text = f.read()

text = text.replace(
    'private const val PKG_GMAIL = "com.google.android.gm"',
    'private const val PKG_GMAIL = "com.google.android.gm"\n        private const val PKG_OUTLOOK = "com.microsoft.office.outlook"\n        private val SUPPORTED_PACKAGES = setOf(PKG_GMAIL, PKG_OUTLOOK)'
)

text = text.replace(
    'val pkg = sbn.packageName ?: return\n        if (pkg != PKG_GMAIL) return',
    'val pkg = sbn.packageName ?: return\n        if (pkg !in SUPPORTED_PACKAGES) return'
)

text = text.replace(
    'var BACKEND_URL = "http://10.0.2.2:8000/api/analyze-trigger"',
    'var BACKEND_URL = "http://127.0.0.1:8000/api/analyze-trigger"'
)

with open(file_path, 'w', encoding='utf-8') as f:
    f.write(text)

print('Updated GmailNotificationListenerService successfully!')

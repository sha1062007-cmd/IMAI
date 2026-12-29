file_path = r'c:\algo\MessageGuard\app\src\main\java\com\messageguard\gmail\GmailNotificationListenerService.kt'
with open(file_path, 'r', encoding='latin1') as f:
    text = f.read()

# Replace corrupted notification strings with crystal-clear, professional cyber security alert format
old_placeholder = '''        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle("??? Analyzing New Email...")
            .setContentText("From:   Verifying cryptographic signatures & threat signals")
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setOngoing(true)
            .build()'''

new_placeholder = '''        val notification = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle("🛡️ Threat Vision: Analyzing Incoming Email...")
            .setContentText("Sender: $sender • Scanning cryptographic signatures & content")
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setOngoing(true)
            .build()'''

if old_placeholder in text:
    text = text.replace(old_placeholder, new_placeholder)

# Fix replacement notification format
old_replacement_block = '''        val notificationColor = Color.parseColor(display.band.hexColor)
        val title = " (/100)"
        val content = ": "

        val replacement = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(content)
            .setStyle(NotificationCompat.BigTextStyle().bigText("\\n\\n\\n\\n Recommendation: "))
            .setColor(notificationColor)
            .setColorized(true)
            .setPriority(if (result.verdict == Verdict.DANGER) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .build()'''

new_replacement_block = '''        val notificationColor = Color.parseColor(display.band.hexColor)
        val badge = when(result.verdict) {
            Verdict.DANGER -> "🚨 THREAT DETECTED"
            Verdict.WARNING -> "⚠️ SUSPICIOUS EMAIL"
            Verdict.SAFE -> "🛡️ VERIFIED SAFE"
            else -> "ℹ️ UNVERIFIED SENDER"
        }
        val title = "$badge [${result.riskScore}/100]"
        val content = "${result.sender}: ${result.subject.ifBlank { "(No Subject)" }}"

        val recommendation = when(result.verdict) {
            Verdict.DANGER -> "Do not open links, download attachments, or enter credentials."
            Verdict.WARNING -> "Verify sender identity before clicking links or replying."
            Verdict.SAFE -> "Cryptographic signatures and content structure verified safe."
            else -> "Sender signatures unverified. Exercise normal caution."
        }

        val bigText = StringBuilder().apply {
            append("• Verdict: ").append(display.band.label).append(" (Risk: ").append(result.riskScore).append("/100)\\n")
            append("• From: ").append(result.sender).append("\\n")
            append("• Subject: ").append(result.subject).append("\\n")
            if (result.flags.isNotEmpty()) {
                append("• Anomaly: ").append(result.flags.first()).append("\\n")
            }
            append("• Advice: ").append(recommendation)
        }.toString()

        val replacement = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.mipmap.ic_launcher)
            .setContentTitle(title)
            .setContentText(content)
            .setStyle(NotificationCompat.BigTextStyle().bigText(bigText))
            .setColor(notificationColor)
            .setColorized(true)
            .setPriority(if (result.verdict == Verdict.DANGER) NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT)
            .setContentIntent(pendingIntent)
            .setAutoCancel(true)
            .build()'''

if old_replacement_block in text:
    text = text.replace(old_replacement_block, new_replacement_block)

with open(file_path, 'w', encoding='utf-8') as f:
    f.write(text)

print("Fixed notification string formatting and corrupted text!")

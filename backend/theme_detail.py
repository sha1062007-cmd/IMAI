file_path = r'c:\algo\MessageGuard\app\src\main\res\layout\activity_detail.xml'
with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
    text = f.read()

# Make the background unified dark obsidian
text = text.replace('android:background="#f8f9fa"', 'android:background="#0B0E14"')

# Upgrade Card 1 (Verdict & Risk) to dark theme
card1_old = '''        <!-- 1. Verdict & Overall Risk Card -->
        <com.google.android.material.card.MaterialCardView
            android:layout_width="match_parent"
            android:layout_height="wrap_content"
            android:layout_marginBottom="16dp"
            app:cardCornerRadius="12dp"
            app:cardElevation="2dp"
            app:strokeWidth="0dp">

            <LinearLayout
                android:layout_width="match_parent"
                android:layout_height="wrap_content"
                android:orientation="vertical"
                android:padding="16dp">

                <TextView
                    android:id="@+id/tv_detail_verdict"
                    android:layout_width="wrap_content"
                    android:layout_height="wrap_content"
                    android:textSize="24sp"
                    android:textStyle="bold"
                    android:layout_marginBottom="8dp"/>

                <TextView
                    android:layout_width="wrap_content"
                    android:layout_height="wrap_content"
                    android:text="Overall Risk Index"
                    android:textSize="12sp"
                    android:textColor="#757575"
                    android:layout_marginBottom="4dp"/>'''

card1_new = '''        <!-- 1. Verdict & Overall Risk Card -->
        <com.google.android.material.card.MaterialCardView
            android:layout_width="match_parent"
            android:layout_height="wrap_content"
            android:layout_marginBottom="16dp"
            app:cardCornerRadius="16dp"
            app:cardElevation="0dp"
            app:strokeColor="#2A3547"
            app:strokeWidth="1dp"
            app:cardBackgroundColor="#161F30">

            <LinearLayout
                android:layout_width="match_parent"
                android:layout_height="wrap_content"
                android:orientation="vertical"
                android:padding="18dp">

                <TextView
                    android:id="@+id/tv_detail_verdict"
                    android:layout_width="wrap_content"
                    android:layout_height="wrap_content"
                    android:textSize="22sp"
                    android:textStyle="bold"
                    android:letterSpacing="0.03"
                    android:layout_marginBottom="8dp"/>

                <TextView
                    android:layout_width="wrap_content"
                    android:layout_height="wrap_content"
                    android:text="OVERALL RISK INDEX"
                    android:textSize="10sp"
                    android:textStyle="bold"
                    android:letterSpacing="0.08"
                    android:textColor="#8F9CAE"
                    android:layout_marginBottom="6dp"/>'''

text = text.replace(card1_old, card1_new)

# Card 2 (Score Breakdown)
text = text.replace(
    'android:layout_marginBottom="16dp"\n            app:cardCornerRadius="12dp"\n            app:cardElevation="2dp"\n            app:strokeWidth="0dp">',
    'android:layout_marginBottom="16dp"\n            app:cardCornerRadius="16dp"\n            app:cardElevation="0dp"\n            app:strokeColor="#2A3547"\n            app:strokeWidth="1dp"\n            app:cardBackgroundColor="#161F30">'
)

# Text inside cards
text = text.replace('android:textColor="#333333"', 'android:textColor="#E2E8F0"')
text = text.replace('android:textColor="#212121"', 'android:textColor="#FFFFFF"')
text = text.replace('android:background="#f5f5f5"', 'android:background="#0D1626"')
text = text.replace('android:textColor="#5f6368"', 'android:textColor="#94A3B8"')

# Upgrade Forensic Actions Buttons
text = text.replace(
    'android:text="Forensic Investigation &amp; Threat Attribution"',
    'android:text="THREAT INVESTIGATION &amp; ATTRIBUTION"\n                    android:textColor="#00E5FF"\n                    android:letterSpacing="0.05"'
)

with open(file_path, 'w', encoding='utf-8') as f:
    f.write(text)

print('Updated activity_detail.xml to dark theme successfully!')

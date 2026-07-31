package com.messageguard.threatvision.domain.voice

import android.content.Context
import android.content.Intent
import android.media.AudioManager
import android.media.ToneGenerator
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.speech.RecognitionListener
import android.speech.RecognizerIntent
import android.speech.SpeechRecognizer
import android.speech.tts.TextToSpeech
import android.util.Log
import com.messageguard.threatvision.data.model.ThreatVerdict
import java.util.Locale

/**
 * Always-on bilingual voice command engine with 3-state machine:
 *
 *  1. IDLE_WAKEWORD   – passively listening for "MessageGuard" / "மெசேஜ்கார்ட்"
 *  2. ACTIVE_COMMAND   – wake word detected, 5-second window for a follow-up command
 *  3. ANALYZING        – command captured, OCR/decision engine is processing
 *
 * Also supports one-shot push-to-talk mode (startListeningForCommand) as a
 * manual fallback triggered by long-pressing the floating bubble.
 *
 * Audio is processed using Android Speech Services with EXTRA_PREFER_OFFLINE
 * set to true. The privacy disclosure in the app accurately states that audio
 * may be processed on-device or via Google's speech API depending on device
 * capabilities and language pack availability.
 */
class VoiceCommandManager private constructor(private val context: Context) : TextToSpeech.OnInitListener {

    // ── Public types ────────────────────────────────────────────────────

    enum class ListeningState {
        IDLE_WAKEWORD,    // Passively listening for wake phrase
        ACTIVE_COMMAND,   // Wake word heard — waiting for follow-up command
        ANALYZING,        // Command captured — processing in progress
        STOPPED           // Engine not running
    }

    sealed class VoiceCommand {
        object ScanThis : VoiceCommand()
        object ScanPage : VoiceCommand()
        data class Unknown(val spokenText: String) : VoiceCommand()
    }

    // ── Callbacks ───────────────────────────────────────────────────────

    var onStateChanged: ((ListeningState) -> Unit)? = null
    var onCommandRecognized: ((VoiceCommand) -> Unit)? = null
    var onError: ((String) -> Unit)? = null

    // ── Internal state ──────────────────────────────────────────────────

    private var speechRecognizer: SpeechRecognizer? = null
    private var textToSpeech: TextToSpeech? = null
    private var isTtsReady = false

    @Volatile
    var currentState: ListeningState = ListeningState.STOPPED
        private set

    /** When true the engine continuously re-arms after each recognition cycle. */
    private var continuousMode = false

    /** Guard against re-arm after explicit stopContinuousListening. */
    private var stopRequested = false

    @Volatile
    private var detectedTamilMode = false

    companion object {
        private const val TAG = "ThreatVisionLog"
        private val mainHandler = Handler(Looper.getMainLooper())

        /** Delay between recognition cycles in continuous wake-word mode (ms). */
        private const val REARM_DELAY_MS = 200L

        // ── Bilingual wake phrases ──────────────────────────────────────
        private val WAKE_PHRASES = listOf(
            "message guard",
            "messageguard",
            "hello message guard",
            "hello messageguard",
            "மெசேஜ்கார்ட்",
            "ஹலோ மெசேஜ்கார்ட்"
        )

        // ── Bilingual command keywords ──────────────────────────────────
        // Full-screen scan triggers (English & Tamil)
        private val FULL_SCREEN_KEYWORDS = listOf(
            "page", "screen", "all", "entire", "full",
            "பக்கத்தை", "பக்கம்", "முழு", "திரை", "திரையை"
        )

        // Selection scan triggers (English & Tamil)
        private val SELECTION_KEYWORDS = listOf(
            "this", "circle", "select", "selection", "region",
            "இதை", "வட்டம்", "வட்டத்தை", "தேர்"
        )

        // Common "scan" verbs — used to confirm intent (not required, but boost confidence)
        private val SCAN_VERBS = listOf(
            "scan", "check", "analyze",
            "ஸ்கேன்", "செய்", "பார்"
        )

        @Volatile
        private var INSTANCE: VoiceCommandManager? = null

        fun getInstance(context: Context): VoiceCommandManager {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: VoiceCommandManager(context.applicationContext).also { INSTANCE = it }
            }
        }
    }

    init {
        mainHandler.post {
            textToSpeech = TextToSpeech(context.applicationContext, this)
        }
    }

    override fun onInit(status: Int) {
        if (status == TextToSpeech.SUCCESS) {
            val result = textToSpeech?.setLanguage(Locale.US)
            isTtsReady = result != TextToSpeech.LANG_MISSING_DATA && result != TextToSpeech.LANG_NOT_SUPPORTED
            Log.d(TAG, "VoiceCommandManager: TTS initialized. isReady=$isTtsReady")
        } else {
            Log.e(TAG, "VoiceCommandManager: TTS init failed with status $status")
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    //  PUBLIC API
    // ═══════════════════════════════════════════════════════════════════

    /**
     * Start continuous always-on wake-word listening.
     * The engine cycles: listen → check for wake word → if not found, re-arm
     *                                                  → if found, switch to ACTIVE_COMMAND
     */
    fun startContinuousListening() {
        mainHandler.post {
            if (continuousMode && currentState == ListeningState.IDLE_WAKEWORD) {
                Log.d(TAG, "VoiceCommandManager: Already in continuous wake-word mode.")
                return@post
            }
            Log.d(TAG, "VoiceCommandManager: Starting continuous wake-word listening.")
            continuousMode = true
            stopRequested = false
            transitionTo(ListeningState.IDLE_WAKEWORD)
            startWakeWordCycle()
        }
    }

    /**
     * Stop continuous listening entirely.
     */
    fun stopContinuousListening() {
        mainHandler.post {
            Log.d(TAG, "VoiceCommandManager: Stopping continuous listening.")
            stopRequested = true
            continuousMode = false
            destroySpeechRecognizer()
            transitionTo(ListeningState.STOPPED)
        }
    }

    /**
     * One-shot push-to-talk: skip wake-word, go straight to ACTIVE_COMMAND.
     * Used by the long-press fallback on the floating bubble.
     */
    fun startListeningForCommand() {
        mainHandler.post {
            Log.d(TAG, "VoiceCommandManager: One-shot command listening (push-to-talk).")
            // Pause continuous mode temporarily
            val wasContinuous = continuousMode
            destroySpeechRecognizer()
            transitionTo(ListeningState.ACTIVE_COMMAND)
            startCommandCycle(resumeContinuousAfter = wasContinuous)
        }
    }

    /**
     * Signal that analysis has completed — return to wake-word listening
     * if continuous mode is active, or stop if one-shot.
     */
    fun signalAnalysisComplete() {
        mainHandler.post {
            Log.d(TAG, "VoiceCommandManager: Analysis complete signal received.")
            if (continuousMode && !stopRequested) {
                transitionTo(ListeningState.IDLE_WAKEWORD)
                startWakeWordCycle()
            } else {
                transitionTo(ListeningState.STOPPED)
            }
        }
    }

    /**
     * Transition to ANALYZING state (called by FloatingBubbleService after
     * dispatching the command to the scan pipeline).
     */
    fun signalAnalyzing() {
        mainHandler.post {
            transitionTo(ListeningState.ANALYZING)
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    //  INTERNAL — WAKE WORD CYCLE
    // ═══════════════════════════════════════════════════════════════════

    private fun startWakeWordCycle() {
        if (stopRequested) return
        if (!SpeechRecognizer.isRecognitionAvailable(context)) {
            Log.e(TAG, "VoiceCommandManager: Speech recognition not available.")
            onError?.invoke("Speech recognition is not available on this device.")
            return
        }

        destroySpeechRecognizer()

        speechRecognizer = SpeechRecognizer.createSpeechRecognizer(context).apply {
            setRecognitionListener(object : RecognitionListener {
                override fun onReadyForSpeech(params: Bundle?) {
                    Log.d(TAG, "VoiceCommandManager: [WakeWord] Ready for speech.")
                }
                override fun onBeginningOfSpeech() {}
                override fun onRmsChanged(rmsdB: Float) {}
                override fun onBufferReceived(buffer: ByteArray?) {}
                override fun onEndOfSpeech() {}

                override fun onError(error: Int) {
                    val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? android.net.ConnectivityManager
                    val activeNetwork = cm?.activeNetworkInfo
                    val isConnected = activeNetwork != null && activeNetwork.isConnected
                    val isOnDevice = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.FROYO) {
                        try {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                                SpeechRecognizer.isOnDeviceRecognitionAvailable(context)
                            } else true
                        } catch (e: Exception) { false }
                    } else false

                    Log.w(TAG, "VoiceCommandManager: [WakeWord] error code=$error | Network Connected=$isConnected | OnDeviceSpeechAvailable=$isOnDevice | FailureCount=$consecutiveFailures")

                    // Normal timeout, no-match, or continuous background listening errors (8/11/13) — reset/re-arm silently without spamming toasts
                    if (error == SpeechRecognizer.ERROR_NO_MATCH ||
                        error == SpeechRecognizer.ERROR_SPEECH_TIMEOUT ||
                        error == SpeechRecognizer.ERROR_RECOGNIZER_BUSY ||
                        error == 8 || error == 11 || error == 13) {
                        consecutiveFailures = 0
                        destroySpeechRecognizer()
                        rearmWakeWordCycle(delayMs = 2000L)
                        return
                    }

                    consecutiveFailures++
                    if (consecutiveFailures >= 3) {
                        Log.e(TAG, "VoiceCommandManager: 3 consecutive voice failures ($consecutiveFailures). Re-arming silently without toast.")
                        consecutiveFailures = 0
                    }

                    // Exponential backoff for errors: 1s -> 2s -> 5s -> cap 10s
                    val backoffMs = when (consecutiveFailures) {
                        1 -> 1000L
                        2 -> 2000L
                        3 -> 5000L
                        else -> 10000L
                    }
                    Log.w(TAG, "VoiceCommandManager: Backing off for ${backoffMs}ms before re-arming wake word.")
                    mainHandler.postDelayed({ rearmWakeWordCycle(delayMs = 0L) }, backoffMs)
                }

                override fun onResults(results: Bundle?) {
                    val matches = results?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION)
                    if (!matches.isNullOrEmpty()) {
                        val spoken = matches[0].lowercase(Locale.ROOT).trim()
                        Log.d(TAG, "VoiceCommandManager: [WakeWord] Heard: '$spoken'")
                        if (containsWakePhrase(spoken)) {
                            Log.d(TAG, "VoiceCommandManager: ★ Wake word detected! Transitioning to ACTIVE_COMMAND.")
                            onWakeWordDetected()
                            return
                        }
                    }
                    // Not a wake word — re-arm
                    rearmWakeWordCycle()
                }

                override fun onPartialResults(partialResults: Bundle?) {
                    val partial = partialResults?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION)
                    if (!partial.isNullOrEmpty()) {
                        val spoken = partial[0].lowercase(Locale.ROOT).trim()
                        if (containsWakePhrase(spoken)) {
                            Log.d(TAG, "VoiceCommandManager: ★ Wake word in partial results! '$spoken'")
                            try { speechRecognizer?.stopListening() } catch (_: Exception) {}
                            onWakeWordDetected()
                        }
                    }
                }

                override fun onEvent(eventType: Int, params: Bundle?) {}
            })
        }

        val intent = createRecognizerIntent()
        try {
            speechRecognizer?.startListening(intent)
        } catch (e: Exception) {
            Log.e(TAG, "VoiceCommandManager: Failed to start wake-word listener", e)
            mainHandler.postDelayed({ rearmWakeWordCycle() }, 1000)
        }
    }

    private var consecutiveFailures = 0

    private fun rearmWakeWordCycle(delayMs: Long = REARM_DELAY_MS) {
        if (stopRequested || !continuousMode) return
        mainHandler.postDelayed({
            if (!stopRequested && continuousMode) {
                startWakeWordCycle()
            }
        }, delayMs)
    }

    private fun onWakeWordDetected() {
        destroySpeechRecognizer()
        playChime(ToneGenerator.TONE_PROP_BEEP)  // audio cue: "I'm listening"
        transitionTo(ListeningState.ACTIVE_COMMAND)
        startCommandCycle(resumeContinuousAfter = continuousMode)
    }

    // ═══════════════════════════════════════════════════════════════════
    //  INTERNAL — COMMAND LISTENING CYCLE
    // ═══════════════════════════════════════════════════════════════════

    private fun startCommandCycle(resumeContinuousAfter: Boolean) {
        if (!SpeechRecognizer.isRecognitionAvailable(context)) {
            onError?.invoke("Speech recognition is not available on this device.")
            if (resumeContinuousAfter) rearmWakeWordCycle()
            return
        }

        destroySpeechRecognizer()

        speechRecognizer = SpeechRecognizer.createSpeechRecognizer(context).apply {
            setRecognitionListener(object : RecognitionListener {
                override fun onReadyForSpeech(params: Bundle?) {
                    Log.d(TAG, "VoiceCommandManager: [Command] Ready — say a command now.")
                }
                override fun onBeginningOfSpeech() {
                    Log.d(TAG, "VoiceCommandManager: [Command] User speaking.")
                }
                override fun onRmsChanged(rmsdB: Float) {}
                override fun onBufferReceived(buffer: ByteArray?) {}
                override fun onEndOfSpeech() {
                    Log.d(TAG, "VoiceCommandManager: [Command] User stopped speaking.")
                }

                override fun onError(error: Int) {
                    val message = when (error) {
                        SpeechRecognizer.ERROR_NO_MATCH -> "No command recognized. Try 'scan this' or 'scan the page'."
                        SpeechRecognizer.ERROR_SPEECH_TIMEOUT -> "Listening timed out. Say 'MessageGuard' to try again."
                        SpeechRecognizer.ERROR_AUDIO -> "Audio recording error."
                        else -> "Voice recognition error (code $error)"
                    }
                    Log.w(TAG, "VoiceCommandManager: [Command] error: $message")
                    onError?.invoke(message)
                    // Return to wake-word listening if continuous
                    if (resumeContinuousAfter && !stopRequested) {
                        transitionTo(ListeningState.IDLE_WAKEWORD)
                        rearmWakeWordCycle()
                    } else {
                        transitionTo(ListeningState.STOPPED)
                    }
                }

                override fun onResults(results: Bundle?) {
                    val matches = results?.getStringArrayList(SpeechRecognizer.RESULTS_RECOGNITION)
                    if (!matches.isNullOrEmpty()) {
                        val spokenText = matches[0].lowercase(Locale.ROOT).trim()
                        Log.d(TAG, "VoiceCommandManager: [Command] Recognized: '$spokenText'")
                        val command = parseCommand(spokenText)
                        onCommandRecognized?.invoke(command)
                    } else {
                        onError?.invoke("No voice command detected.")
                        if (resumeContinuousAfter && !stopRequested) {
                            transitionTo(ListeningState.IDLE_WAKEWORD)
                            rearmWakeWordCycle()
                        } else {
                            transitionTo(ListeningState.STOPPED)
                        }
                    }
                }

                override fun onPartialResults(partialResults: Bundle?) {}
                override fun onEvent(eventType: Int, params: Bundle?) {}
            })
        }

        val intent = createRecognizerIntent()
        try {
            speechRecognizer?.startListening(intent)
        } catch (e: Exception) {
            Log.e(TAG, "VoiceCommandManager: Failed to start command listener", e)
            onError?.invoke("Failed to start voice listener.")
            if (resumeContinuousAfter && !stopRequested) {
                transitionTo(ListeningState.IDLE_WAKEWORD)
                rearmWakeWordCycle()
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    //  LEGACY API — preserved for backward compat with long-press flow
    // ═══════════════════════════════════════════════════════════════════

    /** @deprecated Use startListeningForCommand() instead. */
    fun startListening() = startListeningForCommand()

    /** @deprecated Use stopContinuousListening() instead. */
    fun stopListening() {
        mainHandler.post {
            destroySpeechRecognizer()
            if (!continuousMode) {
                transitionTo(ListeningState.STOPPED)
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    //  PARSING — bilingual keyword matching
    // ═══════════════════════════════════════════════════════════════════

    private fun containsWakePhrase(text: String): Boolean {
        val matched = WAKE_PHRASES.firstOrNull { text.contains(it) }
        if (matched != null) {
            // Update flag: check if matched wake word contains Tamil characters (Unicode block 0x0B80-0x0BFF)
            detectedTamilMode = matched.any { it.code in 0x0B80..0x0BFF }
            Log.d(TAG, "VoiceCommandManager: matched wake phrase '$matched', detectedTamilMode=$detectedTamilMode")
        }
        return matched != null
    }

    private fun parseCommand(text: String): VoiceCommand {
        val hasFullScreenKeyword = FULL_SCREEN_KEYWORDS.any { text.contains(it) }
        val hasSelectionKeyword = SELECTION_KEYWORDS.any { text.contains(it) }

        // Update flag if command input contains Tamil characters
        val containsTamil = text.any { it.code in 0x0B80..0x0BFF }
        if (containsTamil) {
            detectedTamilMode = true
        }

        return when {
            hasFullScreenKeyword -> VoiceCommand.ScanPage
            hasSelectionKeyword -> VoiceCommand.ScanThis
            else -> VoiceCommand.Unknown(text)
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    //  AUDIO — tones & TTS
    // ═══════════════════════════════════════════════════════════════════

    fun playPreScanChime() {
        playChime(ToneGenerator.TONE_PROP_ACK)
    }

    fun playVerdictTone(verdict: ThreatVerdict) {
        val toneType = when (verdict) {
            ThreatVerdict.SAFE -> ToneGenerator.TONE_PROP_BEEP
            ThreatVerdict.WARNING -> ToneGenerator.TONE_PROP_NACK
            ThreatVerdict.DANGER -> ToneGenerator.TONE_SUP_ERROR
        }
        playChime(toneType)
    }

    fun speakVerdict(verdict: ThreatVerdict, reason: String) {
        if (!isTtsReady) {
            Log.w(TAG, "VoiceCommandManager: TTS not ready. Skipping spoken verdict.")
            return
        }

        val locale = if (detectedTamilMode) Locale("ta", "IN") else Locale.US
        var langResult = TextToSpeech.LANG_NOT_SUPPORTED
        try {
            langResult = textToSpeech?.setLanguage(locale) ?: TextToSpeech.LANG_NOT_SUPPORTED
        } catch (e: Exception) {
            Log.e(TAG, "VoiceCommandManager: Failed to set TTS language locale to $locale", e)
        }

        // Fallback to English if Tamil is missing or not supported on this device
        if (detectedTamilMode && (langResult == TextToSpeech.LANG_MISSING_DATA || langResult == TextToSpeech.LANG_NOT_SUPPORTED)) {
            Log.w(TAG, "VoiceCommandManager: Tamil TTS pack not installed or supported. Falling back to English announcements.")
            try {
                textToSpeech?.language = Locale.US
            } catch (_: Exception) {}

            val englishFallbackText = when (verdict) {
                ThreatVerdict.SAFE -> "Threat Vision Verdict: Safe. $reason"
                ThreatVerdict.WARNING -> "Threat Vision Warning. $reason"
                ThreatVerdict.DANGER -> "Alert! High threat danger detected. $reason"
            }
            textToSpeech?.speak(englishFallbackText, TextToSpeech.QUEUE_FLUSH, null, "ThreatVisionVerdictTTS")
            return
        }

        val spokenText = if (detectedTamilMode) {
            when (verdict) {
                ThreatVerdict.SAFE -> "மெசேஜ்கார்ட் முடிவு: பாதுகாப்பானது. $reason"
                ThreatVerdict.WARNING -> "மெசேஜ்கார்ட் எச்சரிக்கை: ஆபத்து சாத்தியம். $reason"
                ThreatVerdict.DANGER -> "ஆபத்து! அதிக அச்சுறுத்தல் கண்டறியப்பட்டது. $reason"
            }
        } else {
            when (verdict) {
                ThreatVerdict.SAFE -> "Threat Vision Verdict: Safe. $reason"
                ThreatVerdict.WARNING -> "Threat Vision Warning. $reason"
                ThreatVerdict.DANGER -> "Alert! High threat danger detected. $reason"
            }
        }
        textToSpeech?.speak(spokenText, TextToSpeech.QUEUE_FLUSH, null, "ThreatVisionVerdictTTS")
    }

    fun speakError(message: String) {
        if (!isTtsReady) {
            Log.w(TAG, "VoiceCommandManager: TTS not ready. Skipping spoken error.")
            return
        }

        val locale = if (detectedTamilMode) Locale("ta", "IN") else Locale.US
        var langResult = TextToSpeech.LANG_NOT_SUPPORTED
        try {
            langResult = textToSpeech?.setLanguage(locale) ?: TextToSpeech.LANG_NOT_SUPPORTED
        } catch (e: Exception) {
            Log.e(TAG, "VoiceCommandManager: Failed to set TTS language locale to $locale", e)
        }

        // Fallback to US English if Tamil TTS pack is not installed/supported
        if (detectedTamilMode && (langResult == TextToSpeech.LANG_MISSING_DATA || langResult == TextToSpeech.LANG_NOT_SUPPORTED)) {
            Log.w(TAG, "VoiceCommandManager: Tamil TTS pack not installed or supported. Falling back to English announcements.")
            try {
                textToSpeech?.language = Locale.US
            } catch (_: Exception) {}

            val englishFallbackText = when {
                message.contains("Scan failed", ignoreCase = true) -> "Scan failed. Please try again."
                message.contains("not active", ignoreCase = true) -> "Protection is not active. Please enable it first."
                message.contains("timed out", ignoreCase = true) -> "Listening timed out. Say MessageGuard to try again."
                else -> message
            }
            textToSpeech?.speak(englishFallbackText, TextToSpeech.QUEUE_FLUSH, null, "ThreatVisionErrorTTS")
            return
        }

        val spokenText = if (detectedTamilMode) {
            when {
                message.contains("Scan failed", ignoreCase = true) -> "ஸ்கேன் தோல்வியடைந்தது. மீண்டும் முயற்சிக்கவும்."
                message.contains("not active", ignoreCase = true) -> "பாதுகாப்பு செயலில் இல்லை. முதலில் அதை இயக்கவும்."
                message.contains("timed out", ignoreCase = true) -> "குரல் கேட்கும் நேரம் முடிந்தது. மீண்டும் முயற்சிக்கவும்."
                else -> "தோல்வி ஏற்பட்டது. மீண்டும் முயற்சிக்கவும்."
            }
        } else {
            message
        }
        textToSpeech?.speak(spokenText, TextToSpeech.QUEUE_FLUSH, null, "ThreatVisionErrorTTS")
    }

    private fun playChime(toneType: Int) {
        try {
            val toneGen = ToneGenerator(AudioManager.STREAM_NOTIFICATION, 80)
            toneGen.startTone(toneType, 200)
            mainHandler.postDelayed({ toneGen.release() }, 300)
        } catch (e: Exception) {
            Log.w(TAG, "VoiceCommandManager: Failed to play tone", e)
        }
    }

    // ═══════════════════════════════════════════════════════════════════
    //  HELPERS
    // ═══════════════════════════════════════════════════════════════════

    private fun createRecognizerIntent(): Intent {
        return Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH).apply {
            putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
            // Support both English and Tamil recognition
            putExtra(RecognizerIntent.EXTRA_LANGUAGE, "en-US")
            putExtra("android.speech.extra.EXTRA_ADDITIONAL_LANGUAGES", arrayOf("ta-IN"))
            putExtra(RecognizerIntent.EXTRA_PARTIAL_RESULTS, true)
            putExtra(RecognizerIntent.EXTRA_MAX_RESULTS, 3)
            // Request on-device processing when available
            putExtra(RecognizerIntent.EXTRA_PREFER_OFFLINE, true)
        }
    }

    private fun transitionTo(newState: ListeningState) {
        if (currentState == newState) return
        Log.d(TAG, "VoiceCommandManager: State transition: $currentState → $newState")
        currentState = newState
        onStateChanged?.invoke(newState)
    }

    private fun destroySpeechRecognizer() {
        try {
            speechRecognizer?.stopListening()
            speechRecognizer?.cancel()
            speechRecognizer?.destroy()
        } catch (e: Exception) {
            Log.w(TAG, "VoiceCommandManager: Error releasing SpeechRecognizer", e)
        } finally {
            speechRecognizer = null
        }
    }

    fun shutdown() {
        stopContinuousListening()
        mainHandler.post {
            textToSpeech?.stop()
            textToSpeech?.shutdown()
            textToSpeech = null
            isTtsReady = false
        }
    }
}

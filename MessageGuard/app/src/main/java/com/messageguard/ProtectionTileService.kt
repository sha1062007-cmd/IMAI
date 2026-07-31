package com.messageguard

import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.os.Build
import android.provider.Settings
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.annotation.RequiresApi
import com.messageguard.threatvision.domain.voice.VoiceCommandManager
import com.messageguard.threatvision.service.FloatingBubbleService
import com.messageguard.threatvision.service.MediaProjectionService

@RequiresApi(Build.VERSION_CODES.N)
class ProtectionTileService : TileService() {

    private lateinit var prefs: SharedPreferences

    override fun onCreate() {
        super.onCreate()
        prefs = getSharedPreferences(Constants.PREFS_NAME, Context.MODE_PRIVATE)
    }

    override fun onStartListening() {
        super.onStartListening()
        updateTileState()
    }

    override fun onClick() {
        super.onClick()
        val currentState = prefs.getBoolean(Constants.KEY_SERVICE_ENABLED, true)
        val newState = !currentState

        prefs.edit().putBoolean(Constants.KEY_SERVICE_ENABLED, newState).apply()

        if (newState) {
            if (Settings.canDrawOverlays(this)) {
                FloatingBubbleService.startService(this)
            }
            val voiceEnabled = prefs.getBoolean(Constants.KEY_VOICE_TRIGGER_ENABLED, false)
            if (voiceEnabled) {
                VoiceCommandManager.getInstance(this).startContinuousListening()
            }
        } else {
            FloatingBubbleService.stopService(this)
            stopService(Intent(this, MediaProjectionService::class.java))
            VoiceCommandManager.getInstance(this).stopContinuousListening()
        }

        updateTileState()
    }

    private fun updateTileState() {
        val qsTile = qsTile ?: return
        val isEnabled = prefs.getBoolean(Constants.KEY_SERVICE_ENABLED, true)

        qsTile.state = if (isEnabled) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        qsTile.label = if (isEnabled) "Protection ON" else "Protection OFF"
        qsTile.updateTile()
    }
}

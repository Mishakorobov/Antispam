package ru.antispam.app

import android.app.Application
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import ru.antispam.app.data.local.AppDatabase
import ru.antispam.app.privacy.ClipboardGuardManager
import ru.antispam.app.security.AntiTamperHelper
import ru.antispam.app.security.DynamicConfigManager
import ru.antispam.app.service.ProtectionStatusNotificationManager
import ru.antispam.app.worker.SyncPoolsWorker

class AntiSpamApplication : Application() {

    private val applicationScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    companion object {
        private const val TAG = "AntiSpamApp"
    }

    override fun onCreate() {
        super.onCreate()
        Log.i(TAG, "Starting AntiSpam Application...")

        // Phase 7.1: Verify application package integrity and anti-tampering
        val signatureResult = AntiTamperHelper.verifyAppSignature(this)
        if (!signatureResult.isSafe) {
            Log.e(TAG, "SECURITY ALERT: Application has been tampered with or re-signed! Status: ${signatureResult.status}")
        }

        // Phase 8.2: Start 2FA Clipboard shredder if enabled in preferences
        ClipboardGuardManager.updateStateFromPreferences(this)

        // Warm up Room database & restore verified DynamicConfig from metadata
        applicationScope.launch {
            try {
                val db = AppDatabase.getInstance(applicationContext)
                DynamicConfigManager.loadFromDatabase(db)
                val count = db.blockedPoolDao().getCount()
                Log.i(TAG, "Room Database ready. Active blocked pools: $count")
            } catch (e: Exception) {
                Log.e(TAG, "Error warming up local database: ${e.message}", e)
            }
        }

        // Schedule periodic background sync via WorkManager
        SyncPoolsWorker.schedulePeriodicSync(this)

        // Phase 12.2: Register live telephony listener for covert call forwarding detection
        ru.antispam.app.privacy.CallForwardingAuditor.registerTelephonyListener(this)

        // Show ongoing protection status card in notification shade
        ProtectionStatusNotificationManager.updateNotification(this)
    }
}

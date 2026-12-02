package ru.antispam.app.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import ru.antispam.app.data.local.AppDatabase
import ru.antispam.app.security.DynamicConfigManager
import ru.antispam.app.service.ProtectionStatusNotificationManager
import ru.antispam.app.worker.SyncPoolsWorker

class BootCompletedReceiver : BroadcastReceiver() {

    companion object {
        private const val TAG = "BootReceiver"
        private const val GO_ASYNC_TIMEOUT_MS = 8_000L
    }

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == Intent.ACTION_BOOT_COMPLETED ||
            intent.action == "android.intent.action.QUICKBOOT_POWERON"
        ) {
            Log.i(TAG, "Device boot completed. Pre-warming Room database and scheduling sync...")

            // Ensure background sync schedule is active and notification is posted
            SyncPoolsWorker.schedulePeriodicSync(context)
            ProtectionStatusNotificationManager.updateNotification(context)

            val pendingResult = goAsync()
            CoroutineScope(Dispatchers.IO).launch {
                try {
                    withTimeoutOrNull(GO_ASYNC_TIMEOUT_MS) {
                        val db = AppDatabase.getInstance(context)
                        DynamicConfigManager.loadFromDatabase(db)
                        val count = db.blockedPoolDao().getCount()
                        Log.i(TAG, "Room database pre-warmed successfully. Active pools: $count")
                    }
                } catch (e: Exception) {
                    Log.e(TAG, "Error during boot database warm-up: ${e.message}", e)
                } finally {
                    pendingResult.finish()
                }
            }
        }
    }
}

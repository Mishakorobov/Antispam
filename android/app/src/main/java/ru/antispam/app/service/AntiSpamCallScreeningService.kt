package ru.antispam.app.service

import android.net.Uri
import android.os.Build
import android.os.SystemClock
import android.telecom.Call
import android.telecom.CallScreeningService
import android.telecom.Connection
import android.telecom.TelecomManager
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import ru.antispam.app.data.local.AppDatabase
import ru.antispam.app.data.local.entity.BlockedCallRecordEntity
import ru.antispam.app.util.ContactLookupHelper
import ru.antispam.app.util.DeliveryModeManager
import ru.antispam.app.util.PhoneNormalizer
import ru.antispam.app.worker.SyncPoolsWorker

class AntiSpamCallScreeningService : CallScreeningService() {

    private val db by lazy { AppDatabase.getInstance(applicationContext) }
    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    companion object {
        private const val TAG = "AntiSpamScreener"
        private val auditScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

        internal fun isHiddenOrAnonymousCaller(
            rawNumber: String?,
            handlePresentation: Int
        ): Boolean {
            if (handlePresentation > 0 && handlePresentation != TelecomManager.PRESENTATION_ALLOWED) {
                return true
            }
            return PhoneNormalizer.isHiddenNumberToken(rawNumber)
        }

        internal fun shouldAllowBeforeVerificationFailure(
            isContact: Boolean,
            isLocalWhitelisted: Boolean,
            isEmergency: Boolean
        ): Boolean {
            return isContact || isLocalWhitelisted || isEmergency
        }

        internal fun shouldBlockPoolCategory(
            category: String?,
            blockSurveys: Boolean,
            blockFinancial: Boolean,
            blockSilent: Boolean
        ): Boolean {
            return when (category?.uppercase()) {
                "SURVEY" -> blockSurveys
                "FINANCIAL" -> blockFinancial
                "SILENT" -> blockSilent
                else -> true
            }
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        serviceScope.cancel()
    }

    override fun onScreenCall(callDetails: Call.Details) {
        val t0 = SystemClock.elapsedRealtimeNanos()
        if (callDetails.callDirection == Call.Details.DIRECTION_OUTGOING) {
            allowCall(callDetails)
            return
        }

        val rawHandle: Uri? = callDetails.handle
        val rawNumber = rawHandle?.schemeSpecificPart

        // Opportunistically sync if database has not updated in > 24 hours (bypasses aggressive OEM sleep)
        checkOpportunisticSync()

        val settingsPrefs = applicationContext.getSharedPreferences("antispam_settings", MODE_PRIVATE)
        val blockHiddenNumbers = settingsPrefs.getBoolean("block_hidden_numbers", true)
        if (blockHiddenNumbers && isHiddenOrAnonymousCaller(rawNumber, callDetails.handlePresentation)) {
            val durationMs = (SystemClock.elapsedRealtimeNanos() - t0) / 1_000_000.0
            if (DeliveryModeManager.isDeliveryModeActive(applicationContext)) {
                Log.i(TAG, "SILENCED (Hidden / Anonymous Caller during Delivery Mode): in ${"%.2f".format(durationMs)} ms")
                silenceCallForDelivery(
                    callDetails = callDetails,
                    phoneNumber = 0L,
                    rawNumber = rawNumber.orEmpty(),
                    formattedOverride = "Скрытый номер",
                    operator = "Без определителя",
                    category = "HIDDEN"
                )
            } else {
                Log.w(TAG, "BLOCKED (Hidden / Anonymous Caller, presentation=${callDetails.handlePresentation}): in ${"%.2f".format(durationMs)} ms")
                rejectCallHard(
                    callDetails = callDetails,
                    phoneNumber = 0L,
                    rawNumber = rawNumber.orEmpty(),
                    formattedOverride = "Скрытый номер",
                    operator = "Без определителя",
                    category = "HIDDEN",
                    reason = "BLOCKED_HIDDEN_NUMBER"
                )
            }
            return
        }

        val safeRawNumber = rawNumber.orEmpty()
        val normalizedNumber = PhoneNormalizer.normalize(safeRawNumber)
            ?: PhoneNormalizer.normalizeShortCode(safeRawNumber)

        serviceScope.launch {
            try {
                screenCallInternal(callDetails, safeRawNumber, normalizedNumber, t0)
            } catch (e: Throwable) {
                Log.e(TAG, "Unexpected error in screening call +$normalizedNumber: ${e.message}", e)
                allowCall(callDetails)
            }
        }
    }

    private fun screenCallInternal(
        callDetails: Call.Details,
        rawNumber: String,
        normalizedNumber: Long?,
        t0: Long
    ) {
        // Step 0: Always pass saved contacts, user's personal whitelist, and emergency numbers (112, 101-104)
        // BEFORE checking carrier EPVV/STIR verification status. Official banks/Gosuslugi are checked AFTER
        // verification so spoofed bank calls (VERIFICATION_STATUS_FAILED) are still caught.
        val isContact = ContactLookupHelper.isContact(contentResolver, rawNumber, normalizedNumber)
        val isLocalWhitelisted = normalizedNumber != null && db.localWhitelistDao().isWhitelisted(normalizedNumber)
        val isEmergency = normalizedNumber != null && ru.antispam.app.util.OfficialWhitelistRegistry.isEmergencyNumber(normalizedNumber)

        if (shouldAllowBeforeVerificationFailure(isContact, isLocalWhitelisted, isEmergency)) {
            val durationMs = (SystemClock.elapsedRealtimeNanos() - t0) / 1_000_000.0
            Log.d(TAG, "ALLOWED (Contact/Personal Whitelist/Emergency): $rawNumber in ${"%.2f".format(durationMs)} ms")
            allowCall(callDetails)
            return
        }

        // Step 1: Verification status check (Anti-Spoofing / ЕПВВ "Антифрод") for non-contact callers
        // If carrier signals caller ID was forged (including forged 900/Gosuslugi), block immediately
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            if (callDetails.callerNumberVerificationStatus == Connection.VERIFICATION_STATUS_FAILED) {
                val durationMs = (SystemClock.elapsedRealtimeNanos() - t0) / 1_000_000.0
                Log.w(TAG, "BLOCKED (Spoofed Caller ID / Verification Failed): $rawNumber in ${"%.2f".format(durationMs)} ms")
                rejectCallHard(
                    callDetails = callDetails,
                    phoneNumber = normalizedNumber ?: 0L,
                    rawNumber = rawNumber,
                    operator = null,
                    category = "SPOOFING",
                    reason = "SPOOFED_CALLER_ID"
                )
                return
            }
        }

        // Step 1.2: Official banks & government whitelist (after carrier anti-spoofing check)
        val isOfficialWhitelisted = normalizedNumber != null &&
            ru.antispam.app.util.OfficialWhitelistRegistry.isWhitelistedByEnabledGroup(
                applicationContext,
                normalizedNumber
            )
        if (isOfficialWhitelisted) {
            val durationMs = (SystemClock.elapsedRealtimeNanos() - t0) / 1_000_000.0
            Log.d(TAG, "ALLOWED (Official Whitelist): $rawNumber in ${"%.2f".format(durationMs)} ms")
            allowCall(callDetails)
            return
        }

        val isDeliveryMode = DeliveryModeManager.isDeliveryModeActive(applicationContext)

        // Step 1.5: VIP Mode ("Только контакты")
        // Hard-rejects any incoming call not in contacts (unless READ_CONTACTS is missing -> fail safe, or Delivery Mode -> silence)
        if (ru.antispam.app.util.VipModeManager.isVipModeActive(applicationContext)) {
            if (!ContactLookupHelper.hasContactsPermission(applicationContext)) {
                Log.w(TAG, "VIP Mode active but READ_CONTACTS permission missing; failing safe to standard spam-pool screening")
            } else if (isDeliveryMode) {
                val durationMs = (SystemClock.elapsedRealtimeNanos() - t0) / 1_000_000.0
                Log.i(TAG, "SILENCED (VIP Mode softened by Delivery Mode): $rawNumber in ${"%.2f".format(durationMs)} ms")
                silenceCallForDelivery(
                    callDetails = callDetails,
                    phoneNumber = normalizedNumber ?: 0L,
                    rawNumber = rawNumber,
                    operator = "Режим «Жду доставку»",
                    category = "VIP_MODE"
                )
                return
            } else {
                val durationMs = (SystemClock.elapsedRealtimeNanos() - t0) / 1_000_000.0
                Log.i(TAG, "BLOCKED (VIP Mode / Only Contacts Active): $rawNumber in ${"%.2f".format(durationMs)} ms")
                rejectCallHard(
                    callDetails = callDetails,
                    phoneNumber = normalizedNumber ?: 0L,
                    rawNumber = rawNumber,
                    operator = "Режим «Только контакты»",
                    category = "VIP_MODE",
                    reason = "BLOCKED_VIP_MODE"
                )
                return
            }
        }

        if (normalizedNumber == null) {
            allowCall(callDetails)
            return
        }

        // Step 1.6: Foreign +7 Filter (Kazakhstan / Abkhazia 6xx, 7xx)
        // Hard drop unrecognized cross-border calls while preserving saved contacts and whitelist
        if (ru.antispam.app.util.KazakhstanBlockManager.isBlockForeignPlus7Active(applicationContext) &&
            PhoneNormalizer.isKazakhstanOrForeignPlus7(normalizedNumber)
        ) {
            val durationMs = (SystemClock.elapsedRealtimeNanos() - t0) / 1_000_000.0
            Log.w(TAG, "BLOCKED (Foreign +7 / Kazakhstan): +$normalizedNumber in ${"%.2f".format(durationMs)} ms")
            rejectCallHard(
                callDetails = callDetails,
                phoneNumber = normalizedNumber,
                rawNumber = rawNumber,
                operator = "Казахстан (+7)",
                category = "FOREIGN_PLUS7",
                reason = "BLOCKED_FOREIGN_PLUS7"
            )
            return
        }

        // Step 2: High-speed O(log N) interval lookup in Room SQLite
        val pool = db.blockedPoolDao().getPoolForNumber(normalizedNumber)
        val durationMs = (SystemClock.elapsedRealtimeNanos() - t0) / 1_000_000.0

        if (pool != null) {
            val settingsPrefs = applicationContext.getSharedPreferences("antispam_settings", MODE_PRIVATE)
            val categoryBlocked = shouldBlockPoolCategory(
                category = pool.category,
                blockSurveys = settingsPrefs.getBoolean("block_surveys", true),
                blockFinancial = settingsPrefs.getBoolean("block_financial", true),
                blockSilent = settingsPrefs.getBoolean("block_silent", true)
            )
            if (!categoryBlocked) {
                Log.d(TAG, "ALLOWED (Category ${pool.category} disabled in settings): +$normalizedNumber in ${"%.2f".format(durationMs)} ms")
                allowCall(callDetails)
                return
            }

            if (isDeliveryMode) {
                // Courier / Delivery mode: mute ringer (quiet call) but do not reject
                // Allows couriers and taxi drivers on virtual PBX to connect
                Log.i(TAG, "SILENCED (Delivery Mode Active): +$normalizedNumber in ${"%.2f".format(durationMs)} ms")
                silenceCallForDelivery(
                    callDetails = callDetails,
                    phoneNumber = normalizedNumber,
                    rawNumber = rawNumber,
                    operator = pool.operator,
                    category = pool.category
                )
            } else {
                // Standard mode: hard reject
                Log.i(TAG, "BLOCKED (Spam Pool Match): +$normalizedNumber in ${"%.2f".format(durationMs)} ms")
                rejectCallHard(
                    callDetails = callDetails,
                    phoneNumber = normalizedNumber,
                    rawNumber = rawNumber,
                    operator = pool.operator,
                    category = pool.category,
                    reason = "SPAM_POOL"
                )
            }
        } else {
            Log.d(TAG, "ALLOWED (Clean Number): +$normalizedNumber in ${"%.2f".format(durationMs)} ms")
            allowCall(callDetails)
        }
    }

    private fun silenceCallForDelivery(
        callDetails: Call.Details,
        phoneNumber: Long,
        rawNumber: String,
        formattedOverride: String? = null,
        operator: String?,
        category: String?
    ) {
        recordBlockedCall(
            phoneNumber = phoneNumber,
            rawNumber = rawNumber,
            formattedOverride = formattedOverride,
            operator = operator,
            category = category,
            reason = "SILENCED_DELIVERY"
        )
        val response = CallResponse.Builder()
            .setDisallowCall(false)     // Allow call to come through
            .setSilenceCall(true)       // Mute the ringer sound
            .setSkipNotification(false) // Keep visual incoming call screen visible
            .setSkipCallLog(false)
            .build()
        respondToCall(callDetails, response)
    }

    private fun rejectCallHard(
        callDetails: Call.Details,
        phoneNumber: Long,
        rawNumber: String,
        formattedOverride: String? = null,
        operator: String?,
        category: String?,
        reason: String
    ) {
        recordBlockedCall(
            phoneNumber = phoneNumber,
            rawNumber = rawNumber,
            formattedOverride = formattedOverride,
            operator = operator,
            category = category,
            reason = reason
        )
        val response = CallResponse.Builder()
            .setDisallowCall(true)      // Intercept and prevent call ringing
            .setRejectCall(true)        // Reject the incoming call
            .setSkipCallLog(false)      // Keep visible entry in call log for user transparency
            .setSkipNotification(true)  // Do not play ringtone or wake up screen
            .build()
        respondToCall(callDetails, response)
    }

    private fun allowCall(callDetails: Call.Details) {
        val response = CallResponse.Builder().build()
        respondToCall(callDetails, response)
    }

    private fun recordBlockedCall(
        phoneNumber: Long,
        rawNumber: String,
        formattedOverride: String? = null,
        operator: String?,
        category: String?,
        reason: String
    ) {
        val appContext = applicationContext
        val localDb = db
        auditScope.launch {
            try {
                localDb.blockedCallRecordDao().insert(
                    BlockedCallRecordEntity(
                        phoneNumber = phoneNumber,
                        formattedNumber = formattedOverride ?: PhoneNormalizer.formatPretty(rawNumber),
                        operatorName = operator,
                        category = category,
                        blockReason = reason,
                        timestamp = System.currentTimeMillis()
                    )
                )
                // Refresh persistent protection notification counter in shade
                ProtectionStatusNotificationManager.updateNotification(appContext)
            } catch (e: Exception) {
                Log.e(TAG, "Failed to record blocked call in audit log: ${e.message}")
            }
        }
    }

    private fun checkOpportunisticSync() {
        serviceScope.launch {
            try {
                val lastSync = db.syncMetadataDao().getValueLong("last_sync_timestamp") ?: 0L
                val now = System.currentTimeMillis()
                if (now - lastSync > 24 * 3600 * 1000L) {
                    Log.i(TAG, "Database is > 24 hours stale. Enqueueing opportunistic sync...")
                    SyncPoolsWorker.triggerOpportunisticSync(applicationContext)
                }
            } catch (_: Exception) {}
        }
    }
}

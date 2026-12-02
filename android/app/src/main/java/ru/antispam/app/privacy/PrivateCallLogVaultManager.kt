package ru.antispam.app.privacy

import android.content.ContentResolver
import android.content.Context
import android.database.ContentObserver
import android.os.Handler
import android.os.Looper
import android.provider.CallLog
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ru.antispam.app.data.local.AppDatabase
import ru.antispam.app.data.local.entity.VaultCallRecordEntity
import ru.antispam.app.util.ContactLookupHelper
import ru.antispam.app.util.OfficialWhitelistRegistry
import ru.antispam.app.util.PhoneNormalizer
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * PrivateCallLogVaultManager: Incognito Call History Vault.
 * Protects users from social graph harvesting and call metadata profiling
 * by super-apps and messengers (e.g. MAX, aggressive banking/ad SDKs) that read CallLog.Calls.
 * When enabled, moves sensitive call logs from the public Android system CallLog
 * into AntiSpam's private, encrypted Room database.
 *
 * Phase 6.1 (Race Condition Elimination):
 * Eliminates the Android TelephonyProvider asynchronous insertion race condition:
 * Android writes completed calls to CallLog.Calls 300ms–1500ms AFTER TelephonyManager.EXTRA_STATE_IDLE.
 * Uses a dual-layer strategy:
 * 1. Short-lived ContentObserver on CallLog.Calls.CONTENT_URI (3500ms timeout).
 * 2. Multi-stage scheduled retry sweeps (+400ms, +1000ms, +2200ms) with Room DB state synchronization.
 */
object PrivateCallLogVaultManager {

    private const val TAG = "CallLogVault"
    private const val PREFS_NAME = "antispam_privacy_prefs"
    private const val KEY_VAULT_ENABLED = "call_incognito_vault_enabled"
    const val KEY_VAULT_EXCLUDE_TRUSTED = "vault_exclude_trusted"

    // Multi-stage retry delays for catching asynchronous system write
    val RETRY_DELAYS_MS = listOf(400L, 1000L, 2200L)
    const val OBSERVER_TIMEOUT_MS = 3500L
    private val vaultScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    fun isVaultEnabled(context: Context): Boolean {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_VAULT_ENABLED, false)
    }

    fun setVaultEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_VAULT_ENABLED, enabled)
            .apply()
        Log.i(TAG, "Private Call Log Vault enabled = $enabled")
    }

    fun isExcludeTrustedEnabled(context: Context): Boolean {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_VAULT_EXCLUDE_TRUSTED, true)
    }

    fun setExcludeTrustedEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_VAULT_EXCLUDE_TRUSTED, enabled)
            .apply()
    }

    internal fun shouldSkipVaultForCall(
        excludeTrusted: Boolean,
        isContact: Boolean,
        isLocalWhitelisted: Boolean,
        isOfficialWhitelisted: Boolean,
        wasBlockedAsSpam: Boolean
    ): Boolean {
        if (wasBlockedAsSpam) return true
        if (excludeTrusted && (isContact || isLocalWhitelisted || isOfficialWhitelisted)) return true
        return false
    }

    /**
     * Builds selection query and arguments matching raw, international, and local national variations
     * of the phone number within the given time window.
     */
    fun buildDeleteSelection(rawNumber: String, normalized: Long, minDate: Long): Pair<String, Array<String>> {
        val numbers = linkedSetOf<String>()
        if (rawNumber.isNotBlank()) {
            numbers.add(rawNumber.trim())
        }
        val normStr = normalized.toString()
        numbers.add(normStr)
        numbers.add("+$normStr")
        if (normStr.length == 11 && (normStr.startsWith("7") || normStr.startsWith("8"))) {
            val tail = normStr.substring(1)
            numbers.add("8$tail")
            numbers.add("+7$tail")
            numbers.add("7$tail")
        }

        val placeholders = numbers.joinToString(",") { "?" }
        val selection = "${CallLog.Calls.NUMBER} IN ($placeholders) AND ${CallLog.Calls.DATE} >= ?"
        val args = (numbers + minDate.toString()).toTypedArray()
        return Pair(selection, args)
    }

    internal fun computeScrubMinDateMs(endTimestampMs: Long, durationSeconds: Int): Long {
        val callDurationMs = durationSeconds.coerceAtLeast(0) * 1000L
        return endTimestampMs - callDurationMs - 120_000L
    }

    /**
     * Attempts a single deletion pass from CallLog.Calls, preserving blocked spam entries
     * and falling back to normalized number matching so formatted OEM strings are always caught.
     */
    fun executeScrubPass(
        contentResolver: ContentResolver,
        rawNumber: String,
        normalized: Long,
        timestamp: Long,
        durationSeconds: Int = 0
    ): Int {
        return try {
            val minDate = computeScrubMinDateMs(timestamp, durationSeconds)
            val (baseSelection, baseArgs) = buildDeleteSelection(rawNumber, normalized, minDate)
            val selectionWithType = "($baseSelection) AND ${CallLog.Calls.TYPE} != ${CallLog.Calls.BLOCKED_TYPE}"
            var deleted = contentResolver.delete(CallLog.Calls.CONTENT_URI, selectionWithType, baseArgs)

            // Fallback: scan recent rows in case OEM dialer stored formatting like "+7 (999) 123-45-67"
            if (deleted == 0) {
                val idsToDelete = mutableListOf<String>()
                contentResolver.query(
                    CallLog.Calls.CONTENT_URI,
                    arrayOf(CallLog.Calls._ID, CallLog.Calls.NUMBER, CallLog.Calls.TYPE),
                    "${CallLog.Calls.DATE} >= ?",
                    arrayOf(minDate.toString()),
                    "${CallLog.Calls.DATE} DESC"
                )?.use { cursor ->
                    val idIdx = cursor.getColumnIndex(CallLog.Calls._ID)
                    val numIdx = cursor.getColumnIndex(CallLog.Calls.NUMBER)
                    val typeIdx = cursor.getColumnIndex(CallLog.Calls.TYPE)
                    var inspected = 0
                    while (cursor.moveToNext() && inspected < 20) {
                        inspected++
                        val rowType = if (typeIdx >= 0) cursor.getInt(typeIdx) else 0
                        if (rowType == CallLog.Calls.BLOCKED_TYPE) continue
                        val rowNum = if (numIdx >= 0) cursor.getString(numIdx) else null
                        val rowNorm = PhoneNormalizer.normalize(rowNum)
                        if ((rowNorm != null && rowNorm == normalized) ||
                            (!rowNum.isNullOrBlank() && rowNum.trim() == rawNumber.trim())
                        ) {
                            if (idIdx >= 0) {
                                idsToDelete.add(cursor.getLong(idIdx).toString())
                            }
                        }
                    }
                }
                if (idsToDelete.isNotEmpty()) {
                    val idPlaceholders = idsToDelete.joinToString(",") { "?" }
                    deleted = contentResolver.delete(
                        CallLog.Calls.CONTENT_URI,
                        "${CallLog.Calls._ID} IN ($idPlaceholders)",
                        idsToDelete.toTypedArray()
                    )
                }
            }

            if (deleted > 0) {
                Log.i(TAG, "Scrubbed $deleted row(s) from CallLog for $rawNumber (norm: $normalized)")
            }
            deleted
        } catch (e: SecurityException) {
            Log.w(TAG, "WRITE_CALL_LOG not granted: ${e.message}")
            0
        } catch (e: Exception) {
            Log.e(TAG, "Error executing CallLog scrub: ${e.message}")
            0
        }
    }

    /**
     * Archives a completed call into the private database vault
     * and awaits async CallLog scrubbing within the receiver window to prevent missed scrubs.
     */
    suspend fun archiveAndScrubCall(
        context: Context,
        rawNumber: String,
        isIncoming: Boolean,
        durationSeconds: Int,
        timestamp: Long = System.currentTimeMillis(),
        wasBlockedAsSpam: Boolean = false
    ): Boolean = withContext(Dispatchers.IO) {
        if (!isVaultEnabled(context)) {
            return@withContext false
        }

        val normalized = PhoneNormalizer.normalize(rawNumber) ?: return@withContext false
        val db = AppDatabase.getInstance(context)

        val excludeTrusted = isExcludeTrustedEnabled(context)
        val isContact = ContactLookupHelper.isContact(context.contentResolver, rawNumber, normalized)
        val isLocalWhitelisted = db.localWhitelistDao().isWhitelisted(normalized)
        val isOfficialWhitelisted = OfficialWhitelistRegistry.isWhitelistedByEnabledGroup(context, normalized)

        if (shouldSkipVaultForCall(excludeTrusted, isContact, isLocalWhitelisted, isOfficialWhitelisted, wasBlockedAsSpam)) {
            Log.i(TAG, "Skipping Vault archive/scrub for +$normalized (blocked=$wasBlockedAsSpam, contact=$isContact, whitelist=${isLocalWhitelisted || isOfficialWhitelisted})")
            return@withContext false
        }

        val contactName = ContactLookupHelper.getContactDisplayName(context.contentResolver, rawNumber, normalized)

        val callType = when {
            !isIncoming -> 2 // OUTGOING
            durationSeconds > 0 -> 1 // INCOMING
            else -> 3 // MISSED
        }

        // 1. Initial immediate scrub pass
        val initialDeleted = executeScrubPass(context.contentResolver, rawNumber, normalized, timestamp, durationSeconds)
        val scrubbedInitial = initialDeleted > 0

        // 2. Insert into private Room database vault immediately
        val record = VaultCallRecordEntity(
            phoneNumber = normalized,
            formattedNumber = PhoneNormalizer.formatRussian(normalized),
            callerName = contactName,
            callType = callType,
            timestamp = timestamp,
            durationSeconds = durationSeconds,
            isScrubbedFromSystem = scrubbedInitial
        )

        val recordId = db.privateCallLogDao().insertRecord(record)
        Log.i(TAG, "Call archived in vault (ID: $recordId, +$normalized, initialScrubbed=$scrubbedInitial)")

        // 3. Await race-condition scrub sweeps (completes early once scrubbed, or up to OBSERVER_TIMEOUT_MS)
        if (!scrubbedInitial) {
            awaitAntiRaceConditionSweeps(
                context = context.applicationContext ?: context,
                recordId = recordId,
                rawNumber = rawNumber,
                normalized = normalized,
                timestamp = timestamp,
                durationSeconds = durationSeconds,
                alreadyScrubbed = false
            )
        }

        return@withContext true
    }

    /**
     * Schedules a ContentObserver and multi-stage coroutine sweeps (non-suspending wrapper).
     */
    fun scheduleAntiRaceConditionSweeps(
        context: Context,
        recordId: Long,
        rawNumber: String,
        normalized: Long,
        timestamp: Long,
        alreadyScrubbed: Boolean,
        coroutineScope: CoroutineScope = vaultScope,
        durationSeconds: Int = 0
    ) {
        coroutineScope.launch {
            awaitAntiRaceConditionSweeps(
                context = context,
                recordId = recordId,
                rawNumber = rawNumber,
                normalized = normalized,
                timestamp = timestamp,
                durationSeconds = durationSeconds,
                alreadyScrubbed = alreadyScrubbed
            )
        }
    }

    private suspend fun awaitAntiRaceConditionSweeps(
        context: Context,
        recordId: Long,
        rawNumber: String,
        normalized: Long,
        timestamp: Long,
        durationSeconds: Int = 0,
        alreadyScrubbed: Boolean
    ) = coroutineScope {
        val scrubbedFlag = AtomicBoolean(alreadyScrubbed)
        val isObserverActive = AtomicBoolean(true)
        val observerPassInFlight = AtomicBoolean(false)
        val activeObserverJob = AtomicReference<Job?>(null)

        // A. Register short-lived ContentObserver (Layer 1)
        var observer: ContentObserver? = null
        try {
            val handler = Handler(Looper.getMainLooper())
            observer = object : ContentObserver(handler) {
                override fun onChange(selfChange: Boolean) {
                    super.onChange(selfChange)
                    if (!isObserverActive.get() || scrubbedFlag.get()) return
                    if (!observerPassInFlight.compareAndSet(false, true)) return
                    activeObserverJob.set(
                        launch(Dispatchers.IO) {
                            try {
                                val deleted = executeScrubPass(context.contentResolver, rawNumber, normalized, timestamp, durationSeconds)
                                if (deleted > 0) {
                                    scrubbedFlag.set(true)
                                    updateRoomStatus(context, recordId, true)
                                }
                            } finally {
                                observerPassInFlight.set(false)
                            }
                        }
                    )
                }
            }
            context.contentResolver.registerContentObserver(CallLog.Calls.CONTENT_URI, true, observer)
        } catch (e: Exception) {
            Log.w(TAG, "Could not register ContentObserver: ${e.message}")
        }

        // B. Staged delayed retry sweeps (Layer 2) with early exit once scrubbed
        try {
            var elapsed = 0L
            for (delayMs in RETRY_DELAYS_MS) {
                if (scrubbedFlag.get()) break
                delay(delayMs)
                elapsed += delayMs
                if (scrubbedFlag.get()) break
                val deleted = executeScrubPass(context.contentResolver, rawNumber, normalized, timestamp, durationSeconds)
                if (deleted > 0) {
                    scrubbedFlag.set(true)
                    updateRoomStatus(context, recordId, true)
                    break
                }
            }

            if (!scrubbedFlag.get()) {
                val remainingTimeout = OBSERVER_TIMEOUT_MS - elapsed
                if (remainingTimeout > 0) {
                    delay(remainingTimeout)
                    val deleted = executeScrubPass(context.contentResolver, rawNumber, normalized, timestamp, durationSeconds)
                    if (deleted > 0) {
                        scrubbedFlag.set(true)
                        updateRoomStatus(context, recordId, true)
                    }
                }
            }
        } finally {
            isObserverActive.set(false)
            observer?.let { obs ->
                try {
                    context.contentResolver.unregisterContentObserver(obs)
                } catch (e: Exception) {
                    Log.w(TAG, "Error unregistering ContentObserver: ${e.message}")
                }
            }
            activeObserverJob.get()?.join()
            Log.d(TAG, "Anti-race condition sweep cycle completed for record $recordId (Scrubbed: ${scrubbedFlag.get()})")
        }
    }

    private suspend fun updateRoomStatus(context: Context, recordId: Long, scrubbed: Boolean) = withContext(Dispatchers.IO) {
        try {
            val db = AppDatabase.getInstance(context)
            db.privateCallLogDao().updateScrubbedStatus(recordId, scrubbed)
            Log.d(TAG, "Updated vault record $recordId isScrubbedFromSystem -> $scrubbed")
        } catch (e: Exception) {
            Log.e(TAG, "Error updating Room status for record $recordId: ${e.message}")
        }
    }
}

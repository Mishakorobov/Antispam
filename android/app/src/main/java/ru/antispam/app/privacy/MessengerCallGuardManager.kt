package ru.antispam.app.privacy

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings
import android.util.Log
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import ru.antispam.app.data.local.AppDatabase
import ru.antispam.app.data.local.entity.BlockedCallRecordEntity
import ru.antispam.app.service.ProtectionStatusNotificationManager
import ru.antispam.app.util.ContactLookupHelper
import ru.antispam.app.util.KazakhstanBlockManager
import ru.antispam.app.util.OfficialWhitelistRegistry
import ru.antispam.app.util.PhoneNormalizer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

enum class MessengerGuardMode(val title: String, val subtitle: String) {
    BLOCK_UNKNOWN(
        title = "Только контакты (макс. защита)",
        subtitle = "Отклонять все звонки в мессенджерах от людей, которых нет в вашей телефонной книге"
    ),
    BLOCK_SPAM_ONLY(
        title = "Спам-база и самозванцы",
        subtitle = "Сбрасывать номера из спам-базы и звонящих под видом Соцфонда/Госуслуг/банка; о прочих предупреждать"
    ),
    WARN_ONLY(
        title = "Только предупреждать",
        subtitle = "Не сбрасывать звонок автоматически, но включать тревожную подсказку на экране"
    );

    companion object {
        fun fromString(value: String?): MessengerGuardMode {
            return entries.firstOrNull { it.name.equals(value, ignoreCase = true) } ?: BLOCK_UNKNOWN
        }
    }
}

enum class MessengerCallDecision {
    ALLOW,
    BLOCK,
    WARN
}

data class MessengerCallEvaluation(
    val decision: MessengerCallDecision,
    val messengerName: String,
    val callerLabel: String,
    val extractedPhone: Long?,
    val reasonCode: String,
    val humanReason: String
)

data class PendingScreenReject(
    val evaluation: MessengerCallEvaluation,
    val armedAtMs: Long = System.currentTimeMillis()
)

/**
 * MessengerCallGuardManager: Coordinates call screening and anti-fraud alerts inside VoIP messengers
 * (MAX, Telegram, WhatsApp, Viber, VK, OK, Telemost) via NotificationListenerService and optional AccessibilityService.
 */
object MessengerCallGuardManager {

    private const val TAG = "MessengerCallGuard"
    private const val PREFS_NAME = "antispam_privacy_prefs"
    private const val CHANNEL_ID = "antispam_messenger_guard_channel"
    private const val BLOCKED_NOTIF_BASE_ID = 9210
    private const val WARNING_NOTIF_ID = 9202

    const val KEY_MESSENGER_GUARD_ENABLED = "messenger_call_guard_enabled"
    const val KEY_MESSENGER_GUARD_MODE = "messenger_call_guard_mode"

    private const val PENDING_REJECT_TTL_MS = 5_000L
    private const val RECENT_EVENT_DEDUP_MS = 4_000L

    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val pendingScreenRejects = ConcurrentHashMap<String, PendingScreenReject>()
    private val recentProcessedNotifications = ConcurrentHashMap<String, Long>()
    private val blockedNotifSequence = AtomicInteger(0)

    val SUPPORTED_MESSENGERS: Map<String, String> = mapOf(
        "ru.oneme.app" to "MAX",
        "ru.vk.max" to "MAX",
        "com.vkontakte.android" to "ВКонтакте",
        "com.vk.im" to "VK Мессенджер",
        "org.telegram.messenger" to "Telegram",
        "org.telegram.messenger.web" to "Telegram",
        "org.thunderdog.challegram" to "Telegram X",
        "tw.nekomimi.nekogram" to "Nekogram",
        "com.whatsapp" to "WhatsApp",
        "com.whatsapp.w4b" to "WhatsApp Business",
        "com.viber.voip" to "Viber",
        "ru.ok.android" to "Одноклассники",
        "ru.yandex.telemost" to "Яндекс Телемост",
        "com.imo.android.imoim" to "imo",
        "org.thoughtcrime.securesms" to "Signal"
    )

    val SYSTEM_DIALER_EXCLUSIONS = setOf(
        "android",
        "com.android.phone",
        "com.android.server.telecom",
        "com.android.dialer",
        "com.google.android.dialer",
        "com.samsung.android.dialer",
        "com.android.incallui",
        "com.samsung.android.incallui"
    )

    private val NON_CALL_NOTIFICATION_CATEGORIES = setOf(
        Notification.CATEGORY_MESSAGE,
        Notification.CATEGORY_SOCIAL,
        Notification.CATEGORY_STATUS,
        Notification.CATEGORY_REMINDER,
        Notification.CATEGORY_EVENT,
        Notification.CATEGORY_EMAIL,
        Notification.CATEGORY_PROGRESS,
        Notification.CATEGORY_PROMO,
        Notification.CATEGORY_RECOMMENDATION
    )

    private val MISSED_OR_ENDED_MARKERS = listOf(
        "пропущ", "непринят", "завершен", "завершён", "отклонен", "отклонён",
        "missed", "ended", "declined", "call back", "перезвонить"
    )

    private val OUTGOING_OR_ONGOING_CALL_MARKERS = listOf(
        "исходящ", "outgoing", "набор номера", "calling", "соединен", "connecting",
        "текущий вызов", "ongoing call", "active call", "длительность", "разговор"
    )

    private val INCOMING_CALL_MARKERS = listOf(
        "входящий звонок", "входящий вызов", "входящий аудиозвонок", "входящий видеозвонок",
        "звонит вам", "приглашает в звонок",
        "incoming call", "incoming voice call", "incoming video call", "is calling you", "ringing"
    )

    private val CALL_DURATION_TIMER_REGEX = Regex("""\b\d{1,2}:\d{2}\b""")

    private val FRAUD_IMPERSONATION_KEYWORDS = listOf(
        "соцстрах", "соцфонд", "соцзащит", "сфр", "пфр", "пенси",
        "госуслуг", "gosuslugi", "мфц", "фнс", "налог", "омс", "снилс",
        "центробанк", "цб рф", "фсб", "мвд", "полиц", "следствен",
        "служба безопасности", "техподдержк", "поддержк", "энергосбыт", "почта россии"
    )

    private val PHONE_CANDIDATE_REGEX = Regex("""(?:\+?7|8)[\s\-()]*\d[\d\s\-()]{8,14}""")

    fun isGuardEnabled(context: Context): Boolean {
        return context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getBoolean(KEY_MESSENGER_GUARD_ENABLED, true)
    }

    fun setGuardEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_MESSENGER_GUARD_ENABLED, enabled)
            .apply()
    }

    fun getGuardMode(context: Context): MessengerGuardMode {
        val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .getString(KEY_MESSENGER_GUARD_MODE, MessengerGuardMode.BLOCK_UNKNOWN.name)
        return MessengerGuardMode.fromString(raw)
    }

    fun setGuardMode(context: Context, mode: MessengerGuardMode) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .putString(KEY_MESSENGER_GUARD_MODE, mode.name)
            .apply()
    }

    fun isNotificationAccessEnabled(context: Context): Boolean {
        return try {
            val raw = Settings.Secure.getString(
                context.contentResolver,
                NotificationListenerAuditor.SETTING_ENABLED_LISTENERS
            )
            val expected = ComponentName(context, MessengerCallGuardService::class.java)
            NotificationListenerAuditor.parseEnabledListeners(raw).any { (pkg, cls) ->
                pkg.equals(expected.packageName, ignoreCase = true) &&
                    (cls.isBlank() || cls == expected.className || cls == ".${expected.className.substringAfterLast('.')}")
            }
        } catch (_: Exception) {
            false
        }
    }

    fun isAccessibilityAccessEnabled(context: Context): Boolean {
        return try {
            val masterEnabled = Settings.Secure.getInt(
                context.contentResolver,
                Settings.Secure.ACCESSIBILITY_ENABLED,
                0
            ) == 1
            if (!masterEnabled) return false

            val raw = Settings.Secure.getString(
                context.contentResolver,
                AccessibilityAuditor.SETTING_ENABLED_ACCESSIBILITY_SERVICES
            )
            val expected = ComponentName(context, MessengerAccessibilityGuardService::class.java)
            AccessibilityAuditor.parseEnabledServices(raw).any { (pkg, cls) ->
                pkg.equals(expected.packageName, ignoreCase = true) &&
                    (cls.isBlank() || cls == expected.className || cls == ".${expected.className.substringAfterLast('.')}")
            }
        } catch (_: Exception) {
            false
        }
    }

    fun openNotificationAccessSettings(context: Context) {
        try {
            val intent = Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
        } catch (_: Exception) {}
    }

    fun openAccessibilitySettings(context: Context) {
        try {
            val intent = Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
        } catch (_: Exception) {}
    }

    fun getMessengerDisplayName(packageName: String): String {
        return SUPPORTED_MESSENGERS[packageName.lowercase()] ?: packageName
    }

    internal fun detectIncomingMessengerCall(
        packageName: String,
        category: String?,
        flags: Int = 0,
        title: String?,
        text: String?,
        hasAnswerAction: Boolean = false,
        hasDeclineAction: Boolean = false,
        hasHangUpOnlyIntent: Boolean = false
    ): Boolean {
        if ((flags and Notification.FLAG_GROUP_SUMMARY) != 0) return false
        val lowerPkg = packageName.lowercase()
        if (lowerPkg in SYSTEM_DIALER_EXCLUSIONS) return false
        if (category in NON_CALL_NOTIFICATION_CATEGORIES) return false
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            category == Notification.CATEGORY_MISSED_CALL
        ) {
            return false
        }

        if (hasHangUpOnlyIntent && !hasAnswerAction && !hasDeclineAction) {
            return false
        }

        val combined = "${title.orEmpty()} ${text.orEmpty()}".lowercase()
        val hasCallActionPair = hasAnswerAction && hasDeclineAction

        val looksMissedOrEnded = MISSED_OR_ENDED_MARKERS.any { combined.contains(it) }
        if (looksMissedOrEnded && !hasCallActionPair) {
            return false
        }

        val looksOutgoingOrOngoing = OUTGOING_OR_ONGOING_CALL_MARKERS.any { combined.contains(it) } ||
            CALL_DURATION_TIMER_REGEX.containsMatchIn(combined)
        if (looksOutgoingOrOngoing && !hasAnswerAction) {
            return false
        }

        if (category == Notification.CATEGORY_CALL) {
            if (hasAnswerAction || hasDeclineAction) return true
            return INCOMING_CALL_MARKERS.any { combined.contains(it) }
        }

        if (lowerPkg in SUPPORTED_MESSENGERS) {
            if (hasCallActionPair) return true
            return INCOMING_CALL_MARKERS.any { combined.contains(it) }
        }

        return false
    }

    internal fun extractPhoneNumber(title: String?, text: String?): Long? {
        val combined = "${title.orEmpty()} ${text.orEmpty()}"
        val direct = PhoneNormalizer.normalize(title) ?: PhoneNormalizer.normalize(text)
        if (direct != null) return direct

        val match = PHONE_CANDIDATE_REGEX.find(combined) ?: return null
        return PhoneNormalizer.normalize(match.value)
    }

    internal fun hasFraudImpersonationMarkers(title: String?, text: String?): Boolean {
        val combined = "${title.orEmpty()} ${text.orEmpty()}".lowercase()
        return FRAUD_IMPERSONATION_KEYWORDS.any { combined.contains(it) }
    }

    internal fun evaluateIncomingCallPolicy(
        mode: MessengerGuardMode,
        messengerName: String,
        callerLabel: String,
        extractedPhone: Long?,
        isContact: Boolean,
        isWhitelisted: Boolean,
        isBlockedPool: Boolean,
        isForeignPlus7: Boolean,
        hasFraudKeywords: Boolean
    ): MessengerCallEvaluation {
        if (isContact || isWhitelisted) {
            return MessengerCallEvaluation(
                decision = MessengerCallDecision.ALLOW,
                messengerName = messengerName,
                callerLabel = callerLabel,
                extractedPhone = extractedPhone,
                reasonCode = "TRUSTED_CONTACT",
                humanReason = "Контакт или доверенный номер"
            )
        }

        if (hasFraudKeywords) {
            return MessengerCallEvaluation(
                decision = if (mode == MessengerGuardMode.WARN_ONLY) MessengerCallDecision.WARN else MessengerCallDecision.BLOCK,
                messengerName = messengerName,
                callerLabel = callerLabel,
                extractedPhone = extractedPhone,
                reasonCode = "MESSENGER_FRAUD_IMPERSONATION",
                humanReason = "Подозрительное имя абонента в $messengerName (маскировка под ведомство/банк)"
            )
        }

        if (isBlockedPool) {
            return MessengerCallEvaluation(
                decision = if (mode == MessengerGuardMode.WARN_ONLY) MessengerCallDecision.WARN else MessengerCallDecision.BLOCK,
                messengerName = messengerName,
                callerLabel = callerLabel,
                extractedPhone = extractedPhone,
                reasonCode = "MESSENGER_SPAM_POOL",
                humanReason = "Номер из спам-базы звонит через $messengerName"
            )
        }

        if (isForeignPlus7) {
            return MessengerCallEvaluation(
                decision = if (mode == MessengerGuardMode.WARN_ONLY) MessengerCallDecision.WARN else MessengerCallDecision.BLOCK,
                messengerName = messengerName,
                callerLabel = callerLabel,
                extractedPhone = extractedPhone,
                reasonCode = "MESSENGER_FOREIGN_PLUS7",
                humanReason = "Зарубежный номер +7 в $messengerName"
            )
        }

        val decision = when (mode) {
            MessengerGuardMode.BLOCK_UNKNOWN -> MessengerCallDecision.BLOCK
            MessengerGuardMode.BLOCK_SPAM_ONLY,
            MessengerGuardMode.WARN_ONLY -> MessengerCallDecision.WARN
        }

        return MessengerCallEvaluation(
            decision = decision,
            messengerName = messengerName,
            callerLabel = callerLabel,
            extractedPhone = extractedPhone,
            reasonCode = "MESSENGER_UNKNOWN",
            humanReason = "Незнакомый абонент в $messengerName (отсутствует в контактах)"
        )
    }

    internal fun resolveEffectiveMode(
        configuredMode: MessengerGuardMode,
        hasContactsPermission: Boolean
    ): MessengerGuardMode {
        return if (configuredMode == MessengerGuardMode.BLOCK_UNKNOWN && !hasContactsPermission) {
            MessengerGuardMode.BLOCK_SPAM_ONLY
        } else {
            configuredMode
        }
    }

    fun evaluateNotificationCall(
        context: Context,
        packageName: String,
        title: String?,
        text: String?
    ): MessengerCallEvaluation {
        val messengerName = getMessengerDisplayName(packageName)
        val hasContactsPermission = ContactLookupHelper.hasContactsPermission(context)
        val configuredMode = getGuardMode(context)
        val effectiveMode = resolveEffectiveMode(configuredMode, hasContactsPermission)
        val callerLabel = title?.takeIf { it.isNotBlank() } ?: text?.takeIf { it.isNotBlank() } ?: "Неизвестный ($messengerName)"

        val phone = extractPhoneNumber(title, text)
        val db = AppDatabase.getInstance(context)
        val hasFraudKeywords = hasFraudImpersonationMarkers(title, text)

        // When phone number is known, NEVER allow display-name spoofing to bypass number checks.
        val isContact = if (!hasContactsPermission) {
            false
        } else if (phone != null) {
            ContactLookupHelper.isContact(context.contentResolver, phone.toString(), phone)
        } else if (!hasFraudKeywords) {
            ContactLookupHelper.isContactByName(context.contentResolver, title)
        } else {
            false
        }

        val isWhitelisted = if (phone != null) {
            db.localWhitelistDao().isWhitelisted(phone) ||
                OfficialWhitelistRegistry.isWhitelistedByEnabledGroup(context, phone)
        } else false

        val isBlockedPool = if (phone != null) {
            db.blockedPoolDao().isNumberBlocked(phone)
        } else false

        val isForeignPlus7 = if (phone != null) {
            KazakhstanBlockManager.isBlockForeignPlus7Active(context) &&
                PhoneNormalizer.isKazakhstanOrForeignPlus7(phone)
        } else false

        return evaluateIncomingCallPolicy(
            mode = effectiveMode,
            messengerName = messengerName,
            callerLabel = callerLabel,
            extractedPhone = phone,
            isContact = isContact,
            isWhitelisted = isWhitelisted,
            isBlockedPool = isBlockedPool,
            isForeignPlus7 = isForeignPlus7,
            hasFraudKeywords = hasFraudKeywords
        )
    }

    fun markPendingScreenAutoReject(packageName: String, evaluation: MessengerCallEvaluation) {
        pendingScreenRejects[packageName.lowercase()] = PendingScreenReject(evaluation)
    }

    fun peekPendingScreenAutoReject(packageName: String): PendingScreenReject? {
        val key = packageName.lowercase()
        val entry = pendingScreenRejects[key] ?: return null
        if (System.currentTimeMillis() - entry.armedAtMs > PENDING_REJECT_TTL_MS) {
            pendingScreenRejects.remove(key, entry)
            return null
        }
        return entry
    }

    fun consumePendingScreenAutoReject(packageName: String): PendingScreenReject? {
        val key = packageName.lowercase()
        val entry = pendingScreenRejects.remove(key) ?: return null
        if (System.currentTimeMillis() - entry.armedAtMs > PENDING_REJECT_TTL_MS) {
            return null
        }
        return entry
    }

    fun clearPendingScreenAutoReject(packageName: String) {
        pendingScreenRejects.remove(packageName.lowercase())
    }

    fun recordBlockedMessengerCall(context: Context, eval: MessengerCallEvaluation) {
        val appContext = context.applicationContext ?: context
        ioScope.launch {
            try {
                val db = AppDatabase.getInstance(appContext)
                db.blockedCallRecordDao().insert(
                    BlockedCallRecordEntity(
                        phoneNumber = eval.extractedPhone ?: 0L,
                        formattedNumber = eval.callerLabel,
                        operatorName = eval.messengerName,
                        category = "MESSENGER_CALL",
                        blockReason = "MESSENGER_BLOCKED",
                        timestamp = System.currentTimeMillis()
                    )
                )
                ProtectionStatusNotificationManager.updateNotification(appContext)
            } catch (e: Exception) {
                Log.w(TAG, "Failed to save blocked messenger call audit: ${e.message}")
            }
        }
    }

    fun showBlockedMessengerNotice(context: Context, eval: MessengerCallEvaluation) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        ensureChannel(nm)
        val notifId = BLOCKED_NOTIF_BASE_ID + (blockedNotifSequence.getAndIncrement().and(0x7fffffff) % 5)
        val notif = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("🚫 Отменён звонок в ${eval.messengerName}")
            .setContentText("${eval.callerLabel} — ${eval.humanReason}")
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setAutoCancel(true)
            .build()
        nm.notify(notifId, notif)
    }

    fun showMessengerFraudWarningNotification(context: Context, eval: MessengerCallEvaluation) {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        ensureChannel(nm)
        val text = "Входящий звонок в ${eval.messengerName} от незнакомого аккаунта «${eval.callerLabel}». Никому не называйте ПИН-коды, СНИЛС, данные соцстрахования и коды из СМС!"
        val notif = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("⚠️ Незнакомый звонок в ${eval.messengerName}")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .build()
        nm.notify(WARNING_NOTIF_ID, notif)
    }

    private fun ensureChannel(nm: NotificationManager) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && nm.getNotificationChannel(CHANNEL_ID) == null) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Защита звонков в мессенджерах",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Уведомления о перехваченных и подозрительных звонках в MAX, Telegram, WhatsApp"
            }
            nm.createNotificationChannel(ch)
        }
    }

    fun shouldProcessNotificationOnce(dedupKey: String): Boolean {
        val now = System.currentTimeMillis()
        val prev = recentProcessedNotifications.put(dedupKey, now)
        // Opportunistic cleanup of stale entries
        if (recentProcessedNotifications.size > 100) {
            recentProcessedNotifications.entries.removeIf { now - it.value > RECENT_EVENT_DEDUP_MS * 3 }
        }
        return prev == null || (now - prev) > RECENT_EVENT_DEDUP_MS
    }
}

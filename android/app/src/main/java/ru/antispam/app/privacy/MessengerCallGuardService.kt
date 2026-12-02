package ru.antispam.app.privacy

import android.app.Notification
import android.app.PendingIntent
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import ru.antispam.app.antifraud.AntiFraudCallSmsMonitor

/**
 * MessengerCallGuardService:
 * Listens for incoming VoIP call notifications from messengers (MAX, Telegram, WhatsApp, Viber, VK, OK)
 * to auto-reject calls from strangers/spammers and inspect 2FA push notifications during active unknown calls.
 */
class MessengerCallGuardService : NotificationListenerService() {

    private val serviceScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    private data class CallActionsAnalysis(
        val declineIntent: PendingIntent?,
        val hasAnswerAction: Boolean,
        val hasDeclineAction: Boolean,
        val hasHangUpOnlyIntent: Boolean
    )

    companion object {
        private const val TAG = "MessengerCallGuard"
        private const val ACCESSIBILITY_FALLBACK_CHECK_MS = 3_600L
        private const val CALL_REMOVED_GRACE_MS = 1_500L

        private val DECLINE_ACTION_REGEX = Regex(
            """(?<![\p{L}\p{N}])(отклонить|откл\.?|сбросить|сброс|отбой|decline|reject|refuse)(?![\p{L}\p{N}])""",
            RegexOption.IGNORE_CASE
        )

        private val ANSWER_ACTION_REGEX = Regex(
            """(?<![\p{L}\p{N}])(ответить|принять|answer|accept)(?![\p{L}\p{N}])""",
            RegexOption.IGNORE_CASE
        )

        private val PUSH_EXCLUDED_PACKAGES = setOf(
            "com.android.systemui",
            "android"
        )
    }

    override fun onDestroy() {
        super.onDestroy()
        serviceScope.cancel()
    }

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val statusBarNotif = sbn ?: return
        val pkg = statusBarNotif.packageName ?: return
        if (pkg == packageName) return

        val notification = statusBarNotif.notification ?: return
        val (title, text) = extractNotificationText(notification)
        val actions = analyzeCallActions(notification)

        val isIncomingCall = MessengerCallGuardManager.detectIncomingMessengerCall(
            packageName = pkg,
            category = notification.category,
            flags = notification.flags,
            title = title,
            text = text,
            hasAnswerAction = actions.hasAnswerAction,
            hasDeclineAction = actions.hasDeclineAction,
            hasHangUpOnlyIntent = actions.hasHangUpOnlyIntent
        )

        if (isIncomingCall) {
            if (!MessengerCallGuardManager.isGuardEnabled(applicationContext)) return

            val dedupKey = "call:$pkg:${statusBarNotif.id}:${title.orEmpty()}"
            if (!MessengerCallGuardManager.shouldProcessNotificationOnce(dedupKey)) return

            serviceScope.launch {
                handleIncomingMessengerCall(statusBarNotif, pkg, title, text, actions.declineIntent)
            }
            return
        }

        // Inspect incoming 2FA / banking / social-fund push notifications while an unknown call is active
        val isExcludedPush = (notification.flags and Notification.FLAG_GROUP_SUMMARY) != 0 ||
            (notification.flags and Notification.FLAG_ONGOING_EVENT) != 0 ||
            pkg.lowercase() in PUSH_EXCLUDED_PACKAGES ||
            pkg in MessengerCallGuardManager.SYSTEM_DIALER_EXCLUSIONS

        if (!isExcludedPush && AntiFraudCallSmsMonitor.isCallWithUnknownActive.value) {
            val combinedText = listOfNotNull(title, text).joinToString(" ").trim()
            if (combinedText.isNotEmpty()) {
                AntiFraudCallSmsMonitor.processIncomingNotification(
                    context = applicationContext,
                    text = combinedText,
                    sender = title ?: pkg
                )
            }
        }
    }

    override fun onNotificationRemoved(sbn: StatusBarNotification?) {
        val pkg = sbn?.packageName ?: return
        val notif = sbn.notification
        val looksLikeCall = notif?.category == Notification.CATEGORY_CALL ||
            pkg.lowercase() in MessengerCallGuardManager.SUPPORTED_MESSENGERS

        if (!looksLikeCall) return

        if (notif?.category == Notification.CATEGORY_CALL) {
            MessengerCallGuardManager.clearPendingScreenAutoReject(pkg)
        }

        if (AntiFraudCallSmsMonitor.isMessengerPackageActive(pkg)) {
            serviceScope.launch {
                // Short grace period so replacing incoming-ringing notification with ongoing-call
                // notification upon answer does not disarm the 2FA monitor prematurely.
                delay(CALL_REMOVED_GRACE_MS)
                val stillInCall = try {
                    activeNotifications?.any { active ->
                        active.packageName.equals(pkg, ignoreCase = true) &&
                            isNotificationCallLike(active.notification)
                    } ?: false
                } catch (_: Exception) {
                    false
                }
                if (!stillInCall) {
                    AntiFraudCallSmsMonitor.stopMessengerCallIfMatching(
                        MessengerCallGuardManager.getMessengerDisplayName(pkg)
                    )
                }
            }
        }
    }

    private fun extractNotificationText(notification: Notification): Pair<String?, String?> {
        val extras = notification.extras
        val title = extras?.getCharSequence(Notification.EXTRA_TITLE)?.toString()
            ?: extras?.getCharSequence(Notification.EXTRA_CONVERSATION_TITLE)?.toString()
        val text = extras?.getCharSequence(Notification.EXTRA_TEXT)?.toString()
            ?: extras?.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
        return title to text
    }

    private fun isNotificationCallLike(notification: Notification?): Boolean {
        if (notification == null) return false
        if (notification.category == Notification.CATEGORY_CALL) return true
        val (title, text) = extractNotificationText(notification)
        val actions = analyzeCallActions(notification)
        return actions.hasAnswerAction || actions.hasDeclineAction || actions.hasHangUpOnlyIntent ||
            (title != null && text != null && text.contains("звон", ignoreCase = true))
    }

    private fun handleIncomingMessengerCall(
        sbn: StatusBarNotification,
        packageName: String,
        title: String?,
        text: String?,
        declineIntent: PendingIntent?
    ) {
        try {
            val eval = MessengerCallGuardManager.evaluateNotificationCall(
                context = applicationContext,
                packageName = packageName,
                title = title,
                text = text
            )

            when (eval.decision) {
                MessengerCallDecision.ALLOW -> {
                    Log.d(TAG, "Allowed messenger call from trusted contact '${eval.callerLabel}' in ${eval.messengerName}")
                }
                MessengerCallDecision.BLOCK -> {
                    Log.w(TAG, "Blocking messenger call in ${eval.messengerName} from '${eval.callerLabel}' (${eval.reasonCode})")
                    var rejectedViaNotification = false

                    if (declineIntent != null) {
                        try {
                            declineIntent.send()
                            rejectedViaNotification = true
                            Log.i(TAG, "Auto-rejected ${eval.messengerName} call via Notification actionIntent")
                        } catch (e: Exception) {
                            Log.w(TAG, "Failed sending notification decline intent: ${e.message}")
                        }
                    }

                    try {
                        cancelNotification(sbn.key)
                    } catch (_: Exception) {}

                    if (rejectedViaNotification) {
                        MessengerCallGuardManager.clearPendingScreenAutoReject(packageName)
                        MessengerCallGuardManager.recordBlockedMessengerCall(applicationContext, eval)
                        MessengerCallGuardManager.showBlockedMessengerNotice(applicationContext, eval)
                        return
                    }

                    val accessibilityReady = MessengerCallGuardManager.isAccessibilityAccessEnabled(applicationContext)
                    if (accessibilityReady) {
                        // Arm Accessibility second-line defense; recording & cancelled notice happen only on real click
                        MessengerCallGuardManager.markPendingScreenAutoReject(packageName, eval)
                        serviceScope.launch {
                            delay(ACCESSIBILITY_FALLBACK_CHECK_MS)
                            val stillPending = MessengerCallGuardManager.consumePendingScreenAutoReject(packageName)
                            if (stillPending != null) {
                                Log.w(TAG, "Accessibility auto-reject did not fire in time for ${eval.messengerName}; arming 2FA monitor")
                                val callerDisplay = "${eval.messengerName}: ${eval.callerLabel}"
                                AntiFraudCallSmsMonitor.startMessengerCallMonitoring(callerDisplay, eval.messengerName, packageName)
                                MessengerCallGuardManager.showMessengerFraudWarningNotification(applicationContext, eval)
                            }
                        }
                    } else {
                        val callerDisplay = "${eval.messengerName}: ${eval.callerLabel}"
                        AntiFraudCallSmsMonitor.startMessengerCallMonitoring(callerDisplay, eval.messengerName, packageName)
                        MessengerCallGuardManager.showMessengerFraudWarningNotification(applicationContext, eval)
                    }
                }
                MessengerCallDecision.WARN -> {
                    Log.i(TAG, "Warning for unknown messenger call in ${eval.messengerName} from '${eval.callerLabel}'")
                    val callerDisplay = "${eval.messengerName}: ${eval.callerLabel}"
                    AntiFraudCallSmsMonitor.startMessengerCallMonitoring(callerDisplay, eval.messengerName, packageName)
                    MessengerCallGuardManager.showMessengerFraudWarningNotification(applicationContext, eval)
                }
            }
        } catch (e: Exception) {
            Log.e(TAG, "Error handling messenger call notification: ${e.message}", e)
        }
    }

    private fun analyzeCallActions(notification: Notification): CallActionsAnalysis {
        var declinePi: PendingIntent? = null
        var hasAnswerAction = false
        var hasHangUpOnlyIntent = false

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            try {
                val extras = notification.extras
                val answerPi: PendingIntent?
                val hangUpPi: PendingIntent?
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    declinePi = extras?.getParcelable(Notification.EXTRA_DECLINE_INTENT, PendingIntent::class.java)
                    answerPi = extras?.getParcelable(Notification.EXTRA_ANSWER_INTENT, PendingIntent::class.java)
                    hangUpPi = extras?.getParcelable(Notification.EXTRA_HANG_UP_INTENT, PendingIntent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    declinePi = extras?.getParcelable(Notification.EXTRA_DECLINE_INTENT)
                    @Suppress("DEPRECATION")
                    answerPi = extras?.getParcelable(Notification.EXTRA_ANSWER_INTENT)
                    @Suppress("DEPRECATION")
                    hangUpPi = extras?.getParcelable(Notification.EXTRA_HANG_UP_INTENT)
                }
                if (answerPi != null) {
                    hasAnswerAction = true
                }
                if (hangUpPi != null && declinePi == null && answerPi == null) {
                    hasHangUpOnlyIntent = true
                }
            } catch (_: Exception) {}
        }

        val actions = notification.actions ?: emptyArray()
        for (action in actions) {
            val actionTitle = action.title?.toString()?.trim() ?: continue
            if (declinePi == null && DECLINE_ACTION_REGEX.containsMatchIn(actionTitle)) {
                declinePi = action.actionIntent
            }
            if (ANSWER_ACTION_REGEX.containsMatchIn(actionTitle)) {
                hasAnswerAction = true
            }
        }

        return CallActionsAnalysis(
            declineIntent = declinePi,
            hasAnswerAction = hasAnswerAction,
            hasDeclineAction = declinePi != null,
            hasHangUpOnlyIntent = hasHangUpOnlyIntent
        )
    }
}

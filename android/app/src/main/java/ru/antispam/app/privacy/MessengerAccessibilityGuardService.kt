package ru.antispam.app.privacy

import android.accessibilityservice.AccessibilityService
import android.util.Log
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo

/**
 * MessengerAccessibilityGuardService:
 * Optional second-line defense for messengers (MAX, Telegram, WhatsApp, Viber, VK)
 * when an incoming call opens a full-screen call Activity where notification decline action wasn't exposed.
 * OS restricts events strictly to messenger packages configured in xml/messenger_accessibility_config.xml.
 */
class MessengerAccessibilityGuardService : AccessibilityService() {

    companion object {
        private const val TAG = "MessengerA11yGuard"
        private val REJECT_BUTTON_REGEX = Regex(
            """(?<![\p{L}\p{N}])(отклонить|откл\.?|сбросить|сброс|отбой|decline|reject|refuse|end call|hang up)(?![\p{L}\p{N}])""",
            RegexOption.IGNORE_CASE
        )
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val pkg = event?.packageName?.toString() ?: return
        if (!MessengerCallGuardManager.isGuardEnabled(applicationContext)) return
        if (MessengerCallGuardManager.peekPendingScreenAutoReject(pkg) == null) return

        val root = rootInActiveWindow ?: return
        try {
            if (findAndClickRejectButton(root)) {
                val pending = MessengerCallGuardManager.consumePendingScreenAutoReject(pkg)
                Log.i(TAG, "Auto-rejected incoming call UI inside $pkg via Accessibility")
                if (pending != null) {
                    MessengerCallGuardManager.recordBlockedMessengerCall(applicationContext, pending.evaluation)
                    MessengerCallGuardManager.showBlockedMessengerNotice(applicationContext, pending.evaluation)
                }
            }
        } catch (e: Exception) {
            Log.w(TAG, "Error inspecting incoming call screen in $pkg: ${e.message}")
        } finally {
            @Suppress("DEPRECATION")
            root.recycle()
        }
    }

    private fun findAndClickRejectButton(node: AccessibilityNodeInfo?): Boolean {
        if (node == null) return false

        val label = listOfNotNull(
            node.contentDescription?.toString(),
            node.text?.toString(),
            node.viewIdResourceName
        ).joinToString(" ")

        val matchesReject = label.isNotBlank() && REJECT_BUTTON_REGEX.containsMatchIn(label)
        if (matchesReject && node.isClickable && node.isEnabled) {
            return node.performAction(AccessibilityNodeInfo.ACTION_CLICK)
        }

        // Sometimes the clickable container wraps an icon/text child with the description
        if (matchesReject && clickClickableAncestor(node)) {
            return true
        }

        for (i in 0 until node.childCount) {
            val child = node.getChild(i) ?: continue
            try {
                if (findAndClickRejectButton(child)) {
                    return true
                }
            } finally {
                @Suppress("DEPRECATION")
                child.recycle()
            }
        }
        return false
    }

    private fun clickClickableAncestor(node: AccessibilityNodeInfo): Boolean {
        var current: AccessibilityNodeInfo? = node.parent
        var hops = 0
        while (current != null && hops < 3) {
            val nextParent = try {
                if (current.isClickable && current.isEnabled) {
                    return current.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                }
                current.parent
            } finally {
                @Suppress("DEPRECATION")
                current.recycle()
            }
            current = nextParent
            hops++
        }
        if (current != null) {
            @Suppress("DEPRECATION")
            current.recycle()
        }
        return false
    }

    override fun onInterrupt() {
        // No persistent state to clean up
    }
}

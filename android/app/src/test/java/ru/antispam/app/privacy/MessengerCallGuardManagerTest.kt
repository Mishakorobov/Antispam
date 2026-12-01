package ru.antispam.app.privacy

import android.app.Notification
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import ru.antispam.app.service.AntiSpamCallScreeningService
import ru.antispam.app.util.ContactLookupHelper
import java.io.File

class MessengerCallGuardManagerTest {

    @Test
    fun testSupportedMessengersIncludesMaxAndMajorApps() {
        assertEquals("MAX", MessengerCallGuardManager.getMessengerDisplayName("ru.oneme.app"))
        assertEquals("MAX", MessengerCallGuardManager.getMessengerDisplayName("ru.vk.max"))
        assertEquals("Telegram", MessengerCallGuardManager.getMessengerDisplayName("org.telegram.messenger"))
        assertEquals("WhatsApp", MessengerCallGuardManager.getMessengerDisplayName("com.whatsapp"))
    }

    @Test
    fun testAccessibilityConfigPackagesStayInSyncWithSupportedMessengers() {
        val xmlFile = listOf(
            "src/main/res/xml/messenger_accessibility_config.xml",
            "app/src/main/res/xml/messenger_accessibility_config.xml"
        ).map(::File).firstOrNull { it.exists() }

        assertTrue("messenger_accessibility_config.xml must exist", xmlFile != null)
        val xmlContent = xmlFile!!.readText()
        val match = Regex("""android:packageNames="([^"]+)"""").find(xmlContent)
        assertTrue("android:packageNames attribute must exist in XML", match != null)

        val xmlPackages = match!!.groupValues[1]
            .split(",")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .toSet()

        assertEquals(MessengerCallGuardManager.SUPPORTED_MESSENGERS.keys, xmlPackages)
    }

    @Test
    fun testDetectIncomingMessengerCall_FiltersDialersChatsOngoingAndMissedCalls() {
        // Real MAX incoming call
        assertTrue(
            MessengerCallGuardManager.detectIncomingMessengerCall(
                packageName = "ru.oneme.app",
                category = Notification.CATEGORY_CALL,
                title = "Соцстрах РФ",
                text = "Входящий аудиозвонок",
                hasAnswerAction = true,
                hasDeclineAction = true
            )
        )

        // Incoming call with explicit Answer/Decline buttons even if category == null
        assertTrue(
            MessengerCallGuardManager.detectIncomingMessengerCall(
                packageName = "org.telegram.messenger",
                category = null,
                title = "Неизвестный",
                text = "Звонок Telegram",
                hasAnswerAction = true,
                hasDeclineAction = true
            )
        )

        // Outgoing or active ongoing call (duration timer or hang-up-only CallStyle) must NEVER be blocked
        assertFalse(
            MessengerCallGuardManager.detectIncomingMessengerCall(
                packageName = "org.telegram.messenger",
                category = Notification.CATEGORY_CALL,
                title = "Доставка",
                text = "00:18",
                hasAnswerAction = false,
                hasDeclineAction = false,
                hasHangUpOnlyIntent = true
            )
        )
        assertFalse(
            MessengerCallGuardManager.detectIncomingMessengerCall(
                packageName = "com.whatsapp",
                category = Notification.CATEGORY_CALL,
                title = "Курьер",
                text = "Исходящий вызов",
                hasAnswerAction = false,
                hasDeclineAction = false
            )
        )

        // Ordinary chat message containing call words ("вызов" / "звонит") must NOT trigger call guard
        assertFalse(
            MessengerCallGuardManager.detectIncomingMessengerCall(
                packageName = "org.telegram.messenger",
                category = Notification.CATEGORY_MESSAGE,
                title = "Иван",
                text = "Перезвони, я сейчас звонит не могу, был вызов"
            )
        )

        // Group summary notifications must be ignored
        assertFalse(
            MessengerCallGuardManager.detectIncomingMessengerCall(
                packageName = "com.whatsapp",
                category = Notification.CATEGORY_CALL,
                flags = Notification.FLAG_GROUP_SUMMARY,
                title = "WhatsApp",
                text = "Входящий звонок",
                hasAnswerAction = true,
                hasDeclineAction = true
            )
        )

        // Missed call in Telegram should NOT be treated as active incoming call
        assertFalse(
            MessengerCallGuardManager.detectIncomingMessengerCall(
                packageName = "org.telegram.messenger",
                category = null,
                title = "Иван",
                text = "Пропущенный звонок"
            )
        )

        // System cellular dialer must be excluded (handled by CallScreeningService)
        assertFalse(
            MessengerCallGuardManager.detectIncomingMessengerCall(
                packageName = "com.samsung.android.incallui",
                category = Notification.CATEGORY_CALL,
                title = "+7 999 123-45-67",
                text = "Входящий вызов",
                hasAnswerAction = true,
                hasDeclineAction = true
            )
        )
    }

    @Test
    fun testEvaluateIncomingCallPolicy_TrustedAndFraudCases() {
        val trusted = MessengerCallGuardManager.evaluateIncomingCallPolicy(
            mode = MessengerGuardMode.BLOCK_UNKNOWN,
            messengerName = "MAX",
            callerLabel = "Внук",
            extractedPhone = null,
            isContact = true,
            isWhitelisted = false,
            isBlockedPool = false,
            isForeignPlus7 = false,
            hasFraudKeywords = false
        )
        assertEquals(MessengerCallDecision.ALLOW, trusted.decision)

        val fraudImpersonator = MessengerCallGuardManager.evaluateIncomingCallPolicy(
            mode = MessengerGuardMode.BLOCK_SPAM_ONLY,
            messengerName = "MAX",
            callerLabel = "Соцстрах ПФР",
            extractedPhone = null,
            isContact = false,
            isWhitelisted = false,
            isBlockedPool = false,
            isForeignPlus7 = false,
            hasFraudKeywords = true
        )
        assertEquals(MessengerCallDecision.BLOCK, fraudImpersonator.decision)
        assertEquals("MESSENGER_FRAUD_IMPERSONATION", fraudImpersonator.reasonCode)

        val unknownStrict = MessengerCallGuardManager.evaluateIncomingCallPolicy(
            mode = MessengerGuardMode.BLOCK_UNKNOWN,
            messengerName = "MAX",
            callerLabel = "Незнакомец",
            extractedPhone = null,
            isContact = false,
            isWhitelisted = false,
            isBlockedPool = false,
            isForeignPlus7 = false,
            hasFraudKeywords = false
        )
        assertEquals(MessengerCallDecision.BLOCK, unknownStrict.decision)

        val unknownWarn = MessengerCallGuardManager.evaluateIncomingCallPolicy(
            mode = MessengerGuardMode.WARN_ONLY,
            messengerName = "Telegram",
            callerLabel = "Незнакомец",
            extractedPhone = null,
            isContact = false,
            isWhitelisted = false,
            isBlockedPool = false,
            isForeignPlus7 = false,
            hasFraudKeywords = false
        )
        assertEquals(MessengerCallDecision.WARN, unknownWarn.decision)
    }

    @Test
    fun testResolveEffectiveMode_DowngradesBlockUnknownWithoutContactsPermission() {
        assertEquals(
            MessengerGuardMode.BLOCK_SPAM_ONLY,
            MessengerCallGuardManager.resolveEffectiveMode(
                configuredMode = MessengerGuardMode.BLOCK_UNKNOWN,
                hasContactsPermission = false
            )
        )
        assertEquals(
            MessengerGuardMode.BLOCK_UNKNOWN,
            MessengerCallGuardManager.resolveEffectiveMode(
                configuredMode = MessengerGuardMode.BLOCK_UNKNOWN,
                hasContactsPermission = true
            )
        )
    }

    @Test
    fun testExtractPhoneNumberAndContactCandidates() {
        val extracted = MessengerCallGuardManager.extractPhoneNumber("MAX вызов", "Звонит +7 (926) 555-12-34")
        assertEquals(79265551234L, extracted)

        val candidates = ContactLookupHelper.buildPhoneLookupCandidates("89265551234", 79265551234L)
        assertTrue("89265551234" in candidates)
        assertTrue("+79265551234" in candidates)
        assertEquals(2, candidates.size)
        assertEquals("мария иванова", ContactLookupHelper.normalizeContactName("  Мария   Иванова "))
    }

    @Test
    fun testContactPersonalWhitelistAndEmergencyTakePriorityOverVerificationFailure() {
        assertTrue(AntiSpamCallScreeningService.shouldAllowBeforeVerificationFailure(isContact = true, isLocalWhitelisted = false, isEmergency = false))
        assertTrue(AntiSpamCallScreeningService.shouldAllowBeforeVerificationFailure(isContact = false, isLocalWhitelisted = true, isEmergency = false))
        assertTrue(AntiSpamCallScreeningService.shouldAllowBeforeVerificationFailure(isContact = false, isLocalWhitelisted = false, isEmergency = true))
        // Default official banks/Gosuslugi must NOT bypass VERIFICATION_STATUS_FAILED
        assertFalse(AntiSpamCallScreeningService.shouldAllowBeforeVerificationFailure(isContact = false, isLocalWhitelisted = false, isEmergency = false))
    }
}

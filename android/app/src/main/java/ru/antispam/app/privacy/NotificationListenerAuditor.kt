package ru.antispam.app.privacy

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.provider.Settings
import android.util.Log
import ru.antispam.app.privacy.model.ListenerRiskLevel
import ru.antispam.app.privacy.model.NotificationListenerApp

/**
 * NotificationListenerAuditor: Detects unauthorized applications eavesdropping on system notifications.
 *
 * Background:
 * Android apps that acquire `NotificationListenerService` can intercept ALL incoming notifications,
 * including 2FA SMS OTP codes, banking alerts (Sber, Tinkoff, VTB), Gosuslugi verification codes,
 * and messenger chats without ever needing the dangerous `RECEIVE_SMS` or `READ_SMS` permissions.
 */
object NotificationListenerAuditor {

    private const val TAG = "NotificationListenerAuditor"
    const val SETTING_ENABLED_LISTENERS = "enabled_notification_listeners"

    /**
     * Known official system/OS packages inherently trusted to process notifications.
     */
    val TRUSTED_SYSTEM_PACKAGES = setOf(
        "android",
        "com.android.systemui",
        "com.google.android.gms",
        "com.google.android.wearable.app",
        "com.android.server.telecom",
        "com.microsoft.appmanager",
        "com.google.android.projection.gearhead",
        "com.sec.android.app.launcher",
        "com.samsung.android.app.routines",
        "com.samsung.android.app.modes",
        "com.samsung.android.smartmirroring"
    )

    /**
     * Known companion apps for smart watches and fitness trackers that legitimately
     * mirror notifications to external wearable hardware.
     */
    val KNOWN_WEARABLE_COMPANIONS = setOf(
        "com.samsung.android.app.watchmanager",
        "com.samsung.android.waterplugin",
        "com.samsung.android.neatplugin",
        "com.samsung.android.modenplugin",
        "com.samsung.android.gearnplugin",
        "com.samsung.android.geargplugin",
        "com.samsung.android.gearrplugin",
        "com.samsung.wearable.fit3plugin",
        "com.samsung.android.wearable.fit3plugin",
        "com.huawei.health",
        "com.mi.health",
        "com.huami.midong",
        "com.xiaomi.wearable",
        "com.garmin.android.apps.connectmobile",
        "com.fitbit.FitbitMobile",
        "com.polar.polarflow",
        "com.oppo.wearable",
        "com.heytap.wearable.health"
    )

    /**
     * Parses the colon-separated `enabled_notification_listeners` string into a list of (packageName, serviceName).
     * Example input: "com.pkg.a/com.pkg.a.ServiceA:com.pkg.b/com.pkg.b.ServiceB"
     */
    fun parseEnabledListeners(rawString: String?): List<Pair<String, String>> {
        if (rawString.isNullOrBlank()) return emptyList()

        val results = mutableListOf<Pair<String, String>>()
        val entries = rawString.split(":")

        for (entry in entries) {
            val trimmed = entry.trim()
            if (trimmed.isEmpty()) continue

            val cn = ComponentName.unflattenFromString(trimmed)
            if (cn != null) {
                results.add(Pair(cn.packageName, cn.className))
            } else if (trimmed.contains("/")) {
                val parts = trimmed.split("/", limit = 2)
                results.add(Pair(parts[0], parts.getOrNull(1) ?: ""))
            } else {
                results.add(Pair(trimmed, ""))
            }
        }

        return results
    }

    /**
     * Classifies the security risk of a listener based on its package name and system application status.
     */
    fun classifyRisk(packageName: String, isSystemApp: Boolean): Pair<ListenerRiskLevel, String> {
        val lowerPkg = packageName.lowercase()

        // 1. Core Android system service / OEM trusted system service
        if (TRUSTED_SYSTEM_PACKAGES.contains(lowerPkg) ||
            TrustedAppManager.KNOWN_SYSTEM_OEM_PACKAGES.contains(lowerPkg) ||
            lowerPkg.startsWith("com.android.") ||
            lowerPkg.startsWith("com.google.android.gms") ||
            lowerPkg == "com.microsoft.appmanager" ||
            lowerPkg == "com.google.android.projection.gearhead" ||
            lowerPkg == "com.sec.android.app.launcher" ||
            lowerPkg == "com.samsung.android.app.routines" ||
            lowerPkg == "com.samsung.android.app.modes" ||
            lowerPkg == "com.samsung.android.smartmirroring"
        ) {
            return Pair(
                ListenerRiskLevel.SAFE,
                "Официальный системный компонент (Samsung / Google / Microsoft). Доступ к шторке безопасен."
            )
        }

        // 2. Verified smartwatch / fitness companion app (avoid broad "watch"/"health" substrings)
        if (KNOWN_WEARABLE_COMPANIONS.contains(lowerPkg) ||
            TrustedAppManager.KNOWN_WEARABLE_COMPANIONS.contains(lowerPkg) ||
            (lowerPkg.contains("gear") && lowerPkg.contains("plugin")) ||
            lowerPkg.contains("fit3") ||
            lowerPkg.startsWith("com.samsung.accessory") ||
            lowerPkg.startsWith("com.samsung.android.wearable") ||
            lowerPkg.contains("garmin") ||
            lowerPkg.contains("fitbit") ||
            lowerPkg.contains("polar.polarflow") ||
            lowerPkg.contains("huami") ||
            lowerPkg.contains("amazfit") ||
            lowerPkg.contains("zepp")
        ) {
            return Pair(
                ListenerRiskLevel.MEDIUM,
                "Приложение для носимых устройств (умные часы/браслет). Пересылает уведомления на аксессуар."
            )
        }

        // 3. System app from vendor
        if (isSystemApp) {
            if (lowerPkg.startsWith("com.google.android.") ||
                lowerPkg.startsWith("com.samsung.") ||
                lowerPkg.startsWith("com.sec.")
            ) {
                return Pair(
                    ListenerRiskLevel.SAFE,
                    "Системный компонент платформы. Доступ к шторке безопасен."
                )
            }
            return Pair(
                ListenerRiskLevel.MEDIUM,
                "Предустановленное системное приложение производителя."
            )
        }

        // 4. Third-party non-system app -> HIGH RISK
        return Pair(
            ListenerRiskLevel.HIGH,
            "ВНИМАНИЕ: Стороннее приложение имеет полный доступ к шторке уведомлений и может перехватывать СМС-коды банков и 2FA!"
        )
    }

    /**
     * Queries active NotificationListener applications from Android Settings.
     */
    fun getEnabledNotificationListeners(
        context: Context,
        trustedPackages: Set<String> = emptySet()
    ): List<NotificationListenerApp> {
        val raw = try {
            Settings.Secure.getString(context.contentResolver, SETTING_ENABLED_LISTENERS)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to read $SETTING_ENABLED_LISTENERS: ${e.message}")
            null
        }

        val parsedComponents = parseEnabledListeners(raw)
        if (parsedComponents.isEmpty()) return emptyList()

        val normalizedTrusted = trustedPackages.map { it.lowercase().trim() }.toSet()
        val pm = context.packageManager
        val apps = mutableListOf<NotificationListenerApp>()

        for ((pkgName, serviceName) in parsedComponents) {
            if (pkgName.equals(context.packageName, ignoreCase = true)) continue
            val isTrusted = normalizedTrusted.contains(pkgName.lowercase().trim())
            try {
                val appInfo = pm.getApplicationInfo(pkgName, 0)
                val isSystem = (appInfo.flags and (ApplicationInfo.FLAG_SYSTEM or ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0
                val appName = pm.getApplicationLabel(appInfo).toString()
                val (riskLevel, riskDesc) = classifyRisk(pkgName, isSystem)
                val isDeepSleeping = AppDormancyHelper.isAppInDeepSleep(
                    context = context,
                    packageName = pkgName,
                    allowBackgroundRestrictedAsDormant = false
                )

                val finalRiskLevel = if (isDeepSleeping) ListenerRiskLevel.SAFE else riskLevel
                val finalRiskDesc = if (isDeepSleeping) {
                    "Приложение находится в глубоком сне (заморожено системой). Перехват уведомлений в фоновом режиме заблокирован."
                } else {
                    riskDesc
                }

                apps.add(
                    NotificationListenerApp(
                        packageName = pkgName,
                        appName = appName,
                        serviceName = serviceName,
                        isSystemApp = isSystem,
                        riskLevel = finalRiskLevel,
                        riskDescription = finalRiskDesc,
                        isTrusted = isTrusted,
                        isDeepSleeping = isDeepSleeping
                    )
                )
            } catch (e: PackageManager.NameNotFoundException) {
                // App uninstalled but still in settings string - cannot eavesdrop
                apps.add(
                    NotificationListenerApp(
                        packageName = pkgName,
                        appName = pkgName,
                        serviceName = serviceName,
                        isSystemApp = false,
                        riskLevel = ListenerRiskLevel.SAFE,
                        riskDescription = "Пакет удален или недоступен. Угроза отсутствует.",
                        isTrusted = isTrusted,
                        isDeepSleeping = true
                    )
                )
            } catch (e: Exception) {
                Log.w(TAG, "Error resolving listener package $pkgName: ${e.message}")
            }
        }

        return apps.sortedBy {
            when (it.riskLevel) {
                ListenerRiskLevel.HIGH -> 0
                ListenerRiskLevel.MEDIUM -> 1
                ListenerRiskLevel.SAFE -> 2
            }
        }
    }

    /**
     * Opens system Notification Access settings so user can revoke listener permission in 1 click.
     */
    fun openNotificationListenerSettings(context: Context) {
        try {
            val intent = Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
        } catch (e: Exception) {
            Log.e(TAG, "Failed to open notification listener settings: ${e.message}")
        }
    }
}

package ru.antispam.app.ui.privacy

import android.app.Application
import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.util.Log
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ru.antispam.app.data.local.AppDatabase
import ru.antispam.app.data.local.entity.VaultCallRecordEntity
import ru.antispam.app.data.repository.SyncRepository
import ru.antispam.app.worker.SyncPoolsWorker
import ru.antispam.app.privacy.AppPrivacyRisk
import ru.antispam.app.privacy.MicGuardService
import ru.antispam.app.privacy.MicJammerManager
import ru.antispam.app.privacy.AccessibilityAuditor
import ru.antispam.app.privacy.ClipboardGuardManager
import ru.antispam.app.privacy.AdIdManager
import ru.antispam.app.privacy.CallForwardingAuditor
import ru.antispam.app.privacy.CellularSecurityAuditor
import ru.antispam.app.privacy.CertificateGuardManager
import ru.antispam.app.privacy.FamilyLockManager
import ru.antispam.app.privacy.GeoTriangulationAuditor
import ru.antispam.app.privacy.MessengerCallGuardManager
import ru.antispam.app.privacy.MessengerGuardMode
import ru.antispam.app.privacy.NotificationListenerAuditor
import ru.antispam.app.privacy.PrivacyCategory
import ru.antispam.app.privacy.PrivacyRiskLevel
import ru.antispam.app.privacy.PrivacyScannerHelper
import ru.antispam.app.privacy.PrivateCallLogVaultManager
import ru.antispam.app.privacy.SecurityScoreEngine
import ru.antispam.app.privacy.SpeakerphoneMonitor
import ru.antispam.app.privacy.SuperAppInspector
import ru.antispam.app.privacy.TrustedAppManager
import ru.antispam.app.privacy.VpnClientFormat
import ru.antispam.app.privacy.VpnMaskingHelper
import ru.antispam.app.privacy.remediation.OneClickRemediationEngine
import ru.antispam.app.privacy.remediation.RemediationActionType
import ru.antispam.app.privacy.remediation.RemediationPlan
import ru.antispam.app.privacy.remediation.RemediationStep
import ru.antispam.app.privacy.model.AccessibilityRiskLevel
import ru.antispam.app.privacy.model.AccessibilityServiceApp
import ru.antispam.app.privacy.model.AdIdPrivacyProfile
import ru.antispam.app.privacy.model.CallForwardingReport
import ru.antispam.app.privacy.model.CallForwardingType
import ru.antispam.app.privacy.model.CellularSecurityReport
import ru.antispam.app.privacy.model.ListenerRiskLevel
import ru.antispam.app.privacy.model.MaskingTargetApp
import ru.antispam.app.privacy.model.NotificationListenerApp
import ru.antispam.app.privacy.model.PackagePrivacyProfile
import ru.antispam.app.privacy.model.PrivacyAuditInput
import ru.antispam.app.privacy.model.SecurityIssue
import ru.antispam.app.privacy.model.SecurityIssueType
import ru.antispam.app.privacy.model.SecurityScoreReport
import ru.antispam.app.privacy.model.SuperAppRiskLevel
import ru.antispam.app.privacy.model.TriangulationRiskApp
import ru.antispam.app.security.AntiTamperHelper
import ru.antispam.app.privacy.model.TriangulationRiskLevel
import ru.antispam.app.privacy.model.UserInstalledCertificate
import ru.antispam.app.util.VipModeManager

data class PrivacyShieldUiState(
    val isMicGuardEnabled: Boolean = true,
    val isMonitoringActive: Boolean = false,
    val lastAlertMessage: String? = null,
    val scannedApps: List<AppPrivacyRisk> = emptyList(),
    val isScanning: Boolean = false,
    val criticalAppsCount: Int = 0,
    val highAppsCount: Int = 0,
    val superappsCount: Int = 0,
    val messengersCount: Int = 0,
    val systemAppsCount: Int = 0,
    val isJammerActive: Boolean = false,
    val isJammerAutoEnabled: Boolean = true,
    val isSpeakerphoneOn: Boolean = false,
    val speakerphoneWarning: String? = null,
    val isVaultEnabled: Boolean = false,
    val isVaultExcludeTrusted: Boolean = true,
    val isVaultUnlocked: Boolean = false,
    val vaultCalls: List<VaultCallRecordEntity> = emptyList(),
    val isVipModeActive: Boolean = false,
    val isBlockForeignPlus7Active: Boolean = false,
    val isMessengerGuardEnabled: Boolean = true,
    val messengerGuardMode: MessengerGuardMode = MessengerGuardMode.BLOCK_UNKNOWN,
    val isMessengerNotifAccessGranted: Boolean = false,
    val isMessengerA11yAccessGranted: Boolean = false,
    val hasContactsPermission: Boolean = true,
    val pendingRevokePkg: String? = null,
    val pendingRevokeAppName: String? = null,
    val revocationSuccessMessage: String? = null,
    val notificationListeners: List<NotificationListenerApp> = emptyList(),
    val highRiskListenersCount: Int = 0,
    val isClipboardGuardEnabled: Boolean = true,
    val isClipboardGuarding: Boolean = false,
    val clipboardShreddedAlert: String? = null,
    val shreddedOtpCount: Int = 0,
    val isLinkSanitizerEnabled: Boolean = true,
    val sanitizedLinksCount: Int = 0,
    val phishingLinkAlert: String? = null,
    val accessibilityServices: List<AccessibilityServiceApp> = emptyList(),
    val criticalAccessibilityCount: Int = 0,
    val superAppProfiles: List<PackagePrivacyProfile> = emptyList(),
    val superAppCriticalCount: Int = 0,
    val superAppHighCount: Int = 0,
    val installedVpnClients: List<String> = emptyList(),
    val isVpnInventoryExposed: Boolean = false,
    val isVpnRoutingConfigured: Boolean = false,
    val installedTargetApps: List<MaskingTargetApp> = emptyList(),
    val detectedVpnClient: Pair<VpnClientFormat, String>? = null,
    val selectedVpnFormat: VpnClientFormat = VpnClientFormat.AMNEZIA_VPN,
    val isVpnConfigCopied: Boolean = false,
    val copiedAppCount: Int = 0,
    val showVpnGuideDialog: Boolean = false,
    val triangulationApps: List<TriangulationRiskApp> = emptyList(),
    val triangulationCriticalCount: Int = 0,
    val triangulationHighCount: Int = 0,
    val userCertificates: List<UserInstalledCertificate> = emptyList(),
    val certMitmCriticalCount: Int = 0,
    val certWarningCount: Int = 0,
    val hasMitmThreat: Boolean = false,
    val adIdProfile: AdIdPrivacyProfile? = null,
    val callForwardingReport: CallForwardingReport = CallForwardingReport(),
    val cellularSecurityReport: CellularSecurityReport = CellularSecurityReport(),
    val securityScoreReport: SecurityScoreReport? = null,
    val isRemediationActive: Boolean = false,
    val remediationPlan: RemediationPlan? = null,
    val currentRemediationStepIndex: Int = 0,
    val remediationStatusText: String? = null,
    val isWizardBottomSheetVisible: Boolean = false,
    val showRemediationCelebration: Boolean = false,
    val isFamilyLockEnabled: Boolean = false,
    val isDeviceSecure: Boolean = false,
    val toastMessage: String? = null
)

class PrivacyShieldViewModel(application: Application) : AndroidViewModel(application) {

    private val prefs = application.getSharedPreferences("antispam_privacy_prefs", Context.MODE_PRIVATE)
    private val db = AppDatabase.getInstance(application)

    private val _uiState = MutableStateFlow(PrivacyShieldUiState())
    val uiState: StateFlow<PrivacyShieldUiState> = _uiState.asStateFlow()

    init {
        // Observe live monitoring status and alerts from MicGuardService
        viewModelScope.launch {
            MicGuardService.isMonitoring.collect { monitoring ->
                _uiState.update { it.copy(isMonitoringActive = monitoring) }
            }
        }
        viewModelScope.launch {
            MicGuardService.lastAlert.collect { alert ->
                _uiState.update { it.copy(lastAlertMessage = alert) }
            }
        }
        // Observe MicJammer active status
        viewModelScope.launch {
            MicJammerManager.isJamming.collect { jamming ->
                _uiState.update { it.copy(isJammerActive = jamming) }
            }
        }
        // Observe Speakerphone monitor status
        viewModelScope.launch {
            SpeakerphoneMonitor.isSpeakerphoneOn.collect { speakerOn ->
                _uiState.update { it.copy(isSpeakerphoneOn = speakerOn) }
            }
        }
        viewModelScope.launch {
            SpeakerphoneMonitor.warningMessage.collect { warning ->
                _uiState.update { it.copy(speakerphoneWarning = warning) }
            }
        }
        // Observe private call vault entries
        viewModelScope.launch {
            db.privateCallLogDao().getAllRecordsFlow().collect { records ->
                _uiState.update { it.copy(vaultCalls = records) }
            }
        }
        // Phase 8.2 & 11.4: Observe 2FA ClipboardGuard status and shredded OTP counter
        viewModelScope.launch {
            ClipboardGuardManager.isGuarding.collect { guarding ->
                _uiState.update { it.copy(isClipboardGuarding = guarding) }
            }
        }
        viewModelScope.launch {
            ClipboardGuardManager.lastShreddedEvent.collect { event ->
                _uiState.update { it.copy(clipboardShreddedAlert = event) }
            }
        }
        viewModelScope.launch {
            ClipboardGuardManager.shreddedOtpCount.collect { count ->
                _uiState.update { it.copy(shreddedOtpCount = count) }
            }
        }
        // Phase 12.4: Observe sanitized links count and phishing alerts
        viewModelScope.launch {
            ClipboardGuardManager.sanitizedLinksCount.collect { count ->
                _uiState.update { it.copy(sanitizedLinksCount = count) }
            }
        }
        viewModelScope.launch {
            ClipboardGuardManager.phishingLinkAlert.collect { alert ->
                _uiState.update { it.copy(phishingLinkAlert = alert) }
            }
        }
        refreshScan()
    }

    /**
     * Reloads toggleable privacy preferences from SharedPreferences and managers
     * asynchronously on Dispatchers.IO so changes triggered by presets reflect without blocking the UI thread.
     */
    fun syncPreferencesFromStorage() {
        viewModelScope.launch(Dispatchers.IO) {
            syncPreferencesFromStorageInternal()
        }
    }

    private fun syncPreferencesFromStorageInternal() {
        val app = getApplication<Application>()
        val micGuardEnabled = prefs.getBoolean(KEY_MIC_GUARD_ENABLED, true)
        val jammerAutoEnabled = prefs.getBoolean(KEY_JAMMER_AUTO_ENABLED, true)
        val vaultEnabled = PrivateCallLogVaultManager.isVaultEnabled(app)
        val vaultExcludeTrusted = PrivateCallLogVaultManager.isExcludeTrustedEnabled(app)
        val vipModeActive = VipModeManager.isVipModeActive(app)
        val blockForeignPlus7 = ru.antispam.app.util.KazakhstanBlockManager.isBlockForeignPlus7Active(app)
        val messengerGuardEnabled = MessengerCallGuardManager.isGuardEnabled(app)
        val messengerGuardMode = MessengerCallGuardManager.getGuardMode(app)
        val messengerNotifGranted = MessengerCallGuardManager.isNotificationAccessEnabled(app)
        val messengerA11yGranted = MessengerCallGuardManager.isAccessibilityAccessEnabled(app)
        val hasContacts = ru.antispam.app.util.ContactLookupHelper.hasContactsPermission(app)
        val clipboardGuardEnabled = prefs.getBoolean(ClipboardGuardManager.KEY_CLIPBOARD_GUARD_ENABLED, true)
        val shreddedOtpCount = ClipboardGuardManager.getShreddedOtpCount(app)
        val linkSanitizerEnabled = ClipboardGuardManager.isLinkSanitizerEnabled(app)
        val sanitizedLinksCount = ClipboardGuardManager.getSanitizedLinksCount(app)
        val vpnRoutingConfigured = prefs.getBoolean(VpnMaskingHelper.KEY_VPN_ROUTING_CONFIGURED, false)
        val familyLockEnabled = FamilyLockManager.isFamilyLockEnabled(app)
        val deviceSecure = FamilyLockManager.isDeviceSecure(app)

        _uiState.update { state ->
            val updated = state.copy(
                isMicGuardEnabled = micGuardEnabled,
                isJammerAutoEnabled = jammerAutoEnabled,
                isVaultEnabled = vaultEnabled,
                isVaultExcludeTrusted = vaultExcludeTrusted,
                isVipModeActive = vipModeActive,
                isBlockForeignPlus7Active = blockForeignPlus7,
                isMessengerGuardEnabled = messengerGuardEnabled,
                messengerGuardMode = messengerGuardMode,
                isMessengerNotifAccessGranted = messengerNotifGranted,
                isMessengerA11yAccessGranted = messengerA11yGranted,
                hasContactsPermission = hasContacts,
                isClipboardGuardEnabled = clipboardGuardEnabled,
                shreddedOtpCount = shreddedOtpCount,
                isLinkSanitizerEnabled = linkSanitizerEnabled,
                sanitizedLinksCount = sanitizedLinksCount,
                isVpnRoutingConfigured = vpnRoutingConfigured,
                isFamilyLockEnabled = familyLockEnabled,
                isDeviceSecure = deviceSecure
            )
            if (state.securityScoreReport != null) {
                updated.copy(securityScoreReport = rebuildScoreReport(updated))
            } else {
                updated
            }
        }
    }

    private var lastScanTimeMs = 0L
    private var scanJob: kotlinx.coroutines.Job? = null

    fun refreshScan(force: Boolean = false) {
        val now = System.currentTimeMillis()
        if (!force) {
            if (scanJob?.isActive == true) {
                return
            }
            if (now - lastScanTimeMs < 10_000L && _uiState.value.scannedApps.isNotEmpty()) {
                return
            }
        } else {
            scanJob?.cancel()
        }
        lastScanTimeMs = now
        _uiState.update { it.copy(isScanning = true) }
        scanJob = viewModelScope.launch(Dispatchers.IO) {
            performScanInternal()
        }
    }

    private suspend fun performScanInternal() = withContext(Dispatchers.IO) {
        syncPreferencesFromStorageInternal()
        val apps = PrivacyScannerHelper.scanInstalledApps(getApplication())
        val criticalCount = apps.count { it.riskLevel == PrivacyRiskLevel.CRITICAL && !it.isDeepSleeping }
        val highCount = apps.count { it.riskLevel == PrivacyRiskLevel.HIGH && !it.isDeepSleeping }
        val superapps = apps.count { it.category == PrivacyCategory.SUPERAPP_SURVEILLANCE && !it.isDeepSleeping }
        val messengers = apps.count { it.category == PrivacyCategory.TRUSTED_MESSENGER && !it.isDeepSleeping }
        val systems = apps.count { it.category == PrivacyCategory.SYSTEM_DIALER }

        // Phase 8.1 & 11.3: Audit apps with active NotificationListener access
        val trustedListeners = TrustedAppManager.getTrustedNotificationListeners(getApplication())
        val listeners = NotificationListenerAuditor.getEnabledNotificationListeners(getApplication(), trustedListeners)
        val highRiskListeners = listeners.count { it.riskLevel == ListenerRiskLevel.HIGH && !it.isTrusted && !it.isDeepSleeping }

        // Phase 8.3 & 11.3: Audit apps with active AccessibilityService access
        val trustedAccessibility = TrustedAppManager.getTrustedAccessibilityServices(getApplication())
        val accessibility = AccessibilityAuditor.getActiveAccessibilityServices(getApplication(), trustedAccessibility)
        val criticalAccess = accessibility.count { it.riskLevel == AccessibilityRiskLevel.CRITICAL && !it.isTrusted && !it.isDeepSleeping }

        // Phase 9.1: Audit apps with QUERY_ALL_PACKAGES & inventory of VPN clients
        val superAppAudit = SuperAppInspector.auditSuperApps(getApplication())

        // Phase 9.2: Target Russian apps requiring Split-Tunneling and VPN detection
        val targetApps = VpnMaskingHelper.getInstalledTargetApps(getApplication())
        val detectedVpn = VpnMaskingHelper.detectInstalledVpnClient(getApplication())

        // Phase 9.3: Audit stealth geo-triangulation without GPS
        val triangulationAudit = GeoTriangulationAuditor.auditSummary(getApplication())

        // Phase 9.4: Audit user-installed Root CA certificates for MITM risks
        val certAudit = CertificateGuardManager.auditCertificates(getApplication())

        // Phase 9.5: Inspect Cross-App Advertising ID (GAID / OAID) status
        val adProfile = AdIdManager.getPrivacyProfile(getApplication())

        // Phase 10.1: Unified Security & Privacy Index Scoring (0–100%)
        val poolCount = try { db.blockedPoolDao().getCount() } catch (_: Exception) { 0 }
        val lastSync = try { db.syncMetadataDao().getValueLong("last_sync_timestamp") ?: System.currentTimeMillis() } catch (_: Exception) { System.currentTimeMillis() }
        val isRegistryFresh = poolCount > 0 && (System.currentTimeMillis() - lastSync < 48 * 3600 * 1000L)

        // Phase 11.1: Environment integrity check (Soft Advisory for Root/Frida)
        val envReport = AntiTamperHelper.checkEnvironmentIntegrity(getApplication())

        // Phase 12.2: Audit covert call forwarding and SMS diverts
        val forwardingReport = CallForwardingAuditor.auditCallForwarding(getApplication())

        // Phase 12.3: Audit cellular 2G downgrade attacks and null cipher
        val cellularReport = CellularSecurityAuditor.auditCellularSecurity(getApplication())

        val isRoutingConfigured = VpnMaskingHelper.isVpnRoutingConfigured(getApplication())
        val isVpnExposed = !isRoutingConfigured && superAppAudit.isVpnInventoryExposed

        val auditInput = PrivacyAuditInput(
            isRegistryUpToDate = isRegistryFresh,
            isMicGuardEnabled = _uiState.value.isMicGuardEnabled,
            hasNotificationSpies = highRiskListeners > 0,
            isClipboardGuardEnabled = _uiState.value.isClipboardGuardEnabled,
            hasMitmRootCa = certAudit.criticalCount > 0,
            hasCriticalAccessibility = criticalAccess > 0,
            hasVpnInventoryExposed = isVpnExposed,
            hasStealthGeoTrackers = triangulationAudit.criticalCount > 0,
            hasRootOrHooks = envReport.hasPrivilegeOrHookExposure,
            hasCallForwarding = forwardingReport.hasActiveForwarding,
            hasActive2GConnection = cellularReport.is2GActive,
            hasUntrustedAppThreats = criticalCount > 0
        )
        val scoreReport = SecurityScoreEngine.calculateScore(auditInput)

        _uiState.update {
            it.copy(
                scannedApps = apps,
                isScanning = false,
                criticalAppsCount = criticalCount,
                highAppsCount = highCount,
                superappsCount = superapps,
                messengersCount = messengers,
                systemAppsCount = systems,
                notificationListeners = listeners,
                highRiskListenersCount = highRiskListeners,
                accessibilityServices = accessibility,
                criticalAccessibilityCount = criticalAccess,
                superAppProfiles = superAppAudit.appsWithQueryAll,
                superAppCriticalCount = superAppAudit.criticalCount,
                superAppHighCount = superAppAudit.highCount,
                installedVpnClients = superAppAudit.installedVpnClients,
                isVpnInventoryExposed = isVpnExposed,
                isVpnRoutingConfigured = isRoutingConfigured,
                installedTargetApps = targetApps,
                detectedVpnClient = detectedVpn,
                selectedVpnFormat = detectedVpn?.first ?: it.selectedVpnFormat,
                triangulationApps = triangulationAudit.apps,
                triangulationCriticalCount = triangulationAudit.criticalCount,
                triangulationHighCount = triangulationAudit.highCount,
                userCertificates = certAudit.userCertificates,
                certMitmCriticalCount = certAudit.criticalCount,
                certWarningCount = certAudit.warningCount,
                hasMitmThreat = certAudit.hasMitmThreat,
                adIdProfile = adProfile,
                callForwardingReport = forwardingReport,
                cellularSecurityReport = cellularReport,
                securityScoreReport = scoreReport,
                isMessengerNotifAccessGranted = MessengerCallGuardManager.isNotificationAccessEnabled(getApplication()),
                isMessengerA11yAccessGranted = MessengerCallGuardManager.isAccessibilityAccessEnabled(getApplication()),
                hasContactsPermission = ru.antispam.app.util.ContactLookupHelper.hasContactsPermission(getApplication()),
                isMessengerGuardEnabled = MessengerCallGuardManager.isGuardEnabled(getApplication()),
                messengerGuardMode = MessengerCallGuardManager.getGuardMode(getApplication()),
                isVaultExcludeTrusted = PrivateCallLogVaultManager.isExcludeTrustedEnabled(getApplication())
            )
        }
    }

    /**
     * Phase 14: Starts unified One-Click Security Remediation.
     * Executes in-app batch fixes on Dispatchers.IO first, awaits a fresh scan, then opens wizard if guided steps remain.
     */
    fun startOneClickRemediation() {
        val currentState = _uiState.value
        val issues = currentState.securityScoreReport?.issues ?: emptyList()
        if (issues.isEmpty()) return

        _uiState.update {
            it.copy(
                isRemediationActive = true,
                currentRemediationStepIndex = 0,
                remediationStatusText = "Подготовка плана защиты..."
            )
        }

        viewModelScope.launch(Dispatchers.IO) {
            val plan = OneClickRemediationEngine.planRemediation(getApplication(), issues, currentState)
            _uiState.update {
                it.copy(
                    remediationPlan = plan,
                    remediationStatusText = if (plan.automatedSteps.isNotEmpty()) "Устранение внутренних уязвимостей..." else null
                )
            }

            if (plan.automatedSteps.isNotEmpty()) {
                val batchResult = OneClickRemediationEngine.executeBatchAutoFix(
                    context = getApplication(),
                    automatedSteps = plan.automatedSteps,
                    db = db,
                    onProgress = { title, completed, total ->
                        _uiState.update {
                            it.copy(remediationStatusText = "[$completed/$total] $title")
                        }
                    }
                )
                if (!batchResult.allSucceeded) {
                    _uiState.update {
                        it.copy(toastMessage = "Выполнено ${batchResult.succeeded} из ${batchResult.total} авто-исправлений")
                    }
                }
                scanJob?.cancel()
                performScanInternal()
            }

            val updatedState = _uiState.value
            val updatedIssues = updatedState.securityScoreReport?.issues ?: emptyList()
            val refreshedPlan = OneClickRemediationEngine.planRemediation(getApplication(), updatedIssues, updatedState)

            if (refreshedPlan.hasGuidedSteps) {
                _uiState.update {
                    it.copy(
                        remediationPlan = refreshedPlan,
                        currentRemediationStepIndex = 0,
                        isWizardBottomSheetVisible = true,
                        isRemediationActive = false,
                        remediationStatusText = null
                    )
                }
            } else {
                _uiState.update {
                    it.copy(
                        remediationPlan = refreshedPlan,
                        isRemediationActive = false,
                        remediationStatusText = null,
                        showRemediationCelebration = true
                    )
                }
            }
        }
    }

    /**
     * Phase 14: Opens the deep link intent for the currently active wizard step.
     */
    fun resolveCurrentWizardStep(context: Context) {
        val plan = _uiState.value.remediationPlan ?: return
        val step = plan.guidedSteps.getOrNull(_uiState.value.currentRemediationStepIndex) ?: return
        if (step.intent != null) {
            try {
                context.startActivity(step.intent)
            } catch (e: Exception) {
                android.util.Log.e("PrivacyShieldVM", "Failed to launch remediation intent: ${e.message}")
            }
        }
    }

    /**
     * Phase 14: Whitelists password manager apps from Accessibility penalties in 1 tap.
     */
    fun trustCurrentWizardApp() {
        val plan = _uiState.value.remediationPlan ?: return
        val step = plan.guidedSteps.getOrNull(_uiState.value.currentRemediationStepIndex) ?: return
        val pkg = step.targetPackage
        if (!pkg.isNullOrBlank()) {
            when (step.actionType) {
                RemediationActionType.SYSTEM_MANAGE_ACCESSIBILITY -> {
                    toggleTrustAccessibilityService(pkg)
                }
                RemediationActionType.SYSTEM_REVOKE_NOTIFICATION_LISTENER -> {
                    toggleTrustNotificationListener(pkg)
                }
                RemediationActionType.SYSTEM_MANAGE_PERMISSIONS,
                RemediationActionType.SYSTEM_RESTRICT_LOCATION -> {
                    viewModelScope.launch(Dispatchers.IO) {
                        TrustedAppManager.setAppTrusted(getApplication(), pkg, isTrusted = true)
                        refreshScan(force = true)
                    }
                }
                else -> {}
            }
            advanceWizardStep()
        }
    }

    /**
     * Phase 14: Reactive onResume hook to automatically verify if the user
     * resolved the targeted system setting while in system settings.
     */
    fun onAppResumed() {
        viewModelScope.launch(Dispatchers.IO) {
            syncPreferencesFromStorageInternal()
            val plan = _uiState.value.remediationPlan
            if (_uiState.value.isWizardBottomSheetVisible && plan != null) {
                val step = plan.guidedSteps.getOrNull(_uiState.value.currentRemediationStepIndex)
                if (step != null) {
                    val resolved = OneClickRemediationEngine.quickVerifyStep(getApplication(), step)
                    if (resolved) {
                        advanceWizardStep()
                        refreshScan(force = true)
                    }
                }
            }
        }
    }

    private fun advanceWizardStep() {
        val plan = _uiState.value.remediationPlan ?: return
        val nextIndex = _uiState.value.currentRemediationStepIndex + 1
        if (nextIndex < plan.guidedSteps.size) {
            _uiState.update {
                it.copy(currentRemediationStepIndex = nextIndex)
            }
        } else {
            _uiState.update {
                it.copy(
                    isWizardBottomSheetVisible = false,
                    showRemediationCelebration = true
                )
            }
            refreshScan(force = true)
        }
    }

    fun dismissWizard() {
        _uiState.update {
            it.copy(
                isWizardBottomSheetVisible = false,
                showRemediationCelebration = false,
                isRemediationActive = false,
                remediationPlan = null
            )
        }
    }

    fun resolveSecurityIssue(issue: SecurityIssue) {
        when (issue.type) {
            SecurityIssueType.REGISTRY_OUTDATED -> {
                viewModelScope.launch(Dispatchers.IO) {
                    try {
                        val repository = SyncRepository(db = db, context = getApplication())
                        val deviceHash = SyncPoolsWorker.getOrCreateDeviceHash(getApplication())
                        repository.synchronize(deviceHash)
                    } catch (e: Exception) {
                        android.util.Log.e("PrivacyShieldVM", "Failed to update registry: ${e.message}")
                    }
                    refreshScan(force = true)
                }
            }
            SecurityIssueType.MIC_GUARD_DISABLED -> {
                toggleMicGuard(true)
                refreshScan(force = true)
            }
            SecurityIssueType.NOTIFICATION_SPY_DETECTED -> {
                openNotificationListenerSettings()
            }
            SecurityIssueType.CLIPBOARD_GUARD_DISABLED -> {
                toggleClipboardGuard(true)
                refreshScan(force = true)
            }
            SecurityIssueType.MITM_ROOT_CA_DETECTED -> {
                openSecuritySettings()
            }
            SecurityIssueType.CRITICAL_ACCESSIBILITY_DETECTED -> {
                openAccessibilitySettings()
            }
            SecurityIssueType.SUPERAPP_VPN_EXPOSED -> {
                copyVpnMaskingConfig(_uiState.value.selectedVpnFormat)
            }
            SecurityIssueType.STEALTH_GEO_DETECTED -> {
                openLocationSettings()
            }
            SecurityIssueType.ROOT_OR_HOOK_ENVIRONMENT -> {
                AntiTamperHelper.openRootManagerOrSecuritySettings(getApplication())
            }
            SecurityIssueType.CALL_FORWARDING_ACTIVE -> {
                openResetCallForwardingDialer()
            }
            SecurityIssueType.CELLULAR_2G_DOWNGRADE_ACTIVE -> {
                openCellularSettings()
            }
            SecurityIssueType.UNTRUSTED_APP_THREATS -> {
                // Focus user on installed app threat inspection
            }
        }
    }

    fun openNotificationListenerSettings() {
        NotificationListenerAuditor.openNotificationListenerSettings(getApplication())
    }

    fun openAccessibilitySettings() {
        AccessibilityAuditor.openAccessibilitySettings(getApplication())
    }

    fun openLocationSettings() {
        GeoTriangulationAuditor.openLocationSettings(getApplication())
    }

    fun openSecuritySettings() {
        CertificateGuardManager.openSecuritySettings(getApplication())
    }

    fun openAdvertisingSettings(): Boolean {
        return AdIdManager.openAdvertisingSettings(getApplication())
    }

    /**
     * Phase 12.2: Opens the system dialer with universal cancellation code ##002#
     * to purge and clear all active call and SMS forwardings with 1 tap.
     */
    fun openResetCallForwardingDialer() {
        val intent = CallForwardingAuditor.createResetForwardingIntent()
        try {
            getApplication<Application>().startActivity(intent)
        } catch (_: Exception) {}
    }

    /**
     * Phase 12.2: Opens the system dialer with query code (e.g. *#21# or *#004#)
     * to check carrier-level forwarding diversion status.
     */
    fun openQueryCallForwardingDialer(type: CallForwardingType = CallForwardingType.UNCONDITIONAL) {
        val intent = CallForwardingAuditor.createQueryForwardingIntent(type)
        try {
            getApplication<Application>().startActivity(intent)
        } catch (_: Exception) {}
    }

    /**
     * Phase 12.2: Records user confirmation that forwardings were checked and cleared.
     */
    fun markCallForwardingCleared() {
        viewModelScope.launch(Dispatchers.IO) {
            CallForwardingAuditor.markAllForwardingCleared(getApplication())
            refreshScan(force = true)
        }
    }

    /**
     * Phase 12.3: Opens system mobile network operator settings
     * allowing the user to toggle "Allow 2G" off to defeat IMSI-Catchers.
     */
    fun openCellularSettings() {
        CellularSecurityAuditor.openCellularSettings(getApplication())
    }

    fun openAppDetails(packageName: String) {
        SuperAppInspector.openAppDetailsSettings(getApplication(), packageName)
    }

    fun selectVpnFormat(format: VpnClientFormat) {
        _uiState.update { it.copy(selectedVpnFormat = format, isVpnConfigCopied = false) }
    }

    fun copyVpnMaskingConfig(format: VpnClientFormat) {
        viewModelScope.launch(Dispatchers.IO) {
            val count = VpnMaskingHelper.copyConfigToClipboardAsync(getApplication(), format)
            _uiState.update {
                it.copy(
                    isVpnConfigCopied = count > 0,
                    copiedAppCount = count,
                    selectedVpnFormat = format,
                    showVpnGuideDialog = true,
                    toastMessage = if (count == 0) "Не удалось скопировать конфигурацию в буфер обмена" else null
                )
            }
        }
    }

    fun showVpnGuide() {
        _uiState.update { it.copy(showVpnGuideDialog = true) }
    }

    fun dismissVpnGuideDialog() {
        _uiState.update { it.copy(showVpnGuideDialog = false) }
    }

    fun openVpnSettings() {
        VpnMaskingHelper.openVpnSettings(getApplication())
    }

    fun launchVpnClient(format: VpnClientFormat): Boolean {
        return VpnMaskingHelper.launchVpnClient(getApplication(), format)
    }

    fun toggleMicGuard(enabled: Boolean) {
        _uiState.update { state ->
            val updated = state.copy(isMicGuardEnabled = enabled)
            updated.copy(securityScoreReport = rebuildScoreReport(updated))
        }
        viewModelScope.launch(Dispatchers.IO) {
            prefs.edit().putBoolean(KEY_MIC_GUARD_ENABLED, enabled).apply()
        }
    }

    fun toggleJammerAutoEnabled(enabled: Boolean) {
        _uiState.update { it.copy(isJammerAutoEnabled = enabled) }
        viewModelScope.launch(Dispatchers.IO) {
            prefs.edit().putBoolean(KEY_JAMMER_AUTO_ENABLED, enabled).apply()
        }
    }

    fun toggleClipboardGuard(enabled: Boolean) {
        _uiState.update { state ->
            val updated = state.copy(isClipboardGuardEnabled = enabled)
            updated.copy(securityScoreReport = rebuildScoreReport(updated))
        }
        viewModelScope.launch(Dispatchers.IO) {
            prefs.edit().putBoolean(ClipboardGuardManager.KEY_CLIPBOARD_GUARD_ENABLED, enabled).apply()
            ClipboardGuardManager.updateStateFromPreferences(getApplication())
        }
    }

    fun clearClipboardAlert() {
        ClipboardGuardManager.clearAlert()
        _uiState.update { it.copy(clipboardShreddedAlert = null) }
    }

    /**
     * Phase 12.4: Toggles automated web link sanitization in clipboard.
     */
    fun toggleLinkSanitizer(enabled: Boolean) {
        _uiState.update { it.copy(isLinkSanitizerEnabled = enabled) }
        viewModelScope.launch(Dispatchers.IO) {
            ClipboardGuardManager.setLinkSanitizerEnabled(getApplication(), enabled)
        }
    }

    /**
     * Phase 12.4: Dismisses the phishing link threat banner.
     */
    fun clearPhishingAlert() {
        ClipboardGuardManager.clearPhishingAlert()
        _uiState.update { it.copy(phishingLinkAlert = null) }
    }

    /**
     * Phase 12.4: Resets the sanitized links counter.
     */
    fun resetSanitizedLinksCounter() {
        _uiState.update { it.copy(sanitizedLinksCount = 0) }
        viewModelScope.launch(Dispatchers.IO) {
            ClipboardGuardManager.resetSanitizedLinksCount(getApplication())
        }
    }

    fun toggleCallVault(enabled: Boolean) {
        _uiState.update { it.copy(isVaultEnabled = enabled) }
        viewModelScope.launch(Dispatchers.IO) {
            PrivateCallLogVaultManager.setVaultEnabled(getApplication(), enabled)
        }
    }

    fun toggleVaultExcludeTrusted(exclude: Boolean) {
        _uiState.update { it.copy(isVaultExcludeTrusted = exclude) }
        viewModelScope.launch(Dispatchers.IO) {
            PrivateCallLogVaultManager.setExcludeTrustedEnabled(getApplication(), exclude)
        }
    }

    fun toggleMessengerGuard(enabled: Boolean) {
        _uiState.update { it.copy(isMessengerGuardEnabled = enabled) }
        viewModelScope.launch(Dispatchers.IO) {
            MessengerCallGuardManager.setGuardEnabled(getApplication(), enabled)
        }
    }

    fun setMessengerGuardMode(mode: MessengerGuardMode) {
        _uiState.update { it.copy(messengerGuardMode = mode) }
        viewModelScope.launch(Dispatchers.IO) {
            MessengerCallGuardManager.setGuardMode(getApplication(), mode)
        }
    }

    fun openMessengerNotificationAccess() {
        MessengerCallGuardManager.openNotificationAccessSettings(getApplication())
    }

    fun openMessengerAccessibilityAccess() {
        MessengerCallGuardManager.openAccessibilitySettings(getApplication())
    }

    fun unlockVault() {
        _uiState.update { it.copy(isVaultUnlocked = true) }
    }

    fun lockVault() {
        _uiState.update { it.copy(isVaultUnlocked = false) }
    }

    fun toggleVipMode(enabled: Boolean) {
        _uiState.update { it.copy(isVipModeActive = enabled) }
        viewModelScope.launch(Dispatchers.IO) {
            VipModeManager.setVipModeActive(getApplication(), enabled)
        }
    }

    fun toggleBlockForeignPlus7(enabled: Boolean) {
        _uiState.update { it.copy(isBlockForeignPlus7Active = enabled) }
        viewModelScope.launch(Dispatchers.IO) {
            ru.antispam.app.util.KazakhstanBlockManager.setBlockForeignPlus7Active(getApplication(), enabled)
        }
    }

    fun clearVault() {
        viewModelScope.launch(Dispatchers.IO) {
            db.privateCallLogDao().clearAll()
        }
    }

    fun clearAlert() {
        _uiState.update { it.copy(lastAlertMessage = null) }
    }

    fun clearRevocationBanner() {
        _uiState.update { it.copy(revocationSuccessMessage = null) }
    }

    /**
     * Phase 11.4: Resets the shredded OTP counter.
     */
    fun resetShreddedOtpCounter() {
        _uiState.update { it.copy(shreddedOtpCount = 0) }
        viewModelScope.launch(Dispatchers.IO) {
            ClipboardGuardManager.resetShreddedOtpCount(getApplication())
        }
    }

    fun clearToastMessage() {
        _uiState.update { it.copy(toastMessage = null) }
    }

    /**
     * Phase 11.3: Toggles trust status for a NotificationListener application.
     * Exempts user-approved smartwatch companions from security penalties, enabling 100% score.
     */
    fun toggleTrustNotificationListener(packageName: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val currentTrusted = TrustedAppManager.isNotificationListenerTrusted(getApplication(), packageName)
            TrustedAppManager.setNotificationListenerTrusted(getApplication(), packageName, !currentTrusted)

            val trustedSet = TrustedAppManager.getTrustedNotificationListeners(getApplication())
            _uiState.update { state ->
                val updatedListeners = state.notificationListeners.map {
                    if (it.packageName.equals(packageName, ignoreCase = true)) {
                        it.copy(isTrusted = !currentTrusted)
                    } else {
                        it.copy(isTrusted = trustedSet.contains(it.packageName.lowercase()))
                    }
                }
                val highRiskCount = updatedListeners.count { it.riskLevel == ListenerRiskLevel.HIGH && !it.isTrusted && !it.isDeepSleeping }
                val updated = state.copy(
                    notificationListeners = updatedListeners,
                    highRiskListenersCount = highRiskCount
                )
                updated.copy(securityScoreReport = rebuildScoreReport(updated))
            }
        }
    }

    /**
     * Phase 11.3: Toggles trust status for an Accessibility Service application.
     * Exempts user-approved password managers (Bitwarden, KeePassDX) from security penalties, enabling 100% score.
     */
    fun toggleTrustAccessibilityService(packageName: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val currentTrusted = TrustedAppManager.isAccessibilityServiceTrusted(getApplication(), packageName)
            TrustedAppManager.setAccessibilityServiceTrusted(getApplication(), packageName, !currentTrusted)

            val trustedSet = TrustedAppManager.getTrustedAccessibilityServices(getApplication())
            _uiState.update { state ->
                val updatedServices = state.accessibilityServices.map {
                    if (it.packageName.equals(packageName, ignoreCase = true)) {
                        it.copy(isTrusted = !currentTrusted)
                    } else {
                        it.copy(isTrusted = trustedSet.contains(it.packageName.lowercase()))
                    }
                }
                val criticalCount = updatedServices.count { it.riskLevel == AccessibilityRiskLevel.CRITICAL && !it.isTrusted && !it.isDeepSleeping }
                val updated = state.copy(
                    accessibilityServices = updatedServices,
                    criticalAccessibilityCount = criticalCount
                )
                updated.copy(securityScoreReport = rebuildScoreReport(updated))
            }
        }
    }

    private fun rebuildScoreReport(state: PrivacyShieldUiState): SecurityScoreReport {
        val hasRootAdvisory = state.securityScoreReport?.issues?.any {
            it.type == SecurityIssueType.ROOT_OR_HOOK_ENVIRONMENT
        } == true
        val isRegOk = (state.securityScoreReport?.categoryBreakdown?.get("Реестр Минцифры") ?: 0) > 0
        val updatedInput = PrivacyAuditInput(
            isRegistryUpToDate = isRegOk,
            isMicGuardEnabled = state.isMicGuardEnabled,
            hasNotificationSpies = state.highRiskListenersCount > 0,
            isClipboardGuardEnabled = state.isClipboardGuardEnabled,
            hasMitmRootCa = state.hasMitmThreat,
            hasCriticalAccessibility = state.criticalAccessibilityCount > 0,
            hasVpnInventoryExposed = state.isVpnInventoryExposed,
            hasStealthGeoTrackers = state.triangulationCriticalCount > 0,
            hasRootOrHooks = hasRootAdvisory,
            hasCallForwarding = state.callForwardingReport.hasActiveForwarding,
            hasActive2GConnection = state.cellularSecurityReport.is2GActive,
            hasUntrustedAppThreats = state.criticalAppsCount > 0
        )
        return SecurityScoreEngine.calculateScore(updatedInput)
    }

    fun preparePermissionRevocation(appName: String, packageName: String) {
        _uiState.update {
            it.copy(
                pendingRevokeAppName = appName,
                pendingRevokePkg = packageName
            )
        }
        PrivacyScannerHelper.openAppSettings(getApplication(), packageName)
    }

    /**
     * Called on Activity ON_RESUME (Magnetic Onboarding):
     * Checks if the user revoked READ_PHONE_STATE in system settings.
     */
    fun checkPendingRevocationOnResume() {
        val pkg = _uiState.value.pendingRevokePkg ?: return
        val appName = _uiState.value.pendingRevokeAppName ?: pkg

        viewModelScope.launch(Dispatchers.IO) {
            val hasPhoneState = PrivacyScannerHelper.isPermissionGranted(
                getApplication(),
                pkg,
                "android.permission.READ_PHONE_STATE"
            )

            if (!hasPhoneState) {
                // Success: permission was revoked!
                _uiState.update {
                    it.copy(
                        pendingRevokePkg = null,
                        pendingRevokeAppName = null,
                        revocationSuccessMessage = "Отлично! Доступ к звонкам для $appName успешно ограничен."
                    )
                }
            } else {
                _uiState.update { it.copy(pendingRevokePkg = null, pendingRevokeAppName = null) }
            }
            refreshScan(force = true)
        }
    }

    /**
     * Toggles whether user has configured VPN routing / bypass for Russian apps and superapps.
     * When configured, eliminates the SUPERAPP_VPN_EXPOSED vulnerability penalty.
     */
    fun toggleVpnRoutingConfigured(configured: Boolean) {
        _uiState.update { it.copy(isVpnRoutingConfigured = configured) }
        viewModelScope.launch(Dispatchers.IO) {
            VpnMaskingHelper.setVpnRoutingConfigured(getApplication(), configured)
            refreshScan(force = true)
        }
    }

    /**
     * Whitelists an application across all privacy audits (Installed Apps Audit, SuperApp Shield,
     * Notification Listener, Accessibility) and triggers an immediate refresh.
     */
    fun trustApp(packageName: String, appName: String) {
        viewModelScope.launch(Dispatchers.IO) {
            TrustedAppManager.setAppTrusted(getApplication(), packageName, isTrusted = true)
            _uiState.update { it.copy(toastMessage = "«$appName» добавлено в доверенные") }
            refreshScan(force = true)
        }
    }

    /**
     * Whitelists a SuperApp with QUERY_ALL_PACKAGES so it is exempted from security penalties.
     */
    fun trustSuperApp(packageName: String) {
        viewModelScope.launch(Dispatchers.IO) {
            TrustedAppManager.setAppTrusted(getApplication(), packageName, isTrusted = true)
            _uiState.update { it.copy(toastMessage = "Приложение добавлено в доверенные") }
            refreshScan(force = true)
        }
    }

    /**
     * Removes an application from the trusted whitelist.
     */
    fun untrustApp(packageName: String) {
        viewModelScope.launch(Dispatchers.IO) {
            TrustedAppManager.setAppTrusted(getApplication(), packageName, isTrusted = false)
            _uiState.update { it.copy(toastMessage = "Приложение удалено из доверенных") }
            refreshScan(force = true)
        }
    }

    /**
     * Opens system battery optimization settings (Samsung One UI deep sleep / unrestricted).
     */
    fun openDeepSleepSettings() {
        val context = getApplication<Application>()
        val intent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        try {
            context.startActivity(intent)
        } catch (e: Exception) {
            Log.e("PrivacyShieldViewModel", "Failed to open deep sleep settings: ${e.message}")
        }
    }

    /**
     * Performs targeted action for an app threat detected in the unified audit.
     */
    fun handleAppThreatAction(app: AppPrivacyRisk, context: Context) {
        when (app.primaryActionType) {
            ru.antispam.app.privacy.AppThreatActionType.REVOKE_NOTIFICATION_LISTENER -> {
                openNotificationListenerSettings()
            }
            ru.antispam.app.privacy.AppThreatActionType.MANAGE_ACCESSIBILITY -> {
                openAccessibilitySettings()
            }
            ru.antispam.app.privacy.AppThreatActionType.PUT_IN_DEEP_SLEEP -> {
                openDeepSleepSettings()
            }
            ru.antispam.app.privacy.AppThreatActionType.TRUST_APP -> {
                trustApp(app.packageName, app.appName)
            }
            ru.antispam.app.privacy.AppThreatActionType.MANAGE_PERMISSIONS -> {
                preparePermissionRevocation(app.appName, app.packageName)
            }
        }
    }

    companion object {
        private const val KEY_MIC_GUARD_ENABLED = "mic_guard_enabled"
        private const val KEY_JAMMER_AUTO_ENABLED = "mic_jammer_auto_enabled"
    }
}

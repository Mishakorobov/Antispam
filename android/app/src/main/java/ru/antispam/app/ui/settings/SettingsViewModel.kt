package ru.antispam.app.ui.settings

import android.app.Application
import android.content.Context
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import ru.antispam.app.data.local.AppDatabase
import ru.antispam.app.data.repository.SyncRepository
import ru.antispam.app.data.repository.SyncResult
import ru.antispam.app.privacy.ClipboardGuardManager
import ru.antispam.app.privacy.FamilyLockManager
import ru.antispam.app.privacy.MessengerCallGuardManager
import ru.antispam.app.privacy.PrivateCallLogVaultManager
import ru.antispam.app.privacy.ProtectionPresetManager
import ru.antispam.app.privacy.model.ProtectionPreset
import ru.antispam.app.service.ProtectionStatusNotificationManager
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import ru.antispam.app.util.ContactLookupHelper
import ru.antispam.app.util.DeliveryModeManager
import ru.antispam.app.util.ImportResult
import ru.antispam.app.util.KazakhstanBlockManager
import ru.antispam.app.util.OfflineShareHelper
import ru.antispam.app.util.OemOnboardingHelper
import ru.antispam.app.util.OemVendor
import ru.antispam.app.util.VipModeManager
import ru.antispam.app.worker.SyncPoolsWorker

data class SettingsUiState(
    val blockSurveys: Boolean = true,
    val blockFinancial: Boolean = true,
    val blockSilentCalls: Boolean = true,
    val blockHiddenNumbers: Boolean = true,
    val postCallEnabled: Boolean = true,
    val postCallThresholdSeconds: Int = 30, // < 30 seconds
    val micGuardEnabled: Boolean = true,
    val jammerAutoEnabled: Boolean = true,
    val clipboardGuardEnabled: Boolean = true,
    val callVaultEnabled: Boolean = false,
    val deliveryModeActive: Boolean = false,
    val blockForeignPlus7Active: Boolean = false,
    val vipModeOnlyContacts: Boolean = false,
    val messengerGuardEnabled: Boolean = true,
    val hasContactsPermission: Boolean = true,
    val isMessengerNotifAccessGranted: Boolean = false,
    val pendingReportsCount: Int = 0,
    val currentDatabaseVersion: Long = 0L,
    val isSyncing: Boolean = false,
    val activePreset: ProtectionPreset = ProtectionPreset.ANTI_EAVESDROPPING,
    val oemVendor: OemVendor = OemVendor.GENERIC_AOSP,
    val isBatteryOptimizationIgnored: Boolean = true,
    val showOemBanner: Boolean = false,
    val isFamilyLockEnabled: Boolean = false,
    val isDeviceSecure: Boolean = false,
    val showStatusNotification: Boolean = true,
    val p2pMessage: String? = null,
    val isP2pSuccess: Boolean = false,
    val showManifestModal: Boolean = false,
    val pendingExportIntent: Intent? = null,
    val shareErrorMessage: String? = null
)

class SettingsViewModel(application: Application) : AndroidViewModel(application) {

    private val db = AppDatabase.getInstance(application)
    private val prefs = application.getSharedPreferences(ProtectionPresetManager.PREFS_SETTINGS, Context.MODE_PRIVATE)
    private val privacyPrefs = application.getSharedPreferences(ProtectionPresetManager.PREFS_PRIVACY, Context.MODE_PRIVATE)

    private val _uiState = MutableStateFlow(SettingsUiState())
    val uiState: StateFlow<SettingsUiState> = _uiState.asStateFlow()

    init {
        loadSettings()
    }

    fun loadSettings() {
        viewModelScope.launch(Dispatchers.IO) {
            val pendingCount = db.pendingReportDao().getCount()
            val ver = db.syncMetadataDao().getValueLong("last_delta_version") ?: 0L
            val activePreset = ProtectionPresetManager.getActivePreset(getApplication())

            val vendor = OemOnboardingHelper.detectOem()
            val isIgnored = OemOnboardingHelper.isIgnoringBatteryOptimizations(getApplication())
            val isBannerDismissed = prefs.getBoolean("oem_banner_dismissed", false)
            val shouldShowBanner = !isBannerDismissed && !isIgnored
            val app = getApplication<Application>()
            val isFamilyLock = FamilyLockManager.isFamilyLockEnabled(app)
            val isSecure = FamilyLockManager.isDeviceSecure(app)
            val micGuard = privacyPrefs.getBoolean(ProtectionPresetManager.KEY_MIC_GUARD_ENABLED, true)
            val jammerAuto = privacyPrefs.getBoolean(ProtectionPresetManager.KEY_JAMMER_AUTO_ENABLED, true)
            val clipboardGuard = privacyPrefs.getBoolean(ClipboardGuardManager.KEY_CLIPBOARD_GUARD_ENABLED, true)
            val callVault = PrivateCallLogVaultManager.isVaultEnabled(app)
            val deliveryActive = DeliveryModeManager.isDeliveryModeActive(app)
            val blockPlus7 = KazakhstanBlockManager.isBlockForeignPlus7Active(app)
            val vipMode = VipModeManager.isVipModeActive(app)
            val messengerGuard = MessengerCallGuardManager.isGuardEnabled(app)
            val hasContacts = ContactLookupHelper.hasContactsPermission(app)
            val notifGranted = MessengerCallGuardManager.isNotificationAccessEnabled(app)

            _uiState.update {
                it.copy(
                    blockSurveys = prefs.getBoolean("block_surveys", true),
                    blockFinancial = prefs.getBoolean("block_financial", true),
                    blockSilentCalls = prefs.getBoolean("block_silent", true),
                    blockHiddenNumbers = prefs.getBoolean("block_hidden_numbers", true),
                    postCallEnabled = prefs.getBoolean("post_call_enabled", true),
                    postCallThresholdSeconds = prefs.getInt("post_call_threshold", 30),
                    micGuardEnabled = micGuard,
                    jammerAutoEnabled = jammerAuto,
                    clipboardGuardEnabled = clipboardGuard,
                    callVaultEnabled = callVault,
                    deliveryModeActive = deliveryActive,
                    blockForeignPlus7Active = blockPlus7,
                    vipModeOnlyContacts = vipMode,
                    messengerGuardEnabled = messengerGuard,
                    hasContactsPermission = hasContacts,
                    isMessengerNotifAccessGranted = notifGranted,
                    pendingReportsCount = pendingCount,
                    currentDatabaseVersion = ver,
                    isSyncing = false,
                    activePreset = activePreset,
                    oemVendor = vendor,
                    isBatteryOptimizationIgnored = isIgnored,
                    showOemBanner = shouldShowBanner,
                    isFamilyLockEnabled = isFamilyLock,
                    isDeviceSecure = isSecure,
                    showStatusNotification = ProtectionStatusNotificationManager.isNotificationEnabled(app)
                )
            }
        }
    }

    fun toggleStatusNotification(enabled: Boolean) {
        _uiState.update { it.copy(showStatusNotification = enabled) }
        viewModelScope.launch(Dispatchers.IO) {
            ProtectionStatusNotificationManager.setNotificationEnabled(getApplication(), enabled)
        }
    }

    /**
     * Phase 11.5: Toggles Family Lock ("Защита родителей").
     */
    fun toggleFamilyLock(enabled: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            FamilyLockManager.setFamilyLockEnabled(getApplication(), enabled)
            loadSettings()
        }
    }

    /**
     * Phase 10.2: 1-Click Protection Presets switcher.
     * Applies the chosen paranoia profile across settings and privacy shields in a single transaction.
     */
    fun applyProtectionPreset(preset: ProtectionPreset) {
        val config = preset.getConfiguration()
        _uiState.update {
            it.copy(
                activePreset = preset,
                blockSurveys = config.blockSurveys,
                blockFinancial = config.blockFinancial,
                blockSilentCalls = config.blockSilentCalls,
                blockHiddenNumbers = config.blockHiddenNumbers,
                postCallEnabled = config.postCallEnabled,
                micGuardEnabled = config.micGuardEnabled,
                jammerAutoEnabled = config.jammerAutoEnabled,
                clipboardGuardEnabled = config.clipboardGuardEnabled,
                callVaultEnabled = config.callVaultEnabled,
                deliveryModeActive = config.deliveryModeActive,
                blockForeignPlus7Active = config.blockForeignPlus7Active,
                vipModeOnlyContacts = config.vipModeOnlyContacts,
                messengerGuardEnabled = config.messengerGuardEnabled
            )
        }
        viewModelScope.launch(Dispatchers.IO) {
            val app = getApplication<Application>()
            ProtectionPresetManager.applyPreset(app, preset)
            ProtectionStatusNotificationManager.updateNotification(app)
            loadSettings()
        }
    }

    /**
     * Phase 10.3: Opens the OEM-specific autostart or battery management screen.
     */
    fun openOemAutostartSettings() {
        OemOnboardingHelper.openAutostartSettings(getApplication())
        loadSettings()
    }

    /**
     * Phase 10.3: User can dismiss the OEM banner once configured or acknowledged.
     */
    fun dismissOemBanner() {
        _uiState.update { it.copy(showOemBanner = false) }
        viewModelScope.launch(Dispatchers.IO) {
            prefs.edit().putBoolean("oem_banner_dismissed", true).apply()
        }
    }

    fun setSetting(key: String, value: Boolean) {
        viewModelScope.launch(Dispatchers.IO) {
            prefs.edit().putBoolean(key, value).apply()
            loadSettings()
        }
    }

    fun openMessengerNotificationAccess() {
        MessengerCallGuardManager.openNotificationAccessSettings(getApplication())
    }

    fun openAppPermissionsSettings() {
        val app = getApplication<Application>()
        try {
            val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                data = Uri.fromParts("package", app.packageName, null)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            app.startActivity(intent)
        } catch (_: Exception) {}
    }

    fun triggerSyncNow() {
        _uiState.update { it.copy(isSyncing = true, p2pMessage = "Синхронизация с глобальной CDN...") }
        viewModelScope.launch(Dispatchers.IO) {
            val deviceHash = SyncPoolsWorker.getOrCreateDeviceHash(getApplication())
            val repository = SyncRepository(db, context = getApplication())
            try {
                when (val result = repository.synchronize(deviceHash)) {
                    is SyncResult.Success -> {
                        _uiState.update {
                            it.copy(
                                isSyncing = false,
                                isP2pSuccess = true,
                                p2pMessage = "База успешно обновлена: v${result.currentVersion} (+${result.addedCount} пулов)!"
                            )
                        }
                        loadSettings()
                    }
                    is SyncResult.NotModified -> {
                        _uiState.update {
                            it.copy(
                                isSyncing = false,
                                isP2pSuccess = true,
                                p2pMessage = "База уже актуальна (v${it.currentDatabaseVersion}). Новых спам-пулов нет."
                            )
                        }
                    }
                    is SyncResult.Failure -> {
                        _uiState.update {
                            it.copy(
                                isSyncing = false,
                                isP2pSuccess = false,
                                p2pMessage = "Ошибка синхронизации: ${result.message}"
                            )
                        }
                    }
                }
            } catch (e: Exception) {
                _uiState.update {
                    it.copy(
                        isSyncing = false,
                        isP2pSuccess = false,
                        p2pMessage = "Сбой сети: ${e.message ?: "проверьте интернет"}"
                    )
                }
            }
        }
    }

    /**
     * Phase 13.3: Prepares an Intent to export the local verified .aspb snapshot asynchronously on Dispatchers.IO.
     */
    fun requestOfflineShareExport() {
        viewModelScope.launch(Dispatchers.IO) {
            val exportIntent = OfflineShareHelper.prepareExportIntent(getApplication())
            if (exportIntent != null) {
                _uiState.update { it.copy(pendingExportIntent = exportIntent) }
            } else {
                _uiState.update {
                    it.copy(
                        shareErrorMessage = "Файл базы еще не сформирован. Нажмите «Обновить базу сейчас» для первоначальной загрузки."
                    )
                }
            }
        }
    }

    fun consumePendingExportIntent() {
        _uiState.update { it.copy(pendingExportIntent = null) }
    }

    fun clearShareError() {
        _uiState.update { it.copy(shareErrorMessage = null) }
    }

    /**
     * Phase 13.3: Imports an offline .aspb snapshot from a chosen File/Content URI with zero-trust Ed25519 verification.
     */
    fun importDatabaseFromUri(uri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            _uiState.update { it.copy(isSyncing = true, p2pMessage = "Проверка подписи Ed25519 и импорт...") }
            val result = OfflineShareHelper.importFromUri(getApplication(), uri, db)
            when (result) {
                is ImportResult.Success -> {
                    _uiState.update {
                        it.copy(
                            isSyncing = false,
                            isP2pSuccess = true,
                            p2pMessage = "Успешно импортировано ${result.addedCount} пулов (v${result.version})${if (result.dynamicConfigApplied) " с динамическими флагами" else ""}!"
                        )
                    }
                    loadSettings()
                }
                is ImportResult.AlreadyUpToDate -> {
                    _uiState.update {
                        it.copy(
                            isSyncing = false,
                            isP2pSuccess = true,
                            p2pMessage = "База уже актуальна (v${result.version}). Обновление не требуется."
                        )
                    }
                }
                is ImportResult.RollbackError -> {
                    _uiState.update {
                        it.copy(
                            isSyncing = false,
                            isP2pSuccess = false,
                            p2pMessage = "Отказ: обнаружена попытка отката версии базы (входящая: v${result.incomingVersion}, установлена: v${result.currentVersion})."
                        )
                    }
                }
                is ImportResult.SecurityError -> {
                    _uiState.update {
                        it.copy(
                            isSyncing = false,
                            isP2pSuccess = false,
                            p2pMessage = "Ошибка безопасности: ${result.reason}"
                        )
                    }
                }
                is ImportResult.Error -> {
                    _uiState.update {
                        it.copy(
                            isSyncing = false,
                            isP2pSuccess = false,
                            p2pMessage = "Сбой импорта: ${result.message}"
                        )
                    }
                }
            }
        }
    }

    fun clearP2pMessage() {
        _uiState.update { it.copy(p2pMessage = null) }
    }

    fun openManifestModal() {
        _uiState.update { it.copy(showManifestModal = true) }
    }

    fun closeManifestModal() {
        _uiState.update { it.copy(showManifestModal = false) }
    }
}

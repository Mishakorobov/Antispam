package ru.antispam.app.privacy

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import ru.antispam.app.privacy.model.ProtectionPreset
import ru.antispam.app.util.DeliveryModeManager
import ru.antispam.app.util.KazakhstanBlockManager
import ru.antispam.app.util.VipModeManager

class ProtectionPresetTest {

    private class InMemorySharedPreferences : SharedPreferences {
        private val data = mutableMapOf<String, Any?>()

        override fun getAll(): MutableMap<String, *> = data
        override fun getString(key: String?, defValue: String?): String? = (data[key] as? String) ?: defValue
        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
            (data[key] as? Set<String>)?.toMutableSet() ?: defValues
        override fun getInt(key: String?, defValue: Int): Int = (data[key] as? Int) ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = (data[key] as? Long) ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = (data[key] as? Float) ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = (data[key] as? Boolean) ?: defValue
        override fun contains(key: String?): Boolean = data.containsKey(key)
        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val temp = mutableMapOf<String, Any?>()
            override fun putString(k: String?, v: String?) = apply { temp[k ?: ""] = v }
            override fun putStringSet(k: String?, v: MutableSet<String>?) = apply { temp[k ?: ""] = v?.toSet() }
            override fun putInt(k: String?, v: Int) = apply { temp[k ?: ""] = v }
            override fun putLong(k: String?, v: Long) = apply { temp[k ?: ""] = v }
            override fun putFloat(k: String?, v: Float) = apply { temp[k ?: ""] = v }
            override fun putBoolean(k: String?, v: Boolean) = apply { temp[k ?: ""] = v }
            override fun remove(k: String?) = apply { temp[k ?: ""] = null }
            override fun clear() = apply { data.clear(); temp.clear() }
            override fun commit(): Boolean = true.also { apply() }
            override fun apply() {
                temp.forEach { (k, v) -> if (v == null) data.remove(k) else data[k] = v }
                temp.clear()
            }
        }
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    }

    private fun createTestContext(): Context {
        val prefsByName = mutableMapOf<String, InMemorySharedPreferences>()
        return object : ContextWrapper(null) {
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences {
                return prefsByName.getOrPut(name ?: "default") { InMemorySharedPreferences() }
            }
            override fun getSystemService(name: String): Any? = null
            override fun getApplicationContext(): Context = this
        }
    }

    @Test
    fun test_fromString_resolvesCorrectPreset() {
        assertEquals(ProtectionPreset.BASIC_COMFORT, ProtectionPreset.fromString("BASIC_COMFORT"))
        assertEquals(ProtectionPreset.BASIC_COMFORT, ProtectionPreset.fromString("basic_comfort"))
        assertEquals(ProtectionPreset.ANTI_EAVESDROPPING, ProtectionPreset.fromString("ANTI_EAVESDROPPING"))
        assertEquals(ProtectionPreset.MAX_BUNKER, ProtectionPreset.fromString("MAX_BUNKER"))
        assertEquals(ProtectionPreset.MAX_BUNKER, ProtectionPreset.fromString("max_bunker"))

        // Default fallbacks
        assertEquals(ProtectionPreset.ANTI_EAVESDROPPING, ProtectionPreset.fromString(null))
        assertEquals(ProtectionPreset.ANTI_EAVESDROPPING, ProtectionPreset.fromString("NON_EXISTENT_PRESET"))
    }

    @Test
    fun test_presetAttributes_areDescriptiveAndNotEmpty() {
        for (preset in ProtectionPreset.entries) {
            assertTrue("Title should not be blank for ${preset.name}", preset.title.isNotBlank())
            assertTrue("Subtitle should not be blank for ${preset.name}", preset.subtitle.isNotBlank())
            assertTrue("Description should not be blank for ${preset.name}", preset.description.isNotBlank())
        }
    }

    @Test
    fun test_basicComfortConfiguration() {
        val config = ProtectionPreset.BASIC_COMFORT.getConfiguration()

        assertTrue(config.blockSurveys)
        assertTrue(config.blockFinancial)
        assertTrue(config.blockSilentCalls)
        assertTrue(config.postCallEnabled)

        // Privacy shields are off in basic comfort mode
        assertFalse(config.micGuardEnabled)
        assertFalse(config.jammerAutoEnabled)
        assertFalse(config.clipboardGuardEnabled)
        assertFalse(config.callVaultEnabled)

        // Delivery mode is active (+2 hours bypass for couriers/taxis)
        assertTrue(config.deliveryModeActive)
        assertFalse(config.blockForeignPlus7Active)
        assertFalse(config.blockHiddenNumbers)
        assertFalse(config.messengerGuardEnabled)
    }

    @Test
    fun test_antiEavesdroppingConfiguration() {
        val config = ProtectionPreset.ANTI_EAVESDROPPING.getConfiguration()

        assertTrue(config.blockSurveys)
        assertTrue(config.blockFinancial)
        assertTrue(config.blockSilentCalls)
        assertTrue(config.blockHiddenNumbers)
        assertTrue(config.postCallEnabled)

        // Anti-eavesdropping shields active
        assertTrue(config.micGuardEnabled)
        assertTrue(config.jammerAutoEnabled)
        assertTrue(config.clipboardGuardEnabled)
        assertTrue(config.messengerGuardEnabled)
        assertFalse(config.callVaultEnabled)

        // Delivery bypass disabled to prevent spam courier spoofing
        assertFalse(config.deliveryModeActive)
        assertFalse(config.blockForeignPlus7Active)
    }

    @Test
    fun test_maxBunkerConfiguration() {
        val config = ProtectionPreset.MAX_BUNKER.getConfiguration()

        assertTrue(config.blockSurveys)
        assertTrue(config.blockFinancial)
        assertTrue(config.blockSilentCalls)

        // Stealth mode: post-call popups hidden to avoid snooping
        assertFalse("Post-call notifications must be hidden in Max Bunker mode", config.postCallEnabled)

        // All privacy shields active
        assertTrue(config.micGuardEnabled)
        assertTrue(config.jammerAutoEnabled)
        assertTrue(config.clipboardGuardEnabled)

        // Encrypted call log vault active
        assertTrue(config.callVaultEnabled)

        // Delivery bypass disabled & foreign +7 spoofing blocked
        assertFalse(config.deliveryModeActive)
        assertTrue(config.blockForeignPlus7Active)
        assertFalse(config.vipModeOnlyContacts)
        assertTrue(config.messengerGuardEnabled)
    }

    @Test
    fun test_elderlyCareConfiguration() {
        val config = ProtectionPreset.ELDERLY_CARE.getConfiguration()

        assertTrue(config.blockSurveys)
        assertTrue(config.blockFinancial)
        assertTrue(config.blockSilentCalls)
        assertTrue(config.micGuardEnabled)
        assertTrue(config.clipboardGuardEnabled)
        assertFalse("Trusted contacts must stay visible in normal history", config.callVaultEnabled)
        assertFalse(config.deliveryModeActive)
        assertTrue(config.blockForeignPlus7Active)
        assertTrue(config.vipModeOnlyContacts)
        assertTrue(config.messengerGuardEnabled)
    }

    @Test
    fun test_presetManagerConstants() {
        assertEquals("antispam_settings", ProtectionPresetManager.PREFS_SETTINGS)
        assertEquals("antispam_privacy_prefs", ProtectionPresetManager.PREFS_PRIVACY)
        assertEquals("active_protection_preset", ProtectionPresetManager.KEY_ACTIVE_PRESET)
        assertEquals("block_surveys", ProtectionPresetManager.KEY_BLOCK_SURVEYS)
        assertEquals("block_financial", ProtectionPresetManager.KEY_BLOCK_FINANCIAL)
        assertEquals("block_silent", ProtectionPresetManager.KEY_BLOCK_SILENT)
        assertEquals("block_hidden_numbers", ProtectionPresetManager.KEY_BLOCK_HIDDEN)
        assertEquals("post_call_enabled", ProtectionPresetManager.KEY_POST_CALL_ENABLED)
        assertEquals("mic_guard_enabled", ProtectionPresetManager.KEY_MIC_GUARD_ENABLED)
        assertEquals("mic_jammer_auto_enabled", ProtectionPresetManager.KEY_JAMMER_AUTO_ENABLED)
        assertEquals("call_incognito_vault_enabled", ProtectionPresetManager.KEY_VAULT_ENABLED)
    }

    @Test
    fun test_applyPreset_updatesAllManagersAndResetsCrossPresetState() {
        val context = createTestContext()
        val settingsPrefs = context.getSharedPreferences(ProtectionPresetManager.PREFS_SETTINGS, Context.MODE_PRIVATE)
        val privacyPrefs = context.getSharedPreferences(ProtectionPresetManager.PREFS_PRIVACY, Context.MODE_PRIVATE)

        // 1. Apply ELDERLY_CARE ("Только контакты")
        ProtectionPresetManager.applyPreset(context, ProtectionPreset.ELDERLY_CARE)
        assertEquals(ProtectionPreset.ELDERLY_CARE, ProtectionPresetManager.getActivePreset(context))
        assertTrue(VipModeManager.isVipModeActive(context))
        assertTrue(MessengerCallGuardManager.isGuardEnabled(context))
        assertEquals(MessengerGuardMode.BLOCK_UNKNOWN, MessengerCallGuardManager.getGuardMode(context))
        assertTrue(KazakhstanBlockManager.isBlockForeignPlus7Active(context))
        assertFalse(PrivateCallLogVaultManager.isVaultEnabled(context))
        assertFalse(DeliveryModeManager.isDeliveryModeActive(context))
        assertTrue(privacyPrefs.getBoolean(ProtectionPresetManager.KEY_MIC_GUARD_ENABLED, false))
        assertTrue(privacyPrefs.getBoolean(ClipboardGuardManager.KEY_CLIPBOARD_GUARD_ENABLED, false))
        assertTrue(settingsPrefs.getBoolean(ProtectionPresetManager.KEY_BLOCK_HIDDEN, false))

        // 2. Switch to MAX_BUNKER: messenger guard stays enabled, mode switches from BLOCK_UNKNOWN to BLOCK_SPAM_ONLY, vault turns ON
        ProtectionPresetManager.applyPreset(context, ProtectionPreset.MAX_BUNKER)
        assertEquals(ProtectionPreset.MAX_BUNKER, ProtectionPresetManager.getActivePreset(context))
        assertFalse(VipModeManager.isVipModeActive(context))
        assertTrue(MessengerCallGuardManager.isGuardEnabled(context))
        assertEquals(MessengerGuardMode.BLOCK_SPAM_ONLY, MessengerCallGuardManager.getGuardMode(context))
        assertTrue(PrivateCallLogVaultManager.isVaultEnabled(context))
        assertFalse(settingsPrefs.getBoolean(ProtectionPresetManager.KEY_POST_CALL_ENABLED, true))
        assertTrue(settingsPrefs.getBoolean(ProtectionPresetManager.KEY_BLOCK_HIDDEN, false))

        // 3. Switch to BASIC_COMFORT: delivery mode turns ON, shields & vault & messenger guard & hidden filter turn OFF
        ProtectionPresetManager.applyPreset(context, ProtectionPreset.BASIC_COMFORT)
        assertEquals(ProtectionPreset.BASIC_COMFORT, ProtectionPresetManager.getActivePreset(context))
        assertTrue(DeliveryModeManager.isDeliveryModeActive(context))
        assertTrue(settingsPrefs.getBoolean(ProtectionPresetManager.KEY_POST_CALL_ENABLED, false))
        assertFalse(settingsPrefs.getBoolean(ProtectionPresetManager.KEY_BLOCK_HIDDEN, true))
        assertFalse(VipModeManager.isVipModeActive(context))
        assertFalse(MessengerCallGuardManager.isGuardEnabled(context))
        assertFalse(KazakhstanBlockManager.isBlockForeignPlus7Active(context))
        assertFalse(PrivateCallLogVaultManager.isVaultEnabled(context))
        assertFalse(privacyPrefs.getBoolean(ProtectionPresetManager.KEY_MIC_GUARD_ENABLED, true))
        assertFalse(privacyPrefs.getBoolean(ProtectionPresetManager.KEY_JAMMER_AUTO_ENABLED, true))
        assertFalse(privacyPrefs.getBoolean(ClipboardGuardManager.KEY_CLIPBOARD_GUARD_ENABLED, true))
    }
}

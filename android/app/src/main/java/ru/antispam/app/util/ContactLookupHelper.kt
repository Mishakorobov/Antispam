package ru.antispam.app.util

import android.Manifest
import android.content.ContentResolver
import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.ContactsContract
import android.util.LruCache
import androidx.core.content.ContextCompat

object ContactLookupHelper {

    // Fast in-memory LRU cache to achieve < 0.2ms lookups for frequently calling contacts
    private val contactCache = LruCache<Long, Boolean>(1000)
    private val contactNameCache = LruCache<String, Boolean>(256)
    private val WHITESPACE_REGEX = Regex("\\s+")

    private val NON_PERSONAL_CALLER_LABELS = setOf(
        "unknown", "неизвестно", "неизвестный", "неизвестный номер", "скрытый номер",
        "max", "мах", "telegram", "whatsapp", "viber", "vk", "вконтакте",
        "входящий вызов", "incoming call", "звонок", "call", "аудиозвонок", "видеозвонок"
    )

    fun hasContactsPermission(context: Context): Boolean {
        return try {
            ContextCompat.checkSelfPermission(context, Manifest.permission.READ_CONTACTS) ==
                PackageManager.PERMISSION_GRANTED
        } catch (_: Exception) {
            false
        }
    }

    internal fun buildPhoneLookupCandidates(rawNumber: String, normalizedNumber: Long?): List<String> {
        val candidates = linkedSetOf<String>()
        val trimmed = rawNumber.trim()
        if (trimmed.isNotEmpty()) {
            candidates.add(trimmed)
        }
        if (normalizedNumber != null) {
            val e164 = "+$normalizedNumber"
            candidates.add(e164)
            if (candidates.size < 2) {
                candidates.add(normalizedNumber.toString())
            }
        }
        return candidates.toList()
    }

    internal fun normalizeContactName(name: String?): String {
        if (name.isNullOrBlank()) return ""
        return name.trim()
            .replace(WHITESPACE_REGEX, " ")
            .lowercase()
    }

    private fun queryPhoneLookupExists(contentResolver: ContentResolver, candidate: String): Boolean {
        val uri = Uri.withAppendedPath(
            ContactsContract.PhoneLookup.CONTENT_FILTER_URI,
            Uri.encode(candidate)
        )
        return contentResolver.query(
            uri,
            arrayOf(ContactsContract.PhoneLookup._ID),
            null,
            null,
            null
        )?.use { cursor -> cursor.moveToFirst() } ?: false
    }

    private fun queryNormalizedPhoneTableExists(contentResolver: ContentResolver, normalizedNumber: Long): Boolean {
        val e164 = "+$normalizedNumber"
        return contentResolver.query(
            ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
            arrayOf(ContactsContract.CommonDataKinds.Phone._ID),
            "${ContactsContract.CommonDataKinds.Phone.NORMALIZED_NUMBER} = ?",
            arrayOf(e164),
            null
        )?.use { cursor -> cursor.moveToFirst() } ?: false
    }

    fun isContact(contentResolver: ContentResolver, rawNumber: String, normalizedNumber: Long?): Boolean {
        if (normalizedNumber != null) {
            val cached = contactCache.get(normalizedNumber)
            if (cached != null) return cached
        }

        val candidates = buildPhoneLookupCandidates(rawNumber, normalizedNumber)
        val found = try {
            var matched = false
            for (candidate in candidates) {
                if (queryPhoneLookupExists(contentResolver, candidate)) {
                    matched = true
                    break
                }
            }
            if (!matched && normalizedNumber != null) {
                matched = queryNormalizedPhoneTableExists(contentResolver, normalizedNumber)
            }
            matched
        } catch (_: SecurityException) {
            // Permission READ_CONTACTS not granted
            false
        } catch (_: Exception) {
            false
        }

        if (normalizedNumber != null && found) {
            contactCache.put(normalizedNumber, true)
        }

        return found
    }

    /**
     * Checks whether a messenger caller display name matches an existing saved contact
     * using indexed ContactsContract.Contacts.CONTENT_FILTER_URI instead of a full table scan.
     */
    fun isContactByName(contentResolver: ContentResolver, callerName: String?): Boolean {
        val normTarget = normalizeContactName(callerName)
        if (normTarget.length < 2 || normTarget in NON_PERSONAL_CALLER_LABELS) {
            return false
        }

        contactNameCache.get(normTarget)?.let { return it }

        val found = try {
            val filterUri = Uri.withAppendedPath(
                ContactsContract.Contacts.CONTENT_FILTER_URI,
                Uri.encode(callerName?.trim().orEmpty())
            )
            contentResolver.query(
                filterUri,
                arrayOf(ContactsContract.Contacts.DISPLAY_NAME_PRIMARY),
                null,
                null,
                null
            )?.use { cursor ->
                val nameIdx = cursor.getColumnIndex(ContactsContract.Contacts.DISPLAY_NAME_PRIMARY)
                if (nameIdx < 0) return@use false
                while (cursor.moveToNext()) {
                    val contactName = normalizeContactName(cursor.getString(nameIdx))
                    if (contactName.isNotEmpty() && contactName == normTarget) {
                        return@use true
                    }
                }
                false
            } ?: false
        } catch (_: SecurityException) {
            false
        } catch (_: Exception) {
            false
        }

        if (found) {
            contactNameCache.put(normTarget, true)
        }
        return found
    }

    fun getContactDisplayName(contentResolver: ContentResolver, rawNumber: String, normalizedNumber: Long?): String? {
        val candidates = buildPhoneLookupCandidates(rawNumber, normalizedNumber)
        val projection = arrayOf(ContactsContract.PhoneLookup.DISPLAY_NAME)

        return try {
            for (candidate in candidates) {
                val uri = Uri.withAppendedPath(
                    ContactsContract.PhoneLookup.CONTENT_FILTER_URI,
                    Uri.encode(candidate)
                )
                val found = contentResolver.query(uri, projection, null, null, null)?.use { cursor ->
                    if (cursor.moveToFirst()) {
                        cursor.getString(cursor.getColumnIndexOrThrow(ContactsContract.PhoneLookup.DISPLAY_NAME))
                    } else null
                }
                if (!found.isNullOrBlank()) return found
            }
            null
        } catch (_: Exception) {
            null
        }
    }

    fun invalidateCache() {
        contactCache.evictAll()
        contactNameCache.evictAll()
    }
}

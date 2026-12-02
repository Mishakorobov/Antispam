package ru.antispam.app.privacy.remediation

import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * PrivilegedRemediationExecutor: Handles automated silent remediation on devices
 * with Root privileges (Magisk, KernelSU, APatch) or ADB/Shizuku access.
 *
 * If root is granted, system settings (NotificationListeners, runtime permissions)
 * can be revoked directly in the background without directing the user to system menus.
 */
object PrivilegedRemediationExecutor {

    private const val TAG = "PrivilegedRemediation"
    private val PACKAGE_NAME_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$")
    private val SERVICE_NAME_REGEX = Regex("^\\.?[a-zA-Z][a-zA-Z0-9_$.]*$")

    /**
     * Validates an Android package name strictly to prevent shell metacharacter injection.
     */
    fun isValidPackageName(packageName: String): Boolean {
        return PACKAGE_NAME_REGEX.matches(packageName.trim())
    }

    /**
     * Checks if a functional `su` binary is accessible on the device.
     */
    fun isRootAvailable(): Boolean {
        val paths = arrayOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/sd/xbin/su",
            "/system/bin/failsafe/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/data/local/su"
        )
        for (path in paths) {
            try {
                val f = File(path)
                if (f.exists() && f.canExecute()) return true
            } catch (_: Throwable) {}
        }
        return false
    }

    /**
     * Executes a privileged root shell command with a timeout while asynchronously draining
     * combined stdout/stderr so child pipe buffers cannot deadlock waitFor().
     */
    suspend fun executeRootCommand(command: String, timeoutSeconds: Long = 15): Boolean = withContext(Dispatchers.IO) {
        var process: Process? = null
        try {
            process = ProcessBuilder("su", "-c", command)
                .redirectErrorStream(true)
                .start()

            val outputBuilder = StringBuilder()
            val readerThread = Thread({
                try {
                    process.inputStream.bufferedReader().useLines { lines ->
                        lines.forEach { line ->
                            if (outputBuilder.length < 4096) {
                                outputBuilder.append(line).append('\n')
                            }
                        }
                    }
                } catch (_: Throwable) {
                }
            }, "su-output-drain").apply {
                isDaemon = true
                start()
            }

            val finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
            if (!finished) {
                process.destroyForcibly()
                readerThread.join(500)
                Log.w(TAG, "Root command timed out: $command")
                return@withContext false
            }

            readerThread.join(1000)
            val exitCode = process.exitValue()
            if (exitCode != 0) {
                Log.w(TAG, "Root command '$command' failed (exit=$exitCode): ${outputBuilder.toString().trim()}")
            } else {
                Log.d(TAG, "Root command '$command' exited with code 0")
            }
            return@withContext exitCode == 0
        } catch (e: Throwable) {
            process?.destroyForcibly()
            Log.w(TAG, "Failed to execute root command: ${e.message}")
            return@withContext false
        }
    }

    /**
     * Silently revokes NotificationListenerService access for a package.
     */
    suspend fun revokeNotificationListener(packageName: String, serviceName: String? = null): Boolean {
        val pkg = packageName.trim()
        if (!isValidPackageName(pkg)) {
            Log.w(TAG, "Rejected invalid packageName for revokeNotificationListener")
            return false
        }
        val cleanService = serviceName?.trim()?.takeIf { it.isNotEmpty() && SERVICE_NAME_REGEX.matches(it) }
        if (cleanService != null) {
            val component = "$pkg/$cleanService"
            if (executeRootCommand("cmd notification disallow_listener $component")) {
                return true
            }
        }
        return executeRootCommand("cmd appops set $pkg ACCESS_NOTIFICATIONS ignore")
    }

    /**
     * Silently revokes location permissions for a package.
     */
    suspend fun revokeLocationPermissions(packageName: String): Boolean {
        val pkg = packageName.trim()
        if (!isValidPackageName(pkg)) {
            Log.w(TAG, "Rejected invalid packageName for revokeLocationPermissions")
            return false
        }
        val r1 = executeRootCommand("pm revoke $pkg android.permission.ACCESS_FINE_LOCATION")
        val r2 = executeRootCommand("pm revoke $pkg android.permission.ACCESS_COARSE_LOCATION")
        return r1 || r2
    }

    /**
     * Silently revokes package visibility for a surveillance superapp.
     */
    suspend fun revokeQueryAllPackages(packageName: String): Boolean {
        val pkg = packageName.trim()
        if (!isValidPackageName(pkg)) {
            Log.w(TAG, "Rejected invalid packageName for revokeQueryAllPackages")
            return false
        }
        val cmd = "cmd appops set $pkg android:query_all_packages deny"
        return executeRootCommand(cmd)
    }
}

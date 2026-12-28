package org.sondakit.android

import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.provider.Settings
import androidx.core.content.ContextCompat
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin

@InvokeArg
class SettingsPanelArgs {
    var panel: String = "internet"
}

@InvokeArg
class ForegroundServiceArgs {
    var active: Boolean = false
    var label: String? = null
}

@TauriPlugin
class SondakitAndroidPlugin(private val activity: Activity) : Plugin(activity) {

    @Command
    fun getEnvironmentSnapshot(invoke: Invoke) {
        val ctx = activity.applicationContext
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val activeNetwork = cm.activeNetwork
        val caps = activeNetwork?.let { cm.getNetworkCapabilities(it) }
        val linkProps = activeNetwork?.let { cm.getLinkProperties(it) }

        val transport = when {
            caps == null -> "None"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "VPN"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "Ethernet"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "Cellular"
            else -> "Other"
        }

        val batteryIntent = ctx.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        val level = batteryIntent?.getIntExtra(BatteryManager.EXTRA_LEVEL, -1) ?: -1
        val scale = batteryIntent?.getIntExtra(BatteryManager.EXTRA_SCALE, -1) ?: -1
        val pct = if (level >= 0 && scale > 0) (level * 100) / scale else null
        val plugged = batteryIntent?.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0) ?: 0
        val status = batteryIntent?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING ||
            status == BatteryManager.BATTERY_STATUS_FULL
        val powerSource = if (plugged > 0) "ac" else "battery"

        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        val managed = try {
            !(dpm?.activeAdmins.isNullOrEmpty())
        } catch (_: Throwable) {
            false
        }

        val dnsArray = JSArray()
        linkProps?.dnsServers?.forEach { addr ->
            addr.hostAddress?.let { dnsArray.put(it) }
        }

        val addrArray = JSArray()
        linkProps?.linkAddresses?.forEach { la ->
            addrArray.put(la.toString())
        }

        val result = JSObject().apply {
            put("androidRelease", Build.VERSION.RELEASE ?: "unknown")
            put("sdkInt", Build.VERSION.SDK_INT)
            put("deviceModel", "${Build.MANUFACTURER} ${Build.MODEL}".trim())
            if (pct != null) put("batteryPercent", pct)
            put("charging", charging)
            put("powerSource", powerSource)
            put("isWorkOrMdmManaged", managed)
            put("activeTransport", transport)
            put(
                "isValidated",
                caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
            )
            put(
                "isMetered",
                caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED) == false
            )
            put(
                "hasCaptivePortal",
                caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) == true
            )
            put("interfaceName", linkProps?.interfaceName ?: "")
            put("dnsServers", dnsArray)
            put("privateDnsActive", linkProps?.isPrivateDnsActive == true)
            linkProps?.privateDnsServerName?.let { put("privateDnsServer", it) }
            put("linkAddresses", addrArray)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && linkProps != null && linkProps.mtu > 0) {
                put("mtu", linkProps.mtu)
            }
            put("foregroundServiceRunning", SondakitDiagnosticService.isRunning)
        }

        invoke.resolve(result)
    }

    @Command
    fun openSettingsPanel(invoke: Invoke) {
        val args = invoke.parseArgs(SettingsPanelArgs::class.java)
        val primaryAction = when (args.panel.lowercase()) {
            "wifi" -> Settings.Panel.ACTION_WIFI
            "volume" -> Settings.Panel.ACTION_VOLUME
            "print" -> Settings.ACTION_PRINT_SETTINGS
            "dns" -> Settings.ACTION_WIRELESS_SETTINGS
            else -> Settings.Panel.ACTION_INTERNET_CONNECTIVITY
        }

        val fallbackAction = when (args.panel.lowercase()) {
            "wifi" -> Settings.ACTION_WIFI_SETTINGS
            "volume" -> Settings.ACTION_SOUND_SETTINGS
            "print" -> Settings.ACTION_SETTINGS
            else -> Settings.ACTION_WIRELESS_SETTINGS
        }

        val res = JSObject()
        try {
            val intent = Intent(primaryAction).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            activity.startActivity(intent)
            res.put("opened", true)
            res.put("actionUsed", primaryAction)
            res.put("note", "Opened native Android settings panel.")
        } catch (_: Throwable) {
            try {
                val fallback = Intent(fallbackAction).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                activity.startActivity(fallback)
                res.put("opened", true)
                res.put("actionUsed", fallbackAction)
                res.put("note", "Primary panel unavailable on this OEM; opened fallback settings screen.")
            } catch (e: Throwable) {
                res.put("opened", false)
                res.put("actionUsed", fallbackAction)
                res.put("note", "Could not open Android settings: ${e.message}")
            }
        }
        invoke.resolve(res)
    }

    @Command
    fun toggleForegroundService(invoke: Invoke) {
        val args = invoke.parseArgs(ForegroundServiceArgs::class.java)
        val ctx = activity.applicationContext
        val res = JSObject()

        try {
            if (args.active) {
                val intent = Intent(ctx, SondakitDiagnosticService::class.java).apply {
                    action = SondakitDiagnosticService.ACTION_START
                    putExtra(
                        SondakitDiagnosticService.EXTRA_LABEL,
                        args.label ?: "Running diagnostic probe"
                    )
                }
                ContextCompat.startForegroundService(ctx, intent)
                res.put("running", true)
                res.put("note", "Foreground diagnostic service started.")
            } else {
                val intent = Intent(ctx, SondakitDiagnosticService::class.java).apply {
                    action = SondakitDiagnosticService.ACTION_STOP
                }
                ctx.startService(intent)
                res.put("running", false)
                res.put("note", "Foreground diagnostic service stopped.")
            }
        } catch (e: Throwable) {
            res.put("running", SondakitDiagnosticService.isRunning)
            res.put("note", "Foreground service error: ${e.message}")
        }
        invoke.resolve(res)
    }
}

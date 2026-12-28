package org.sondakit.android

import android.Manifest
import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.provider.Settings
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.util.ArrayDeque

@InvokeArg
class SettingsPanelArgs {
    var panel: String = "internet"
}

@InvokeArg
class ForegroundServiceArgs {
    var active: Boolean = false
    var label: String? = null
}

@InvokeArg
class PermissionRequestArgs {
    var permission: String = "nearby_wifi"
}

@InvokeArg
class ShareReportArgs {
    var title: String = "Sondakit Diagnostic Report"
    var content: String = ""
}

@TauriPlugin
class SondakitAndroidPlugin(private val activity: Activity) : Plugin(activity) {

    companion object {
        private const val WIFI_SCAN_WINDOW_MS = 120_000L
        private const val WIFI_SCAN_MAX_IN_WINDOW = 4
        private const val REQ_CODE_DIAGNOSTIC_PERM = 4201
        private val scanTimestampsMs = ArrayDeque<Long>()

        @Synchronized
        fun remainingScanBudget(nowMs: Long = System.currentTimeMillis()): Int {
            pruneOldScans(nowMs)
            return (WIFI_SCAN_MAX_IN_WINDOW - scanTimestampsMs.size).coerceAtLeast(0)
        }

        @Synchronized
        fun tryRecordScan(nowMs: Long = System.currentTimeMillis()): Boolean {
            pruneOldScans(nowMs)
            if (scanTimestampsMs.size >= WIFI_SCAN_MAX_IN_WINDOW) return false
            scanTimestampsMs.addLast(nowMs)
            return true
        }

        private fun pruneOldScans(nowMs: Long) {
            val cutoff = nowMs - WIFI_SCAN_WINDOW_MS
            while (scanTimestampsMs.isNotEmpty() && scanTimestampsMs.first() <= cutoff) {
                scanTimestampsMs.removeFirst()
            }
        }
    }

    private fun hasPermission(perm: String): Boolean {
        return ContextCompat.checkSelfPermission(activity, perm) == PackageManager.PERMISSION_GRANTED
    }

    @Suppress("DEPRECATION")
    private fun extractWifiDetails(
        ctx: Context,
        caps: NetworkCapabilities?
    ): Triple<WifiInfo?, Int?, Int> {
        val wm = ctx.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            ?: return Triple(null, null, remainingScanBudget())

        val wifiInfo: WifiInfo? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            (caps?.transportInfo as? WifiInfo) ?: try {
                wm.connectionInfo
            } catch (_: SecurityException) {
                null
            }
        } else {
            try {
                wm.connectionInfo
            } catch (_: SecurityException) {
                null
            }
        }

        // Read cached scanResults only (never aggressive polling; respect 4 scans / 2 min limit)
        var strongestNeighborDbm: Int? = null
        val currentSsid = wifiInfo?.ssid?.trim('"')?.takeIf { it.isNotEmpty() && it != "<unknown ssid>" }
        val currentBssid = wifiInfo?.bssid
        try {
            val results = wm.scanResults
            if (currentSsid != null && results != null) {
                for (r in results) {
                    val ssid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        r.wifiSsid?.toString()?.trim('"')
                    } else {
                        r.SSID
                    }
                    if (ssid == currentSsid && r.BSSID != currentBssid) {
                        if (strongestNeighborDbm == null || r.level > strongestNeighborDbm) {
                            strongestNeighborDbm = r.level
                        }
                    }
                }
            }
        } catch (_: SecurityException) {
            // Expected when NEARBY_WIFI_DEVICES / location permission not granted
        }

        return Triple(wifiInfo, strongestNeighborDbm, remainingScanBudget())
    }

    @Command
    fun getEnvironmentSnapshot(invoke: Invoke) {
        val ctx = activity.applicationContext
        val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        val activeNetwork = cm.activeNetwork
        val caps = activeNetwork?.let { cm.getNetworkCapabilities(it) }
        val linkProps = activeNetwork?.let { cm.getLinkProperties(it) }

        val isVpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val transport = when {
            caps == null -> "None"
            isVpn -> "VPN"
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
        val healthCode = batteryIntent?.getIntExtra(BatteryManager.EXTRA_HEALTH, BatteryManager.BATTERY_HEALTH_UNKNOWN)
            ?: BatteryManager.BATTERY_HEALTH_UNKNOWN
        val batteryHealth = when (healthCode) {
            BatteryManager.BATTERY_HEALTH_GOOD -> "Good"
            BatteryManager.BATTERY_HEALTH_OVERHEAT -> "Overheat"
            BatteryManager.BATTERY_HEALTH_DEAD -> "Dead"
            BatteryManager.BATTERY_HEALTH_OVER_VOLTAGE -> "OverVoltage"
            BatteryManager.BATTERY_HEALTH_COLD -> "Cold"
            else -> "Unknown"
        }

        val statFs = try {
            StatFs(Environment.getDataDirectory().path)
        } catch (_: Throwable) {
            null
        }
        val storageTotalBytes = statFs?.totalBytes
        val storageFreeBytes = statFs?.availableBytes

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

        val (wifiInfo, strongestNeighborDbm, scanBudget) = extractWifiDetails(ctx, caps)
        val cleanSsid = wifiInfo?.ssid?.trim('"')?.takeIf { it.isNotEmpty() && it != "<unknown ssid>" }
        val rssiDbm = wifiInfo?.rssi?.takeIf { it > -127 && it < 0 }
        val linkSpeedMbps = wifiInfo?.linkSpeed?.takeIf { it > 0 }
        val httpProxy = linkProps?.httpProxy?.let { p ->
            if (!p.host.isNullOrEmpty()) "${p.host}:${p.port}" else p.pacFileUrl?.toString()
        }

        val nearbyWifiGranted = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            hasPermission(Manifest.permission.NEARBY_WIFI_DEVICES)
        } else {
            hasPermission(Manifest.permission.ACCESS_WIFI_STATE)
        }
        val localNetworkGranted = if (Build.VERSION.SDK_INT >= 36) {
            hasPermission("android.permission.ACCESS_LOCAL_NETWORK")
        } else {
            true
        }

        val result = JSObject().apply {
            put("androidRelease", Build.VERSION.RELEASE ?: "unknown")
            put("sdkInt", Build.VERSION.SDK_INT)
            put("deviceModel", "${Build.MANUFACTURER} ${Build.MODEL}".trim())
            if (pct != null) put("batteryPercent", pct)
            put("charging", charging)
            put("powerSource", powerSource)
            put("batteryHealth", batteryHealth)
            if (storageTotalBytes != null) put("storageTotalBytes", storageTotalBytes)
            if (storageFreeBytes != null) put("storageFreeBytes", storageFreeBytes)
            put("isWorkOrMdmManaged", managed)
            put("activeTransport", transport)
            put("isVpnActive", isVpn)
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
            if (httpProxy != null) put("httpProxy", httpProxy)
            put("linkAddresses", addrArray)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && linkProps != null && linkProps.mtu > 0) {
                put("mtu", linkProps.mtu)
            }
            if (cleanSsid != null) put("wifiSsid", cleanSsid)
            if (rssiDbm != null) put("wifiRssiDbm", rssiDbm)
            if (linkSpeedMbps != null) put("wifiLinkSpeedMbps", linkSpeedMbps)
            if (strongestNeighborDbm != null) put("wifiStrongestNeighborDbm", strongestNeighborDbm)
            put("wifiScanBudgetRemaining", scanBudget)
            put("nearbyWifiGranted", nearbyWifiGranted)
            put("localNetworkGranted", localNetworkGranted)
            put("foregroundServiceRunning", SondakitDiagnosticService.isRunning)
        }

        invoke.resolve(result)
    }

    @Command
    fun requestDiagnosticPermission(invoke: Invoke) {
        val args = invoke.parseArgs(PermissionRequestArgs::class.java)
        val targetPerm = when (args.permission.lowercase()) {
            "local_network" -> "android.permission.ACCESS_LOCAL_NETWORK"
            else -> Manifest.permission.NEARBY_WIFI_DEVICES
        }
        val res = JSObject()
        if (hasPermission(targetPerm)) {
            res.put("granted", true)
            res.put("requested", false)
            res.put("note", "Permission $targetPerm is already granted.")
            invoke.resolve(res)
            return
        }
        try {
            ActivityCompat.requestPermissions(activity, arrayOf(targetPerm), REQ_CODE_DIAGNOSTIC_PERM)
            res.put("granted", false)
            res.put("requested", true)
            res.put("note", "Requested runtime permission $targetPerm from user.")
        } catch (e: Throwable) {
            res.put("granted", false)
            res.put("requested", false)
            res.put("note", "Permission request unavailable on this API level: ${e.message}")
        }
        invoke.resolve(res)
    }

    @Command
    fun discoverIppPrinters(invoke: Invoke) {
        val ctx = activity.applicationContext
        val nsd = ctx.getSystemService(Context.NSD_SERVICE) as? NsdManager
        val res = JSObject()
        val printers = JSArray()
        if (nsd == null) {
            res.put("printers", printers)
            res.put("note", "Android NsdManager is unavailable on this device.")
            invoke.resolve(res)
            return
        }

        val discovered = mutableListOf<String>()
        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {}
            override fun onServiceFound(service: NsdServiceInfo) {
                val entry = "${service.serviceName} (${service.serviceType})"
                synchronized(discovered) {
                    if (!discovered.contains(entry)) {
                        discovered.add(entry)
                    }
                }
            }
            override fun onServiceLost(service: NsdServiceInfo) {}
            override fun onDiscoveryStopped(serviceType: String) {}
            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {}
            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {}
        }

        try {
            nsd.discoverServices("_ipp._tcp.", NsdManager.PROTOCOL_DNS_SD, listener)
            Thread.sleep(1500)
            try {
                nsd.stopServiceDiscovery(listener)
            } catch (_: Throwable) {}
            synchronized(discovered) {
                for (item in discovered) {
                    printers.put(item)
                }
            }
            res.put("printers", printers)
            res.put("note", "Scanned local mDNS _ipp._tcp. for Mopria / IPP Everywhere printers.")
        } catch (e: Throwable) {
            res.put("printers", printers)
            res.put("note", "mDNS discovery restricted or failed (check ACCESS_LOCAL_NETWORK on Android 17): ${e.message}")
        }
        invoke.resolve(res)
    }

    @Command
    fun openSettingsPanel(invoke: Invoke) {
        val args = invoke.parseArgs(SettingsPanelArgs::class.java)
        val primaryAction = when (args.panel.lowercase()) {
            "wifi" -> Settings.Panel.ACTION_WIFI
            "volume" -> Settings.Panel.ACTION_VOLUME
            "print" -> Settings.ACTION_PRINT_SETTINGS
            "dns" -> Settings.ACTION_WIRELESS_SETTINGS
            "date" -> Settings.ACTION_DATE_SETTINGS
            "vpn" -> Settings.ACTION_VPN_SETTINGS
            else -> Settings.Panel.ACTION_INTERNET_CONNECTIVITY
        }

        val fallbackAction = when (args.panel.lowercase()) {
            "wifi" -> Settings.ACTION_WIFI_SETTINGS
            "volume" -> Settings.ACTION_SOUND_SETTINGS
            "print" -> Settings.ACTION_SETTINGS
            "date" -> Settings.ACTION_SETTINGS
            "vpn" -> Settings.ACTION_WIRELESS_SETTINGS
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
    fun shareReportText(invoke: Invoke) {
        val args = invoke.parseArgs(ShareReportArgs::class.java)
        val res = JSObject()
        try {
            val sendIntent = Intent(Intent.ACTION_SEND).apply {
                type = "text/plain"
                putExtra(Intent.EXTRA_SUBJECT, args.title)
                putExtra(Intent.EXTRA_TEXT, args.content)
            }
            val chooser = Intent.createChooser(sendIntent, args.title)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            activity.startActivity(chooser)
            res.put("shared", true)
            res.put("note", "Opened Android system share sheet.")
        } catch (e: Throwable) {
            res.put("shared", false)
            res.put("note", "Could not open Android share sheet: ${e.message}")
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

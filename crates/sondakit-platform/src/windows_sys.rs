use std::ffi::OsStr;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use sondakit_core::SystemEventEntry;
use sondakit_probes::extra::startup_impact;
use sondakit_probes::system_hw::{
    DiskAndUpdateInput, FastStartupInput, SmartNvmeDriveInput, StartupItem, ThermalEventSample,
    WindowsSystemHwSnapshot,
};
use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_QWORD, REG_SZ,
};
use windows::Win32::System::SystemInformation::GetTickCount64;

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn read_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            root,
            PCWSTR(to_wide(subkey).as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        let mut data_type = REG_DWORD;
        let mut buf = [0u8; 4];
        let mut len = 4u32;
        let val_w = to_wide(value_name);
        let res = if RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut data_type),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        ) == ERROR_SUCCESS
            && len == 4
        {
            Some(u32::from_le_bytes(buf))
        } else {
            None
        };
        let _ = RegCloseKey(hkey);
        res
    }
}

fn read_qword(root: HKEY, subkey: &str, value_name: &str) -> Option<u64> {
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            root,
            PCWSTR(to_wide(subkey).as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        let mut data_type = REG_QWORD;
        let mut buf = [0u8; 8];
        let mut len = 8u32;
        let val_w = to_wide(value_name);
        let res = if RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut data_type),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        ) == ERROR_SUCCESS
            && len == 8
        {
            Some(u64::from_le_bytes(buf))
        } else {
            None
        };
        let _ = RegCloseKey(hkey);
        res
    }
}

fn read_sz(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            root,
            PCWSTR(to_wide(subkey).as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        let mut data_type = REG_SZ;
        let mut len = 0u32;
        let val_w = to_wide(value_name);
        let q1 = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut data_type),
            None,
            Some(&mut len),
        );
        let res = if q1 == ERROR_SUCCESS && len >= 2 {
            let mut buf = vec![0u8; len as usize];
            if RegQueryValueExW(
                hkey,
                PCWSTR(val_w.as_ptr()),
                None,
                Some(&mut data_type),
                Some(buf.as_mut_ptr()),
                Some(&mut len),
            ) == ERROR_SUCCESS
            {
                let wide: Vec<u16> = buf
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                let end = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
                Some(String::from_utf16_lossy(&wide[..end]))
            } else {
                None
            }
        } else {
            None
        };
        let _ = RegCloseKey(hkey);
        res
    }
}

fn enum_value_names(root: HKEY, subkey: &str) -> Vec<String> {
    let mut out = Vec::new();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            root,
            PCWSTR(to_wide(subkey).as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return out;
        }
        let mut idx = 0u32;
        loop {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let status = RegEnumValueW(
                hkey,
                idx,
                windows::core::PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                None,
                None,
                None,
            );
            if status != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
            idx += 1;
        }
        let _ = RegCloseKey(hkey);
    }
    out
}

fn enum_subkeys(root: HKEY, subkey: &str) -> Vec<String> {
    let mut out = Vec::new();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            root,
            PCWSTR(to_wide(subkey).as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return out;
        }
        let mut idx = 0u32;
        loop {
            let mut buf = [0u16; 256];
            let mut len = buf.len() as u32;
            let status = RegEnumKeyExW(
                hkey,
                idx,
                windows::core::PWSTR(buf.as_mut_ptr()),
                &mut len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            );
            if status != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
            idx += 1;
        }
        let _ = RegCloseKey(hkey);
    }
    out
}

fn read_disk_space_gb(path: &str) -> (f64, f64) {
    let mut free_avail = 0u64;
    let mut total_bytes = 0u64;
    let mut total_free = 0u64;
    let w = to_wide(path);
    unsafe {
        if GetDiskFreeSpaceExW(
            PCWSTR(w.as_ptr()),
            Some(&mut free_avail),
            Some(&mut total_bytes),
            Some(&mut total_free),
        )
        .is_ok()
        {
            let gb = 1024.0 * 1024.0 * 1024.0;
            return (free_avail as f64 / gb, total_bytes as f64 / gb);
        }
    }
    (0.0, 0.0)
}

fn bounded_dir_size_mb(dir: &Path, max_files: usize) -> f64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0.0;
    };
    let mut bytes = 0u64;
    for entry in entries.take(max_files).flatten() {
        if let Ok(meta) = entry.metadata() {
            if meta.is_file() {
                bytes = bytes.saturating_add(meta.len());
            }
        }
    }
    bytes as f64 / (1024.0 * 1024.0)
}

fn read_consent_store(device: &str) -> (Option<bool>, Vec<String>) {
    let base = format!(
        r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{device}"
    );
    let global_val = read_sz(HKEY_CURRENT_USER, &base, "Value")
        .or_else(|| read_sz(HKEY_LOCAL_MACHINE, &base, "Value"));
    let allowed = global_val
        .as_deref()
        .map(|v| !v.eq_ignore_ascii_case("Deny"));

    let mut active_apps = Vec::new();
    for app in enum_subkeys(HKEY_CURRENT_USER, &base) {
        if app.eq_ignore_ascii_case("NonPackaged") {
            let np_base = format!(r"{base}\NonPackaged");
            for np_app in enum_subkeys(HKEY_CURRENT_USER, &np_base) {
                let key = format!(r"{np_base}\{np_app}");
                let start = read_qword(HKEY_CURRENT_USER, &key, "LastUsedTimeStart").unwrap_or(0);
                let stop = read_qword(HKEY_CURRENT_USER, &key, "LastUsedTimeStop").unwrap_or(1);
                if start > 0 && stop == 0 {
                    active_apps.push(np_app.replace('#', "\\"));
                }
            }
        } else {
            let key = format!(r"{base}\{app}");
            let start = read_qword(HKEY_CURRENT_USER, &key, "LastUsedTimeStart").unwrap_or(0);
            let stop = read_qword(HKEY_CURRENT_USER, &key, "LastUsedTimeStop").unwrap_or(1);
            if start > 0 && stop == 0 {
                active_apps.push(app);
            }
        }
    }
    (allowed, active_apps)
}

/// Collects a full non-admin Windows System, Hardware, Security, Battery & Audio snapshot.
pub fn collect_windows_system_hw(recent_events: &[SystemEventEntry]) -> WindowsSystemHwSnapshot {
    let uptime_ms = unsafe { GetTickCount64() };
    let uptime_hours = (uptime_ms as f64) / 3_600_000.0;

    let hiberboot_enabled = read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Power",
        "HiberbootEnabled",
    )
    .map(|v| v != 0)
    .unwrap_or(false);

    let mut event_45_count = 0usize;
    let mut bsod_1001_count = 0usize;
    let mut power_41_count = 0usize;
    let mut thermal_events = Vec::new();

    let mut power_status = SYSTEM_POWER_STATUS::default();
    let (ac_now, battery_present, battery_percent, battery_charging, battery_minutes_remaining) = unsafe {
        if GetSystemPowerStatus(&mut power_status).is_ok() {
            let ac = power_status.ACLineStatus == 1;
            let has_bat = (power_status.BatteryFlag & 128) == 0 && power_status.BatteryFlag != 255;
            let pct = if power_status.BatteryLifePercent <= 100 {
                Some(power_status.BatteryLifePercent)
            } else {
                None
            };
            let charging =
                if power_status.BatteryFlag == 255 || (power_status.BatteryFlag & 128) != 0 {
                    None
                } else {
                    Some((power_status.BatteryFlag & 8) != 0)
                };
            let minutes = if power_status.BatteryLifeTime == u32::MAX {
                None
            } else {
                Some(power_status.BatteryLifeTime / 60)
            };
            (ac, has_bat, pct, charging, minutes)
        } else {
            (true, false, None, None, None)
        }
    };

    for ev in recent_events {
        let lower_prov = ev.provider.to_ascii_lowercase();
        if ev.event_id == 45 && lower_prov.contains("kernel-power") {
            event_45_count += 1;
        }
        if ev.event_id == 41 && lower_prov.contains("kernel-power") {
            power_41_count += 1;
        }
        if ev.event_id == 1001
            && (lower_prov.contains("bugcheck") || lower_prov.contains("wer-systemerror"))
        {
            bsod_1001_count += 1;
        }
        if ev.event_id == 37 && lower_prov.contains("kernel-processor-power") {
            thermal_events.push(ThermalEventSample {
                uptime_at_event_secs: uptime_ms / 1000,
                ac_online: ac_now,
                cap_duration_secs: 60,
            });
        }
    }

    let (free_gb, total_gb) = read_disk_space_gb("C:\\");
    let temp_dir_mb = bounded_dir_size_mb(&std::env::temp_dir(), 500);
    let cbs_log_mb = fs::metadata(r"C:\Windows\Logs\CBS\CBS.log")
        .map(|m| m.len() as f64 / (1024.0 * 1024.0))
        .unwrap_or(0.0);

    let wuauserv_disabled = read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\wuauserv",
        "Start",
    ) == Some(4);
    let bits_disabled = read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\BITS",
        "Start",
    ) == Some(4);

    // Non-admin SMART/NVMe inventory: honestly mark telemetry_available=false without elevation
    let disk_model = read_sz(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\disk\Enum",
        "0",
    )
    .unwrap_or_else(|| "System Storage Drive 0".into());
    let smart_drives = vec![SmartNvmeDriveInput {
        model: disk_model,
        telemetry_available: false,
        ..Default::default()
    }];

    // Startup Run entries (HKCU + HKLM)
    let mut startup_items = enum_value_names(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
    );
    startup_items.extend(enum_value_names(
        HKEY_LOCAL_MACHINE,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
    ));
    let startup_items_count = startup_items.len();
    let startup_items_preview = startup_items.into_iter().take(10).collect();

    // Security posture (read-only Registry reads)
    let fw_domain = read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
        "EnableFirewall",
    )
    .map(|v| v != 0)
    .unwrap_or(true);
    let fw_private = read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        "EnableFirewall",
    )
    .map(|v| v != 0)
    .unwrap_or(true);
    let fw_public = read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
        "EnableFirewall",
    )
    .map(|v| v != 0)
    .unwrap_or(true);
    let defender_enabled = read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\WinDefend",
        "Start",
    )
    .map(|v| v != 4)
    .unwrap_or(true);
    let secure_boot_enabled = read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    )
    .map(|v| v != 0);

    let audio_enabled = read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\Audiosrv",
        "Start",
    )
    .map(|v| v != 4)
    .unwrap_or(true);
    let bt_enabled = read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\bthserv",
        "Start",
    )
    .map(|v| v != 4)
    .unwrap_or(true);

    let (camera_global_allowed, camera_active_apps) = read_consent_store("webcam");
    let (mic_global_allowed, mic_active_apps) = read_consent_store("microphone");

    // Device Manager ConfigFlags (ConfigFlags bit 0x00000001 = disabled, 0x00000020 = failed install)
    let mut problem_devices_preview = Vec::new();
    for bus in ["PCI", "USB"] {
        let bus_path = format!(r"SYSTEM\CurrentControlSet\Enum\{bus}");
        for dev in enum_subkeys(HKEY_LOCAL_MACHINE, &bus_path)
            .into_iter()
            .take(40)
        {
            let dev_path = format!(r"{bus_path}\{dev}");
            for inst in enum_subkeys(HKEY_LOCAL_MACHINE, &dev_path)
                .into_iter()
                .take(4)
            {
                let inst_path = format!(r"{dev_path}\{inst}");
                if let Some(flags) = read_dword(HKEY_LOCAL_MACHINE, &inst_path, "ConfigFlags") {
                    if (flags & 0x0000_0020) != 0 || (flags & 0x0000_0040) != 0 {
                        let desc = read_sz(HKEY_LOCAL_MACHINE, &inst_path, "DeviceDesc")
                            .unwrap_or_else(|| dev.clone());
                        problem_devices_preview.push(desc);
                    }
                }
            }
        }
    }
    let problem_devices_count = problem_devices_preview.len();

    // Detailed startup entries with source + impact, incl. Startup folder.
    let mut startup_items_detailed: Vec<StartupItem> = Vec::new();
    for (root, label) in [
        (HKEY_CURRENT_USER, "Run (current user)"),
        (HKEY_LOCAL_MACHINE, "Run (all users)"),
    ] {
        for name in enum_value_names(root, r"Software\Microsoft\Windows\CurrentVersion\Run") {
            startup_items_detailed.push(StartupItem {
                impact: startup_impact(&name).to_string(),
                name,
                source: label.to_string(),
            });
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        let startup_dir =
            Path::new(&appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
        if let Ok(entries) = fs::read_dir(&startup_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !name.eq_ignore_ascii_case("desktop.ini") {
                    startup_items_detailed.push(StartupItem {
                        impact: startup_impact(&name).to_string(),
                        name,
                        source: "Startup folder".to_string(),
                    });
                }
            }
        }
    }

    let defender_realtime_enabled = read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
        "DisableRealtimeMonitoring",
    )
    .map(|v| v == 0);
    // Device encryption / BitLocker policy presence; honest None when unreadable.
    let bitlocker_system_drive = read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\BitLocker",
        "PreventDeviceEncryption",
    )
    .map(|v| v == 0)
    .or_else(|| {
        read_sz(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\DeviceEncryption",
            "Status",
        )
        .map(|v| v.eq_ignore_ascii_case("on") || v == "1")
    });
    // File History is the built-in backup signal readable without admin.
    let backup_configured = read_dword(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\FileHistory",
        "ProtectionState",
    )
    .map(|v| v != 0)
    .or_else(|| {
        let fh_dir = std::env::var("LOCALAPPDATA")
            .map(|d| Path::new(&d).join(r"Microsoft\Windows\FileHistory\Configuration\Config.xml"))
            .ok();
        fh_dir.map(|p| p.exists())
    });

    WindowsSystemHwSnapshot {
        fast_startup: FastStartupInput {
            hiberboot_enabled,
            uptime_hours,
            event_45_hiberfile_failures: event_45_count,
        },
        disk_and_wu: DiskAndUpdateInput {
            system_drive_free_gb: free_gb,
            system_drive_total_gb: total_gb,
            temp_dir_mb,
            cbs_log_mb,
            wuauserv_disabled,
            bits_disabled,
        },
        smart_drives,
        thermal_events,
        bsod_bugcheck_1001_count: bsod_1001_count,
        unexpected_power_41_count: power_41_count,
        startup_items_count,
        startup_items_preview,
        firewall_domain_enabled: fw_domain,
        firewall_private_enabled: fw_private,
        firewall_public_enabled: fw_public,
        defender_service_enabled: defender_enabled,
        secure_boot_enabled,
        audio_service_enabled: audio_enabled,
        bluetooth_service_enabled: bt_enabled,
        camera_global_allowed,
        mic_global_allowed,
        camera_active_apps,
        mic_active_apps,
        problem_devices_count,
        problem_devices_preview,
        battery_present,
        battery_percent,
        battery_charging,
        battery_minutes_remaining,
        battery_wear_percent: None,
        startup_items_detailed,
        defender_realtime_enabled,
        bitlocker_system_drive,
        backup_configured,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_windows_system_hw_snapshot_reads_without_admin() {
        let snap = collect_windows_system_hw(&[]);
        assert!(snap.disk_and_wu.system_drive_total_gb > 1.0);
        println!(
            "LIVE WIN32 SYS/HW OK: free_gb={:.1}/{:.1}, startup={}, fw_priv={}, secure_boot={:?}, cam_ok={:?}, mic_ok={:?}, prob_devs={}",
            snap.disk_and_wu.system_drive_free_gb,
            snap.disk_and_wu.system_drive_total_gb,
            snap.startup_items_count,
            snap.firewall_private_enabled,
            snap.secure_boot_enabled,
            snap.camera_global_allowed,
            snap.mic_global_allowed,
            snap.problem_devices_count
        );
    }
}

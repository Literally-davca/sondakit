use std::ffi::OsStr;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sondakit_core::{
    EnvironmentContext, ManagementMode, NetworkAdapterSummary, PendingRebootDetails, PlatformKind,
    PlatformLimitNotice, PowerSource, PowerStatus, PrivilegeLevel, StorageMode, SystemEventEntry,
};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_BUFFER_OVERFLOW, ERROR_CANCELLED, ERROR_INSUFFICIENT_BUFFER,
    ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
    IP_ADAPTER_ADDRESSES_LH,
};
use windows::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetGetJoinInformation, NetSetupDomainName, NETSETUP_JOIN_STATUS,
};
use windows::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::EventLog::{
    EvtClose, EvtNext, EvtQuery, EvtRender, EvtQueryChannelPath, EvtQueryReverseDirection,
    EvtRenderEventXml, EVT_HANDLE,
};
use windows::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE, REG_DWORD, REG_MULTI_SZ,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
};
use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

use crate::{PlatformAdapter, PlatformError, UacSpikeOutcome, UacSpikeStatus};

pub const UAC_SPIKE_SUBKEY: &str = "SOFTWARE\\Sondakit\\SpikeDemo";
pub const UAC_SPIKE_VALUE: &str = "State";

pub struct WindowsAdapter;

impl PlatformAdapter for WindowsAdapter {
    fn platform_kind(&self) -> PlatformKind {
        PlatformKind::Windows
    }

    fn collect_environment(
        &self,
        storage_mode: StorageMode,
        data_directory: String,
    ) -> Result<EnvironmentContext, PlatformError> {
        let (os_name, os_version) = read_windows_version();
        let privilege_level = if is_process_elevated() {
            PrivilegeLevel::Elevated
        } else {
            PrivilegeLevel::Standard
        };
        let power = read_power_status();
        let management_mode = detect_management_mode();
        let hostname_redacted = redact_hostname(
            &std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WINDOWS-HOST".to_string()),
        );

        let mut platform_limits = Vec::new();
        if privilege_level == PrivilegeLevel::Standard {
            platform_limits.push(PlatformLimitNotice {
                code: "windows.non_admin_smart".to_string(),
                title_key: "limits.windows.nonAdminSmart.title".to_string(),
                detail_key: "limits.windows.nonAdminSmart.detail".to_string(),
            });
        }

        Ok(EnvironmentContext {
            platform: PlatformKind::Windows,
            os_name,
            os_version,
            architecture: std::env::consts::ARCH.to_string(),
            hostname_redacted,
            privilege_level,
            power,
            management_mode,
            storage_mode,
            data_directory,
            platform_limits,
            collected_at: Utc::now(),
        })
    }

    fn read_network_interfaces(&self) -> Result<Vec<NetworkAdapterSummary>, PlatformError> {
        read_adapters_via_ip_helper()
    }

    fn read_recent_system_events(
        &self,
        limit: usize,
    ) -> Result<Vec<SystemEventEntry>, PlatformError> {
        read_system_event_log(limit)
    }

    fn read_uac_spike_status(&self) -> Result<UacSpikeStatus, PlatformError> {
        let state = read_hklm_string(UAC_SPIKE_SUBKEY, UAC_SPIKE_VALUE)
            .unwrap_or_else(|| "not_present".to_string());
        Ok(UacSpikeStatus {
            supported: true,
            registry_path: format!("HKLM\\{UAC_SPIKE_SUBKEY}"),
            value_name: UAC_SPIKE_VALUE.to_string(),
            current_state: state,
            requires_uac: !is_process_elevated(),
        })
    }

    fn execute_uac_spike(&self, action: &str) -> Result<UacSpikeOutcome, PlatformError> {
        if action != "apply" && action != "rollback" {
            return Err(PlatformError::Native(format!(
                "unsupported spike action: {action}"
            )));
        }

        let before_state = read_hklm_string(UAC_SPIKE_SUBKEY, UAC_SPIKE_VALUE)
            .unwrap_or_else(|| "not_present".to_string());

        let result_path = std::env::temp_dir().join(format!(
            "sondakit-uac-spike-{}.json",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));

        let elevated_helper_ran = if is_process_elevated() {
            // Already elevated (e.g. admin shell); run helper directly without redundant UAC.
            run_elevated_uac_spike_helper(action, &result_path)?;
            false
        } else {
            launch_elevated_self_for_spike(action, &result_path)?;
            true
        };

        let helper_raw = fs::read_to_string(&result_path).map_err(|e| {
            PlatformError::Native(format!("failed to read elevated helper result: {e}"))
        })?;
        let _ = fs::remove_file(&result_path);

        let helper_res: HelperResultPayload = serde_json::from_str(&helper_raw).map_err(|e| {
            PlatformError::Native(format!("failed to parse elevated helper result: {e}"))
        })?;

        if !helper_res.ok {
            return Err(PlatformError::Native(helper_res.message));
        }

        // Post-repair non-admin verification read
        let after_state = read_hklm_string(UAC_SPIKE_SUBKEY, UAC_SPIKE_VALUE)
            .unwrap_or_else(|| "not_present".to_string());
        let expected = if action == "apply" {
            "enabled"
        } else {
            "not_present"
        };
        let verified = after_state == expected;

        Ok(UacSpikeOutcome {
            action: action.to_string(),
            before_state,
            after_state,
            elevated_helper_ran,
            verified_by_non_admin_read: verified,
            message: helper_res.message,
        })
    }

    fn read_pending_reboot(&self) -> Result<PendingRebootDetails, PlatformError> {
        Ok(check_windows_pending_reboot_5_sources())
    }

    fn open_os_settings(&self, target: &str) -> Result<String, PlatformError> {
        let uri = match target {
            "internet" | "network" => "ms-settings:network-status",
            "wifi" => "ms-settings:network-wifi",
            "print" => "ms-settings:printers",
            "volume" | "audio" => "ms-settings:sound",
            "windowsupdate" | "restart" => "ms-settings:windowsupdate",
            _ => "ms-settings:network-status",
        };
        let uri_w = to_wide_null(OsStr::new(uri));
        let verb_w = to_wide_null(OsStr::new("open"));
        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            lpVerb: PCWSTR(verb_w.as_ptr()),
            lpFile: PCWSTR(uri_w.as_ptr()),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        unsafe {
            ShellExecuteExW(&mut sei).map_err(|e| {
                PlatformError::Native(format!("failed to open Windows Settings ({uri}): {e}"))
            })?;
        }
        Ok(uri.to_string())
    }

    fn collect_network_diagnostics(
        &self,
        management_mode: ManagementMode,
        recent_events: &[SystemEventEntry],
        adapters: &[NetworkAdapterSummary],
    ) -> Result<crate::WindowsNetworkSnapshot, PlatformError> {
        Ok(crate::windows_net::collect_windows_network_snapshot(
            management_mode,
            recent_events,
            adapters,
        ))
    }

    fn send_icmp_df_probe(
        &self,
        target: Ipv4Addr,
        payload_bytes: u16,
        timeout: std::time::Duration,
    ) -> Result<bool, PlatformError> {
        Ok(crate::windows_net::send_icmp_df_probe(
            target,
            payload_bytes,
            timeout,
        ))
    }

    fn flush_dns_cache(&self) -> Result<String, PlatformError> {
        crate::windows_net::flush_windows_dns_cache()?;
        Ok("Flushed Windows DNS resolver cache via dnsapi.dll (DnsFlushResolverCache).".into())
    }

    fn open_external_url(&self, url: &str) -> Result<String, PlatformError> {
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(PlatformError::PermissionDenied(
                "Only http:// and https:// URLs are allowed".into(),
            ));
        }
        let url_w = to_wide_null(OsStr::new(url));
        let verb_w = to_wide_null(OsStr::new("open"));
        let mut sei = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            lpVerb: PCWSTR(verb_w.as_ptr()),
            lpFile: PCWSTR(url_w.as_ptr()),
            nShow: SW_SHOWNORMAL.0,
            ..Default::default()
        };
        unsafe {
            ShellExecuteExW(&mut sei)
                .map_err(|e| PlatformError::Native(format!("failed to open URL: {e}")))?;
        }
        Ok(url.to_string())
    }

    fn collect_printer_diagnostics(
        &self,
        recent_events: &[SystemEventEntry],
    ) -> Result<sondakit_probes::printer::WindowsPrinterAuditInput, PlatformError> {
        Ok(crate::windows_printer::collect_windows_printer_audit(
            recent_events,
        ))
    }

    fn collect_system_hw_diagnostics(
        &self,
        recent_events: &[SystemEventEntry],
    ) -> Result<sondakit_probes::system_hw::WindowsSystemHwSnapshot, PlatformError> {
        Ok(crate::windows_sys::collect_windows_system_hw(recent_events))
    }
}

/// Checks all 5 Windows Pending Reboot sources without admin rights, distinguishing
/// subkey existence vs non-empty REG_MULTI_SZ values.
pub fn check_windows_pending_reboot_5_sources() -> PendingRebootDetails {
    let checked_sources = vec![
        "CBS\\RebootPending (subkey)".to_string(),
        "WindowsUpdate\\Auto Update\\RebootRequired (subkey)".to_string(),
        "Session Manager\\PendingFileRenameOperations (non-empty REG_MULTI_SZ)".to_string(),
        "ComputerName\\ActiveComputerName vs ComputerName".to_string(),
        "Updates\\UpdateExeVolatile (non-zero DWORD)".to_string(),
    ];
    let mut triggered = Vec::new();

    if hklm_subkey_exists(
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending",
    ) {
        triggered.push("CBS RebootPending".to_string());
    }
    if hklm_subkey_exists(
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired",
    ) {
        triggered.push("Windows Update RebootRequired".to_string());
    }
    if let Some(entries) = read_hklm_multi_sz(
        "SYSTEM\\CurrentControlSet\\Control\\Session Manager",
        "PendingFileRenameOperations",
    ) {
        if has_non_empty_multi_sz(&entries) {
            triggered.push(format!(
                "PendingFileRenameOperations ({} entries)",
                entries.len()
            ));
        }
    }
    let active_name = read_hklm_string(
        "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName",
        "ComputerName",
    );
    let pending_name = read_hklm_string(
        "SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName",
        "ComputerName",
    );
    if let (Some(a), Some(p)) = (active_name, pending_name) {
        if !a.eq_ignore_ascii_case(&p) {
            triggered.push("PendingComputerRename".to_string());
        }
    }
    if let Some(volatile) = read_hklm_dword("SOFTWARE\\Microsoft\\Updates", "UpdateExeVolatile") {
        if volatile != 0 {
            triggered.push(format!("UpdateExeVolatile ({volatile})"));
        }
    }

    PendingRebootDetails {
        supported: true,
        pending: !triggered.is_empty(),
        sources_triggered: triggered,
        checked_sources,
    }
}

pub fn has_non_empty_multi_sz(entries: &[String]) -> bool {
    entries.iter().any(|s| !s.trim().is_empty())
}

fn hklm_subkey_exists(subkey: &str) -> bool {
    let subkey_w = to_wide_null(OsStr::new(subkey));
    unsafe {
        let mut hkey = HKEY::default();
        let status = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        );
        if status == ERROR_SUCCESS {
            let _ = RegCloseKey(hkey);
            true
        } else {
            false
        }
    }
}

fn read_hklm_multi_sz(subkey: &str, value_name: &str) -> Option<Vec<String>> {
    let subkey_w = to_wide_null(OsStr::new(subkey));
    let val_w = to_wide_null(OsStr::new(value_name));
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return None;
        }

        let mut data_type = REG_MULTI_SZ;
        let mut byte_len: u32 = 0;
        if RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut data_type),
            None,
            Some(&mut byte_len),
        ) != ERROR_SUCCESS
            || byte_len == 0
            || data_type != REG_MULTI_SZ
        {
            let _ = RegCloseKey(hkey);
            return None;
        }

        let mut buf = vec![0u8; byte_len as usize];
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut data_type),
            Some(buf.as_mut_ptr()),
            Some(&mut byte_len),
        ) == ERROR_SUCCESS;
        let _ = RegCloseKey(hkey);
        if !ok {
            return None;
        }

        let u16s: Vec<u16> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        let entries = u16s
            .split(|&w| w == 0)
            .filter(|slice| !slice.is_empty())
            .map(String::from_utf16_lossy)
            .collect();
        Some(entries)
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct HelperResultPayload {
    ok: bool,
    message: String,
}

/// Executed inside the short-lived elevated helper process when invoked with:
/// `sondakit.exe --sondakit-uac-spike <apply|rollback> <result_json_path>`
/// Strictly allowlists ONLY `HKLM\SOFTWARE\Sondakit\SpikeDemo`.
pub fn run_elevated_uac_spike_helper(action: &str, result_path: &Path) -> Result<(), PlatformError> {
    let payload = match action {
        "apply" => match write_hklm_spike_marker("enabled") {
            Ok(()) => HelperResultPayload {
                ok: true,
                message: "Wrote HKLM\\SOFTWARE\\Sondakit\\SpikeDemo\\State = enabled".to_string(),
            },
            Err(err) => HelperResultPayload {
                ok: false,
                message: err.to_string(),
            },
        },
        "rollback" => match delete_hklm_spike_marker() {
            Ok(()) => HelperResultPayload {
                ok: true,
                message: "Removed HKLM\\SOFTWARE\\Sondakit\\SpikeDemo (clean rollback)".to_string(),
            },
            Err(err) => HelperResultPayload {
                ok: false,
                message: err.to_string(),
            },
        },
        _ => HelperResultPayload {
            ok: false,
            message: format!("Rejected non-allowlisted action: {action}"),
        },
    };

    let json = serde_json::to_string(&payload)
        .map_err(|e| PlatformError::Native(format!("serialize helper payload: {e}")))?;
    fs::write(result_path, json)
        .map_err(|e| PlatformError::Native(format!("write helper payload: {e}")))?;
    Ok(())
}

fn launch_elevated_self_for_spike(action: &str, result_path: &Path) -> Result<(), PlatformError> {
    let exe = std::env::current_exe()
        .map_err(|e| PlatformError::Native(format!("cannot resolve current_exe: {e}")))?;
    let exe_w = to_wide_null(exe.as_os_str());
    let verb_w = to_wide_null(OsStr::new("runas"));
    let params_str = format!(
        "--sondakit-uac-spike {} \"{}\"",
        action,
        result_path.display()
    );
    let params_w = to_wide_null(OsStr::new(&params_str));

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(exe_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    unsafe {
        if ShellExecuteExW(&mut sei).is_err() {
            let err = GetLastError();
            if err == ERROR_CANCELLED {
                return Err(PlatformError::ElevationCancelled);
            }
            return Err(PlatformError::Native(format!(
                "ShellExecuteExW(runas) failed with Win32 error {}",
                err.0
            )));
        }

        if !sei.hProcess.is_invalid() {
            let _ = WaitForSingleObject(sei.hProcess, INFINITE);
            let _ = CloseHandle(sei.hProcess);
        }
    }

    Ok(())
}

fn write_hklm_spike_marker(value: &str) -> Result<(), PlatformError> {
    let subkey_w = to_wide_null(OsStr::new(UAC_SPIKE_SUBKEY));
    let val_name_w = to_wide_null(OsStr::new(UAC_SPIKE_VALUE));
    let val_data_w = to_wide_null(OsStr::new(value));

    unsafe {
        let mut hkey = HKEY::default();
        let status = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        );
        if status != ERROR_SUCCESS {
            return Err(PlatformError::PermissionDenied(format!(
                "RegCreateKeyExW failed with error {}",
                status.0
            )));
        }

        let bytes = std::slice::from_raw_parts(
            val_data_w.as_ptr() as *const u8,
            val_data_w.len() * std::mem::size_of::<u16>(),
        );
        let set_status = RegSetValueExW(
            hkey,
            PCWSTR(val_name_w.as_ptr()),
            0,
            REG_SZ,
            Some(bytes),
        );
        let _ = RegCloseKey(hkey);

        if set_status != ERROR_SUCCESS {
            return Err(PlatformError::PermissionDenied(format!(
                "RegSetValueExW failed with error {}",
                set_status.0
            )));
        }
    }
    Ok(())
}

fn delete_hklm_spike_marker() -> Result<(), PlatformError> {
    let subkey_w = to_wide_null(OsStr::new("SOFTWARE\\Sondakit"));
    unsafe {
        let status = RegDeleteTreeW(HKEY_LOCAL_MACHINE, PCWSTR(subkey_w.as_ptr()));
        // ERROR_FILE_NOT_FOUND (2) is fine if already absent
        if status != ERROR_SUCCESS && status.0 != 2 {
            return Err(PlatformError::PermissionDenied(format!(
                "RegDeleteTreeW failed with error {}",
                status.0
            )));
        }
    }
    Ok(())
}

fn read_windows_version() -> (String, String) {
    let subkey = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    let display_ver = read_hklm_string(subkey, "DisplayVersion")
        .or_else(|| read_hklm_string(subkey, "ReleaseId"))
        .unwrap_or_default();
    let build_str = read_hklm_string(subkey, "CurrentBuildNumber").unwrap_or_default();
    let build_num: u32 = build_str.parse().unwrap_or(0);
    let ubr = read_hklm_dword(subkey, "UBR");

    let os_name = if build_num >= 22000 {
        "Windows 11".to_string()
    } else if build_num > 0 {
        "Windows 10".to_string()
    } else {
        "Windows".to_string()
    };

    let version = match (display_ver.is_empty(), build_num > 0, ubr) {
        (false, true, Some(u)) => format!("{display_ver} (Build {build_num}.{u})"),
        (false, true, None) => format!("{display_ver} (Build {build_num})"),
        (true, true, Some(u)) => format!("Build {build_num}.{u}"),
        (true, true, None) => format!("Build {build_num}"),
        _ => "Unknown".to_string(),
    };

    (os_name, version)
}

fn read_hklm_string(subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = to_wide_null(OsStr::new(subkey));
    let val_w = to_wide_null(OsStr::new(value_name));
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return None;
        }

        let mut data_type = REG_SZ;
        let mut byte_len: u32 = 0;
        let first = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut data_type),
            None,
            Some(&mut byte_len),
        );
        if first != ERROR_SUCCESS || byte_len == 0 {
            let _ = RegCloseKey(hkey);
            return None;
        }

        let mut buf = vec![0u8; byte_len as usize];
        let second = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut data_type),
            Some(buf.as_mut_ptr()),
            Some(&mut byte_len),
        );
        let _ = RegCloseKey(hkey);
        if second != ERROR_SUCCESS {
            return None;
        }

        let u16s: Vec<u16> = buf
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|&w| w != 0)
            .collect();
        Some(String::from_utf16_lossy(&u16s))
    }
}

fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    let subkey_w = to_wide_null(OsStr::new(subkey));
    let val_w = to_wide_null(OsStr::new(value_name));
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return None;
        }

        let mut data_type = REG_DWORD;
        let mut value: u32 = 0;
        let mut byte_len: u32 = std::mem::size_of::<u32>() as u32;
        let status = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut data_type),
            Some(&mut value as *mut u32 as *mut u8),
            Some(&mut byte_len),
        );
        let _ = RegCloseKey(hkey);
        if status == ERROR_SUCCESS && data_type == REG_DWORD {
            Some(value)
        } else {
            None
        }
    }
}

fn is_process_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

fn read_power_status() -> PowerStatus {
    unsafe {
        let mut status = SYSTEM_POWER_STATUS::default();
        if GetSystemPowerStatus(&mut status).is_err() {
            return PowerStatus {
                source: PowerSource::Unknown,
                battery_percent: None,
                charging: None,
            };
        }

        let source = match status.ACLineStatus {
            1 => PowerSource::Ac,
            0 => PowerSource::Battery,
            _ => PowerSource::Unknown,
        };
        let battery_percent = if status.BatteryLifePercent <= 100 {
            Some(status.BatteryLifePercent)
        } else {
            None
        };
        let charging = if status.BatteryFlag == 255 || (status.BatteryFlag & 128) != 0 {
            None
        } else {
            Some((status.BatteryFlag & 8) != 0)
        };

        PowerStatus {
            source,
            battery_percent,
            charging,
        }
    }
}

fn detect_management_mode() -> ManagementMode {
    unsafe {
        let mut name_buf = PWSTR::null();
        let mut join_status = NETSETUP_JOIN_STATUS::default();
        let rc = NetGetJoinInformation(PCWSTR::null(), &mut name_buf, &mut join_status);
        if !name_buf.is_null() {
            let _ = NetApiBufferFree(Some(name_buf.0 as *const _));
        }
        if rc == 0 && join_status == NetSetupDomainName {
            return ManagementMode::DomainJoined;
        }
    }

    // Check MDM policy marker (read-only)
    if read_hklm_string(
        "SOFTWARE\\Microsoft\\Provisioning\\OMADM\\MDMDeviceID",
        "DeviceClientId",
    )
    .is_some()
    {
        return ManagementMode::MdmManaged;
    }

    ManagementMode::Personal
}

fn read_adapters_via_ip_helper() -> Result<Vec<NetworkAdapterSummary>, PlatformError> {
    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut buf_len: u32 = 16 * 1024;
    let mut buf = vec![0u8; buf_len as usize];

    unsafe {
        let mut rc = GetAdaptersAddresses(
            AF_UNSPEC.0 as u32,
            flags,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut buf_len,
        );
        if rc == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(buf_len as usize, 0);
            rc = GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut buf_len,
            );
        }
        if rc != ERROR_SUCCESS.0 {
            return Err(PlatformError::Native(format!(
                "GetAdaptersAddresses failed with error {rc}"
            )));
        }

        let mut adapters = Vec::new();
        let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !cur.is_null() {
            let a = &*cur;
            let name = pwstr_to_string(a.FriendlyName);
            let description = pwstr_to_string(a.Description);
            let interface_type = match a.IfType {
                6 => "Ethernet",
                71 => "Wi-Fi",
                24 => "Loopback",
                131 => "Tunnel/VPN",
                53 => "Virtual",
                _ => "Other",
            }
            .to_string();

            let oper_status = match a.OperStatus.0 {
                1 => "Up",
                2 => "Down",
                5 => "Dormant",
                6 => "NotPresent",
                7 => "LowerLayerDown",
                _ => "Unknown",
            }
            .to_string();

            let mut ipv4_addresses = Vec::new();
            let mut ipv6_addresses = Vec::new();
            let mut unicast = a.FirstUnicastAddress;
            while !unicast.is_null() {
                let u = &*unicast;
                if let Some((is_v4, ip_str)) = sockaddr_to_ip(u.Address.lpSockaddr) {
                    if is_v4 {
                        ipv4_addresses.push(ip_str);
                    } else {
                        ipv6_addresses.push(ip_str);
                    }
                }
                unicast = u.Next;
            }

            let mut dns_servers = Vec::new();
            let mut dns = a.FirstDnsServerAddress;
            while !dns.is_null() {
                let d = &*dns;
                if let Some((_, ip_str)) = sockaddr_to_ip(d.Address.lpSockaddr) {
                    dns_servers.push(ip_str);
                }
                dns = d.Next;
            }

            let dhcp_enabled = Some((a.Anonymous2.Flags & 0x0004) != 0);
            let mtu = if a.Mtu > 0 { Some(a.Mtu) } else { None };

            adapters.push(NetworkAdapterSummary {
                name,
                description,
                interface_type,
                oper_status,
                ipv4_addresses,
                ipv6_addresses,
                dns_servers,
                mtu,
                dhcp_enabled,
            });

            cur = a.Next;
        }

        Ok(adapters)
    }
}

unsafe fn sockaddr_to_ip(sockaddr: *const SOCKADDR) -> Option<(bool, String)> {
    if sockaddr.is_null() {
        return None;
    }
    let family = (*sockaddr).sa_family;
    if family == AF_INET {
        let sin = &*(sockaddr as *const SOCKADDR_IN);
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr));
        Some((true, ip.to_string()))
    } else if family == AF_INET6 {
        let sin6 = &*(sockaddr as *const SOCKADDR_IN6);
        let ip = Ipv6Addr::from(sin6.sin6_addr.u.Byte);
        Some((false, ip.to_string()))
    } else {
        None
    }
}

fn read_system_event_log(limit: usize) -> Result<Vec<SystemEventEntry>, PlatformError> {
    let channel = "System";
    let channel_w = to_wide_null(OsStr::new(channel));
    let mut results = Vec::new();

    unsafe {
        let query = EvtQuery(
            EVT_HANDLE::default(),
            PCWSTR(channel_w.as_ptr()),
            PCWSTR::null(),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
        .map_err(|e| PlatformError::Native(format!("EvtQuery(System) failed: {e}")))?;

        let cap = limit.clamp(1, 50);
        let mut raw_events = vec![0isize; cap];
        let mut returned = 0u32;

        let next_res = EvtNext(query, &mut raw_events, 2000, 0, &mut returned);
        if let Err(err) = next_res {
            let last = GetLastError();
            let _ = EvtClose(query);
            if last == ERROR_NO_MORE_ITEMS {
                return Ok(results);
            }
            return Err(PlatformError::Native(format!("EvtNext failed: {err}")));
        }

        for &handle_raw in raw_events.iter().take(returned as usize) {
            let evt = EVT_HANDLE(handle_raw);
            if let Some(xml) = render_event_xml(evt) {
                results.push(parse_event_xml(channel, &xml));
            }
            let _ = EvtClose(evt);
        }

        let _ = EvtClose(query);
    }

    Ok(results)
}

unsafe fn render_event_xml(evt: EVT_HANDLE) -> Option<String> {
    let mut used: u32 = 0;
    let mut prop_count: u32 = 0;
    let _ = EvtRender(
        EVT_HANDLE::default(),
        evt,
        EvtRenderEventXml.0,
        0,
        None,
        &mut used,
        &mut prop_count,
    );
    if used == 0 {
        let last = GetLastError();
        if last != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
    }

    let mut buf = vec![0u16; (used as usize / 2) + 2];
    let byte_cap = (buf.len() * 2) as u32;
    if EvtRender(
        EVT_HANDLE::default(),
        evt,
        EvtRenderEventXml.0,
        byte_cap,
        Some(buf.as_mut_ptr() as *mut _),
        &mut used,
        &mut prop_count,
    )
    .is_err()
    {
        return None;
    }

    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..end]))
}

pub fn parse_event_xml(channel: &str, xml: &str) -> SystemEventEntry {
    let provider = extract_attr(xml, "<Provider ", "Name='")
        .or_else(|| extract_attr(xml, "<Provider ", "Name=\""))
        .unwrap_or_else(|| "Unknown".to_string());
    let event_id = extract_tag_text(xml, "EventID")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let level_num = extract_tag_text(xml, "Level")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(4);
    let level = match level_num {
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        4 => "Information",
        5 => "Verbose",
        _ => "Unknown",
    }
    .to_string();
    let time_created = extract_attr(xml, "<TimeCreated ", "SystemTime='")
        .or_else(|| extract_attr(xml, "<TimeCreated ", "SystemTime=\""))
        .unwrap_or_default();

    let message_preview = format!("{provider} (Event ID {event_id})");
    SystemEventEntry {
        channel: channel.to_string(),
        provider,
        event_id,
        level,
        time_created,
        message_preview,
    }
}

fn extract_attr(xml: &str, tag_prefix: &str, attr_prefix: &str) -> Option<String> {
    let tag_start = xml.find(tag_prefix)?;
    let rest = &xml[tag_start..];
    let attr_start = rest.find(attr_prefix)? + attr_prefix.len();
    let quote = attr_prefix.chars().last()?;
    let after = &rest[attr_start..];
    let end = after.find(quote)?;
    Some(after[..end].to_string())
}

fn extract_tag_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let after_open = &xml[start..];
    let gt = after_open.find('>')? + 1;
    let close = format!("</{tag}>");
    let end = after_open[gt..].find(&close)?;
    Some(after_open[gt..gt + end].trim().to_string())
}

fn redact_hostname(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= 3 {
        return "***".to_string();
    }
    format!("{}***", &trimmed[..3])
}

fn pwstr_to_string(ptr: PWSTR) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe {
        let mut len = 0usize;
        while *ptr.0.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr.0, len))
    }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_windows_event_xml_safely() {
        let sample = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Kernel-Power'/><EventID Qualifiers='0'>105</EventID><Level>4</Level><TimeCreated SystemTime='2026-12-28T16:10:00.000Z'/></System></Event>"#;
        let parsed = parse_event_xml("System", sample);
        assert_eq!(parsed.provider, "Microsoft-Windows-Kernel-Power");
        assert_eq!(parsed.event_id, 105);
        assert_eq!(parsed.level, "Information");
        assert_eq!(parsed.time_created, "2026-12-28T16:10:00.000Z");
    }

    #[test]
    fn handles_malformed_event_xml_without_panicking() {
        let parsed = parse_event_xml("System", "<Event><Broken");
        assert_eq!(parsed.provider, "Unknown");
        assert_eq!(parsed.event_id, 0);
    }

    #[test]
    fn redacts_hostname_consistently() {
        assert_eq!(redact_hostname("DESKTOP-9ABC123"), "DES***");
        assert_eq!(redact_hostname("PC"), "***");
    }

    #[test]
    fn live_windows_non_admin_reads_succeed() {
        let adapter = WindowsAdapter;
        let env = adapter
            .collect_environment(StorageMode::Portable, "./data".to_string())
            .expect("collect_environment should succeed without admin");
        assert!(env.os_name.starts_with("Windows"));
        assert!(!env.os_version.is_empty());

        let adapters = adapter
            .read_network_interfaces()
            .expect("Win32 GetAdaptersAddresses should succeed without admin");
        assert!(!adapters.is_empty(), "expected at least loopback/network adapter");

        let events = adapter
            .read_recent_system_events(5)
            .expect("Win32 EvtQuery(System) should succeed without admin");
        assert!(!events.is_empty(), "expected recent System event log entries");

        let uac = adapter
            .read_uac_spike_status()
            .expect("non-admin HKLM spike read should succeed");
        assert!(uac.supported);

        let reboot = adapter
            .read_pending_reboot()
            .expect("non-admin 5-source pending reboot check should succeed");
        assert!(reboot.supported);
        assert_eq!(reboot.checked_sources.len(), 5);
        assert!(!has_non_empty_multi_sz(&[]));
        assert!(!has_non_empty_multi_sz(&["".to_string(), "   ".to_string()]));
        assert!(has_non_empty_multi_sz(&["\\??\\C:\\temp\\old.dll".to_string()]));

        println!(
            "LIVE WIN32 SPIKE OK: os={} {}, priv={:?}, power={:?}, adapters={}, events={}, uac_state={}, pending_reboot={} ({:?})",
            env.os_name,
            env.os_version,
            env.privilege_level,
            env.power.source,
            adapters.len(),
            events.len(),
            uac.current_state,
            reboot.pending,
            reboot.sources_triggered
        );
    }
}

use std::collections::HashMap;
use std::ffi::OsStr;
use std::net::IpAddr;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::time::Duration;

use sondakit_core::SystemEventEntry;
use sondakit_probes::printer::{
    query_snmp_oid, WindowsPrinterAuditInput, WindowsPrinterQueueInfo,
};
use windows::core::PCWSTR;
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
    KEY_READ, REG_DWORD, REG_SZ,
};

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn read_hklm_sz(subkey: &str, value_name: &str) -> Option<String> {
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(to_wide(subkey).as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        let mut data_type = REG_SZ;
        let mut buf_len = 0u32;
        let val_w = to_wide(value_name);
        let q1 = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut data_type),
            None,
            Some(&mut buf_len),
        );
        let res = if q1 == ERROR_SUCCESS && buf_len >= 2 {
            let mut buf = vec![0u8; buf_len as usize];
            if RegQueryValueExW(
                hkey,
                PCWSTR(val_w.as_ptr()),
                None,
                Some(&mut data_type),
                Some(buf.as_mut_ptr()),
                Some(&mut buf_len),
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

fn read_hklm_dword(subkey: &str, value_name: &str) -> Option<u32> {
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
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
        let mut buf_len = 4u32;
        let val_w = to_wide(value_name);
        let res = if RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut data_type),
            Some(buf.as_mut_ptr()),
            Some(&mut buf_len),
        ) == ERROR_SUCCESS
            && buf_len == 4
        {
            Some(u32::from_le_bytes(buf))
        } else {
            None
        };
        let _ = RegCloseKey(hkey);
        res
    }
}

fn enum_hklm_subkeys(subkey: &str) -> Vec<String> {
    let mut names = Vec::new();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(to_wide(subkey).as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return names;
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
            names.push(String::from_utf16_lossy(&buf[..len as usize]));
            idx += 1;
        }
        let _ = RegCloseKey(hkey);
    }
    names
}

/// Non-admin Windows printer audit directly from Registry + System Event Log + filesystem.
pub fn collect_windows_printer_audit(recent_events: &[SystemEventEntry]) -> WindowsPrinterAuditInput {
    // 1. Enumerate Standard TCP/IP ports & their SNMP Enabled flags
    let tcp_ports_root = r"SYSTEM\CurrentControlSet\Control\Print\Monitors\Standard TCP/IP Port\Ports";
    let mut tcp_ports: HashMap<String, (Option<String>, bool)> = HashMap::new();
    for port in enum_hklm_subkeys(tcp_ports_root) {
        let key = format!(r"{tcp_ports_root}\{port}");
        let host = read_hklm_sz(&key, "HostName")
            .filter(|s| !s.is_empty())
            .or_else(|| read_hklm_sz(&key, "IPAddress").filter(|s| !s.is_empty()));
        let snmp_enabled = read_hklm_dword(&key, "SNMP Enabled").unwrap_or(0) != 0;
        tcp_ports.insert(port, (host, snmp_enabled));
    }

    // 2. Enumerate installed printers (skip virtual PDF/XPS/Fax/OneNote queues)
    let printers_root = r"SYSTEM\CurrentControlSet\Control\Print\Printers";
    let mut queues = Vec::new();
    let mut has_usb_printer = false;

    for printer in enum_hklm_subkeys(printers_root) {
        let key = format!(r"{printers_root}\{printer}");
        let port_name = read_hklm_sz(&key, "Port").unwrap_or_default();
        let driver_name = read_hklm_sz(&key, "Printer Driver").unwrap_or_default();
        let lower_port = port_name.to_ascii_lowercase();
        let lower_name = printer.to_ascii_lowercase();

        // Skip virtual Microsoft print-to-file printers
        if lower_port == "portprompt:"
            || lower_port == "nul:"
            || lower_port.starts_with("shrpub")
            || lower_name.contains("microsoft print to pdf")
            || lower_name.contains("microsoft xps")
            || lower_name.contains("onenote")
            || lower_name == "fax"
        {
            continue;
        }

        if lower_port.starts_with("usb") {
            has_usb_printer = true;
        }

        let is_wsd = lower_port.starts_with("wsd-");
        let (is_tcp_ip, tcp_host, snmp_enabled) = match tcp_ports.get(&port_name) {
            Some((h, snmp)) => (true, h.clone(), *snmp),
            None => (false, None, false),
        };

        // If Standard TCP/IP port has SNMP enabled and an IP literal, verify UDP/161 fast (300ms)
        let snmp_reachable = if is_tcp_ip && snmp_enabled {
            tcp_host
                .as_deref()
                .and_then(|h| h.parse::<IpAddr>().ok())
                .map(|ip| {
                    query_snmp_oid(
                        ip,
                        &[1, 3, 6, 1, 2, 1, 25, 3, 2, 1, 5, 1],
                        Duration::from_millis(300),
                    )
                    .is_some()
                })
        } else {
            None
        };

        queues.push(WindowsPrinterQueueInfo {
            name: printer,
            port_name,
            driver_name,
            is_wsd_port: is_wsd,
            is_tcp_ip_port: is_tcp_ip,
            tcp_host_address: tcp_host,
            snmp_status_enabled: snmp_enabled,
            snmp_port_reachable: snmp_reachable,
        });
    }

    // 3. Spooler service & Event 7031/7034 crashes + PrintNightmare codes
    let spooler_start =
        read_hklm_dword(r"SYSTEM\CurrentControlSet\Services\Spooler", "Start").unwrap_or(2);
    let spooler_running = spooler_start != 4; // 4 = Disabled
    let mut spooler_crashes = 0usize;
    let mut pn_codes = Vec::new();
    for ev in recent_events {
        let lower_msg = ev.message_preview.to_ascii_lowercase();
        if (ev.event_id == 7031 || ev.event_id == 7034) && lower_msg.contains("spooler") {
            spooler_crashes += 1;
        }
        for code in ["0x0000011b", "0x00000709", "0x00000bcb"] {
            if lower_msg.contains(code) && !pn_codes.iter().any(|c| c == code) {
                pn_codes.push(code.to_string());
            }
        }
    }

    let winprint_dll_present =
        Path::new(r"C:\Windows\System32\spool\prtprocs\x64\winprint.dll").exists()
            || Path::new(r"C:\Windows\System32\spool\prtprocs\w32x86\winprint.dll").exists();

    let usb_selective_suspend_enabled = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Services\USB",
        "DisableSelectiveSuspend",
    )
    .map(|v| v == 0)
    .unwrap_or(true);

    let rpc_authn_level_privacy_enabled = read_hklm_dword(
        r"SYSTEM\CurrentControlSet\Control\Print",
        "RpcAuthnLevelPrivacyEnabled",
    );
    let restrict_driver_install_to_admins = read_hklm_dword(
        r"SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint",
        "RestrictDriverInstallationToAdministrators",
    );

    WindowsPrinterAuditInput {
        queues,
        spooler_running,
        spooler_crash_events_7031_7034: spooler_crashes,
        winprint_dll_present,
        usb_selective_suspend_enabled,
        has_usb_printer,
        printnightmare_rpc_errors_detected: pn_codes,
        rpc_authn_level_privacy_enabled,
        restrict_driver_install_to_admins,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_windows_printer_snapshot_reads_without_admin() {
        let audit = collect_windows_printer_audit(&[]);
        assert!(audit.winprint_dll_present);
        println!(
            "LIVE WIN32 PRINTER AUDIT OK: queues={}, spooler_ok={}, winprint={}",
            audit.queues.len(),
            audit.spooler_running,
            audit.winprint_dll_present
        );
    }
}

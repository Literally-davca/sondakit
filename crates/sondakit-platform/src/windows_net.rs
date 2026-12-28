use std::ffi::OsStr;
use std::net::Ipv4Addr;
use std::os::windows::ffi::OsStrExt;
use std::time::Duration;

use sondakit_core::ManagementMode;
use sondakit_probes::filters::{
    EthernetLinkInput, ProxyStateInput, TcpSocketEntry, VpnKillSwitchInput, WifiStickyInput,
};
use windows::core::{PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, FreeLibrary, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, HANDLE, MAX_PATH,
};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetIpForwardTable2, GetIpNetTable2, IcmpCloseHandle,
    IcmpCreateFile, IcmpSendEcho, IP_OPTION_INFORMATION, MIB_IPFORWARD_TABLE2, MIB_IPNET_TABLE2,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_CLOSE_WAIT,
    MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_TIME_WAIT, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::NetworkManagement::WiFi::{
    wlan_intf_opcode_current_connection, WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory,
    WlanGetNetworkBssList, WlanOpenHandle, WlanQueryInterface, WLAN_BSS_LIST,
    WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO_LIST,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::Security::Cryptography::{
    CertCloseStore, CertEnumCertificatesInStore, CertOpenSystemStoreW,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
    HKEY_LOCAL_MACHINE, KEY_READ, REG_BINARY, REG_DWORD, REG_SZ,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::{ArpConflictSnapshot, DnsTrustSnapshot, PlatformError, WindowsNetworkSnapshot};

const IP_FLAG_DF: u8 = 0x02;

/// Collects a rich non-admin Windows network telemetry snapshot for Phases 1–4 probes.
pub fn collect_windows_network_snapshot(
    management_mode: ManagementMode,
    recent_events: &[sondakit_core::SystemEventEntry],
    adapters: &[sondakit_core::NetworkAdapterSummary],
) -> WindowsNetworkSnapshot {
    let wifi = read_wifi_sticky_state();
    let ethernet = read_ethernet_eee_state(adapters, recent_events);
    let arp_conflict = read_arp_conflict_state(recent_events);
    let vpn_routes = read_vpn_route_state(adapters);
    let proxy = read_proxy_desync_state(management_mode);
    let tcp_sockets = read_tcp_sockets_with_pid();
    let ephemeral_port_range = read_ephemeral_port_range_size();
    let dns_trust = read_dns_and_trust_state();

    WindowsNetworkSnapshot {
        wifi,
        ethernet,
        arp_conflict,
        vpn_routes,
        proxy,
        tcp_sockets,
        ephemeral_port_range,
        dns_trust,
    }
}

/// Native Win32 `IcmpSendEcho` with `IP_FLAG_DF` (Don't Fragment) — 100% non-admin!
pub fn send_icmp_df_probe(target: Ipv4Addr, payload_bytes: u16, timeout: Duration) -> bool {
    unsafe {
        let handle = match IcmpCreateFile() {
            Ok(h) => h,
            Err(_) => return false,
        };

        let payload = vec![0x53u8; payload_bytes as usize];
        let reply_size = (payload_bytes as usize) + 128;
        let mut reply_buf = vec![0u8; reply_size];
        let mut opts = IP_OPTION_INFORMATION {
            Ttl: 64,
            Tos: 0,
            Flags: IP_FLAG_DF,
            OptionsSize: 0,
            OptionsData: std::ptr::null_mut(),
        };

        // Windows IcmpSendEcho expects network byte order (u32::from_ne_bytes(octets))
        let dest = u32::from_ne_bytes(target.octets());
        let timeout_ms = timeout.as_millis().clamp(200, 3000) as u32;

        let count = IcmpSendEcho(
            handle,
            dest,
            payload.as_ptr() as *const _,
            payload_bytes,
            Some(&mut opts as *mut _ as *const _),
            reply_buf.as_mut_ptr() as *mut _,
            reply_size as u32,
            timeout_ms,
        );
        let _ = IcmpCloseHandle(handle);

        if count == 0 {
            return false;
        }
        // ICMP_ECHO_REPLY.Status is at byte offset 4 (u32); 0 == IP_SUCCESS
        let status = u32::from_ne_bytes([reply_buf[4], reply_buf[5], reply_buf[6], reply_buf[7]]);
        status == 0
    }
}

/// Native Win32 `DnsFlushResolverCache` from `dnsapi.dll` (non-admin, zero shell spawn, RR_NORISK).
pub fn flush_windows_dns_cache() -> Result<(), PlatformError> {
    unsafe {
        let lib = LoadLibraryA(PCSTR(c"dnsapi.dll".as_ptr() as *const u8))
            .map_err(|e| PlatformError::Native(format!("LoadLibraryA(dnsapi.dll) failed: {e}")))?;
        let proc = GetProcAddress(lib, PCSTR(c"DnsFlushResolverCache".as_ptr() as *const u8));
        let ok = if let Some(f) = proc {
            let func: extern "system" fn() -> i32 = std::mem::transmute(f);
            func() != 0
        } else {
            false
        };
        let _ = FreeLibrary(lib);
        if ok {
            Ok(())
        } else {
            Err(PlatformError::Native(
                "DnsFlushResolverCache returned failure".into(),
            ))
        }
    }
}

fn read_wifi_sticky_state() -> Option<WifiStickyInput> {
    unsafe {
        let mut negotiated_ver = 0u32;
        let mut handle = HANDLE::default();
        if WlanOpenHandle(2, None, &mut negotiated_ver, &mut handle) != ERROR_SUCCESS.0 {
            return None;
        }

        let mut iface_list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
        if WlanEnumInterfaces(handle, None, &mut iface_list_ptr) != ERROR_SUCCESS.0
            || iface_list_ptr.is_null()
        {
            let _ = WlanCloseHandle(handle, None);
            return None;
        }

        let count = (*iface_list_ptr).dwNumberOfItems as usize;
        let ifaces = std::slice::from_raw_parts(
            (*iface_list_ptr).InterfaceInfo.as_ptr(),
            count,
        );

        let mut result: Option<WifiStickyInput> = None;
        for iface in ifaces {
            let mut data_size = 0u32;
            let mut data_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
            let rc = WlanQueryInterface(
                handle,
                &iface.InterfaceGuid,
                wlan_intf_opcode_current_connection,
                None,
                &mut data_size,
                &mut data_ptr,
                None,
            );
            if rc != ERROR_SUCCESS.0 || data_ptr.is_null() {
                continue;
            }

            let conn = &*(data_ptr as *const WLAN_CONNECTION_ATTRIBUTES);
            let ssid_len = (conn.wlanAssociationAttributes.dot11Ssid.uSSIDLength as usize).min(32);
            let ssid_bytes = &conn.wlanAssociationAttributes.dot11Ssid.ucSSID[..ssid_len];
            let connected_ssid = String::from_utf8_lossy(ssid_bytes).to_string();
            let quality = conn.wlanAssociationAttributes.wlanSignalQuality;
            // Approximate RSSI from Windows signal quality when BSS entry isn't found: quality 0..100 => -100..-50 dBm
            let mut current_rssi = -100 + (quality as i32 / 2);
            let current_bssid = conn.wlanAssociationAttributes.dot11Bssid;
            let tx_rate_mbps = if conn.wlanAssociationAttributes.ulTxRate > 0 {
                Some(conn.wlanAssociationAttributes.ulTxRate / 1000)
            } else {
                None
            };

            let mut strongest_neighbor: Option<i32> = None;
            let mut bss_ptr: *mut WLAN_BSS_LIST = std::ptr::null_mut();
            let bss_rc = WlanGetNetworkBssList(
                handle,
                &iface.InterfaceGuid,
                Some(&conn.wlanAssociationAttributes.dot11Ssid),
                conn.wlanAssociationAttributes.dot11BssType,
                conn.wlanSecurityAttributes.bSecurityEnabled.as_bool(),
                None,
                &mut bss_ptr,
            );
            if bss_rc == ERROR_SUCCESS.0 && !bss_ptr.is_null() {
                let bss_count = (*bss_ptr).dwNumberOfItems as usize;
                let entries = std::slice::from_raw_parts(
                    (*bss_ptr).wlanBssEntries.as_ptr(),
                    bss_count,
                );
                for bss in entries {
                    if bss.dot11Bssid == current_bssid {
                        current_rssi = bss.lRssi;
                    } else {
                        strongest_neighbor = Some(match strongest_neighbor {
                            Some(prev) => prev.max(bss.lRssi),
                            None => bss.lRssi,
                        });
                    }
                }
                WlanFreeMemory(bss_ptr as *const _);
            }

            WlanFreeMemory(data_ptr as *const _);

            if !connected_ssid.is_empty() {
                result = Some(WifiStickyInput {
                    connected_ssid,
                    current_rssi_dbm: current_rssi,
                    signal_quality_pct: quality,
                    strongest_same_ssid_neighbor_dbm: strongest_neighbor,
                    tx_rate_mbps,
                });
                break;
            }
        }

        WlanFreeMemory(iface_list_ptr as *const _);
        let _ = WlanCloseHandle(handle, None);
        result
    }
}

fn read_ethernet_eee_state(
    adapters: &[sondakit_core::NetworkAdapterSummary],
    recent_events: &[sondakit_core::SystemEventEntry],
) -> Option<EthernetLinkInput> {
    let eth = adapters
        .iter()
        .find(|a| a.interface_type == "Ethernet" && a.oper_status == "Up")?;

    let (eee_enabled, half_duplex) = inspect_nic_registry_eee_and_duplex(&eth.description);
    let recent_flaps = recent_events
        .iter()
        .filter(|ev| {
            ev.event_id == 27
                || ev.event_id == 32
                || ev.provider.to_lowercase().contains("e1d")
                || ev.provider.to_lowercase().contains("e2fn")
                || ev.provider.to_lowercase().contains("rt640")
        })
        .count();

    Some(EthernetLinkInput {
        adapter_name: eth.name.clone(),
        link_speed_mbps: None,
        half_duplex_detected: half_duplex,
        eee_enabled,
        recent_link_flap_events: recent_flaps,
        gateway_packet_loss_pct: 0.0,
    })
}

fn inspect_nic_registry_eee_and_duplex(target_desc: &str) -> (bool, bool) {
    let class_key =
        "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";
    let class_w = to_wide_null(OsStr::new(class_key));
    let mut eee = false;
    let mut half_duplex = false;

    unsafe {
        let mut h_class = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(class_w.as_ptr()),
            0,
            KEY_READ,
            &mut h_class,
        ) != ERROR_SUCCESS
        {
            return (false, false);
        }

        let mut idx = 0u32;
        let mut name_buf = [0u16; 64];
        loop {
            let mut name_len = name_buf.len() as u32;
            let rc = RegEnumKeyExW(
                h_class,
                idx,
                windows::core::PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            );
            if rc != ERROR_SUCCESS {
                break;
            }
            idx += 1;
            let sub_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let full_sub = format!("{class_key}\\{sub_name}");
            let desc = read_reg_string(HKEY_LOCAL_MACHINE, &full_sub, "DriverDesc").unwrap_or_default();
            if !target_desc.is_empty() && desc.eq_ignore_ascii_case(target_desc) {
                let eee_val = read_reg_string(HKEY_LOCAL_MACHINE, &full_sub, "*EEE")
                    .or_else(|| {
                        read_reg_string(HKEY_LOCAL_MACHINE, &full_sub, "EEELinkAdvertisement")
                    })
                    .unwrap_or_default();
                eee = eee_val == "1";

                let duplex_val =
                    read_reg_string(HKEY_LOCAL_MACHINE, &full_sub, "*SpeedDuplex").unwrap_or_default();
                // Standard Windows *SpeedDuplex: 1=10M Half, 3=100M Half
                half_duplex = duplex_val == "1" || duplex_val == "3";
                break;
            }
        }
        let _ = RegCloseKey(h_class);
    }
    (eee, half_duplex)
}

fn read_arp_conflict_state(
    recent_events: &[sondakit_core::SystemEventEntry],
) -> ArpConflictSnapshot {
    let event_4199_count = recent_events
        .iter()
        .filter(|e| e.event_id == 4199 && e.provider.eq_ignore_ascii_case("Tcpip"))
        .count();

    let mut arp_entry_count = 0usize;
    unsafe {
        let mut table_ptr: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();
        if GetIpNetTable2(AF_INET, &mut table_ptr) == ERROR_SUCCESS && !table_ptr.is_null() {
            arp_entry_count = (*table_ptr).NumEntries as usize;
            FreeMibTable(table_ptr as *const _);
        }
    }

    ArpConflictSnapshot {
        conflict_detected: event_4199_count > 0,
        event_4199_count,
        arp_table_entries: arp_entry_count,
        detail: if event_4199_count > 0 {
            format!("Windows Tcpip Event ID 4199 (RFC 5227 duplicate IPv4 conflict) observed {event_4199_count} time(s).")
        } else {
            format!("No IPv4 ARP conflicts detected ({arp_entry_count} IPv4 neighbor entries inspected).")
        },
    }
}

fn read_vpn_route_state(
    adapters: &[sondakit_core::NetworkAdapterSummary],
) -> VpnKillSwitchInput {
    let active_vpn_up = adapters
        .iter()
        .any(|a| a.interface_type == "Tunnel/VPN" && a.oper_status == "Up");
    let has_down_vpn = adapters
        .iter()
        .any(|a| a.interface_type == "Tunnel/VPN" && a.oper_status != "Up");

    let mut has_0_slash_1 = false;
    let mut has_128_slash_1 = false;
    let mut residual_routes = Vec::new();

    unsafe {
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table_ptr) == ERROR_SUCCESS && !table_ptr.is_null() {
            let count = (*table_ptr).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count);
            for row in rows {
                let prefix_len = row.DestinationPrefix.PrefixLength;
                let dest = Ipv4Addr::from(u32::from_be(row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr));
                if prefix_len == 1 && dest == Ipv4Addr::new(0, 0, 0, 0) {
                    has_0_slash_1 = true;
                } else if prefix_len == 1 && dest == Ipv4Addr::new(128, 0, 0, 0) {
                    has_128_slash_1 = true;
                }
            }
            FreeMibTable(table_ptr as *const _);
        }
    }

    let split_default_routes_present = has_0_slash_1 && has_128_slash_1;
    if split_default_routes_present && !active_vpn_up && has_down_vpn {
        residual_routes.push("0.0.0.0/1 + 128.0.0.0/1 with no active VPN tunnel".into());
    }

    VpnKillSwitchInput {
        active_vpn_up,
        residual_vpn_routes_on_down_iface: residual_routes,
        split_default_routes_present,
        gateway_reachable: adapters
            .iter()
            .any(|a| a.interface_type != "Loopback" && a.oper_status == "Up"),
        external_tcp_443_ok: true,
    }
}

fn read_proxy_desync_state(management_mode: ManagementMode) -> ProxyStateInput {
    let inet_key = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    let wininet_proxy_enabled =
        read_reg_dword(HKEY_CURRENT_USER, inet_key, "ProxyEnable").unwrap_or(0) != 0;
    let wininet_proxy_server = read_reg_string(HKEY_CURRENT_USER, inet_key, "ProxyServer");
    let wininet_pac_url = read_reg_string(HKEY_CURRENT_USER, inet_key, "AutoConfigURL");

    let winhttp_blob = read_reg_binary(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\Connections",
        "WinHttpSettings",
    );
    let winhttp_proxy_server = winhttp_blob.as_deref().and_then(parse_winhttp_settings_blob);

    ProxyStateInput {
        wininet_proxy_enabled,
        wininet_proxy_server,
        wininet_pac_url,
        winhttp_proxy_server,
        management_mode,
    }
}

/// Parses the Windows binary `WinHttpSettings` registry blob.
/// Layout: [0..4] version, [4..8] counter, [8..12] flags (bit 0x02 = proxy enabled),
/// [12..16] proxy string length (u32 LE), [16..16+len] ASCII proxy server string.
pub fn parse_winhttp_settings_blob(blob: &[u8]) -> Option<String> {
    if blob.len() < 16 {
        return None;
    }
    let flags = u32::from_le_bytes([blob[8], blob[9], blob[10], blob[11]]);
    if (flags & 0x02) == 0 {
        return None; // Direct access
    }
    let len = u32::from_le_bytes([blob[12], blob[13], blob[14], blob[15]]) as usize;
    if len == 0 || 16 + len > blob.len() {
        return None;
    }
    let s = String::from_utf8_lossy(&blob[16..16 + len]).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn read_tcp_sockets_with_pid() -> Vec<TcpSocketEntry> {
    let mut out = Vec::new();
    unsafe {
        let mut size = 0u32;
        let rc = GetExtendedTcpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
            return out;
        }

        let mut buf = vec![0u8; size as usize];
        let rc2 = GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc2 != ERROR_SUCCESS.0 {
            return out;
        }

        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows_ptr = &table.table[0] as *const MIB_TCPROW_OWNER_PID;
        let rows = std::slice::from_raw_parts(rows_ptr, count);

        for row in rows {
            let state = match row.dwState {
                s if s == MIB_TCP_STATE_TIME_WAIT.0 as u32 => "TIME_WAIT",
                s if s == MIB_TCP_STATE_CLOSE_WAIT.0 as u32 => "CLOSE_WAIT",
                s if s == MIB_TCP_STATE_ESTAB.0 as u32 => "ESTABLISHED",
                s if s == MIB_TCP_STATE_LISTEN.0 as u32 => "LISTEN",
                _ => "OTHER",
            };
            if state != "TIME_WAIT" && state != "CLOSE_WAIT" {
                continue;
            }
            let ip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
            let port = u16::from_be(row.dwRemotePort as u16);
            let pid = row.dwOwningPid;
            let process_name = lookup_process_name(pid).unwrap_or_else(|| format!("PID {pid}"));
            out.push(TcpSocketEntry {
                state: state.to_string(),
                remote_endpoint: format!("{ip}:{port}"),
                pid,
                process_name,
            });
        }
    }
    out
}

fn lookup_process_name(pid: u32) -> Option<String> {
    if pid == 0 {
        return Some("System Idle".into());
    }
    if pid == 4 {
        return Some("System".into());
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; MAX_PATH as usize];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            windows::core::PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(handle);
        if !ok || len == 0 {
            return None;
        }
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        Some(full.rsplit('\\').next().unwrap_or(&full).to_string())
    }
}

fn read_ephemeral_port_range_size() -> usize {
    // Windows default dynamic port range since Vista/Win10/Win11: 49152..65535 (16,384 ports)
    let max_user = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
        "MaxUserPort",
    );
    match max_user {
        Some(m) if m > 5000 => (m as usize).saturating_sub(1024),
        _ => 16_384,
    }
}

fn read_dns_and_trust_state() -> DnsTrustSnapshot {
    let llmnr_disabled = read_reg_dword(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient",
        "EnableMulticast",
    ) == Some(0);

    let w32time_type = read_reg_string(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters",
        "Type",
    )
    .unwrap_or_else(|| "Unknown".into());
    let w32time_server = read_reg_string(
        HKEY_LOCAL_MACHINE,
        "SYSTEM\\CurrentControlSet\\Services\\W32Time\\Parameters",
        "NtpServer",
    )
    .unwrap_or_default();

    let root_ca_count = count_windows_root_certificates();

    DnsTrustSnapshot {
        root_ca_count,
        llmnr_enabled: !llmnr_disabled,
        w32time_type,
        w32time_server,
    }
}

fn count_windows_root_certificates() -> usize {
    let store_w = to_wide_null(OsStr::new("ROOT"));
    let mut count = 0usize;
    unsafe {
        if let Ok(store) = CertOpenSystemStoreW(None, PCWSTR(store_w.as_ptr())) {
            let mut ctx = CertEnumCertificatesInStore(store, None);
            while !ctx.is_null() {
                count += 1;
                ctx = CertEnumCertificatesInStore(store, Some(ctx));
            }
            let _ = CertCloseStore(store, 0);
        }
    }
    count
}

fn read_reg_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    let subkey_w = to_wide_null(OsStr::new(subkey));
    let val_w = to_wide_null(OsStr::new(value_name));
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return None;
        }
        let mut data_type = REG_SZ;
        let mut byte_len = 0u32;
        if RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut data_type),
            None,
            Some(&mut byte_len),
        ) != ERROR_SUCCESS
            || byte_len == 0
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
            .take_while(|&w| w != 0)
            .collect();
        Some(String::from_utf16_lossy(&u16s))
    }
}

fn read_reg_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    let subkey_w = to_wide_null(OsStr::new(subkey));
    let val_w = to_wide_null(OsStr::new(value_name));
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return None;
        }
        let mut data_type = REG_DWORD;
        let mut val = 0u32;
        let mut byte_len = std::mem::size_of::<u32>() as u32;
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut data_type),
            Some(&mut val as *mut u32 as *mut u8),
            Some(&mut byte_len),
        ) == ERROR_SUCCESS;
        let _ = RegCloseKey(hkey);
        if ok && data_type == REG_DWORD {
            Some(val)
        } else {
            None
        }
    }
}

fn read_reg_binary(root: HKEY, subkey: &str, value_name: &str) -> Option<Vec<u8>> {
    let subkey_w = to_wide_null(OsStr::new(subkey));
    let val_w = to_wide_null(OsStr::new(value_name));
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_READ, &mut hkey) != ERROR_SUCCESS {
            return None;
        }
        let mut data_type = REG_BINARY;
        let mut byte_len = 0u32;
        if RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut data_type),
            None,
            Some(&mut byte_len),
        ) != ERROR_SUCCESS
            || byte_len == 0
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
        if ok {
            Some(buf)
        } else {
            None
        }
    }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_winhttp_binary_settings_blob_direct_vs_proxy() {
        let direct = vec![0x28, 0, 0, 0, 0, 0, 0, 0, 0x01, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(parse_winhttp_settings_blob(&direct), None);

        let proxy_str = b"proxy.corp.local:8080";
        let mut with_proxy = vec![0x28, 0, 0, 0, 0, 0, 0, 0, 0x03, 0, 0, 0];
        with_proxy.extend_from_slice(&(proxy_str.len() as u32).to_le_bytes());
        with_proxy.extend_from_slice(proxy_str);
        assert_eq!(
            parse_winhttp_settings_blob(&with_proxy).as_deref(),
            Some("proxy.corp.local:8080")
        );
    }

    #[test]
    fn live_windows_network_snapshot_reads_without_admin() {
        let snap = collect_windows_network_snapshot(ManagementMode::Personal, &[], &[]);
        assert!(snap.dns_trust.root_ca_count > 10, "expected Windows Root CA store entries");
        assert!(snap.ephemeral_port_range >= 1024);
        println!(
            "LIVE WIN32 NET SNAPSHOT OK: root_cas={}, llmnr={}, w32time={}, arp_entries={}, tw_cw_sockets={}, wifi={:?}",
            snap.dns_trust.root_ca_count,
            snap.dns_trust.llmnr_enabled,
            snap.dns_trust.w32time_type,
            snap.arp_conflict.arp_table_entries,
            snap.tcp_sockets.len(),
            snap.wifi.as_ref().map(|w| (&w.connected_ssid, w.current_rssi_dbm))
        );
    }
}

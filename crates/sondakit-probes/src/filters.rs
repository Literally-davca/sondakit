use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sondakit_core::{DiagnosisStatus, ManagementMode};

/// Wi-Fi sticky client & co-channel interference false-positive filter.
/// Never flags low idle Tx rates alone; confirms sticky client only when RSSI is weak (<= -75 dBm)
/// AND either a stronger AP on the same SSID exists (>= 18 dBm stronger) OR signal is critically weak (<= -82 dBm).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WifiStickyInput {
    pub connected_ssid: String,
    pub current_rssi_dbm: i32,
    pub signal_quality_pct: u32,
    pub strongest_same_ssid_neighbor_dbm: Option<i32>,
    pub tx_rate_mbps: Option<u32>,
}

pub fn evaluate_wifi_sticky(input: &WifiStickyInput) -> (DiagnosisStatus, String) {
    if let Some(neighbor) = input.strongest_same_ssid_neighbor_dbm {
        let delta = neighbor - input.current_rssi_dbm;
        if input.current_rssi_dbm <= -75 && delta >= 18 {
            return (
                DiagnosisStatus::Confirmed,
                format!(
                    "Sticky Wi-Fi client on '{}': holding {} dBm AP while a neighbor AP on the same SSID is at {} dBm (+{} dB stronger).",
                    input.connected_ssid, input.current_rssi_dbm, neighbor, delta
                ),
            );
        }
    }

    if input.current_rssi_dbm <= -82 && input.signal_quality_pct < 35 {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "Weak Wi-Fi signal on '{}' ({} dBm, quality {}%) likely causing retransmissions and drops.",
                input.connected_ssid, input.current_rssi_dbm, input.signal_quality_pct
            ),
        );
    }

    (
        DiagnosisStatus::Rejected,
        format!(
            "Wi-Fi signal on '{}' is acceptable ({} dBm, quality {}%).",
            input.connected_ssid, input.current_rssi_dbm, input.signal_quality_pct
        ),
    )
}

/// Energy Efficient Ethernet (EEE) & Duplex Mismatch false-positive filter.
/// Never flags healthy EEE-enabled NICs that have zero link flaps and clean gateway reachability.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EthernetLinkInput {
    pub adapter_name: String,
    pub link_speed_mbps: Option<u64>,
    pub half_duplex_detected: bool,
    pub eee_enabled: bool,
    pub recent_link_flap_events: usize,
    pub gateway_packet_loss_pct: f64,
}

pub fn evaluate_eee_duplex(input: &EthernetLinkInput) -> (DiagnosisStatus, String) {
    if input.half_duplex_detected {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "Duplex mismatch on '{}': adapter negotiated Half-Duplex ({:?} Mbps), causing severe throughput collapse.",
                input.adapter_name, input.link_speed_mbps
            ),
        );
    }

    if input.eee_enabled && (input.recent_link_flap_events >= 2 || input.gateway_packet_loss_pct >= 5.0) {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "EEE link instability on '{}': EEE is enabled with {} recent link-disconnect events and {:.1}% gateway loss.",
                input.adapter_name, input.recent_link_flap_events, input.gateway_packet_loss_pct
            ),
        );
    }

    (
        DiagnosisStatus::Rejected,
        format!(
            "Ethernet link '{}' is stable (EEE={}, recent flaps={}, gateway loss={:.1}%).",
            input.adapter_name,
            input.eee_enabled,
            input.recent_link_flap_events,
            input.gateway_packet_loss_pct
        ),
    )
}

/// TCP Socket exhaustion (`TIME_WAIT` single-target concentration) vs leak (`CLOSE_WAIT` per PID).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcpSocketEntry {
    pub state: String, // "TIME_WAIT", "CLOSE_WAIT", "ESTABLISHED", etc.
    pub remote_endpoint: String,
    pub pid: u32,
    pub process_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SocketHealthVerdict {
    pub status: DiagnosisStatus,
    pub total_time_wait: usize,
    pub max_single_target_time_wait: usize,
    pub hottest_time_wait_target: Option<String>,
    pub total_close_wait: usize,
    pub top_close_wait_process: Option<(u32, String, usize)>,
    pub detail: String,
}

/// False-positive filter per specification:
/// - Total `TIME_WAIT` across many destinations is normal; only single-target concentration
///   approaching >=50% of ephemeral port range indicates ephemeral port exhaustion.
/// - `CLOSE_WAIT` never expires on its own; >=25 sockets held by a single PID confirms an app leak.
pub fn evaluate_tcp_sockets(
    sockets: &[TcpSocketEntry],
    ephemeral_port_range_size: usize,
) -> SocketHealthVerdict {
    let range = ephemeral_port_range_size.max(1024);
    let mut tw_by_target: HashMap<&str, usize> = HashMap::new();
    let mut cw_by_pid: HashMap<u32, (String, usize)> = HashMap::new();
    let mut total_tw = 0usize;
    let mut total_cw = 0usize;

    for s in sockets {
        match s.state.as_str() {
            "TIME_WAIT" => {
                total_tw += 1;
                *tw_by_target.entry(s.remote_endpoint.as_str()).or_insert(0) += 1;
            }
            "CLOSE_WAIT" => {
                total_cw += 1;
                let entry = cw_by_pid
                    .entry(s.pid)
                    .or_insert_with(|| (s.process_name.clone(), 0));
                entry.1 += 1;
            }
            _ => {}
        }
    }

    let hottest_tw = tw_by_target
        .into_iter()
        .max_by_key(|(_, c)| *c)
        .map(|(t, c)| (t.to_string(), c));
    let top_cw = cw_by_pid
        .into_iter()
        .max_by_key(|(_, (_, c))| *c)
        .map(|(pid, (name, c))| (pid, name, c));

    let max_single_tw = hottest_tw.as_ref().map(|(_, c)| *c).unwrap_or(0);
    let tw_threshold = range / 2;

    if let Some((pid, ref name, cw_count)) = top_cw {
        if cw_count >= 25 {
            return SocketHealthVerdict {
                status: DiagnosisStatus::Confirmed,
                total_time_wait: total_tw,
                max_single_target_time_wait: max_single_tw,
                hottest_time_wait_target: hottest_tw.map(|(t, _)| t),
                total_close_wait: total_cw,
                top_close_wait_process: Some((pid, name.clone(), cw_count)),
                detail: format!(
                    "Socket leak in '{name}' (PID {pid}): {cw_count} sockets stuck in CLOSE_WAIT (CLOSE_WAIT never expires automatically)."
                ),
            };
        }
    }

    if max_single_tw >= tw_threshold {
        let target_owned = hottest_tw.map(|(t, _)| t);
        let target_label = target_owned.as_deref().unwrap_or("unknown");
        let detail = format!(
            "Ephemeral port exhaustion risk: {max_single_tw} TIME_WAIT sockets concentrated on {target_label} (ephemeral range: {range})."
        );
        return SocketHealthVerdict {
            status: DiagnosisStatus::Confirmed,
            total_time_wait: total_tw,
            max_single_target_time_wait: max_single_tw,
            hottest_time_wait_target: target_owned,
            total_close_wait: total_cw,
            top_close_wait_process: top_cw,
            detail,
        };
    }

    SocketHealthVerdict {
        status: DiagnosisStatus::Rejected,
        total_time_wait: total_tw,
        max_single_target_time_wait: max_single_tw,
        hottest_time_wait_target: hottest_tw.map(|(t, _)| t),
        total_close_wait: total_cw,
        top_close_wait_process: top_cw,
        detail: format!(
            "TCP socket table healthy (TIME_WAIT={total_tw}, max single target={max_single_tw}/{range}; CLOSE_WAIT={total_cw})."
        ),
    }
}

/// WinINET vs WinHTTP proxy desynchronization & corporate PAC protection evaluator.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyStateInput {
    pub wininet_proxy_enabled: bool,
    pub wininet_proxy_server: Option<String>,
    pub wininet_pac_url: Option<String>,
    pub winhttp_proxy_server: Option<String>,
    pub management_mode: ManagementMode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyDesyncVerdict {
    pub status: DiagnosisStatus,
    pub corporate_pac_protected: bool,
    pub detail: String,
}

pub fn evaluate_proxy_desync(input: &ProxyStateInput) -> ProxyDesyncVerdict {
    let wininet_has_proxy = input.wininet_proxy_enabled
        && input
            .wininet_proxy_server
            .as_deref()
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
    let has_pac = input
        .wininet_pac_url
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let winhttp_has_proxy = input
        .winhttp_proxy_server
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);

    let corporate_pac_protected = has_pac
        || matches!(
            input.management_mode,
            ManagementMode::DomainJoined | ManagementMode::MdmManaged
        );

    if (wininet_has_proxy || has_pac) && !winhttp_has_proxy {
        return ProxyDesyncVerdict {
            status: DiagnosisStatus::Confirmed,
            corporate_pac_protected,
            detail: "Proxy desync: browser (WinINET) uses a proxy/PAC script, but system services (WinHTTP: Windows Update, Defender) are set to DIRECT.".into(),
        };
    }

    if !wininet_has_proxy && !has_pac && winhttp_has_proxy {
        return ProxyDesyncVerdict {
            status: DiagnosisStatus::Confirmed,
            corporate_pac_protected,
            detail: format!(
                "Stale WinHTTP proxy ({}) active while browser (WinINET) connects directly.",
                input.winhttp_proxy_server.as_deref().unwrap_or("")
            ),
        };
    }

    if wininet_has_proxy
        && winhttp_has_proxy
        && input.wininet_proxy_server != input.winhttp_proxy_server
    {
        return ProxyDesyncVerdict {
            status: DiagnosisStatus::Confirmed,
            corporate_pac_protected,
            detail: format!(
                "Proxy server mismatch: WinINET='{}' vs WinHTTP='{}'.",
                input.wininet_proxy_server.as_deref().unwrap_or(""),
                input.winhttp_proxy_server.as_deref().unwrap_or("")
            ),
        };
    }

    ProxyDesyncVerdict {
        status: DiagnosisStatus::Rejected,
        corporate_pac_protected,
        detail: "WinINET and WinHTTP proxy settings are synchronized.".into(),
    }
}

/// Stuck VPN kill-switch route evaluator: confirms ONLY when residual default/split-default routes
/// point to an offline/missing tunnel or block external TCP while default gateway is reachable.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnKillSwitchInput {
    pub active_vpn_up: bool,
    pub residual_vpn_routes_on_down_iface: Vec<String>,
    pub split_default_routes_present: bool,
    pub gateway_reachable: bool,
    pub external_tcp_443_ok: bool,
}

pub fn evaluate_vpn_kill_switch(input: &VpnKillSwitchInput) -> (DiagnosisStatus, String) {
    if !input.residual_vpn_routes_on_down_iface.is_empty() {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "Stuck VPN kill-switch routes on disconnected tunnel: {}",
                input.residual_vpn_routes_on_down_iface.join(", ")
            ),
        );
    }

    if input.split_default_routes_present && !input.active_vpn_up && input.gateway_reachable && !input.external_tcp_443_ok {
        return (
            DiagnosisStatus::Confirmed,
            "Stale VPN split-default routes (0.0.0.0/1 + 128.0.0.0/1) remain while VPN interface is down and internet is blocked.".into(),
        );
    }

    (
        DiagnosisStatus::Rejected,
        "No residual VPN kill-switch routes detected.".into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wifi_sticky_ignores_healthy_signal_and_catches_real_sticky_client() {
        let ok = WifiStickyInput {
            connected_ssid: "HomeWiFi".into(),
            current_rssi_dbm: -58,
            signal_quality_pct: 84,
            strongest_same_ssid_neighbor_dbm: Some(-52),
            tx_rate_mbps: Some(24), // low idle Tx rate must NOT false-alarm!
        };
        assert_eq!(evaluate_wifi_sticky(&ok).0, DiagnosisStatus::Rejected);

        let sticky = WifiStickyInput {
            connected_ssid: "OfficeWiFi".into(),
            current_rssi_dbm: -80,
            signal_quality_pct: 28,
            strongest_same_ssid_neighbor_dbm: Some(-48),
            tx_rate_mbps: Some(12),
        };
        assert_eq!(evaluate_wifi_sticky(&sticky).0, DiagnosisStatus::Confirmed);
    }

    #[test]
    fn eee_filter_does_not_false_alarm_on_stable_eee_nic() {
        let healthy = EthernetLinkInput {
            adapter_name: "Ethernet".into(),
            link_speed_mbps: Some(1000),
            half_duplex_detected: false,
            eee_enabled: true,
            recent_link_flap_events: 0,
            gateway_packet_loss_pct: 0.0,
        };
        assert_eq!(evaluate_eee_duplex(&healthy).0, DiagnosisStatus::Rejected);

        let flapping = EthernetLinkInput {
            recent_link_flap_events: 4,
            ..healthy
        };
        assert_eq!(evaluate_eee_duplex(&flapping).0, DiagnosisStatus::Confirmed);
    }

    #[test]
    fn socket_filter_distinguishes_distributed_time_wait_from_single_target_exhaustion_and_close_wait_leak() {
        // 400 TIME_WAIT spread across 400 different endpoints -> healthy!
        let distributed: Vec<TcpSocketEntry> = (0..400)
            .map(|i| TcpSocketEntry {
                state: "TIME_WAIT".into(),
                remote_endpoint: format!("10.0.{}.{}:443", i / 256, i % 256),
                pid: 1234,
                process_name: "browser.exe".into(),
            })
            .collect();
        assert_eq!(
            evaluate_tcp_sockets(&distributed, 16384).status,
            DiagnosisStatus::Rejected
        );

        // 30 CLOSE_WAIT stuck in one PID -> confirmed app leak!
        let leaking: Vec<TcpSocketEntry> = (0..30)
            .map(|_| TcpSocketEntry {
                state: "CLOSE_WAIT".into(),
                remote_endpoint: "198.51.100.10:443".into(),
                pid: 9876,
                process_name: "leaky-agent.exe".into(),
            })
            .collect();
        let res = evaluate_tcp_sockets(&leaking, 16384);
        assert_eq!(res.status, DiagnosisStatus::Confirmed);
        assert_eq!(res.top_close_wait_process.unwrap().0, 9876);
    }

    #[test]
    fn proxy_desync_protects_corporate_pac_from_blind_deletion() {
        let corp = ProxyStateInput {
            wininet_proxy_enabled: false,
            wininet_proxy_server: None,
            wininet_pac_url: Some("http://pac.corp.local/proxy.pac".into()),
            winhttp_proxy_server: None,
            management_mode: ManagementMode::DomainJoined,
        };
        let v = evaluate_proxy_desync(&corp);
        assert_eq!(v.status, DiagnosisStatus::Confirmed);
        assert!(v.corporate_pac_protected);
    }

    #[test]
    fn vpn_kill_switch_does_not_flag_active_working_vpn() {
        let working_vpn = VpnKillSwitchInput {
            active_vpn_up: true,
            residual_vpn_routes_on_down_iface: vec![],
            split_default_routes_present: true,
            gateway_reachable: true,
            external_tcp_443_ok: true,
        };
        assert_eq!(evaluate_vpn_kill_switch(&working_vpn).0, DiagnosisStatus::Rejected);

        let stuck = VpnKillSwitchInput {
            active_vpn_up: false,
            residual_vpn_routes_on_down_iface: vec!["0.0.0.0/1 via WireGuard (Down)".into()],
            split_default_routes_present: true,
            gateway_reachable: true,
            external_tcp_443_ok: false,
        };
        assert_eq!(evaluate_vpn_kill_switch(&stuck).0, DiagnosisStatus::Confirmed);
    }
}

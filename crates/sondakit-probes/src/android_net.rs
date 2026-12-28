use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use sondakit_core::DiagnosisStatus;

/// Android 9+ enforces a strict foreground Wi-Fi scan limit: 4 scans per 2 minutes (120 seconds).
pub const ANDROID_WIFI_MAX_SCANS_PER_WINDOW: usize = 4;
pub const ANDROID_WIFI_WINDOW_SECS: u64 = 120;

/// Sliding-window guard ensuring Sondakit NEVER exceeds Android's 4-scans-per-2-minutes limit.
#[derive(Debug, Clone, Default)]
pub struct WifiScanThrottleTracker {
    scan_timestamps_secs: VecDeque<u64>,
}

impl WifiScanThrottleTracker {
    pub fn new() -> Self {
        Self {
            scan_timestamps_secs: VecDeque::new(),
        }
    }

    fn prune(&mut self, now_secs: u64) {
        let cutoff = now_secs.saturating_sub(ANDROID_WIFI_WINDOW_SECS);
        while let Some(&front) = self.scan_timestamps_secs.front() {
            if front <= cutoff {
                self.scan_timestamps_secs.pop_front();
            } else {
                break;
            }
        }
    }

    /// Returns remaining foreground scan budget at `now_secs`.
    pub fn remaining_budget(&mut self, now_secs: u64) -> usize {
        self.prune(now_secs);
        ANDROID_WIFI_MAX_SCANS_PER_WINDOW.saturating_sub(self.scan_timestamps_secs.len())
    }

    /// Attempts to consume 1 scan slot. Returns `true` if allowed, `false` if throttled.
    pub fn try_consume_scan(&mut self, now_secs: u64) -> bool {
        self.prune(now_secs);
        if self.scan_timestamps_secs.len() >= ANDROID_WIFI_MAX_SCANS_PER_WINDOW {
            return false;
        }
        self.scan_timestamps_secs.push_back(now_secs);
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidVpnInput {
    pub is_vpn_active: bool,
    pub is_validated: bool,
    pub has_captive_portal: bool,
    pub tcp_443_ok: bool,
}

/// Evaluates whether an active Android VPN tunnel is blocking internet traffic.
pub fn evaluate_android_vpn(input: &AndroidVpnInput) -> (DiagnosisStatus, String) {
    if input.is_vpn_active && !input.tcp_443_ok && !input.has_captive_portal {
        return (
            DiagnosisStatus::Confirmed,
            "Active Android VPN transport is failing direct TCP 443 connectivity (stalled VPN tunnel or Always-on VPN block).".into(),
        );
    }
    if input.is_vpn_active && !input.is_validated {
        return (
            DiagnosisStatus::Indeterminate,
            "Android VPN is active and ConnectivityManager reports unvalidated internet.".into(),
        );
    }
    (
        DiagnosisStatus::Rejected,
        if input.is_vpn_active {
            "Active Android VPN transport is passing traffic normally.".into()
        } else {
            "No blocking Android VPN detected.".into()
        },
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidPrivateDnsInput {
    pub private_dns_active: bool,
    pub private_dns_server: Option<String>,
    pub dns_servers: Vec<String>,
    pub tcp_443_ok: bool,
    pub system_dns_ok: bool,
}

/// Evaluates Android Private DNS (DNS-over-TLS) misconfiguration vs normal operation.
pub fn evaluate_android_private_dns(input: &AndroidPrivateDnsInput) -> (DiagnosisStatus, String) {
    if input.private_dns_active && input.tcp_443_ok && !input.system_dns_ok {
        let host = input
            .private_dns_server
            .as_deref()
            .unwrap_or("automatic/opportunistic");
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "Android Private DNS ('{host}') is active and failing name resolution while direct TCP 443 works (port 853 may be blocked or hostname invalid)."
            ),
        );
    }
    if input.dns_servers.is_empty() && !input.private_dns_active {
        return (
            DiagnosisStatus::Confirmed,
            "Android LinkProperties reports zero DNS servers on the active network.".into(),
        );
    }
    (
        DiagnosisStatus::Rejected,
        format!(
            "Android DNS healthy (Private DNS active={}, servers={}).",
            input.private_dns_active,
            input.dns_servers.len()
        ),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidCaptiveInput {
    pub capability_captive_portal: bool,
    pub is_validated: bool,
    pub ncsi_confirmed_portal: bool,
    pub tcp_443_ok: bool,
}

/// Correlates Android `NET_CAPABILITY_CAPTIVE_PORTAL` with direct TCP/NCSI checks.
pub fn evaluate_android_captive(input: &AndroidCaptiveInput) -> (DiagnosisStatus, String) {
    if input.capability_captive_portal || input.ncsi_confirmed_portal {
        return (
            DiagnosisStatus::Confirmed,
            "Android ConnectivityManager or NCSI probe confirmed a captive portal sign-in wall.".into(),
        );
    }
    if !input.is_validated && input.tcp_443_ok {
        return (
            DiagnosisStatus::Confirmed,
            "Direct TCP 443 works, but Android ConnectivityManager validation is blocked (false 'No Internet' indicator).".into(),
        );
    }
    if !input.is_validated && !input.tcp_443_ok {
        return (
            DiagnosisStatus::Indeterminate,
            "Network is unvalidated and TCP 443 timed out; upstream link may be offline.".into(),
        );
    }
    (
        DiagnosisStatus::Rejected,
        "Android network is validated with no captive portal.".into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wifi_scan_throttle_enforces_4_scans_per_120_seconds() {
        let mut guard = WifiScanThrottleTracker::new();
        assert_eq!(guard.remaining_budget(100), 4);
        assert!(guard.try_consume_scan(100));
        assert!(guard.try_consume_scan(110));
        assert!(guard.try_consume_scan(120));
        assert!(guard.try_consume_scan(130));
        assert_eq!(guard.remaining_budget(135), 0);
        // 5th scan within 120s window MUST be blocked
        assert!(!guard.try_consume_scan(135));
        // Once timestamp 100 ages past 120s (at t=221), 1 slot opens again
        assert_eq!(guard.remaining_budget(221), 1);
        assert!(guard.try_consume_scan(221));
    }

    #[test]
    fn detects_stalled_android_vpn_without_flagging_healthy_vpn() {
        let broken = AndroidVpnInput {
            is_vpn_active: true,
            is_validated: false,
            has_captive_portal: false,
            tcp_443_ok: false,
        };
        assert_eq!(evaluate_android_vpn(&broken).0, DiagnosisStatus::Confirmed);

        let healthy = AndroidVpnInput {
            is_vpn_active: true,
            is_validated: true,
            has_captive_portal: false,
            tcp_443_ok: true,
        };
        assert_eq!(evaluate_android_vpn(&healthy).0, DiagnosisStatus::Rejected);
    }

    #[test]
    fn detects_blocked_android_private_dns_dot_port_853() {
        let blocked_dot = AndroidPrivateDnsInput {
            private_dns_active: true,
            private_dns_server: Some("dns.example.invalid".into()),
            dns_servers: vec!["192.168.1.1".into()],
            tcp_443_ok: true,
            system_dns_ok: false,
        };
        assert_eq!(
            evaluate_android_private_dns(&blocked_dot).0,
            DiagnosisStatus::Confirmed
        );

        let ok = AndroidPrivateDnsInput {
            system_dns_ok: true,
            ..blocked_dot
        };
        assert_eq!(evaluate_android_private_dns(&ok).0, DiagnosisStatus::Rejected);
    }

    #[test]
    fn correlates_android_captive_portal_capability_and_false_no_internet() {
        let portal = AndroidCaptiveInput {
            capability_captive_portal: true,
            is_validated: false,
            ncsi_confirmed_portal: false,
            tcp_443_ok: false,
        };
        assert_eq!(evaluate_android_captive(&portal).0, DiagnosisStatus::Confirmed);

        let false_offline = AndroidCaptiveInput {
            capability_captive_portal: false,
            is_validated: false,
            ncsi_confirmed_portal: false,
            tcp_443_ok: true,
        };
        assert_eq!(
            evaluate_android_captive(&false_offline).0,
            DiagnosisStatus::Confirmed
        );
    }
}

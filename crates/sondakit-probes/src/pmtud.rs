use serde::{Deserialize, Serialize};
use sondakit_core::DiagnosisStatus;

/// IPv4 header (20 B) + ICMP header (8 B) overhead.
pub const IPV4_ICMP_OVERHEAD: u16 = 28;
pub const MIN_TEST_MTU: u16 = 1200;
pub const STANDARD_ETHERNET_MTU: u16 = 1500;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PmtudResult {
    pub status: DiagnosisStatus,
    pub discovered_path_mtu: Option<u16>,
    pub interface_mtu: u16,
    pub steps_tested: Vec<(u16, bool)>,
    pub blackhole_detected: bool,
    pub detail: String,
}

/// Executes binary search for maximum non-fragmented Path MTU (RFC 2923 / RFC 4821)
/// using a caller-supplied DF (Don't Fragment) probe closure `probe_payload(icmp_payload_bytes) -> bool`.
pub fn binary_search_path_mtu<F>(interface_mtu: u16, mut probe_payload: F) -> PmtudResult
where
    F: FnMut(u16) -> bool,
{
    let upper = interface_mtu.clamp(MIN_TEST_MTU, STANDARD_ETHERNET_MTU);
    let mut steps = Vec::new();

    // Fast path: test full upper MTU first (1 probe when healthy!).
    let full_ok = probe_payload(upper.saturating_sub(IPV4_ICMP_OVERHEAD));
    steps.push((upper, full_ok));
    if full_ok {
        return PmtudResult {
            status: DiagnosisStatus::Rejected,
            discovered_path_mtu: Some(upper),
            interface_mtu: upper,
            steps_tested: steps,
            blackhole_detected: false,
            detail: format!("Full Path MTU {upper} bytes passed with DF set."),
        };
    }

    // Verify minimum floor (1200 B) works; if even small packets fail, ICMP is blocked / offline.
    let min_ok = probe_payload(MIN_TEST_MTU - IPV4_ICMP_OVERHEAD);
    steps.push((MIN_TEST_MTU, min_ok));
    if !min_ok {
        return PmtudResult {
            status: DiagnosisStatus::Indeterminate,
            discovered_path_mtu: None,
            interface_mtu: upper,
            steps_tested: steps,
            blackhole_detected: false,
            detail: "Even 1200-byte DF probe failed (ICMP may be blocked along the path).".into(),
        };
    }

    let mut low = MIN_TEST_MTU;
    let mut high = upper;
    while low + 1 < high {
        let mid = low + (high - low) / 2;
        let ok = probe_payload(mid.saturating_sub(IPV4_ICMP_OVERHEAD));
        steps.push((mid, ok));
        if ok {
            low = mid;
        } else {
            high = mid;
        }
    }

    let bottleneck = low < upper;
    let status = if bottleneck {
        DiagnosisStatus::Confirmed
    } else {
        DiagnosisStatus::Rejected
    };

    PmtudResult {
        status,
        discovered_path_mtu: Some(low),
        interface_mtu: upper,
        steps_tested: steps,
        blackhole_detected: bottleneck,
        detail: format!(
            "Path MTU bottleneck discovered at {low} bytes (interface configured at {upper} bytes; DF packets larger than {low} bytes are silently dropped)."
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_paths_healthy_1500_mtu_in_one_probe() {
        let res = binary_search_path_mtu(1500, |payload| payload + IPV4_ICMP_OVERHEAD <= 1500);
        assert_eq!(res.status, DiagnosisStatus::Rejected);
        assert_eq!(res.discovered_path_mtu, Some(1500));
        assert_eq!(res.steps_tested.len(), 1);
    }

    #[test]
    fn pinpoints_exact_vpn_1420_and_pppoe_1492_mtu_bottlenecks() {
        let vpn = binary_search_path_mtu(1500, |payload| payload + IPV4_ICMP_OVERHEAD <= 1420);
        assert_eq!(vpn.status, DiagnosisStatus::Confirmed);
        assert_eq!(vpn.discovered_path_mtu, Some(1420));
        assert!(vpn.blackhole_detected);

        let pppoe = binary_search_path_mtu(1500, |payload| payload + IPV4_ICMP_OVERHEAD <= 1492);
        assert_eq!(pppoe.status, DiagnosisStatus::Confirmed);
        assert_eq!(pppoe.discovered_path_mtu, Some(1492));
    }

    #[test]
    fn returns_indeterminate_when_all_icmp_is_blocked() {
        let blocked = binary_search_path_mtu(1500, |_| false);
        assert_eq!(blocked.status, DiagnosisStatus::Indeterminate);
        assert_eq!(blocked.discovered_path_mtu, None);
    }
}

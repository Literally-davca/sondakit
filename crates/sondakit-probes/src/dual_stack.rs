use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sondakit_core::DiagnosisStatus;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DualStackResult {
    pub has_global_ipv6: bool,
    pub ipv4_ok: bool,
    pub ipv4_latency_ms: Option<u64>,
    pub ipv4_error: Option<String>,
    pub ipv6_ok: bool,
    pub ipv6_latency_ms: Option<u64>,
    pub ipv6_error: Option<String>,
    pub happy_eyeballs_masking_suspected: bool,
}

/// Checks if an IPv6 address string is globally routable (excludes loopback `::1` and link-local `fe80::/10`).
pub fn is_global_ipv6(ip_str: &str) -> bool {
    let clean = ip_str.split('%').next().unwrap_or(ip_str);
    let Ok(addr) = clean.parse::<Ipv6Addr>() else {
        return false;
    };
    if addr.is_loopback() || addr.is_unspecified() || addr.is_multicast() {
        return false;
    }
    let seg0 = addr.segments()[0];
    // Exclude link-local fe80::/10 and unique local fc00::/7
    !((seg0 & 0xffc0) == 0xfe80 || (seg0 & 0xfe00) == 0xfc00)
}

/// Opens completely separate AF_INET and AF_INET6 TCP sockets without Happy Eyeballs fallback
/// (RFC 8305) to expose silent IPv6 blackholes masked by browser 250ms fallback.
pub fn run_dual_stack_tcp_probe(
    has_global_ipv6: bool,
    timeout: Duration,
) -> DualStackResult {
    let v4_target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
    let v6_target = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
        443,
    );

    let (ipv4_ok, ipv4_latency_ms, ipv4_error) = probe_tcp(v4_target, timeout);
    let (ipv6_ok, ipv6_latency_ms, ipv6_error) = if has_global_ipv6 {
        probe_tcp(v6_target, timeout)
    } else {
        (false, None, Some("No global IPv6 address assigned".into()))
    };

    let happy_eyeballs_masking_suspected = evaluate_ipv6_masking(
        has_global_ipv6,
        ipv4_ok,
        ipv4_latency_ms,
        ipv6_ok,
        ipv6_latency_ms,
    ) == DiagnosisStatus::Confirmed;

    DualStackResult {
        has_global_ipv6,
        ipv4_ok,
        ipv4_latency_ms,
        ipv4_error,
        ipv6_ok,
        ipv6_latency_ms,
        ipv6_error,
        happy_eyeballs_masking_suspected,
    }
}

fn probe_tcp(addr: SocketAddr, timeout: Duration) -> (bool, Option<u64>, Option<String>) {
    let start = Instant::now();
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(_stream) => (true, Some(start.elapsed().as_millis() as u64), None),
        Err(e) => (false, None, Some(e.to_string())),
    }
}

/// False-positive filter: never report broken IPv6 on an IPv4-only network (`has_global_ipv6 == false`).
/// Confirms hidden IPv6 failure behind Happy Eyeballs ONLY when global IPv6 exists and IPv4 works
/// while pure AF_INET6 either fails or exceeds IPv4 latency by >500ms.
pub fn evaluate_ipv6_masking(
    has_global_ipv6: bool,
    ipv4_ok: bool,
    ipv4_ms: Option<u64>,
    ipv6_ok: bool,
    ipv6_ms: Option<u64>,
) -> DiagnosisStatus {
    if !has_global_ipv6 {
        return DiagnosisStatus::Rejected;
    }
    if ipv4_ok && !ipv6_ok {
        return DiagnosisStatus::Confirmed;
    }
    if let (true, true, Some(v4), Some(v6)) = (ipv4_ok, ipv6_ok, ipv4_ms, ipv6_ms) {
        if v6 > v4.saturating_add(500) {
            return DiagnosisStatus::Confirmed;
        }
    }
    if !ipv4_ok && !ipv6_ok {
        return DiagnosisStatus::Indeterminate;
    }
    DiagnosisStatus::Rejected
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_only_network_never_triggers_false_ipv6_failure() {
        assert_eq!(
            evaluate_ipv6_masking(false, true, Some(18), false, None),
            DiagnosisStatus::Rejected
        );
    }

    #[test]
    fn detects_hidden_ipv6_blackhole_behind_working_ipv4() {
        assert_eq!(
            evaluate_ipv6_masking(true, true, Some(15), false, None),
            DiagnosisStatus::Confirmed
        );
        assert_eq!(
            evaluate_ipv6_masking(true, true, Some(15), true, Some(720)),
            DiagnosisStatus::Confirmed
        );
        assert_eq!(
            evaluate_ipv6_masking(true, true, Some(15), true, Some(22)),
            DiagnosisStatus::Rejected
        );
    }

    #[test]
    fn classifies_global_vs_link_local_ipv6_addresses() {
        assert!(is_global_ipv6("2001:db8:1::42"));
        assert!(is_global_ipv6("2a00:1028:8380::1"));
        assert!(!is_global_ipv6("fe80::1%12"));
        assert!(!is_global_ipv6("::1"));
        assert!(!is_global_ipv6("fd12:3456::1"));
    }
}

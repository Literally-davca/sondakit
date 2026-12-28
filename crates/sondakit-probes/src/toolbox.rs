use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Parses a MAC address (`AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF`) and builds a 102-byte Wake-on-LAN magic packet.
pub fn build_wol_magic_packet(mac_str: &str) -> Result<[u8; 102], String> {
    let clean = mac_str.trim().replace([':', '-'], "");
    if clean.len() != 12 {
        return Err(format!(
            "Invalid MAC address '{mac_str}' (expected 6 hex octets like AA:BB:CC:DD:EE:FF)."
        ));
    }
    let mut mac = [0u8; 6];
    for (i, byte) in mac.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("Invalid hex octet in MAC address '{mac_str}'."))?;
    }

    let mut packet = [0u8; 102];
    packet[..6].fill(0xff);
    for i in 0..16 {
        let start = 6 + i * 6;
        packet[start..start + 6].copy_from_slice(&mac);
    }
    Ok(packet)
}

/// Broadcasts a Wake-on-LAN UDP magic packet to port 9 (LAN broadcast `255.255.255.255:9`).
pub fn send_wol_magic_packet(mac_str: &str) -> Result<String, String> {
    let packet = build_wol_magic_packet(mac_str)?;
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    sock.set_broadcast(true).map_err(|e| e.to_string())?;
    sock.send_to(&packet, SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), 9))
        .map_err(|e| e.to_string())?;
    Ok(format!(
        "Sent 102-byte Wake-on-LAN magic packet to {} via UDP 255.255.255.255:9.",
        mac_str.trim()
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionQualityResult {
    pub target: String,
    pub samples_sent: usize,
    pub samples_ok: usize,
    pub packet_loss_pct: f64,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub caveat: String,
}

/// Computes latency/jitter/loss statistics from a slice of sample RTTs (`None` = timeout/loss).
pub fn compute_quality_stats(target: &str, samples: &[Option<f64>]) -> ConnectionQualityResult {
    let sent = samples.len();
    let ok_vals: Vec<f64> = samples.iter().filter_map(|&v| v).collect();
    let ok = ok_vals.len();
    let loss_pct = if sent > 0 {
        ((sent - ok) as f64 / sent as f64) * 100.0
    } else {
        100.0
    };

    let min_ms = ok_vals.iter().copied().reduce(f64::min);
    let max_ms = ok_vals.iter().copied().reduce(f64::max);
    let avg_ms = if ok > 0 {
        Some(ok_vals.iter().sum::<f64>() / ok as f64)
    } else {
        None
    };

    let jitter_ms = if ok_vals.len() >= 2 {
        let diffs: f64 = ok_vals.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
        Some(diffs / (ok_vals.len() - 1) as f64)
    } else {
        None
    };

    ConnectionQualityResult {
        target: target.to_string(),
        samples_sent: sent,
        samples_ok: ok,
        packet_loss_pct: loss_pct,
        min_ms,
        avg_ms,
        max_ms,
        jitter_ms,
        caveat: "Indicative TCP handshake latency/jitter sample against 1.1.1.1:443 (not a full line-rate ISP bandwidth benchmark).".into(),
    }
}

/// Runs `samples` sequential TCP connect latency measurements to `target` (default `1.1.1.1:443`).
pub fn run_connection_quality_probe(
    target: SocketAddr,
    samples: usize,
    timeout: Duration,
) -> ConnectionQualityResult {
    let count = samples.clamp(3, 12);
    let mut rtts = Vec::with_capacity(count);
    for _ in 0..count {
        let start = Instant::now();
        match TcpStream::connect_timeout(&target, timeout) {
            Ok(_) => rtts.push(Some(start.elapsed().as_secs_f64() * 1000.0)),
            Err(_) => rtts.push(None),
        }
    }
    compute_quality_stats(&target.to_string(), &rtts)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostsOverrideEntry {
    pub ip: String,
    pub hostname: String,
}

/// Parses OS `hosts` file and returns non-comment, non-localhost domain redirections.
pub fn parse_hosts_overrides(content: &str) -> Vec<HostsOverrideEntry> {
    let mut out = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else { continue };
        for host in parts {
            let lower = host.to_ascii_lowercase();
            if lower == "localhost"
                || lower == "broadcasthost"
                || lower == "ip6-localhost"
                || lower == "ip6-loopback"
                || lower == "host.docker.internal"
                || lower == "gateway.docker.internal"
            {
                continue;
            }
            out.push(HostsOverrideEntry {
                ip: ip.to_string(),
                hostname: host.to_string(),
            });
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathAuditResult {
    pub total_entries: usize,
    pub total_length_chars: usize,
    pub duplicate_entries: Vec<String>,
    pub missing_directories: Vec<String>,
}

/// Audits `PATH` entries for duplicates, missing directories, and legacy length pressure.
pub fn audit_path_entries<F>(path_val: &str, sep: char, mut dir_exists: F) -> PathAuditResult
where
    F: FnMut(&str) -> bool,
{
    let mut seen = HashSet::new();
    let mut duplicates = Vec::new();
    let mut missing = Vec::new();
    let mut total = 0usize;

    for raw in path_val.split(sep) {
        let entry = raw.trim().trim_matches('"');
        if entry.is_empty() {
            continue;
        }
        total += 1;
        let norm = entry.trim_end_matches(['\\', '/']).to_ascii_lowercase();
        if !seen.insert(norm) {
            duplicates.push(entry.to_string());
        } else if !dir_exists(entry) {
            missing.push(entry.to_string());
        }
    }

    PathAuditResult {
        total_entries: total,
        total_length_chars: path_val.len(),
        duplicate_entries: duplicates,
        missing_directories: missing,
    }
}

/// Tests TCP port 445 (SMB) reachability on a host or IP.
pub fn check_smb_445(host: &str, timeout: Duration) -> Result<(bool, String), String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err("Host or IP is empty.".into());
    }
    let addr = (trimmed, 445)
        .to_socket_addrs()
        .map_err(|e| format!("Could not resolve '{trimmed}': {e}"))?
        .next()
        .ok_or_else(|| format!("No IP resolved for '{trimmed}'."))?;
    let start = Instant::now();
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(_) => Ok((
            true,
            format!(
                "SMB TCP/445 reachable on {trimmed} ({addr}) in {} ms.",
                start.elapsed().as_millis()
            ),
        )),
        Err(e) => Ok((
            false,
            format!("SMB TCP/445 unreachable on {trimmed} ({addr}): {e}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_102_byte_wol_magic_packet_and_rejects_bad_mac() {
        let pkt = build_wol_magic_packet("AA:BB:CC:DD:EE:FF").unwrap();
        assert_eq!(pkt.len(), 102);
        assert_eq!(&pkt[0..6], &[0xff; 6]);
        assert_eq!(&pkt[6..12], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert_eq!(&pkt[96..102], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert!(build_wol_magic_packet("not-a-mac").is_err());
    }

    #[test]
    fn parses_hosts_overrides_ignoring_comments_and_localhost() {
        let sample = r#"
# Comment line
127.0.0.1 localhost
::1 localhost
10.0.0.5 intranet.company.local  # inline comment
0.0.0.0 blocked.example.com
"#;
        let overrides = parse_hosts_overrides(sample);
        assert_eq!(overrides.len(), 2);
        assert_eq!(overrides[0].hostname, "intranet.company.local");
        assert_eq!(overrides[1].ip, "0.0.0.0");
    }

    #[test]
    fn audits_path_duplicates_and_missing_dirs() {
        let res = audit_path_entries(
            r"C:\Windows\System32;C:\MissingDir;C:\windows\system32\",
            ';',
            |p| p.eq_ignore_ascii_case(r"C:\Windows\System32"),
        );
        assert_eq!(res.total_entries, 3);
        assert_eq!(res.duplicate_entries.len(), 1);
        assert_eq!(res.missing_directories, vec![r"C:\MissingDir"]);
    }

    #[test]
    fn computes_latency_jitter_and_packet_loss_accurately() {
        let stats = compute_quality_stats("1.1.1.1:443", &[Some(10.0), Some(14.0), None, Some(12.0)]);
        assert_eq!(stats.samples_sent, 4);
        assert_eq!(stats.samples_ok, 3);
        assert!((stats.packet_loss_pct - 25.0).abs() < 0.01);
        assert!((stats.avg_ms.unwrap() - 12.0).abs() < 0.01);
        // diffs: |14-10|=4, |12-14|=2 => mean jitter = 3.0
        assert!((stats.jitter_ms.unwrap() - 3.0).abs() < 0.01);
    }
}

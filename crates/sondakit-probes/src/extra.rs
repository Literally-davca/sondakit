use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Internet speed + latency measurement (plain HTTP against Cloudflare's
/// public speed endpoint; no account, no payload content is inspected).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpeedTestResult {
    pub latency_ms: Option<f64>,
    pub jitter_ms: Option<f64>,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub download_bytes: u64,
    pub upload_bytes: u64,
    pub server: String,
    pub verdict: String,
    pub caveat: String,
}

pub fn mbps(bytes: u64, elapsed: Duration) -> Option<f64> {
    let secs = elapsed.as_secs_f64();
    if bytes == 0 || secs <= 0.0 {
        return None;
    }
    Some((bytes as f64 * 8.0) / secs / 1_000_000.0)
}

pub fn speed_verdict(download_mbps: Option<f64>, latency_ms: Option<f64>) -> String {
    match (download_mbps, latency_ms) {
        (None, _) => {
            "Download could not be measured. Check the connection and run the test again.".into()
        }
        (Some(d), Some(l)) if d >= 100.0 && l <= 30.0 => {
            format!("Fast connection: {d:.0} Mbps down, {l:.0} ms latency. Good for calls, streaming and large downloads.")
        }
        (Some(d), Some(l)) if d >= 25.0 && l <= 80.0 => {
            format!("Solid connection: {d:.0} Mbps down, {l:.0} ms latency. Fine for calls and HD streaming.")
        }
        (Some(d), Some(l)) if d >= 5.0 => {
            format!("Slow connection: {d:.1} Mbps down, {l:.0} ms latency. Calls may stutter; check Wi-Fi signal or try a cable.")
        }
        (Some(d), _) => {
            format!("Very slow connection: {d:.1} Mbps down. Check Wi-Fi signal, restart the router, or contact the provider.")
        }
    }
}

fn tcp_latency_samples(host: &str, port: u16, samples: usize) -> Vec<f64> {
    let mut out = Vec::new();
    let Ok(mut addrs) = (host, port).to_socket_addrs() else {
        return out;
    };
    let Some(addr) = addrs.next() else { return out };
    for _ in 0..samples {
        let started = Instant::now();
        if TcpStream::connect_timeout(&addr, Duration::from_millis(2000)).is_ok() {
            out.push(started.elapsed().as_secs_f64() * 1000.0);
        }
    }
    out
}

fn http_transfer(request: &[u8], read_body: bool, cap: u64) -> Option<(u64, Duration)> {
    let addr: SocketAddr = "speed.cloudflare.com:80".to_socket_addrs().ok()?.next()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(4000)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .ok()?;
    stream
        .set_write_timeout(Some(Duration::from_secs(20)))
        .ok()?;
    let started = Instant::now();
    stream.write_all(request).ok()?;
    let mut buf = [0u8; 16384];
    let mut total: u64 = 0;
    let mut header_done = false;
    let mut status_ok = false;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if !header_done {
                    let text = String::from_utf8_lossy(&buf[..n]);
                    status_ok =
                        text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.0 200");
                    if let Some(pos) = text.find("\r\n\r\n") {
                        header_done = true;
                        if read_body {
                            total += (n - (pos + 4)) as u64;
                        }
                    }
                } else if read_body {
                    total += n as u64;
                }
                if total >= cap {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if status_ok {
        Some((total, started.elapsed()))
    } else {
        None
    }
}

pub fn run_speed_test() -> SpeedTestResult {
    let samples = tcp_latency_samples("1.1.1.1", 443, 5);
    let latency_ms = if samples.is_empty() {
        None
    } else {
        Some(samples.iter().sum::<f64>() / samples.len() as f64)
    };
    let jitter_ms = if samples.len() > 1 {
        let mean = latency_ms.unwrap_or(0.0);
        Some(samples.iter().map(|s| (s - mean).abs()).sum::<f64>() / samples.len() as f64)
    } else {
        None
    };

    let download_bytes_target: u64 = 10_000_000;
    let req = format!(
        "GET /__down?bytes={download_bytes_target} HTTP/1.1\r\nHost: speed.cloudflare.com\r\nUser-Agent: Sondakit\r\nConnection: close\r\n\r\n"
    );
    let (download_bytes, download_mbps) =
        match http_transfer(req.as_bytes(), true, download_bytes_target) {
            Some((bytes, elapsed)) => (bytes, mbps(bytes, elapsed)),
            None => (0, None),
        };

    let upload_payload = vec![0u8; 2_000_000];
    let mut up_req = format!(
        "POST /__up HTTP/1.1\r\nHost: speed.cloudflare.com\r\nUser-Agent: Sondakit\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        upload_payload.len()
    )
    .into_bytes();
    let upload_started = Instant::now();
    up_req.extend_from_slice(&upload_payload);
    let upload_mbps = match http_transfer(&up_req, false, 0) {
        Some(_) => mbps(upload_payload.len() as u64, upload_started.elapsed()),
        None => None,
    };

    SpeedTestResult {
        latency_ms,
        jitter_ms,
        download_mbps,
        upload_mbps,
        download_bytes,
        upload_bytes: if upload_mbps.is_some() { upload_payload.len() as u64 } else { 0 },
        server: "speed.cloudflare.com".into(),
        verdict: speed_verdict(download_mbps, latency_ms),
        caveat: "Measured over plain HTTP to the nearest Cloudflare edge; VPN, Wi-Fi and other traffic affect the result. History is kept in recent tool runs.".into(),
    }
}

/// LAN device scan: TCP probes of common service ports on the local /24.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanDevice {
    pub ip: String,
    pub open_ports: Vec<u16>,
    pub likely_role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LanScanResult {
    pub subnet: String,
    pub scanned_hosts: usize,
    pub devices: Vec<LanDevice>,
    pub verdict: String,
    pub caveat: String,
}

pub fn subnet_hosts(ip: Ipv4Addr) -> Vec<Ipv4Addr> {
    let o = ip.octets();
    (1u8..=254)
        .map(|last| Ipv4Addr::new(o[0], o[1], o[2], last))
        .filter(|host| *host != ip)
        .collect()
}

pub fn likely_role(open_ports: &[u16]) -> String {
    if open_ports.contains(&9100) || open_ports.contains(&631) {
        "Printer".into()
    } else if open_ports.contains(&445) {
        "Windows PC or NAS (SMB)".into()
    } else if open_ports.contains(&22) {
        "Linux / SSH device".into()
    } else if open_ports.contains(&80) || open_ports.contains(&443) {
        "Web interface (router, NAS or IoT)".into()
    } else {
        "Unknown device".into()
    }
}

pub fn scan_lan(local_ip: Ipv4Addr) -> LanScanResult {
    let hosts = subnet_hosts(local_ip);
    let ports: [u16; 6] = [80, 443, 445, 631, 9100, 22];
    let mut devices = Vec::new();
    // Probe in chunks of threads so a /24 finishes in seconds, not minutes.
    for chunk in hosts.chunks(32) {
        let handles: Vec<_> = chunk
            .iter()
            .map(|host| {
                let host = *host;
                std::thread::spawn(move || {
                    let mut open = Vec::new();
                    for port in ports {
                        let addr = SocketAddr::new(host.into(), port);
                        if TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok() {
                            open.push(port);
                        }
                    }
                    (host, open)
                })
            })
            .collect();
        for handle in handles {
            if let Ok((host, open)) = handle.join() {
                if !open.is_empty() {
                    devices.push(LanDevice {
                        ip: host.to_string(),
                        likely_role: likely_role(&open),
                        open_ports: open,
                    });
                }
            }
        }
    }
    devices.sort_by(|a, b| a.ip.cmp(&b.ip));
    let o = local_ip.octets();
    LanScanResult {
        subnet: format!("{}.{}.{}.0/24", o[0], o[1], o[2]),
        scanned_hosts: hosts.len(),
        verdict: format!(
            "Found {} device(s) answering on common ports in {}. Start here: check anything you do not recognise.",
            devices.len(),
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        ),
        devices,
        caveat: "Only devices answering TCP on ports 22/80/443/445/631/9100 are listed; phones and sleeping devices often stay silent. Android may block local-network access without permission.".into(),
    }
}

/// Startup impact classification for autostart entries.
pub fn startup_impact(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    const HEAVY: [&str; 12] = [
        "teams",
        "discord",
        "spotify",
        "steam",
        "adobe",
        "onedrive",
        "dropbox",
        "zoom",
        "slack",
        "skype",
        "epic",
        "battle.net",
    ];
    const LIGHT: [&str; 6] = ["security", "defender", "realtek", "intel", "nvidia", "amd"];
    if HEAVY.iter().any(|h| lower.contains(h)) {
        "high"
    } else if LIGHT.iter().any(|l| lower.contains(l)) {
        "low"
    } else {
        "medium"
    }
}

/// Battery health verdict from charge/wear figures when the OS exposes them.
pub fn battery_verdict(
    present: bool,
    percent: Option<u8>,
    charging: Option<bool>,
    wear_pct: Option<f64>,
) -> String {
    if !present {
        return "No battery detected (desktop or battery not reported by the OS).".into();
    }
    if let Some(wear) = wear_pct {
        if wear >= 40.0 {
            return format!("Battery wear is {wear:.0}% — capacity is heavily reduced. Plan a battery replacement and keep backups current.");
        }
        if wear >= 20.0 {
            return format!("Battery wear is {wear:.0}% — noticeable capacity loss. Expect shorter runtime than when new.");
        }
    }
    match (percent, charging) {
        (Some(p), Some(true)) => format!("Battery at {p}% and charging."),
        (Some(p), _) if p <= 15 => {
            format!("Battery low at {p}%. Connect power before updates or repairs.")
        }
        (Some(p), _) => format!("Battery at {p}%."),
        _ => "Battery present, charge level not reported.".into(),
    }
}

/// Backup / free-space verdict.
pub fn backup_verdict(free_gb: f64, total_gb: f64, backup_configured: Option<bool>) -> String {
    let free_pct = if total_gb > 0.0 {
        free_gb / total_gb * 100.0
    } else {
        100.0
    };
    if free_gb < 10.0 || free_pct < 8.0 {
        return format!(
            "Start here: only {free_gb:.1} GB free ({free_pct:.0}%). Free space first — updates, backups and repairs need room."
        );
    }
    match backup_configured {
        Some(true) => format!("{free_gb:.0} GB free ({free_pct:.0}%) and a backup target is configured. Verify the last backup actually completed."),
        Some(false) => format!("{free_gb:.0} GB free ({free_pct:.0}%), but no backup is configured. Set up File History / a backup drive before hardware fails."),
        None => format!("{free_gb:.0} GB free ({free_pct:.0}%). Backup configuration could not be read on this platform — verify backups manually."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mbps_and_verdict_shapes() {
        assert_eq!(mbps(0, Duration::from_secs(1)), None);
        let v = mbps(12_500_000, Duration::from_secs(1)).unwrap();
        assert!((v - 100.0).abs() < 0.1);
        assert!(speed_verdict(Some(200.0), Some(10.0)).contains("Fast"));
        assert!(speed_verdict(Some(3.0), Some(90.0)).contains("Very slow"));
        assert!(speed_verdict(None, None).contains("could not be measured"));
    }

    #[test]
    fn lan_helpers_classify_and_bound_subnet() {
        let hosts = subnet_hosts(Ipv4Addr::new(192, 168, 1, 50));
        assert_eq!(hosts.len(), 253);
        assert!(!hosts.contains(&Ipv4Addr::new(192, 168, 1, 50)));
        assert_eq!(likely_role(&[9100]), "Printer");
        assert_eq!(likely_role(&[445, 80]), "Windows PC or NAS (SMB)");
        assert_eq!(likely_role(&[22]), "Linux / SSH device");
        assert_eq!(likely_role(&[]), "Unknown device");
    }

    #[test]
    fn startup_battery_backup_verdicts() {
        assert_eq!(startup_impact("Microsoft Teams"), "high");
        assert_eq!(startup_impact("SecurityHealth"), "low");
        assert_eq!(startup_impact("SomeHelper"), "medium");
        assert!(battery_verdict(false, None, None, None).contains("No battery"));
        assert!(battery_verdict(true, Some(80), Some(false), Some(45.0)).contains("replacement"));
        assert!(battery_verdict(true, Some(10), Some(false), None).contains("low"));
        assert!(backup_verdict(5.0, 500.0, Some(true)).contains("Free space first"));
        assert!(backup_verdict(200.0, 500.0, Some(false)).contains("no backup"));
        assert!(backup_verdict(200.0, 500.0, None).contains("manually"));
    }
}

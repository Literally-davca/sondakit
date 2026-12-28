use std::net::{ToSocketAddrs, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sondakit_core::DiagnosisStatus;

/// Seconds between NTP epoch (1900-01-01) and Unix epoch (1970-01-01).
const NTP_TO_UNIX_DELTA: i64 = 2_208_988_800;

/// Thresholds from specification:
/// - >30s breaks TOTP 2FA codes
/// - >300s (5 min) breaks Kerberos authentication (KRB_AP_ERR_SKEW) and TLS validity
pub const TOTP_SKEW_THRESHOLD_SECS: f64 = 30.0;
pub const KERBEROS_SKEW_THRESHOLD_SECS: f64 = 300.0;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClockSkewSeverity {
    Ok,
    TotpAtRisk,
    KerberosAndTlsBroken,
    NtpBlockedOrUnreachable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClockSkewResult {
    pub status: DiagnosisStatus,
    pub severity: ClockSkewSeverity,
    pub offset_seconds: Option<f64>,
    pub stratum: Option<u8>,
    pub server_used: String,
    pub detail: String,
}

pub fn classify_clock_offset(offset_secs: f64, server: &str, stratum: Option<u8>) -> ClockSkewResult {
    let abs = offset_secs.abs();
    if abs >= KERBEROS_SKEW_THRESHOLD_SECS {
        ClockSkewResult {
            status: DiagnosisStatus::Confirmed,
            severity: ClockSkewSeverity::KerberosAndTlsBroken,
            offset_seconds: Some(offset_secs),
            stratum,
            server_used: server.to_string(),
            detail: format!(
                "System clock is off by {offset_secs:+.1}s (>= 300s breaks Kerberos KRB_AP_ERR_SKEW, TLS, and TOTP)."
            ),
        }
    } else if abs >= TOTP_SKEW_THRESHOLD_SECS {
        ClockSkewResult {
            status: DiagnosisStatus::Confirmed,
            severity: ClockSkewSeverity::TotpAtRisk,
            offset_seconds: Some(offset_secs),
            stratum,
            server_used: server.to_string(),
            detail: format!(
                "System clock is off by {offset_secs:+.1}s (>= 30s breaks TOTP 2FA codes)."
            ),
        }
    } else {
        ClockSkewResult {
            status: DiagnosisStatus::Rejected,
            severity: ClockSkewSeverity::Ok,
            offset_seconds: Some(offset_secs),
            stratum,
            server_used: server.to_string(),
            detail: format!("System clock is within tolerance ({offset_secs:+.2}s against {server})."),
        }
    }
}

/// Parses an RFC 4330 48-byte SNTP response packet and returns `(unix_seconds, stratum)`.
pub fn parse_sntp_packet(packet: &[u8]) -> Option<(f64, u8)> {
    if packet.len() < 48 {
        return None;
    }
    let stratum = packet[1];
    let tx_secs = u32::from_be_bytes([packet[40], packet[41], packet[42], packet[43]]) as i64;
    let tx_frac = u32::from_be_bytes([packet[44], packet[45], packet[46], packet[47]]) as f64;
    if tx_secs < NTP_TO_UNIX_DELTA {
        return None;
    }
    let unix_secs = (tx_secs - NTP_TO_UNIX_DELTA) as f64 + (tx_frac / 4_294_967_296.0);
    Some((unix_secs, stratum))
}

/// Executes a pure-Rust SNTP (UDP port 123) clock skew probe against `time.cloudflare.com`.
pub fn run_live_sntp_probe(server: &str, timeout: Duration) -> ClockSkewResult {
    let addr = match (server, 123).to_socket_addrs().ok().and_then(|mut it| it.next()) {
        Some(a) => a,
        None => {
            return ClockSkewResult {
                status: DiagnosisStatus::Indeterminate,
                severity: ClockSkewSeverity::NtpBlockedOrUnreachable,
                offset_seconds: None,
                stratum: None,
                server_used: server.to_string(),
                detail: format!("Could not resolve NTP server {server}."),
            };
        }
    };

    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return ClockSkewResult {
            status: DiagnosisStatus::Indeterminate,
            severity: ClockSkewSeverity::NtpBlockedOrUnreachable,
            offset_seconds: None,
            stratum: None,
            server_used: server.to_string(),
            detail: "Failed to bind local UDP socket for SNTP.".into(),
        };
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    let mut req = [0u8; 48];
    req[0] = 0x23; // LI=0, VN=4, Mode=3 (client)

    let t0 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);

    if sock.send_to(&req, addr).is_err() {
        return ClockSkewResult {
            status: DiagnosisStatus::Indeterminate,
            severity: ClockSkewSeverity::NtpBlockedOrUnreachable,
            offset_seconds: None,
            stratum: None,
            server_used: server.to_string(),
            detail: "UDP port 123 send failed (firewall may block outbound NTP).".into(),
        };
    }

    let mut resp = [0u8; 48];
    let Ok((n, _)) = sock.recv_from(&mut resp) else {
        return ClockSkewResult {
            status: DiagnosisStatus::Indeterminate,
            severity: ClockSkewSeverity::NtpBlockedOrUnreachable,
            offset_seconds: None,
            stratum: None,
            server_used: server.to_string(),
            detail: "No response on UDP port 123 (NTP may be blocked by network firewall).".into(),
        };
    };

    let t1 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0);

    if n < 48 {
        return ClockSkewResult {
            status: DiagnosisStatus::Indeterminate,
            severity: ClockSkewSeverity::NtpBlockedOrUnreachable,
            offset_seconds: None,
            stratum: None,
            server_used: server.to_string(),
            detail: "Truncated SNTP packet received.".into(),
        };
    }

    let Some((server_unix, stratum)) = parse_sntp_packet(&resp) else {
        return ClockSkewResult {
            status: DiagnosisStatus::Indeterminate,
            severity: ClockSkewSeverity::NtpBlockedOrUnreachable,
            offset_seconds: None,
            stratum: None,
            server_used: server.to_string(),
            detail: "Invalid SNTP timestamp received.".into(),
        };
    };

    let local_mid = (t0 + t1) / 2.0;
    let offset = local_mid - server_unix;
    classify_clock_offset(offset, server, Some(stratum))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_totp_and_kerberos_skew_thresholds_accurately() {
        let ok = classify_clock_offset(1.8, "time.cloudflare.com", Some(3));
        assert_eq!(ok.status, DiagnosisStatus::Rejected);
        assert_eq!(ok.severity, ClockSkewSeverity::Ok);

        let totp = classify_clock_offset(42.0, "time.cloudflare.com", Some(3));
        assert_eq!(totp.status, DiagnosisStatus::Confirmed);
        assert_eq!(totp.severity, ClockSkewSeverity::TotpAtRisk);

        let kerb = classify_clock_offset(-410.0, "time.cloudflare.com", Some(3));
        assert_eq!(kerb.status, DiagnosisStatus::Confirmed);
        assert_eq!(kerb.severity, ClockSkewSeverity::KerberosAndTlsBroken);
    }

    #[test]
    fn parses_valid_48_byte_sntp_packet_and_rejects_short_packets() {
        assert!(parse_sntp_packet(&[0u8; 12]).is_none());
        let mut pkt = [0u8; 48];
        pkt[1] = 2; // stratum 2
        let ntp_secs: u32 = (NTP_TO_UNIX_DELTA + 1_700_000_000) as u32;
        pkt[40..44].copy_from_slice(&ntp_secs.to_be_bytes());
        let (unix, stratum) = parse_sntp_packet(&pkt).unwrap();
        assert_eq!(stratum, 2);
        assert!((unix - 1_700_000_000.0).abs() < 0.01);
    }
}

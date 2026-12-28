use std::io::Write;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sondakit_core::DiagnosisStatus;

/// RFC 3805 Printer MIB supply level interpretation — handles special negative values `-3`, `-2`, `-1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupplyLevelState {
    Percent(u8),
    Empty,
    SomeRemaining, // RFC 3805 -3: OK, non-empty, printer does not report exact %
    Unknown,       // RFC 3805 -2: Unknown / unsupported
    Unlimited,     // RFC 3805 -1: Other / no limit
}

pub fn interpret_rfc3805_supply_level(level: i64, max_capacity: i64) -> (SupplyLevelState, String) {
    match level {
        -3 => (
            SupplyLevelState::SomeRemaining,
            "OK (some remaining — printer does not report exact percentage; RFC 3805 -3)".into(),
        ),
        -2 => (
            SupplyLevelState::Unknown,
            "Unknown (printer does not report supply level; RFC 3805 -2)".into(),
        ),
        -1 => (
            SupplyLevelState::Unlimited,
            "Not limited / other (RFC 3805 -1)".into(),
        ),
        0 => (SupplyLevelState::Empty, "Empty (0%)".into()),
        v if v > 0 && max_capacity > 0 => {
            let pct = ((v.saturating_mul(100)) / max_capacity).clamp(0, 100) as u8;
            (SupplyLevelState::Percent(pct), format!("{pct}% ({v}/{max_capacity})"))
        }
        v if v > 0 => (
            SupplyLevelState::SomeRemaining,
            format!("OK (raw level {v}, max capacity not reported)"),
        ),
        other => (
            SupplyLevelState::Unknown,
            format!("Unexpected RFC 3805 supply value ({other})"),
        ),
    }
}

/// Encodes an OID (e.g. `&[1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 9, 1, 1]`) into BER OID bytes.
pub fn encode_ber_oid(oid: &[u32]) -> Vec<u8> {
    if oid.len() < 2 {
        return vec![];
    }
    let mut body = vec![(oid[0] * 40 + oid[1]) as u8];
    for &arc in &oid[2..] {
        if arc < 128 {
            body.push(arc as u8);
        } else {
            let mut tmp = Vec::new();
            let mut v = arc;
            tmp.push((v & 0x7f) as u8);
            v >>= 7;
            while v > 0 {
                tmp.push(((v & 0x7f) as u8) | 0x80);
                v >>= 7;
            }
            tmp.reverse();
            body.extend_from_slice(&tmp);
        }
    }
    let mut out = vec![0x06];
    push_ber_len(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

fn push_ber_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
}

fn wrap_ber(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(tag);
    push_ber_len(&mut out, payload.len());
    out.extend_from_slice(payload);
    out
}

/// Builds an SNMPv2c `GetRequest` UDP packet for a single OID with community `"public"`.
pub fn build_snmp_get_request(request_id: i32, community: &str, oid: &[u32]) -> Vec<u8> {
    let version = wrap_ber(0x02, &[0x01]); // SNMPv2c (1)
    let comm = wrap_ber(0x04, community.as_bytes());
    let req_id = wrap_ber(0x02, &request_id.to_be_bytes());
    let err_status = wrap_ber(0x02, &[0x00]);
    let err_index = wrap_ber(0x02, &[0x00]);

    let mut varbind_body = encode_ber_oid(oid);
    varbind_body.extend_from_slice(&[0x05, 0x00]); // NULL
    let varbind = wrap_ber(0x30, &varbind_body);
    let varbind_list = wrap_ber(0x30, &varbind);

    let mut pdu_body = Vec::new();
    pdu_body.extend_from_slice(&req_id);
    pdu_body.extend_from_slice(&err_status);
    pdu_body.extend_from_slice(&err_index);
    pdu_body.extend_from_slice(&varbind_list);
    let get_pdu = wrap_ber(0xa0, &pdu_body);

    let mut msg_body = Vec::new();
    msg_body.extend_from_slice(&version);
    msg_body.extend_from_slice(&comm);
    msg_body.extend_from_slice(&get_pdu);
    wrap_ber(0x30, &msg_body)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmpValue {
    Integer(i64),
    OctetString(String),
    NoSuchObject,
}

fn read_ber_tlv(data: &[u8], pos: usize) -> Option<(u8, &[u8], usize)> {
    if pos >= data.len() {
        return None;
    }
    let tag = data[pos];
    let mut i = pos + 1;
    if i >= data.len() {
        return None;
    }
    let first_len = data[i];
    i += 1;
    let len = if (first_len & 0x80) == 0 {
        first_len as usize
    } else {
        let num_octets = (first_len & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || i + num_octets > data.len() {
            return None;
        }
        let mut v = 0usize;
        for b in &data[i..i + num_octets] {
            v = (v << 8) | (*b as usize);
        }
        i += num_octets;
        v
    };
    if i + len > data.len() {
        return None;
    }
    Some((tag, &data[i..i + len], i + len))
}

fn decode_ber_signed_int(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    let mut acc: i64 = if (bytes[0] & 0x80) != 0 { -1 } else { 0 };
    for &b in bytes {
        acc = (acc << 8) | (b as i64);
    }
    Some(acc)
}

/// Parses the first VarBind value from an SNMPv1/v2c `GetResponse` packet safely.
pub fn parse_snmp_first_value(packet: &[u8]) -> Option<SnmpValue> {
    let (msg_tag, msg_body, _) = read_ber_tlv(packet, 0)?;
    if msg_tag != 0x30 {
        return None;
    }
    let (_, _, p1) = read_ber_tlv(msg_body, 0)?; // version
    let (_, _, p2) = read_ber_tlv(msg_body, p1)?; // community
    let (pdu_tag, pdu_body, _) = read_ber_tlv(msg_body, p2)?;
    if pdu_tag != 0xa2 {
        return None; // GetResponse PDU
    }
    let (_, _, q1) = read_ber_tlv(pdu_body, 0)?; // request-id
    let (_, err_bytes, q2) = read_ber_tlv(pdu_body, q1)?; // error-status
    if decode_ber_signed_int(err_bytes).unwrap_or(0) != 0 {
        return Some(SnmpValue::NoSuchObject);
    }
    let (_, _, q3) = read_ber_tlv(pdu_body, q2)?; // error-index
    let (vbl_tag, vbl_body, _) = read_ber_tlv(pdu_body, q3)?;
    if vbl_tag != 0x30 {
        return None;
    }
    let (vb_tag, vb_body, _) = read_ber_tlv(vbl_body, 0)?;
    if vb_tag != 0x30 {
        return None;
    }
    let (_, _, val_pos) = read_ber_tlv(vb_body, 0)?; // OID
    let (val_tag, val_bytes, _) = read_ber_tlv(vb_body, val_pos)?;
    match val_tag {
        0x02 | 0x41 | 0x42 | 0x43 => decode_ber_signed_int(val_bytes).map(SnmpValue::Integer),
        0x04 => Some(SnmpValue::OctetString(
            String::from_utf8_lossy(val_bytes).trim().to_string(),
        )),
        0x80..=0x82 => Some(SnmpValue::NoSuchObject),
        _ => None,
    }
}

pub fn query_snmp_oid(ip: IpAddr, oid: &[u32], timeout: Duration) -> Option<SnmpValue> {
    let bind_addr = match ip {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let pkt = build_snmp_get_request(1001, "public", oid);
    sock.send_to(&pkt, SocketAddr::new(ip, 161)).ok()?;
    let mut buf = [0u8; 1500];
    let (n, _) = sock.recv_from(&mut buf).ok()?;
    parse_snmp_first_value(&buf[..n])
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrinterIpProbeResult {
    pub target_ip: String,
    pub port_9100_raw_open: bool,
    pub port_631_ipp_open: bool,
    pub port_80_http_open: bool,
    pub port_443_https_open: bool,
    pub web_admin_url: Option<String>,
    pub snmp_reachable: bool,
    pub supply_description: Option<String>,
    pub supply_level_text: Option<String>,
    pub supply_state: Option<SupplyLevelState>,
    pub console_display: Option<String>,
    pub alert_description: Option<String>,
    pub summary: String,
}

/// Runs direct OS-independent printer probes on a target IP (TCP 9100/631/80/443 + SNMP Printer MIB).
pub fn probe_printer_ip(ip: IpAddr, timeout: Duration) -> PrinterIpProbeResult {
    let tcp_check = |port: u16| TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout).is_ok();
    let p9100 = tcp_check(9100);
    let p631 = tcp_check(631);
    let p80 = tcp_check(80);
    let p443 = tcp_check(443);

    let web_admin_url = if p443 {
        Some(format!("https://{ip}"))
    } else if p80 {
        Some(format!("http://{ip}"))
    } else {
        None
    };

    let oid_desc = [1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 6, 1, 1];
    let oid_max = [1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 8, 1, 1];
    let oid_lvl = [1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 9, 1, 1];
    let oid_console = [1, 3, 6, 1, 2, 1, 43, 16, 5, 1, 2, 1, 1];
    let oid_alert = [1, 3, 6, 1, 2, 1, 43, 18, 1, 1, 8, 1, 1];

    let snmp_desc = query_snmp_oid(ip, &oid_desc, timeout);
    let snmp_reachable = snmp_desc.is_some();

    let (supply_description, supply_level_text, supply_state, console_display, alert_description) =
        if snmp_reachable {
            let desc = match snmp_desc {
                Some(SnmpValue::OctetString(s)) if !s.is_empty() => Some(s),
                _ => None,
            };
            let max_v = match query_snmp_oid(ip, &oid_max, timeout) {
                Some(SnmpValue::Integer(n)) => n,
                _ => -2,
            };
            let (st, txt) = match query_snmp_oid(ip, &oid_lvl, timeout) {
                Some(SnmpValue::Integer(lvl)) => {
                    let (s, t) = interpret_rfc3805_supply_level(lvl, max_v);
                    (Some(s), Some(t))
                }
                _ => (None, None),
            };
            let console = match query_snmp_oid(ip, &oid_console, timeout) {
                Some(SnmpValue::OctetString(s)) if !s.is_empty() => Some(s),
                _ => None,
            };
            let alert = match query_snmp_oid(ip, &oid_alert, timeout) {
                Some(SnmpValue::OctetString(s)) if !s.is_empty() => Some(s),
                _ => None,
            };
            (desc, txt, st, console, alert)
        } else {
            (None, None, None, None, None)
        };

    let summary = if !p9100 && !p631 && !p80 && !p443 && !snmp_reachable {
        format!("No printer ports (9100/631/80/443/SNMP) responded at {ip}.")
    } else if (p9100 || p631) && !snmp_reachable {
        format!(
            "Printer at {ip} accepts print jobs (RAW 9100={p9100}, IPP 631={p631}), but SNMP UDP/161 did not reply (if Windows shows 'Offline', disable 'SNMP Status Enabled' on the Standard TCP/IP port)."
        )
    } else {
        format!(
            "Printer reachable at {ip} (RAW 9100={p9100}, IPP 631={p631}, SNMP={snmp_reachable})."
        )
    };

    PrinterIpProbeResult {
        target_ip: ip.to_string(),
        port_9100_raw_open: p9100,
        port_631_ipp_open: p631,
        port_80_http_open: p80,
        port_443_https_open: p443,
        web_admin_url,
        snmp_reachable,
        supply_description,
        supply_level_text,
        supply_state,
        console_display,
        alert_description,
        summary,
    }
}

/// Sends a minimal safe plain-text RAW test page to TCP port 9100 (explicit user action only).
pub fn send_raw_test_page(ip: IpAddr, timeout: Duration) -> Result<String, String> {
    let mut stream =
        TcpStream::connect_timeout(&SocketAddr::new(ip, 9100), timeout).map_err(|e| e.to_string())?;
    let _ = stream.set_write_timeout(Some(timeout));
    let payload = b"Sondakit Printer Connectivity Test Page\r\nTCP Port 9100 RAW OK\r\n\x0c";
    stream.write_all(payload).map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;
    Ok(format!("Sent minimal RAW test page to {ip}:9100."))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsPrinterQueueInfo {
    pub name: String,
    pub port_name: String,
    pub driver_name: String,
    pub is_wsd_port: bool,
    pub is_tcp_ip_port: bool,
    pub tcp_host_address: Option<String>,
    pub snmp_status_enabled: bool,
    pub snmp_port_reachable: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsPrinterAuditInput {
    pub queues: Vec<WindowsPrinterQueueInfo>,
    pub spooler_running: bool,
    pub spooler_crash_events_7031_7034: usize,
    pub winprint_dll_present: bool,
    pub usb_selective_suspend_enabled: bool,
    pub has_usb_printer: bool,
    pub printnightmare_rpc_errors_detected: Vec<String>, // e.g. "0x0000011b", "0x00000709", "0x00000bcb"
    pub rpc_authn_level_privacy_enabled: Option<u32>,
    pub restrict_driver_install_to_admins: Option<u32>,
}

/// Evaluates Windows printer queue reliability (WSD, SNMP Status Enabled mismatch, Spooler crashes).
pub fn evaluate_windows_printer_path(input: &WindowsPrinterAuditInput) -> (DiagnosisStatus, String) {
    if !input.spooler_running {
        return (
            DiagnosisStatus::Confirmed,
            "Windows Print Spooler service is not running (no printing can succeed until it restarts)."
                .into(),
        );
    }
    if !input.winprint_dll_present {
        return (
            DiagnosisStatus::Confirmed,
            "System print processor winprint.dll is missing from System32\\spool\\prtprocs.".into(),
        );
    }
    if input.spooler_crash_events_7031_7034 > 0 {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "Print Spooler crashed {} time(s) recently (Event ID 7031/7034) — likely caused by a faulty V3 driver or stuck spool file.",
                input.spooler_crash_events_7031_7034
            ),
        );
    }

    if let Some(bad_snmp) = input
        .queues
        .iter()
        .find(|q| q.is_tcp_ip_port && q.snmp_status_enabled && q.snmp_port_reachable == Some(false))
    {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "Printer '{}' uses Standard TCP/IP port '{}' with SNMP Status Enabled, but the printer did not answer SNMP UDP/161 (causes false 'Offline' status).",
                bad_snmp.name, bad_snmp.port_name
            ),
        );
    }

    if let Some(wsd) = input.queues.iter().find(|q| q.is_wsd_port) {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "Printer '{}' uses a WSD port ('{}'), which frequently loses sync after DHCP lease renewal and shows 'Offline'. Switch to Standard TCP/IP or IPP Everywhere.",
                wsd.name, wsd.port_name
            ),
        );
    }

    if input.queues.is_empty() {
        return (
            DiagnosisStatus::Rejected,
            "Print Spooler healthy; no physical/network printers installed.".into(),
        );
    }

    (
        DiagnosisStatus::Rejected,
        format!(
            "Print Spooler healthy and {} printer queue(s) show no WSD/SNMP-offline faults.",
            input.queues.len()
        ),
    )
}

/// Evaluates PrintNightmare RPC errors (0x0000011b / 0x00000709 / 0x00000bcb).
/// Strictly prioritizes safe IPP Everywhere migration before any security-weakening policy change.
pub fn evaluate_printnightmare(input: &WindowsPrinterAuditInput) -> (DiagnosisStatus, String) {
    if !input.printnightmare_rpc_errors_detected.is_empty() {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "PrintNightmare / Point-and-Print RPC error(s) detected ({}). Prefer migrating to driverless IPP Everywhere over weakening Windows RPC security policies.",
                input.printnightmare_rpc_errors_detected.join(", ")
            ),
        );
    }
    (
        DiagnosisStatus::Rejected,
        "No PrintNightmare RPC errors (0x0000011b / 0x00000709 / 0x00000bcb) detected.".into(),
    )
}

/// Evaluates USB Selective Suspend risk ONLY when an actual USB printer queue exists.
pub fn evaluate_usb_printer_suspend(input: &WindowsPrinterAuditInput) -> (DiagnosisStatus, String) {
    if input.has_usb_printer && input.usb_selective_suspend_enabled {
        return (
            DiagnosisStatus::Confirmed,
            "USB printer detected while Windows USB Selective Suspend is enabled (can cause print jobs to hang after idle).".into(),
        );
    }
    (
        DiagnosisStatus::Rejected,
        if input.has_usb_printer {
            "USB printer present and USB Selective Suspend is disabled.".into()
        } else {
            "No USB printer queues detected.".into()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interprets_rfc3805_special_supply_values_without_showing_negative_percents() {
        assert_eq!(
            interpret_rfc3805_supply_level(-3, 100).0,
            SupplyLevelState::SomeRemaining
        );
        assert_eq!(
            interpret_rfc3805_supply_level(-2, 100).0,
            SupplyLevelState::Unknown
        );
        assert_eq!(
            interpret_rfc3805_supply_level(-1, 100).0,
            SupplyLevelState::Unlimited
        );
        assert_eq!(
            interpret_rfc3805_supply_level(0, 100).0,
            SupplyLevelState::Empty
        );
        assert_eq!(
            interpret_rfc3805_supply_level(72, 100).0,
            SupplyLevelState::Percent(72)
        );
    }

    #[test]
    fn encodes_and_decodes_snmp_v2c_negative_and_string_responses() {
        let oid = [1, 3, 6, 1, 2, 1, 43, 11, 1, 1, 9, 1, 1];
        let req = build_snmp_get_request(42, "public", &oid);
        assert_eq!(req[0], 0x30);

        // Synthetic SNMPv2c GetResponse with Integer(-3) = 0xfd
        let mut vb = encode_ber_oid(&oid);
        vb.extend_from_slice(&[0x02, 0x01, 0xfd]); // INTEGER -3
        let vbl = wrap_ber(0x30, &wrap_ber(0x30, &vb));
        let mut pdu = Vec::new();
        pdu.extend_from_slice(&wrap_ber(0x02, &[42]));
        pdu.extend_from_slice(&wrap_ber(0x02, &[0]));
        pdu.extend_from_slice(&wrap_ber(0x02, &[0]));
        pdu.extend_from_slice(&vbl);
        let mut msg = Vec::new();
        msg.extend_from_slice(&wrap_ber(0x02, &[1]));
        msg.extend_from_slice(&wrap_ber(0x04, b"public"));
        msg.extend_from_slice(&wrap_ber(0xa2, &pdu));
        let resp = wrap_ber(0x30, &msg);

        assert_eq!(parse_snmp_first_value(&resp), Some(SnmpValue::Integer(-3)));
        // Truncated/corrupted response must return None, never panic
        assert_eq!(parse_snmp_first_value(&resp[..5]), None);
    }

    #[test]
    fn detects_wsd_and_snmp_offline_scenarios_and_printnightmare_safely() {
        let wsd_case = WindowsPrinterAuditInput {
            queues: vec![WindowsPrinterQueueInfo {
                name: "HP LaserJet Office".into(),
                port_name: "WSD-12345-6789".into(),
                driver_name: "HP Universal".into(),
                is_wsd_port: true,
                is_tcp_ip_port: false,
                tcp_host_address: None,
                snmp_status_enabled: false,
                snmp_port_reachable: None,
            }],
            spooler_running: true,
            spooler_crash_events_7031_7034: 0,
            winprint_dll_present: true,
            usb_selective_suspend_enabled: false,
            has_usb_printer: false,
            printnightmare_rpc_errors_detected: vec!["0x0000011b".into()],
            rpc_authn_level_privacy_enabled: Some(1),
            restrict_driver_install_to_admins: Some(1),
        };
        assert_eq!(
            evaluate_windows_printer_path(&wsd_case).0,
            DiagnosisStatus::Confirmed
        );
        let (pn_status, pn_msg) = evaluate_printnightmare(&wsd_case);
        assert_eq!(pn_status, DiagnosisStatus::Confirmed);
        assert!(pn_msg.contains("IPP Everywhere"));

        let snmp_offline = WindowsPrinterAuditInput {
            queues: vec![WindowsPrinterQueueInfo {
                name: "Brother HL-L2350DW".into(),
                port_name: "IP_192.168.1.50".into(),
                driver_name: "Brother".into(),
                is_wsd_port: false,
                is_tcp_ip_port: true,
                tcp_host_address: Some("192.168.1.50".into()),
                snmp_status_enabled: true,
                snmp_port_reachable: Some(false),
            }],
            printnightmare_rpc_errors_detected: vec![],
            ..wsd_case
        };
        assert_eq!(
            evaluate_windows_printer_path(&snmp_offline).0,
            DiagnosisStatus::Confirmed
        );
    }
}

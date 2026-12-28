use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sondakit_core::DiagnosisStatus;

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_HTTPS: u16 = 65; // RFC 9460

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsComparisonResult {
    pub status: DiagnosisStatus,
    pub domain_tested: String,
    pub system_dns_server: String,
    pub system_answers: Vec<String>,
    pub public_answers: Vec<String>,
    pub firefox_doh_canary_blocked: bool,
    pub https_record_present: bool,
    pub split_dns_mismatch: bool,
    pub detail: String,
}

/// Builds a minimal RFC 1035 DNS UDP query packet for `domain` and `qtype` (e.g. A=1, HTTPS=65).
pub fn build_dns_query(tx_id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&tx_id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // standard recursive query (RD=1)
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in domain.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            continue;
        }
        buf.push(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }
    buf.push(0); // root label
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    buf
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDnsResponse {
    pub rcode: u8,
    pub a_records: Vec<String>,
    pub has_https_record: bool,
}

/// Parses a DNS UDP response packet extracting RCODE, IPv4 A records, and presence of HTTPS (type 65) records.
pub fn parse_dns_response(pkt: &[u8]) -> Option<ParsedDnsResponse> {
    if pkt.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let rcode = (flags & 0x000f) as u8;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            return None;
        }
        pos += 4; // QTYPE + QCLASS
    }

    let mut a_records = Vec::new();
    let mut has_https_record = false;

    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlength = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > pkt.len() {
            break;
        }
        if rtype == DNS_TYPE_A && rdlength == 4 {
            let ip = Ipv4Addr::new(pkt[pos], pkt[pos + 1], pkt[pos + 2], pkt[pos + 3]);
            a_records.push(ip.to_string());
        } else if rtype == DNS_TYPE_HTTPS {
            has_https_record = true;
        }
        pos += rdlength;
    }

    Some(ParsedDnsResponse {
        rcode,
        a_records,
        has_https_record,
    })
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0;
    while pos < pkt.len() && steps < 128 {
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return if pos + 2 <= pkt.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        pos += 1 + (len as usize);
        steps += 1;
    }
    None
}

pub fn query_dns_udp(
    server: SocketAddr,
    domain: &str,
    qtype: u16,
    timeout: Duration,
) -> Option<ParsedDnsResponse> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    let query = build_dns_query(0x5a4b, domain, qtype);
    sock.send_to(&query, server).ok()?;
    let mut resp = [0u8; 1024];
    let (n, _) = sock.recv_from(&mut resp).ok()?;
    parse_dns_response(&resp[..n])
}

/// Evaluates system DNS vs public DNS (`1.1.1.1`) answers with false-positive filtering
/// (CDN geo-IP differences where both resolve to public IPs are NOT flagged as split-DNS breakage).
pub fn evaluate_dns_comparison(
    domain: &str,
    system_server: &str,
    system_resp: Option<&ParsedDnsResponse>,
    public_resp: Option<&ParsedDnsResponse>,
    canary_nxdomain: bool,
) -> DnsComparisonResult {
    let sys_ips = system_resp.map(|r| r.a_records.clone()).unwrap_or_default();
    let pub_ips = public_resp.map(|r| r.a_records.clone()).unwrap_or_default();
    let https_present = public_resp.map(|r| r.has_https_record).unwrap_or(false)
        || system_resp.map(|r| r.has_https_record).unwrap_or(false);

    // System DNS fails completely (timeout / SERVFAIL / NXDOMAIN) while public DNS 1.1.1.1 succeeds!
    if sys_ips.is_empty() && !pub_ips.is_empty() {
        return DnsComparisonResult {
            status: DiagnosisStatus::Confirmed,
            domain_tested: domain.into(),
            system_dns_server: system_server.into(),
            system_answers: sys_ips,
            public_answers: pub_ips,
            firefox_doh_canary_blocked: canary_nxdomain,
            https_record_present: https_present,
            split_dns_mismatch: true,
            detail: format!(
                "System DNS ({system_server}) failed to resolve {domain} while public DNS (1.1.1.1) succeeded."
            ),
        };
    }

    // System DNS returns RFC1918 private IP while public DNS returns public IP -> Split-Horizon DNS active!
    let sys_has_private = sys_ips.iter().any(|ip| is_private_v4(ip));
    let pub_has_public = pub_ips.iter().any(|ip| !is_private_v4(ip));
    if sys_has_private && pub_has_public {
        return DnsComparisonResult {
            status: DiagnosisStatus::Confirmed,
            domain_tested: domain.into(),
            system_dns_server: system_server.into(),
            system_answers: sys_ips,
            public_answers: pub_ips,
            firefox_doh_canary_blocked: canary_nxdomain,
            https_record_present: https_present,
            split_dns_mismatch: true,
            detail: format!(
                "Split-horizon DNS mismatch on {domain}: system DNS returns private IP while external DNS returns public IP (DoH/HTTPS-record bypass risk)."
            ),
        };
    }

    if sys_ips.is_empty() && pub_ips.is_empty() {
        return DnsComparisonResult {
            status: DiagnosisStatus::Indeterminate,
            domain_tested: domain.into(),
            system_dns_server: system_server.into(),
            system_answers: sys_ips,
            public_answers: pub_ips,
            firefox_doh_canary_blocked: canary_nxdomain,
            https_record_present: https_present,
            split_dns_mismatch: false,
            detail: "Neither system DNS nor 1.1.1.1 returned answers (UDP 53 may be blocked).".into(),
        };
    }

    DnsComparisonResult {
        status: DiagnosisStatus::Rejected,
        domain_tested: domain.into(),
        system_dns_server: system_server.into(),
        system_answers: sys_ips,
        public_answers: pub_ips,
        firefox_doh_canary_blocked: canary_nxdomain,
        https_record_present: https_present,
        split_dns_mismatch: false,
        detail: format!(
            "System DNS ({system_server}) and public DNS (1.1.1.1) both resolved {domain} consistently."
        ),
    }
}

fn is_private_v4(ip: &str) -> bool {
    let Ok(v4) = ip.parse::<Ipv4Addr>() else {
        return false;
    };
    v4.is_private() || v4.is_loopback() || v4.is_link_local()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_dns_wire_packet() {
        let q = build_dns_query(0x1234, "example.com", DNS_TYPE_A);
        assert!(q.len() > 16);
        assert_eq!(&q[0..2], &[0x12, 0x34]);

        // Minimal valid DNS response: 1 question ("a"), 1 A answer -> 1.2.3.4
        let resp: Vec<u8> = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
            0x01, b'a', 0x00, 0x00, 0x01, 0x00, 0x01, // Q: a IN A
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
            1, 2, 3, 4,
        ];
        let parsed = parse_dns_response(&resp).unwrap();
        assert_eq!(parsed.rcode, 0);
        assert_eq!(parsed.a_records, vec!["1.2.3.4"]);
    }

    #[test]
    fn distinguishes_cdn_difference_from_true_split_dns_breakage() {
        let sys_cdn = ParsedDnsResponse {
            rcode: 0,
            a_records: vec!["104.16.132.229".into()],
            has_https_record: true,
        };
        let pub_cdn = ParsedDnsResponse {
            rcode: 0,
            a_records: vec!["104.16.133.229".into()],
            has_https_record: true,
        };
        assert_eq!(
            evaluate_dns_comparison("cloudflare.com", "192.168.1.1", Some(&sys_cdn), Some(&pub_cdn), false).status,
            DiagnosisStatus::Rejected
        );

        let sys_broken = ParsedDnsResponse {
            rcode: 2,
            a_records: vec![],
            has_https_record: false,
        };
        assert_eq!(
            evaluate_dns_comparison("cloudflare.com", "192.168.1.1", Some(&sys_broken), Some(&pub_cdn), false).status,
            DiagnosisStatus::Confirmed
        );

        let sys_split = ParsedDnsResponse {
            rcode: 0,
            a_records: vec!["10.20.30.40".into()],
            has_https_record: false,
        };
        assert_eq!(
            evaluate_dns_comparison("app.corp.example", "10.0.0.2", Some(&sys_split), Some(&pub_cdn), true).status,
            DiagnosisStatus::Confirmed
        );
    }
}

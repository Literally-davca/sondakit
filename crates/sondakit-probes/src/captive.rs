use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sondakit_core::DiagnosisStatus;

pub const NCSI_HOST: &str = "www.msftconnecttest.com";
pub const NCSI_PATH: &str = "/connecttest.txt";
pub const NCSI_EXPECTED_BODY: &str = "Microsoft Connect Test";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptivePortalVerdict {
    Clear,
    CaptivePortalDetected,
    FalseNoInternetNcsiBlocked,
    OfflineOrUnreachable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptivePortalResult {
    pub verdict: CaptivePortalVerdict,
    pub status: DiagnosisStatus,
    pub http_status: Option<u16>,
    pub body_matches_ncsi: bool,
    pub portal_url: Option<String>,
    pub raw_internet_tcp_ok: bool,
    pub detail: String,
}

/// Evaluates raw HTTP response from the Windows NCSI endpoint (`www.msftconnecttest.com/connecttest.txt`)
/// combined with an independent raw TCP 443 check to `1.1.1.1` to distinguish true captive portals
/// from false "No Internet" states caused by NCSI blocking.
pub fn classify_captive_response(
    http_status: Option<u16>,
    location_header: Option<&str>,
    body: Option<&str>,
    raw_internet_tcp_ok: bool,
) -> CaptivePortalResult {
    match http_status {
        Some(200) => {
            let matches = body
                .map(|b| b.trim() == NCSI_EXPECTED_BODY)
                .unwrap_or(false);
            if matches {
                CaptivePortalResult {
                    verdict: CaptivePortalVerdict::Clear,
                    status: DiagnosisStatus::Rejected,
                    http_status: Some(200),
                    body_matches_ncsi: true,
                    portal_url: None,
                    raw_internet_tcp_ok,
                    detail: "Windows NCSI probe returned expected 22-byte Microsoft Connect Test."
                        .into(),
                }
            } else {
                CaptivePortalResult {
                    verdict: CaptivePortalVerdict::CaptivePortalDetected,
                    status: DiagnosisStatus::Confirmed,
                    http_status: Some(200),
                    body_matches_ncsi: false,
                    portal_url: location_header
                        .map(String::from)
                        .or_else(|| Some("http://www.msftconnecttest.com/redirect".into())),
                    raw_internet_tcp_ok,
                    detail: "HTTP 200 returned unexpected HTML/splash body instead of NCSI token."
                        .into(),
                }
            }
        }
        Some(code) if (300..400).contains(&code) => CaptivePortalResult {
            verdict: CaptivePortalVerdict::CaptivePortalDetected,
            status: DiagnosisStatus::Confirmed,
            http_status: Some(code),
            body_matches_ncsi: false,
            portal_url: location_header
                .map(String::from)
                .or_else(|| Some("http://www.msftconnecttest.com/redirect".into())),
            raw_internet_tcp_ok,
            detail: format!(
                "Network redirected NCSI probe (HTTP {code}) to a captive portal sign-in page."
            ),
        },
        _ => {
            if raw_internet_tcp_ok {
                CaptivePortalResult {
                    verdict: CaptivePortalVerdict::FalseNoInternetNcsiBlocked,
                    status: DiagnosisStatus::Confirmed,
                    http_status,
                    body_matches_ncsi: false,
                    portal_url: None,
                    raw_internet_tcp_ok: true,
                    detail: "Direct internet TCP 443 succeeded, but NCSI endpoint was blocked (causes false Windows 'No Internet' status).".into(),
                }
            } else {
                CaptivePortalResult {
                    verdict: CaptivePortalVerdict::OfflineOrUnreachable,
                    status: DiagnosisStatus::Indeterminate,
                    http_status,
                    body_matches_ncsi: false,
                    portal_url: None,
                    raw_internet_tcp_ok: false,
                    detail: "Both NCSI HTTP probe and direct TCP 443 timed out or failed.".into(),
                }
            }
        }
    }
}

/// Runs a live, zero-dependency HTTP/1.1 GET against Windows NCSI endpoint (`www.msftconnecttest.com`)
/// and correlates it with raw TCP `1.1.1.1:443`.
pub fn run_live_ncsi_probe(timeout: Duration, raw_internet_tcp_ok: bool) -> CaptivePortalResult {
    let addr = match (NCSI_HOST, 80).to_socket_addrs().ok().and_then(|mut it| it.next()) {
        Some(a) => a,
        None => {
            return classify_captive_response(None, None, None, raw_internet_tcp_ok);
        }
    };

    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return classify_captive_response(None, None, None, raw_internet_tcp_ok);
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let req = format!(
        "GET {NCSI_PATH} HTTP/1.1\r\nHost: {NCSI_HOST}\r\nUser-Agent: Microsoft NCSI\r\nConnection: close\r\n\r\n"
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return classify_captive_response(None, None, None, raw_internet_tcp_ok);
    }

    let mut raw = Vec::new();
    let mut chunk = [0u8; 2048];
    while let Ok(n) = stream.read(&mut chunk) {
        if n == 0 || raw.len() > 16384 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let text = String::from_utf8_lossy(&raw);
    let (headers_part, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status_code = headers_part
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok());
    let location = headers_part.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("location") {
            Some(v.trim().to_string())
        } else {
            None
        }
    });

    classify_captive_response(
        status_code,
        location.as_deref(),
        Some(body_part),
        raw_internet_tcp_ok,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_clean_ncsi_22_byte_response() {
        let r = classify_captive_response(Some(200), None, Some("Microsoft Connect Test"), true);
        assert_eq!(r.verdict, CaptivePortalVerdict::Clear);
        assert_eq!(r.status, DiagnosisStatus::Rejected);
    }

    #[test]
    fn detects_captive_portal_redirect_and_extracts_url() {
        let r = classify_captive_response(
            Some(302),
            Some("http://portal.hotel.local/login"),
            Some(""),
            false,
        );
        assert_eq!(r.verdict, CaptivePortalVerdict::CaptivePortalDetected);
        assert_eq!(r.status, DiagnosisStatus::Confirmed);
        assert_eq!(
            r.portal_url.as_deref(),
            Some("http://portal.hotel.local/login")
        );
    }

    #[test]
    fn distinguishes_false_no_internet_when_ncsi_blocked_but_internet_works() {
        let r = classify_captive_response(None, None, None, true);
        assert_eq!(r.verdict, CaptivePortalVerdict::FalseNoInternetNcsiBlocked);
        assert_eq!(r.status, DiagnosisStatus::Confirmed);
    }
}

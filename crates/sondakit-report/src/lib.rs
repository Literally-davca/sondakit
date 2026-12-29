use std::net::Ipv4Addr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sondakit_core::{CascadeRun, DiagnosisStatus};

pub const REPORT_SCHEMA_VERSION: &str = "sondakit.report.v1";

/// Default-on anonymization flags for Phase 8 HTML + JSON technician reports.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AnonymizeOptions {
    pub redact_usernames: bool,
    pub redact_file_paths: bool,
    pub redact_serial_numbers: bool,
    pub redact_public_ips: bool,
    pub redact_wifi_identifiers: bool,
}

impl Default for AnonymizeOptions {
    fn default() -> Self {
        Self {
            redact_usernames: true,
            redact_file_paths: true,
            redact_serial_numbers: true,
            redact_public_ips: true,
            redact_wifi_identifiers: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportBundle {
    pub schema_version: String,
    pub app_name: String,
    pub app_version: String,
    pub generated_at: DateTime<Utc>,
    pub read_only_import: bool,
    pub anonymization: AnonymizeOptions,
    pub run: CascadeRun,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RenderedReportExport {
    pub bundle: ReportBundle,
    pub json_content: String,
    pub html_content: String,
    pub suggested_basename: String,
}

/// Sanitizes a text string according to the active anonymization flags.
pub fn redact_text(input: &str, opts: &AnonymizeOptions) -> String {
    let mut s = input.to_string();

    if opts.redact_file_paths || opts.redact_usernames {
        s = redact_user_paths(&s);
    }
    if opts.redact_wifi_identifiers {
        s = redact_mac_addresses(&s);
    }
    if opts.redact_public_ips {
        s = redact_public_ipv4s(&s);
    }
    if opts.redact_serial_numbers {
        s = redact_serial_tokens(&s);
    }
    s
}

fn redact_user_paths(input: &str) -> String {
    let mut out = input.to_string();
    for prefix in [
        r"C:\Users\",
        r"c:\Users\",
        r"C:/Users/",
        "/Users/",
        "/home/",
    ] {
        let mut search_from = 0;
        while let Some(rel_idx) = out[search_from..].find(prefix) {
            let start = search_from + rel_idx + prefix.len();
            let rest = &out[start..];
            let end_rel = rest
                .find(['\\', '/', ' ', '"', '\'', ',', ';', ')'])
                .unwrap_or(rest.len());
            if end_rel > 0 && &rest[..end_rel] != "<REDACTED>" {
                out.replace_range(start..start + end_rel, "<REDACTED>");
                search_from = start + "<REDACTED>".len();
            } else {
                search_from = start + end_rel;
            }
        }
    }
    out
}

fn is_hex_pair(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn redact_mac_addresses(input: &str) -> String {
    let bytes = input.as_bytes();
    if bytes.len() < 17 {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 17 <= bytes.len() {
            let slice = &input[i..i + 17];
            let sep = slice.as_bytes()[2];
            if (sep == b':' || sep == b'-')
                && slice.as_bytes()[5] == sep
                && slice.as_bytes()[8] == sep
                && slice.as_bytes()[11] == sep
                && slice.as_bytes()[14] == sep
                && is_hex_pair(&slice[0..2])
                && is_hex_pair(&slice[3..5])
                && is_hex_pair(&slice[6..8])
                && is_hex_pair(&slice[9..11])
                && is_hex_pair(&slice[12..14])
                && is_hex_pair(&slice[15..17])
            {
                out.push_str("<REDACTED-MAC>");
                i += 17;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_public_non_reference_ipv4(ip: Ipv4Addr) -> bool {
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
    {
        return false;
    }
    // Keep well-known diagnostic reference DNS targets intact so reports remain readable
    let oct = ip.octets();
    !matches!(
        oct,
        [1, 1, 1, 1] | [1, 0, 0, 1] | [8, 8, 8, 8] | [8, 8, 4, 4] | [9, 9, 9, 9]
    )
}

fn redact_public_ipv4s(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut token = String::new();
    for ch in input.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            token.push(ch);
        } else {
            flush_ip_token(&mut out, &mut token);
            out.push(ch);
        }
    }
    flush_ip_token(&mut out, &mut token);
    out
}

fn flush_ip_token(out: &mut String, token: &mut String) {
    if token.is_empty() {
        return;
    }
    if let Ok(ip) = token.parse::<Ipv4Addr>() {
        if is_public_non_reference_ipv4(ip) {
            out.push_str("<REDACTED-PUBLIC-IP>");
            token.clear();
            return;
        }
    }
    out.push_str(token);
    token.clear();
}

fn redact_serial_tokens(input: &str) -> String {
    let mut out = input.to_string();
    for marker in ["Serial=", "serial=", "S/N:", "SN:"] {
        let mut search_from = 0;
        while let Some(rel) = out[search_from..].find(marker) {
            let start = search_from + rel + marker.len();
            let rest = &out[start..];
            let end_rel = rest
                .find([' ', ',', ';', ')', '"', '\''])
                .unwrap_or(rest.len());
            if end_rel > 0 && &rest[..end_rel] != "<REDACTED-SERIAL>" {
                out.replace_range(start..start + end_rel, "<REDACTED-SERIAL>");
                search_from = start + "<REDACTED-SERIAL>".len();
            } else {
                search_from = start + end_rel;
            }
        }
    }
    out
}

/// Applies anonymization options across a cloned `CascadeRun`.
pub fn anonymize_cascade_run(run: &CascadeRun, opts: &AnonymizeOptions) -> CascadeRun {
    let mut clean = run.clone();

    if opts.redact_usernames {
        clean.environment.hostname_redacted = "<REDACTED-HOST>".into();
    }
    if opts.redact_file_paths {
        clean.environment.data_directory = "<REDACTED-PATH>".into();
    } else {
        clean.environment.data_directory = redact_text(&clean.environment.data_directory, opts);
    }

    for phase in &mut clean.phases {
        if let Some(ref mut reason) = phase.skip_reason {
            *reason = redact_text(reason, opts);
        }
        for res in &mut phase.results {
            if let Some(ref mut reason) = res.indeterminate_reason {
                *reason = redact_text(reason, opts);
            }
            for ev in &mut res.evidence {
                if opts.redact_wifi_identifiers && ev.key == "wifi_ssid" {
                    ev.value = "<REDACTED-SSID>".into();
                } else if opts.redact_serial_numbers
                    && (ev.key.contains("serial")
                        || ev.label.to_ascii_lowercase().contains("serial"))
                {
                    ev.value = "<REDACTED-SERIAL>".into();
                } else {
                    ev.value = redact_text(&ev.value, opts);
                }
            }
        }
    }

    clean
}

/// Builds a complete anonymized ReportBundle plus self-contained HTML and JSON exports.
pub fn build_report_export(
    run: &CascadeRun,
    opts: &AnonymizeOptions,
    app_version: &str,
) -> RenderedReportExport {
    let clean_run = anonymize_cascade_run(run, opts);
    let now = Utc::now();
    let bundle = ReportBundle {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        app_name: "Sondakit".to_string(),
        app_version: app_version.to_string(),
        generated_at: now,
        read_only_import: false,
        anonymization: opts.clone(),
        run: clean_run,
    };
    let json_content = serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".to_string());
    let html_content = render_html_report(&bundle);
    let suggested_basename = format!("sondakit-report-{}", now.format("%Y%m%d-%H%M%S"));

    RenderedReportExport {
        bundle,
        json_content,
        html_content,
        suggested_basename,
    }
}

fn pdf_escape(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii() && !c.is_control() {
                c
            } else {
                '?'
            }
        })
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('(', "\\(")
        .replace(')', "\\)")
}

fn wrap_line(s: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in s.split_whitespace() {
        if current.len() + word.len() + 1 > width && !current.is_empty() {
            lines.push(current.clone());
            current.clear();
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

/// Renders a dependency-free PDF technician report (evidence-first, one clear
/// action per finding). Text is ASCII-folded for the built-in Helvetica font.
pub fn render_pdf_report(bundle: &ReportBundle) -> Vec<u8> {
    let env = &bundle.run.environment;
    let sum = &bundle.run.summary;
    let mut lines: Vec<String> = vec![
        "Sondakit diagnostic report".into(),
        format!(
            "Generated: {}  App: {}",
            bundle.generated_at.format("%Y-%m-%d %H:%M UTC"),
            bundle.app_version
        ),
        format!(
            "Platform: {:?} {} ({})",
            env.platform, env.os_version, env.architecture
        ),
        format!(
            "Findings: {} confirmed, {} passed, {} indeterminate, {} skipped phases",
            sum.confirmed, sum.rejected, sum.indeterminate, sum.skipped_phases
        ),
        String::new(),
    ];
    if sum.confirmed == 0 {
        lines.push(
            "Start here: no blocking problem found. Keep this report as a healthy baseline.".into(),
        );
        lines.push(String::new());
    }
    for phase in &bundle.run.phases {
        lines.push(format!("Phase: {}", phase.label_key));
        for res in &phase.results {
            lines.push(format!("[{:?}] {}", res.status, res.title_key));
            for ev in &res.evidence {
                for l in wrap_line(&format!("  {}: {}", ev.label, ev.value), 95) {
                    lines.push(l);
                }
            }
            if let Some(reason) = &res.indeterminate_reason {
                for l in wrap_line(&format!("  Note: {reason}"), 95) {
                    lines.push(l);
                }
            }
        }
        lines.push(String::new());
    }
    lines.push("Anonymization applied as selected in Sondakit before export.".into());

    // Paginate at 46 lines per page.
    let pages: Vec<&[String]> = lines.chunks(46).collect();
    let page_count = pages.len().max(1);
    let mut objects: Vec<Vec<u8>> = Vec::new();
    // 1 catalog, 2 pages, 3 font, then per page: page obj + content obj.
    let kids: Vec<String> = (0..page_count)
        .map(|i| format!("{} 0 R", 4 + i * 2))
        .collect();
    objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
    objects.push(
        format!(
            "<< /Type /Pages /Kids [{}] /Count {} >>",
            kids.join(" "),
            page_count
        )
        .into_bytes(),
    );
    objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec());
    for (i, page_lines) in pages.iter().enumerate() {
        let content_id = 5 + i * 2;
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents {content_id} 0 R /Resources << /Font << /F1 3 0 R >> >> >>"
        ).into_bytes());
        let mut stream = String::from("BT /F1 10 Tf 42 800 Td 14 TL\n");
        for line in page_lines.iter() {
            stream.push_str(&format!("({}) Tj T*\n", pdf_escape(line)));
        }
        stream.push_str("ET");
        objects.push(
            format!(
                "<< /Length {} >>\nstream\n{}\nendstream",
                stream.len(),
                stream
            )
            .into_bytes(),
        );
    }
    if pages.is_empty() {
        objects.push(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 5 0 R /Resources << /Font << /F1 3 0 R >> >> >>".to_vec());
        objects.push(b"<< /Length 0 >>\nstream\n\nendstream".to_vec());
    }

    let mut out: Vec<u8> = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (idx, obj) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", idx + 1).as_bytes());
        out.extend_from_slice(obj);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref_pos = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for off in &offsets {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

/// Parses an imported technician JSON report and strictly strips all executable repair descriptors
/// so imported runs can NEVER trigger system repairs on the technician's device.
pub fn parse_imported_report(json_str: &str) -> Result<ReportBundle, String> {
    let mut bundle: ReportBundle =
        serde_json::from_str(json_str).map_err(|e| format!("Invalid Sondakit report JSON: {e}"))?;
    if bundle.schema_version != REPORT_SCHEMA_VERSION {
        return Err(format!(
            "Unsupported report schema version '{}' (expected '{REPORT_SCHEMA_VERSION}').",
            bundle.schema_version
        ));
    }
    bundle.read_only_import = true;
    // Hard safety enforcement: strip all repair actions from imported reports
    for phase in &mut bundle.run.phases {
        for res in &mut phase.results {
            res.repair = None;
        }
    }
    Ok(bundle)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Renders a standalone, zero-dependency, XSS-safe Open Workspace HTML diagnostic report.
pub fn render_html_report(bundle: &ReportBundle) -> String {
    let env = &bundle.run.environment;
    let sum = &bundle.run.summary;

    let mut phases_html = String::new();
    for (idx, phase) in bundle.run.phases.iter().enumerate() {
        phases_html.push_str(&format!(
            "<section class=\"phase\"><h2>Phase {idx} — {} <span class=\"pill\">{:?}</span></h2>",
            html_escape(&phase.label_key),
            phase.state
        ));
        if let Some(ref reason) = phase.skip_reason {
            phases_html.push_str(&format!("<p class=\"skip\">{}</p>", html_escape(reason)));
        }
        for res in &phase.results {
            let cls = match res.status {
                DiagnosisStatus::Confirmed => "card confirmed",
                DiagnosisStatus::Indeterminate => "card warn",
                _ => "card",
            };
            phases_html.push_str(&format!(
                "<div class=\"{cls}\"><div class=\"row\"><strong>{}</strong><span class=\"pill\">{:?}</span></div>",
                html_escape(&res.probe_id),
                res.status
            ));
            if let Some(ref note) = res.indeterminate_reason {
                phases_html.push_str(&format!("<p class=\"muted\">{}</p>", html_escape(note)));
            }
            if !res.evidence.is_empty() {
                phases_html.push_str("<table><tbody>");
                for ev in &res.evidence {
                    phases_html.push_str(&format!(
                        "<tr><th>{}</th><td><code>{}</code></td></tr>",
                        html_escape(&ev.label),
                        html_escape(&ev.value)
                    ));
                }
                phases_html.push_str("</tbody></table>");
            }
            phases_html.push_str("</div>");
        }
        phases_html.push_str("</section>");
    }

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Sondakit Diagnostic Report — {ts}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Roboto, sans-serif; background: #f6f8fc; color: #1f1f1f; margin: 0; padding: 24px; }}
  .panel {{ max-width: 960px; margin: 0 auto; background: #ffffff; border-radius: 24px; padding: 28px; box-shadow: 0 1px 3px rgba(0,0,0,0.08); }}
  h1 {{ margin: 0 0 6px 0; font-size: 22px; color: #0b57d0; }}
  h2 {{ font-size: 16px; margin: 22px 0 10px 0; display: flex; align-items: center; gap: 10px; }}
  .meta {{ color: #5f6368; font-size: 13px; margin-bottom: 16px; }}
  .pills {{ display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0 18px 0; }}
  .pill {{ background: #eef3fc; color: #0842a0; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }}
  .card {{ background: #f8fafd; border: 1px solid #e1e6ef; border-radius: 14px; padding: 12px 14px; margin-bottom: 10px; }}
  .card.confirmed {{ border-color: #0b57d0; }}
  .card.warn {{ border-color: #b06000; }}
  .row {{ display: flex; justify-content: space-between; align-items: center; gap: 8px; }}
  .skip, .muted {{ color: #5f6368; font-size: 13px; margin: 6px 0; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 12.5px; }}
  th {{ text-align: left; color: #5f6368; padding: 4px 8px 4px 0; width: 36%; vertical-align: top; }}
  td {{ padding: 4px 0; word-break: break-word; }}
  code {{ font-family: ui-monospace, Consolas, monospace; font-size: 12px; }}
</style>
</head>
<body>
  <main class="panel">
    <h1>Sondakit Diagnostic Report</h1>
    <div class="meta">Generated {ts} · Schema {schema} · OS: {os} {ver} ({arch}) · Privilege: {priv:?} · Anonymized: {anon}</div>
    <div class="pills">
      <span class="pill">Confirmed: {conf}</span>
      <span class="pill">Passed: {rej}</span>
      <span class="pill">Indeterminate: {ind}</span>
      <span class="pill">Skipped phases: {skip}</span>
    </div>
    {phases_html}
  </main>
</body>
</html>"#,
        ts = html_escape(&bundle.generated_at.to_rfc3339()),
        schema = html_escape(&bundle.schema_version),
        os = html_escape(&env.os_name),
        ver = html_escape(&env.os_version),
        arch = html_escape(&env.architecture),
        priv = env.privilege_level,
        anon = bundle.anonymization.redact_usernames
            || bundle.anonymization.redact_file_paths
            || bundle.anonymization.redact_public_ips
            || bundle.anonymization.redact_wifi_identifiers
            || bundle.anonymization.redact_serial_numbers,
        conf = sum.confirmed,
        rej = sum.rejected,
        ind = sum.indeterminate,
        skip = sum.skipped_phases,
        phases_html = phases_html
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use sondakit_core::{
        CascadePhase, EnvironmentContext, EvidenceItem, FindingSeverity, FrequencyTier,
        ManagementMode, PhaseExecution, PhaseState, PlatformKind, PowerSource, PowerStatus,
        PrivilegeLevel, ProbeResult, ProblemDomain, RepairDescriptor, RepairRisk, RunMode,
        RunSummaryCounts, StorageMode,
    };

    fn sample_run_with_pii_and_repair() -> CascadeRun {
        let now = Utc::now();
        CascadeRun {
            id: "run-1".into(),
            started_at: now,
            completed_at: now,
            mode: RunMode::FullCascade,
            target_domain: ProblemDomain::All,
            environment: EnvironmentContext {
                platform: PlatformKind::Windows,
                os_name: "Windows 11".into(),
                os_version: "26H2".into(),
                architecture: "x86_64".into(),
                hostname_redacted: "DAVID-PC".into(),
                privilege_level: PrivilegeLevel::Standard,
                power: PowerStatus {
                    source: PowerSource::Ac,
                    battery_percent: Some(100),
                    charging: Some(false),
                },
                management_mode: ManagementMode::Personal,
                storage_mode: StorageMode::Portable,
                data_directory: r"C:\Users\david\Desktop\sondakit\data".into(),
                platform_limits: vec![],
                collected_at: now,
            },
            phases: vec![PhaseExecution {
                phase: CascadePhase::Phase1PhysicalLink,
                label_key: "cascade.phase.1".into(),
                state: PhaseState::Warning,
                skip_reason: None,
                results: vec![ProbeResult {
                    probe_id: "phase1.wifi.sticky_interference".into(),
                    phase: CascadePhase::Phase1PhysicalLink,
                    domain: ProblemDomain::Network,
                    frequency: FrequencyTier::VeryCommon,
                    status: DiagnosisStatus::Confirmed,
                    severity: FindingSeverity::Warning,
                    title_key: "probe.phase1.wifiSticky.title".into(),
                    cause_key: "probe.phase1.wifiSticky.cause".into(),
                    remediation_key: "probe.phase1.wifiSticky.remediation".into(),
                    indeterminate_reason: None,
                    evidence: vec![
                        EvidenceItem {
                            key: "wifi_ssid".into(),
                            label: "Connected SSID".into(),
                            value: "MySecretHomeWiFi".into(),
                            numeric_metric: None,
                        },
                        EvidenceItem {
                            key: "raw_trace".into(),
                            label: "Trace".into(),
                            value: r"User C:\Users\david\doc.txt BSSID aa:bb:cc:dd:ee:ff WAN 203.0.113.42 DNS 1.1.1.1 Serial=XYZ987654".into(),
                            numeric_metric: None,
                        },
                    ],
                    repair: Some(RepairDescriptor {
                        action_id: "repair.demo.guided_config".into(),
                        risk: RepairRisk::Rollback,
                        title_key: "t".into(),
                        description_key: "d".into(),
                        affects_managed_policy: false,
                        requires_uac: false,
                        before_preview: "a".into(),
                        after_preview: "b".into(),
                        android_panel: None,
                        navigation_steps: vec![],
                    }),
                    duration_ms: 5,
                }],
            }],
            root_cause_probe_id: None,
            summary: RunSummaryCounts {
                confirmed: 1,
                rejected: 0,
                indeterminate: 0,
                passthrough: 0,
                skipped_phases: 0,
            },
        }
    }

    #[test]
    fn anonymization_is_enabled_by_default() {
        let opts = AnonymizeOptions::default();
        assert!(opts.redact_usernames);
        assert!(opts.redact_file_paths);
        assert!(opts.redact_serial_numbers);
        assert!(opts.redact_public_ips);
        assert!(opts.redact_wifi_identifiers);
    }

    #[test]
    fn redacts_all_sensitive_fields_while_preserving_reference_dns_and_strips_repairs_on_import() {
        let run = sample_run_with_pii_and_repair();
        let exported = build_report_export(&run, &AnonymizeOptions::default(), "0.1.0");

        // Verify zero sensitive leaks in both JSON and HTML
        for blob in [&exported.json_content, &exported.html_content] {
            assert!(!blob.contains("DAVID-PC"));
            assert!(!blob.contains(r"C:\Users\david"));
            assert!(!blob.contains("MySecretHomeWiFi"));
            assert!(!blob.contains("aa:bb:cc:dd:ee:ff"));
            assert!(!blob.contains("203.0.113.42"));
            assert!(!blob.contains("XYZ987654"));
            // Reference DNS 1.1.1.1 must remain readable for technician diagnostics
            assert!(blob.contains("1.1.1.1"));
        }

        // Verify imported technician report is strictly read-only with ALL repairs stripped
        let imported = parse_imported_report(&exported.json_content).unwrap();
        assert!(imported.read_only_import);
        for phase in &imported.run.phases {
            for res in &phase.results {
                assert!(
                    res.repair.is_none(),
                    "imported report must NEVER carry executable repair actions"
                );
            }
        }
    }
    #[test]
    fn pdf_report_is_valid_pdf_with_findings() {
        let bundle = build_report_export(
            &sample_run_with_pii_and_repair(),
            &AnonymizeOptions::default(),
            "0.1.0",
        )
        .bundle;
        let pdf = render_pdf_report(&bundle);
        assert!(pdf.starts_with(b"%PDF-1.4"));
        let text = String::from_utf8_lossy(&pdf);
        assert!(text.contains("Sondakit diagnostic report"));
        assert!(text.contains("%%EOF"));
        assert!(!text.contains("david"));
    }
}

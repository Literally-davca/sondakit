# Sondakit — Phase 8 Report: HTML + JSON Export, Anonymization & Read-Only Technician Import

## Summary

Phase 8 implements file-based remote help inside `crates/sondakit-report` and `ReportPanel.svelte` — zero cloud servers, zero background telemetry, default-on anonymization, preview before saving, OS sharing (Android `Intent.ACTION_SEND`) / local saving (Windows), and strict read-only technician import.

## Implemented Capabilities

1. **Default-On Anonymization (`crates/sondakit-report/src/lib.rs`)**:
   - All 5 redaction controls default to `true`: usernames/hostname, local file paths (`C:\Users\<name>`, `/Users/<name>`, `/home/<name>`), serial numbers, public IPv4 addresses (preserving private RFC1918 and diagnostic reference DNS `1.1.1.1`/`8.8.8.8`/`9.9.9.9`), and Wi-Fi SSID/MAC/BSSID identifiers.
   - User previews the exact anonymized output before saving and may consciously toggle individual flags.
2. **Self-Contained HTML + JSON Export**:
   - `sondakit.report.v1` JSON schema + standalone zero-external-resource XSS-escaped HTML report rendered in Open Workspace styling.
   - Local save into `<data_dir>/reports/` (`save_report_files`), browser download buttons, and native Android Share Sheet (`shareReportText` in `SondakitAndroidPlugin.kt`).
3. **Strict Read-Only Technician Import**:
   - `parse_imported_report` validates `schemaVersion == "sondakit.report.v1"`, marks `read_only_import = true`, and **strips `repair = None` from every single probe result in Rust** — guaranteeing an imported external report can never trigger repairs on the technician's device.
   - UI enforces `readOnly={importedReadOnly}` on `FindingCard` and displays a clear read-only banner.

## Automated Verification
- Rust unit tests verify default-on anonymization, zero leakage of hostname/Windows path/SSID/MAC/public IP/serial in both JSON and HTML exports, preservation of `1.1.1.1`, and complete stripping of `repair` actions upon import.
- Clippy (`-D warnings`), `svelte-check`, Vitest, Vite build, and GitHub Actions CI.

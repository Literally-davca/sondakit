# Contributing to Sondakit

Thank you for contributing to Sondakit! Sondakit uses a **declarative diagnostic catalog**, so adding a new diagnostic probe requires zero changes to the cascade engine or UI layout.

## Repository Layout

- `crates/sondakit-core` — Shared domain models (`DiagnosisStatus`, `RepairRisk`), declarative `catalog.rs`, cascade engine (`cascade.rs`), and snapshot diff (`diff.rs`).
- `crates/sondakit-probes` — Pure-Rust, OS-independent protocol probes (Dual-Stack IPv4/IPv6, NCSI Captive Portal, Binary PMTUD, DNS RFC 1035/9460, SNTP, SNMP Printer MIB RFC 3805, Toolbox, System/HW evaluators) and false-positive filters.
- `crates/sondakit-platform` — Thin native OS adapters (Windows Win32 APIs, Android bridge stub, macOS/Linux `Unsupported` stubs).
- `crates/sondakit-safety` — Repair risk gate (`RR_NORISK`, `RR_ROLLBACK`, `RR_NOROLLBACK`), anti-pattern blocklist, post-repair verification, audit log, and rollback lifecycle.
- `crates/sondakit-storage` — Local SQLite storage (`sondakit.db`) with USB zero-trace portable mode (`sondakit.portable` marker).
- `crates/sondakit-report` — Default-on anonymizer, standalone HTML + JSON export, and read-only technician import.
- `crates/tauri-plugin-sondakit-android` — Internal Tauri 2 Kotlin plugin for Android 10–17 (`ConnectivityManager`, `WifiManager` with 4-scans/2-min guard, `NsdManager`, `Settings.Panel`, `ForegroundService`, Share Sheet).
- `apps/app` — Tauri 2 + Svelte 5 + TypeScript frontend (`src/lib/i18n/en.ts` holds all UI strings).

## How to Add a New Diagnostic Probe

1. **Write the Probe & False-Positive Filter** in `crates/sondakit-probes/src/`:
   - Prefer deterministic pure evaluator functions separated from OS I/O so edge cases (missing permissions, timeouts, malformed packets, false-positive scenarios) are unit-tested cleanly.
   - Use `DiagnosisStatus::Indeterminate` whenever evidence is inconclusive — never fabricate `Confirmed` or `Rejected`.
2. **Register in the Declarative Catalog** (`crates/sondakit-core/src/catalog.rs`):
   - Assign `phase` (`Phase0Context`..`Phase5SubsystemsHardware`), `domain`, `frequency`, `supported_platforms`, `prerequisites`, `blocks_downstream_on_confirm`, and optional `RepairDescriptor` with an explicit `RepairRisk` class.
3. **Add EN Translation Keys** in `apps/app/src/lib/i18n/en.ts` (never hardcode user-facing English text in Svelte components).
4. **Wire Execution** in `LiveCascadeExecutor` (`apps/app/src-tauri/src/lib.rs`), attaching structured `EvidenceItem`s (with `numeric_metric` for counters/trends tracked by Snapshot Diff).
5. **Verify Everything Locally**:
   ```powershell
   cargo test --workspace
   cargo clippy --workspace --all-targets -- -D warnings
   cd apps/app
   npm run check
   npm test
   npm run build
   ```

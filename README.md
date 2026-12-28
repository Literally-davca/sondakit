# Sondakit

**Evidence-first, standalone IT diagnostics and safe repair for Windows and Android.**

Sondakit explains *why* something is broken with verifiable evidence, walks issues down a structured diagnostic cascade (Phases 0–5), and offers safe, risk-classified repairs: automatic (`RR_NORISK`), guided with before/after preview and persistent one-click rollback (`RR_ROLLBACK`), or navigated via native OS settings where sandboxing or hardware limits apply (`RR_NOROLLBACK`).

## Core Principles

- **Zero plugins, zero third-party installs:** Self-contained native binary (Windows installer + USB zero-trace portable ZIP, Android APK).
- **Zero telemetry, zero phone-home:** Everything runs locally. No accounts, no analytics, no background network calls.
- **Evidence over guesses:** Findings are reported only when proven by a probe; inconclusive results are surfaced honestly as `DS_INDETERMINATE` with a reason.
- **Hardcoded safety gate:** Non-admin by default, on-demand UAC only when needed, persistent rollback surviving reboots, post-repair verification probes, and hardcoded blocks against destructive anti-patterns.
- **Two modes, one engine:** Simple mode (plain-English cause + one "Start here" action) and Advanced mode (raw technical evidence, trends, and exact API/command details).

## Repository Layout

```text
sondakit/
├── apps/app/                  # Tauri 2 + Svelte 5 + TypeScript UI (Windows + Android)
├── crates/
│   ├── sondakit-core/         # Diagnostic catalog, cascade engine (Phases 0–5), filters, snapshots/diff
│   ├── sondakit-probes/       # OS-independent probes (AF_INET/AF_INET6, MTU, TLS, DNS, SNMP, HTTP/NCSI)
│   ├── sondakit-safety/       # Risk gate (RR_*), audit log, persistent rollback, anti-pattern guard
│   ├── sondakit-storage/      # SQLite storage + portable/installed pathing
│   ├── sondakit-report/       # HTML + JSON report export, default-on anonymization, read-only import
│   └── sondakit-platform/     # Platform traits + Windows/Android adapters (macOS/Linux stubs)
├── assets/brand/              # Vector SVG brand assets (S-Probe Trace)
└── docs/                      # Architecture, spike notes, security overview
```

## License

MIT — see [LICENSE](LICENSE).

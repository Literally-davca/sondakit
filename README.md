# Sondakit

**Evidence-first, standalone, zero-telemetry IT diagnostics and safe repair for Windows & Android.**

> Open-source (MIT) · Zero external plugins · Zero third-party installs · Non-admin by default · USB zero-trace portable mode

Sondakit explains **why** something isn't working using verifiable native OS telemetry and wire-level protocol probes, filters out common false positives, and guides safe repairs categorized by risk (`RR_NORISK`, `RR_ROLLBACK` with Before -> After preview and 1-click rollback, or `RR_NOROLLBACK` OS Settings navigation).

## Screenshots

### Diagnostic Cascade (Light & Dark)
![Sondakit Cascade Light](docs/screenshots/cascade-light.png)
![Sondakit Cascade Dark](docs/screenshots/cascade-dark.png)

### Standalone Diagnostic Toolbox
![Sondakit Toolbox Light](docs/screenshots/toolbox-light.png)

### Android Sandbox & Mobile UI
![Sondakit Android Mobile Light](docs/screenshots/android-mobile-light.png)

## Key Capabilities

- **Diagnostic Cascade Engine (Phases 0–5)**: Walks from device context & physical link up to DNS, trust, printers, storage, and audio. Blocking root causes short-circuit downstream phases with explicit reasons; Quick Problem Picker resolves exact prerequisite graphs.
- **Windows Network Diagnostics (100% Native Win32, Non-Admin)**:
  - Wi-Fi sticky client & roaming neighbor RSSI (`wlanapi.dll`)
  - Ethernet EEE & Half-Duplex flapping (NIC Registry + Event ID 27/32)
  - IPv4 duplicate address conflict (`GetIpNetTable2` + Event ID 4199)
  - Stuck VPN kill-switch routes (`GetIpForwardTable2` split-default inspection)
  - WinINET vs binary WinHTTP proxy desync (with corporate/MDM PAC protection)
  - Captive portal vs false "No Internet" (Windows NCSI HTTP/1.1 + raw TCP 443)
  - Hidden IPv6 black holes bypassing browser Happy Eyeballs (`AF_INET` vs `AF_INET6`)
  - Binary Path MTU finder with Don't Fragment (`IcmpSendEcho` DF)
  - Per-PID TCP socket exhaustion (`TIME_WAIT` concentration vs `CLOSE_WAIT` leaks)
  - Split-DNS + RFC 9460 Type 65 (`HTTPS`) + Firefox DoH canary + native `dnsapi.dll` cache flush
  - SNTP clock skew (30s TOTP / 300s Kerberos & TLS thresholds), Root CA store & LLMNR
- **Android Branch (Android 10–17)**:
  - Internal Kotlin plugin (`ConnectivityManager`, `NetworkCapabilities`, `LinkProperties` Private DNS, `WifiManager` enforcing 4 scans / 2 min throttling, `NsdManager` `_ipp._tcp` printer discovery, `Settings.Panel` navigation, Foreground Service, Android 16 `NEARBY_WIFI_DEVICES` & Android 17 `ACCESS_LOCAL_NETWORK` permission rationale).
  - Honest UI disclosure of Android sandbox boundaries (never guesses `/proc/net/arp` or fakes admin actions).
- **Printers**: Pure-Rust SNMPv1/v2c Printer MIB (RFC 3805 with `-3`/`-2`/`-1` handling), TCP 9100/631/80/443 + RAW test page, Windows WSD/SNMP-offline/Spooler/USB-Suspend/PrintNightmare (prioritizing IPP Everywhere).
- **System, Hardware & Audio**: Fast Startup (Restart-first rule), SMART Backblaze 5 + SMART 199 cable + NVMe red alarm (forbidding `fsck`), 3-stage Event 37/105 thermal filter, Audio/Bluetooth (A2DP vs HFP/HSP), full disk & Windows Update services, Device Manager problem devices, BSOD Event Log (`41`/`1001`), slow boot startup items, read-only security posture, battery/storage health, and camera/mic privacy & active locks.
- **Standalone Toolbox**: 9 independent atomic tools (Printer on IP, Dual-Stack, Binary MTU, DNS Compare, Connection Quality latency/jitter/loss, Wake-on-LAN, `hosts` + `PATH` + SMB 445, Occupied Ports + PID, Pending Reboot & Storage) saved to SQLite history.
- **Report & Remote Help**: Self-contained HTML + JSON export with default-on 5-layer anonymization, pre-save preview, Android Share Sheet, and strict read-only technician import (all repair actions stripped).
- **Snapshot Diff & Rollback Center**: Compares diagnostic runs to highlight new, resolved, unchanged findings and worsening numeric trends; 1-click rollback survives restarts.

## Distribution & USB Zero-Trace Portable Mode

- **Windows Installer**: `Sondakit_0.1.0_x64-setup.exe` (NSIS, non-admin).
- **Windows Portable ZIP**: `Sondakit-windows-x64-portable.zip` — contains `sondakit.portable` marker alongside `sondakit-app.exe`. All SQLite history (`./data/sondakit.db`) and WebView2 cache (`./data/webview2`) stay strictly inside the portable folder with **zero traces left in `%LOCALAPPDATA%`**.
- **Android APK**: `Sondakit-android-arm64-ci.apk` (Android 10+ / API 29+, `arm64-v8a`, sideloadable, not distributed via Play Store / Microsoft Store).

## Building from Source

Prerequisites: Rust (`stable`), Node.js 20+, and (for Windows) VS C++ Build Tools + WebView2.

```powershell
# Run Rust workspace tests & Clippy
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Run frontend checks & unit tests
cd apps/app
npm ci
npm run check
npm test
npm run build

# Build Windows NSIS installer & USB portable ZIP
npx tauri build --bundles nsis
cd ../..
.\scripts\package-windows-portable.ps1
```

## Security, Privacy & Contributing

- See [SECURITY.md](SECURITY.md) for the complete safety model and hardcoded anti-patterns.
- See [CONTRIBUTING.md](CONTRIBUTING.md) for adding new probes to the declarative catalog.
- Licensed under the [MIT License](LICENSE).

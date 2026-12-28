# Changelog

All notable changes to **Sondakit** are documented here.

## v0.1.0 — Initial Cross-Platform Release (Windows & Android)

### Highlights
- **Architecture & Safety**: Standalone Tauri 2 + Rust + Svelte 5 application (MIT license), zero external plugins, zero telemetry/phone-home, non-admin default with on-demand UAC, USB zero-trace portable mode (`sondakit.portable` marker).
- **Diagnostic Cascade Engine (Phases 0–5)**: Declarative catalog with short-circuiting on blocking root causes, Problem-Picker prerequisite resolution, `DS_CONFIRMED / DS_REJECTED / DS_INDETERMINATE / DS_PASSTHROUGH` states, Snapshot Diff with worsening trend detection, NDF 3-class Repair Gate (`RR_NORISK / RR_ROLLBACK / RR_NOROLLBACK`), mandatory post-repair verification, Audit Log, and 1-Click Rollback Center.
- **Windows Network Cascade (Phases 1–4)**: Native non-admin Win32 probes for Wi-Fi sticky client (`wlanapi.dll`), Ethernet EEE/duplex, IPv4 ARP conflict (Event 4199), VPN kill-switch routes (`GetIpForwardTable2`), WinINET vs binary WinHTTP proxy desync (with corporate PAC protection), NCSI Captive Portal, AF_INET vs AF_INET6 dual-stack (bypassing Happy Eyeballs), Binary Path MTU (Win32 `IcmpSendEcho` DF), per-PID TCP socket health (`TIME_WAIT` vs `CLOSE_WAIT`), Split-DNS + RFC 9460 Type 65 + Firefox DoH canary, SNTP clock skew (30s TOTP / 300s Kerberos), Root CA store & LLMNR, plus native `dnsapi.dll!DnsFlushResolverCache`.
- **Android Branch (Android 10–17)**: Internal Kotlin plugin for `ConnectivityManager`, `NetworkCapabilities`, `LinkProperties` (Private DNS), `WifiManager` enforcing 4 scans / 2 min throttling, `NEARBY_WIFI_DEVICES` & `ACCESS_LOCAL_NETWORK` permission rationale, `Settings.Panel` navigation, Foreground Service, and transparent sandbox limits.
- **Printers**: Pure-Rust SNMPv1/v2c Printer MIB (RFC 3805 with `-3`/`-2`/`-1` handling), TCP 9100/631/80/443 + RAW test page, Windows WSD/SNMP/Spooler/USB-Suspend/PrintNightmare (prioritizing IPP Everywhere), Android `NsdManager` `_ipp._tcp` discovery.
- **System, Hardware, Audio & Extras**: Fast Startup (Restart-first rule), SMART Backblaze 5 + SMART 199 cable + NVMe red hardware alarm (forbidding `fsck`), 3-stage Event 37/105 thermal filter, Audio/Bluetooth (A2DP vs HFP/HSP), plus full disk & Windows Update services, Device Manager problem devices, BSOD Event Log (`41`/`1001`), slow boot startup items, read-only security posture, battery/storage overview, and camera/mic privacy & active locks.
- **Standalone Toolbox**: 9 atomic tools (Printer IP + RAW, Dual-Stack, Binary MTU, DNS Compare, Connection Quality latency/jitter/loss, Wake-on-LAN, `hosts` + `PATH` + SMB 445, Occupied Ports + PID, Pending Reboot & Storage) saving results to SQLite history.
- **Report & Remote Help**: Self-contained HTML + JSON export with default-on 5-layer anonymization, pre-save preview, Android Share Sheet, and strict read-only technician import (all repairs stripped).
- **Manual Update Check**: User-initiated click-only check against GitHub Releases (never automatic or background).

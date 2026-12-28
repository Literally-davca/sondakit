# Sondakit — Phase 3 Report: Windows Network Cascade (Phases 1–4)

## Summary

Phase 3 implements the complete Windows network diagnostic cascade across Phases 1–4 using **100% native Win32 APIs and pure-Rust wire-level protocol probes** — zero external binaries, zero PowerShell/CMD scraping, zero telemetry, and full non-admin execution.

## Implemented Capabilities

### 1. OS-Independent Protocol Probes & False-Positive Filters (`crates/sondakit-probes`)
- **Dual-Stack IPv4 vs IPv6 (`dual_stack.rs`)**: Separate raw `AF_INET` (`1.1.1.1:443`) and `AF_INET6` (`[2606:4700:4700::1111]:443`) TCP handshakes bypassing browser Happy Eyeballs (RFC 8305) 250 ms fallback. False-positive filter guarantees IPv4-only networks (`has_global_ipv6 == false`) never trigger a broken-IPv6 alarm.
- **Captive Portal & NCSI (`captive.rs`)**: Pure-Rust HTTP/1.1 probe against `www.msftconnecttest.com/connecttest.txt` (exact 22-byte check) correlated with direct raw TCP `1.1.1.1:443` to distinguish real captive portals (extracting redirect URL) from false Windows "No Internet" caused by NCSI blocking.
- **Path MTU Black Hole (`pmtud.rs`)**: Binary search from interface MTU down to 1200 bytes with IPv4 Don't Fragment (`DF`) flag, fast-pathing healthy 1500-byte paths in a single probe and returning `DS_INDETERMINATE` when ICMP is blocked everywhere.
- **DNS Wire Comparison & RFC 9460 (`dns.rs`)**: Minimal RFC 1035 + RFC 9460 Type 65 (`HTTPS`) UDP query builder & parser comparing the system DNS server against `1.1.1.1`, checking the Firefox DoH canary (`use-application-dns.net`), and filtering out normal CDN geo-IP differences.
- **SNTP Clock Skew (`ntp.rs`)**: RFC 4330 48-byte SNTP UDP/123 probe classifying clock drift against exact `>= 30s` (TOTP 2FA breakage) and `>= 300s` (Kerberos `KRB_AP_ERR_SKEW` & TLS breakage) thresholds.
- **False-Positive Filters (`filters.rs`)**:
  - Wi-Fi sticky client (RSSI <= -75 dBm AND >= 18 dB stronger same-SSID neighbor, or <= -82 dBm & quality < 35%; ignores idle low Tx rates).
  - Ethernet EEE / duplex mismatch (ignores stable EEE NICs with 0 link flaps and 0% gateway loss).
  - TCP socket health (`TIME_WAIT` single-target concentration >= 50% of ephemeral port range vs `CLOSE_WAIT` per-PID leak >= 25 sockets).
  - WinINET vs WinHTTP proxy desync with corporate/MDM PAC safeguard (never blindly wipes managed PAC scripts).
  - Stuck VPN kill-switch routes (never flags active healthy VPN tunnels).

### 2. Native Win32 Non-Admin Telemetry & Safe Repairs (`crates/sondakit-platform/src/windows_net.rs`)
- **WLAN (`wlanapi.dll`)**: `WlanOpenHandle`, `WlanEnumInterfaces`, `WlanQueryInterface`, `WlanGetNetworkBssList` (connected SSID, RSSI, quality, Tx rate, same-SSID neighbor RSSI).
- **Ethernet NIC Registry + Event Log**: Reads `*EEE`, `EEELinkAdvertisement`, `*SpeedDuplex` + counts Event ID 27/32 link disconnects.
- **ARP & IPv4 Conflict**: `GetIpNetTable2` + Tcpip Event ID 4199 detection.
- **VPN Routing Table**: `GetIpForwardTable2` inspecting `0.0.0.0/1` + `128.0.0.0/1` split-default and residual routes on disconnected VPN adapters.
- **WinINET & Binary WinHTTP Proxy**: Reads `HKCU\...\Internet Settings` and parses `WinHttpSettings` binary blob cleanly without spawning `netsh`.
- **Per-PID TCP Socket Table**: `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` + `QueryFullProcessImageNameW`.
- **Root CA & Trust**: `CertOpenSystemStoreW("ROOT")`, LLMNR (`EnableMulticast`), and `W32Time` (`Type` / `NtpServer`).
- **Native Win32 ICMP DF**: `IcmpCreateFile` + `IcmpSendEcho` with `IP_FLAG_DF (0x02)`.
- **Safe `RR_NORISK` Repairs**:
  - `repair.norisk.flush_dns`: dynamic call to `dnsapi.dll!DnsFlushResolverCache` (zero admin required).
  - `repair.norisk.open_captive_portal`: launches detected captive portal sign-in URL in default browser (or Android `Settings.Panel`).

### 3. Live Cascade Wiring (`apps/app/src-tauri/src/lib.rs`)
- `LiveCascadeExecutor` uses `OnceLock` lazy evaluation so short-circuited cascades (Phase 1 link down) perform zero external network I/O.
- Wired all 13 Phase 1–4 probes with structured `EvidenceItem`s and numeric metrics compatible with Snapshot Diff.

## Automated Verification Evidence

- **Rust workspace tests (`cargo test --workspace`)**: **42 passed, 0 failed** (including live non-admin Windows 11 26H2 cascade run completing in `0.25s`, live Win32 snapshot verifying `root_cas=55, llmnr=true, w32time=NTP, arp_entries=80, tw_cw_sockets=28, wifi=Some(("ASnet_5", -55))`).
- **Rust Clippy (`cargo clippy --workspace --all-targets -- -D warnings`)**: **0 warnings, 0 errors**.
- **Frontend checks (`npm run check`, `npm test`, `npm run build`)**: `svelte-check` 0 errors / 0 warnings, Vitest 6/6 passed, Vite production build succeeded.
- **Local Windows release artifacts**:
  - `dist-windows/Sondakit_0.1.0_x64-setup.exe` (`3.39 MiB`)
  - `dist-windows/Sondakit-windows-x64-portable.zip` (`4.25 MiB`)
  - `dist-windows/SHA256SUMS-windows.txt`

## Explicitly NOT Verified on Live Hardware / Fault Injection
The following fault conditions were verified via unit tests and false-positive filters rather than injecting destructive faults on the host machine or physical network:
1. Real hotel/airport captive portal HTTP 302 interception (host is on clean home Wi-Fi returning NCSI 200).
2. Real PPPoE 1492 / VPN 1420 Path MTU black hole (host path passed 1500 B DF fast-path).
3. Real RFC 5227 duplicate IPv4 address conflict (Event ID 4199) or live Half-Duplex / EEE-flapping wired switch.
4. Real domain-joined Kerberos clock skew (>300s) or corporate GPO/PAC proxy desynchronization.
5. Physical Android device sideload testing (APK is built and signed via GitHub Actions CI for sideload testing on phone).

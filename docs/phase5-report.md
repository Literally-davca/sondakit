# Sondakit — Phase 5 Report: Printers (Windows, SNMP RFC 3805, Android mDNS)

## Summary

Phase 5 implements full printer diagnostics across Windows, shared IP/SNMP protocols, and Android without external tools or drivers.

## Implemented Capabilities

1. **Shared OS-Independent Printer Probes (`crates/sondakit-probes/src/printer.rs`)**:
   - **Pure-Rust SNMPv1/v2c Printer MIB (RFC 3805)** wire encoder & BER decoder querying `prtMarkerSuppliesDescription`, `prtMarkerSuppliesMaxCapacity`, `prtMarkerSuppliesLevel`, `prtConsoleDisplayBufferText`, and `prtAlertDescription`.
   - **Explicit RFC 3805 edge-case handling**: `-3` (`someRemaining`), `-2` (`unknown`), `-1` (`unlimited`), `0` (`empty`) — never displays negative percentages or panics on malformed BER frames.
   - **TCP 9100 (RAW) / 631 (IPP) / 80 & 443 (Embedded Web UI)** probe + explicit user-triggered minimal RAW test page sender (`send_raw_test_page`).
2. **Native Windows Non-Admin Printer Audit (`crates/sondakit-platform/src/windows_printer.rs`)**:
   - Reads installed printer queues, Standard TCP/IP ports, WSD ports, and `SNMP Enabled` directly from Windows Registry (skipping virtual PDF/XPS/Fax/OneNote queues).
   - Verifies `Print Spooler` service state, `winprint.dll` presence, System Event Log `7031`/`7034` spooler crashes, USB Selective Suspend (flagged ONLY when a USB printer exists), and PrintNightmare RPC errors (`0x0000011b`, `0x00000709`, `0x00000bcb`) strictly prioritizing driverless **IPP Everywhere** before any security-weakening policy changes.
3. **Android mDNS Discovery (`SondakitAndroidPlugin.kt`)**:
   - `discoverIppPrinters` using `NsdManager` (`_ipp._tcp.`) with bounded 1.5s scan window, respecting `ACCESS_LOCAL_NETWORK` on Android 17 and navigating to `ACTION_PRINT_SETTINGS`.

## Automated Verification
- Rust workspace tests verify RFC 3805 `-3`/`-2`/`-1`/`0`/percentage parsing, SNMP BER packet decoding + malformed-packet safety, WSD & SNMP-offline detection, PrintNightmare safe IPP Everywhere guidance, and live non-admin Windows Registry printer reading.
- Clippy (`-D warnings`), `svelte-check`, Vitest, Vite build, and GitHub Actions CI (Rust/Frontend, Windows NSIS+Portable, Android APK).

## Explicitly NOT Verified Automatically
- Live network printing to a physical HP/Brother/Canon printer or physical RAW paper output (SNMP/WSD/PrintNightmare paths were verified via wire-level unit tests and live host Registry inspection).

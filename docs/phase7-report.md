# Sondakit — Phase 7 Report: Standalone Toolbox & Network Tools

## Summary

Phase 7 delivers the standalone **Toolbox** (`ToolboxView.svelte` + `crates/sondakit-probes/src/toolbox.rs` + SQLite schema v3 `tool_runs` table), allowing both everyday users and IT technicians to run atomic diagnostic tools independently of the full cascade while persisting every result to History.

## Implemented Tools
1. **Printer on IP (`printer_ip` + `printer_raw_test`)**: TCP 9100/631/80/443 reachability, RFC 3805 SNMP Printer MIB (`-2`/`-3` safe), Embedded Web UI link, and explicit RAW test page sender.
2. **AF_INET vs AF_INET6 Dual-Stack (`dual_stack`)**: Independent IPv4 and IPv6 TCP 443 sockets exposing Happy Eyeballs masking.
3. **Binary Path MTU (DF) Finder (`pmtud`)**: Exact 1500 → 1200 byte non-fragmented Path MTU binary search (Windows native `IcmpSendEcho` with honest Android sandbox notice).
4. **DNS Comparison (`dns_compare`)**: System DNS vs `1.1.1.1`, RFC 9460 Type 65 (`HTTPS`) records, and Firefox DoH canary.
5. **Connection Quality (`connection_quality` — `[NÁVRH NAVÍC]`)**: Multi-sample TCP handshake min/avg/max latency, jitter, and packet loss % with explicit honest caveat.
6. **Wake-on-LAN (`wol`)**: RFC-standard 102-byte UDP/9 magic packet (`6×0xFF + 16×MAC`) with strict MAC validation.
7. **`hosts` File, System `PATH` & SMB TCP/445 (`hosts_path_smb` — `[NÁVRH NAVÍC]`)**: Detects non-localhost `hosts` domain overrides, duplicate/missing `PATH` directories, and optional NAS/server SMB port 445 reachability.
8. **Occupied Ports & TCP Socket Table (`ports_pid`)**: Per-PID `TIME_WAIT` / `CLOSE_WAIT` / `LISTEN` table inspector.
9. **Pending Reboot (5-source) & Storage Quick Check (`pending_reboot`)**: Standalone Windows servicing & free disk check.

## Automated Verification
- Rust workspace tests: WoL 102-byte magic packet + invalid MAC rejection, `hosts` override parser ignoring comments/localhost, `PATH` duplicate/missing audit, latency/jitter/loss calculation, SQLite v3 `tool_runs` roundtrip.
- Clippy (`-D warnings`), `svelte-check`, Vitest, Vite build, and GitHub Actions CI.

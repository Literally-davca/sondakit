# Sondakit Security & Safety Architecture

## Guarantees (Never Violated)

1. **Zero telemetry, zero analytics, zero phone-home:** Sondakit runs completely locally. No accounts, no tracking, no background network calls.
2. **Zero plugins, zero third-party installs:** All probes and OS adapters are compiled natively into Sondakit. Sondakit never downloads or installs third-party drivers, runtimes, or plugins.
3. **Standard user by default:** Sondakit never runs permanently as Administrator. On Windows, privilege elevation (UAC) is requested on-demand via an allowlisted short-lived helper only after explicit user confirmation of a `Before -> After` preview.
4. **Hardcoded Repair Safety Gate (`sondakit-safety`):**
   - `RR_NORISK`: non-persistent, zero data-loss risk, immediately audited.
   - `RR_ROLLBACK`: persistent configuration change requiring explicit confirmation, before-state snapshot, persistent SQLite rollback entry surviving reboots, and post-repair verification probe.
   - `RR_NOROLLBACK`: navigated via OS settings (`Settings.Panel` on Android, IT navigation on domain/MDM-managed machines, or hardware warning banner).
5. **Hardcoded Forbidden Anti-Patterns:** Blocked at compile/runtime in `sondakit-safety` (never blindly delete CBS `RebootPending`, never wipe corporate PAC scripts, never disable TLS validation, never run `fsck` on mounted/dying disks, never claim overheating solely from Event ID 37, never disable Fast Startup without prior Restart test).
6. **USB Zero-Trace Portable Mode:** When `sondakit.portable` exists next to `Sondakit.exe`, SQLite storage and WebView2 user-data cache stay strictly inside `./data/` next to the executable.

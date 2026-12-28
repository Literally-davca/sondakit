# Security & Safety Model

Sondakit is built on an **evidence-first, least-privilege, zero-telemetry** architecture.

## What Sondakit NEVER Does

1. **Zero Telemetry / Zero Phone-Home**: Sondakit has no analytics SDKs, no crash uploaders, no user accounts, no cloud backend, and makes zero background network calls. The optional GitHub release version check runs **only** when the user explicitly clicks the button.
2. **Never Runs as Administrator by Default**: All diagnostics run under a standard user token on Windows (or inside the standard app sandbox on Android). Elevation (Windows UAC) is requested strictly on demand, one-shot, only after the user reviews a `Before -> After` preview and confirms.
3. **Zero External Plugins or Third-Party Installers**: Every diagnostic probe and protocol client (SNMP, DNS, SNTP, NCSI, TCP/ICMP) is compiled directly into the standalone binary. Sondakit never downloads or installs drivers or third-party utilities.
4. **Hardcoded Prohibited Anti-Patterns** (enforced and unit-tested in `crates/sondakit-safety`):
   - Never blindly deletes `CBS\RebootPending` or renames `SoftwareDistribution`.
   - Never applies destructive TCP hacks (`tcp_tw_recycle`, lowering `tcp_fin_timeout`, shrinking `tcp_max_tw_buckets`).
   - Never wipes corporate/MDM PAC proxy scripts (managed devices degrade policy repairs to IT-ready navigation).
   - Never disables TLS certificate validation (`verify=False`) or installs untrusted root CAs.
   - Never runs `fsck` or `chkdsk /r` on mounted volumes or failing drives.
   - Never diagnoses overheating solely from raw Event ID 37 counts.
   - Never disables Windows Fast Startup without a prior full Restart diagnostic test.
   - Never weakens PrintNightmare protections (`RpcAuthnLevelPrivacyEnabled=0`, `RestrictDriverInstallationToAdministrators=0`) without explicit informed security-risk confirmation (always prioritizes driverless IPP Everywhere).
5. **Read-Only Technician Import**: Importing an external `.json` report strictly strips all executable `RepairDescriptor` objects in Rust before rendering, making it impossible for an imported report to trigger local system changes.
6. **Default-On Report Anonymization**: Exporting HTML/JSON reports redacts usernames/hostnames, local file paths, serial numbers, public IPv4 addresses, and Wi-Fi SSID/MAC/BSSID identifiers by default, with a mandatory preview before saving.

## Reporting a Vulnerability

Please report security issues responsibly via GitHub Security Advisories or private contact on `https://github.com/Literally-davca/sondakit`.

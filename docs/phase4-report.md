# Sondakit — Phase 4 Report: Android Branch

## Summary

Phase 4 completes the Android diagnostic branch inside the internal Tauri 2 Kotlin plugin (`crates/tauri-plugin-sondakit-android`) and cross-platform probe layer (`crates/sondakit-probes/src/android_net.rs`), adhering strictly to Android 10–17 sandbox constraints with zero fabricated results.

## Implemented Capabilities

1. **Native Android Telemetry (`SondakitAndroidPlugin.kt`)**:
   - `ConnectivityManager` + `NetworkCapabilities` (`TRANSPORT_WIFI`, `CELLULAR`, `VPN`, `ETHERNET`, `NET_CAPABILITY_VALIDATED`, `NET_CAPABILITY_CAPTIVE_PORTAL`, `NET_CAPABILITY_NOT_METERED`).
   - `LinkProperties`: interface name, IPv4/IPv6 link addresses, DNS servers, Private DNS (DoT) status & hostname, HTTP proxy, MTU.
   - `WifiManager` & `WifiInfo` (API 31+ `transportInfo` with fallback): SSID, RSSI dBm, link speed Mbps, strongest same-SSID neighbor from cached `scanResults`, strict sliding-window guard enforcing Android's **4 scans per 2 minutes** throttling limit (`WifiScanThrottleTracker`).
   - Battery health & storage free/total bytes via `BatteryManager` + `StatFs`.
2. **Android 16/17 Runtime Permissions with User Rationale**:
   - Manifest declares `NEARBY_WIFI_DEVICES` (`neverForLocation`) and `ACCESS_LOCAL_NETWORK` (Android 17).
   - UI surfaces clear, honest rationale banner with explicit user-initiated permission buttons (`requestDiagnosticPermission`), degrading cleanly to `DS_INDETERMINATE` if denied.
3. **Navigated Repairs via `Settings.Panel` & System Intents**:
   - Panels mapped cleanly with OEM fallback: `internet`, `wifi`, `volume`, `print`, `dns`, `vpn`, `date`.
4. **Honest Sandbox Boundaries in Cascade**:
   - Windows-only probes (`phase1.ipv4.arp_conflict`, `phase3.mtu.pmtud_blackhole`, `phase3.sockets.tw_cw`, `phase1.eth.eee_duplex`) transparently emit `DS_PASSTHROUGH` with explicit reason rather than guessing.
   - Android connectivity uses direct TCP 443 (`AF_INET` & `AF_INET6`) instead of raw ICMP.

## Automated Verification
- **Rust tests**: 47/47 passed (including `wifi_scan_throttle_enforces_4_scans_per_120_seconds`, `detects_stalled_android_vpn_without_flagging_healthy_vpn`, `detects_blocked_android_private_dns_dot_port_853`, `correlates_android_captive_portal_capability_and_false_no_internet`, and `android_sandbox_cascade_runs_with_honest_limits_and_no_false_alarms`).
- **Clippy**: 0 warnings (`-D warnings`).
- **Frontend**: `svelte-check` 0 errors/0 warnings, Vitest 6/6, Vite build OK.
- **GitHub Actions CI**: Builds and signs `Sondakit-android-arm64-ci.apk` with updated Kotlin plugin & manifest (API 36 `compileSdk`/`targetSdk`).

## Explicitly NOT Verified Automatically
- Multi-version physical Android device / Android Emulator live execution (local Android SDK/emulator is not installed; verified via GitHub Actions Gradle/Kotlin compilation + Rust unit/integration tests + mobile UI screenshots).

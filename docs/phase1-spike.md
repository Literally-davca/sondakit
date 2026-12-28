# Phase 1 — Skeleton & Risk Spike Report

## Summary

Phase 1 delivers the standalone **Sondakit** workspace (`Tauri 2 + Rust + Svelte 5 + TypeScript + SQLite`), Open Workspace OKLCH design system (light/dark, simple/advanced, EN i18n, custom controls), native Windows & Android spike adapters, automated tests, and GitHub Actions CI for Windows installer/portable ZIP and Android APK.

## Verified Results

| Area | Verification Method | Result |
|---|---|---|
| **Rust workspace & unit tests** | `cargo test --workspace` | **15 / 15 passed** across `sondakit-core`, `sondakit-probes`, `sondakit-safety`, `sondakit-storage`, `sondakit-report`, `sondakit-platform` |
| **Windows non-admin native reads** | Live Win32 test on Windows 11 26H2 (`Build 26300.10251`, `PrivilegeLevel::Standard`) | **Passed**: OS version, AC power, **7 network adapters** via Win32 IP Helper (`GetAdaptersAddresses`), **5 System events** via Win32 Event Log (`EvtQuery`/`EvtRender`), non-admin HKLM spike read — zero admin rights, zero shell spawns |
| **SQLite + USB zero-trace portable mode** | Unit tests + live 5s launch smoke test of portable `Sondakit.exe` + `sondakit.portable` | **Passed**: `running_5s=True`, `db_in_usb=True`, `webview2_in_usb=True`, **`localappdata_trace=False`** (caught & fixed Tauri 2 default window creation touching `%LOCALAPPDATA%` by building the window in `setup()` with explicit `.data_directory()`!) |
| **Safety gate & anti-pattern guard** | `sondakit-safety` unit tests | **Passed**: blocks hardcoded forbidden anti-patterns, enforces confirmation & before-snapshot on `RR_ROLLBACK`, enforces IT navigation on domain/MDM-managed machines |
| **Frontend typecheck, tests & regressions** | `npm run check`, `npm test`, `npm run build` | **0 errors, 0 warnings**, **3 / 3 Vitest tests passed** (EN i18n completeness, zero native `<select>`, solid opaque `--surface-popover` regression test in both light & dark tokens) |
| **Windows production builds** | Local `npx tauri build --bundles nsis` + portable ZIP script | **Passed**: NSIS installer `3.25 MiB`, USB portable ZIP `4.06 MiB` with `SHA256SUMS-windows.txt` |
| **UI visual check (Light/Dark, Desktop/Mobile)** | Headless Edge screenshots at `1280x900` and `500x860` | **Passed** (caught & fixed initial narrow-mobile header overflow before sign-off) |
| **GitHub Actions CI (Windows + Android APK)** | Public repo `Literally-davca/sondakit`, run [`52348071701`](https://github.com/Literally-davca/sondakit/actions/runs/52348071701) | **All 3 jobs green**: `Rust & Frontend Tests` (`1m47s`), `Windows Installer & Portable ZIP` (`1m59s`), `Android APK (arm64-v8a)` (`7m23s`, `Sondakit-android-arm64-ci.apk` `14.56 MiB`, signed & zipaligned with `SondakitAndroidPlugin.kt` + `SondakitDiagnosticService.kt`) |

## Spike Findings & Known Risks

1. **Bundle Identifier macOS Warning:** Tauri 2 warns that `org.sondakit.app` ends with `.app`, which conflicts with macOS application bundles later. **Recommendation:** Decide before publishing v1.0 / first public Android release APK whether to rename to `org.sondakit.client` (changing Android `applicationId` after public install breaks in-place upgrades).
2. **Android Local Build vs. CI:** Android SDK/NDK is intentionally not installed locally; the internal Tauri 2 Kotlin plugin (`crates/tauri-plugin-sondakit-android`) compiles and packages `SondakitAndroidPlugin` (`ConnectivityManager`, `BatteryManager`, `Settings.Panel`, `SondakitDiagnosticService` Foreground Service) via GitHub Actions CI (`build-android`).
3. **Windows UAC Interactive Prompt:** On-demand UAC elevation (`ShellExecuteExW("runas")` launching `Sondakit.exe --sondakit-uac-spike ...` with strict allowlist on `HKLM\SOFTWARE\Sondakit\SpikeDemo`) is compiled and gated behind `sondakit-safety`, but the live Windows Secure Desktop UAC prompt requires an interactive user click to confirm.

## Explicitly Unverified (Requires Hardware / User Interaction)

- **Interactive UAC prompt click-through** (`Apply` -> UAC Yes -> non-admin verification -> `Rollback` -> UAC Yes) on David's Windows machine using the portable binary.
- **Real physical Android phone execution** (installing the CI-built `arm64-v8a` APK, verifying `ConnectivityManager` live data, `Settings.Panel` opening, and Foreground Service notification on David's Android device).
- **Clean-machine USB zero-trace test** (running portable ZIP on a second PC and verifying zero leftover files in `%LOCALAPPDATA%`).

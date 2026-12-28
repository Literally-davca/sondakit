# Sondakit — Phase 6 Report: System, Hardware, Audio & Approved Extras

## Summary

Phase 6 completes Phase 5 of the diagnostic cascade (subsystems & hardware) plus **all 7 approved `[NÁVRH NAVÍC]` features** using native non-admin Win32 Registry, Event Log, Power, and FileSystem APIs plus Android battery/storage/permissions telemetry.

## Implemented Capabilities

### Core Source Spec (Phase 5 of Cascade)
- **Fast Startup (`phase5.system.fast_startup`)**: Inspects `HiberbootEnabled`, kernel uptime (`GetTickCount64`), and Kernel-Power Event 45; strictly instructs a full **Restart test first** before disabling Fast Startup.
- **SMART Backblaze 5 & NVMe (`phase5.storage.smart_trend`)**: Evaluates Backblaze 5 (`5, 187, 188, 197, 198`), distinguishes SMART `199` (SATA cable CRC) from dying media, evaluates NVMe critical warning / available spare / media errors, emits red hardware alarm forbidding `fsck`/`chkdsk /r`, and honestly reports `DS_INDETERMINATE` when raw non-admin SMART requires UAC (never fakes healthy SMART, explicitly notes ~23% silent failure caveat).
- **3-Stage Thermal Filter (`phase5.hardware.thermal_filter`)**: Filters out Event 37 during boot (`<= 120s`), battery (`AcOnline == false`), and sustained OEM firmware caps (`>= 3600s`) so only genuine AC post-boot episodic thermal throttling triggers a hardware cooling alert.
- **Audio & Bluetooth (`phase5.audio.profile_check`)**: Inspects `Audiosrv` / `bthserv` services and explains stereo A2DP vs mono HFP/HSP headset profile switching.

### All 7 Approved `[NÁVRH NAVÍC]` Items
1. **Full disk & Windows Update (`phase5.storage.disk_wu`)**: `C:` free GB/%, `%TEMP%` size, `CBS.log` size, `wuauserv` & `BITS` service state (never blindly deletes `SoftwareDistribution`).
2. **Device Manager problem devices (`phase5.hardware.device_manager`)**: Read-only PCI/USB `ConfigFlags` error detection (zero 3rd-party driver installs).
3. **BSOD & unexpected restarts (`phase5.system.bsod_restarts`)**: System Event Log `BugCheck 1001` & `Kernel-Power 41` summary (no minidump parsing in v1).
4. **Slow boot / startup apps (`phase5.system.slow_boot`)**: `HKCU` + `HKLM` `Run` entry count and preview.
5. **Security posture (`phase5.security.posture`)**: Strictly read-only Firewall Domain/Private/Public profiles, Defender service, UEFI Secure Boot status.
6. **Battery & storage overview (`phase5.hardware.battery_storage`)**: Windows `GetSystemPowerStatus` + Android battery health/percent & `StatFs` storage overview.
7. **Camera & microphone privacy (`phase5.privacy.camera_mic`)**: Reads Windows `CapabilityAccessManager\ConsentStore\webcam` & `microphone` global toggles AND detects apps currently holding `LastUsedTimeStop == 0`.

## Automated Verification
- Rust tests verify Backblaze 5 dying drive (red alarm, forbids `fsck`), SMART 199 cable-only distinction, 3-stage thermal filter rejecting boot/battery/OEM-cap false positives while confirming real AC overheating, Fast Startup restart-first rule, and live non-admin Windows 11 system/HW snapshot.
- Clippy (`-D warnings`), `svelte-check`, Vitest, Vite build, and GitHub Actions CI.

## Explicitly NOT Verified Automatically
- Raw UAC-elevated SMART/NVMe IOCTL on a physically dying HDD/SSD or physically overheating laptop under thermal load (verified via deterministic fixture unit tests and live non-admin Windows 11 reads).

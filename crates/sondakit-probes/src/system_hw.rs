use serde::{Deserialize, Serialize};
use sondakit_core::DiagnosisStatus;

/// Backblaze 5 critical SMART attributes (5, 187, 188, 197, 198) + 199 (SATA cable CRC) + NVMe health.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartNvmeDriveInput {
    pub model: String,
    pub smart_05_reallocated: u64,
    pub smart_187_uncorrectable: u64,
    pub smart_188_command_timeout: u64,
    pub smart_197_pending_sectors: u64,
    pub smart_198_offline_uncorrectable: u64,
    pub smart_199_crc_errors: u64,
    pub nvme_critical_warning: u8,
    pub nvme_available_spare_pct: Option<u8>,
    pub nvme_percentage_used: Option<u8>,
    pub nvme_media_errors: u64,
    pub temperature_c: Option<f64>,
    pub telemetry_available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageHealthVerdict {
    Healthy,
    CableErrorOnly,
    HardwareFailureRiskNoFsck,
    ElevationRequiredOrUnavailable,
}

/// Evaluates SMART Backblaze 5 + SMART 199 (cable) + NVMe health log.
/// NEVER recommends fsck/chkdsk /r on failing drives; explicitly notes ~23% silent failure caveat.
pub fn evaluate_smart_nvme(
    input: &SmartNvmeDriveInput,
) -> (DiagnosisStatus, StorageHealthVerdict, String) {
    if !input.telemetry_available {
        return (
            DiagnosisStatus::Indeterminate,
            StorageHealthVerdict::ElevationRequiredOrUnavailable,
            format!(
                "Raw SMART/NVMe telemetry for '{}' requires on-demand UAC elevation (not faked). Note: ~23% of failing drives show no SMART warning prior to failure — keep regular backups.",
                input.model
            ),
        );
    }

    let backblaze_sum = input
        .smart_05_reallocated
        .saturating_add(input.smart_187_uncorrectable)
        .saturating_add(input.smart_188_command_timeout)
        .saturating_add(input.smart_197_pending_sectors)
        .saturating_add(input.smart_198_offline_uncorrectable);

    let nvme_critical = input.nvme_critical_warning != 0
        || input.nvme_media_errors > 0
        || input
            .nvme_available_spare_pct
            .map(|s| s < 10)
            .unwrap_or(false)
        || input.nvme_percentage_used.map(|u| u >= 95).unwrap_or(false);

    if backblaze_sum > 0 || nvme_critical {
        return (
            DiagnosisStatus::Confirmed,
            StorageHealthVerdict::HardwareFailureRiskNoFsck,
            format!(
                "CRITICAL storage wear/failure indicators on '{}' (Backblaze-5 total={backblaze_sum}, NVMe critical_warning={}, media_errors={}). Back up data IMMEDIATELY and DO NOT run fsck or chkdsk /r.",
                input.model, input.nvme_critical_warning, input.nvme_media_errors
            ),
        );
    }

    if input.smart_199_crc_errors > 0 {
        return (
            DiagnosisStatus::Confirmed,
            StorageHealthVerdict::CableErrorOnly,
            format!(
                "SMART 199 UDMA CRC errors ({}) on '{}' indicate a loose/faulty SATA cable or port — not necessarily a dying disk. Reseat or replace the SATA cable.",
                input.smart_199_crc_errors, input.model
            ),
        );
    }

    if let Some(temp) = input.temperature_c {
        if temp >= 70.0 {
            return (
                DiagnosisStatus::Confirmed,
                StorageHealthVerdict::HardwareFailureRiskNoFsck,
                format!(
                    "Drive '{}' is hot ({temp:.0} °C). Improve airflow/cooling; sustained heat shortens SSD life and throttles speed.",
                    input.model
                ),
            );
        }
    }

    (
        DiagnosisStatus::Rejected,
        StorageHealthVerdict::Healthy,
        format!(
            "SMART/NVMe counters on '{}' are clean (Backblaze-5 = 0). Note: ~23% of drives fail without prior SMART alerts.",
            input.model
        ),
    )
}

/// 3-Stage Thermal Throttling False-Positive Filter (Kernel-Processor-Power Event 37 + Event 105).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThermalEventSample {
    pub uptime_at_event_secs: u64,
    pub ac_online: bool,        // From Kernel-Power Event 105 correlation
    pub cap_duration_secs: u64, // From Event 37 CapDurationInSeconds
}

/// Strictly implements the 3-stage thermal filter:
/// 1. Ignores Event 37 during boot window (<= 120s uptime).
/// 2. Ignores Event 37 while on battery (`ac_online == false` -> power policy, NOT overheating).
/// 3. Ignores sustained OEM firmware power caps (`cap_duration_secs >= 3600`).
///
/// Only confirms real thermal throttling when post-boot AC events with episodic cap (< 3600s) occur!
pub fn evaluate_thermal_3_stage(events: &[ThermalEventSample]) -> (DiagnosisStatus, usize, String) {
    let mut genuine_thermal = 0usize;
    let mut filtered_boot = 0usize;
    let mut filtered_battery = 0usize;
    let mut filtered_oem_cap = 0usize;

    for ev in events {
        if ev.uptime_at_event_secs <= 120 {
            filtered_boot += 1;
            continue;
        }
        if !ev.ac_online {
            filtered_battery += 1;
            continue;
        }
        if ev.cap_duration_secs >= 3600 {
            filtered_oem_cap += 1;
            continue;
        }
        genuine_thermal += 1;
    }

    if genuine_thermal >= 2 {
        return (
            DiagnosisStatus::Confirmed,
            genuine_thermal,
            format!(
                "Thermal throttling confirmed: {genuine_thermal} post-boot AC Event 37 occurrences with episodic duration (<3600s) (filtered: {filtered_boot} boot, {filtered_battery} battery, {filtered_oem_cap} OEM cap). Clean cooling vents/fans; hardware cooling issue."
            ),
        );
    }

    (
        DiagnosisStatus::Rejected,
        genuine_thermal,
        format!(
            "No confirmed overheating ({} raw Event 37 sample(s); filtered: {filtered_boot} boot, {filtered_battery} battery, {filtered_oem_cap} OEM cap).",
            events.len()
        ),
    )
}

/// Fast Startup (`HiberbootEnabled`) evaluator — NEVER recommends disabling without prior Restart test.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FastStartupInput {
    pub hiberboot_enabled: bool,
    pub uptime_hours: f64,
    pub event_45_hiberfile_failures: usize,
}

pub fn evaluate_fast_startup(input: &FastStartupInput) -> (DiagnosisStatus, String) {
    if input.event_45_hiberfile_failures > 0 {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "Fast Startup / hibernation failure (Event 45 count={}). First test with Start -> Power -> Restart before considering disabling HiberbootEnabled."
            , input.event_45_hiberfile_failures),
        );
    }
    if input.hiberboot_enabled && input.uptime_hours >= 168.0 {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "Fast Startup is enabled and kernel uptime is {:.1} hours (>7 days) because Shut down hibernates the kernel. Run a full Start -> Power -> Restart first to clear stale driver/kernel state.",
                input.uptime_hours
            ),
        );
    }
    (
        DiagnosisStatus::Rejected,
        format!(
            "Fast Startup status healthy (HiberbootEnabled={}, kernel uptime={:.1} h).",
            input.hiberboot_enabled, input.uptime_hours
        ),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskAndUpdateInput {
    pub system_drive_free_gb: f64,
    pub system_drive_total_gb: f64,
    pub temp_dir_mb: f64,
    pub cbs_log_mb: f64,
    pub wuauserv_disabled: bool,
    pub bits_disabled: bool,
}

pub fn evaluate_disk_and_wu(input: &DiskAndUpdateInput) -> (DiagnosisStatus, String) {
    let free_pct = if input.system_drive_total_gb > 0.0 {
        (input.system_drive_free_gb / input.system_drive_total_gb) * 100.0
    } else {
        100.0
    };
    if input.system_drive_free_gb < 10.0 || free_pct < 8.0 {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "System drive critically low on space: {:.1} GB free ({:.1}% of {:.0} GB; Temp={:.0} MB, CBS.log={:.0} MB). Free space before updates or repairs.",
                input.system_drive_free_gb, free_pct, input.system_drive_total_gb, input.temp_dir_mb, input.cbs_log_mb
            ),
        );
    }
    if input.wuauserv_disabled || input.bits_disabled {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "Windows Update service disabled (wuauserv_disabled={}, bits_disabled={}). Re-enable services instead of blindly deleting SoftwareDistribution.",
                input.wuauserv_disabled, input.bits_disabled
            ),
        );
    }
    (
        DiagnosisStatus::Rejected,
        format!(
            "System drive space OK ({:.1} GB / {:.0} GB free, {:.1}%) and Windows Update services enabled.",
            input.system_drive_free_gb, input.system_drive_total_gb, free_pct
        ),
    )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsSystemHwSnapshot {
    pub fast_startup: FastStartupInput,
    pub disk_and_wu: DiskAndUpdateInput,
    pub smart_drives: Vec<SmartNvmeDriveInput>,
    pub thermal_events: Vec<ThermalEventSample>,
    pub bsod_bugcheck_1001_count: usize,
    pub unexpected_power_41_count: usize,
    pub startup_items_count: usize,
    pub startup_items_preview: Vec<String>,
    pub firewall_domain_enabled: bool,
    pub firewall_private_enabled: bool,
    pub firewall_public_enabled: bool,
    pub defender_service_enabled: bool,
    pub secure_boot_enabled: Option<bool>,
    pub audio_service_enabled: bool,
    pub bluetooth_service_enabled: bool,
    pub camera_global_allowed: Option<bool>,
    pub mic_global_allowed: Option<bool>,
    pub camera_active_apps: Vec<String>,
    pub mic_active_apps: Vec<String>,
    pub problem_devices_count: usize,
    pub problem_devices_preview: Vec<String>,
    pub battery_present: bool,
    pub battery_percent: Option<u8>,
    #[serde(default)]
    pub battery_charging: Option<bool>,
    #[serde(default)]
    pub battery_minutes_remaining: Option<u32>,
    #[serde(default)]
    pub battery_wear_percent: Option<f64>,
    #[serde(default)]
    pub startup_items_detailed: Vec<StartupItem>,
    #[serde(default)]
    pub defender_realtime_enabled: Option<bool>,
    #[serde(default)]
    pub bitlocker_system_drive: Option<bool>,
    #[serde(default)]
    pub backup_configured: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartupItem {
    pub name: String,
    pub source: String,
    pub impact: String,
}

pub fn evaluate_bsod_restarts(snap: &WindowsSystemHwSnapshot) -> (DiagnosisStatus, String) {
    if snap.bsod_bugcheck_1001_count > 0 || snap.unexpected_power_41_count > 0 {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "Detected {} BSOD BugCheck (Event 1001) and {} unexpected Kernel-Power 41 restart(s) in recent System log (minidump parsing not performed in v1).",
                snap.bsod_bugcheck_1001_count, snap.unexpected_power_41_count
            ),
        );
    }
    (
        DiagnosisStatus::Rejected,
        "No recent BSOD (BugCheck 1001) or unexpected Kernel-Power 41 events in inspected System log.".into(),
    )
}

pub fn evaluate_slow_boot(snap: &WindowsSystemHwSnapshot) -> (DiagnosisStatus, String) {
    let high_impact = snap
        .startup_items_detailed
        .iter()
        .filter(|i| i.impact == "high")
        .count();
    if high_impact >= 4 {
        let names: Vec<&str> = snap
            .startup_items_detailed
            .iter()
            .filter(|i| i.impact == "high")
            .take(5)
            .map(|i| i.name.as_str())
            .collect();
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "{high_impact} high-impact startup apps ({}) delay sign-in. Start here: disable the ones you do not need at boot in Task Manager > Startup.",
                names.join(", ")
            ),
        );
    }
    if snap.startup_items_count >= 12 {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "High startup app count ({} Run entries) can significantly delay Windows sign-in and desktop readiness.",
                snap.startup_items_count
            ),
        );
    }
    (
        DiagnosisStatus::Rejected,
        format!(
            "Startup app count is reasonable ({} Run entries).",
            snap.startup_items_count
        ),
    )
}

pub fn evaluate_security_posture(snap: &WindowsSystemHwSnapshot) -> (DiagnosisStatus, String) {
    let mut issues = Vec::new();
    if !snap.firewall_domain_enabled
        || !snap.firewall_private_enabled
        || !snap.firewall_public_enabled
    {
        issues.push(format!(
            "Windows Firewall profile disabled (Domain={}, Private={}, Public={})",
            snap.firewall_domain_enabled,
            snap.firewall_private_enabled,
            snap.firewall_public_enabled
        ));
    }
    if !snap.defender_service_enabled {
        issues.push(
            "Windows Defender service appears disabled (verify 3rd-party AV is active)".into(),
        );
    }
    if snap.defender_realtime_enabled == Some(false) {
        issues.push("Defender real-time protection is turned off".into());
    }
    if snap.bitlocker_system_drive == Some(false) {
        issues.push("BitLocker/device encryption is off for the system drive".into());
    }
    if snap.secure_boot_enabled == Some(false) {
        issues.push("UEFI Secure Boot is disabled".into());
    }
    if !issues.is_empty() {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "Security posture notice (read-only): {}.",
                issues.join("; ")
            ),
        );
    }
    (
        DiagnosisStatus::Rejected,
        "Firewall profiles, Defender real-time protection, disk encryption and Secure Boot look healthy (read-only check).".into(),
    )
}

pub fn evaluate_camera_mic(snap: &WindowsSystemHwSnapshot) -> (DiagnosisStatus, String) {
    if snap.camera_global_allowed == Some(false) || snap.mic_global_allowed == Some(false) {
        return (
            DiagnosisStatus::Confirmed,
            format!(
                "Windows privacy toggle blocks hardware access (camera_allowed={:?}, mic_allowed={:?}).",
                snap.camera_global_allowed, snap.mic_global_allowed
            ),
        );
    }
    if !snap.camera_active_apps.is_empty() || !snap.mic_active_apps.is_empty() {
        return (
            DiagnosisStatus::Rejected,
            format!(
                "Permissions allowed. Currently active: camera=[{}], mic=[{}].",
                snap.camera_active_apps.join(", "),
                snap.mic_active_apps.join(", ")
            ),
        );
    }
    (
        DiagnosisStatus::Rejected,
        "Camera and microphone privacy permissions are allowed and no app is exclusively locking them.".into(),
    )
}

pub fn evaluate_audio_bluetooth(snap: &WindowsSystemHwSnapshot) -> (DiagnosisStatus, String) {
    if !snap.audio_service_enabled {
        return (
            DiagnosisStatus::Confirmed,
            "Windows Audio service (Audiosrv) is disabled; no sound playback or capture can work."
                .into(),
        );
    }
    (
        DiagnosisStatus::Rejected,
        format!(
            "Windows Audio service enabled (Bluetooth service={}). Tip: if Bluetooth headphone audio drops to mono during calls, Windows switched from stereo A2DP to Hands-Free HFP/HSP to use the headset mic.",
            snap.bluetooth_service_enabled
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_nvme_distinguishes_healthy_dying_and_sata_cable_errors_without_fsck() {
        let healthy = SmartNvmeDriveInput {
            model: "Samsung 990 Pro".into(),
            telemetry_available: true,
            nvme_available_spare_pct: Some(100),
            nvme_percentage_used: Some(4),
            ..Default::default()
        };
        let (st, v, _) = evaluate_smart_nvme(&healthy);
        assert_eq!(st, DiagnosisStatus::Rejected);
        assert_eq!(v, StorageHealthVerdict::Healthy);

        let dying = SmartNvmeDriveInput {
            model: "WD Blue 2TB".into(),
            telemetry_available: true,
            smart_197_pending_sectors: 8,
            ..Default::default()
        };
        let (st, v, msg) = evaluate_smart_nvme(&dying);
        assert_eq!(st, DiagnosisStatus::Confirmed);
        assert_eq!(v, StorageHealthVerdict::HardwareFailureRiskNoFsck);
        assert!(msg.contains("DO NOT run fsck"));

        let cable = SmartNvmeDriveInput {
            model: "Crucial MX500".into(),
            telemetry_available: true,
            smart_199_crc_errors: 14,
            ..Default::default()
        };
        let (st, v, _) = evaluate_smart_nvme(&cable);
        assert_eq!(st, DiagnosisStatus::Confirmed);
        assert_eq!(v, StorageHealthVerdict::CableErrorOnly);
    }

    #[test]
    fn thermal_3_stage_filter_rejects_boot_battery_and_oem_cap_false_positives() {
        let false_alarms = vec![
            ThermalEventSample {
                uptime_at_event_secs: 45,
                ac_online: true,
                cap_duration_secs: 30,
            }, // boot
            ThermalEventSample {
                uptime_at_event_secs: 900,
                ac_online: false,
                cap_duration_secs: 60,
            }, // battery
            ThermalEventSample {
                uptime_at_event_secs: 1800,
                ac_online: true,
                cap_duration_secs: 7200,
            }, // OEM cap >= 3600s
        ];
        let (st, genuine, _) = evaluate_thermal_3_stage(&false_alarms);
        assert_eq!(st, DiagnosisStatus::Rejected);
        assert_eq!(genuine, 0);

        let real_overheat = vec![
            ThermalEventSample {
                uptime_at_event_secs: 1200,
                ac_online: true,
                cap_duration_secs: 90,
            },
            ThermalEventSample {
                uptime_at_event_secs: 1500,
                ac_online: true,
                cap_duration_secs: 140,
            },
        ];
        let (st, genuine, _) = evaluate_thermal_3_stage(&real_overheat);
        assert_eq!(st, DiagnosisStatus::Confirmed);
        assert_eq!(genuine, 2);
    }

    #[test]
    fn fast_startup_requires_restart_test_before_disabling() {
        let stale = FastStartupInput {
            hiberboot_enabled: true,
            uptime_hours: 210.0,
            event_45_hiberfile_failures: 0,
        };
        let (st, msg) = evaluate_fast_startup(&stale);
        assert_eq!(st, DiagnosisStatus::Confirmed);
        assert!(msg.contains("Restart first"));
    }
}

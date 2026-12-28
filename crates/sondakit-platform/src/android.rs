use chrono::Utc;
use sondakit_core::{
    EnvironmentContext, ManagementMode, NetworkAdapterSummary, PendingRebootDetails, PlatformKind,
    PlatformLimitNotice, PowerSource, PowerStatus, PrivilegeLevel, StorageMode, SystemEventEntry,
};

use crate::{PlatformAdapter, PlatformError, UacSpikeOutcome, UacSpikeStatus};

/// Android native adapter.
/// Live ConnectivityManager, WifiManager, BatteryManager, Settings.Panel, and ForegroundService
/// calls are provided via the internal Tauri 2 Kotlin plugin (`SondakitAndroidPlugin.kt`)
/// and merged into the UI/core bridge.
pub struct AndroidAdapter;

impl PlatformAdapter for AndroidAdapter {
    fn platform_kind(&self) -> PlatformKind {
        PlatformKind::Android
    }

    fn collect_environment(
        &self,
        storage_mode: StorageMode,
        data_directory: String,
    ) -> Result<EnvironmentContext, PlatformError> {
        Ok(EnvironmentContext {
            platform: PlatformKind::Android,
            os_name: "Android".to_string(),
            os_version: "Android 10+ (API 29+)".to_string(),
            architecture: std::env::consts::ARCH.to_string(),
            hostname_redacted: "android-device".to_string(),
            privilege_level: PrivilegeLevel::Sandboxed,
            power: PowerStatus {
                source: PowerSource::Battery,
                battery_percent: None,
                charging: None,
            },
            management_mode: ManagementMode::Unknown,
            storage_mode,
            data_directory,
            platform_limits: android_sandbox_limits(),
            collected_at: Utc::now(),
        })
    }

    fn read_network_interfaces(&self) -> Result<Vec<NetworkAdapterSummary>, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Android,
            feature: "rust_direct_network_read_use_kotlin_connectivity_manager",
        })
    }

    fn read_recent_system_events(
        &self,
        _limit: usize,
    ) -> Result<Vec<SystemEventEntry>, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Android,
            feature: "system_event_log_sandboxed_on_android",
        })
    }

    fn read_uac_spike_status(&self) -> Result<UacSpikeStatus, PlatformError> {
        Ok(UacSpikeStatus {
            supported: false,
            registry_path: String::new(),
            value_name: String::new(),
            current_state: "android_uses_settings_panel".to_string(),
            requires_uac: false,
        })
    }

    fn execute_uac_spike(&self, _action: &str) -> Result<UacSpikeOutcome, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Android,
            feature: "windows_uac_escalation",
        })
    }

    fn read_pending_reboot(&self) -> Result<PendingRebootDetails, PlatformError> {
        Ok(PendingRebootDetails {
            supported: false,
            pending: false,
            sources_triggered: vec![],
            checked_sources: vec![],
        })
    }

    fn open_os_settings(&self, _target: &str) -> Result<String, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Android,
            feature: "use_kotlin_settings_panel_bridge",
        })
    }

    fn collect_network_diagnostics(
        &self,
        _management_mode: ManagementMode,
        _recent_events: &[SystemEventEntry],
        _adapters: &[NetworkAdapterSummary],
    ) -> Result<crate::WindowsNetworkSnapshot, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Android,
            feature: "windows_network_snapshot",
        })
    }

    fn send_icmp_df_probe(
        &self,
        _target: std::net::Ipv4Addr,
        _payload_bytes: u16,
        _timeout: std::time::Duration,
    ) -> Result<bool, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Android,
            feature: "android_raw_icmp_df_sandboxed",
        })
    }

    fn flush_dns_cache(&self) -> Result<String, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Android,
            feature: "android_dns_flush_requires_settings_panel",
        })
    }

    fn open_external_url(&self, _url: &str) -> Result<String, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Android,
            feature: "use_android_intent",
        })
    }

    fn collect_printer_diagnostics(
        &self,
        _recent_events: &[SystemEventEntry],
    ) -> Result<sondakit_probes::printer::WindowsPrinterAuditInput, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Android,
            feature: "windows_print_spooler_use_android_nsd",
        })
    }

    fn collect_system_hw_diagnostics(
        &self,
        _recent_events: &[SystemEventEntry],
    ) -> Result<sondakit_probes::system_hw::WindowsSystemHwSnapshot, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Android,
            feature: "windows_system_hw_use_android_snapshot",
        })
    }
}

pub fn android_sandbox_limits() -> Vec<PlatformLimitNotice> {
    vec![
        PlatformLimitNotice {
            code: "android.arp_blocked".to_string(),
            title_key: "limits.android.arp.title".to_string(),
            detail_key: "limits.android.arp.detail".to_string(),
        },
        PlatformLimitNotice {
            code: "android.wifi_scan_throttled".to_string(),
            title_key: "limits.android.wifiThrottle.title".to_string(),
            detail_key: "limits.android.wifiThrottle.detail".to_string(),
        },
        PlatformLimitNotice {
            code: "android.settings_panel_only".to_string(),
            title_key: "limits.android.settingsPanel.title".to_string(),
            detail_key: "limits.android.settingsPanel.detail".to_string(),
        },
    ]
}

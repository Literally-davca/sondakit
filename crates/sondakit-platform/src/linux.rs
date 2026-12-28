use sondakit_core::{
    EnvironmentContext, NetworkAdapterSummary, PendingRebootDetails, PlatformKind, StorageMode,
    SystemEventEntry,
};

use crate::{PlatformAdapter, PlatformError, UacSpikeOutcome, UacSpikeStatus};

/// Stub adapter for future Linux support (rtnetlink, sysfs, polkit, journalctl, CUPS).
/// Explicitly reports unsupported instead of fabricating results.
pub struct LinuxStubAdapter;

impl PlatformAdapter for LinuxStubAdapter {
    fn platform_kind(&self) -> PlatformKind {
        PlatformKind::Linux
    }

    fn collect_environment(
        &self,
        _storage_mode: StorageMode,
        _data_directory: String,
    ) -> Result<EnvironmentContext, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Linux,
            feature: "environment_inspection",
        })
    }

    fn read_network_interfaces(&self) -> Result<Vec<NetworkAdapterSummary>, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Linux,
            feature: "network_interface_inspection",
        })
    }

    fn read_recent_system_events(
        &self,
        _limit: usize,
    ) -> Result<Vec<SystemEventEntry>, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Linux,
            feature: "system_event_log",
        })
    }

    fn read_uac_spike_status(&self) -> Result<UacSpikeStatus, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Linux,
            feature: "uac_elevation",
        })
    }

    fn execute_uac_spike(&self, _action: &str) -> Result<UacSpikeOutcome, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Linux,
            feature: "uac_elevation",
        })
    }

    fn read_pending_reboot(&self) -> Result<PendingRebootDetails, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Linux,
            feature: "pending_reboot_inspection",
        })
    }

    fn open_os_settings(&self, _target: &str) -> Result<String, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Linux,
            feature: "os_settings_navigation",
        })
    }

    fn collect_network_diagnostics(
        &self,
        _management_mode: sondakit_core::ManagementMode,
        _recent_events: &[SystemEventEntry],
        _adapters: &[NetworkAdapterSummary],
    ) -> Result<crate::WindowsNetworkSnapshot, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Linux,
            feature: "network_diagnostics",
        })
    }

    fn send_icmp_df_probe(
        &self,
        _target: std::net::Ipv4Addr,
        _payload_bytes: u16,
        _timeout: std::time::Duration,
    ) -> Result<bool, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Linux,
            feature: "icmp_df_probe",
        })
    }

    fn flush_dns_cache(&self) -> Result<String, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Linux,
            feature: "dns_flush",
        })
    }

    fn open_external_url(&self, _url: &str) -> Result<String, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Linux,
            feature: "open_external_url",
        })
    }

    fn collect_printer_diagnostics(
        &self,
        _recent_events: &[SystemEventEntry],
    ) -> Result<sondakit_probes::printer::WindowsPrinterAuditInput, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Linux,
            feature: "printer_diagnostics",
        })
    }

    fn collect_system_hw_diagnostics(
        &self,
        _recent_events: &[SystemEventEntry],
    ) -> Result<sondakit_probes::system_hw::WindowsSystemHwSnapshot, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::Linux,
            feature: "system_hw_diagnostics",
        })
    }
}

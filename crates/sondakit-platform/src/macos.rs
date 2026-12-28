use sondakit_core::{
    EnvironmentContext, NetworkAdapterSummary, PendingRebootDetails, PlatformKind, StorageMode,
    SystemEventEntry,
};

use crate::{PlatformAdapter, PlatformError, UacSpikeOutcome, UacSpikeStatus};

/// Stub adapter for future macOS support (CoreWLAN, SMAppService, scutil, CUPS).
/// Explicitly reports unsupported instead of fabricating results.
pub struct MacOsStubAdapter;

impl PlatformAdapter for MacOsStubAdapter {
    fn platform_kind(&self) -> PlatformKind {
        PlatformKind::MacOs
    }

    fn collect_environment(
        &self,
        _storage_mode: StorageMode,
        _data_directory: String,
    ) -> Result<EnvironmentContext, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::MacOs,
            feature: "environment_inspection",
        })
    }

    fn read_network_interfaces(&self) -> Result<Vec<NetworkAdapterSummary>, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::MacOs,
            feature: "network_interface_inspection",
        })
    }

    fn read_recent_system_events(
        &self,
        _limit: usize,
    ) -> Result<Vec<SystemEventEntry>, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::MacOs,
            feature: "system_event_log",
        })
    }

    fn read_uac_spike_status(&self) -> Result<UacSpikeStatus, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::MacOs,
            feature: "uac_elevation",
        })
    }

    fn execute_uac_spike(&self, _action: &str) -> Result<UacSpikeOutcome, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::MacOs,
            feature: "uac_elevation",
        })
    }

    fn read_pending_reboot(&self) -> Result<PendingRebootDetails, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::MacOs,
            feature: "pending_reboot_inspection",
        })
    }

    fn open_os_settings(&self, _target: &str) -> Result<String, PlatformError> {
        Err(PlatformError::Unsupported {
            platform: PlatformKind::MacOs,
            feature: "os_settings_navigation",
        })
    }
}

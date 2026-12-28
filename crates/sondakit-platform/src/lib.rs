use std::net::Ipv4Addr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sondakit_core::{
    EnvironmentContext, ManagementMode, NetworkAdapterSummary, PendingRebootDetails, PlatformKind,
    StorageMode, SystemEventEntry,
};
use sondakit_probes::filters::{
    EthernetLinkInput, ProxyStateInput, TcpSocketEntry, VpnKillSwitchInput, WifiStickyInput,
};
use thiserror::Error;

pub mod android;
pub mod linux;
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;
#[cfg(target_os = "windows")]
pub mod windows_net;
#[cfg(target_os = "windows")]
pub mod windows_printer;
#[cfg(target_os = "windows")]
pub mod windows_sys;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArpConflictSnapshot {
    pub conflict_detected: bool,
    pub event_4199_count: usize,
    pub arp_table_entries: usize,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsTrustSnapshot {
    pub root_ca_count: usize,
    pub llmnr_enabled: bool,
    pub w32time_type: String,
    pub w32time_server: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsNetworkSnapshot {
    pub wifi: Option<WifiStickyInput>,
    pub ethernet: Option<EthernetLinkInput>,
    pub arp_conflict: ArpConflictSnapshot,
    pub vpn_routes: VpnKillSwitchInput,
    pub proxy: ProxyStateInput,
    pub tcp_sockets: Vec<TcpSocketEntry>,
    pub ephemeral_port_range: usize,
    pub dns_trust: DnsTrustSnapshot,
}

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("{feature} is not supported on {platform:?} yet")]
    Unsupported {
        platform: PlatformKind,
        feature: &'static str,
    },
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("elevation cancelled by user")]
    ElevationCancelled,
    #[error("native OS error: {0}")]
    Native(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UacSpikeStatus {
    pub supported: bool,
    pub registry_path: String,
    pub value_name: String,
    pub current_state: String,
    pub requires_uac: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UacSpikeOutcome {
    pub action: String,
    pub before_state: String,
    pub after_state: String,
    pub elevated_helper_ran: bool,
    pub verified_by_non_admin_read: bool,
    pub message: String,
}

pub trait PlatformAdapter: Send + Sync {
    fn platform_kind(&self) -> PlatformKind;

    fn collect_environment(
        &self,
        storage_mode: StorageMode,
        data_directory: String,
    ) -> Result<EnvironmentContext, PlatformError>;

    fn read_network_interfaces(&self) -> Result<Vec<NetworkAdapterSummary>, PlatformError>;

    fn read_recent_system_events(
        &self,
        limit: usize,
    ) -> Result<Vec<SystemEventEntry>, PlatformError>;

    fn read_uac_spike_status(&self) -> Result<UacSpikeStatus, PlatformError>;

    fn execute_uac_spike(&self, action: &str) -> Result<UacSpikeOutcome, PlatformError>;

    fn read_pending_reboot(&self) -> Result<PendingRebootDetails, PlatformError>;

    fn open_os_settings(&self, target: &str) -> Result<String, PlatformError>;

    fn collect_network_diagnostics(
        &self,
        management_mode: ManagementMode,
        recent_events: &[SystemEventEntry],
        adapters: &[NetworkAdapterSummary],
    ) -> Result<WindowsNetworkSnapshot, PlatformError>;

    fn send_icmp_df_probe(&self, target: Ipv4Addr, payload_bytes: u16, timeout: Duration) -> Result<bool, PlatformError>;

    fn flush_dns_cache(&self) -> Result<String, PlatformError>;

    fn open_external_url(&self, url: &str) -> Result<String, PlatformError>;

    fn collect_printer_diagnostics(
        &self,
        recent_events: &[SystemEventEntry],
    ) -> Result<sondakit_probes::printer::WindowsPrinterAuditInput, PlatformError>;

    fn collect_system_hw_diagnostics(
        &self,
        recent_events: &[SystemEventEntry],
    ) -> Result<sondakit_probes::system_hw::WindowsSystemHwSnapshot, PlatformError>;
}

pub fn create_platform_adapter() -> Box<dyn PlatformAdapter> {
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsAdapter)
    }
    #[cfg(target_os = "android")]
    {
        Box::new(android::AndroidAdapter)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacOsStubAdapter)
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxStubAdapter)
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "android",
        target_os = "macos",
        target_os = "linux"
    )))]
    {
        Box::new(linux::LinuxStubAdapter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_and_linux_stubs_explicitly_return_unsupported() {
        let mac = macos::MacOsStubAdapter;
        let lin = linux::LinuxStubAdapter;

        assert!(matches!(
            mac.read_network_interfaces(),
            Err(PlatformError::Unsupported {
                platform: PlatformKind::MacOs,
                ..
            })
        ));
        assert!(matches!(
            lin.read_recent_system_events(10),
            Err(PlatformError::Unsupported {
                platform: PlatformKind::Linux,
                ..
            })
        ));
    }
}

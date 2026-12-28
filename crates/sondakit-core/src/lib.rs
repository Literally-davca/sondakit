use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformKind {
    Windows,
    Android,
    MacOs,
    Linux,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeLevel {
    Standard,
    Elevated,
    Sandboxed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerSource {
    Ac,
    Battery,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementMode {
    Personal,
    DomainJoined,
    MdmManaged,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageMode {
    Portable,
    Installed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiagnosisStatus {
    #[serde(rename = "DS_CONFIRMED")]
    Confirmed,
    #[serde(rename = "DS_REJECTED")]
    Rejected,
    #[serde(rename = "DS_INDETERMINATE")]
    Indeterminate,
    #[serde(rename = "DS_PASSTHROUGH")]
    Passthrough,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RepairRisk {
    #[serde(rename = "RR_NORISK")]
    NoRisk,
    #[serde(rename = "RR_ROLLBACK")]
    Rollback,
    #[serde(rename = "RR_NOROLLBACK")]
    NoRollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CascadePhase {
    Phase0Context,
    Phase1PhysicalLink,
    Phase2IpRoutingVpnProxy,
    Phase3Connectivity,
    Phase4NameTimeTrust,
    Phase5SubsystemsHardware,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PowerStatus {
    pub source: PowerSource,
    pub battery_percent: Option<u8>,
    pub charging: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformLimitNotice {
    pub code: String,
    pub title_key: String,
    pub detail_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentContext {
    pub platform: PlatformKind,
    pub os_name: String,
    pub os_version: String,
    pub architecture: String,
    pub hostname_redacted: String,
    pub privilege_level: PrivilegeLevel,
    pub power: PowerStatus,
    pub management_mode: ManagementMode,
    pub storage_mode: StorageMode,
    pub data_directory: String,
    pub platform_limits: Vec<PlatformLimitNotice>,
    pub collected_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkAdapterSummary {
    pub name: String,
    pub description: String,
    pub interface_type: String,
    pub oper_status: String,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub dns_servers: Vec<String>,
    pub mtu: Option<u32>,
    pub dhcp_enabled: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemEventEntry {
    pub channel: String,
    pub provider: String,
    pub event_id: u32,
    pub level: String,
    pub time_created: String,
    pub message_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpikeVerificationSummary {
    pub sqlite_ok: bool,
    pub sqlite_path: String,
    pub sqlite_snapshot_count: u64,
    pub network_read_ok: bool,
    pub network_adapter_count: usize,
    pub network_read_note: String,
    pub event_log_read_ok: bool,
    pub event_log_count: usize,
    pub event_log_note: String,
    pub uac_demo_state: String,
    pub android_bridge_status: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnosis_status_serializes_to_spec_codes() {
        assert_eq!(
            serde_json::to_string(&DiagnosisStatus::Confirmed).unwrap(),
            "\"DS_CONFIRMED\""
        );
        assert_eq!(
            serde_json::to_string(&DiagnosisStatus::Indeterminate).unwrap(),
            "\"DS_INDETERMINATE\""
        );
    }

    #[test]
    fn repair_risk_serializes_to_ndf_codes() {
        assert_eq!(
            serde_json::to_string(&RepairRisk::NoRisk).unwrap(),
            "\"RR_NORISK\""
        );
        assert_eq!(
            serde_json::to_string(&RepairRisk::Rollback).unwrap(),
            "\"RR_ROLLBACK\""
        );
        assert_eq!(
            serde_json::to_string(&RepairRisk::NoRollback).unwrap(),
            "\"RR_NOROLLBACK\""
        );
    }
}

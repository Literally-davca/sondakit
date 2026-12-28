use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub mod cascade;
pub mod catalog;
pub mod diff;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CascadePhase {
    Phase0Context,
    Phase1PhysicalLink,
    Phase2IpRoutingVpnProxy,
    Phase3Connectivity,
    Phase4NameTimeTrust,
    Phase5SubsystemsHardware,
}

impl CascadePhase {
    pub const ALL: [CascadePhase; 6] = [
        CascadePhase::Phase0Context,
        CascadePhase::Phase1PhysicalLink,
        CascadePhase::Phase2IpRoutingVpnProxy,
        CascadePhase::Phase3Connectivity,
        CascadePhase::Phase4NameTimeTrust,
        CascadePhase::Phase5SubsystemsHardware,
    ];

    pub fn index(self) -> usize {
        match self {
            CascadePhase::Phase0Context => 0,
            CascadePhase::Phase1PhysicalLink => 1,
            CascadePhase::Phase2IpRoutingVpnProxy => 2,
            CascadePhase::Phase3Connectivity => 3,
            CascadePhase::Phase4NameTimeTrust => 4,
            CascadePhase::Phase5SubsystemsHardware => 5,
        }
    }

    pub fn label_key(self) -> &'static str {
        match self {
            CascadePhase::Phase0Context => "cascade.phase.0",
            CascadePhase::Phase1PhysicalLink => "cascade.phase.1",
            CascadePhase::Phase2IpRoutingVpnProxy => "cascade.phase.2",
            CascadePhase::Phase3Connectivity => "cascade.phase.3",
            CascadePhase::Phase4NameTimeTrust => "cascade.phase.4",
            CascadePhase::Phase5SubsystemsHardware => "cascade.phase.5",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrequencyTier {
    VeryCommon,
    Common,
    Occasional,
    Rare,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProblemDomain {
    All,
    Network,
    Printer,
    PerformanceDisk,
    AudioBluetooth,
    VpnProxyAuth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhaseState {
    Pending,
    Running,
    Passed,
    Warning,
    RootCause,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    Info,
    Warning,
    Critical,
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
pub struct PendingRebootDetails {
    pub supported: bool,
    pub pending: bool,
    pub sources_triggered: Vec<String>,
    pub checked_sources: Vec<String>,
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
pub struct EvidenceItem {
    pub key: String,
    pub label: String,
    pub value: String,
    /// Optional numeric metric used by Snapshot Diff to detect worsening trends across runs.
    pub numeric_metric: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairDescriptor {
    pub action_id: String,
    pub risk: RepairRisk,
    pub title_key: String,
    pub description_key: String,
    pub affects_managed_policy: bool,
    pub requires_uac: bool,
    pub before_preview: String,
    pub after_preview: String,
    pub android_panel: Option<String>,
    pub navigation_steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogEntry {
    pub id: String,
    pub phase: CascadePhase,
    pub domain: ProblemDomain,
    pub frequency: FrequencyTier,
    pub title_key: String,
    pub cause_key: String,
    pub remediation_key: String,
    pub supported_platforms: Vec<PlatformKind>,
    pub prerequisites: Vec<String>,
    pub blocks_downstream_on_confirm: bool,
    pub repair: Option<RepairDescriptor>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeResult {
    pub probe_id: String,
    pub phase: CascadePhase,
    pub domain: ProblemDomain,
    pub frequency: FrequencyTier,
    pub status: DiagnosisStatus,
    pub severity: FindingSeverity,
    pub title_key: String,
    pub cause_key: String,
    pub remediation_key: String,
    pub indeterminate_reason: Option<String>,
    pub evidence: Vec<EvidenceItem>,
    pub repair: Option<RepairDescriptor>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhaseExecution {
    pub phase: CascadePhase,
    pub label_key: String,
    pub state: PhaseState,
    pub skip_reason: Option<String>,
    pub results: Vec<ProbeResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    FullCascade,
    ProblemPicker,
    DemoShortCircuit,
    DemoHealthy,
    DemoWorseningTrend,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunSummaryCounts {
    pub confirmed: usize,
    pub rejected: usize,
    pub indeterminate: usize,
    pub passthrough: usize,
    pub skipped_phases: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CascadeProgress {
    pub completed_checks: usize,
    pub total_checks: usize,
    pub phase: CascadePhase,
    pub label_key: String,
    pub probe_id: String,
    pub elapsed_ms: u64,
    pub estimated_remaining_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CascadeRun {
    pub id: String,
    pub started_at: DateTime<Utc>,
    pub completed_at: DateTime<Utc>,
    pub mode: RunMode,
    pub target_domain: ProblemDomain,
    pub environment: EnvironmentContext,
    pub phases: Vec<PhaseExecution>,
    pub root_cause_probe_id: Option<String>,
    pub summary: RunSummaryCounts,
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
        assert_eq!(
            serde_json::to_string(&DiagnosisStatus::Passthrough).unwrap(),
            "\"DS_PASSTHROUGH\""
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

use serde::{Deserialize, Serialize};
use sondakit_core::{CascadePhase, DiagnosisStatus, PlatformKind, RepairRisk};

pub mod android_net;
pub mod captive;
pub mod dns;
pub mod dual_stack;
pub mod extra;
pub mod filters;
pub mod ntp;
pub mod pmtud;
pub mod printer;
pub mod system_hw;
pub mod toolbox;

/// Declarative descriptor for a probe registered in the Sondakit catalog.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeDescriptor {
    pub id: String,
    pub phase: CascadePhase,
    pub title_key: String,
    pub summary_key: String,
    pub supported_platforms: Vec<PlatformKind>,
    pub repair_risk: RepairRisk,
    pub requires_elevation: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeOutcome {
    pub probe_id: String,
    pub status: DiagnosisStatus,
    pub summary_key: String,
    pub evidence: Vec<(String, String)>,
}

pub fn phase1_environment_probe_descriptor() -> ProbeDescriptor {
    ProbeDescriptor {
        id: "phase0.environment.context".to_string(),
        phase: CascadePhase::Phase0Context,
        title_key: "probe.phase0.environment.title".to_string(),
        summary_key: "probe.phase0.environment.summary".to_string(),
        supported_platforms: vec![PlatformKind::Windows, PlatformKind::Android],
        repair_risk: RepairRisk::NoRisk,
        requires_elevation: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phase1_probe_descriptor_has_expected_metadata() {
        let d = phase1_environment_probe_descriptor();
        assert_eq!(d.phase, CascadePhase::Phase0Context);
        assert_eq!(d.repair_risk, RepairRisk::NoRisk);
        assert!(!d.requires_elevation);
    }
}

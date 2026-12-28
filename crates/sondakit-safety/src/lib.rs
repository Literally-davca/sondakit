use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sondakit_core::{ManagementMode, RepairRisk};
use thiserror::Error;

/// Hardcoded forbidden operations that Sondakit must NEVER execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForbiddenAntiPattern {
    BlindDeleteCbsRebootPending,
    BlindRenameSoftwareDistribution,
    LinuxTcpTwRecycleOrAggressiveTwTrim,
    WipeCorporatePacScript,
    BypassTlsCertificateValidation,
    AddUntrustedRootCa,
    FsckOnMountedOrFailingDisk,
    DeleteLiveLogFiles,
    OverheatingFromEvent37Alone,
    DisableFastStartupWithoutRestartTest,
    UnwarnedPrintNightmareWeakening,
    SilentTelemetryOrPhoneHome,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SafetyGateError {
    #[error("operation blocked by hardcoded safety policy: {0:?}")]
    ForbiddenOperation(ForbiddenAntiPattern),
    #[error("RR_ROLLBACK repair requires an explicit before-state snapshot")]
    MissingRollbackSnapshot,
    #[error("enterprise/MDM managed device requires IT navigation instead of direct modification")]
    ManagedDeviceRequiresNavigation,
    #[error("explicit user confirmation is required before executing RR_ROLLBACK repair")]
    MissingUserConfirmation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairPreview {
    pub action_id: String,
    pub risk: RepairRisk,
    pub title_key: String,
    pub before_state: String,
    pub after_state: String,
    pub requires_uac: bool,
    pub reversible: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub action_id: String,
    pub risk: RepairRisk,
    pub actor: String,
    pub before_state: String,
    pub after_state: String,
    pub outcome: String,
    pub verification_passed: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RollbackEntry {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub action_id: String,
    pub title_key: String,
    pub before_payload_json: String,
    pub after_payload_json: String,
    pub reverted_at: Option<DateTime<Utc>>,
}

/// Validates whether a requested operation is allowed to proceed through the safety gate.
pub fn validate_repair_gate(
    risk: RepairRisk,
    management_mode: ManagementMode,
    affects_managed_policy: bool,
    user_confirmed: bool,
    has_before_snapshot: bool,
    forbidden_match: Option<ForbiddenAntiPattern>,
) -> Result<(), SafetyGateError> {
    if let Some(pattern) = forbidden_match {
        return Err(SafetyGateError::ForbiddenOperation(pattern));
    }

    if affects_managed_policy
        && matches!(
            management_mode,
            ManagementMode::DomainJoined | ManagementMode::MdmManaged
        )
    {
        return Err(SafetyGateError::ManagedDeviceRequiresNavigation);
    }

    if risk == RepairRisk::Rollback {
        if !user_confirmed {
            return Err(SafetyGateError::MissingUserConfirmation);
        }
        if !has_before_snapshot {
            return Err(SafetyGateError::MissingRollbackSnapshot);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_hardcoded_anti_patterns() {
        let res = validate_repair_gate(
            RepairRisk::NoRisk,
            ManagementMode::Personal,
            false,
            true,
            true,
            Some(ForbiddenAntiPattern::BlindDeleteCbsRebootPending),
        );
        assert_eq!(
            res,
            Err(SafetyGateError::ForbiddenOperation(
                ForbiddenAntiPattern::BlindDeleteCbsRebootPending
            ))
        );
    }

    #[test]
    fn blocks_managed_device_policy_mutation() {
        let res = validate_repair_gate(
            RepairRisk::Rollback,
            ManagementMode::DomainJoined,
            true,
            true,
            true,
            None,
        );
        assert_eq!(res, Err(SafetyGateError::ManagedDeviceRequiresNavigation));
    }

    #[test]
    fn enforces_confirmation_and_snapshot_for_rollback_repairs() {
        assert_eq!(
            validate_repair_gate(
                RepairRisk::Rollback,
                ManagementMode::Personal,
                false,
                false,
                true,
                None,
            ),
            Err(SafetyGateError::MissingUserConfirmation)
        );
        assert_eq!(
            validate_repair_gate(
                RepairRisk::Rollback,
                ManagementMode::Personal,
                false,
                true,
                false,
                None,
            ),
            Err(SafetyGateError::MissingRollbackSnapshot)
        );
        assert!(validate_repair_gate(
            RepairRisk::Rollback,
            ManagementMode::Personal,
            false,
            true,
            true,
            None,
        )
        .is_ok());
    }
}

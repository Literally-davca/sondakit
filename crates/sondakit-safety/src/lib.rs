use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sondakit_core::{ManagementMode, RepairRisk};
use thiserror::Error;
use uuid::Uuid;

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
    #[error("repair execution failed: {0}")]
    ExecutionFailed(String),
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RepairExecutionOutcome {
    pub action_id: String,
    pub risk: RepairRisk,
    pub before_state: String,
    pub after_state: String,
    pub verified: bool,
    pub outcome_code: String,
    pub message: String,
    pub rollback_recommended: bool,
    pub audit_record: AuditRecord,
    pub rollback_entry: Option<RollbackEntry>,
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

/// Executes a repair through the safety gate, runs the mandatory post-repair verification
/// probe, and produces both an AuditRecord and (for RR_ROLLBACK) a persistent RollbackEntry.
#[allow(clippy::too_many_arguments)]
pub fn execute_guarded_repair<FApply, FVerify>(
    action_id: &str,
    title_key: &str,
    risk: RepairRisk,
    management_mode: ManagementMode,
    affects_managed_policy: bool,
    user_confirmed: bool,
    before_state: String,
    before_payload_json: String,
    forbidden_match: Option<ForbiddenAntiPattern>,
    apply_fn: FApply,
    verify_fn: FVerify,
) -> Result<RepairExecutionOutcome, SafetyGateError>
where
    FApply: FnOnce() -> Result<(String, String, String), String>,
    FVerify: FnOnce() -> bool,
{
    validate_repair_gate(
        risk,
        management_mode,
        affects_managed_policy,
        user_confirmed,
        !before_state.trim().is_empty(),
        forbidden_match,
    )?;

    let (after_state, after_payload_json, message) = apply_fn().map_err(SafetyGateError::ExecutionFailed)?;

    let verified = verify_fn();
    let (outcome_code, rollback_recommended) = if risk == RepairRisk::NoRollback {
        ("navigated_to_os_settings".to_string(), false)
    } else if verified {
        ("verified_ok".to_string(), false)
    } else {
        ("did_not_help".to_string(), risk == RepairRisk::Rollback)
    };

    let now = Utc::now();
    let audit_record = AuditRecord {
        id: Uuid::new_v4().to_string(),
        timestamp: now,
        action_id: action_id.to_string(),
        risk,
        actor: if user_confirmed {
            "user_confirmed".to_string()
        } else {
            "automatic_norisk".to_string()
        },
        before_state: before_state.clone(),
        after_state: after_state.clone(),
        outcome: outcome_code.clone(),
        verification_passed: if risk == RepairRisk::NoRollback {
            None
        } else {
            Some(verified)
        },
    };

    let rollback_entry = if risk == RepairRisk::Rollback {
        Some(RollbackEntry {
            id: Uuid::new_v4().to_string(),
            created_at: now,
            action_id: action_id.to_string(),
            title_key: title_key.to_string(),
            before_payload_json,
            after_payload_json,
            reverted_at: None,
        })
    } else {
        None
    };

    Ok(RepairExecutionOutcome {
        action_id: action_id.to_string(),
        risk,
        before_state,
        after_state,
        verified,
        outcome_code,
        message,
        rollback_recommended,
        audit_record,
        rollback_entry,
    })
}

/// Executes a persistent rollback, verifies the original state was restored, and creates
/// an audit entry for the rollback action itself.
pub fn execute_guarded_rollback<FRevert, FVerify>(
    entry: &RollbackEntry,
    revert_fn: FRevert,
    verify_fn: FVerify,
) -> Result<RepairExecutionOutcome, SafetyGateError>
where
    FRevert: FnOnce() -> Result<(String, String), String>,
    FVerify: FnOnce() -> bool,
{
    let (restored_state, message) = revert_fn().map_err(SafetyGateError::ExecutionFailed)?;
    let verified = verify_fn();
    let outcome_code = if verified {
        "rollback_verified_ok".to_string()
    } else {
        "rollback_verification_failed".to_string()
    };

    let audit_record = AuditRecord {
        id: Uuid::new_v4().to_string(),
        timestamp: Utc::now(),
        action_id: format!("rollback:{}", entry.action_id),
        risk: RepairRisk::Rollback,
        actor: "user_rollback".to_string(),
        before_state: entry.after_payload_json.clone(),
        after_state: restored_state.clone(),
        outcome: outcome_code.clone(),
        verification_passed: Some(verified),
    };

    Ok(RepairExecutionOutcome {
        action_id: entry.action_id.clone(),
        risk: RepairRisk::Rollback,
        before_state: entry.after_payload_json.clone(),
        after_state: restored_state,
        verified,
        outcome_code,
        message,
        rollback_recommended: false,
        audit_record,
        rollback_entry: None,
    })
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
    }

    #[test]
    fn reports_did_not_help_and_recommends_rollback_when_verification_fails() {
        let outcome = execute_guarded_repair(
            "repair.demo.guided_config",
            "repair.guided.demo.title",
            RepairRisk::Rollback,
            ManagementMode::Personal,
            false,
            true,
            "baseline".into(),
            "{\"profile\":\"baseline\"}".into(),
            None,
            || {
                Ok((
                    "remediated".into(),
                    "{\"profile\":\"remediated\"}".into(),
                    "Applied config".into(),
                ))
            },
            || false,
        )
        .unwrap();

        assert!(!outcome.verified);
        assert_eq!(outcome.outcome_code, "did_not_help");
        assert!(outcome.rollback_recommended);
        assert!(outcome.rollback_entry.is_some());
        assert_eq!(outcome.audit_record.verification_passed, Some(false));
    }

    #[test]
    fn rollback_restores_state_and_audits_itself() {
        let current = std::cell::RefCell::new("baseline".to_string());
        let before_snapshot = current.borrow().clone();
        let applied = execute_guarded_repair(
            "repair.demo.guided_config",
            "repair.guided.demo.title",
            RepairRisk::Rollback,
            ManagementMode::Personal,
            false,
            true,
            before_snapshot,
            "{\"profile\":\"baseline\"}".into(),
            None,
            || {
                *current.borrow_mut() = "remediated".into();
                Ok((
                    current.borrow().clone(),
                    "{\"profile\":\"remediated\"}".into(),
                    "Applied".into(),
                ))
            },
            || current.borrow().as_str() == "remediated",
        )
        .unwrap();
        assert!(applied.verified);
        let rb_entry = applied.rollback_entry.expect("rollback record created");

        let reverted = execute_guarded_rollback(
            &rb_entry,
            || {
                *current.borrow_mut() = "baseline".into();
                Ok((current.borrow().clone(), "Restored baseline".into()))
            },
            || current.borrow().as_str() == "baseline",
        )
        .unwrap();
        assert!(reverted.verified);
        assert_eq!(reverted.outcome_code, "rollback_verified_ok");
        assert_eq!(current.borrow().as_str(), "baseline");
        assert!(reverted.audit_record.action_id.starts_with("rollback:"));
    }
}

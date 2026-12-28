use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::{CascadeRun, DiagnosisStatus, ProbeResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiffFinding {
    pub probe_id: String,
    pub title_key: String,
    pub previous_status: Option<DiagnosisStatus>,
    pub current_status: Option<DiagnosisStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrendDelta {
    pub probe_id: String,
    pub evidence_key: String,
    pub label: String,
    pub previous_value: f64,
    pub current_value: f64,
    pub delta: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunDiff {
    pub older_run_id: String,
    pub newer_run_id: String,
    pub new_findings: Vec<DiffFinding>,
    pub resolved_findings: Vec<DiffFinding>,
    pub unchanged_findings: Vec<DiffFinding>,
    pub worsening_trends: Vec<TrendDelta>,
}

fn flatten_results(run: &CascadeRun) -> HashMap<&str, &ProbeResult> {
    let mut map = HashMap::new();
    for phase in &run.phases {
        for r in &phase.results {
            map.insert(r.probe_id.as_str(), r);
        }
    }
    map
}

fn is_active_issue(status: DiagnosisStatus) -> bool {
    matches!(
        status,
        DiagnosisStatus::Confirmed | DiagnosisStatus::Indeterminate
    )
}

/// Computes a structured diff between an older and a newer diagnostic run snapshot,
/// highlighting new issues, resolved issues, unchanged issues, and worsening numeric trends.
pub fn diff_cascade_runs(older: &CascadeRun, newer: &CascadeRun) -> RunDiff {
    let old_map = flatten_results(older);
    let new_map = flatten_results(newer);

    let mut new_findings = Vec::new();
    let mut resolved_findings = Vec::new();
    let mut unchanged_findings = Vec::new();
    let mut worsening_trends = Vec::new();

    for (probe_id, new_res) in &new_map {
        let old_opt = old_map.get(probe_id).copied();
        let new_issue = is_active_issue(new_res.status);
        let old_issue = old_opt.map(|r| is_active_issue(r.status)).unwrap_or(false);

        if new_issue && !old_issue {
            new_findings.push(DiffFinding {
                probe_id: (*probe_id).to_string(),
                title_key: new_res.title_key.clone(),
                previous_status: old_opt.map(|r| r.status),
                current_status: Some(new_res.status),
            });
        } else if new_issue && old_issue {
            unchanged_findings.push(DiffFinding {
                probe_id: (*probe_id).to_string(),
                title_key: new_res.title_key.clone(),
                previous_status: old_opt.map(|r| r.status),
                current_status: Some(new_res.status),
            });
        }

        // Compare numeric evidence metrics for worsening trends (strictly increasing error/wear counters)
        if let Some(old_res) = old_opt {
            let old_metrics: HashMap<&str, f64> = old_res
                .evidence
                .iter()
                .filter_map(|e| e.numeric_metric.map(|v| (e.key.as_str(), v)))
                .collect();
            for ev in &new_res.evidence {
                if let Some(curr_val) = ev.numeric_metric {
                    if let Some(&prev_val) = old_metrics.get(ev.key.as_str()) {
                        if curr_val > prev_val {
                            worsening_trends.push(TrendDelta {
                                probe_id: (*probe_id).to_string(),
                                evidence_key: ev.key.clone(),
                                label: ev.label.clone(),
                                previous_value: prev_val,
                                current_value: curr_val,
                                delta: curr_val - prev_val,
                            });
                        }
                    }
                }
            }
        }
    }

    for (probe_id, old_res) in &old_map {
        if is_active_issue(old_res.status) {
            let new_opt = new_map.get(probe_id).copied();
            let still_issue = new_opt.map(|r| is_active_issue(r.status)).unwrap_or(false);
            if !still_issue {
                resolved_findings.push(DiffFinding {
                    probe_id: (*probe_id).to_string(),
                    title_key: old_res.title_key.clone(),
                    previous_status: Some(old_res.status),
                    current_status: new_opt.map(|r| r.status),
                });
            }
        }
    }

    new_findings.sort_by(|a, b| a.probe_id.cmp(&b.probe_id));
    resolved_findings.sort_by(|a, b| a.probe_id.cmp(&b.probe_id));
    unchanged_findings.sort_by(|a, b| a.probe_id.cmp(&b.probe_id));
    worsening_trends.sort_by(|a, b| a.probe_id.cmp(&b.probe_id));

    RunDiff {
        older_run_id: older.id.clone(),
        newer_run_id: newer.id.clone(),
        new_findings,
        resolved_findings,
        unchanged_findings,
        worsening_trends,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use crate::{
        CascadePhase, EnvironmentContext, EvidenceItem, FindingSeverity, FrequencyTier,
        ManagementMode, PhaseExecution, PhaseState, PlatformKind, PowerSource, PowerStatus,
        PrivilegeLevel, ProblemDomain, RunMode, RunSummaryCounts, StorageMode,
    };

    fn make_run(id: &str, results: Vec<ProbeResult>) -> CascadeRun {
        CascadeRun {
            id: id.into(),
            started_at: Utc::now(),
            completed_at: Utc::now(),
            mode: RunMode::FullCascade,
            target_domain: ProblemDomain::All,
            environment: EnvironmentContext {
                platform: PlatformKind::Windows,
                os_name: "Windows 11".into(),
                os_version: "26H2".into(),
                architecture: "x86_64".into(),
                hostname_redacted: "TES***".into(),
                privilege_level: PrivilegeLevel::Standard,
                power: PowerStatus {
                    source: PowerSource::Ac,
                    battery_percent: None,
                    charging: None,
                },
                management_mode: ManagementMode::Personal,
                storage_mode: StorageMode::Portable,
                data_directory: "./data".into(),
                platform_limits: vec![],
                collected_at: Utc::now(),
            },
            phases: vec![PhaseExecution {
                phase: CascadePhase::Phase5SubsystemsHardware,
                label_key: "cascade.phase.5".into(),
                state: PhaseState::Warning,
                skip_reason: None,
                results,
            }],
            root_cause_probe_id: None,
            summary: RunSummaryCounts {
                confirmed: 0,
                rejected: 0,
                indeterminate: 0,
                passthrough: 0,
                skipped_phases: 0,
            },
        }
    }

    fn probe(id: &str, status: DiagnosisStatus, metric: Option<f64>) -> ProbeResult {
        ProbeResult {
            probe_id: id.into(),
            phase: CascadePhase::Phase5SubsystemsHardware,
            domain: ProblemDomain::PerformanceDisk,
            frequency: FrequencyTier::Common,
            status,
            severity: FindingSeverity::Warning,
            title_key: format!("title.{id}"),
            cause_key: "c".into(),
            remediation_key: "r".into(),
            indeterminate_reason: None,
            evidence: metric
                .map(|m| EvidenceItem {
                    key: "smart_reallocated".into(),
                    label: "Reallocated sectors".into(),
                    value: m.to_string(),
                    numeric_metric: Some(m),
                })
                .into_iter()
                .collect(),
            repair: None,
            duration_ms: 1,
        }
    }

    #[test]
    fn detects_new_resolved_unchanged_and_worsening_trends() {
        let older = make_run(
            "run-1",
            vec![
                probe("p.resolved", DiagnosisStatus::Confirmed, None),
                probe("p.unchanged", DiagnosisStatus::Confirmed, Some(4.0)),
                probe("p.new", DiagnosisStatus::Rejected, None),
            ],
        );
        let newer = make_run(
            "run-2",
            vec![
                probe("p.resolved", DiagnosisStatus::Rejected, None),
                probe("p.unchanged", DiagnosisStatus::Confirmed, Some(12.0)),
                probe("p.new", DiagnosisStatus::Confirmed, None),
            ],
        );

        let diff = diff_cascade_runs(&older, &newer);
        assert_eq!(diff.new_findings.len(), 1);
        assert_eq!(diff.new_findings[0].probe_id, "p.new");
        assert_eq!(diff.resolved_findings.len(), 1);
        assert_eq!(diff.resolved_findings[0].probe_id, "p.resolved");
        assert_eq!(diff.unchanged_findings.len(), 1);
        assert_eq!(diff.unchanged_findings[0].probe_id, "p.unchanged");
        assert_eq!(diff.worsening_trends.len(), 1);
        assert_eq!(diff.worsening_trends[0].delta, 8.0);
    }
}

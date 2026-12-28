use std::collections::{HashMap, HashSet};

use chrono::Utc;
use uuid::Uuid;

use crate::{
    CascadePhase, CascadeRun, CatalogEntry, DiagnosisStatus, EnvironmentContext, FindingSeverity,
    CascadeProgress, PhaseExecution, PhaseState, ProblemDomain, ProbeResult, RunMode,
    RunSummaryCounts,
};

pub trait ProbeExecutor: Send + Sync {
    fn execute(&self, entry: &CatalogEntry, env: &EnvironmentContext) -> ProbeResult;
}

pub struct CascadeEngine {
    catalog: Vec<CatalogEntry>,
}

impl CascadeEngine {
    pub fn new(catalog: Vec<CatalogEntry>) -> Self {
        Self { catalog }
    }

    pub fn catalog(&self) -> &[CatalogEntry] {
        &self.catalog
    }

    /// Resolves the ordered set of probe IDs required for a ProblemDomain, including
    /// all transitive prerequisites.
    pub fn resolve_probe_ids_for_domain(&self, domain: ProblemDomain) -> HashSet<String> {
        if domain == ProblemDomain::All {
            return self.catalog.iter().map(|c| c.id.clone()).collect();
        }

        let by_id: HashMap<&str, &CatalogEntry> =
            self.catalog.iter().map(|c| (c.id.as_str(), c)).collect();
        let mut selected = HashSet::new();
        let mut stack: Vec<&str> = self
            .catalog
            .iter()
            .filter(|c| c.domain == domain)
            .map(|c| c.id.as_str())
            .collect();

        while let Some(id) = stack.pop() {
            if !selected.insert(id.to_string()) {
                continue;
            }
            if let Some(entry) = by_id.get(id) {
                for prereq in &entry.prerequisites {
                    if !selected.contains(prereq) {
                        stack.push(prereq.as_str());
                    }
                }
            }
        }

        selected
    }

    pub fn run(
        &self,
        mode: RunMode,
        target_domain: ProblemDomain,
        env: EnvironmentContext,
        executor: &dyn ProbeExecutor,
    ) -> CascadeRun {
        self.run_with_progress(mode, target_domain, env, executor, &mut |_| {})
    }

    pub fn run_with_progress(
        &self,
        mode: RunMode,
        target_domain: ProblemDomain,
        env: EnvironmentContext,
        executor: &dyn ProbeExecutor,
        on_progress: &mut dyn FnMut(CascadeProgress),
    ) -> CascadeRun {
        let started_at = Utc::now();
        let started_instant = std::time::Instant::now();
        let selected_ids = self.resolve_probe_ids_for_domain(target_domain);
        let total_checks = selected_ids.len();
        let mut completed_checks = 0usize;

        let mut phases_out = Vec::with_capacity(CascadePhase::ALL.len());
        let mut root_cause_probe_id: Option<String> = None;
        let mut short_circuit_reason: Option<String> = None;

        let mut summary = RunSummaryCounts {
            confirmed: 0,
            rejected: 0,
            indeterminate: 0,
            passthrough: 0,
            skipped_phases: 0,
        };

        for phase in CascadePhase::ALL {
            if let Some(ref reason) = short_circuit_reason {
                summary.skipped_phases += 1;
                phases_out.push(PhaseExecution {
                    phase,
                    label_key: phase.label_key().to_string(),
                    state: PhaseState::Skipped,
                    skip_reason: Some(reason.clone()),
                    results: vec![],
                });
                continue;
            }

            let phase_entries: Vec<&CatalogEntry> = self
                .catalog
                .iter()
                .filter(|c| c.phase == phase && selected_ids.contains(&c.id))
                .collect();

            if phase_entries.is_empty() {
                summary.skipped_phases += 1;
                phases_out.push(PhaseExecution {
                    phase,
                    label_key: phase.label_key().to_string(),
                    state: PhaseState::Skipped,
                    skip_reason: Some(format!(
                        "Not required for selected problem domain ({target_domain:?})."
                    )),
                    results: vec![],
                });
                continue;
            }

            let mut phase_results = Vec::with_capacity(phase_entries.len());
            let mut phase_has_root_cause = false;
            let mut phase_has_warning = false;

            for entry in phase_entries {
                let result = if !entry.supported_platforms.contains(&env.platform) {
                    ProbeResult {
                        probe_id: entry.id.clone(),
                        phase: entry.phase,
                        domain: entry.domain,
                        frequency: entry.frequency,
                        status: DiagnosisStatus::Passthrough,
                        severity: FindingSeverity::Info,
                        title_key: entry.title_key.clone(),
                        cause_key: entry.cause_key.clone(),
                        remediation_key: entry.remediation_key.clone(),
                        indeterminate_reason: Some(format!(
                            "Not applicable on {:?}.",
                            env.platform
                        )),
                        evidence: vec![],
                        repair: None,
                        duration_ms: 0,
                    }
                } else {
                    executor.execute(entry, &env)
                };

                match result.status {
                    DiagnosisStatus::Confirmed => {
                        summary.confirmed += 1;
                        if entry.blocks_downstream_on_confirm && root_cause_probe_id.is_none() {
                            phase_has_root_cause = true;
                            root_cause_probe_id = Some(entry.id.clone());
                            short_circuit_reason = Some(format!(
                                "Short-circuited: blocking root cause confirmed in Phase {} ({}).",
                                phase.index(),
                                entry.id
                            ));
                        } else {
                            phase_has_warning = true;
                        }
                    }
                    DiagnosisStatus::Rejected => summary.rejected += 1,
                    DiagnosisStatus::Indeterminate => {
                        summary.indeterminate += 1;
                        phase_has_warning = true;
                    }
                    DiagnosisStatus::Passthrough => summary.passthrough += 1,
                }

                phase_results.push(result);
                completed_checks += 1;
                let elapsed_ms = started_instant.elapsed().as_millis() as u64;
                let remaining = total_checks.saturating_sub(completed_checks);
                let estimated_remaining_ms = if completed_checks > 0 {
                    elapsed_ms * remaining as u64 / completed_checks as u64
                } else {
                    0
                };
                on_progress(CascadeProgress {
                    completed_checks,
                    total_checks,
                    phase,
                    label_key: phase.label_key().to_string(),
                    probe_id: entry.id.clone(),
                    elapsed_ms,
                    estimated_remaining_ms,
                });

                // Stop executing remaining probes in this phase if a blocking root cause fired.
                if phase_has_root_cause {
                    break;
                }
            }

            let state = if phase_has_root_cause {
                PhaseState::RootCause
            } else if phase_has_warning {
                PhaseState::Warning
            } else {
                PhaseState::Passed
            };

            phases_out.push(PhaseExecution {
                phase,
                label_key: phase.label_key().to_string(),
                state,
                skip_reason: None,
                results: phase_results,
            });
        }

        CascadeRun {
            id: Uuid::new_v4().to_string(),
            started_at,
            completed_at: Utc::now(),
            mode,
            target_domain,
            environment: env,
            phases: phases_out,
            root_cause_probe_id,
            summary,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::default_catalog;
    use crate::{
        EvidenceItem, ManagementMode, PlatformKind, PowerSource, PowerStatus, PrivilegeLevel,
        StorageMode,
    };

    struct FakeExecutor {
        confirm_ids: Vec<&'static str>,
    }

    impl ProbeExecutor for FakeExecutor {
        fn execute(&self, entry: &CatalogEntry, _env: &EnvironmentContext) -> ProbeResult {
            let confirmed = self.confirm_ids.contains(&entry.id.as_str());
            ProbeResult {
                probe_id: entry.id.clone(),
                phase: entry.phase,
                domain: entry.domain,
                frequency: entry.frequency,
                status: if confirmed {
                    DiagnosisStatus::Confirmed
                } else {
                    DiagnosisStatus::Rejected
                },
                severity: if confirmed {
                    FindingSeverity::Critical
                } else {
                    FindingSeverity::Info
                },
                title_key: entry.title_key.clone(),
                cause_key: entry.cause_key.clone(),
                remediation_key: entry.remediation_key.clone(),
                indeterminate_reason: None,
                evidence: vec![EvidenceItem {
                    key: "test".into(),
                    label: "Simulated probe".into(),
                    value: if confirmed { "failed".into() } else { "ok".into() },
                    numeric_metric: None,
                }],
                repair: if confirmed { entry.repair.clone() } else { None },
                duration_ms: 1,
            }
        }
    }

    fn sample_env(platform: PlatformKind) -> EnvironmentContext {
        EnvironmentContext {
            platform,
            os_name: "Windows 11".into(),
            os_version: "26H2".into(),
            architecture: "x86_64".into(),
            hostname_redacted: "TES***".into(),
            privilege_level: PrivilegeLevel::Standard,
            power: PowerStatus {
                source: PowerSource::Ac,
                battery_percent: Some(100),
                charging: Some(false),
            },
            management_mode: ManagementMode::Personal,
            storage_mode: StorageMode::Portable,
            data_directory: "./data".into(),
            platform_limits: vec![],
            collected_at: Utc::now(),
        }
    }

    #[test]
    fn progress_reports_completed_total_phase_and_eta() {
        let engine = CascadeEngine::new(default_catalog());
        let exec = FakeExecutor { confirm_ids: vec![] };
        let mut events = Vec::new();
        let run = engine.run_with_progress(
            RunMode::FullCascade,
            ProblemDomain::All,
            sample_env(PlatformKind::Windows),
            &exec,
            &mut |progress| events.push(progress),
        );
        assert!(!events.is_empty());
        assert_eq!(events.last().unwrap().completed_checks, events.len());
        assert_eq!(events.last().unwrap().total_checks, engine.catalog().len());
        assert_eq!(events.last().unwrap().estimated_remaining_ms, 0);
        assert_eq!(
            run.phases.iter().map(|phase| phase.results.len()).sum::<usize>(),
            events.len()
        );
    }

    #[test]
    fn confirmed_root_cause_short_circuits_downstream_phases_with_reason() {
        let engine = CascadeEngine::new(default_catalog());
        let exec = FakeExecutor {
            confirm_ids: vec!["phase1.link.interface_state"],
        };
        let run = engine.run(
            RunMode::DemoShortCircuit,
            ProblemDomain::All,
            sample_env(PlatformKind::Windows),
            &exec,
        );

        assert_eq!(
            run.root_cause_probe_id.as_deref(),
            Some("phase1.link.interface_state")
        );
        assert_eq!(run.phases[0].state, PhaseState::Passed);
        assert_eq!(run.phases[1].state, PhaseState::RootCause);
        for (skipped_idx, phase) in run.phases.iter().enumerate().skip(2) {
            assert_eq!(phase.state, PhaseState::Skipped);
            assert!(
                phase
                    .skip_reason
                    .as_deref()
                    .unwrap_or("")
                    .contains("Short-circuited"),
                "expected skip reason on phase {skipped_idx}"
            );
        }
        assert_eq!(run.summary.skipped_phases, 4);
    }

    #[test]
    fn problem_picker_resolves_prerequisites_and_skips_unrelated_phases() {
        let engine = CascadeEngine::new(default_catalog());
        let exec = FakeExecutor {
            confirm_ids: vec!["phase5.printer.spooler_path"],
        };
        let run = engine.run(
            RunMode::ProblemPicker,
            ProblemDomain::Printer,
            sample_env(PlatformKind::Windows),
            &exec,
        );

        // Printer requires Phase 5 printer + Phase 1 link prereq + Phase 0 env prereq.
        assert_eq!(run.phases[0].state, PhaseState::Passed);
        assert_eq!(run.phases[1].state, PhaseState::Passed);
        // Phases 2, 3, 4 are unrelated to Printer and must be skipped with reason.
        assert_eq!(run.phases[2].state, PhaseState::Skipped);
        assert_eq!(run.phases[3].state, PhaseState::Skipped);
        assert_eq!(run.phases[4].state, PhaseState::Skipped);
        assert_eq!(run.phases[5].state, PhaseState::Warning);
        assert_eq!(run.summary.confirmed, 1);
    }
}

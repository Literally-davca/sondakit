use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Instant;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sondakit_core::cascade::{CascadeEngine, ProbeExecutor};
use sondakit_core::catalog::default_catalog;
use sondakit_core::diff::RunDiff;
use sondakit_core::{
    CascadeRun, CatalogEntry, DiagnosisStatus, EnvironmentContext, EvidenceItem, FindingSeverity,
    ManagementMode, NetworkAdapterSummary, PowerSource, ProblemDomain, ProbeResult, RepairRisk,
    RunMode, SystemEventEntry,
};
use sondakit_platform::{create_platform_adapter, PlatformAdapter, UacSpikeOutcome, UacSpikeStatus};
use sondakit_safety::{
    execute_guarded_repair, execute_guarded_rollback, validate_repair_gate, AuditRecord,
    RepairExecutionOutcome, RollbackEntry,
};
use sondakit_storage::{
    resolve_storage_paths, LocalStore, StoragePaths, StoredRunSummary, StoredSnapshotSummary,
};
use tauri::{AppHandle, Manager, State, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_sondakit_android::{
    AndroidEnvironmentSnapshot, ForegroundServiceResponse, SettingsPanelResponse,
    SondakitAndroidExt,
};
use uuid::Uuid;

struct AppState {
    store: Mutex<LocalStore>,
    paths: StoragePaths,
    platform: Box<dyn PlatformAdapter>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Phase1SpikePayload {
    pub sqlite_ok: bool,
    pub sqlite_path: String,
    pub storage_mode: String,
    pub snapshot_count: u64,
    pub network_read_ok: bool,
    pub network_read_note: String,
    pub network_adapters: Vec<NetworkAdapterSummary>,
    pub event_log_read_ok: bool,
    pub event_log_note: String,
    pub recent_events: Vec<SystemEventEntry>,
    pub uac_status: UacSpikeStatus,
    pub android_snapshot: Option<AndroidEnvironmentSnapshot>,
    pub android_bridge_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageStatePayload {
    pub theme: String,
    pub view_mode: String,
    pub storage_mode: String,
    pub db_path: String,
    pub demo_repair_profile: String,
    pub snapshots: Vec<StoredSnapshotSummary>,
    pub runs: Vec<StoredRunSummary>,
    pub audit_log: Vec<AuditRecord>,
    pub rollback_entries: Vec<RollbackEntry>,
}

fn collect_live_environment(
    app: &AppHandle,
    state: &AppState,
) -> Result<(EnvironmentContext, Option<AndroidEnvironmentSnapshot>), String> {
    let mut env = state
        .platform
        .collect_environment(
            state.paths.mode,
            state.paths.data_dir.display().to_string(),
        )
        .map_err(|e| e.to_string())?;

    let android_snap = app.sondakit_android().get_environment_snapshot().ok();
    if let Some(ref snap) = android_snap {
        env.os_version = format!("Android {} (API {})", snap.android_release, snap.sdk_int);
        env.power.battery_percent = snap.battery_percent;
        env.power.charging = snap.charging;
        env.power.source = match snap.power_source.as_str() {
            "ac" => PowerSource::Ac,
            "battery" => PowerSource::Battery,
            _ => PowerSource::Unknown,
        };
        env.management_mode = if snap.is_work_or_mdm_managed {
            ManagementMode::MdmManaged
        } else {
            ManagementMode::Personal
        };
    }

    Ok((env, android_snap))
}

struct LivePhase2Executor<'a> {
    platform: &'a dyn PlatformAdapter,
    android_snap: Option<&'a AndroidEnvironmentSnapshot>,
}

impl<'a> ProbeExecutor for LivePhase2Executor<'a> {
    fn execute(&self, entry: &CatalogEntry, env: &EnvironmentContext) -> ProbeResult {
        let start = Instant::now();
        match entry.id.as_str() {
            "phase0.env.context" => ProbeResult {
                probe_id: entry.id.clone(),
                phase: entry.phase,
                domain: entry.domain,
                frequency: entry.frequency,
                status: DiagnosisStatus::Rejected,
                severity: FindingSeverity::Info,
                title_key: entry.title_key.clone(),
                cause_key: entry.cause_key.clone(),
                remediation_key: entry.remediation_key.clone(),
                indeterminate_reason: None,
                evidence: vec![
                    EvidenceItem {
                        key: "os".into(),
                        label: "OS".into(),
                        value: format!("{} {}", env.os_name, env.os_version),
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "privilege".into(),
                        label: "Privilege level".into(),
                        value: format!("{:?}", env.privilege_level),
                        numeric_metric: None,
                    },
                    EvidenceItem {
                        key: "storage_mode".into(),
                        label: "Storage mode".into(),
                        value: format!("{:?}", env.storage_mode),
                        numeric_metric: None,
                    },
                ],
                repair: None,
                duration_ms: start.elapsed().as_millis() as u64,
            },
            "phase0.win.pending_reboot" => match self.platform.read_pending_reboot() {
                Ok(details) if details.supported => {
                    let triggered = details.sources_triggered.len();
                    let status = if details.pending {
                        DiagnosisStatus::Confirmed
                    } else {
                        DiagnosisStatus::Rejected
                    };
                    ProbeResult {
                        probe_id: entry.id.clone(),
                        phase: entry.phase,
                        domain: entry.domain,
                        frequency: entry.frequency,
                        status,
                        severity: if details.pending {
                            FindingSeverity::Warning
                        } else {
                            FindingSeverity::Info
                        },
                        title_key: entry.title_key.clone(),
                        cause_key: entry.cause_key.clone(),
                        remediation_key: entry.remediation_key.clone(),
                        indeterminate_reason: None,
                        evidence: vec![
                            EvidenceItem {
                                key: "pending_reboot_sources_triggered".into(),
                                label: "Triggered reboot sources".into(),
                                value: if details.sources_triggered.is_empty() {
                                    "None (0 of 5)".into()
                                } else {
                                    details.sources_triggered.join(", ")
                                },
                                numeric_metric: Some(triggered as f64),
                            },
                            EvidenceItem {
                                key: "pending_reboot_checked".into(),
                                label: "Sources inspected".into(),
                                value: details.checked_sources.join(" | "),
                                numeric_metric: None,
                            },
                        ],
                        repair: if details.pending {
                            entry.repair.clone()
                        } else {
                            None
                        },
                        duration_ms: start.elapsed().as_millis() as u64,
                    }
                }
                Ok(_) => ProbeResult {
                    probe_id: entry.id.clone(),
                    phase: entry.phase,
                    domain: entry.domain,
                    frequency: entry.frequency,
                    status: DiagnosisStatus::Passthrough,
                    severity: FindingSeverity::Info,
                    title_key: entry.title_key.clone(),
                    cause_key: entry.cause_key.clone(),
                    remediation_key: entry.remediation_key.clone(),
                    indeterminate_reason: Some("Not applicable on this platform.".into()),
                    evidence: vec![],
                    repair: None,
                    duration_ms: start.elapsed().as_millis() as u64,
                },
                Err(err) => ProbeResult {
                    probe_id: entry.id.clone(),
                    phase: entry.phase,
                    domain: entry.domain,
                    frequency: entry.frequency,
                    status: DiagnosisStatus::Indeterminate,
                    severity: FindingSeverity::Warning,
                    title_key: entry.title_key.clone(),
                    cause_key: entry.cause_key.clone(),
                    remediation_key: entry.remediation_key.clone(),
                    indeterminate_reason: Some(err.to_string()),
                    evidence: vec![],
                    repair: None,
                    duration_ms: start.elapsed().as_millis() as u64,
                },
            },
            "phase0.android.sandbox" => {
                let mut evidence = vec![EvidenceItem {
                    key: "limits_count".into(),
                    label: "Active sandbox boundaries".into(),
                    value: env.platform_limits.len().to_string(),
                    numeric_metric: Some(env.platform_limits.len() as f64),
                }];
                if let Some(snap) = self.android_snap {
                    evidence.push(EvidenceItem {
                        key: "android_transport".into(),
                        label: "ConnectivityManager transport".into(),
                        value: format!(
                            "{} (validated={}, captivePortal={})",
                            snap.active_transport, snap.is_validated, snap.has_captive_portal
                        ),
                        numeric_metric: None,
                    });
                }
                ProbeResult {
                    probe_id: entry.id.clone(),
                    phase: entry.phase,
                    domain: entry.domain,
                    frequency: entry.frequency,
                    status: DiagnosisStatus::Rejected,
                    severity: FindingSeverity::Info,
                    title_key: entry.title_key.clone(),
                    cause_key: entry.cause_key.clone(),
                    remediation_key: entry.remediation_key.clone(),
                    indeterminate_reason: None,
                    evidence,
                    repair: None,
                    duration_ms: start.elapsed().as_millis() as u64,
                }
            }
            "phase1.link.interface_state" => {
                if let Some(snap) = self.android_snap {
                    let link_down = snap.active_transport == "None";
                    return ProbeResult {
                        probe_id: entry.id.clone(),
                        phase: entry.phase,
                        domain: entry.domain,
                        frequency: entry.frequency,
                        status: if link_down {
                            DiagnosisStatus::Confirmed
                        } else {
                            DiagnosisStatus::Rejected
                        },
                        severity: if link_down {
                            FindingSeverity::Critical
                        } else {
                            FindingSeverity::Info
                        },
                        title_key: entry.title_key.clone(),
                        cause_key: entry.cause_key.clone(),
                        remediation_key: entry.remediation_key.clone(),
                        indeterminate_reason: None,
                        evidence: vec![EvidenceItem {
                            key: "active_transport".into(),
                            label: "Active transport".into(),
                            value: snap.active_transport.clone(),
                            numeric_metric: None,
                        }],
                        repair: if link_down {
                            entry.repair.clone()
                        } else {
                            None
                        },
                        duration_ms: start.elapsed().as_millis() as u64,
                    };
                }

                match self.platform.read_network_interfaces() {
                    Ok(adapters) => {
                        let active_non_loopback: Vec<&NetworkAdapterSummary> = adapters
                            .iter()
                            .filter(|a| a.interface_type != "Loopback" && a.oper_status == "Up")
                            .collect();
                        let link_down = active_non_loopback.is_empty();
                        ProbeResult {
                            probe_id: entry.id.clone(),
                            phase: entry.phase,
                            domain: entry.domain,
                            frequency: entry.frequency,
                            status: if link_down {
                                DiagnosisStatus::Confirmed
                            } else {
                                DiagnosisStatus::Rejected
                            },
                            severity: if link_down {
                                FindingSeverity::Critical
                            } else {
                                FindingSeverity::Info
                            },
                            title_key: entry.title_key.clone(),
                            cause_key: entry.cause_key.clone(),
                            remediation_key: entry.remediation_key.clone(),
                            indeterminate_reason: None,
                            evidence: vec![
                                EvidenceItem {
                                    key: "active_adapters".into(),
                                    label: "Active non-loopback interfaces".into(),
                                    value: active_non_loopback
                                        .iter()
                                        .map(|a| format!("{} ({})", a.name, a.interface_type))
                                        .collect::<Vec<_>>()
                                        .join(", "),
                                    numeric_metric: Some(active_non_loopback.len() as f64),
                                },
                                EvidenceItem {
                                    key: "total_adapters".into(),
                                    label: "Total interfaces enumerated".into(),
                                    value: adapters.len().to_string(),
                                    numeric_metric: None,
                                },
                            ],
                            repair: if link_down {
                                entry.repair.clone()
                            } else {
                                None
                            },
                            duration_ms: start.elapsed().as_millis() as u64,
                        }
                    }
                    Err(err) => ProbeResult {
                        probe_id: entry.id.clone(),
                        phase: entry.phase,
                        domain: entry.domain,
                        frequency: entry.frequency,
                        status: DiagnosisStatus::Indeterminate,
                        severity: FindingSeverity::Warning,
                        title_key: entry.title_key.clone(),
                        cause_key: entry.cause_key.clone(),
                        remediation_key: entry.remediation_key.clone(),
                        indeterminate_reason: Some(err.to_string()),
                        evidence: vec![],
                        repair: None,
                        duration_ms: start.elapsed().as_millis() as u64,
                    },
                }
            }
            _ => ProbeResult {
                probe_id: entry.id.clone(),
                phase: entry.phase,
                domain: entry.domain,
                frequency: entry.frequency,
                status: DiagnosisStatus::Passthrough,
                severity: FindingSeverity::Info,
                title_key: entry.title_key.clone(),
                cause_key: entry.cause_key.clone(),
                remediation_key: entry.remediation_key.clone(),
                indeterminate_reason: Some(
                    "Registered in Phase 2 catalog; OS probe lands in Phases 3–6.".into(),
                ),
                evidence: vec![],
                repair: None,
                duration_ms: start.elapsed().as_millis() as u64,
            },
        }
    }
}

struct DemoFixtureExecutor {
    mode: RunMode,
    profile_remediated: bool,
}

impl ProbeExecutor for DemoFixtureExecutor {
    fn execute(&self, entry: &CatalogEntry, _env: &EnvironmentContext) -> ProbeResult {
        match self.mode {
            RunMode::DemoShortCircuit => {
                if entry.id == "phase1.link.interface_state" {
                    return ProbeResult {
                        probe_id: entry.id.clone(),
                        phase: entry.phase,
                        domain: entry.domain,
                        frequency: entry.frequency,
                        status: DiagnosisStatus::Confirmed,
                        severity: FindingSeverity::Critical,
                        title_key: entry.title_key.clone(),
                        cause_key: entry.cause_key.clone(),
                        remediation_key: entry.remediation_key.clone(),
                        indeterminate_reason: None,
                        evidence: vec![
                            EvidenceItem {
                                key: "oper_status".into(),
                                label: "Adapter operational status".into(),
                                value: "Down (No carrier / Wi-Fi disconnected)".into(),
                                numeric_metric: Some(1.0),
                            },
                            EvidenceItem {
                                key: "packet_loss_pct".into(),
                                label: "Gateway probe loss".into(),
                                value: "100%".into(),
                                numeric_metric: Some(100.0),
                            },
                        ],
                        repair: entry.repair.clone(),
                        duration_ms: 4,
                    };
                }
            }
            RunMode::DemoWorseningTrend => {
                if entry.id == "phase2.vpn.kill_switch" && !self.profile_remediated {
                    return ProbeResult {
                        probe_id: entry.id.clone(),
                        phase: entry.phase,
                        domain: entry.domain,
                        frequency: entry.frequency,
                        status: DiagnosisStatus::Confirmed,
                        severity: FindingSeverity::Warning,
                        title_key: entry.title_key.clone(),
                        cause_key: entry.cause_key.clone(),
                        remediation_key: entry.remediation_key.clone(),
                        indeterminate_reason: None,
                        evidence: vec![EvidenceItem {
                            key: "stale_routes".into(),
                            label: "Residual kill-switch routes".into(),
                            value: "2 active stale routes".into(),
                            numeric_metric: Some(2.0),
                        }],
                        repair: entry.repair.clone(),
                        duration_ms: 5,
                    };
                }
                if entry.id == "phase5.storage.smart_trend" {
                    return ProbeResult {
                        probe_id: entry.id.clone(),
                        phase: entry.phase,
                        domain: entry.domain,
                        frequency: entry.frequency,
                        status: DiagnosisStatus::Confirmed,
                        severity: FindingSeverity::Critical,
                        title_key: entry.title_key.clone(),
                        cause_key: entry.cause_key.clone(),
                        remediation_key: entry.remediation_key.clone(),
                        indeterminate_reason: None,
                        evidence: vec![EvidenceItem {
                            key: "smart_attr_197".into(),
                            label: "SMART 197 Current Pending Sectors (fixture)".into(),
                            value: "14 sectors (up from 2)".into(),
                            numeric_metric: Some(14.0),
                        }],
                        repair: entry.repair.clone(),
                        duration_ms: 6,
                    };
                }
                if entry.id == "phase3.connectivity.dns_cache" {
                    return ProbeResult {
                        probe_id: entry.id.clone(),
                        phase: entry.phase,
                        domain: entry.domain,
                        frequency: entry.frequency,
                        status: DiagnosisStatus::Confirmed,
                        severity: FindingSeverity::Warning,
                        title_key: entry.title_key.clone(),
                        cause_key: entry.cause_key.clone(),
                        remediation_key: entry.remediation_key.clone(),
                        indeterminate_reason: None,
                        evidence: vec![EvidenceItem {
                            key: "stale_dns_entries".into(),
                            label: "Stale resolver cache entries (fixture)".into(),
                            value: "6 stale records".into(),
                            numeric_metric: Some(6.0),
                        }],
                        repair: entry.repair.clone(),
                        duration_ms: 3,
                    };
                }
            }
            _ => {}
        }

        let baseline_metric = if entry.id == "phase5.storage.smart_trend" {
            Some(2.0)
        } else {
            None
        };

        ProbeResult {
            probe_id: entry.id.clone(),
            phase: entry.phase,
            domain: entry.domain,
            frequency: entry.frequency,
            status: DiagnosisStatus::Rejected,
            severity: FindingSeverity::Info,
            title_key: entry.title_key.clone(),
            cause_key: entry.cause_key.clone(),
            remediation_key: entry.remediation_key.clone(),
            indeterminate_reason: None,
            evidence: vec![EvidenceItem {
                key: if entry.id == "phase5.storage.smart_trend" {
                    "smart_attr_197".into()
                } else {
                    "fixture_status".into()
                },
                label: if entry.id == "phase5.storage.smart_trend" {
                    "SMART 197 Current Pending Sectors (fixture)".into()
                } else {
                    "Check status".into()
                },
                value: if entry.id == "phase5.storage.smart_trend" {
                    "2 sectors (baseline)".into()
                } else {
                    "No issue detected".into()
                },
                numeric_metric: baseline_metric,
            }],
            repair: None,
            duration_ms: 2,
        }
    }
}

#[tauri::command]
fn get_catalog() -> Vec<CatalogEntry> {
    default_catalog()
}

#[tauri::command]
fn get_environment_context(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<EnvironmentContext, String> {
    let (env, _) = collect_live_environment(&app, &state)?;
    if let Ok(store) = state.store.lock() {
        let _ = store.record_environment_snapshot(&env);
    }
    Ok(env)
}

#[tauri::command]
fn run_cascade(
    app: AppHandle,
    mode: RunMode,
    target_domain: ProblemDomain,
    state: State<'_, AppState>,
) -> Result<CascadeRun, String> {
    let (env, android_snap) = collect_live_environment(&app, &state)?;
    let engine = CascadeEngine::new(default_catalog());

    let profile_remediated = state
        .store
        .lock()
        .ok()
        .and_then(|s| s.get_setting("demo_repair_profile").ok().flatten())
        .map(|v| v == "remediated")
        .unwrap_or(false);

    let run = match mode {
        RunMode::FullCascade | RunMode::ProblemPicker => {
            let exec = LivePhase2Executor {
                platform: state.platform.as_ref(),
                android_snap: android_snap.as_ref(),
            };
            engine.run(mode, target_domain, env, &exec)
        }
        RunMode::DemoShortCircuit | RunMode::DemoHealthy | RunMode::DemoWorseningTrend => {
            let exec = DemoFixtureExecutor {
                mode: mode.clone(),
                profile_remediated,
            };
            engine.run(mode, target_domain, env, &exec)
        }
    };

    if let Ok(store) = state.store.lock() {
        let _ = store.save_cascade_run(&run);
    }

    Ok(run)
}

#[tauri::command]
fn list_diagnostic_runs(
    limit: usize,
    state: State<'_, AppState>,
) -> Result<Vec<StoredRunSummary>, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store
        .list_cascade_runs(limit.clamp(1, 50))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn get_diagnostic_run(id: String, state: State<'_, AppState>) -> Result<Option<CascadeRun>, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store.get_cascade_run(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn diff_diagnostic_runs(
    older_id: String,
    newer_id: String,
    state: State<'_, AppState>,
) -> Result<Option<RunDiff>, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store
        .diff_stored_runs(&older_id, &newer_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn execute_repair_action(
    app: AppHandle,
    action_id: String,
    confirmed: bool,
    state: State<'_, AppState>,
) -> Result<RepairExecutionOutcome, String> {
    let (env, _) = collect_live_environment(&app, &state)?;
    let store = state.store.lock().map_err(|e| e.to_string())?;

    let outcome = match action_id.as_str() {
        // Class 1: RR_NORISK (automatic, non-persistent, zero data-loss risk)
        "repair.demo.flush_session_cache" => {
            let before = store
                .get_setting("session_cache_state")
                .map_err(|e| e.to_string())?
                .unwrap_or_else(|| "warm".to_string());
            execute_guarded_repair(
                "repair.demo.flush_session_cache",
                "repair.norisk.cache.title",
                RepairRisk::NoRisk,
                env.management_mode,
                false,
                false,
                before,
                "{\"cache\":\"warm\"}".into(),
                None,
                || {
                    let ts = Utc::now().to_rfc3339();
                    store
                        .set_setting("session_cache_state", &format!("flushed:{ts}"))
                        .map_err(|e| e.to_string())?;
                    Ok((
                        format!("flushed:{ts}"),
                        format!("{{\"flushedAt\":\"{ts}\"}}"),
                        "Transient local cache flushed safely (RR_NORISK).".to_string(),
                    ))
                },
                || {
                    store
                        .get_setting("session_cache_state")
                        .ok()
                        .flatten()
                        .map(|v| v.starts_with("flushed:"))
                        .unwrap_or(false)
                },
            )
            .map_err(|e| e.to_string())?
        }

        // Class 2: RR_ROLLBACK (guided, requires confirmation + persistent rollback + verification)
        "repair.demo.guided_config" => {
            let before = store
                .get_setting("demo_repair_profile")
                .map_err(|e| e.to_string())?
                .unwrap_or_else(|| "baseline".to_string());
            let before_json = serde_json::json!({ "profile": before }).to_string();
            execute_guarded_repair(
                "repair.demo.guided_config",
                "repair.guided.demo.title",
                RepairRisk::Rollback,
                env.management_mode,
                false,
                confirmed,
                before,
                before_json,
                None,
                || {
                    store
                        .set_setting("demo_repair_profile", "remediated")
                        .map_err(|e| e.to_string())?;
                    Ok((
                        "remediated".to_string(),
                        "{\"profile\":\"remediated\"}".to_string(),
                        "Guided configuration applied and saved to Rollback Center (RR_ROLLBACK)."
                            .to_string(),
                    ))
                },
                || {
                    store
                        .get_setting("demo_repair_profile")
                        .ok()
                        .flatten()
                        .as_deref()
                        == Some("remediated")
                },
            )
            .map_err(|e| e.to_string())?
        }

        // Class 3: RR_NOROLLBACK (navigated to native OS settings panel)
        "repair.demo.navigated_network"
        | "repair.navigated.restart_required"
        | "repair.navigated.backup_disk" => {
            let target = match action_id.as_str() {
                "repair.navigated.restart_required" => "windowsupdate",
                _ => "internet",
            };
            execute_guarded_repair(
                &action_id,
                "repair.link.nav.title",
                RepairRisk::NoRollback,
                env.management_mode,
                false,
                true,
                "user_navigation_required".into(),
                "{}".into(),
                None,
                || {
                    if env.platform == sondakit_core::PlatformKind::Android {
                        let res = app.sondakit_android().open_settings_panel(target.to_string())?;
                        Ok((
                            res.action_used.clone(),
                            serde_json::json!({ "action": res.action_used }).to_string(),
                            res.note,
                        ))
                    } else if action_id == "repair.navigated.backup_disk" {
                        Ok((
                            "hardware_backup_banner".to_string(),
                            "{\"guidance\":\"backup_first_no_fsck\"}".to_string(),
                            "Hardware fault cannot be fixed in software. Follow backup guidance."
                                .to_string(),
                        ))
                    } else {
                        let uri = state
                            .platform
                            .open_os_settings(target)
                            .map_err(|e| e.to_string())?;
                        Ok((
                            uri.clone(),
                            serde_json::json!({ "uri": uri }).to_string(),
                            format!("Opened native OS settings ({uri})."),
                        ))
                    }
                },
                || true,
            )
            .map_err(|e| e.to_string())?
        }

        _ => return Err(format!("Unknown repair action: {action_id}")),
    };

    let _ = store.record_audit(&outcome.audit_record);
    if let Some(ref rb) = outcome.rollback_entry {
        let _ = store.save_rollback_entry(rb);
    }

    Ok(outcome)
}

#[tauri::command]
fn revert_rollback_entry(
    rollback_id: String,
    state: State<'_, AppState>,
) -> Result<RepairExecutionOutcome, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    let entry = store
        .get_rollback_entry(&rollback_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Rollback entry not found: {rollback_id}"))?;

    if entry.reverted_at.is_some() {
        return Err("This change was already reverted.".to_string());
    }

    let outcome = match entry.action_id.as_str() {
        "repair.demo.guided_config" => {
            let target_profile = serde_json::from_str::<serde_json::Value>(&entry.before_payload_json)
                .ok()
                .and_then(|v| v.get("profile").and_then(|p| p.as_str()).map(String::from))
                .unwrap_or_else(|| "baseline".to_string());
            execute_guarded_rollback(
                &entry,
                || {
                    store
                        .set_setting("demo_repair_profile", &target_profile)
                        .map_err(|e| e.to_string())?;
                    Ok((
                        target_profile.clone(),
                        format!("Restored demo_repair_profile to '{target_profile}'."),
                    ))
                },
                || {
                    store
                        .get_setting("demo_repair_profile")
                        .ok()
                        .flatten()
                        .as_deref()
                        == Some(target_profile.as_str())
                },
            )
            .map_err(|e| e.to_string())?
        }
        "spike.uac.hklm_marker" => execute_guarded_rollback(
            &entry,
            || {
                let res = state
                    .platform
                    .execute_uac_spike("rollback")
                    .map_err(|e| e.to_string())?;
                Ok((res.after_state, res.message))
            },
            || {
                state
                    .platform
                    .read_uac_spike_status()
                    .map(|s| s.current_state == "not_present")
                    .unwrap_or(false)
            },
        )
        .map_err(|e| e.to_string())?,
        other => return Err(format!("Unsupported rollback action: {other}")),
    };

    let _ = store.record_audit(&outcome.audit_record);
    if outcome.verified {
        let _ = store.mark_rollback_reverted(&entry.id);
    }

    Ok(outcome)
}

#[tauri::command]
fn run_phase1_spike_reads(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<Phase1SpikePayload, String> {
    let (sqlite_ok, snapshot_count) = match state.store.lock() {
        Ok(store) => match store.count_snapshots() {
            Ok(c) => (true, c),
            Err(_) => (false, 0),
        },
        Err(_) => (false, 0),
    };

    let (android_snapshot, android_bridge_note) =
        match app.sondakit_android().get_environment_snapshot() {
            Ok(snap) => (
                Some(snap),
                "Connected to internal SondakitAndroidPlugin (ConnectivityManager + BatteryManager)."
                    .to_string(),
            ),
            Err(note) => (None, note),
        };

    let (network_read_ok, network_adapters, network_read_note) = match state
        .platform
        .read_network_interfaces()
    {
        Ok(adapters) => (
            true,
            adapters,
            "Read natively via Win32 IP Helper API (GetAdaptersAddresses) without admin rights."
                .to_string(),
        ),
        Err(err) => {
            if let Some(ref snap) = android_snapshot {
                let summary = NetworkAdapterSummary {
                    name: if snap.interface_name.is_empty() {
                        snap.active_transport.clone()
                    } else {
                        snap.interface_name.clone()
                    },
                    description: format!(
                        "{} (validated={}, metered={}, captivePortal={}, privateDns={})",
                        snap.active_transport,
                        snap.is_validated,
                        snap.is_metered,
                        snap.has_captive_portal,
                        snap.private_dns_server
                            .as_deref()
                            .unwrap_or(if snap.private_dns_active { "auto" } else { "off" })
                    ),
                    interface_type: snap.active_transport.clone(),
                    oper_status: if snap.is_validated {
                        "Validated".to_string()
                    } else {
                        "Connected".to_string()
                    },
                    ipv4_addresses: snap
                        .link_addresses
                        .iter()
                        .filter(|a| !a.contains(':'))
                        .cloned()
                        .collect(),
                    ipv6_addresses: snap
                        .link_addresses
                        .iter()
                        .filter(|a| a.contains(':'))
                        .cloned()
                        .collect(),
                    dns_servers: snap.dns_servers.clone(),
                    mtu: snap.mtu,
                    dhcp_enabled: None,
                };
                (
                    true,
                    vec![summary],
                    "Read natively via Android Kotlin ConnectivityManager (sandbox-safe)."
                        .to_string(),
                )
            } else {
                (false, vec![], err.to_string())
            }
        }
    };

    let (event_log_read_ok, recent_events, event_log_note) =
        match state.platform.read_recent_system_events(8) {
            Ok(events) => (
                true,
                events,
                "Read natively via Win32 Event Log API (System channel) without admin rights."
                    .to_string(),
            ),
            Err(err) => (false, vec![], err.to_string()),
        };

    let uac_status = state
        .platform
        .read_uac_spike_status()
        .unwrap_or(UacSpikeStatus {
            supported: false,
            registry_path: String::new(),
            value_name: String::new(),
            current_state: "unsupported".to_string(),
            requires_uac: false,
        });

    Ok(Phase1SpikePayload {
        sqlite_ok,
        sqlite_path: state.paths.db_path.display().to_string(),
        storage_mode: format!("{:?}", state.paths.mode),
        snapshot_count,
        network_read_ok,
        network_read_note,
        network_adapters,
        event_log_read_ok,
        event_log_note,
        recent_events,
        uac_status,
        android_snapshot,
        android_bridge_note,
    })
}

#[tauri::command]
fn run_uac_spike_action(
    action: String,
    confirmed: bool,
    state: State<'_, AppState>,
) -> Result<UacSpikeOutcome, String> {
    let env = state
        .platform
        .collect_environment(
            state.paths.mode,
            state.paths.data_dir.display().to_string(),
        )
        .map_err(|e| e.to_string())?;

    let before = state
        .platform
        .read_uac_spike_status()
        .map_err(|e| e.to_string())?;

    validate_repair_gate(
        RepairRisk::Rollback,
        env.management_mode,
        false,
        confirmed,
        !before.current_state.is_empty(),
        None,
    )
    .map_err(|e| e.to_string())?;

    let outcome = state
        .platform
        .execute_uac_spike(&action)
        .map_err(|e| e.to_string())?;

    if let Ok(store) = state.store.lock() {
        let audit = AuditRecord {
            id: Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            action_id: format!("spike.uac.{action}"),
            risk: RepairRisk::Rollback,
            actor: "user_confirmed_uac".to_string(),
            before_state: outcome.before_state.clone(),
            after_state: outcome.after_state.clone(),
            outcome: if outcome.verified_by_non_admin_read {
                "verified_ok".to_string()
            } else {
                "verification_mismatch".to_string()
            },
            verification_passed: Some(outcome.verified_by_non_admin_read),
        };
        let _ = store.record_audit(&audit);

        if action == "apply" && outcome.verified_by_non_admin_read {
            let rb = RollbackEntry {
                id: Uuid::new_v4().to_string(),
                created_at: Utc::now(),
                action_id: "spike.uac.hklm_marker".to_string(),
                title_key: "spike.uac.title".to_string(),
                before_payload_json: serde_json::json!({ "state": outcome.before_state }).to_string(),
                after_payload_json: serde_json::json!({ "state": outcome.after_state }).to_string(),
                reverted_at: None,
            };
            let _ = store.save_rollback_entry(&rb);
        } else if action == "rollback" && outcome.verified_by_non_admin_read {
            if let Ok(entries) = store.list_rollback_entries() {
                for entry in entries
                    .into_iter()
                    .filter(|e| e.action_id == "spike.uac.hklm_marker" && e.reverted_at.is_none())
                {
                    let _ = store.mark_rollback_reverted(&entry.id);
                }
            }
        }
    }

    Ok(outcome)
}

#[tauri::command]
fn open_android_settings_panel(
    app: AppHandle,
    panel: String,
) -> Result<SettingsPanelResponse, String> {
    app.sondakit_android().open_settings_panel(panel)
}

#[tauri::command]
fn toggle_android_foreground_service(
    app: AppHandle,
    active: bool,
    label: Option<String>,
) -> Result<ForegroundServiceResponse, String> {
    app.sondakit_android()
        .toggle_foreground_service(active, label)
}

#[tauri::command]
fn get_storage_state(state: State<'_, AppState>) -> Result<StorageStatePayload, String> {
    let store = state.store.lock().map_err(|e| e.to_string())?;
    let theme = store
        .get_setting("theme")
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| "light".to_string());
    let view_mode = store
        .get_setting("viewMode")
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| "simple".to_string());
    let demo_repair_profile = store
        .get_setting("demo_repair_profile")
        .map_err(|e| e.to_string())?
        .unwrap_or_else(|| "baseline".to_string());
    let snapshots = store
        .list_recent_snapshots(10)
        .map_err(|e| e.to_string())?;
    let runs = store.list_cascade_runs(20).map_err(|e| e.to_string())?;
    let audit_log = store.list_recent_audit(25).map_err(|e| e.to_string())?;
    let rollback_entries = store.list_rollback_entries().map_err(|e| e.to_string())?;

    Ok(StorageStatePayload {
        theme,
        view_mode,
        storage_mode: format!("{:?}", state.paths.mode),
        db_path: state.paths.db_path.display().to_string(),
        demo_repair_profile,
        snapshots,
        runs,
        audit_log,
        rollback_entries,
    })
}

#[tauri::command]
fn save_ui_preference(
    key: String,
    value: String,
    state: State<'_, AppState>,
) -> Result<(), String> {
    if key != "theme" && key != "viewMode" {
        return Err(format!("Unsupported preference key: {key}"));
    }
    let store = state.store.lock().map_err(|e| e.to_string())?;
    store.set_setting(&key, &value).map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_sondakit_android::init())
        .setup(|app| {
            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()));

            let is_portable = exe_dir
                .as_deref()
                .map(|d| d.join(sondakit_storage::PORTABLE_MARKER_FILE).exists())
                .unwrap_or(false);
            let fallback_dir = if is_portable {
                PathBuf::from("./data")
            } else {
                app.path()
                    .app_local_data_dir()
                    .unwrap_or_else(|_| PathBuf::from("./data"))
            };
            let paths = resolve_storage_paths(exe_dir.as_deref(), &fallback_dir);

            let store = LocalStore::open(&paths.db_path).or_else(|_| LocalStore::open_in_memory())?;
            let platform = create_platform_adapter();

            let mut win_builder =
                WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()));
            #[cfg(not(target_os = "android"))]
            {
                win_builder = win_builder
                    .title("Sondakit")
                    .inner_size(1180.0, 780.0)
                    .min_inner_size(360.0, 580.0)
                    .resizable(true);
            }
            #[cfg(target_os = "windows")]
            if let Some(ref webview_dir) = paths.webview_cache_dir {
                let _ = std::fs::create_dir_all(webview_dir);
                win_builder = win_builder.data_directory(webview_dir.clone());
            }
            win_builder.build()?;

            app.manage(AppState {
                store: Mutex::new(store),
                paths,
                platform,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_catalog,
            get_environment_context,
            run_cascade,
            list_diagnostic_runs,
            get_diagnostic_run,
            diff_diagnostic_runs,
            execute_repair_action,
            revert_rollback_entry,
            run_phase1_spike_reads,
            run_uac_spike_action,
            open_android_settings_panel,
            toggle_android_foreground_service,
            get_storage_state,
            save_ui_preference,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Sondakit application");
}

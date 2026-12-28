use std::path::PathBuf;
use std::sync::Mutex;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sondakit_core::{
    EnvironmentContext, ManagementMode, NetworkAdapterSummary, PowerSource, RepairRisk,
    SystemEventEntry,
};
use sondakit_platform::{create_platform_adapter, PlatformAdapter, UacSpikeOutcome, UacSpikeStatus};
use sondakit_safety::{validate_repair_gate, AuditRecord, RollbackEntry};
use sondakit_storage::{resolve_storage_paths, LocalStore, StoragePaths, StoredSnapshotSummary};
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
    pub snapshots: Vec<StoredSnapshotSummary>,
    pub audit_log: Vec<AuditRecord>,
    pub rollback_entries: Vec<RollbackEntry>,
}

#[tauri::command]
fn get_environment_context(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<EnvironmentContext, String> {
    let mut env = state
        .platform
        .collect_environment(
            state.paths.mode,
            state.paths.data_dir.display().to_string(),
        )
        .map_err(|e| e.to_string())?;

    // Merge real Kotlin ConnectivityManager / BatteryManager / Build data on Android.
    if let Ok(android_snap) = app.sondakit_android().get_environment_snapshot() {
        env.os_version = format!(
            "Android {} (API {})",
            android_snap.android_release, android_snap.sdk_int
        );
        env.power.battery_percent = android_snap.battery_percent;
        env.power.charging = android_snap.charging;
        env.power.source = match android_snap.power_source.as_str() {
            "ac" => PowerSource::Ac,
            "battery" => PowerSource::Battery,
            _ => PowerSource::Unknown,
        };
        env.management_mode = if android_snap.is_work_or_mdm_managed {
            ManagementMode::MdmManaged
        } else {
            ManagementMode::Personal
        };
    }

    if let Ok(store) = state.store.lock() {
        let _ = store.record_environment_snapshot(&env);
    }

    Ok(env)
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

    // Enforce hardcoded safety gate before requesting on-demand UAC.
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
    let snapshots = store
        .list_recent_snapshots(10)
        .map_err(|e| e.to_string())?;
    let audit_log = store.list_recent_audit(15).map_err(|e| e.to_string())?;
    let rollback_entries = store.list_rollback_entries().map_err(|e| e.to_string())?;

    Ok(StorageStatePayload {
        theme,
        view_mode,
        storage_mode: format!("{:?}", state.paths.mode),
        db_path: state.paths.db_path.display().to_string(),
        snapshots,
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

            // Check portable marker FIRST so installed app_local_data_dir is never touched in USB portable mode.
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
            get_environment_context,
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

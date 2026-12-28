use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sondakit_core::diff::{diff_cascade_runs, RunDiff};
use sondakit_core::{CascadeRun, EnvironmentContext, ProblemDomain, RepairRisk, RunMode, StorageMode};
use sondakit_safety::{AuditRecord, RollbackEntry};
use thiserror::Error;
use uuid::Uuid;

pub const PORTABLE_MARKER_FILE: &str = "sondakit.portable";

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredSnapshotSummary {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub os_name: String,
    pub os_version: String,
    pub privilege_level: String,
    pub power_source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredRunSummary {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub mode: RunMode,
    pub target_domain: ProblemDomain,
    pub root_cause_probe_id: Option<String>,
    pub confirmed_count: usize,
    pub skipped_phases: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolRunRecord {
    pub id: String,
    pub created_at: DateTime<Utc>,
    pub tool_id: String,
    pub target: String,
    pub status: String, // "ok" | "warn" | "err"
    pub summary: String,
    pub details_json: String,
}

#[derive(Debug, Clone)]
pub struct StoragePaths {
    pub mode: StorageMode,
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub webview_cache_dir: Option<PathBuf>,
}

/// True when the executable should run in USB zero-trace portable mode:
/// either a `sondakit.portable` marker sits next to it, or the executable
/// file name itself contains "portable" (the single-file portable download,
/// e.g. `Sondakit-0.2.0-windows-x64-portable.exe`).
pub fn is_portable_exe(exe_path: &Path) -> bool {
    if let Some(dir) = exe_path.parent() {
        if dir.join(PORTABLE_MARKER_FILE).exists() {
            return true;
        }
    }
    exe_path
        .file_stem()
        .map(|stem| stem.to_string_lossy().to_lowercase().contains("portable"))
        .unwrap_or(false)
}

/// Resolves storage paths honoring USB zero-trace portable mode.
pub fn resolve_storage_paths_for_exe(
    exe_path: Option<&Path>,
    fallback_app_data_dir: &Path,
) -> StoragePaths {
    if let Some(exe) = exe_path {
        if is_portable_exe(exe) {
            if let Some(dir) = exe.parent() {
                let data_dir = dir.join("data");
                return StoragePaths {
                    mode: StorageMode::Portable,
                    db_path: data_dir.join("sondakit.db"),
                    webview_cache_dir: Some(data_dir.join("webview2")),
                    data_dir,
                };
            }
        }
    }

    let data_dir = fallback_app_data_dir.to_path_buf();
    StoragePaths {
        mode: StorageMode::Installed,
        db_path: data_dir.join("sondakit.db"),
        webview_cache_dir: None,
        data_dir,
    }
}

/// Directory-based variant kept for callers that only know the exe directory.
pub fn resolve_storage_paths(exe_dir: Option<&Path>, fallback_app_data_dir: &Path) -> StoragePaths {
    let exe = exe_dir.map(|dir| dir.join("sondakit-app"));
    resolve_storage_paths_for_exe(exe.as_deref(), fallback_app_data_dir)
}

pub struct LocalStore {
    conn: Connection,
    db_path: PathBuf,
}

impl LocalStore {
    pub fn open(db_path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        let store = Self {
            conn,
            db_path: db_path.to_path_buf(),
        };
        store.migrate()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let store = Self {
            conn,
            db_path: PathBuf::from(":memory:"),
        };
        store.migrate()?;
        Ok(store)
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn migrate(&self) -> Result<(), StorageError> {
        self.conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS schema_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS environment_snapshots (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                action_id TEXT NOT NULL,
                risk TEXT NOT NULL,
                actor TEXT NOT NULL,
                before_state TEXT NOT NULL,
                after_state TEXT NOT NULL,
                outcome TEXT NOT NULL,
                verification_passed INTEGER
            );
            CREATE TABLE IF NOT EXISTS rollback_records (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                action_id TEXT NOT NULL,
                title_key TEXT NOT NULL,
                before_payload_json TEXT NOT NULL,
                after_payload_json TEXT NOT NULL,
                reverted_at TEXT
            );
            CREATE TABLE IF NOT EXISTS diagnostic_runs (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                mode TEXT NOT NULL,
                root_cause_probe_id TEXT,
                payload_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS tool_runs (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                tool_id TEXT NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                summary TEXT NOT NULL,
                details_json TEXT NOT NULL
            );
            INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', '3');
            ",
        )?;
        Ok(())
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), StorageError> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO settings (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![key, value, now],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StorageError> {
        let val = self
            .conn
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()?;
        Ok(val)
    }

    pub fn record_environment_snapshot(
        &self,
        env: &EnvironmentContext,
    ) -> Result<String, StorageError> {
        let id = Uuid::new_v4().to_string();
        let created_at = env.collected_at.to_rfc3339();
        let payload_json = serde_json::to_string(env)?;
        self.conn.execute(
            "INSERT INTO environment_snapshots (id, created_at, payload_json) VALUES (?1, ?2, ?3)",
            params![id, created_at, payload_json],
        )?;
        Ok(id)
    }

    pub fn count_snapshots(&self) -> Result<u64, StorageError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM environment_snapshots",
            [],
            |row| row.get(0),
        )?;
        Ok(count.max(0) as u64)
    }

    pub fn list_recent_snapshots(
        &self,
        limit: usize,
    ) -> Result<Vec<StoredSnapshotSummary>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, created_at, payload_json
             FROM environment_snapshots
             ORDER BY created_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let id: String = row.get(0)?;
            let created_raw: String = row.get(1)?;
            let payload_json: String = row.get(2)?;
            Ok((id, created_raw, payload_json))
        })?;

        let mut results = Vec::new();
        for row in rows {
            let (id, created_raw, payload_json) = row?;
            let env: EnvironmentContext = serde_json::from_str(&payload_json)?;
            let created_at = DateTime::parse_from_rfc3339(&created_raw)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or(env.collected_at);
            results.push(StoredSnapshotSummary {
                id,
                created_at,
                os_name: env.os_name,
                os_version: env.os_version,
                privilege_level: format!("{:?}", env.privilege_level),
                power_source: format!("{:?}", env.power.source),
            });
        }
        Ok(results)
    }

    pub fn record_audit(&self, entry: &AuditRecord) -> Result<(), StorageError> {
        let risk = serde_json::to_string(&entry.risk)?;
        self.conn.execute(
            "INSERT INTO audit_log
             (id, timestamp, action_id, risk, actor, before_state, after_state, outcome, verification_passed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                entry.id,
                entry.timestamp.to_rfc3339(),
                entry.action_id,
                risk,
                entry.actor,
                entry.before_state,
                entry.after_state,
                entry.outcome,
                entry.verification_passed.map(|b| if b { 1 } else { 0 })
            ],
        )?;
        Ok(())
    }

    pub fn list_recent_audit(&self, limit: usize) -> Result<Vec<AuditRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, timestamp, action_id, risk, actor, before_state, after_state, outcome, verification_passed
             FROM audit_log
             ORDER BY timestamp DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, Option<i64>>(8)?,
            ))
        })?;

        let mut records = Vec::new();
        for row in rows {
            let (id, ts, action_id, risk_raw, actor, before_state, after_state, outcome, verified) =
                row?;
            let risk: RepairRisk = serde_json::from_str(&risk_raw).unwrap_or(RepairRisk::NoRisk);
            let timestamp = DateTime::parse_from_rfc3339(&ts)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            records.push(AuditRecord {
                id,
                timestamp,
                action_id,
                risk,
                actor,
                before_state,
                after_state,
                outcome,
                verification_passed: verified.map(|v| v != 0),
            });
        }
        Ok(records)
    }

    pub fn save_rollback_entry(&self, entry: &RollbackEntry) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO rollback_records
             (id, created_at, action_id, title_key, before_payload_json, after_payload_json, reverted_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.id,
                entry.created_at.to_rfc3339(),
                entry.action_id,
                entry.title_key,
                entry.before_payload_json,
                entry.after_payload_json,
                entry.reverted_at.map(|dt| dt.to_rfc3339())
            ],
        )?;
        Ok(())
    }

    pub fn mark_rollback_reverted(&self, id: &str) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE rollback_records SET reverted_at = ?1 WHERE id = ?2",
            params![Utc::now().to_rfc3339(), id],
        )?;
        Ok(())
    }

    pub fn list_rollback_entries(&self) -> Result<Vec<RollbackEntry>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, created_at, action_id, title_key, before_payload_json, after_payload_json, reverted_at
             FROM rollback_records
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, Option<String>>(6)?,
            ))
        })?;

        let mut list = Vec::new();
        for row in rows {
            let (id, created_raw, action_id, title_key, before_json, after_json, reverted_raw) =
                row?;
            let created_at = DateTime::parse_from_rfc3339(&created_raw)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let reverted_at = reverted_raw.and_then(|s| {
                DateTime::parse_from_rfc3339(&s)
                    .ok()
                    .map(|dt| dt.with_timezone(&Utc))
            });
            list.push(RollbackEntry {
                id,
                created_at,
                action_id,
                title_key,
                before_payload_json: before_json,
                after_payload_json: after_json,
                reverted_at,
            });
        }
        Ok(list)
    }

    pub fn get_rollback_entry(&self, id: &str) -> Result<Option<RollbackEntry>, StorageError> {
        let row = self
            .conn
            .query_row(
                "SELECT id, created_at, action_id, title_key, before_payload_json, after_payload_json, reverted_at
                 FROM rollback_records WHERE id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, Option<String>>(6)?,
                    ))
                },
            )
            .optional()?;

        Ok(row.map(
            |(id, created_raw, action_id, title_key, before_json, after_json, reverted_raw)| {
                let created_at = DateTime::parse_from_rfc3339(&created_raw)
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now());
                let reverted_at = reverted_raw.and_then(|s| {
                    DateTime::parse_from_rfc3339(&s)
                        .ok()
                        .map(|dt| dt.with_timezone(&Utc))
                });
                RollbackEntry {
                    id,
                    created_at,
                    action_id,
                    title_key,
                    before_payload_json: before_json,
                    after_payload_json: after_json,
                    reverted_at,
                }
            },
        ))
    }

    pub fn save_cascade_run(&self, run: &CascadeRun) -> Result<(), StorageError> {
        let mode_json = serde_json::to_string(&run.mode)?;
        let payload_json = serde_json::to_string(run)?;
        self.conn.execute(
            "INSERT INTO diagnostic_runs (id, created_at, mode, root_cause_probe_id, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                run.id,
                run.completed_at.to_rfc3339(),
                mode_json,
                run.root_cause_probe_id,
                payload_json
            ],
        )?;
        Ok(())
    }

    pub fn get_cascade_run(&self, id: &str) -> Result<Option<CascadeRun>, StorageError> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT payload_json FROM diagnostic_runs WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    pub fn list_cascade_runs(&self, limit: usize) -> Result<Vec<StoredRunSummary>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT payload_json FROM diagnostic_runs ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let run: CascadeRun = serde_json::from_str(&row?)?;
            out.push(StoredRunSummary {
                id: run.id,
                created_at: run.completed_at,
                mode: run.mode,
                target_domain: run.target_domain,
                root_cause_probe_id: run.root_cause_probe_id,
                confirmed_count: run.summary.confirmed,
                skipped_phases: run.summary.skipped_phases,
            });
        }
        Ok(out)
    }

    pub fn save_tool_run(&self, record: &ToolRunRecord) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO tool_runs (id, created_at, tool_id, target, status, summary, details_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                record.id,
                record.created_at.to_rfc3339(),
                record.tool_id,
                record.target,
                record.status,
                record.summary,
                record.details_json
            ],
        )?;
        Ok(())
    }

    pub fn list_tool_runs(&self, limit: usize) -> Result<Vec<ToolRunRecord>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, created_at, tool_id, target, status, summary, details_json
             FROM tool_runs
             ORDER BY created_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, ts, tool_id, target, status, summary, details_json) = row?;
            let created_at = DateTime::parse_from_rfc3339(&ts)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            out.push(ToolRunRecord {
                id,
                created_at,
                tool_id,
                target,
                status,
                summary,
                details_json,
            });
        }
        Ok(out)
    }

    pub fn diff_stored_runs(
        &self,
        older_id: &str,
        newer_id: &str,
    ) -> Result<Option<RunDiff>, StorageError> {
        let older = self.get_cascade_run(older_id)?;
        let newer = self.get_cascade_run(newer_id)?;
        Ok(match (older, newer) {
            (Some(o), Some(n)) => Some(diff_cascade_runs(&o, &n)),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sondakit_core::{ManagementMode, PlatformKind, PowerSource, PowerStatus, PrivilegeLevel};
    use tempfile::tempdir;

    #[test]
    fn portable_marker_switches_storage_into_exe_local_data_dir() {
        let usb_dir = tempdir().unwrap();
        let app_data = tempdir().unwrap();
        fs::write(usb_dir.path().join(PORTABLE_MARKER_FILE), b"portable").unwrap();

        let paths = resolve_storage_paths(Some(usb_dir.path()), app_data.path());
        assert_eq!(paths.mode, StorageMode::Portable);
        assert_eq!(paths.data_dir, usb_dir.path().join("data"));
        assert!(paths.webview_cache_dir.is_some());
    }

    #[test]
    fn portable_in_exe_file_name_switches_to_portable_mode() {
        let dir = tempdir().unwrap();
        let exe = dir
            .path()
            .join("Sondakit-0.2.0-windows-x64-portable.exe");
        assert!(is_portable_exe(&exe));
        let paths = resolve_storage_paths_for_exe(Some(&exe), Path::new("/fallback"));
        assert_eq!(paths.mode, StorageMode::Portable);
        assert_eq!(paths.data_dir, dir.path().join("data"));
    }

    #[test]
    fn plain_exe_name_without_marker_is_installed_mode() {
        let dir = tempdir().unwrap();
        let exe = dir.path().join("Sondakit.exe");
        assert!(!is_portable_exe(&exe));
        let paths = resolve_storage_paths_for_exe(Some(&exe), Path::new("/fallback"));
        assert_eq!(paths.mode, StorageMode::Installed);
    }

    #[test]
    fn installed_mode_used_when_no_portable_marker() {
        let exe_dir = tempdir().unwrap();
        let app_data = tempdir().unwrap();

        let paths = resolve_storage_paths(Some(exe_dir.path()), app_data.path());
        assert_eq!(paths.mode, StorageMode::Installed);
        assert_eq!(paths.data_dir, app_data.path());
        assert!(paths.webview_cache_dir.is_none());
    }

    #[test]
    fn sqlite_roundtrips_settings_snapshots_audit_and_rollback() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("data").join("sondakit.db");
        let store = LocalStore::open(&db_path).unwrap();

        store.set_setting("theme", "dark").unwrap();
        assert_eq!(store.get_setting("theme").unwrap().as_deref(), Some("dark"));

        let env = EnvironmentContext {
            platform: PlatformKind::Windows,
            os_name: "Windows".into(),
            os_version: "10.0.22631".into(),
            architecture: "x86_64".into(),
            hostname_redacted: "PC-****".into(),
            privilege_level: PrivilegeLevel::Standard,
            power: PowerStatus {
                source: PowerSource::Ac,
                battery_percent: Some(98),
                charging: Some(false),
            },
            management_mode: ManagementMode::Personal,
            storage_mode: StorageMode::Portable,
            data_directory: dir.path().display().to_string(),
            platform_limits: vec![],
            collected_at: Utc::now(),
        };
        let snap_id = store.record_environment_snapshot(&env).unwrap();
        assert!(!snap_id.is_empty());
        assert_eq!(store.count_snapshots().unwrap(), 1);
        assert_eq!(store.list_recent_snapshots(5).unwrap().len(), 1);

        let rb = RollbackEntry {
            id: Uuid::new_v4().to_string(),
            created_at: Utc::now(),
            action_id: "spike.uac.hklm_marker".into(),
            title_key: "spike.uac.title".into(),
            before_payload_json: "{\"present\":false}".into(),
            after_payload_json: "{\"present\":true}".into(),
            reverted_at: None,
        };
        store.save_rollback_entry(&rb).unwrap();
        store.mark_rollback_reverted(&rb.id).unwrap();
        let listed = store.list_rollback_entries().unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].reverted_at.is_some());
        assert!(store.get_rollback_entry(&rb.id).unwrap().is_some());

        // Save two diagnostic runs and verify SQLite-backed diff
        use sondakit_core::cascade::{CascadeEngine, ProbeExecutor};
        use sondakit_core::catalog::default_catalog;
        use sondakit_core::{CatalogEntry, DiagnosisStatus, EvidenceItem, FindingSeverity, ProbeResult};

        struct OneExec(bool);
        impl ProbeExecutor for OneExec {
            fn execute(&self, entry: &CatalogEntry, _e: &EnvironmentContext) -> ProbeResult {
                let confirmed = self.0 && entry.id == "phase1.link.interface_state";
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
                    severity: FindingSeverity::Warning,
                    title_key: entry.title_key.clone(),
                    cause_key: entry.cause_key.clone(),
                    remediation_key: entry.remediation_key.clone(),
                    indeterminate_reason: None,
                    evidence: vec![EvidenceItem {
                        key: "errors".into(),
                        label: "Errors".into(),
                        value: if self.0 { "10".into() } else { "0".into() },
                        numeric_metric: Some(if self.0 { 10.0 } else { 0.0 }),
                    }],
                    repair: None,
                    duration_ms: 1,
                }
            }
        }

        let engine = CascadeEngine::new(default_catalog());
        let run1 = engine.run(RunMode::DemoHealthy, ProblemDomain::All, env.clone(), &OneExec(false));
        let run2 = engine.run(RunMode::DemoShortCircuit, ProblemDomain::All, env, &OneExec(true));
        store.save_cascade_run(&run1).unwrap();
        store.save_cascade_run(&run2).unwrap();

        let runs = store.list_cascade_runs(10).unwrap();
        assert_eq!(runs.len(), 2);
        let diff = store.diff_stored_runs(&run1.id, &run2.id).unwrap().unwrap();
        assert_eq!(diff.new_findings.len(), 1);
        assert_eq!(diff.new_findings[0].probe_id, "phase1.link.interface_state");

        // Save and list standalone Toolbox run history
        let tr = ToolRunRecord {
            id: Uuid::new_v4().to_string(),
            created_at: Utc::now(),
            tool_id: "connection_quality".into(),
            target: "1.1.1.1:443".into(),
            status: "ok".into(),
            summary: "Avg 14.2 ms, jitter 1.1 ms, 0% loss".into(),
            details_json: "{}".into(),
        };
        store.save_tool_run(&tr).unwrap();
        assert_eq!(store.list_tool_runs(10).unwrap().len(), 1);
    }
}

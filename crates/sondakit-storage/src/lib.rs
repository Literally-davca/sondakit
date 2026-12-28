use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sondakit_core::{EnvironmentContext, RepairRisk, StorageMode};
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

#[derive(Debug, Clone)]
pub struct StoragePaths {
    pub mode: StorageMode,
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub webview_cache_dir: Option<PathBuf>,
}

/// Resolves storage paths honoring USB zero-trace portable mode when `sondakit.portable`
/// sits alongside the executable.
pub fn resolve_storage_paths(exe_dir: Option<&Path>, fallback_app_data_dir: &Path) -> StoragePaths {
    if let Some(dir) = exe_dir {
        if dir.join(PORTABLE_MARKER_FILE).exists() {
            let data_dir = dir.join("data");
            return StoragePaths {
                mode: StorageMode::Portable,
                db_path: data_dir.join("sondakit.db"),
                webview_cache_dir: Some(data_dir.join("webview2")),
                data_dir,
            };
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
            INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('schema_version', '1');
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
    }
}

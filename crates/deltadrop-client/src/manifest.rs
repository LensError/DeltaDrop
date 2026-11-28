use std::collections::HashMap;
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

pub const IN_FOLDER_BASELINE_FILE: &str = ".deltadrop-baseline.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub blake3_hash: String,
    pub size: u64,
    pub mtime_ms: i64,
    pub rev: u64,
    pub deleted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ShareBaselineMeta {
    pub empty_dirs: Vec<String>,
    pub ignore_patterns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedBaselineFile {
    pub share_id: String,
    pub synced_version: u64,
    pub last_sync_ms: i64,
    pub entries: HashMap<String, BaselineEntry>,
    #[serde(default)]
    pub empty_dirs: Vec<String>,
    #[serde(default)]
    pub ignore_patterns: Vec<String>,
}

pub fn write_hidden_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use std::io::Write;
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .attributes(FILE_ATTRIBUTE_HIDDEN)
            .open(path)
        {
            f.write_all(content)?;
            return Ok(());
        }
    }
    std::fs::write(path, content)
}

pub fn load_in_folder_baseline(share_root: &Path, share_id: &str) -> Option<SharedBaselineFile> {
    let path = share_root.join(IN_FOLDER_BASELINE_FILE);
    let raw = std::fs::read(&path).ok()?;
    let parsed: SharedBaselineFile = serde_json::from_slice(&raw).ok()?;
    if parsed.share_id != share_id {
        return None;
    }
    Some(parsed)
}

pub fn save_in_folder_baseline(
    share_root: &Path,
    state: &SharedBaselineFile,
) -> anyhow::Result<()> {
    let path = share_root.join(IN_FOLDER_BASELINE_FILE);
    let tmp_path = share_root.join(format!("{IN_FOLDER_BASELINE_FILE}.tmp"));
    let json = serde_json::to_vec(state)?;
    write_hidden_file(&tmp_path, &json)?;
    if path.exists() {
        let _ = std::fs::remove_file(&path);
    }
    std::fs::rename(&tmp_path, &path)?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ConflictRow {
    pub id: u64,
    pub share_id: String,
    pub share_name: String,
    pub rel_path: String,
    pub conflict_path: String,
    pub time_label: String,
}

pub struct LocalStateDb {
    conn: Connection,
}

impl LocalStateDb {
    pub fn open(db_path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            CREATE TABLE IF NOT EXISTS share_state (
                share_id TEXT PRIMARY KEY,
                synced_version INTEGER NOT NULL,
                last_sync_ms INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS share_meta (
                share_id TEXT PRIMARY KEY,
                empty_dirs_json TEXT NOT NULL,
                ignore_patterns_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS baseline_files (
                share_id TEXT NOT NULL,
                rel_path TEXT NOT NULL,
                blake3_hash TEXT NOT NULL,
                size INTEGER NOT NULL,
                mtime_ms INTEGER NOT NULL,
                rev INTEGER NOT NULL,
                deleted INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (share_id, rel_path)
            );
            CREATE TABLE IF NOT EXISTS conflicts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                share_id TEXT NOT NULL,
                share_name TEXT NOT NULL,
                rel_path TEXT NOT NULL,
                conflict_path TEXT NOT NULL,
                time_label TEXT NOT NULL
            );
            ",
        )?;
        Ok(Self { conn })
    }

    pub fn get_synced_version(&self, share_id: &str) -> anyhow::Result<u64> {
        let row: Option<i64> = self
            .conn
            .query_row(
                "SELECT synced_version FROM share_state WHERE share_id = ?1",
                params![share_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(row.unwrap_or(0) as u64)
    }

    pub fn set_synced_version(
        &self,
        share_id: &str,
        version: u64,
        now_ms: i64,
    ) -> anyhow::Result<()> {
        self.conn.execute(
            "INSERT INTO share_state (share_id, synced_version, last_sync_ms)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(share_id) DO UPDATE SET
                synced_version = excluded.synced_version,
                last_sync_ms = excluded.last_sync_ms",
            params![share_id, version as i64, now_ms],
        )?;
        Ok(())
    }

    pub fn get_share_meta(&self, share_id: &str) -> anyhow::Result<ShareBaselineMeta> {
        let row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT empty_dirs_json, ignore_patterns_json FROM share_meta WHERE share_id = ?1",
                params![share_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((dirs_json, pats_json)) = row else {
            return Ok(ShareBaselineMeta::default());
        };
        Ok(ShareBaselineMeta {
            empty_dirs: serde_json::from_str(&dirs_json).unwrap_or_default(),
            ignore_patterns: serde_json::from_str(&pats_json).unwrap_or_default(),
        })
    }

    pub fn set_share_meta(&self, share_id: &str, meta: &ShareBaselineMeta) -> anyhow::Result<()> {
        let dirs_json = serde_json::to_string(&meta.empty_dirs)?;
        let pats_json = serde_json::to_string(&meta.ignore_patterns)?;
        self.conn.execute(
            "INSERT INTO share_meta (share_id, empty_dirs_json, ignore_patterns_json)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(share_id) DO UPDATE SET
                empty_dirs_json = excluded.empty_dirs_json,
                ignore_patterns_json = excluded.ignore_patterns_json",
            params![share_id, dirs_json, pats_json],
        )?;
        Ok(())
    }

    pub fn list_baseline(&self, share_id: &str) -> anyhow::Result<HashMap<String, BaselineEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT rel_path, blake3_hash, size, mtime_ms, rev, deleted
             FROM baseline_files WHERE share_id = ?1",
        )?;
        let rows = stmt.query_map(params![share_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                BaselineEntry {
                    blake3_hash: r.get(1)?,
                    size: r.get::<_, i64>(2)? as u64,
                    mtime_ms: r.get(3)?,
                    rev: r.get::<_, i64>(4)? as u64,
                    deleted: r.get::<_, i64>(5)? != 0,
                },
            ))
        })?;
        let mut out = HashMap::new();
        for row in rows {
            let (k, v) = row?;
            out.insert(k, v);
        }
        Ok(out)
    }

    pub fn replace_baseline(
        &mut self,
        share_id: &str,
        entries: &HashMap<String, BaselineEntry>,
    ) -> anyhow::Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM baseline_files WHERE share_id = ?1",
            params![share_id],
        )?;
        for (rel_path, e) in entries {
            tx.execute(
                "INSERT INTO baseline_files (share_id, rel_path, blake3_hash, size, mtime_ms, rev, deleted)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    share_id,
                    rel_path,
                    e.blake3_hash,
                    e.size as i64,
                    e.mtime_ms,
                    e.rev as i64,
                    if e.deleted { 1i64 } else { 0i64 }
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn remove_share(&self, share_id: &str) -> anyhow::Result<()> {
        self.conn.execute(
            "DELETE FROM share_state WHERE share_id = ?1",
            params![share_id],
        )?;
        self.conn.execute(
            "DELETE FROM share_meta WHERE share_id = ?1",
            params![share_id],
        )?;
        self.conn.execute(
            "DELETE FROM baseline_files WHERE share_id = ?1",
            params![share_id],
        )?;
        self.conn.execute(
            "DELETE FROM conflicts WHERE share_id = ?1",
            params![share_id],
        )?;
        Ok(())
    }

    pub fn push_conflict(
        &self,
        share_id: &str,
        share_name: &str,
        rel_path: &str,
        conflict_path: &str,
        time_label: &str,
    ) -> anyhow::Result<u64> {
        self.conn.execute(
            "INSERT INTO conflicts (share_id, share_name, rel_path, conflict_path, time_label)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![share_id, share_name, rel_path, conflict_path, time_label],
        )?;
        Ok(self.conn.last_insert_rowid() as u64)
    }

    pub fn list_conflicts(&self) -> anyhow::Result<Vec<ConflictRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, share_id, share_name, rel_path, conflict_path, time_label
             FROM conflicts ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ConflictRow {
                id: r.get::<_, i64>(0)? as u64,
                share_id: r.get(1)?,
                share_name: r.get(2)?,
                rel_path: r.get(3)?,
                conflict_path: r.get(4)?,
                time_label: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn remove_conflict(&self, id: u64) -> anyhow::Result<()> {
        self.conn
            .execute("DELETE FROM conflicts WHERE id = ?1", params![id as i64])?;
        Ok(())
    }
}

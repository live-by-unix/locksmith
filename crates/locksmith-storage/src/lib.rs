//! SQLite persistence for Locksmith transfer state.
//!
//! The database tracks download metadata and per-piece state for crash
//! recovery. It is NOT authoritative proof of piece validity — verified pieces
//! are re-hashed against manifest piece hashes before use, and on startup the
//! engine reconciles DB state with bytes actually on disk.

use std::path::Path;
use std::sync::Mutex;

use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadState {
    Active,
    Paused,
    Completed,
    Failed,
    Cancelled,
}

impl DownloadState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "active" => Self::Active,
            "paused" => Self::Paused,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PieceState {
    Missing,
    InFlight,
    Verifying,
    Verified,
    Invalid,
}

impl PieceState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::InFlight => "in_flight",
            Self::Verifying => "verifying",
            Self::Verified => "verified",
            Self::Invalid => "invalid",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "missing" => Self::Missing,
            "in_flight" => Self::InFlight,
            "verifying" => Self::Verifying,
            "verified" => Self::Verified,
            "invalid" => Self::Invalid,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileRecord {
    pub file_index: u32,
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub piece_hashes: Vec<String>,
    pub merkle_root: String,
    pub executable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadRecord {
    pub id: String,
    pub swarm_id: String,
    pub manifest_hash: String,
    pub name: String,
    pub dest_dir: String,
    pub piece_size: u64,
    pub state: DownloadState,
    pub created_at: String,
    pub updated_at: String,
    pub total_bytes: u64,
    pub verified_bytes: u64,
    pub files: Vec<FileRecord>,
    /// Optional swarm password KEK-encrypted content key reference; the key
    /// itself is never stored — only enough to re-derive on unlock.
    pub content_encrypted: bool,
}

#[derive(Debug, Clone)]
pub struct PieceRecord {
    pub download_id: String,
    pub file_index: u32,
    pub piece_index: u64,
    pub state: PieceState,
    pub source: Option<String>,
    pub lease_expires_at: Option<i64>,
    pub updated_at: String,
}

pub struct Store {
    conn: Mutex<Connection>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn open_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    // ---- downloads ----

    pub fn create_download(&self, rec: &DownloadRecord) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO downloads (id, swarm_id, manifest_hash, name, dest_dir,
                piece_size, state, created_at, updated_at, total_bytes,
                verified_bytes, files_json, content_encrypted)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![
                rec.id,
                rec.swarm_id,
                rec.manifest_hash,
                rec.name,
                rec.dest_dir,
                rec.piece_size as i64,
                rec.state.as_str(),
                rec.created_at,
                rec.updated_at,
                rec.total_bytes as i64,
                rec.verified_bytes as i64,
                serde_json::to_string(&rec.files)?,
                rec.content_encrypted as i64,
            ],
        )?;
        // initialize all pieces as missing
        for f in &rec.files {
            let n = f.piece_hashes.len() as i64;
            for p in 0..n {
                tx.execute(
                    "INSERT OR IGNORE INTO pieces
                     (download_id, file_index, piece_index, state, updated_at)
                     VALUES (?1,?2,?3,'missing',?4)",
                    params![rec.id, f.file_index as i64, { p }, rec.created_at],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn get_download(&self, id: &str) -> Result<Option<DownloadRecord>> {
        let conn = self.conn.lock().unwrap();
        #[allow(clippy::type_complexity)]
        let row: Option<(
            String,
            String,
            String,
            String,
            String,
            i64,
            String,
            String,
            String,
            i64,
            i64,
            String,
            i64,
        )> = conn
            .query_row(
                "SELECT id, swarm_id, manifest_hash, name, dest_dir, piece_size,
                        state, created_at, updated_at, total_bytes, verified_bytes,
                        files_json, content_encrypted
                 FROM downloads WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                        r.get(8)?,
                        r.get(9)?,
                        r.get(10)?,
                        r.get(11)?,
                        r.get(12)?,
                    ))
                },
            )
            .optional()?;
        let Some(row) = row else { return Ok(None) };
        Ok(Some(DownloadRecord {
            id: row.0,
            swarm_id: row.1,
            manifest_hash: row.2,
            name: row.3,
            dest_dir: row.4,
            piece_size: row.5 as u64,
            state: DownloadState::parse(&row.6).unwrap_or(DownloadState::Failed),
            created_at: row.7,
            updated_at: row.8,
            total_bytes: row.9 as u64,
            verified_bytes: row.10 as u64,
            files: serde_json::from_str(&row.11).unwrap_or_default(),
            content_encrypted: row.12 != 0,
        }))
    }

    pub fn list_downloads(&self) -> Result<Vec<DownloadRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT id, swarm_id, manifest_hash, name, dest_dir, piece_size,
                    state, created_at, updated_at, total_bytes, verified_bytes,
                    files_json, content_encrypted
             FROM downloads ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
                r.get::<_, i64>(9)?,
                r.get::<_, i64>(10)?,
                r.get::<_, String>(11)?,
                r.get::<_, i64>(12)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let r = row?;
            out.push(DownloadRecord {
                id: r.0,
                swarm_id: r.1,
                manifest_hash: r.2,
                name: r.3,
                dest_dir: r.4,
                piece_size: r.5 as u64,
                state: DownloadState::parse(&r.6).unwrap_or(DownloadState::Failed),
                created_at: r.7,
                updated_at: r.8,
                total_bytes: r.9 as u64,
                verified_bytes: r.10 as u64,
                files: serde_json::from_str(&r.11).unwrap_or_default(),
                content_encrypted: r.12 != 0,
            });
        }
        Ok(out)
    }

    pub fn set_download_state(&self, id: &str, state: DownloadState) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE downloads SET state=?2, updated_at=datetime('now') WHERE id=?1",
            params![id, state.as_str()],
        )?;
        Ok(())
    }

    pub fn update_verified_bytes(&self, id: &str, verified: u64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE downloads SET verified_bytes=?2, updated_at=datetime('now') WHERE id=?1",
            params![id, verified as i64],
        )?;
        Ok(())
    }

    pub fn delete_download(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let tx = conn.unchecked_transaction()?;
        tx.execute("DELETE FROM pieces WHERE download_id=?1", params![id])?;
        tx.execute("DELETE FROM downloads WHERE id=?1", params![id])?;
        tx.commit()?;
        Ok(())
    }

    // ---- pieces ----

    /// Transition a piece state. Returns true if transition was applied
    /// (i.e., previous state allowed it).
    pub fn set_piece_state(
        &self,
        download_id: &str,
        file_index: u32,
        piece_index: u64,
        state: PieceState,
        source: Option<&str>,
        lease_secs: Option<i64>,
    ) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let lease_exp = lease_secs.map(|s| chrono::Utc::now().timestamp() + s);
        let n = conn.execute(
            "UPDATE pieces SET state=?4, source=?5, lease_expires_at=?6,
                    updated_at=datetime('now')
             WHERE download_id=?1 AND file_index=?2 AND piece_index=?3
               AND state IN ('missing','in_flight','verifying','invalid')",
            params![
                download_id,
                file_index as i64,
                piece_index as i64,
                state.as_str(),
                source,
                lease_exp,
            ],
        )?;
        Ok(n > 0)
    }

    /// Force-set piece state regardless of current (used for recovery).
    pub fn force_piece_state(
        &self,
        download_id: &str,
        file_index: u32,
        piece_index: u64,
        state: PieceState,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE pieces SET state=?4, lease_expires_at=NULL, updated_at=datetime('now')
             WHERE download_id=?1 AND file_index=?2 AND piece_index=?3",
            params![
                download_id,
                file_index as i64,
                piece_index as i64,
                state.as_str()
            ],
        )?;
        Ok(())
    }

    /// List pieces in a given state for a download.
    pub fn pieces_by_state(&self, download_id: &str, state: PieceState) -> Result<Vec<(u32, u64)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT file_index, piece_index FROM pieces
             WHERE download_id=?1 AND state=?2 ORDER BY file_index, piece_index",
        )?;
        let rows = stmt.query_map(params![download_id, state.as_str()], |r| {
            Ok((r.get::<_, i64>(0)? as u32, r.get::<_, i64>(1)? as u64))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Count pieces per state for progress reporting.
    pub fn piece_state_counts(
        &self,
        download_id: &str,
    ) -> Result<std::collections::HashMap<String, i64>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt =
            conn.prepare("SELECT state, COUNT(*) FROM pieces WHERE download_id=?1 GROUP BY state")?;
        let rows = stmt.query_map(params![download_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        let mut map = std::collections::HashMap::new();
        for r in rows {
            let (k, v) = r?;
            map.insert(k, v);
        }
        Ok(map)
    }

    /// Expire stale leases: in_flight pieces whose lease has passed become
    /// missing again so another source can pick them up.
    pub fn expire_leases(&self) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let now = chrono::Utc::now().timestamp();
        let n = conn.execute(
            "UPDATE pieces SET state='missing', source=NULL, lease_expires_at=NULL
             WHERE state='in_flight' AND lease_expires_at IS NOT NULL
               AND lease_expires_at < ?1",
            params![now],
        )?;
        Ok(n)
    }

    // ---- peers (seen peers per swarm, for PEX/peer cache) ----

    pub fn upsert_peer(&self, swarm_id: &str, addr: &str, node_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO peers (swarm_id, addr, node_id, last_seen)
             VALUES (?1,?2,?3,datetime('now'))
             ON CONFLICT(swarm_id, addr) DO UPDATE SET
               node_id=excluded.node_id, last_seen=datetime('now')",
            params![swarm_id, addr, node_id],
        )?;
        Ok(())
    }

    pub fn peers_for_swarm(&self, swarm_id: &str, limit: usize) -> Result<Vec<(String, String)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT addr, node_id FROM peers WHERE swarm_id=?1
             ORDER BY last_seen DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![swarm_id, limit as i64], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // ---- kv ----

    pub fn kv_set(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO kv (key, value) VALUES (?1,?2)
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn kv_get(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let v: Option<String> = conn
            .query_row("SELECT value FROM kv WHERE key=?1", params![key], |r| {
                r.get(0)
            })
            .optional()?;
        Ok(v)
    }
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS downloads (
    id TEXT PRIMARY KEY,
    swarm_id TEXT NOT NULL,
    manifest_hash TEXT NOT NULL,
    name TEXT NOT NULL,
    dest_dir TEXT NOT NULL,
    piece_size INTEGER NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    verified_bytes INTEGER NOT NULL DEFAULT 0,
    files_json TEXT NOT NULL DEFAULT '[]',
    content_encrypted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS pieces (
    download_id TEXT NOT NULL,
    file_index INTEGER NOT NULL,
    piece_index INTEGER NOT NULL,
    state TEXT NOT NULL,
    source TEXT,
    lease_expires_at INTEGER,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (download_id, file_index, piece_index),
    FOREIGN KEY (download_id) REFERENCES downloads(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_pieces_state ON pieces(download_id, state);
CREATE TABLE IF NOT EXISTS peers (
    swarm_id TEXT NOT NULL,
    addr TEXT NOT NULL,
    node_id TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (swarm_id, addr)
);
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#;

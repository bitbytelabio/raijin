//! The graph's SQLite file (`.raijin/graph/<project>.sqlite`): schema, open, meta and the upserts
//! every writer shares.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use rusqlite::{Connection, OptionalExtension, params};

/// Bumped whenever a table changes; another value rebuilds the graph, keeping identity labels.
pub const SCHEMA_VERSION: &str = "2";

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS host(id INTEGER PRIMARY KEY, origin TEXT UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS template(id INTEGER PRIMARY KEY, host_id INT NOT NULL, path TEXT NOT NULL, kind TEXT NOT NULL,
    first_seen_ms INT, UNIQUE(host_id, path, kind));
CREATE TABLE IF NOT EXISTS path(id INTEGER PRIMARY KEY, host_id INT NOT NULL, raw TEXT NOT NULL, template_id INT,
    UNIQUE(host_id, raw));
CREATE INDEX IF NOT EXISTS path_template ON path(template_id);
CREATE TABLE IF NOT EXISTS identity(id INTEGER PRIMARY KEY, fingerprint TEXT UNIQUE NOT NULL, kind TEXT NOT NULL,
    label TEXT, first_seen_ms INT);
CREATE TABLE IF NOT EXISTS observation(id INTEGER PRIMARY KEY, obs_key BLOB UNIQUE NOT NULL, path_id INT NOT NULL,
    method TEXT NOT NULL, status INT, tool TEXT NOT NULL, source TEXT NOT NULL, identity_id INT NOT NULL, time_ms INT,
    mime TEXT, response_len INT, origin_ref TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS observation_path ON observation(path_id);
CREATE TABLE IF NOT EXISTS obs_param(obs_id INT, location TEXT, name TEXT, type TEXT, PRIMARY KEY(obs_id, location, name));
CREATE TABLE IF NOT EXISTS artifact(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, url TEXT NOT NULL, sha256 BLOB,
    UNIQUE(kind, url, sha256));
CREATE INDEX IF NOT EXISTS artifact_url ON artifact(url);
CREATE TABLE IF NOT EXISTS analyzed(sha256 BLOB NOT NULL, origin TEXT NOT NULL, kind TEXT NOT NULL, fallback INT NOT NULL,
    PRIMARY KEY(sha256, origin));
CREATE TABLE IF NOT EXISTS declaration(id INTEGER PRIMARY KEY, artifact_id INT, template_id INT, method TEXT, sink TEXT,
    confidence TEXT, line INT, col INT, orig_artifact_id INT, orig_line INT, snippet TEXT, prefix_unknown INT,
    UNIQUE(artifact_id, template_id, method, line, col));
CREATE INDEX IF NOT EXISTS declaration_template ON declaration(template_id);
CREATE TABLE IF NOT EXISTS decl_param(decl_id INT, location TEXT, name TEXT, PRIMARY KEY(decl_id, location, name));
CREATE TABLE IF NOT EXISTS edge(kind TEXT, src_kind TEXT, src_id INT, dst_kind TEXT, dst_id INT,
    PRIMARY KEY(kind, src_kind, src_id, dst_kind, dst_id));
CREATE TABLE IF NOT EXISTS pending_fetch(url TEXT PRIMARY KEY, kind TEXT, referrer_artifact_id INT, state TEXT, status INT);
CREATE TABLE IF NOT EXISTS value_seen(value_hash BLOB, role TEXT, obs_id INT, location TEXT, preview TEXT,
    PRIMARY KEY(value_hash, role, obs_id, location));
CREATE INDEX IF NOT EXISTS value_seen_obs ON value_seen(obs_id);
CREATE TABLE IF NOT EXISTS reflection(obs_id INT, location TEXT, name TEXT, place TEXT, PRIMARY KEY(obs_id, location, name, place));
CREATE TABLE IF NOT EXISTS secret(id INTEGER PRIMARY KEY, rule_id TEXT, rule_name TEXT, category TEXT, confidence TEXT,
    value TEXT, value_hash BLOB, obs_id INT, artifact_id INT, part TEXT, line INT, col INT, context TEXT,
    UNIQUE(rule_id, value_hash, obs_id, artifact_id, part, line, col));
";

/// Every table but `identity`, in drop order.
const DATA_TABLES: [&str; 15] = [
    "meta",
    "host",
    "template",
    "path",
    "observation",
    "obs_param",
    "artifact",
    "analyzed",
    "declaration",
    "decl_param",
    "edge",
    "pending_fetch",
    "value_seen",
    "reflection",
    "secret",
];

pub struct Store {
    pub conn: Connection,
    /// Set when opening rebuilt the graph for a new schema.
    pub rebuilt: bool,
}

impl Store {
    /// Opens (creating) the graph file, rebuilding it when its schema is older.
    pub fn open(path: &Path) -> Result<Store> {
        if let Some(dir) = path.parent() {
            crate::util::private_dir(dir)?;
        }
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        let has_meta: bool = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'",
                [],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        let version: Option<String> = if has_meta {
            conn.query_row(
                "SELECT value FROM meta WHERE key='schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()?
        } else {
            None
        };
        let mut store = Store {
            conn,
            rebuilt: false,
        };
        if has_meta && version.as_deref() != Some(SCHEMA_VERSION) {
            store.drop_data()?;
            store.rebuilt = true;
        }
        store.conn.execute_batch(SCHEMA)?;
        store.set_meta("schema_version", SCHEMA_VERSION)?;
        Ok(store)
    }

    /// Drops every table but `identity` (its labels stay).
    pub fn drop_data(&mut self) -> Result<()> {
        let tx = self.conn.transaction()?;
        for table in DATA_TABLES {
            tx.execute_batch(&format!("DROP TABLE IF EXISTS {table}"))?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Empties the graph (keeping identity labels) and recreates the tables.
    pub fn rebuild(&mut self) -> Result<()> {
        self.drop_data()?;
        self.conn.execute_batch(SCHEMA)?;
        self.set_meta("schema_version", SCHEMA_VERSION)
    }

    pub fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![key, value],
        )?;
        Ok(())
    }
}

/// The id of `origin`'s host row, created when missing.
pub fn host_id(conn: &Connection, origin: &str) -> Result<i64> {
    conn.execute("INSERT OR IGNORE INTO host(origin) VALUES(?1)", [origin])?;
    Ok(
        conn.query_row("SELECT id FROM host WHERE origin=?1", [origin], |r| {
            r.get(0)
        })?,
    )
}

/// The id and template of an existing path.
pub fn find_path(conn: &Connection, host: i64, raw: &str) -> Result<Option<(i64, Option<i64>)>> {
    Ok(conn
        .query_row(
            "SELECT id, template_id FROM path WHERE host_id=?1 AND raw=?2",
            params![host, raw],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

pub fn path_id(conn: &Connection, host: i64, raw: &str) -> Result<i64> {
    conn.execute(
        "INSERT OR IGNORE INTO path(host_id, raw) VALUES(?1, ?2)",
        params![host, raw],
    )?;
    Ok(conn.query_row(
        "SELECT id FROM path WHERE host_id=?1 AND raw=?2",
        params![host, raw],
        |r| r.get(0),
    )?)
}

pub fn template_id(
    conn: &Connection,
    host: i64,
    path: &str,
    kind: &str,
    now_ms: i64,
) -> Result<i64> {
    conn.execute(
        "INSERT OR IGNORE INTO template(host_id, path, kind, first_seen_ms) VALUES(?1, ?2, ?3, ?4)",
        params![host, path, kind, now_ms],
    )?;
    Ok(conn.query_row(
        "SELECT id FROM template WHERE host_id=?1 AND path=?2 AND kind=?3",
        params![host, path, kind],
        |r| r.get(0),
    )?)
}

/// The artifact row of `(kind, url, sha256)`, created when missing.
pub fn artifact_id(conn: &Connection, kind: &str, url: &str, sha256: Option<&[u8]>) -> Result<i64> {
    conn.execute(
        "INSERT OR IGNORE INTO artifact(kind, url, sha256) VALUES(?1, ?2, ?3)",
        params![kind, url, sha256],
    )?;
    Ok(conn.query_row(
        "SELECT id FROM artifact WHERE kind=?1 AND url=?2 AND sha256 IS ?3",
        params![kind, url, sha256],
        |r| r.get(0),
    )?)
}

pub fn edge(conn: &Connection, kind: &str, src: (&str, i64), dst: (&str, i64)) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO edge(kind, src_kind, src_id, dst_kind, dst_id) VALUES(?1, ?2, ?3, ?4, ?5)",
        params![kind, src.0, src.1, dst.0, dst.1],
    )?;
    Ok(())
}

/// Lowercase hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_schema_rebuilds_but_keeps_identity_labels() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("g/p.sqlite");
        {
            let store = Store::open(&file).expect("open");
            host_id(&store.conn, "https://a.example").expect("host");
            store
                .conn
                .execute("INSERT INTO identity(fingerprint, kind, label) VALUES('cookie:x', 'cookie', 'alice')", [])
                .expect("identity");
            store.set_meta("schema_version", "0").expect("meta");
        }
        let store = Store::open(&file).expect("reopen");
        assert!(store.rebuilt);
        let hosts: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM host", [], |r| r.get(0))
            .expect("count");
        assert_eq!(hosts, 0);
        let label: String = store
            .conn
            .query_row("SELECT label FROM identity", [], |r| r.get(0))
            .expect("label");
        assert_eq!(label, "alice");
    }
}

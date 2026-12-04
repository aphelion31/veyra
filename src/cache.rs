use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};
use tracing::warn;

use crate::model::{AbuseInfo, IpLocateResponse};

pub struct SqliteCache {
    conn: Mutex<Connection>,
}

impl SqliteCache {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create cache dir {}: {e}", parent.display()))?;
        }
        let conn =
            Connection::open(path).map_err(|e| format!("open sqlite {}: {e}", path.display()))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS ip_cache (
                 ip TEXT PRIMARY KEY,
                 payload TEXT NOT NULL,
                 fetched_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS rdap_cache (
                 net_key TEXT PRIMARY KEY,
                 payload TEXT NOT NULL,
                 fetched_at INTEGER NOT NULL
             );",
        )
        .map_err(|e| format!("init sqlite schema: {e}"))?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn get(&self, ip: &str, ttl_secs: u64) -> Option<IpLocateResponse> {
        let now = unix_now();
        let conn = self.conn.lock().ok()?;
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT payload, fetched_at FROM ip_cache WHERE ip = ?1",
                params![ip],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap_or_else(|e| {
                warn!(error = %e, %ip, "sqlite cache read error");
                None
            });

        let (payload, fetched_at) = row?;
        if ttl_secs > 0 && now.saturating_sub(fetched_at) > ttl_secs as i64 {
            return None;
        }
        match serde_json::from_str(&payload) {
            Ok(val) => Some(val),
            Err(e) => {
                warn!(error = %e, %ip, "corrupt sqlite cache json");
                None
            }
        }
    }

    pub fn put(&self, ip: &str, resp: &IpLocateResponse) {
        let Ok(payload) = serde_json::to_string(resp) else {
            return;
        };
        let now = unix_now();
        if let Ok(conn) = self.conn.lock()
            && let Err(e) = conn.execute(
                "INSERT INTO ip_cache (ip, payload, fetched_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(ip) DO UPDATE SET
                   payload = excluded.payload,
                   fetched_at = excluded.fetched_at",
                params![ip, payload, now],
            )
        {
            warn!(error = %e, %ip, "sqlite cache write error");
        }
    }

    /// Returns `None` on cache miss/expired, or `Some(Option<AbuseInfo>)` on cache hit
    /// so negative results (blocks without RDAP abuse contact) are also cached cleanly.
    pub fn get_rdap(&self, net_key: &str, ttl_secs: u64) -> Option<Option<AbuseInfo>> {
        let now = unix_now();
        let conn = self.conn.lock().ok()?;
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT payload, fetched_at FROM rdap_cache WHERE net_key = ?1",
                params![net_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap_or_else(|e| {
                warn!(error = %e, %net_key, "sqlite rdap cache read error");
                None
            });

        let (payload, fetched_at) = row?;
        if ttl_secs > 0 && now.saturating_sub(fetched_at) > ttl_secs as i64 {
            return None;
        }
        match serde_json::from_str::<Option<AbuseInfo>>(&payload) {
            Ok(val) => Some(val),
            Err(e) => {
                warn!(error = %e, %net_key, "corrupt sqlite rdap cache json");
                None
            }
        }
    }

    pub fn put_rdap(&self, net_key: &str, abuse: &Option<AbuseInfo>) {
        let Ok(payload) = serde_json::to_string(abuse) else {
            return;
        };
        let now = unix_now();
        if let Ok(conn) = self.conn.lock()
            && let Err(e) = conn.execute(
                "INSERT INTO rdap_cache (net_key, payload, fetched_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(net_key) DO UPDATE SET
                   payload = excluded.payload,
                   fetched_at = excluded.fetched_at",
                params![net_key, payload, now],
            )
        {
            warn!(error = %e, %net_key, "sqlite rdap cache write error");
        }
    }

    pub fn count(&self) -> u64 {
        let Ok(conn) = self.conn.lock() else {
            return 0;
        };
        conn.query_row("SELECT COUNT(*) FROM ip_cache", [], |r| r.get::<_, i64>(0))
            .map(|v| v.max(0) as u64)
            .unwrap_or(0)
    }

    pub fn rdap_count(&self) -> u64 {
        let Ok(conn) = self.conn.lock() else {
            return 0;
        };
        conn.query_row("SELECT COUNT(*) FROM rdap_cache", [], |r| {
            r.get::<_, i64>(0)
        })
        .map(|v| v.max(0) as u64)
        .unwrap_or(0)
    }

    pub fn prune_expired(&self, ttl_secs: u64) -> (usize, usize) {
        if ttl_secs == 0 {
            return (0, 0);
        }
        let Ok(conn) = self.conn.lock() else {
            return (0, 0);
        };
        let cutoff = unix_now().saturating_sub(ttl_secs as i64);
        let ip_pruned = conn
            .execute(
                "DELETE FROM ip_cache WHERE fetched_at < ?1",
                params![cutoff],
            )
            .unwrap_or_else(|e| {
                warn!(error = %e, "sqlite ip_cache prune error");
                0
            });
        let rdap_pruned = conn
            .execute(
                "DELETE FROM rdap_cache WHERE fetched_at < ?1",
                params![cutoff],
            )
            .unwrap_or_else(|e| {
                warn!(error = %e, "sqlite rdap_cache prune error");
                0
            });
        (ip_pruned, rdap_pruned)
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

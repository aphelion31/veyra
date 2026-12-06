use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};
use tracing::warn;

use crate::model::{AbuseInfo, IpLocateResponse};
use crate::rdap::RdapLookupResult;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRecord {
    pub name: String,
    pub prefix: String,
    pub created_at: i64,
}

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
             );
             CREATE TABLE IF NOT EXISTS rdns_cache (
                 ip TEXT PRIMARY KEY,
                 hostname TEXT NOT NULL,
                 fetched_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS api_tokens (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 name TEXT NOT NULL UNIQUE,
                 prefix TEXT NOT NULL,
                 token_hash TEXT NOT NULL UNIQUE,
                 created_at INTEGER NOT NULL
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

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn get_rdap(&self, net_key: &str, ttl_secs: u64) -> Option<Option<AbuseInfo>> {
        self.get_rdap_full(net_key, ttl_secs).map(|res| res.abuse)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub fn put_rdap(&self, net_key: &str, abuse: &Option<AbuseInfo>) {
        self.put_rdap_full(
            net_key,
            &RdapLookupResult {
                abuse: abuse.clone(),
                ..RdapLookupResult::default()
            },
        );
    }

    /// Returns `None` on cache miss/expired, or `Some(RdapLookupResult)` on cache hit
    /// (backwards-compatible with legacy `Option<AbuseInfo>` rows).
    pub fn get_rdap_full(&self, net_key: &str, ttl_secs: u64) -> Option<RdapLookupResult> {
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
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&payload) else {
            warn!(%net_key, "corrupt sqlite rdap cache json");
            return None;
        };
        if val.is_null() {
            return Some(RdapLookupResult::default());
        }
        if let Some(obj) = val.as_object()
            && !obj.contains_key("abuse")
            && (obj.contains_key("email")
                || obj.contains_key("address")
                || obj.contains_key("network")
                || obj.contains_key("phone"))
            && let Ok(abuse) = serde_json::from_value::<AbuseInfo>(val.clone())
        {
            return Some(RdapLookupResult {
                abuse: Some(abuse),
                ..RdapLookupResult::default()
            });
        }
        match serde_json::from_value::<RdapLookupResult>(val) {
            Ok(full) => Some(full),
            Err(e) => {
                warn!(error = %e, %net_key, "corrupt sqlite rdap cache payload");
                None
            }
        }
    }

    pub fn put_rdap_full(&self, net_key: &str, res: &RdapLookupResult) {
        let Ok(payload) = serde_json::to_string(res) else {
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

    /// Returns `None` on cache miss/expired, or `Some(Option<String>)` for cached PTR responses.
    pub fn get_rdns(&self, ip: &str, ttl_secs: u64) -> Option<Option<String>> {
        let now = unix_now();
        let conn = self.conn.lock().ok()?;
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT hostname, fetched_at FROM rdns_cache WHERE ip = ?1",
                params![ip],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .unwrap_or_else(|e| {
                warn!(error = %e, %ip, "sqlite rdns cache read error");
                None
            });

        let (hostname, fetched_at) = row?;
        if ttl_secs > 0 && now.saturating_sub(fetched_at) > ttl_secs as i64 {
            return None;
        }
        if hostname.is_empty() {
            Some(None)
        } else {
            Some(Some(hostname))
        }
    }

    pub fn put_rdns(&self, ip: &str, hostname: Option<&str>) {
        let stored = hostname.unwrap_or("");
        let now = unix_now();
        if let Ok(conn) = self.conn.lock()
            && let Err(e) = conn.execute(
                "INSERT INTO rdns_cache (ip, hostname, fetched_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(ip) DO UPDATE SET
                   hostname = excluded.hostname,
                   fetched_at = excluded.fetched_at",
                params![ip, stored, now],
            )
        {
            warn!(error = %e, %ip, "sqlite rdns cache write error");
        }
    }

    pub fn rdns_count(&self) -> u64 {
        let Ok(conn) = self.conn.lock() else {
            return 0;
        };
        conn.query_row("SELECT COUNT(*) FROM rdns_cache", [], |r| {
            r.get::<_, i64>(0)
        })
        .map(|v| v.max(0) as u64)
        .unwrap_or(0)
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
        let _ = conn.execute(
            "DELETE FROM rdns_cache WHERE fetched_at < ?1",
            params![cutoff.max(unix_now().saturating_sub(86_400))],
        );
        (ip_pruned, rdap_pruned)
    }

    pub fn insert_token(&self, name: &str, prefix: &str, token_hash: &str) -> Result<i64, String> {
        let now = unix_now();
        let conn = self
            .conn
            .lock()
            .map_err(|_| "sqlite lock poisoned".to_owned())?;
        conn.execute(
            "INSERT INTO api_tokens (name, prefix, token_hash, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![name, prefix, token_hash, now],
        )
        .map_err(|e| format!("insert api token '{name}': {e}"))?;
        Ok(now)
    }

    pub fn has_token_hash(&self, token_hash: &str) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return false;
        };
        conn.query_row(
            "SELECT 1 FROM api_tokens WHERE token_hash = ?1 LIMIT 1",
            params![token_hash],
            |_| Ok(()),
        )
        .optional()
        .unwrap_or(None)
        .is_some()
    }

    pub fn list_tokens(&self) -> Vec<TokenRecord> {
        let Ok(conn) = self.conn.lock() else {
            return Vec::new();
        };
        let Ok(mut stmt) =
            conn.prepare("SELECT name, prefix, created_at FROM api_tokens ORDER BY id ASC")
        else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map([], |r| {
            Ok(TokenRecord {
                name: r.get(0)?,
                prefix: r.get(1)?,
                created_at: r.get(2)?,
            })
        }) else {
            return Vec::new();
        };
        rows.filter_map(Result::ok).collect()
    }

    pub fn revoke_token(&self, name_or_prefix: &str) -> Result<usize, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "sqlite lock poisoned".to_owned())?;
        conn.execute(
            "DELETE FROM api_tokens WHERE name = ?1 OR prefix = ?1",
            params![name_or_prefix],
        )
        .map_err(|e| format!("revoke api token '{name_or_prefix}': {e}"))
    }

    pub fn token_count(&self) -> u64 {
        let Ok(conn) = self.conn.lock() else {
            return 0;
        };
        conn.query_row("SELECT COUNT(*) FROM api_tokens", [], |r| {
            r.get::<_, i64>(0)
        })
        .map(|v| v.max(0) as u64)
        .unwrap_or(0)
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

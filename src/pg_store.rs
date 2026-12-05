use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{
    Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version,
    password_hash::SaltString,
};
use serde::Serialize;
use sqlx::{PgPool, postgres::PgPoolOptions};

use crate::auth::{fill_random, mint_session_token, sha256_hex};

const SESSION_TTL_SECS: i64 = 12 * 3600;

#[derive(Debug, Clone, Serialize)]
pub struct VeyraUser {
    pub id: i64,
    pub email: String,
    pub name: String,
    pub role: String,
    pub can_create_tokens: bool,
    pub is_active: bool,
    pub created_by: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionUser {
    pub user_id: Option<i64>,
    pub email: String,
    pub name: String,
    pub role: String,
    pub can_create_tokens: bool,
    pub source: String,
}

impl SessionUser {
    pub fn is_admin(&self) -> bool {
        matches!(self.role.as_str(), "superadmin" | "admin")
    }

    pub fn can_manage_tokens(&self) -> bool {
        self.is_admin() || self.can_create_tokens
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PgTokenRecord {
    pub id: i64,
    pub name: String,
    pub prefix: String,
    pub created_by: String,
    pub owner_user_id: Option<i64>,
    pub created_at: i64,
}

type UserRow = (i64, String, String, String, bool, bool, Option<String>, i64);
type AuthUserRow = (
    i64,
    String,
    String,
    String,
    String,
    bool,
    bool,
    Option<String>,
    i64,
);
type SessionRow = (
    Option<i64>,
    String,
    String,
    String,
    bool,
    String,
    Option<bool>,
);

pub enum UserSelector<'a> {
    Id(i64),
    Email(&'a str),
}

pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub async fn connect(database_url: &str) -> Result<Self, String> {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .connect(database_url)
            .await
            .map_err(|e| format!("connect veyra postgres: {e}"))?;
        let store = Self { pool };
        store.ensure_schema().await?;
        let _ = store.prune_expired_sessions().await;
        Ok(store)
    }

    async fn ensure_schema(&self) -> Result<(), String> {
        let stmts = [
            "CREATE TABLE IF NOT EXISTS veyra_users (
                id BIGSERIAL PRIMARY KEY,
                email TEXT NOT NULL,
                name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                can_create_tokens BOOLEAN NOT NULL DEFAULT FALSE,
                is_active BOOLEAN NOT NULL DEFAULT TRUE,
                created_by TEXT,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )",
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_veyra_users_email_lower
             ON veyra_users (lower(email))",
            "CREATE TABLE IF NOT EXISTS veyra_sessions (
                id BIGSERIAL PRIMARY KEY,
                token_hash TEXT NOT NULL UNIQUE,
                user_id BIGINT REFERENCES veyra_users(id) ON DELETE CASCADE,
                email TEXT NOT NULL,
                name TEXT NOT NULL,
                role TEXT NOT NULL,
                can_create_tokens BOOLEAN NOT NULL DEFAULT FALSE,
                source TEXT NOT NULL DEFAULT 'local',
                expires_at TIMESTAMPTZ NOT NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )",
            "CREATE INDEX IF NOT EXISTS idx_veyra_sessions_expires_at
             ON veyra_sessions (expires_at)",
            "CREATE TABLE IF NOT EXISTS veyra_api_tokens (
                id BIGSERIAL PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                prefix TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                created_by TEXT NOT NULL,
                owner_user_id BIGINT REFERENCES veyra_users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                revoked_at TIMESTAMPTZ
            )",
        ];
        for sql in stmts {
            sqlx::query(sql)
                .execute(&self.pool)
                .await
                .map_err(|e| format!("ensure veyra schema: {e}"))?;
        }
        Ok(())
    }

    pub async fn prune_expired_sessions(&self) -> Result<u64, String> {
        let res = sqlx::query("DELETE FROM veyra_sessions WHERE expires_at <= now()")
            .execute(&self.pool)
            .await
            .map_err(|e| format!("prune expired sessions: {e}"))?;
        Ok(res.rows_affected())
    }

    pub async fn load_active_token_hashes(&self) -> Result<Vec<String>, String> {
        sqlx::query_scalar("SELECT token_hash FROM veyra_api_tokens WHERE revoked_at IS NULL")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("load active token hashes: {e}"))
    }

    pub async fn list_tokens(
        &self,
        owner_user_id: Option<i64>,
    ) -> Result<Vec<PgTokenRecord>, String> {
        let rows: Vec<(i64, String, String, String, Option<i64>, i64)> = sqlx::query_as(
            "SELECT id, name, prefix, created_by, owner_user_id, EXTRACT(EPOCH FROM created_at)::bigint
             FROM veyra_api_tokens
             WHERE revoked_at IS NULL AND ($1::bigint IS NULL OR owner_user_id = $1)
             ORDER BY id ASC",
        )
        .bind(owner_user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("list tokens: {e}"))?;

        Ok(rows
            .into_iter()
            .map(
                |(id, name, prefix, created_by, owner_user_id, created_at)| PgTokenRecord {
                    id,
                    name,
                    prefix,
                    created_by,
                    owner_user_id,
                    created_at,
                },
            )
            .collect())
    }

    pub async fn create_token(
        &self,
        name: &str,
        prefix: &str,
        token_hash: &str,
        created_by: &str,
        owner_user_id: Option<i64>,
    ) -> Result<PgTokenRecord, String> {
        let row: (i64, i64) = sqlx::query_as(
            "INSERT INTO veyra_api_tokens (name, prefix, token_hash, created_by, owner_user_id)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id, EXTRACT(EPOCH FROM created_at)::bigint",
        )
        .bind(name)
        .bind(prefix)
        .bind(token_hash)
        .bind(created_by)
        .bind(owner_user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("insert api token '{name}': {e}"))?;

        Ok(PgTokenRecord {
            id: row.0,
            name: name.to_owned(),
            prefix: prefix.to_owned(),
            created_by: created_by.to_owned(),
            owner_user_id,
            created_at: row.1,
        })
    }

    pub async fn revoke_token(&self, id: i64, owner_user_id: Option<i64>) -> Result<bool, String> {
        let res = sqlx::query(
            "UPDATE veyra_api_tokens
             SET revoked_at = now()
             WHERE id = $1 AND revoked_at IS NULL AND ($2::bigint IS NULL OR owner_user_id = $2)",
        )
        .bind(id)
        .bind(owner_user_id)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("revoke token {id}: {e}"))?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn create_user(
        &self,
        email: &str,
        name: &str,
        password: &str,
        role: &str,
        can_create_tokens: bool,
        created_by: Option<&str>,
    ) -> Result<VeyraUser, String> {
        let norm_email = email.trim().to_ascii_lowercase();
        let clean_name = name.trim();
        let clean_role = normalize_external_role(role);
        if !norm_email.contains('@') || norm_email.len() > 254 {
            return Err("Valid email is required".to_owned());
        }
        if clean_name.is_empty() {
            return Err("Name is required".to_owned());
        }
        if password.len() < 6 {
            return Err("Password must be at least 6 characters".to_owned());
        }
        let pw_owned = password.to_owned();
        let hash = tokio::task::spawn_blocking(move || hash_password(&pw_owned))
            .await
            .map_err(|_| "password hash task failed".to_owned())??;

        let row: UserRow = sqlx::query_as(
            "INSERT INTO veyra_users (email, name, password_hash, role, can_create_tokens, is_active, created_by)
             VALUES ($1, $2, $3, $4, $5, true, $6)
             RETURNING id, email, name, role, can_create_tokens, is_active, created_by, EXTRACT(EPOCH FROM created_at)::bigint",
        )
        .bind(&norm_email)
        .bind(clean_name)
        .bind(&hash)
        .bind(clean_role)
        .bind(can_create_tokens)
        .bind(created_by)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| format!("create user '{norm_email}': {e}"))?;

        Ok(tuple_to_user(row))
    }

    pub async fn list_users(&self) -> Result<Vec<VeyraUser>, String> {
        let rows: Vec<UserRow> = sqlx::query_as(
            "SELECT id, email, name, role, can_create_tokens, is_active, created_by, EXTRACT(EPOCH FROM created_at)::bigint
             FROM veyra_users
             ORDER BY id ASC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| format!("list users: {e}"))?;

        Ok(rows.into_iter().map(tuple_to_user).collect())
    }

    pub async fn authenticate_user(
        &self,
        email: &str,
        password: &str,
    ) -> Result<Option<VeyraUser>, String> {
        let norm_email = email.trim().to_ascii_lowercase();
        let row: Option<AuthUserRow> = sqlx::query_as(
            "SELECT id, email, name, password_hash, role, can_create_tokens, is_active, created_by, EXTRACT(EPOCH FROM created_at)::bigint
             FROM veyra_users
             WHERE lower(email) = $1
             LIMIT 1",
        )
        .bind(&norm_email)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("lookup user: {e}"))?;

        let Some((id, em, nm, pw_hash, role, can_tokens, active, created_by, created_at)) = row
        else {
            return Ok(None);
        };
        if !active {
            return Ok(None);
        }

        let pw_owned = password.to_owned();
        let verified = tokio::task::spawn_blocking(move || verify_password(&pw_owned, &pw_hash))
            .await
            .map_err(|_| "password verify task failed".to_owned())?;
        if !verified {
            return Ok(None);
        }

        Ok(Some(tuple_to_user((
            id, em, nm, role, can_tokens, active, created_by, created_at,
        ))))
    }

    pub async fn update_user(
        &self,
        id: i64,
        name: Option<&str>,
        role: Option<&str>,
        can_create_tokens: Option<bool>,
        is_active: Option<bool>,
        password: Option<&str>,
    ) -> Result<Option<VeyraUser>, String> {
        let mut pw_hash: Option<String> = None;
        if let Some(pw) = password.filter(|s| !s.is_empty()) {
            if pw.len() < 6 {
                return Err("Password must be at least 6 characters".to_owned());
            }
            let pw_owned = pw.to_owned();
            pw_hash = Some(
                tokio::task::spawn_blocking(move || hash_password(&pw_owned))
                    .await
                    .map_err(|_| "password hash task failed".to_owned())??,
            );
        }

        let clean_name = name.map(str::trim).filter(|s| !s.is_empty());
        let clean_role = role.map(normalize_external_role);

        let row: Option<UserRow> = sqlx::query_as(
            "UPDATE veyra_users
             SET name = COALESCE($2, name),
                 role = COALESCE($3, role),
                 can_create_tokens = COALESCE($4, can_create_tokens),
                 is_active = COALESCE($5, is_active),
                 password_hash = COALESCE($6, password_hash),
                 updated_at = now()
             WHERE id = $1
             RETURNING id, email, name, role, can_create_tokens, is_active, created_by, EXTRACT(EPOCH FROM created_at)::bigint",
        )
        .bind(id)
        .bind(clean_name)
        .bind(clean_role)
        .bind(can_create_tokens)
        .bind(is_active)
        .bind(pw_hash.as_deref())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| format!("update user {id}: {e}"))?;

        if is_active == Some(false) {
            let _ = sqlx::query("DELETE FROM veyra_sessions WHERE user_id = $1")
                .bind(id)
                .execute(&self.pool)
                .await;
        }

        Ok(row.map(tuple_to_user))
    }

    pub async fn delete_user(&self, target: UserSelector<'_>) -> Result<bool, String> {
        let res = match target {
            UserSelector::Id(id) => sqlx::query("DELETE FROM veyra_users WHERE id = $1")
                .bind(id)
                .execute(&self.pool)
                .await
                .map_err(|e| format!("delete user {id}: {e}"))?,
            UserSelector::Email(email) => {
                let norm = email.trim().to_ascii_lowercase();
                sqlx::query("DELETE FROM veyra_users WHERE lower(email) = $1")
                    .bind(norm)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| format!("delete user '{email}': {e}"))?
            }
        };
        Ok(res.rows_affected() > 0)
    }

    pub async fn create_session(
        &self,
        user_id: Option<i64>,
        email: &str,
        name: &str,
        role: &str,
        can_create_tokens: bool,
        source: &str,
    ) -> Result<String, String> {
        let raw = mint_session_token()?;
        let hash = sha256_hex(raw.as_bytes());
        let exp = unix_now().saturating_add(SESSION_TTL_SECS);
        sqlx::query(
            "INSERT INTO veyra_sessions (token_hash, user_id, email, name, role, can_create_tokens, source, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, to_timestamp($8::double precision))",
        )
        .bind(&hash)
        .bind(user_id)
        .bind(email)
        .bind(name)
        .bind(role)
        .bind(can_create_tokens)
        .bind(source)
        .bind(exp)
        .execute(&self.pool)
        .await
        .map_err(|e| format!("create session: {e}"))?;
        Ok(raw)
    }

    pub async fn load_session(&self, raw_token: &str) -> Option<SessionUser> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return None;
        }
        let hash = sha256_hex(trimmed.as_bytes());
        let row: Option<SessionRow> = sqlx::query_as(
            "SELECT s.user_id,
                        s.email,
                        COALESCE(u.name, s.name),
                        COALESCE(u.role, s.role),
                        COALESCE(u.can_create_tokens, s.can_create_tokens),
                        s.source,
                        u.is_active
                 FROM veyra_sessions s
                 LEFT JOIN veyra_users u ON u.id = s.user_id
                 WHERE s.token_hash = $1 AND s.expires_at > now()
                 LIMIT 1",
        )
        .bind(&hash)
        .fetch_optional(&self.pool)
        .await
        .ok()?;

        let (user_id, email, name, role, can_create_tokens, source, user_active) = row?;
        if user_id.is_some() && user_active != Some(true) {
            return None;
        }
        Some(SessionUser {
            user_id,
            email,
            name,
            role,
            can_create_tokens,
            source,
        })
    }

    pub async fn delete_session(&self, raw_token: &str) {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return;
        }
        let hash = sha256_hex(trimmed.as_bytes());
        let _ = sqlx::query("DELETE FROM veyra_sessions WHERE token_hash = $1")
            .bind(hash)
            .execute(&self.pool)
            .await;
    }
}

fn tuple_to_user(row: UserRow) -> VeyraUser {
    VeyraUser {
        id: row.0,
        email: row.1,
        name: row.2,
        role: row.3,
        can_create_tokens: row.4,
        is_active: row.5,
        created_by: row.6,
        created_at: row.7,
    }
}

fn normalize_external_role(role: &str) -> &'static str {
    if role.trim().eq_ignore_ascii_case("admin") {
        "admin"
    } else {
        "user"
    }
}

fn argon2id() -> Argon2<'static> {
    let params = Params::new(19_456, 2, 1, None).expect("valid static Argon2id params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let mut raw_salt = [0u8; 16];
    fill_random(&mut raw_salt)?;
    let salt = SaltString::encode_b64(&raw_salt).map_err(|e| format!("encode salt: {e}"))?;
    argon2id()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("hash password: {e}"))
}

pub fn verify_password(password: &str, stored_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_hash) else {
        return false;
    };
    argon2id()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

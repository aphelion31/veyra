use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::{ConnectInfo, Extension, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::OnceCell;

use crate::auth::{
    TokenAuth, mint_token, verify_orbit_sso_ticket, verify_orbit_sso_ticket_stateless,
};
use crate::cache::SqliteCache;
use crate::enrich::EnrichEngine;
use crate::mmdb::MmdbEngine;
use crate::model::{
    CitGeoIpResponse, IpLocateResponse, IpRecord, LookupSource, is_bogon, parse_ip,
};
use crate::pg_store::{PgStore, SessionUser, UserSelector};
use crate::rdap::{RdapClient, RdapLookupResult};
use crate::rdns::RdnsClient;
use crate::updater::Updater;
use crate::upstream::IpLocateClient;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LookupMode {
    Local,
    Hybrid,
}

#[derive(Default)]
pub struct Counters {
    pub requests_total: AtomicU64,
    pub hits_cache: AtomicU64,
    pub hits_iplocate: AtomicU64,
    pub hits_mmdb: AtomicU64,
    pub hits_bogon: AtomicU64,
    pub hits_rdap_cache: AtomicU64,
    pub hits_rdap_live: AtomicU64,
    pub hits_rdns_cache: AtomicU64,
    pub hits_rdns_live: AtomicU64,
}

pub struct AppState {
    pub mmdb: Arc<MmdbEngine>,
    pub enrich: Arc<EnrichEngine>,
    pub cache: Option<Arc<SqliteCache>>,
    pub pg: Option<Arc<PgStore>>,
    pub auth: Arc<TokenAuth>,
    pub require_ui_auth: bool,
    pub orbit_sso_secret: Option<String>,
    pub orbit_master_url: Option<String>,
    pub sso_nonces: Mutex<HashMap<String, i64>>,
    pub upstream: Option<Arc<IpLocateClient>>,
    pub rdap: Option<Arc<RdapClient>>,
    pub rdns: Option<Arc<RdnsClient>>,
    pub updater: Option<Arc<Updater>>,
    pub cors_origin: String,
    pub mode: LookupMode,
    pub cache_ttl_secs: u64,
    pub counters: Counters,
    pub rdap_inflight: Mutex<HashMap<String, Arc<OnceCell<RdapLookupResult>>>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct LookupQuery {
    pub source: Option<String>,
    pub refresh: Option<bool>,
    pub rdap: Option<bool>,
    pub rdns: Option<bool>,
    pub callback: Option<String>,
}

const MAX_BULK_IPS: usize = 100;
const MAX_BULK_CONCURRENCY: usize = 8;
const SESSION_COOKIE_NAME: &str = "veyra_session";
const UI_HTML: &str = include_str!("ui.html");
const LOGIN_HTML: &str = include_str!("login.html");
const MARK_SVG: &str = include_str!("../assets/brand/veyra-mark.svg");
const FAVICON_ICO: &[u8] = include_bytes!("../assets/brand/favicon.ico");
const INKFOLK_JS: &str = include_str!("../assets/vendor/inkfolk.min.js");
static HDR_SOURCE: HeaderName = HeaderName::from_static("x-veyra-source");

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/actuator/health", get(health))
        .route("/health", get(health))
        .route("/ready", get(health))
        .route("/metrics", get(metrics))
        .route("/actuator/prometheus", get(metrics))
        .route("/stats", get(stats))
        .route("/login", get(login_page))
        .route("/auth/orbit-sso", get(orbit_sso_callback))
        .route("/api/auth/login", post(api_auth_login))
        .route("/api/auth/logout", post(api_auth_logout))
        .route("/api/auth/me", get(api_auth_me))
        .route("/api/tokens", get(api_list_tokens).post(api_create_token))
        .route("/api/tokens/{id}", delete(api_revoke_token))
        .route("/api/users", get(api_list_users).post(api_create_user))
        .route(
            "/api/users/{id}",
            patch(api_update_user).delete(api_delete_user),
        )
        .route("/ui", get(ui_page))
        .route("/favicon.svg", get(brand_svg))
        .route("/brand/mark.svg", get(brand_svg))
        .route("/favicon.ico", get(favicon_ico))
        .route("/assets/vendor/inkfolk.min.js", get(inkfolk_js))
        .route("/api/lookup", get(iplocate_self).post(iplocate_bulk))
        .route("/api/lookup/", get(iplocate_self))
        .route("/api/lookup/{ip}", get(iplocate_single))
        .route("/api/lookup/{ip}/{field}", get(iplocate_field))
        .route("/", get(cit_header_or_root).post(cit_bulk))
        .route("/{ip}", get(cit_single))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth_middleware,
        ))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            cors_middleware,
        ))
        .with_state(state)
}

async fn current_session(state: &AppState, headers: &HeaderMap) -> Option<SessionUser> {
    if let Some(pg) = state.pg.as_ref()
        && let Some(raw) = extract_cookie(headers, SESSION_COOKIE_NAME)
        && let Some(sess) = pg.load_session(&raw).await
    {
        return Some(sess);
    }
    if !is_external_proxy(headers)
        && let Some(secret) = state.orbit_sso_secret.as_deref()
        && let Some(ticket) = headers
            .get("x-orbit-superadmin")
            .and_then(|v| v.to_str().ok())
    {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if let Some(claims) = verify_orbit_sso_ticket_stateless(secret, ticket, now) {
            return Some(SessionUser {
                user_id: None,
                email: claims.email,
                name: claims.name,
                role: "superadmin".to_owned(),
                can_create_tokens: true,
                source: "orbit_sso".to_owned(),
            });
        }
    }
    None
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else { continue };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == name
                && !v.trim().is_empty()
            {
                return Some(v.trim().to_owned());
            }
        }
    }
    None
}

fn is_https_request(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
}

fn build_session_cookie(raw: &str, max_age_secs: i64, secure: bool) -> String {
    let sec = if secure { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE_NAME}={raw}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{sec}"
    )
}

fn is_external_proxy(headers: &HeaderMap) -> bool {
    headers
        .get("x-veyra-proxy")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("external"))
}

async fn auth_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if req.method() == Method::OPTIONS {
        return next.run(req).await;
    }

    let path = req.uri().path();
    if matches!(
        path,
        "/health"
            | "/actuator/health"
            | "/ready"
            | "/login"
            | "/api/auth/login"
            | "/auth/orbit-sso"
            | "/favicon.svg"
            | "/favicon.ico"
            | "/brand/mark.svg"
            | "/assets/vendor/inkfolk.min.js"
    ) {
        return next.run(req).await;
    }

    if path == "/api/auth/me"
        || path == "/api/auth/logout"
        || path == "/api/tokens"
        || path.starts_with("/api/tokens/")
        || path == "/api/users"
        || path.starts_with("/api/users/")
    {
        return next.run(req).await;
    }

    let is_browser_ui = path == "/ui"
        || (path == "/"
            && !req.headers().contains_key("x-geoip-address")
            && req
                .headers()
                .get(header::ACCEPT)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|a| a.contains("text/html")));

    if is_browser_ui {
        if !state.require_ui_auth {
            return next.run(req).await;
        }
        if current_session(&state, req.headers()).await.is_some() {
            let mut resp = next.run(req).await;
            resp.headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            return resp;
        }
        let mut resp = Redirect::to("/login").into_response();
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return resp;
    }

    if !state.auth.is_required() {
        return next.run(req).await;
    }

    if state.auth.is_cit_exempt() && !is_external_proxy(req.headers()) {
        let is_cit_single = path.starts_with('/')
            && !path[1..].contains('/')
            && !matches!(path, "/stats" | "/metrics");
        if path == "/" || is_cit_single {
            return next.run(req).await;
        }
    }

    let token = req
        .headers()
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            req.headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| {
                    s.strip_prefix("Bearer ")
                        .or_else(|| s.strip_prefix("bearer "))
                })
        })
        .or_else(|| req.uri().query().and_then(extract_apikey_query));

    if token.is_some_and(|t| state.auth.verify(t)) {
        return next.run(req).await;
    }

    if current_session(&state, req.headers()).await.is_some() {
        return next.run(req).await;
    }

    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "Unauthorized: valid API key required" })),
    )
        .into_response()
}

fn extract_apikey_query(query: &str) -> Option<&str> {
    for pair in query.split('&') {
        if let Some(val) = pair.strip_prefix("apikey=")
            && !val.is_empty()
        {
            return Some(val);
        }
    }
    None
}

async fn cors_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let mut resp = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };

    let origin =
        HeaderValue::from_str(&state.cors_origin).unwrap_or_else(|_| HeaderValue::from_static("*"));
    let headers = resp.headers_mut();
    headers.insert(
        HeaderName::from_static("access-control-allow-origin"),
        origin,
    );
    headers.insert(
        HeaderName::from_static("access-control-allow-methods"),
        HeaderValue::from_static("GET, POST, PATCH, DELETE, OPTIONS"),
    );
    headers.insert(
        HeaderName::from_static("access-control-allow-headers"),
        HeaderValue::from_static("Content-Type, X-API-Key, Authorization, X-Geoip-Address"),
    );
    headers.insert(
        HeaderName::from_static("access-control-expose-headers"),
        HeaderValue::from_static("X-Veyra-Source"),
    );
    resp
}

async fn ui_page() -> Html<&'static str> {
    Html(UI_HTML)
}

async fn login_page() -> Response {
    let mut resp = Html(LOGIN_HTML).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

#[derive(Deserialize)]
struct LoginReq {
    email: String,
    password: String,
}

async fn api_auth_login(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<LoginReq>,
) -> Response {
    let Some(pg) = state.pg.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "PostgreSQL auth store not configured" })),
        )
            .into_response();
    };
    let user = match pg.authenticate_user(&body.email, &body.password).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "Invalid email or password" })),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e })),
            )
                .into_response();
        }
    };
    let token = match pg
        .create_session(
            Some(user.id),
            &user.email,
            &user.name,
            &user.role,
            user.can_create_tokens,
            "local",
        )
        .await
    {
        Ok(t) => t,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": e })),
            )
                .into_response();
        }
    };

    let cookie = build_session_cookie(&token, 12 * 3600, is_https_request(&headers));
    let mut resp = Json(json!({
        "user": {
            "email": user.email,
            "name": user.name,
            "role": user.role,
            "can_manage_tokens": user.role == "admin" || user.can_create_tokens,
            "is_admin": user.role == "admin",
        }
    }))
    .into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

async fn api_auth_logout(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(pg) = state.pg.as_ref()
        && let Some(raw) = extract_cookie(&headers, SESSION_COOKIE_NAME)
    {
        pg.delete_session(&raw).await;
    }
    let cookie = build_session_cookie("", 0, is_https_request(&headers));
    let mut resp = Json(json!({ "logged_out": true })).into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

async fn api_auth_me(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let Some(sess) = current_session(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    };
    Json(json!({
        "email": sess.email,
        "name": sess.name,
        "role": sess.role,
        "source": sess.source,
        "can_manage_tokens": sess.can_manage_tokens(),
        "is_admin": sess.is_admin(),
        "orbit_master_url": state.orbit_master_url,
        "version": env!("CARGO_PKG_VERSION"),
    }))
    .into_response()
}

#[derive(Deserialize)]
struct OrbitSsoQuery {
    ticket: Option<String>,
}

async fn orbit_sso_callback(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<OrbitSsoQuery>,
) -> Response {
    let Some(pg) = state.pg.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "PostgreSQL auth store not configured",
        )
            .into_response();
    };
    let Some(secret) = state.orbit_sso_secret.as_deref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "ORBIT_SSO_SECRET not configured",
        )
            .into_response();
    };
    let Some(raw_ticket) = q.ticket.as_deref().filter(|s| !s.trim().is_empty()) else {
        return (StatusCode::BAD_REQUEST, "Missing SSO ticket").into_response();
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let Some(claims) = verify_orbit_sso_ticket(secret, raw_ticket, now, &state.sso_nonces) else {
        return (
            StatusCode::UNAUTHORIZED,
            "Invalid, expired, or already used Orbit SSO ticket",
        )
            .into_response();
    };

    let token = match pg
        .create_session(
            None,
            &claims.email,
            &claims.name,
            "superadmin",
            true,
            "orbit_sso",
        )
        .await
    {
        Ok(t) => t,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, e).into_response(),
    };

    let cookie = build_session_cookie(&token, 12 * 3600, is_https_request(&headers));
    let mut resp = Redirect::to("/ui").into_response();
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn api_list_tokens(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let Some(pg) = state.pg.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "PostgreSQL auth store not configured" })),
        )
            .into_response();
    };
    let Some(sess) = current_session(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    };
    if !sess.can_manage_tokens() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Token permission denied" })),
        )
            .into_response();
    }
    let owner_filter = if sess.is_admin() { None } else { sess.user_id };
    match pg.list_tokens(owner_filter).await {
        Ok(tokens) => Json(json!({ "tokens": tokens })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct CreateTokenReq {
    name: String,
}

async fn api_create_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateTokenReq>,
) -> Response {
    let Some(pg) = state.pg.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "PostgreSQL auth store not configured" })),
        )
            .into_response();
    };
    let Some(sess) = current_session(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    };
    if !sess.can_manage_tokens() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Token permission denied" })),
        )
            .into_response();
    }
    let clean_name = body.name.trim();
    if clean_name.is_empty() || clean_name.len() > 80 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Valid token name required (1..80 chars)" })),
        )
            .into_response();
    }
    let Ok((raw, prefix, hash)) = mint_token() else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Token generation failed" })),
        )
            .into_response();
    };
    match pg
        .create_token(clean_name, &prefix, &hash, &sess.email, sess.user_id)
        .await
    {
        Ok(record) => {
            state.auth.add_pg_hash(hash);
            (
                StatusCode::CREATED,
                Json(json!({ "token": raw, "record": record })),
            )
                .into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_revoke_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let Some(pg) = state.pg.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "PostgreSQL auth store not configured" })),
        )
            .into_response();
    };
    let Some(sess) = current_session(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    };
    if !sess.can_manage_tokens() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Token permission denied" })),
        )
            .into_response();
    }
    let owner_filter = if sess.is_admin() { None } else { sess.user_id };
    match pg.revoke_token(id, owner_filter).await {
        Ok(true) => {
            if let Ok(hashes) = pg.load_active_token_hashes().await {
                state.auth.reload_pg_hashes(hashes);
            }
            Json(json!({ "revoked": true })).into_response()
        }
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "Token not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
    }
}

async fn api_list_users(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let Some(pg) = state.pg.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "PostgreSQL auth store not configured" })),
        )
            .into_response();
    };
    let Some(sess) = current_session(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    };
    if !sess.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Admin only" })),
        )
            .into_response();
    }
    match pg.list_users().await {
        Ok(users) => Json(json!({ "users": users })).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct CreateExternalUserReq {
    name: String,
    email: String,
    password: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    can_create_tokens: bool,
}

async fn api_create_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateExternalUserReq>,
) -> Response {
    let Some(pg) = state.pg.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "PostgreSQL auth store not configured" })),
        )
            .into_response();
    };
    let Some(sess) = current_session(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    };
    if !sess.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Admin only" })),
        )
            .into_response();
    }
    match pg
        .create_user(
            &body.email,
            &body.name,
            &body.password,
            body.role.as_deref().unwrap_or("user"),
            body.can_create_tokens,
            Some(&sess.email),
        )
        .await
    {
        Ok(user) => (StatusCode::CREATED, Json(json!({ "user": user }))).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

#[derive(Deserialize)]
struct UpdateExternalUserReq {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    can_create_tokens: Option<bool>,
    #[serde(default)]
    is_active: Option<bool>,
    #[serde(default)]
    password: Option<String>,
}

async fn api_update_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(body): Json<UpdateExternalUserReq>,
) -> Response {
    let Some(pg) = state.pg.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "PostgreSQL auth store not configured" })),
        )
            .into_response();
    };
    let Some(sess) = current_session(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    };
    if !sess.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Admin only" })),
        )
            .into_response();
    }
    match pg
        .update_user(
            id,
            body.name.as_deref(),
            body.role.as_deref(),
            body.can_create_tokens,
            body.is_active,
            body.password.as_deref(),
        )
        .await
    {
        Ok(Some(user)) => Json(json!({ "user": user })).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "User not found" })),
        )
            .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))).into_response(),
    }
}

async fn api_delete_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let Some(pg) = state.pg.as_ref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "PostgreSQL auth store not configured" })),
        )
            .into_response();
    };
    let Some(sess) = current_session(&state, &headers).await else {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized" })),
        )
            .into_response();
    };
    if !sess.is_admin() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "Admin only" })),
        )
            .into_response();
    }
    match pg.delete_user(UserSelector::Id(id)).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "User not found" })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
    }
}

async fn brand_svg() -> Response {
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("image/svg+xml; charset=utf-8"),
        )],
        MARK_SVG,
    )
        .into_response()
}

async fn favicon_ico() -> Response {
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("image/x-icon"),
        )],
        FAVICON_ICO,
    )
        .into_response()
}

async fn inkfolk_js() -> Response {
    (
        StatusCode::OK,
        [
            (
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/javascript; charset=utf-8"),
            ),
            (
                axum::http::header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=86400"),
            ),
        ],
        INKFOLK_JS,
    )
        .into_response()
}

async fn health() -> Json<Value> {
    Json(json!({
        "status": "UP",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn metrics(State(state): State<Arc<AppState>>) -> Response {
    let dbs = state.mmdb.status();
    let en = state.enrich.status();
    let cache_entries = state.cache.as_ref().map_or(0, |c| c.count());
    let rdap_entries = state.cache.as_ref().map_or(0, |c| c.rdap_count());
    let rdns_entries = state.cache.as_ref().map_or(0, |c| c.rdns_count());
    let upd = state.updater.as_ref().map(|u| u.status());

    let mut out = String::with_capacity(2048);
    let _ = writeln!(
        out,
        "# HELP veyra_requests_total Total IP lookup requests\n# TYPE veyra_requests_total counter\nveyra_requests_total {}\n\
         # HELP veyra_hits_total Hits by resolution source\n# TYPE veyra_hits_total counter\n\
         veyra_hits_total{{source=\"cache\"}} {}\n\
         veyra_hits_total{{source=\"iplocate\"}} {}\n\
         veyra_hits_total{{source=\"mmdb\"}} {}\n\
         veyra_hits_total{{source=\"bogon\"}} {}\n\
         veyra_hits_total{{source=\"rdap_cache\"}} {}\n\
         veyra_hits_total{{source=\"rdap_live\"}} {}\n\
         veyra_hits_total{{source=\"rdns_cache\"}} {}\n\
         veyra_hits_total{{source=\"rdns_live\"}} {}\n\
         # HELP veyra_cache_entries Cached entries in SQLite\n# TYPE veyra_cache_entries gauge\n\
         veyra_cache_entries {}\n\
         veyra_rdap_cache_entries {}\n\
         veyra_rdns_cache_entries {}\n\
         # HELP veyra_db_loaded Whether local database is memory-mapped (1=yes,0=no)\n# TYPE veyra_db_loaded gauge\n\
         veyra_db_loaded{{db=\"city\"}} {}\n\
         veyra_db_loaded{{db=\"ip2location_bin\"}} {}\n\
         veyra_db_loaded{{db=\"fallback_city\"}} {}\n\
         veyra_db_loaded{{db=\"country\"}} {}\n\
         veyra_db_loaded{{db=\"asn\"}} {}\n\
         veyra_db_loaded{{db=\"openasn\"}} {}\n\
         # HELP veyra_feed_entries Loaded entries per open intelligence feed\n# TYPE veyra_feed_entries gauge\n\
         veyra_feed_entries{{feed=\"geofeed_v4\"}} {}\n\
         veyra_feed_entries{{feed=\"geofeed_v6\"}} {}\n\
         veyra_feed_entries{{feed=\"starlink\"}} {}\n\
         veyra_feed_entries{{feed=\"tor_exits\"}} {}\n\
         veyra_feed_entries{{feed=\"open_proxies\"}} {}\n\
         veyra_feed_entries{{feed=\"ipsum_abusers\"}} {}\n\
         veyra_feed_entries{{feed=\"firehol_v4\"}} {}\n\
         veyra_feed_entries{{feed=\"blocklist_de\"}} {}\n\
         veyra_feed_entries{{feed=\"spamhaus_v4\"}} {}\n\
         veyra_feed_entries{{feed=\"spamhaus_v6\"}} {}\n\
         veyra_feed_entries{{feed=\"icloud_relay_v4\"}} {}\n\
         veyra_feed_entries{{feed=\"icloud_relay_v6\"}} {}\n\
         veyra_feed_entries{{feed=\"cloud_hosting\"}} {}\n\
         veyra_feed_entries{{feed=\"iso_subdivisions\"}} {}",
        state.counters.requests_total.load(Ordering::Relaxed),
        state.counters.hits_cache.load(Ordering::Relaxed),
        state.counters.hits_iplocate.load(Ordering::Relaxed),
        state.counters.hits_mmdb.load(Ordering::Relaxed),
        state.counters.hits_bogon.load(Ordering::Relaxed),
        state.counters.hits_rdap_cache.load(Ordering::Relaxed),
        state.counters.hits_rdap_live.load(Ordering::Relaxed),
        state.counters.hits_rdns_cache.load(Ordering::Relaxed),
        state.counters.hits_rdns_live.load(Ordering::Relaxed),
        cache_entries,
        rdap_entries,
        rdns_entries,
        u8::from(dbs.city_loaded),
        u8::from(dbs.ip2location_bin_loaded),
        u8::from(dbs.fallback_city_loaded),
        u8::from(dbs.country_loaded),
        u8::from(dbs.asn_loaded),
        u8::from(dbs.openasn_loaded),
        en.geofeed_v4_entries,
        en.geofeed_v6_entries,
        en.starlink_entries,
        en.tor_exit_ips,
        en.open_proxy_ips,
        en.abuser_ips,
        en.firehol_v4_ranges,
        en.blocklist_de_ips,
        en.spamhaus_v4_ranges,
        en.spamhaus_v6_ranges,
        en.icloud_relay_v4_ranges,
        en.icloud_relay_v6_ranges,
        en.cloud_hosting_ranges,
        en.iso_subdivisions,
    );

    if let Some(u) = upd {
        let _ = writeln!(
            out,
            "# HELP veyra_updater_next_run_timestamp Next scheduled daily auto-update Unix timestamp\n# TYPE veyra_updater_next_run_timestamp gauge\n\
             veyra_updater_next_run_timestamp {}\n\
             veyra_updater_last_run_timestamp {}",
            u.next_run_epoch.unwrap_or(0),
            u.last_run_epoch.unwrap_or(0),
        );
    }

    (
        StatusCode::OK,
        [(
            HeaderName::from_static("content-type"),
            HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
        )],
        out,
    )
        .into_response()
}

async fn stats(State(state): State<Arc<AppState>>) -> Json<Value> {
    let dbs = state.mmdb.status();
    let enrich = state.enrich.status();
    let cache_entries = state.cache.as_ref().map(|c| c.count());
    let rdap_cache_entries = state.cache.as_ref().map(|c| c.rdap_count());
    let rdns_cache_entries = state.cache.as_ref().map(|c| c.rdns_count());
    let remaining = state.upstream.as_ref().and_then(|u| u.remaining());
    let reset = state.upstream.as_ref().and_then(|u| u.reset_at());
    let updater = state.updater.as_ref().map(|u| u.status());

    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "mode": state.mode,
        "dbs": dbs,
        "enrich": enrich,
        "cache_enabled": state.cache.is_some(),
        "cache_entries": cache_entries,
        "auth_required": state.auth.is_required(),
        "api_tokens": state.cache.as_ref().map(|c| c.token_count()),
        "rdap_enabled": state.rdap.is_some(),
        "rdap_cache_entries": rdap_cache_entries,
        "rdns_enabled": state.rdns.is_some(),
        "rdns_cache_entries": rdns_cache_entries,
        "updater": updater,
        "counters": {
            "requests_total": state.counters.requests_total.load(Ordering::Relaxed),
            "hits_cache": state.counters.hits_cache.load(Ordering::Relaxed),
            "hits_iplocate": state.counters.hits_iplocate.load(Ordering::Relaxed),
            "hits_mmdb": state.counters.hits_mmdb.load(Ordering::Relaxed),
            "hits_bogon": state.counters.hits_bogon.load(Ordering::Relaxed),
            "hits_rdap_cache": state.counters.hits_rdap_cache.load(Ordering::Relaxed),
            "hits_rdap_live": state.counters.hits_rdap_live.load(Ordering::Relaxed),
            "hits_rdns_cache": state.counters.hits_rdns_cache.load(Ordering::Relaxed),
            "hits_rdns_live": state.counters.hits_rdns_live.load(Ordering::Relaxed),
        },
        "iplocate_configured": state.upstream.is_some(),
        "iplocate_ratelimit_remaining": remaining,
        "iplocate_ratelimit_reset": reset,
    }))
}

async fn cit_header_or_root(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<LookupQuery>,
) -> Response {
    let Some(raw_ip) = headers.get("x-geoip-address").and_then(|v| v.to_str().ok()) else {
        // Only serve the Web UI to browsers requesting HTML; API callers still get cit-geoip's 404.
        let wants_html = headers
            .get(axum::http::header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("text/html"));
        if wants_html {
            return Html(UI_HTML).into_response();
        }
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(ip) = parse_ip(raw_ip) else {
        return (StatusCode::BAD_REQUEST, "Invalid IP address given").into_response();
    };
    let force_local = is_force_local(&query);
    let force_refresh = query.refresh.unwrap_or(false);

    let Some((record, source)) = resolve(&state, ip, force_local, force_refresh, false).await
    else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let dto = record.to_cit_geoip();
    let mut out = HeaderMap::new();
    set_opt_hdr(&mut out, "x-geoip-country", dto.country.as_deref());
    set_opt_hdr(&mut out, "x-geoip-stateprov", dto.stateprov.as_deref());
    set_opt_hdr(&mut out, "x-geoip-city", dto.city.as_deref());
    set_opt_hdr(&mut out, "x-geoip-latitude", dto.latitude.as_deref());
    set_opt_hdr(&mut out, "x-geoip-longitude", dto.longitude.as_deref());
    set_opt_hdr(&mut out, "x-geoip-continent", dto.continent.as_deref());
    set_opt_hdr(&mut out, "x-geoip-timezone", dto.timezone.as_deref());
    if let Some(asn) = dto.asn {
        set_opt_hdr(&mut out, "x-geoip-asn", Some(&asn.to_string()));
    }
    set_opt_hdr(
        &mut out,
        "x-geoip-asnorganization",
        dto.asn_organization.as_deref(),
    );
    set_opt_hdr(&mut out, "x-geoip-isp", dto.isp.as_deref());
    set_opt_hdr(
        &mut out,
        "x-geoip-organization",
        dto.organization.as_deref(),
    );
    out.insert(
        HDR_SOURCE.clone(),
        HeaderValue::from_static(source.as_header_value()),
    );

    (StatusCode::NO_CONTENT, out).into_response()
}

async fn cit_single(
    State(state): State<Arc<AppState>>,
    Path(raw_ip): Path<String>,
    Query(query): Query<LookupQuery>,
) -> Response {
    let Some(ip) = parse_ip(&raw_ip) else {
        return (StatusCode::BAD_REQUEST, "Invalid IP address given").into_response();
    };
    let force_local = is_force_local(&query);
    let force_refresh = query.refresh.unwrap_or(false);

    let Some((record, source)) = resolve(&state, ip, force_local, force_refresh, false).await
    else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        HDR_SOURCE.clone(),
        HeaderValue::from_static(source.as_header_value()),
    );
    (StatusCode::OK, headers, Json(record.to_cit_geoip())).into_response()
}

async fn cit_bulk(
    State(state): State<Arc<AppState>>,
    Query(query): Query<LookupQuery>,
    Json(ips): Json<Vec<String>>,
) -> Response {
    if ips.len() > MAX_BULK_IPS {
        return (StatusCode::BAD_REQUEST, "Too many addresses").into_response();
    }
    let force_local = is_force_local(&query);
    let force_refresh = query.refresh.unwrap_or(false);

    let mut parsed = Vec::with_capacity(ips.len());
    let mut seen = HashSet::with_capacity(ips.len());
    let mut unique = Vec::with_capacity(ips.len());
    for raw in ips {
        let trimmed = raw.trim().to_owned();
        let Some(ip) = parse_ip(&trimmed) else {
            return (StatusCode::BAD_REQUEST, "Invalid IP address given").into_response();
        };
        if seen.insert(ip) {
            unique.push(ip);
        }
        parsed.push((trimmed, ip));
    }

    let state_ref = &*state;
    let resolved: HashMap<IpAddr, CitGeoIpResponse> = stream::iter(unique)
        .map(|ip| async move {
            resolve(state_ref, ip, force_local, force_refresh, false)
                .await
                .map(|(record, _)| (ip, record.to_cit_geoip()))
        })
        .buffer_unordered(MAX_BULK_CONCURRENCY)
        .filter_map(std::future::ready)
        .collect()
        .await;

    let mut out = BTreeMap::<String, CitGeoIpResponse>::new();
    for (raw, ip) in parsed {
        if let Some(dto) = resolved.get(&ip) {
            out.insert(raw, dto.clone());
        }
    }

    Json(out).into_response()
}

async fn iplocate_self(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(query): Query<LookupQuery>,
) -> Response {
    let client_ip = extract_client_ip(&headers, connect_info.map(|c| c.0.0.ip()))
        .unwrap_or_else(|| IpAddr::from([127, 0, 0, 1]));
    iplocate_for_ip(&state, client_ip, &query).await
}

async fn iplocate_single(
    State(state): State<Arc<AppState>>,
    Path(raw_ip): Path<String>,
    Query(query): Query<LookupQuery>,
) -> Response {
    let Some(ip) = parse_ip(&raw_ip) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Invalid IP address" })),
        )
            .into_response();
    };
    iplocate_for_ip(&state, ip, &query).await
}

async fn iplocate_field(
    State(state): State<Arc<AppState>>,
    Path((raw_ip, field)): Path<(String, String)>,
    Query(query): Query<LookupQuery>,
) -> Response {
    let Some(ip) = parse_ip(&raw_ip) else {
        return (StatusCode::BAD_REQUEST, "Invalid IP address").into_response();
    };
    let field_name = field.trim();
    if !is_supported_field(field_name) {
        return StatusCode::NOT_FOUND.into_response();
    }

    let (locate, source) = if is_bogon(ip) {
        state
            .counters
            .requests_total
            .fetch_add(1, Ordering::Relaxed);
        state.counters.hits_bogon.fetch_add(1, Ordering::Relaxed);
        (IpLocateResponse::bogon(ip), LookupSource::Bogon)
    } else {
        let force_local = is_force_local(&query);
        let force_refresh = query.refresh.unwrap_or(false);
        let allow_rdap = matches!(
            field_name,
            "abuse_email"
                | "abuse_name"
                | "abuse_address"
                | "abuse_phone"
                | "abuse_network"
                | "company"
                | "asn_netname"
        ) && allow_rdap_for(&query);
        let allow_rdns = field_name == "hostname" && allow_rdns_for(&query);
        let Some((record, src)) = resolve_with_options(
            &state,
            ip,
            force_local,
            force_refresh,
            allow_rdap,
            allow_rdns,
        )
        .await
        else {
            return StatusCode::NOT_FOUND.into_response();
        };
        (record.locate, src)
    };

    let Some(val) = extract_single_field(&locate, field_name) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        HDR_SOURCE.clone(),
        HeaderValue::from_static(source.as_header_value()),
    );
    (StatusCode::OK, headers, val).into_response()
}

fn is_supported_field(field: &str) -> bool {
    matches!(
        field,
        "ip" | "ip_version"
            | "decimal"
            | "hostname"
            | "country"
            | "country_code"
            | "continent"
            | "city"
            | "subdivision"
            | "latitude"
            | "longitude"
            | "time_zone"
            | "postal_code"
            | "currency_code"
            | "calling_code"
            | "is_eu"
            | "is_anycast"
            | "is_satellite"
            | "is_mobile"
            | "connection_type"
            | "asn"
            | "asn_name"
            | "asn_netname"
            | "asn_route"
            | "asn_type"
            | "asn_rir"
            | "company"
            | "hosting_provider"
            | "hosting_service"
            | "hosting_region"
            | "hosting_network"
            | "is_anonymous"
            | "is_vpn"
            | "is_proxy"
            | "is_tor"
            | "is_hosting"
            | "is_abuser"
            | "is_bogon"
            | "is_icloud_relay"
            | "abuse_email"
            | "abuse_name"
            | "abuse_address"
            | "abuse_phone"
            | "abuse_network"
    )
}

fn extract_single_field(loc: &IpLocateResponse, field: &str) -> Option<String> {
    match field {
        "ip" => Some(loc.ip.clone()),
        "ip_version" => loc.ip_version.map(|v| v.to_string()),
        "decimal" => loc.decimal.clone(),
        "hostname" => loc.hostname.clone(),
        "country" => loc.country.clone(),
        "country_code" => loc.country_code.clone(),
        "continent" => loc.continent.clone(),
        "city" => loc.city.clone(),
        "subdivision" => loc.subdivision.clone(),
        "latitude" => loc.latitude.map(|v| format!("{v}")),
        "longitude" => loc.longitude.map(|v| format!("{v}")),
        "time_zone" => loc.time_zone.clone(),
        "postal_code" => loc.postal_code.clone(),
        "currency_code" => loc.currency_code.clone(),
        "calling_code" => loc.calling_code.clone(),
        "is_eu" => Some(loc.is_eu.to_string()),
        "is_anycast" => Some(loc.is_anycast.to_string()),
        "is_satellite" => Some(loc.is_satellite.to_string()),
        "is_mobile" => Some(loc.is_mobile.to_string()),
        "connection_type" => loc.connection_type.clone(),
        "asn" => loc.asn.as_ref().and_then(|a| a.asn.clone()),
        "asn_name" => loc.asn.as_ref().and_then(|a| a.name.clone()),
        "asn_netname" => loc.asn.as_ref().and_then(|a| a.netname.clone()),
        "asn_route" => loc.asn.as_ref().and_then(|a| a.route.clone()),
        "asn_type" => loc.asn.as_ref().and_then(|a| a.asn_type.clone()),
        "asn_rir" => loc.asn.as_ref().and_then(|a| a.rir.clone()),
        "company" => loc.company.as_ref().and_then(|c| c.name.clone()),
        "hosting_provider" => loc.hosting.as_ref().and_then(|h| h.provider.clone()),
        "hosting_service" => loc.hosting.as_ref().and_then(|h| h.service.clone()),
        "hosting_region" => loc.hosting.as_ref().and_then(|h| h.region.clone()),
        "hosting_network" => loc.hosting.as_ref().and_then(|h| h.network.clone()),
        "is_anonymous" => Some(loc.privacy.is_anonymous.to_string()),
        "is_vpn" => Some(loc.privacy.is_vpn.to_string()),
        "is_proxy" => Some(loc.privacy.is_proxy.to_string()),
        "is_tor" => Some(loc.privacy.is_tor.to_string()),
        "is_hosting" => Some(loc.privacy.is_hosting.to_string()),
        "is_abuser" => Some(loc.privacy.is_abuser.to_string()),
        "is_bogon" => Some(loc.privacy.is_bogon.to_string()),
        "is_icloud_relay" => Some(loc.privacy.is_icloud_relay.to_string()),
        "abuse_email" => loc.abuse.as_ref().and_then(|a| a.email.clone()),
        "abuse_name" => loc.abuse.as_ref().and_then(|a| a.name.clone()),
        "abuse_address" => loc.abuse.as_ref().and_then(|a| a.address.clone()),
        "abuse_phone" => loc.abuse.as_ref().and_then(|a| a.phone.clone()),
        "abuse_network" => loc.abuse.as_ref().and_then(|a| a.network.clone()),
        _ => None,
    }
}

async fn iplocate_bulk(
    State(state): State<Arc<AppState>>,
    Query(query): Query<LookupQuery>,
    Json(ips): Json<Vec<String>>,
) -> Response {
    if ips.len() > MAX_BULK_IPS {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Too many IP addresses (max 100)" })),
        )
            .into_response();
    }
    let force_local = is_force_local(&query);
    let force_refresh = query.refresh.unwrap_or(false);
    let allow_rdap = allow_rdap_for(&query);
    let allow_rdns = allow_rdns_for(&query);

    let mut parsed = Vec::with_capacity(ips.len());
    let mut seen_public = HashSet::with_capacity(ips.len());
    let mut unique_public = Vec::with_capacity(ips.len());
    let mut bogon_count = 0u64;
    for raw in ips {
        let trimmed = raw.trim().to_owned();
        let Some(ip) = parse_ip(&trimmed) else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("Invalid IP address: {trimmed}") })),
            )
                .into_response();
        };
        if is_bogon(ip) {
            bogon_count += 1;
        } else if seen_public.insert(ip) {
            unique_public.push(ip);
        }
        parsed.push((trimmed, ip));
    }

    if bogon_count > 0 {
        state
            .counters
            .requests_total
            .fetch_add(bogon_count, Ordering::Relaxed);
        state
            .counters
            .hits_bogon
            .fetch_add(bogon_count, Ordering::Relaxed);
    }

    let state_ref = &*state;
    let resolved: HashMap<IpAddr, IpLocateResponse> = stream::iter(unique_public)
        .map(|ip| async move {
            resolve_with_options(
                state_ref,
                ip,
                force_local,
                force_refresh,
                allow_rdap,
                allow_rdns,
            )
            .await
            .map(|(record, _)| (ip, record.locate))
        })
        .buffer_unordered(MAX_BULK_CONCURRENCY)
        .filter_map(std::future::ready)
        .collect()
        .await;

    let mut out = BTreeMap::<String, IpLocateResponse>::new();
    for (raw, ip) in parsed {
        if is_bogon(ip) {
            out.insert(raw, IpLocateResponse::bogon(ip));
        } else if let Some(loc) = resolved.get(&ip) {
            out.insert(raw, loc.clone());
        }
    }

    Json(out).into_response()
}

async fn iplocate_for_ip(state: &AppState, ip: IpAddr, query: &LookupQuery) -> Response {
    let (locate, source) = if is_bogon(ip) {
        state
            .counters
            .requests_total
            .fetch_add(1, Ordering::Relaxed);
        state.counters.hits_bogon.fetch_add(1, Ordering::Relaxed);
        (IpLocateResponse::bogon(ip), LookupSource::Bogon)
    } else {
        let force_local = is_force_local(query);
        let force_refresh = query.refresh.unwrap_or(false);
        let allow_rdap = allow_rdap_for(query);
        let allow_rdns = allow_rdns_for(query);
        let Some((record, src)) = resolve_with_options(
            state,
            ip,
            force_local,
            force_refresh,
            allow_rdap,
            allow_rdns,
        )
        .await
        else {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": "IP address not found" })),
            )
                .into_response();
        };
        (record.locate, src)
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        HDR_SOURCE.clone(),
        HeaderValue::from_static(source.as_header_value()),
    );

    if let Some(cb) = query.callback.as_deref()
        && is_valid_jsonp_callback(cb)
        && let Ok(json_str) = serde_json::to_string(&locate)
    {
        headers.insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/javascript; charset=utf-8"),
        );
        return (StatusCode::OK, headers, format!("/**/{cb}({json_str});")).into_response();
    }

    (StatusCode::OK, headers, Json(locate)).into_response()
}

fn is_valid_jsonp_callback(cb: &str) -> bool {
    let bytes = cb.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_' || bytes[0] == b'$';
    first_ok
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'.'))
}

pub async fn resolve(
    state: &AppState,
    ip: IpAddr,
    force_local: bool,
    force_refresh: bool,
    allow_rdap: bool,
) -> Option<(IpRecord, LookupSource)> {
    resolve_with_options(state, ip, force_local, force_refresh, allow_rdap, false).await
}

pub async fn resolve_with_options(
    state: &AppState,
    ip: IpAddr,
    force_local: bool,
    force_refresh: bool,
    allow_rdap: bool,
    allow_rdns: bool,
) -> Option<(IpRecord, LookupSource)> {
    state
        .counters
        .requests_total
        .fetch_add(1, Ordering::Relaxed);
    if is_bogon(ip) {
        state.counters.hits_bogon.fetch_add(1, Ordering::Relaxed);
        return None;
    }

    let ip_key = ip.to_string();

    if !force_local && state.mode == LookupMode::Hybrid {
        if !force_refresh
            && let Some(cache) = state.cache.as_ref()
            && let Some(cached) = cache.get(&ip_key, state.cache_ttl_secs)
        {
            state.counters.hits_cache.fetch_add(1, Ordering::Relaxed);
            return Some((IpRecord::from_locate(cached, ip), LookupSource::Cache));
        }

        if let Some(upstream) = state.upstream.as_ref()
            && let Some(fresh) = upstream.lookup(ip).await
        {
            if let Some(cache) = state.cache.as_ref() {
                cache.put(&ip_key, &fresh);
            }
            state.counters.hits_iplocate.fetch_add(1, Ordering::Relaxed);
            return Some((IpRecord::from_locate(fresh, ip), LookupSource::IpLocate));
        }
    }

    if let Some(mut local) = state.mmdb.lookup(ip, &state.enrich) {
        state.counters.hits_mmdb.fetch_add(1, Ordering::Relaxed);

        let want_rdap = allow_rdap && local.locate.abuse.is_none() && state.rdap.is_some();
        let want_rdns = allow_rdns && local.locate.hostname.is_none() && state.rdns.is_some();

        let rdap_fut = async {
            if !want_rdap {
                return None;
            }
            let rdap = state.rdap.as_ref()?;
            let net_key = local
                .locate
                .asn
                .as_ref()
                .and_then(|a| a.route.clone())
                .unwrap_or_else(|| ip_key.clone());

            let cached = if !force_refresh {
                state
                    .cache
                    .as_ref()
                    .and_then(|c| c.get_rdap_full(&net_key, state.cache_ttl_secs))
            } else {
                None
            };

            if let Some(res) = cached {
                state
                    .counters
                    .hits_rdap_cache
                    .fetch_add(1, Ordering::Relaxed);
                return Some(res);
            }

            let mut guard = {
                let mut map = state.rdap_inflight.lock().expect("rdap_inflight poisoned");
                let cell = Arc::clone(
                    map.entry(net_key.clone())
                        .or_insert_with(|| Arc::new(OnceCell::new())),
                );
                RdapInflightGuard {
                    inflight: &state.rdap_inflight,
                    key: Some(net_key.clone()),
                    cell,
                }
            };
            let mut ran_live = false;
            let res = guard
                .cell
                .get_or_init(|| async {
                    ran_live = true;
                    let r = rdap.lookup_full(ip, local.rir).await;
                    if let Some(cache) = state.cache.as_ref() {
                        cache.put_rdap_full(&net_key, &r);
                    }
                    r
                })
                .await
                .clone();
            if let Ok(mut map) = state.rdap_inflight.lock()
                && map
                    .get(&net_key)
                    .is_some_and(|c| Arc::ptr_eq(c, &guard.cell))
            {
                map.remove(&net_key);
            }
            guard.key = None;
            if ran_live {
                state
                    .counters
                    .hits_rdap_live
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                state
                    .counters
                    .hits_rdap_cache
                    .fetch_add(1, Ordering::Relaxed);
            }
            Some(res)
        };

        let rdns_fut = async {
            if !want_rdns {
                return None;
            }
            let rdns = state.rdns.as_ref()?;
            let cached = if !force_refresh {
                state
                    .cache
                    .as_ref()
                    .and_then(|c| c.get_rdns(&ip_key, 86_400))
            } else {
                None
            };
            if let Some(host_opt) = cached {
                state
                    .counters
                    .hits_rdns_cache
                    .fetch_add(1, Ordering::Relaxed);
                return Some(host_opt);
            }
            let host_opt = rdns.lookup_ptr(ip).await;
            if let Some(cache) = state.cache.as_ref() {
                cache.put_rdns(&ip_key, host_opt.as_deref());
            }
            state
                .counters
                .hits_rdns_live
                .fetch_add(1, Ordering::Relaxed);
            Some(host_opt)
        };

        let (rdap_res, rdns_res) = tokio::join!(rdap_fut, rdns_fut);
        if let Some(res) = rdap_res {
            apply_rdap_result(&mut local, res);
        }
        if let Some(host_opt) = rdns_res {
            local.locate.hostname = host_opt;
        }
        return Some((local, LookupSource::Mmdb));
    }

    None
}

fn apply_rdap_result(local: &mut IpRecord, res: RdapLookupResult) {
    local.locate.abuse = res.abuse;
    if let Some(netname) = res.netname
        && let Some(asn) = local.locate.asn.as_mut()
        && asn.netname.as_deref().is_none_or(str::is_empty)
    {
        asn.netname = Some(netname);
    }
    if let Some(org_name) = res.company_name {
        match local.locate.company.as_mut() {
            Some(comp) => {
                let same_brand = comp
                    .name
                    .as_deref()
                    .is_some_and(|old| same_org_brand(old, &org_name));
                if !same_brand {
                    comp.domain = None;
                }
                comp.name = Some(org_name);
                if let Some(cc) = res.company_country {
                    comp.country_code = Some(cc);
                }
            }
            None => {
                local.locate.company = Some(crate::model::CompanyInfo {
                    name: Some(org_name),
                    domain: None,
                    country_code: res
                        .company_country
                        .or_else(|| local.locate.country_code.clone()),
                    company_type: local.locate.asn.as_ref().and_then(|a| a.asn_type.clone()),
                });
            }
        }
    }
}

fn same_org_brand(a: &str, b: &str) -> bool {
    let norm = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
            .to_ascii_lowercase()
    };
    let na = norm(a);
    let nb = norm(b);
    !na.is_empty() && !nb.is_empty() && (na.contains(&nb) || nb.contains(&na))
}

fn is_force_local(query: &LookupQuery) -> bool {
    query
        .source
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("local") || s.eq_ignore_ascii_case("mmdb"))
}

fn allow_rdap_for(query: &LookupQuery) -> bool {
    if query.rdap == Some(false) {
        return false;
    }
    !query
        .source
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("mmdb"))
}

fn allow_rdns_for(query: &LookupQuery) -> bool {
    if query.rdns == Some(false) {
        return false;
    }
    !query
        .source
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("mmdb"))
}

fn parse_forwarded_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    if let Some(ip) = parse_ip(trimmed) {
        return Some(ip);
    }
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((host, _)) = rest.split_once(']')
    {
        return parse_ip(host);
    }
    // Strip IPv4 host:port while leaving unbracketed IPv6 intact (which has multiple colons).
    if trimmed.bytes().filter(|&b| b == b':').count() == 1
        && let Some((host, _)) = trimmed.split_once(':')
    {
        return parse_ip(host);
    }
    None
}

fn extract_client_ip(headers: &HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
    for hdr_name in ["cf-connecting-ip", "true-client-ip"] {
        if let Some(val) = headers.get(hdr_name).and_then(|v| v.to_str().ok())
            && let Some(ip) = parse_forwarded_ip(val)
        {
            return Some(ip);
        }
    }
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        let mut first_valid: Option<IpAddr> = None;
        for part in xff.split(',') {
            if let Some(ip) = parse_forwarded_ip(part) {
                if !is_bogon(ip) {
                    return Some(ip);
                }
                if first_valid.is_none() {
                    first_valid = Some(ip);
                }
            }
        }
        if first_valid.is_some() {
            return first_valid;
        }
    }
    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok())
        && let Some(ip) = parse_forwarded_ip(real_ip)
    {
        return Some(ip);
    }
    peer.map(|ip| ip.to_canonical())
}

fn set_opt_hdr(headers: &mut HeaderMap, name: &'static str, value: Option<&str>) {
    let Some(val) = value else {
        return;
    };
    if val.is_empty() {
        return;
    }
    if let Ok(hv) = HeaderValue::from_str(val) {
        headers.insert(HeaderName::from_static(name), hv);
    }
}

struct RdapInflightGuard<'a> {
    inflight: &'a Mutex<HashMap<String, Arc<OnceCell<RdapLookupResult>>>>,
    key: Option<String>,
    cell: Arc<OnceCell<RdapLookupResult>>,
}

impl Drop for RdapInflightGuard<'_> {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        if let Ok(mut map) = self.inflight.lock()
            && map.get(&key).is_some_and(|c| Arc::ptr_eq(c, &self.cell))
            && Arc::strong_count(&self.cell) <= 2
        {
            map.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_client_ip_prefers_cloudflare_and_skips_private_hops() {
        let mut h = HeaderMap::new();
        h.insert(
            "cf-connecting-ip",
            HeaderValue::from_static("110.139.29.146"),
        );
        h.insert("true-client-ip", HeaderValue::from_static("203.0.113.5"));
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("172.68.211.66, 10.100.20.2"),
        );
        h.insert("x-real-ip", HeaderValue::from_static("10.100.20.2"));
        assert_eq!(
            extract_client_ip(&h, Some("127.0.0.1".parse().unwrap())),
            Some("110.139.29.146".parse().unwrap())
        );

        let mut h_true = HeaderMap::new();
        h_true.insert("true-client-ip", HeaderValue::from_static("36.80.1.2"));
        h_true.insert(
            "x-forwarded-for",
            HeaderValue::from_static("172.71.218.107"),
        );
        assert_eq!(
            extract_client_ip(&h_true, None),
            Some("36.80.1.2".parse().unwrap())
        );

        let mut h_xff = HeaderMap::new();
        h_xff.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, 172.18.0.2, 36.80.1.2:443"),
        );
        assert_eq!(
            extract_client_ip(&h_xff, None),
            Some("36.80.1.2".parse().unwrap())
        );

        let mut h_v6 = HeaderMap::new();
        h_v6.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.1, [2606:4700:4700::1111]:8443"),
        );
        assert_eq!(
            extract_client_ip(&h_v6, None),
            Some("2606:4700:4700::1111".parse().unwrap())
        );

        let mut h_real = HeaderMap::new();
        h_real.insert("x-real-ip", HeaderValue::from_static("8.8.8.8"));
        assert_eq!(
            extract_client_ip(&h_real, Some("127.0.0.1".parse().unwrap())),
            Some("8.8.8.8".parse().unwrap())
        );

        let h_empty = HeaderMap::new();
        assert_eq!(
            extract_client_ip(&h_empty, Some("127.0.0.1".parse().unwrap())),
            Some("127.0.0.1".parse().unwrap())
        );
    }
}

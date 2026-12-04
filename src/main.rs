mod cache;
mod countries;
mod enrich;
mod http;
mod ip2loc;
mod mmdb;
mod model;
mod rdap;
mod updater;
mod upstream;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::net::TcpListener;
use tracing::{error, info, warn};

use crate::cache::SqliteCache;
use crate::enrich::{EnrichConfig, EnrichEngine};
use crate::http::{AppState, Counters, LookupMode, build_router};
use crate::mmdb::{MmdbConfig, MmdbEngine};
use crate::rdap::RdapClient;
use crate::updater::{Updater, UpdaterConfig, default_feeds, parse_hhmm};
use crate::upstream::IpLocateClient;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "veyra=info".into()),
        )
        .init();

    let bind_addr = env_or("BIND_ADDR", "0.0.0.0");
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);

    let mmdb_cfg = MmdbConfig {
        city_path: env_path("CITY_DB_FILE", Some("./data/Merged-IP.mmdb")),
        ip2loc_bin_path: env_path(
            "IP2LOCATION_BIN_FILE",
            Some("./data/IP2LOCATION-LITE-DB11.BIN"),
        ),
        ip2location_path: env_path("IP2LOCATION_DB_FILE", Some("./data/ip2location-city.mmdb")),
        fallback_city_path: env_path("FALLBACK_CITY_DB_FILE", Some("./data/dbip-city-lite.mmdb")),
        country_path: env_path("COUNTRY_DB_FILE", Some("./data/ip-to-country.mmdb")),
        asn_path: env_path("ASN_DB_FILE", Some("./data/ip-to-asn.mmdb")),
        openasn_path: env_path("OPENASN_DB_FILE", Some("./data/openasn.mmdb")),
        isp_path: env_path("ISP_DB_FILE", None),
    };

    let enrich_cfg = EnrichConfig {
        icloud_relay_path: env_path("ICLOUD_RELAY_FILE", Some("./data/icloud-relay.csv")),
        ipsum_path: env_path("ABUSER_LIST_FILE", Some("./data/ipsum-l3.txt")),
        tor_exits_path: env_path("TOR_EXITS_FILE", Some("./data/tor-exits.txt")),
        spamhaus_v4_path: env_path("SPAMHAUS_DROP_V4_FILE", Some("./data/spamhaus-drop.txt")),
        spamhaus_v6_path: env_path("SPAMHAUS_DROP_V6_FILE", Some("./data/spamhaus-dropv6.txt")),
        iana_asn1_path: env_path("IANA_ASN1_FILE", Some("./data/iana-asn-1.csv")),
        iana_asn2_path: env_path("IANA_ASN2_FILE", Some("./data/iana-asn-2.csv")),
        geofeed_path: env_path("GEOFEED_FILE", Some("./data/geofeeds.csv")),
        starlink_path: env_path("STARLINK_GEOFEED_FILE", Some("./data/starlink-geofeed.csv")),
        states_csv_path: env_path("ISO_STATES_FILE", Some("./data/states.csv")),
    };

    let mmdb = Arc::new(MmdbEngine::open(mmdb_cfg.clone()));
    let enrich = Arc::new(EnrichEngine::open(enrich_cfg.clone()));
    let db_status = mmdb.status();

    let api_key = std::env::var("IPLOCATE_API_KEY")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let mode = match std::env::var("LOOKUP_MODE")
        .unwrap_or_else(|_| "auto".to_owned())
        .to_ascii_lowercase()
        .as_str()
    {
        "local" | "mmdb" => LookupMode::Local,
        "hybrid" => LookupMode::Hybrid,
        _ => {
            if api_key.is_some() {
                LookupMode::Hybrid
            } else {
                LookupMode::Local
            }
        }
    };

    let upstream = if mode == LookupMode::Hybrid {
        if let Some(key) = api_key {
            let base_url = env_or("IPLOCATE_BASE_URL", "https://iplocate.io");
            let timeout_ms = env_u64("IPLOCATE_TIMEOUT_MS", 2000);
            let min_remaining = std::env::var("IPLOCATE_MIN_REMAINING")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(50);
            match IpLocateClient::new(base_url, key, timeout_ms, min_remaining) {
                Ok(client) => Some(Arc::new(client)),
                Err(err) => {
                    warn!(error = %err, "failed to build IPLocate client; using local MMDB only");
                    None
                }
            }
        } else {
            warn!("LOOKUP_MODE=hybrid without IPLOCATE_API_KEY; falling back to local MMDB");
            None
        }
    } else {
        None
    };

    let rdap_enabled = env_bool("RDAP_ENABLED", true);
    let rdap = if rdap_enabled {
        let timeout_ms = env_u64("RDAP_TIMEOUT_MS", 2500);
        match RdapClient::new(timeout_ms) {
            Ok(client) => Some(Arc::new(client)),
            Err(err) => {
                warn!(error = %err, "failed to build RDAP client");
                None
            }
        }
    } else {
        None
    };

    let need_cache = mode == LookupMode::Hybrid || rdap.is_some();
    let cache = if need_cache {
        let cache_path = env_path("IPLOCATE_CACHE_DB", Some("./data/cache.sqlite"));
        match cache_path {
            Some(path) => match SqliteCache::open(&path) {
                Ok(c) => {
                    info!(
                        path = %path.display(),
                        ip_entries = c.count(),
                        rdap_entries = c.rdap_count(),
                        "SQLite cache ready"
                    );
                    Some(Arc::new(c))
                }
                Err(err) => {
                    warn!(path = %path.display(), error = %err, "failed to open SQLite cache");
                    None
                }
            },
            None => None,
        }
    } else {
        None
    };

    let ttl_days = env_u64("IPLOCATE_CACHE_TTL_DAYS", 30);
    let cache_ttl_secs = ttl_days.saturating_mul(86_400);

    let auto_update_enabled = env_bool("AUTO_UPDATE_ENABLED", true);
    let (upd_hour, upd_minute) = parse_hhmm(&env_or("AUTO_UPDATE_AT", "00:01"));
    let tz_offset_hours = env_i32("AUTO_UPDATE_TZ_OFFSET_HOURS", 7);
    let run_on_boot = env_bool("AUTO_UPDATE_ON_BOOT", false);
    let ip2loc_ipv6 = env_bool("IP2LOCATION_IPV6", false);
    let meta_path = env_path("AUTO_UPDATE_META_FILE", Some("./data/.feed-meta.json"))
        .unwrap_or_else(|| PathBuf::from("./data/.feed-meta.json"));

    let updater = Updater::new(
        UpdaterConfig {
            enabled: auto_update_enabled,
            hour: upd_hour,
            minute: upd_minute,
            tz_offset_hours,
            run_on_boot,
            meta_path,
            feeds: default_feeds(&mmdb_cfg, &enrich_cfg, ip2loc_ipv6),
        },
        Arc::clone(&mmdb),
        Arc::clone(&enrich),
        cache.clone(),
        cache_ttl_secs,
    )
    .ok()
    .map(Arc::new);

    if let Some(upd) = updater.as_ref() {
        Arc::clone(upd).spawn_scheduler();
    }

    if !db_status.any_loaded() && upstream.is_none() && !run_on_boot {
        error!("no MMDB files loaded and no IPLOCATE_API_KEY configured");
        std::process::exit(1);
    }

    let cors_origin = env_or("CORS_ORIGIN", "*");
    let state = Arc::new(AppState {
        mmdb: Arc::clone(&mmdb),
        enrich: Arc::clone(&enrich),
        cache,
        upstream,
        rdap,
        updater,
        cors_origin,
        mode,
        cache_ttl_secs,
        counters: Counters::default(),
        rdap_inflight: Default::default(),
    });

    spawn_sighup_reloader(Arc::clone(&mmdb), Arc::clone(&enrich));

    let addr = format!("{bind_addr}:{port}");
    let listener = TcpListener::bind(&addr)
        .await
        .unwrap_or_else(|e| panic!("failed to bind {addr}: {e}"));
    info!(%addr, ?mode, ?db_status, rdap_enabled, "veyra listening");

    let app = build_router(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .expect("axum serve failed");
}

#[cfg(unix)]
fn spawn_sighup_reloader(mmdb: Arc<MmdbEngine>, enrich: Arc<EnrichEngine>) {
    use tokio::signal::unix::{SignalKind, signal};
    tokio::spawn(async move {
        let Ok(mut hup) = signal(SignalKind::hangup()) else {
            return;
        };
        while hup.recv().await.is_some() {
            let mmdb_cl = Arc::clone(&mmdb);
            let enrich_cl = Arc::clone(&enrich);
            match tokio::task::spawn_blocking(move || (mmdb_cl.reload(), enrich_cl.reload())).await
            {
                Ok((db_status, enrich_status)) => {
                    info!(
                        ?db_status,
                        ?enrich_status,
                        "reloaded MMDB + enrichment datasets on SIGHUP"
                    );
                }
                Err(err) => {
                    error!(error = %err, "blocking SIGHUP reload task failed");
                }
            }
        }
    });
}

#[cfg(not(unix))]
fn spawn_sighup_reloader(_mmdb: Arc<MmdbEngine>, _enrich: Arc<EnrichEngine>) {}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            let _ = sigterm.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutting down veyra");
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_owned())
}

fn env_path(key: &str, default: Option<&str>) -> Option<PathBuf> {
    match std::env::var(key) {
        Ok(val) => {
            let trimmed = val.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(PathBuf::from(trimmed))
            }
        }
        Err(_) => default.map(PathBuf::from),
    }
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(default)
}

fn env_i32(key: &str, default: i32) -> i32 {
    std::env::var(key)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(default)
}

fn env_bool(key: &str, default: bool) -> bool {
    match std::env::var(key) {
        Ok(val) => match val.trim().to_ascii_lowercase().as_str() {
            "0" | "false" | "no" | "off" => false,
            "1" | "true" | "yes" | "on" => true,
            _ => default,
        },
        Err(_) => default,
    }
}

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::write::GzDecoder;
use futures_util::StreamExt;
use reqwest::StatusCode;
use reqwest::header::{ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED};
use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

use crate::cache::SqliteCache;
use crate::enrich::{EnrichConfig, EnrichEngine};
use crate::mmdb::{MmdbConfig, MmdbEngine};

#[derive(Debug, Clone)]
pub struct UpdateFeed {
    pub name: &'static str,
    pub url: String,
    pub dest: PathBuf,
    pub min_bytes: u64,
    pub gzip: bool,
}

#[derive(Debug, Clone)]
pub struct UpdaterConfig {
    pub enabled: bool,
    pub hour: u8,
    pub minute: u8,
    pub tz_offset_hours: i32,
    pub run_on_boot: bool,
    pub meta_path: PathBuf,
    pub feeds: Vec<UpdateFeed>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdaterStatus {
    pub enabled: bool,
    pub schedule: String,
    pub running: bool,
    pub next_run_epoch: Option<u64>,
    pub last_run_epoch: Option<u64>,
    pub last_updated: usize,
    pub last_skipped_304: usize,
    pub last_failed: usize,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpdateSummary {
    pub updated: usize,
    pub skipped_304: usize,
    pub failed: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct FeedMeta {
    etag: Option<String>,
    last_modified: Option<String>,
}

enum FeedSink {
    Plain(BufWriter<File>),
    Gzip(Box<GzDecoder<BufWriter<File>>>),
}

impl FeedSink {
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Plain(w) => w.write_all(buf),
            Self::Gzip(w) => w.write_all(buf),
        }
    }

    fn finish(self) -> std::io::Result<()> {
        match self {
            Self::Plain(mut w) => w.flush(),
            Self::Gzip(w) => {
                let mut inner = w.finish()?;
                inner.flush()
            }
        }
    }
}

pub struct Updater {
    config: UpdaterConfig,
    http: reqwest::Client,
    mmdb: Arc<MmdbEngine>,
    enrich: Arc<EnrichEngine>,
    cache: Option<Arc<SqliteCache>>,
    cache_ttl_secs: u64,
    running: AtomicBool,
    status: Mutex<UpdaterStatus>,
}

impl Updater {
    pub fn new(
        config: UpdaterConfig,
        mmdb: Arc<MmdbEngine>,
        enrich: Arc<EnrichEngine>,
        cache: Option<Arc<SqliteCache>>,
        cache_ttl_secs: u64,
    ) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(300))
            .user_agent(concat!("veyra-updater/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("build updater http client: {e}"))?;

        let sign = if config.tz_offset_hours >= 0 { "+" } else { "" };
        let schedule = format!(
            "{:02}:{:02} UTC{}{}",
            config.hour, config.minute, sign, config.tz_offset_hours
        );
        let status = UpdaterStatus {
            enabled: config.enabled,
            schedule,
            running: false,
            next_run_epoch: None,
            last_run_epoch: None,
            last_updated: 0,
            last_skipped_304: 0,
            last_failed: 0,
            last_error: None,
        };

        Ok(Self {
            config,
            http,
            mmdb,
            enrich,
            cache,
            cache_ttl_secs,
            running: AtomicBool::new(false),
            status: Mutex::new(status),
        })
    }

    pub fn status(&self) -> UpdaterStatus {
        self.status
            .lock()
            .expect("updater status lock poisoned")
            .clone()
    }

    pub fn spawn_scheduler(self: Arc<Self>) {
        if !self.config.enabled {
            return;
        }
        let tz_secs = i64::from(self.config.tz_offset_hours) * 3600;
        let hour = self.config.hour;
        let minute = self.config.minute;
        let run_on_boot = self.config.run_on_boot;

        tokio::spawn(async move {
            if run_on_boot {
                let _ = self.run_once().await;
            }
            loop {
                let now = unix_now();
                let delay = secs_until_daily(now, hour, minute, tz_secs);
                {
                    let mut st = self.status.lock().expect("updater status lock poisoned");
                    st.next_run_epoch = Some(now + delay);
                }
                info!(delay_secs = delay, schedule = %self.status().schedule, "scheduled next daily dataset check");

                wait_sleep_or_sigusr1(Duration::from_secs(delay)).await;
                let summary = self.run_once().await;
                info!(?summary, "finished scheduled dataset update");
            }
        });
    }

    pub async fn run_once(&self) -> UpdateSummary {
        if self
            .running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return UpdateSummary {
                updated: 0,
                skipped_304: 0,
                failed: 0,
            };
        }
        {
            let mut st = self.status.lock().expect("updater status lock poisoned");
            st.running = true;
        }

        let mut meta_map = load_feed_meta(&self.config.meta_path);
        let mut updated = 0usize;
        let mut skipped_304 = 0usize;
        let mut failed = 0usize;
        let mut last_error: Option<String> = None;

        for feed in &self.config.feeds {
            match self.update_feed(feed, &mut meta_map).await {
                Ok(true) => updated += 1,
                Ok(false) => skipped_304 += 1,
                Err(err) => {
                    failed += 1;
                    warn!(feed = feed.name, error = %err, "feed update failed; keeping existing file");
                    last_error = Some(format!("{}: {err}", feed.name));
                }
            }
        }

        if let Err(err) = save_feed_meta(&self.config.meta_path, &meta_map) {
            warn!(error = %err, "failed to save updater feed metadata");
        }

        if updated > 0 {
            let mmdb = Arc::clone(&self.mmdb);
            let enrich = Arc::clone(&self.enrich);
            match tokio::task::spawn_blocking(move || (mmdb.reload(), enrich.reload())).await {
                Ok((db_st, en_st)) => {
                    info!(
                        updated,
                        skipped_304,
                        failed,
                        ?db_st,
                        ?en_st,
                        "hot-reloaded updated datasets"
                    );
                }
                Err(err) => {
                    error!(error = %err, "blocking dataset reload task failed");
                }
            }
        } else {
            info!(updated, skipped_304, failed, "no feed changes detected");
        }

        if let Some(cache) = self.cache.as_ref().map(Arc::clone)
            && self.cache_ttl_secs > 0
        {
            let ttl = self.cache_ttl_secs;
            match tokio::task::spawn_blocking(move || cache.prune_expired(ttl)).await {
                Ok((pruned_ip, pruned_rdap)) if pruned_ip > 0 || pruned_rdap > 0 => {
                    info!(
                        pruned_ip,
                        pruned_rdap, "pruned expired SQLite cache entries"
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    warn!(error = %err, "blocking cache prune task failed");
                }
            }
        }

        let summary = UpdateSummary {
            updated,
            skipped_304,
            failed,
        };
        {
            let mut st = self.status.lock().expect("updater status lock poisoned");
            st.running = false;
            st.last_run_epoch = Some(unix_now());
            st.last_updated = updated;
            st.last_skipped_304 = skipped_304;
            st.last_failed = failed;
            st.last_error = last_error;
        }
        self.running.store(false, Ordering::SeqCst);
        summary
    }

    async fn update_feed(
        &self,
        feed: &UpdateFeed,
        meta_map: &mut BTreeMap<String, FeedMeta>,
    ) -> Result<bool, String> {
        let mut req = self.http.get(&feed.url);
        if feed.dest.exists()
            && let Some(meta) = meta_map.get(feed.name)
        {
            if let Some(etag) = meta.etag.as_deref() {
                req = req.header(IF_NONE_MATCH, etag);
            }
            if let Some(lm) = meta.last_modified.as_deref() {
                req = req.header(IF_MODIFIED_SINCE, lm);
            }
        }

        let resp = req
            .send()
            .await
            .map_err(|e| format!("request failed: {e}"))?;
        let status = resp.status();

        if status == StatusCode::NOT_MODIFIED {
            return Ok(false);
        }
        if !status.is_success() {
            return Err(format!("HTTP {status}"));
        }

        let new_etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let new_last_modified = resp
            .headers()
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);

        if let Some(parent) = feed.dest.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create dir {}: {e}", parent.display()))?;
        }

        let tmp = tmp_path_for(&feed.dest);
        let file = File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
        let buf = BufWriter::with_capacity(64 * 1024, file);
        let mut sink = if feed.gzip {
            FeedSink::Gzip(Box::new(GzDecoder::new(buf)))
        } else {
            FeedSink::Plain(buf)
        };

        let mut stream = resp.bytes_stream();
        while let Some(chunk_res) = stream.next().await {
            let chunk = match chunk_res {
                Ok(c) => c,
                Err(err) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!("stream read error: {err}"));
                }
            };
            if let Err(err) = sink.write_all(&chunk) {
                let _ = fs::remove_file(&tmp);
                return Err(format!("write temp error: {err}"));
            }
        }

        if let Err(err) = sink.finish() {
            let _ = fs::remove_file(&tmp);
            return Err(format!("finalize temp error: {err}"));
        }

        let size = fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
        if size < feed.min_bytes {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "size {size} below minimum {} bytes",
                feed.min_bytes
            ));
        }

        if let Err(err) = fs::rename(&tmp, &feed.dest) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("atomic rename error: {err}"));
        }

        meta_map.insert(
            feed.name.to_owned(),
            FeedMeta {
                etag: new_etag,
                last_modified: new_last_modified,
            },
        );
        info!(feed = feed.name, bytes = size, "updated feed file");
        Ok(true)
    }
}

#[cfg(unix)]
async fn wait_sleep_or_sigusr1(delay: Duration) {
    use tokio::signal::unix::{SignalKind, signal};
    let sleep = tokio::time::sleep(delay);
    match signal(SignalKind::user_defined1()) {
        Ok(mut usr1) => {
            tokio::select! {
                _ = sleep => {},
                _ = usr1.recv() => {
                    info!("received SIGUSR1; running dataset update immediately");
                }
            }
        }
        Err(_) => {
            sleep.await;
        }
    }
}

#[cfg(not(unix))]
async fn wait_sleep_or_sigusr1(delay: Duration) {
    tokio::time::sleep(delay).await;
}

pub fn parse_hhmm(raw: &str) -> (u8, u8) {
    let Some((h_str, m_str)) = raw.trim().split_once(':') else {
        error!(
            raw,
            "invalid AUTO_UPDATE_AT format; expected HH:MM, using 00:01"
        );
        return (0, 1);
    };
    match (h_str.trim().parse::<u8>(), m_str.trim().parse::<u8>()) {
        (Ok(h), Ok(m)) if h < 24 && m < 60 => (h, m),
        _ => {
            error!(raw, "out-of-range AUTO_UPDATE_AT; using 00:01");
            (0, 1)
        }
    }
}

/// Exact seconds remaining until the next `hour:minute:00` in the configured fixed UTC offset.
/// When `now_unix` matches the exact target second, returns 86,400 so it never double-fires.
pub fn secs_until_daily(now_unix: u64, hour: u8, minute: u8, tz_offset_secs: i64) -> u64 {
    let day = 86_400i64;
    let local_now = now_unix as i64 + tz_offset_secs;
    let sec_in_day = local_now.rem_euclid(day);
    let target_sec = i64::from(hour) * 3600 + i64::from(minute) * 60;
    let mut delta = target_sec - sec_in_day;
    if delta <= 0 {
        delta += day;
    }
    delta as u64
}

pub fn default_feeds(
    mmdb_cfg: &MmdbConfig,
    enrich_cfg: &EnrichConfig,
    ip2loc_ipv6: bool,
) -> Vec<UpdateFeed> {
    let mut feeds = Vec::new();
    let mut push =
        |name: &'static str, path: &Option<PathBuf>, url: String, min_bytes: u64, gzip: bool| {
            if let Some(dest) = path.clone() {
                feeds.push(UpdateFeed {
                    name,
                    url,
                    dest,
                    min_bytes,
                    gzip,
                });
            }
        };

    push(
        "merged-ip",
        &mmdb_cfg.city_path,
        "https://github.com/NetworkCats/Merged-IP-Data/releases/latest/download/Merged-IP.mmdb"
            .to_owned(),
        50_000_000,
        false,
    );
    let ip2loc_asset = if ip2loc_ipv6 {
        "IP2LOCATION-LITE-DB11.IPV6.BIN"
    } else {
        "IP2LOCATION-LITE-DB11.BIN"
    };
    push(
        "ip2location-bin",
        &mmdb_cfg.ip2loc_bin_path,
        format!("https://github.com/renfei/ip2location/releases/latest/download/{ip2loc_asset}"),
        50_000_000,
        false,
    );
    push(
        "dbip-city-lite",
        &mmdb_cfg.fallback_city_path,
        "https://raw.githubusercontent.com/wp-statistics/DbIP-City-lite/master/dbip-city-lite.mmdb.gz".to_owned(),
        80_000_000,
        true,
    );
    push(
        "ip-to-country",
        &mmdb_cfg.country_path,
        "https://github.com/iplocate/ip-address-databases/raw/main/ip-to-country/ip-to-country.mmdb?download=true".to_owned(),
        10_000_000,
        false,
    );
    push(
        "ip-to-asn",
        &mmdb_cfg.asn_path,
        "https://github.com/iplocate/ip-address-databases/raw/main/ip-to-asn/ip-to-asn.mmdb?download=true".to_owned(),
        40_000_000,
        false,
    );
    push(
        "openasn",
        &mmdb_cfg.openasn_path,
        "https://github.com/openasn/openasn/releases/download/latest/openasn.mmdb".to_owned(),
        8_000_000,
        false,
    );
    push(
        "icloud-relay",
        &enrich_cfg.icloud_relay_path,
        "https://mask-api.icloud.com/egress-ip-ranges.csv".to_owned(),
        1_000_000,
        false,
    );
    push(
        "ipsum-l2",
        &enrich_cfg.ipsum_path,
        "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/2.txt".to_owned(),
        100_000,
        false,
    );
    push(
        "open-proxies",
        &enrich_cfg.open_proxies_path,
        "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt".to_owned(),
        5_000,
        false,
    );
    push(
        "firehol-l2",
        &enrich_cfg.firehol_l2_path,
        "https://iplists.firehol.org/files/firehol_level2.netset".to_owned(),
        20_000,
        false,
    );
    push(
        "blocklist-de",
        &enrich_cfg.blocklist_de_path,
        "https://lists.blocklist.de/lists/all.txt".to_owned(),
        20_000,
        false,
    );
    push(
        "iana-asn-1",
        &enrich_cfg.iana_asn1_path,
        "https://www.iana.org/assignments/as-numbers/as-numbers-1.csv".to_owned(),
        5_000,
        false,
    );
    push(
        "iana-asn-2",
        &enrich_cfg.iana_asn2_path,
        "https://www.iana.org/assignments/as-numbers/as-numbers-2.csv".to_owned(),
        5_000,
        false,
    );
    push(
        "geofeeds",
        &enrich_cfg.geofeed_path,
        "https://geolocatemuch.com/geofeeds/validated-all.csv".to_owned(),
        5_000_000,
        false,
    );
    push(
        "starlink-geofeed",
        &enrich_cfg.starlink_path,
        "https://geoip.starlinkisp.net/feed.csv".to_owned(),
        50_000,
        false,
    );
    push(
        "tor-exits",
        &enrich_cfg.tor_exits_path,
        "https://check.torproject.org/torbulkexitlist".to_owned(),
        5_000,
        false,
    );
    push(
        "spamhaus-drop-v4",
        &enrich_cfg.spamhaus_v4_path,
        "https://www.spamhaus.org/drop/drop.txt".to_owned(),
        5_000,
        false,
    );
    push(
        "spamhaus-drop-v6",
        &enrich_cfg.spamhaus_v6_path,
        "https://www.spamhaus.org/drop/dropv6.txt".to_owned(),
        500,
        false,
    );
    push(
        "iso-states",
        &enrich_cfg.states_csv_path,
        "https://raw.githubusercontent.com/dr5hn/countries-states-cities-database/master/csv/states.csv".to_owned(),
        200_000,
        false,
    );
    push(
        "aws-ip-ranges",
        &enrich_cfg.aws_ip_ranges_path,
        "https://ip-ranges.amazonaws.com/ip-ranges.json".to_owned(),
        500_000,
        false,
    );
    push(
        "gcp-cloud-ranges",
        &enrich_cfg.gcp_ip_ranges_path,
        "https://www.gstatic.com/ipranges/cloud.json".to_owned(),
        20_000,
        false,
    );
    push(
        "gcp-goog-ranges",
        &enrich_cfg.gcp_goog_ranges_path,
        "https://www.gstatic.com/ipranges/goog.json".to_owned(),
        1_000,
        false,
    );
    push(
        "azure-servicetags",
        &enrich_cfg.azure_v4_path,
        "https://raw.githubusercontent.com/jensihnow/AzurePublicIPAddressRanges/main/ServiceTags_Public.json".to_owned(),
        500_000,
        false,
    );
    push(
        "azure-v6",
        &enrich_cfg.azure_v6_path,
        "https://raw.githubusercontent.com/rezmoss/cloud-provider-ip-addresses/main/azure/azure_ips_v6.txt".to_owned(),
        100_000,
        false,
    );
    push(
        "cloudflare-v4",
        &enrich_cfg.cloudflare_v4_path,
        "https://www.cloudflare.com/ips-v4".to_owned(),
        100,
        false,
    );
    push(
        "cloudflare-v6",
        &enrich_cfg.cloudflare_v6_path,
        "https://www.cloudflare.com/ips-v6".to_owned(),
        50,
        false,
    );
    push(
        "fastly-ranges",
        &enrich_cfg.fastly_ranges_path,
        "https://api.fastly.com/public-ip-list".to_owned(),
        150,
        false,
    );
    push(
        "github-meta",
        &enrich_cfg.github_meta_path,
        "https://api.github.com/meta".to_owned(),
        20_000,
        false,
    );
    push(
        "oracle-ranges",
        &enrich_cfg.oracle_ranges_path,
        "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json".to_owned(),
        20_000,
        false,
    );
    push(
        "digitalocean-geo",
        &enrich_cfg.digitalocean_csv_path,
        "https://digitalocean.com/geo/google.csv".to_owned(),
        5_000,
        false,
    );
    push(
        "linode-geo",
        &enrich_cfg.linode_csv_path,
        "https://geoip.linode.com/".to_owned(),
        10_000,
        false,
    );
    push(
        "vultr-geo",
        &enrich_cfg.vultr_json_path,
        "https://geofeed.constant.com/".to_owned(),
        2_000,
        false,
    );
    push(
        "hetzner-v4",
        &enrich_cfg.hetzner_v4_path,
        "https://raw.githubusercontent.com/rezmoss/cloud-provider-ip-addresses/main/hetzner/hetzner_ips_v4.txt".to_owned(),
        1_000,
        false,
    );

    feeds
}

fn tmp_path_for(dest: &Path) -> PathBuf {
    let mut os = dest.as_os_str().to_os_string();
    os.push(".new");
    PathBuf::from(os)
}

fn load_feed_meta(path: &Path) -> BTreeMap<String, FeedMeta> {
    let Ok(raw) = fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_feed_meta(path: &Path, map: &BTreeMap<String, FeedMeta>) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| format!("create dir {}: {e}", parent.display()))?;
    }
    let tmp = tmp_path_for(path);
    let body = serde_json::to_string_pretty(map).map_err(|e| format!("serialize meta: {e}"))?;
    fs::write(&tmp, body).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    Ok(())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

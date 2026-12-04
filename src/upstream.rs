use std::net::IpAddr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::StatusCode;
use reqwest::header::HeaderMap;
use tracing::{debug, warn};

use crate::model::IpLocateResponse;

pub struct IpLocateClient {
    http: reqwest::Client,
    base_url: String,
    api_key: String,
    min_remaining: i64,
    ratelimit_remaining: AtomicI64,
    ratelimit_reset: AtomicI64,
}

impl IpLocateClient {
    pub fn new(
        base_url: String,
        api_key: String,
        timeout_ms: u64,
        min_remaining: i64,
    ) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(timeout_ms.max(200)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("veyra/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("build reqwest client: {e}"))?;

        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
            api_key,
            min_remaining,
            ratelimit_remaining: AtomicI64::new(-1),
            ratelimit_reset: AtomicI64::new(0),
        })
    }

    pub fn remaining(&self) -> Option<i64> {
        let val = self.ratelimit_remaining.load(Ordering::Relaxed);
        (val >= 0).then_some(val)
    }

    pub fn reset_at(&self) -> Option<i64> {
        let val = self.ratelimit_reset.load(Ordering::Relaxed);
        (val > 0).then_some(val)
    }

    fn quota_exhausted(&self) -> bool {
        let rem = self.ratelimit_remaining.load(Ordering::Relaxed);
        if rem < 0 || rem > self.min_remaining {
            return false;
        }
        let reset = self.ratelimit_reset.load(Ordering::Relaxed);
        let now = unix_now();
        if reset > 0 && now >= reset {
            // Reset window passed; allow probing upstream again.
            self.ratelimit_remaining.store(-1, Ordering::Relaxed);
            return false;
        }
        true
    }

    fn record_headers(&self, headers: &HeaderMap) {
        if let Some(rem) = headers
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i64>().ok())
        {
            self.ratelimit_remaining.store(rem, Ordering::Relaxed);
        }
        if let Some(reset) = headers
            .get("x-ratelimit-reset")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i64>().ok())
        {
            self.ratelimit_reset.store(reset, Ordering::Relaxed);
        }
    }

    pub async fn lookup(&self, ip: IpAddr) -> Option<IpLocateResponse> {
        if self.quota_exhausted() {
            debug!(%ip, "skipping upstream iplocate: daily quota guard reached");
            return None;
        }

        let url = format!("{}/api/lookup/{}", self.base_url, ip);
        let resp = match self
            .http
            .get(&url)
            .header("X-API-Key", &self.api_key)
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                warn!(%ip, error = %err, "upstream iplocate request failed");
                return None;
            }
        };

        self.record_headers(resp.headers());

        let status = resp.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            self.ratelimit_remaining.store(0, Ordering::Relaxed);
            warn!(%ip, "upstream iplocate returned 429; falling back to local MMDB");
            return None;
        }
        if !status.is_success() {
            warn!(%ip, %status, "upstream iplocate non-200 response; falling back to local MMDB");
            return None;
        }

        match resp.json::<IpLocateResponse>().await {
            Ok(parsed) => Some(parsed),
            Err(err) => {
                warn!(%ip, error = %err, "upstream iplocate JSON decode error");
                None
            }
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

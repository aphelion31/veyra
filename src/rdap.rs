use std::net::IpAddr;
use std::time::Duration;

use reqwest::Url;
use reqwest::redirect::Policy;
use serde_json::Value;
use tracing::{debug, warn};

use crate::enrich::Rir;
use crate::model::AbuseInfo;

pub struct RdapClient {
    http: reqwest::Client,
}

impl RdapClient {
    pub fn new(timeout_ms: u64) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(timeout_ms.max(300)))
            .redirect(Policy::none())
            .user_agent(concat!("veyra/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("build rdap client: {e}"))?;
        Ok(Self { http })
    }

    pub async fn lookup_abuse(&self, ip: IpAddr, rir: Option<Rir>) -> Option<AbuseInfo> {
        let initial_url = match rir {
            Some(r) => r.rdap_ip_url(ip),
            None => format!("https://rdap.org/ip/{ip}"),
        };
        self.lookup_abuse_url(&initial_url).await
    }

    pub async fn lookup_abuse_url(&self, initial_url: &str) -> Option<AbuseInfo> {
        let mut current = initial_url.to_owned();
        let mut fallback: Option<AbuseInfo> = None;

        for _ in 0..4 {
            let resp = match self
                .http
                .get(&current)
                .header("Accept", "application/rdap+json, application/json")
                .send()
                .await
            {
                Ok(r) => r,
                Err(err) => {
                    debug!(url = %current, error = %err, "RDAP request failed");
                    break;
                }
            };

            let status = resp.status();
            let location = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);

            if status.is_success() || status.is_redirection() {
                if let Ok(bytes) = resp.bytes().await
                    && !bytes.is_empty()
                {
                    match serde_json::from_slice::<Value>(&bytes) {
                        Ok(json) => {
                            if let Some(strict) = parse_rdap_abuse_with_mode(&json, true) {
                                return Some(strict);
                            }
                            if fallback.is_none() {
                                fallback = parse_rdap_abuse_with_mode(&json, false);
                            }
                        }
                        Err(err) if status.is_success() => {
                            warn!(url = %current, error = %err, "RDAP JSON decode error");
                        }
                        Err(_) => {}
                    }
                }
            } else {
                debug!(url = %current, %status, "RDAP non-200");
                break;
            }

            if status.is_redirection()
                && let Some(loc) = location
                && let Ok(base) = Url::parse(&current)
                && let Ok(next) = base.join(&loc)
            {
                current = next.into();
                continue;
            }
            break;
        }

        fallback
    }
}

#[cfg(test)]
pub fn parse_rdap_abuse(root: &Value) -> Option<AbuseInfo> {
    parse_rdap_abuse_with_mode(root, true).or_else(|| parse_rdap_abuse_with_mode(root, false))
}

fn parse_rdap_abuse_with_mode(root: &Value, strict_abuse: bool) -> Option<AbuseInfo> {
    let country_code = root["country"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let network = match (root["startAddress"].as_str(), root["endAddress"].as_str()) {
        (Some(s), Some(e)) => Some(format!("{s} - {e}")),
        _ => None,
    };

    let entities = root.get("entities")?;
    let entity = if strict_abuse {
        find_entity_by_roles(entities, &["abuse"], 0)?
    } else {
        find_entity_by_roles(entities, &["administrative", "technical"], 0)?
    };

    let vcard = entity
        .get("vcardArray")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.get(1))
        .and_then(|v| v.as_array());

    let mut name: Option<String> = None;
    let mut email: Option<String> = None;
    let mut email_pref = false;
    let mut address: Option<String> = None;
    let mut phone: Option<String> = None;

    if let Some(props) = vcard {
        for prop in props {
            let Some(arr) = prop.as_array() else {
                continue;
            };
            let key = arr.first().and_then(|v| v.as_str()).unwrap_or("");
            let params = arr.get(1);
            let val = arr.get(3);

            match key {
                "fn" => {
                    if name.is_none() {
                        name = val
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                    }
                }
                "email" => {
                    if let Some(s) = val
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let is_pref = params
                            .and_then(|p| p.get("pref"))
                            .and_then(|v| v.as_str())
                            .is_some();
                        if email.is_none() || (is_pref && !email_pref) {
                            email = Some(s.to_owned());
                            email_pref = is_pref;
                        }
                    }
                }
                "adr" => {
                    if address.is_none() {
                        address = extract_adr(params, val);
                    }
                }
                "tel" if phone.is_none() => {
                    phone = val
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().trim_start_matches("tel:").trim().to_owned())
                        .filter(|s| !s.is_empty());
                }
                _ => {}
            }
        }
    }

    if name.is_none() {
        name = entity["handle"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
    }

    if email.is_none() && address.is_none() && name.is_none() {
        return None;
    }

    Some(AbuseInfo {
        address,
        country_code,
        email,
        name,
        network,
        phone,
    })
}

fn find_entity_by_roles<'a>(
    entities: &'a Value,
    wanted: &[&str],
    depth: usize,
) -> Option<&'a Value> {
    if depth >= 4 {
        return None;
    }
    let list = entities.as_array()?;
    for entity in list {
        if let Some(roles) = entity.get("roles").and_then(|r| r.as_array())
            && roles
                .iter()
                .filter_map(|r| r.as_str())
                .any(|r| wanted.contains(&r))
        {
            return Some(entity);
        }
    }
    for entity in list {
        if let Some(sub) = entity.get("entities")
            && let Some(found) = find_entity_by_roles(sub, wanted, depth + 1)
        {
            return Some(found);
        }
    }
    None
}

fn extract_adr(params: Option<&Value>, val: Option<&Value>) -> Option<String> {
    if let Some(label) = params.and_then(|p| p.get("label")).and_then(|v| v.as_str()) {
        let parts: Vec<&str> = label
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !parts.is_empty() {
            return Some(parts.join(", "));
        }
    }
    if let Some(arr) = val.and_then(|v| v.as_array()) {
        let parts: Vec<&str> = arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if !parts.is_empty() {
            return Some(parts.join(", "));
        }
    }
    None
}

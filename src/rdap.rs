use std::net::IpAddr;
use std::time::Duration;

use reqwest::Url;
use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tracing::{debug, warn};

use crate::enrich::Rir;
use crate::model::AbuseInfo;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdapLookupResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abuse: Option<AbuseInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netname: Option<String>,
}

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

    #[allow(dead_code)]
    pub async fn lookup_abuse(&self, ip: IpAddr, rir: Option<Rir>) -> Option<AbuseInfo> {
        self.lookup_full(ip, rir).await.abuse
    }

    pub async fn lookup_full(&self, ip: IpAddr, rir: Option<Rir>) -> RdapLookupResult {
        let initial_url = match rir {
            Some(r) => r.rdap_ip_url(ip),
            None => format!("https://rdap.org/ip/{ip}"),
        };
        self.lookup_url_full(&initial_url).await
    }

    #[allow(dead_code)]
    pub async fn lookup_abuse_url(&self, initial_url: &str) -> Option<AbuseInfo> {
        self.lookup_url_full(initial_url).await.abuse
    }

    pub async fn lookup_url_full(&self, initial_url: &str) -> RdapLookupResult {
        let mut current = initial_url.to_owned();
        let mut strict_fallback: Option<RdapLookupResult> = None;
        let mut lax_fallback: Option<RdapLookupResult> = None;

        for _ in 0..5 {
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
                            let parsed_strict = parse_rdap_full_with_mode(&json, true);
                            let parsed_lax = if parsed_strict.is_none() {
                                parse_rdap_full_with_mode(&json, false)
                            } else {
                                None
                            };

                            if status.is_success() {
                                if let Some(res) = parsed_strict {
                                    return res;
                                }
                                if lax_fallback.is_none() {
                                    lax_fallback = parsed_lax;
                                }
                            } else {
                                // HTTP 3xx referrals (e.g. ARIN -> APNIC for 1.1.1.1) often include a
                                // placeholder referral stub in the body; follow Location to the target RIR
                                // and keep non-stub body only as fallback if the target fails.
                                if let Some(res) = parsed_strict
                                    && !is_referral_stub(&res)
                                    && strict_fallback.is_none()
                                {
                                    strict_fallback = Some(res);
                                } else if let Some(res) = parsed_lax
                                    && !is_referral_stub(&res)
                                    && lax_fallback.is_none()
                                {
                                    lax_fallback = Some(res);
                                }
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

        strict_fallback.or(lax_fallback).unwrap_or_default()
    }
}

fn is_referral_stub_email(email: &str) -> bool {
    let lower = email.trim().to_ascii_lowercase();
    lower.starts_with("search-apnic-not-")
        || lower.starts_with("search-ripe-not-")
        || lower.starts_with("search-lacnic-not-")
        || lower.starts_with("search-afrinic-not-")
        || lower.contains("-not-arin@")
}

fn is_referral_stub(res: &RdapLookupResult) -> bool {
    res.abuse
        .as_ref()
        .and_then(|a| a.email.as_deref())
        .is_some_and(is_referral_stub_email)
}

#[cfg(test)]
pub fn parse_rdap_abuse(root: &Value) -> Option<AbuseInfo> {
    parse_rdap_full(root).abuse
}

#[cfg(test)]
pub fn parse_rdap_full(root: &Value) -> RdapLookupResult {
    parse_rdap_full_with_mode(root, true)
        .or_else(|| parse_rdap_full_with_mode(root, false))
        .unwrap_or_default()
}

fn parse_rdap_full_with_mode(root: &Value, strict_abuse: bool) -> Option<RdapLookupResult> {
    let country_code = root["country"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let netname = root["name"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let network = match (root["startAddress"].as_str(), root["endAddress"].as_str()) {
        (Some(s), Some(e)) => Some(format!("{s} - {e}")),
        _ => None,
    };

    let entities = root.get("entities")?;

    let (company_name, company_country) = extract_registrant_org(entities, country_code.as_deref());

    let entity = if strict_abuse {
        find_entity_by_roles(entities, &["abuse"], 0)
    } else {
        find_entity_by_roles(entities, &["administrative", "technical"], 0)
    };

    let abuse = entity.and_then(|ent| {
        parse_entity_abuse(
            ent,
            country_code.as_deref(),
            network.as_deref(),
            company_name.as_deref(),
        )
    });

    if abuse.is_none() && company_name.is_none() {
        return None;
    }

    Some(RdapLookupResult {
        abuse,
        company_name,
        company_country,
        netname,
    })
}

fn parse_entity_abuse(
    entity: &Value,
    country_code: Option<&str>,
    network: Option<&str>,
    registrant_org: Option<&str>,
) -> Option<AbuseInfo> {
    let vcard = entity
        .get("vcardArray")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.get(1))
        .and_then(|v| v.as_array());

    let mut name: Option<String> = None;
    let mut email: Option<String> = None;
    let mut email_rank: u8 = 0;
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
                        let rank = email_priority(s, is_pref);
                        if email.is_none() || rank > email_rank {
                            email = Some(s.to_owned());
                            email_rank = rank;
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

    if name.as_deref().is_none_or(is_generic_role_name) {
        if let Some(org) = registrant_org {
            name = Some(org.to_owned());
        } else if name.is_none() {
            name = entity["handle"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
    }

    if email.is_none() && address.is_none() && name.is_none() {
        return None;
    }

    Some(AbuseInfo {
        address,
        country_code: country_code.map(str::to_owned),
        email,
        name,
        network: network.map(str::to_owned),
        phone,
    })
}

fn email_priority(email: &str, is_pref: bool) -> u8 {
    if is_referral_stub_email(email) {
        return 0;
    }
    let lower = email.to_ascii_lowercase();
    let local = lower.split('@').next().unwrap_or("");
    let is_abuse_addr = local == "abuse"
        || local.starts_with("abuse-")
        || local.ends_with("-abuse")
        || local == "trustandsafety"
        || local == "security";
    match (is_abuse_addr, is_pref) {
        (true, true) => 5,
        (true, false) => 4,
        (false, true) => 3,
        (false, false) => 1,
    }
}

fn is_generic_role_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "abuse"
            | "abuse contact"
            | "abuse department"
            | "abuse team"
            | "noc"
            | "admin"
            | "administrative"
            | "technical"
            | "role"
            | "hostmaster"
    )
}

fn extract_registrant_org(
    entities: &Value,
    default_country: Option<&str>,
) -> (Option<String>, Option<String>) {
    let candidate = find_registrant_org_entity(entities, 0)
        .or_else(|| find_org_entity(entities, 0))
        .or_else(|| {
            find_entity_by_roles(entities, &["registrant"], 0).filter(|e| {
                !e["handle"]
                    .as_str()
                    .unwrap_or_default()
                    .trim()
                    .ends_with("-MNT")
            })
        });
    let Some(entity) = candidate else {
        return (None, None);
    };

    let vcard = entity
        .get("vcardArray")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.get(1))
        .and_then(|v| v.as_array());

    let mut fn_name: Option<String> = None;
    let mut org_name: Option<String> = None;
    let mut country = default_country.map(str::to_owned);

    if let Some(props) = vcard {
        for prop in props {
            let Some(arr) = prop.as_array() else {
                continue;
            };
            let key = arr.first().and_then(|v| v.as_str()).unwrap_or("");
            let params = arr.get(1);
            let val = arr.get(3);
            match key {
                "fn" if fn_name.is_none() => {
                    fn_name = val
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !is_generic_role_name(s))
                        .map(str::to_owned);
                }
                "org" if org_name.is_none() => {
                    org_name = val
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !is_generic_role_name(s))
                        .map(str::to_owned);
                }
                "adr" => {
                    if let Some(cc) = params
                        .and_then(|p| p.get("cc"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| s.len() == 2)
                    {
                        country = Some(cc.to_ascii_uppercase());
                    }
                }
                _ => {}
            }
        }
    }

    (org_name.or(fn_name), country)
}

fn is_org_kind(entity: &Value) -> bool {
    entity
        .get("vcardArray")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.get(1))
        .and_then(|v| v.as_array())
        .is_some_and(|vcard| {
            vcard.iter().any(|prop| {
                prop.as_array().is_some_and(|arr| {
                    arr.first().and_then(|v| v.as_str()) == Some("kind")
                        && arr.get(3).and_then(|v| v.as_str()) == Some("org")
                })
            })
        })
}

fn find_registrant_org_entity(entities: &Value, depth: usize) -> Option<&Value> {
    if depth >= 4 {
        return None;
    }
    let list = entities.as_array()?;
    for entity in list {
        let is_registrant = entity
            .get("roles")
            .and_then(|r| r.as_array())
            .is_some_and(|roles| {
                roles
                    .iter()
                    .filter_map(|r| r.as_str())
                    .any(|r| r == "registrant")
            });
        if is_registrant && is_org_kind(entity) {
            return Some(entity);
        }
    }
    for entity in list {
        if let Some(sub) = entity.get("entities")
            && let Some(found) = find_registrant_org_entity(sub, depth + 1)
        {
            return Some(found);
        }
    }
    None
}

fn find_org_entity(entities: &Value, depth: usize) -> Option<&Value> {
    if depth >= 4 {
        return None;
    }
    let list = entities.as_array()?;
    for entity in list {
        if is_org_kind(entity) {
            return Some(entity);
        }
    }
    for entity in list {
        if let Some(sub) = entity.get("entities")
            && let Some(found) = find_org_entity(sub, depth + 1)
        {
            return Some(found);
        }
    }
    None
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

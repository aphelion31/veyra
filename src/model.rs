use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupSource {
    Cache,
    IpLocate,
    Mmdb,
    Bogon,
}

impl LookupSource {
    pub fn as_header_value(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::IpLocate => "iplocate",
            Self::Mmdb => "mmdb",
            Self::Bogon => "bogon",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsnInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub netname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub asn_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rir: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyInfo {
    #[serde(default)]
    pub is_abuser: bool,
    #[serde(default)]
    pub is_anonymous: bool,
    #[serde(default)]
    pub is_bogon: bool,
    #[serde(default)]
    pub is_hosting: bool,
    #[serde(default)]
    pub is_icloud_relay: bool,
    #[serde(default)]
    pub is_proxy: bool,
    #[serde(default)]
    pub is_tor: bool,
    #[serde(default)]
    pub is_vpn: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompanyInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub company_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbuseInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostingInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
}

/// Canonical IPLocate-compatible payload used for cache storage and `/api/lookup/{ip}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IpLocateResponse {
    pub ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_version: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decimal: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    #[serde(default)]
    pub is_eu: bool,
    pub city: Option<String>,
    pub continent: Option<String>,
    pub latitude: Option<f64>,
    pub longitude: Option<f64>,
    pub time_zone: Option<String>,
    pub postal_code: Option<String>,
    pub subdivision: Option<String>,
    pub currency_code: Option<String>,
    pub calling_code: Option<String>,
    #[serde(default)]
    pub is_anycast: bool,
    #[serde(default)]
    pub is_satellite: bool,
    #[serde(default)]
    pub is_mobile: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<AsnInfo>,
    #[serde(default)]
    pub privacy: PrivacyInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company: Option<CompanyInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abuse: Option<AbuseInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosting: Option<HostingInfo>,
}

pub fn ip_version_of(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(_) => 4,
        IpAddr::V6(_) => 6,
    }
}

pub fn ip_to_decimal(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => u32::from(v4).to_string(),
        IpAddr::V6(v6) => u128::from(v6).to_string(),
    }
}

impl IpLocateResponse {
    pub fn bogon(ip: IpAddr) -> Self {
        Self {
            ip: ip.to_string(),
            ip_version: Some(ip_version_of(ip)),
            decimal: Some(ip_to_decimal(ip)),
            hostname: None,
            country: None,
            country_code: None,
            is_eu: false,
            city: None,
            continent: None,
            latitude: None,
            longitude: None,
            time_zone: None,
            postal_code: None,
            subdivision: None,
            currency_code: None,
            calling_code: None,
            is_anycast: false,
            is_satellite: false,
            is_mobile: false,
            connection_type: None,
            asn: None,
            privacy: PrivacyInfo {
                is_bogon: true,
                ..PrivacyInfo::default()
            },
            company: None,
            abuse: None,
            hosting: None,
        }
    }
}

/// Internal merged record retaining extra `cit-geoip` fields alongside canonical `IpLocateResponse`.
#[derive(Debug, Clone)]
pub struct IpRecord {
    pub continent_code: Option<String>,
    pub stateprov_code: Option<String>,
    pub asn_number: Option<u32>,
    pub isp: Option<String>,
    pub organization: Option<String>,
    pub rir: Option<crate::enrich::Rir>,
    pub locate: IpLocateResponse,
}

impl IpRecord {
    pub fn from_locate(mut locate: IpLocateResponse, queried_ip: IpAddr) -> Self {
        locate.ip = queried_ip.to_string();
        if locate.ip_version.is_none() {
            locate.ip_version = Some(ip_version_of(queried_ip));
        }
        if locate.decimal.is_none() {
            locate.decimal = Some(ip_to_decimal(queried_ip));
        }
        let meta = locate.country_code.as_deref().and_then(country_meta);
        let continent_code = locate
            .continent
            .as_deref()
            .and_then(continent_name_to_code)
            .map(str::to_owned)
            .or_else(|| meta.map(|m| m.continent_code.to_owned()));
        let asn_number = locate
            .asn
            .as_ref()
            .and_then(|a| a.asn.as_deref())
            .and_then(parse_asn_number);
        let org = locate
            .company
            .as_ref()
            .and_then(|c| c.name.clone())
            .or_else(|| locate.asn.as_ref().and_then(|a| a.name.clone()));

        Self {
            continent_code,
            stateprov_code: None,
            asn_number,
            isp: org.clone(),
            organization: org,
            rir: None,
            locate,
        }
    }

    pub fn to_cit_geoip(&self) -> CitGeoIpResponse {
        let country = self.locate.country_code.clone().or_else(|| {
            self.locate
                .country
                .as_deref()
                .filter(|s| s.len() == 2)
                .map(|s| s.to_ascii_uppercase())
        });
        let asn_org = self
            .locate
            .asn
            .as_ref()
            .and_then(|a| a.name.clone())
            .or_else(|| self.locate.company.as_ref().and_then(|c| c.name.clone()))
            .or_else(|| self.organization.clone());
        let asn_network = self.locate.asn.as_ref().and_then(|a| a.route.clone());

        CitGeoIpResponse {
            country,
            stateprov: self.locate.subdivision.clone(),
            stateprov_code: self.stateprov_code.clone(),
            city: self.locate.city.clone(),
            latitude: self.locate.latitude.map(format_coord),
            longitude: self.locate.longitude.map(format_coord),
            timezone: self.locate.time_zone.clone(),
            continent: self.continent_code.clone().or_else(|| {
                self.locate
                    .continent
                    .as_deref()
                    .and_then(continent_name_to_code)
                    .map(str::to_owned)
            }),
            asn: self.asn_number.or_else(|| {
                self.locate
                    .asn
                    .as_ref()
                    .and_then(|a| a.asn.as_deref())
                    .and_then(parse_asn_number)
            }),
            asn_organization: asn_org,
            asn_network,
            isp: self.isp.clone(),
            organization: self.organization.clone(),
        }
    }
}

/// Exact `observabilitystack/geoip-api` (`cit-geoip`) JSON response contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CitGeoIpResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stateprov: Option<String>,
    #[serde(rename = "stateprovCode", skip_serializing_if = "Option::is_none")]
    pub stateprov_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latitude: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub longitude: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(rename = "asnOrganization", skip_serializing_if = "Option::is_none")]
    pub asn_organization: Option<String>,
    #[serde(rename = "asnNetwork", skip_serializing_if = "Option::is_none")]
    pub asn_network: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
}

fn format_coord(value: f64) -> String {
    format!("{value}")
}

pub fn parse_asn_number(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    let digits = trimmed
        .strip_prefix("AS")
        .or_else(|| trimmed.strip_prefix("as"))
        .unwrap_or(trimmed);
    digits.parse::<u32>().ok()
}

pub fn format_asn_string(num: u32) -> String {
    format!("AS{num}")
}

pub fn parse_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    trimmed.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

#[cfg(test)]
pub fn public_ip(raw: &str) -> Option<IpAddr> {
    let ip = parse_ip(raw)?;
    (!is_bogon(ip)).then_some(ip)
}

pub fn is_bogon(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_documentation()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_multicast()
                || matches!(
                    (a, b, c),
                    (0 | 224..=255, _, _)
                        | (100, 64..=127, _)
                        | (192, 0, 0 | 2)
                        | (192, 88, 99)
                        | (198, 18 | 19, _)
                )
        }
        IpAddr::V6(v6) => {
            let [a, b, _, _, _, _, _, _] = v6.segments();
            // Global unicast is 2000::/3 minus special/documentation/teredo/6to4 ranges.
            let global = (0x2000..=0x3fff).contains(&a)
                && !matches!(
                    (a, b),
                    (0x2001, 0..=0x1ff | 0xdb8) | (0x2002, _) | (0x3fff, 0..=0xfff)
                );
            !global
        }
    }
}

pub fn continent_code_to_name(code: &str) -> Option<&'static str> {
    match code {
        "AF" => Some("Africa"),
        "AN" => Some("Antarctica"),
        "AS" => Some("Asia"),
        "EU" => Some("Europe"),
        "NA" => Some("North America"),
        "OC" => Some("Oceania"),
        "SA" => Some("South America"),
        _ => None,
    }
}

pub fn continent_name_to_code(name: &str) -> Option<&'static str> {
    match name {
        "Africa" | "AF" => Some("AF"),
        "Antarctica" | "AN" => Some("AN"),
        "Asia" | "AS" => Some("AS"),
        "Europe" | "EU" => Some("EU"),
        "North America" | "NA" => Some("NA"),
        "Oceania" | "OC" => Some("OC"),
        "South America" | "SA" => Some("SA"),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CountryMeta {
    pub name: &'static str,
    pub continent_code: &'static str,
    pub continent_name: &'static str,
    pub currency_code: &'static str,
    pub calling_code: &'static str,
    pub is_eu: bool,
}

pub fn country_meta(code: &str) -> Option<CountryMeta> {
    crate::countries::country_meta(code)
}

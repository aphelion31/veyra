use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, RwLock};

use serde::Serialize;
use tracing::{info, warn};
use tzf_rs::EmbeddedFinder;

use crate::model::HostingInfo;

static TZ_FINDER: LazyLock<EmbeddedFinder> = LazyLock::new(EmbeddedFinder::new);

/// Offline `(lat, lon) -> IANA time_zone` via `tzf-rs` (`EmbeddedFinder`).
/// Note: `tzf_rs` expects `(longitude, latitude)`.
pub fn timezone_from_coords(lat: f64, lon: f64) -> Option<String> {
    if !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
        return None;
    }
    let name = TZ_FINDER.get_tz_name(lon, lat);
    (!name.is_empty()).then(|| name.to_owned())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Rir {
    Apnic,
    Arin,
    Ripe,
    Lacnic,
    Afrinic,
}

impl Rir {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apnic => "APNIC",
            Self::Arin => "ARIN",
            Self::Ripe => "RIPE",
            Self::Lacnic => "LACNIC",
            Self::Afrinic => "AFRINIC",
        }
    }

    pub fn rdap_ip_url(self, ip: IpAddr) -> String {
        match self {
            Self::Apnic => format!("https://rdap.apnic.net/ip/{ip}"),
            Self::Arin => format!("https://rdap.arin.net/registry/ip/{ip}"),
            Self::Ripe => format!("https://rdap.db.ripe.net/ip/{ip}"),
            Self::Lacnic => format!("https://rdap.lacnic.net/rdap/ip/{ip}"),
            Self::Afrinic => format!("https://rdap.afrinic.net/rdap/ip/{ip}"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct EnrichConfig {
    pub icloud_relay_path: Option<PathBuf>,
    pub ipsum_path: Option<PathBuf>,
    pub tor_exits_path: Option<PathBuf>,
    pub spamhaus_v4_path: Option<PathBuf>,
    pub spamhaus_v6_path: Option<PathBuf>,
    pub iana_asn1_path: Option<PathBuf>,
    pub iana_asn2_path: Option<PathBuf>,
    pub geofeed_path: Option<PathBuf>,
    pub starlink_path: Option<PathBuf>,
    pub states_csv_path: Option<PathBuf>,
    pub open_proxies_path: Option<PathBuf>,
    pub firehol_l2_path: Option<PathBuf>,
    pub blocklist_de_path: Option<PathBuf>,
    pub aws_ip_ranges_path: Option<PathBuf>,
    pub gcp_ip_ranges_path: Option<PathBuf>,
    pub gcp_goog_ranges_path: Option<PathBuf>,
    pub azure_v4_path: Option<PathBuf>,
    pub azure_v6_path: Option<PathBuf>,
    pub cloudflare_v4_path: Option<PathBuf>,
    pub cloudflare_v6_path: Option<PathBuf>,
    pub fastly_ranges_path: Option<PathBuf>,
    pub github_meta_path: Option<PathBuf>,
    pub oracle_ranges_path: Option<PathBuf>,
    pub digitalocean_csv_path: Option<PathBuf>,
    pub linode_csv_path: Option<PathBuf>,
    pub vultr_json_path: Option<PathBuf>,
    pub hetzner_v4_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnrichStatus {
    pub icloud_relay_v4_ranges: usize,
    pub icloud_relay_v6_ranges: usize,
    pub abuser_ips: usize,
    pub firehol_v4_ranges: usize,
    pub blocklist_de_ips: usize,
    pub open_proxy_ips: usize,
    pub tor_exit_ips: usize,
    pub spamhaus_v4_ranges: usize,
    pub spamhaus_v6_ranges: usize,
    pub iana_asn_ranges: usize,
    pub geofeed_v4_entries: usize,
    pub geofeed_v6_entries: usize,
    pub starlink_entries: usize,
    pub iso_subdivisions: usize,
    pub cloud_hosting_ranges: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoFeedHit {
    pub country_code: Option<String>,
    pub region_code: Option<String>,
    pub subdivision: Option<String>,
    pub city: Option<String>,
    pub postal_code: Option<String>,
}

#[derive(Clone, Copy)]
struct GeoFeedV4Entry {
    net: u32,
    country: u32,
    region: u32,
    city: u32,
    postal: u32,
}

#[derive(Clone, Copy)]
struct GeoFeedV6Entry {
    net: u128,
    country: u32,
    region: u32,
    city: u32,
    postal: u32,
}

pub struct GeoFeedIndex {
    strings: Vec<String>,
    v4_buckets: Vec<Vec<GeoFeedV4Entry>>,
    v6_buckets: BTreeMap<u8, Vec<GeoFeedV6Entry>>,
    v4_count: usize,
    v6_count: usize,
}

impl Default for GeoFeedIndex {
    fn default() -> Self {
        Self {
            strings: vec![String::new()],
            v4_buckets: vec![Vec::new(); 33],
            v6_buckets: BTreeMap::new(),
            v4_count: 0,
            v6_count: 0,
        }
    }
}

impl GeoFeedIndex {
    pub fn load_file(path: &Path) -> Option<Self> {
        if !path.exists() {
            return None;
        }
        let Ok(file) = File::open(path) else {
            warn!(path = %path.display(), "failed to open RFC 8805 geofeed CSV");
            return None;
        };
        Some(Self::from_reader(BufReader::new(file)))
    }

    pub fn from_reader<R: BufRead>(reader: R) -> Self {
        let mut idx = Self::default();
        let mut intern_map: HashMap<String, u32> = HashMap::new();

        for line in reader.lines().map_while(Result::ok) {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut cols = trimmed.splitn(6, ',');
            let prefix_raw = cols.next().unwrap_or("").trim();
            let country_raw = cols.next().unwrap_or("").trim();
            let region_raw = cols.next().unwrap_or("").trim();
            let city_raw = cols.next().unwrap_or("").trim();
            let postal_raw = cols.next().unwrap_or("").trim();

            if city_raw.is_empty() && region_raw.is_empty() {
                continue;
            }
            let Some((ip_str, pfx_str)) = prefix_raw.split_once('/') else {
                continue;
            };
            let Ok(prefix) = pfx_str.trim().parse::<u8>() else {
                continue;
            };

            let country_id = if country_raw.is_empty() {
                0
            } else {
                intern(
                    &mut idx.strings,
                    &mut intern_map,
                    &country_raw.to_ascii_uppercase(),
                )
            };
            let region_id = intern(&mut idx.strings, &mut intern_map, region_raw);
            let city_id = intern(&mut idx.strings, &mut intern_map, city_raw);
            let postal_id = intern(&mut idx.strings, &mut intern_map, postal_raw);

            if let Ok(ip4) = ip_str.trim().parse::<Ipv4Addr>() {
                if prefix <= 32 {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - u32::from(prefix))
                    };
                    let net = u32::from(ip4) & mask;
                    idx.v4_buckets[usize::from(prefix)].push(GeoFeedV4Entry {
                        net,
                        country: country_id,
                        region: region_id,
                        city: city_id,
                        postal: postal_id,
                    });
                }
            } else if let Ok(ip6) = ip_str.trim().parse::<Ipv6Addr>()
                && prefix <= 128
            {
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - u32::from(prefix))
                };
                let net = u128::from(ip6) & mask;
                idx.v6_buckets
                    .entry(prefix)
                    .or_default()
                    .push(GeoFeedV6Entry {
                        net,
                        country: country_id,
                        region: region_id,
                        city: city_id,
                        postal: postal_id,
                    });
            }
        }

        for bucket in &mut idx.v4_buckets {
            bucket.sort_unstable_by_key(|e| e.net);
            bucket.dedup_by_key(|e| e.net);
            idx.v4_count += bucket.len();
        }
        for bucket in idx.v6_buckets.values_mut() {
            bucket.sort_unstable_by_key(|e| e.net);
            bucket.dedup_by_key(|e| e.net);
            idx.v6_count += bucket.len();
        }
        idx.strings.shrink_to_fit();
        idx
    }

    #[cfg(test)]
    pub fn lookup(&self, ip: IpAddr) -> Option<GeoFeedHit> {
        self.lookup_with_states(ip, &HashMap::new())
    }

    pub fn lookup_with_states(
        &self,
        ip: IpAddr,
        states: &HashMap<String, String>,
    ) -> Option<GeoFeedHit> {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let raw = u32::from(v4);
                for pfx in (1u8..=32).rev() {
                    let bucket = &self.v4_buckets[usize::from(pfx)];
                    if bucket.is_empty() {
                        continue;
                    }
                    let mask = !0u32 << (32 - u32::from(pfx));
                    let net = raw & mask;
                    if let Ok(pos) = bucket.binary_search_by_key(&net, |e| e.net) {
                        let e = bucket[pos];
                        return Some(
                            self.materialize(e.country, e.region, e.city, e.postal, states),
                        );
                    }
                }
                None
            }
            IpAddr::V6(v6) => {
                let raw = u128::from(v6);
                for (&pfx, bucket) in self.v6_buckets.iter().rev() {
                    if pfx == 0 || bucket.is_empty() {
                        continue;
                    }
                    let mask = !0u128 << (128 - u32::from(pfx));
                    let net = raw & mask;
                    if let Ok(pos) = bucket.binary_search_by_key(&net, |e| e.net) {
                        let e = bucket[pos];
                        return Some(
                            self.materialize(e.country, e.region, e.city, e.postal, states),
                        );
                    }
                }
                None
            }
        }
    }

    fn materialize(
        &self,
        country: u32,
        region: u32,
        city: u32,
        postal: u32,
        states: &HashMap<String, String>,
    ) -> GeoFeedHit {
        let country_code = get_str(&self.strings, country);
        let region_code = get_str(&self.strings, region);
        let subdivision = region_code
            .as_deref()
            .and_then(|c| {
                iso_region_name(c)
                    .map(str::to_owned)
                    .or_else(|| states.get(c).cloned())
            })
            .or_else(|| region_code.clone());
        let city = get_str(&self.strings, city);
        let postal_code = get_str(&self.strings, postal);

        GeoFeedHit {
            country_code,
            region_code,
            subdivision,
            city,
            postal_code,
        }
    }
}

fn intern(strings: &mut Vec<String>, map: &mut HashMap<String, u32>, s: &str) -> u32 {
    if s.is_empty() {
        return 0;
    }
    if let Some(&id) = map.get(s) {
        return id;
    }
    let id = strings.len() as u32;
    strings.push(s.to_owned());
    map.insert(s.to_owned(), id);
    id
}

fn get_str(strings: &[String], id: u32) -> Option<String> {
    (id > 0)
        .then(|| strings.get(id as usize).cloned())
        .flatten()
}

pub fn iso_region_name(code: &str) -> Option<&'static str> {
    Some(match code {
        "ID-AC" => "Aceh",
        "ID-BA" => "Bali",
        "ID-BB" => "Bangka Belitung",
        "ID-BT" => "Banten",
        "ID-BE" => "Bengkulu",
        "ID-GO" => "Gorontalo",
        "ID-JK" => "Jakarta",
        "ID-JA" => "Jambi",
        "ID-JB" => "West Java",
        "ID-JT" => "Central Java",
        "ID-JI" => "East Java",
        "ID-KB" => "West Kalimantan",
        "ID-KS" => "South Kalimantan",
        "ID-KT" => "Central Kalimantan",
        "ID-KI" => "East Kalimantan",
        "ID-KU" => "North Kalimantan",
        "ID-KR" => "Riau Islands",
        "ID-LA" => "Lampung",
        "ID-MA" => "Maluku",
        "ID-MU" => "North Maluku",
        "ID-NB" => "West Nusa Tenggara",
        "ID-NT" => "East Nusa Tenggara",
        "ID-PA" => "Papua",
        "ID-PB" => "West Papua",
        "ID-RI" => "Riau",
        "ID-SR" => "West Sulawesi",
        "ID-SN" => "South Sulawesi",
        "ID-ST" => "Central Sulawesi",
        "ID-SG" => "Southeast Sulawesi",
        "ID-SA" => "North Sulawesi",
        "ID-SB" => "West Sumatra",
        "ID-SS" => "South Sumatra",
        "ID-SU" => "North Sumatra",
        "ID-YO" => "Yogyakarta",
        "SG-01" => "Central Singapore",
        "US-CA" => "California",
        "US-NY" => "New York",
        "US-TX" => "Texas",
        "US-VA" => "Virginia",
        "US-WA" => "Washington",
        "US-IL" => "Illinois",
        "US-FL" => "Florida",
        "US-GA" => "Georgia",
        "US-OR" => "Oregon",
        "AU-NSW" => "New South Wales",
        "AU-VIC" => "Victoria",
        "AU-QLD" => "Queensland",
        "GB-ENG" => "England",
        "GB-SCT" => "Scotland",
        "GB-MAN" => "Manchester",
        "DE-BE" => "Berlin",
        "DE-BY" => "Bavaria",
        "DE-HE" => "Hesse",
        "DE-HH" => "Hamburg",
        "NL-NH" => "North Holland",
        "JP-13" => "Tokyo",
        _ => return None,
    })
}

pub fn is_satellite_asn(asn: u32) -> bool {
    matches!(asn, 14593 | 800 | 7155 | 6621 | 27357 | 19029)
}

#[derive(Default)]
struct EnrichData {
    relay_v4: Vec<(u32, u32)>,
    relay_v6: Vec<(u128, u128)>,
    abusers: HashSet<IpAddr>,
    firehol_v4: Vec<(u32, u32)>,
    firehol_v6: Vec<(u128, u128)>,
    blocklist_de: HashSet<IpAddr>,
    open_proxies: HashSet<IpAddr>,
    tor_exits: HashSet<IpAddr>,
    spamhaus_v4: Vec<(u32, u32)>,
    spamhaus_v6: Vec<(u128, u128)>,
    iana_rir: Vec<(u32, u32, Rir)>,
    geofeed: GeoFeedIndex,
    starlink: GeoFeedIndex,
    states: HashMap<String, String>,
    cloud_hosting: CloudHostingIndex,
}

pub struct EnrichEngine {
    config: EnrichConfig,
    data: RwLock<EnrichData>,
}

impl EnrichEngine {
    pub fn open(config: EnrichConfig) -> Self {
        let engine = Self {
            config,
            data: RwLock::new(EnrichData::default()),
        };
        engine.reload();
        engine
    }

    pub fn reload(&self) -> EnrichStatus {
        let mut next = EnrichData::default();

        if let Some(path) = self.config.icloud_relay_path.as_deref()
            && let Some((v4, v6)) = load_cidr_ranges(path)
        {
            next.relay_v4 = v4;
            next.relay_v6 = v6;
        }
        if let Some(path) = self.config.ipsum_path.as_deref()
            && let Some(set) = load_ip_set(path)
        {
            next.abusers = set;
        }
        if let Some(path) = self.config.firehol_l2_path.as_deref()
            && let Some((v4, v6)) = load_cidr_ranges(path)
        {
            next.firehol_v4 = v4;
            next.firehol_v6 = v6;
        }
        if let Some(path) = self.config.blocklist_de_path.as_deref()
            && let Some(set) = load_ip_set(path)
        {
            next.blocklist_de = set;
        }
        if let Some(path) = self.config.open_proxies_path.as_deref()
            && let Some(set) = load_proxy_ip_set(path)
        {
            next.open_proxies = set;
        }
        if let Some(path) = self.config.tor_exits_path.as_deref()
            && let Some(set) = load_ip_set(path)
        {
            next.tor_exits = set;
        }

        let mut drop_v4 = Vec::new();
        let mut drop_v6 = Vec::new();
        for path in [
            self.config.spamhaus_v4_path.as_deref(),
            self.config.spamhaus_v6_path.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some((v4, v6)) = load_cidr_ranges(path) {
                drop_v4.extend(v4);
                drop_v6.extend(v6);
            }
        }
        next.spamhaus_v4 = merge_u32(drop_v4);
        next.spamhaus_v6 = merge_u128(drop_v6);

        let mut iana_ranges = Vec::new();
        for path in [
            self.config.iana_asn1_path.as_deref(),
            self.config.iana_asn2_path.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            load_iana_asn_csv(path, &mut iana_ranges);
        }
        iana_ranges.sort_unstable_by_key(|&(s, e, _)| (s, e));
        next.iana_rir = iana_ranges;

        if let Some(path) = self.config.geofeed_path.as_deref()
            && let Some(gf) = GeoFeedIndex::load_file(path)
        {
            next.geofeed = gf;
        }
        if let Some(path) = self.config.starlink_path.as_deref()
            && let Some(sf) = GeoFeedIndex::load_file(path)
        {
            next.starlink = sf;
        }
        if let Some(path) = self.config.states_csv_path.as_deref()
            && let Some(st) = load_states_csv(path)
        {
            next.states = st;
        }
        next.cloud_hosting = CloudHostingIndex::load_from_config(&self.config);

        let status = EnrichStatus {
            icloud_relay_v4_ranges: next.relay_v4.len(),
            icloud_relay_v6_ranges: next.relay_v6.len(),
            abuser_ips: next.abusers.len(),
            firehol_v4_ranges: next.firehol_v4.len(),
            blocklist_de_ips: next.blocklist_de.len(),
            open_proxy_ips: next.open_proxies.len(),
            tor_exit_ips: next.tor_exits.len(),
            spamhaus_v4_ranges: next.spamhaus_v4.len(),
            spamhaus_v6_ranges: next.spamhaus_v6.len(),
            iana_asn_ranges: next.iana_rir.len(),
            geofeed_v4_entries: next.geofeed.v4_count,
            geofeed_v6_entries: next.geofeed.v6_count,
            starlink_entries: next.starlink.v4_count + next.starlink.v6_count,
            iso_subdivisions: next.states.len(),
            cloud_hosting_ranges: next.cloud_hosting.total_count(),
        };

        let mut guard = self.data.write().expect("enrich rwlock poisoned");
        *guard = next;
        info!(?status, "loaded enrichment datasets");
        status
    }

    pub fn status(&self) -> EnrichStatus {
        let guard = self.data.read().expect("enrich rwlock poisoned");
        EnrichStatus {
            icloud_relay_v4_ranges: guard.relay_v4.len(),
            icloud_relay_v6_ranges: guard.relay_v6.len(),
            abuser_ips: guard.abusers.len(),
            firehol_v4_ranges: guard.firehol_v4.len(),
            blocklist_de_ips: guard.blocklist_de.len(),
            open_proxy_ips: guard.open_proxies.len(),
            tor_exit_ips: guard.tor_exits.len(),
            spamhaus_v4_ranges: guard.spamhaus_v4.len(),
            spamhaus_v6_ranges: guard.spamhaus_v6.len(),
            iana_asn_ranges: guard.iana_rir.len(),
            geofeed_v4_entries: guard.geofeed.v4_count,
            geofeed_v6_entries: guard.geofeed.v6_count,
            starlink_entries: guard.starlink.v4_count + guard.starlink.v6_count,
            iso_subdivisions: guard.states.len(),
            cloud_hosting_ranges: guard.cloud_hosting.total_count(),
        }
    }

    pub fn is_icloud_relay(&self, ip: IpAddr) -> bool {
        let guard = self.data.read().expect("enrich rwlock poisoned");
        in_ranges(ip, &guard.relay_v4, &guard.relay_v6)
    }

    pub fn is_tor_exit(&self, ip: IpAddr) -> bool {
        let guard = self.data.read().expect("enrich rwlock poisoned");
        guard.tor_exits.contains(&ip.to_canonical())
    }

    pub fn is_open_proxy(&self, ip: IpAddr) -> bool {
        let guard = self.data.read().expect("enrich rwlock poisoned");
        guard.open_proxies.contains(&ip.to_canonical())
    }

    pub fn is_abuser(&self, ip: IpAddr) -> bool {
        let guard = self.data.read().expect("enrich rwlock poisoned");
        let canon = ip.to_canonical();
        guard.abusers.contains(&canon)
            || guard.blocklist_de.contains(&canon)
            || in_ranges(canon, &guard.spamhaus_v4, &guard.spamhaus_v6)
            || in_ranges(canon, &guard.firehol_v4, &guard.firehol_v6)
    }

    pub fn lookup_cloud_hosting(&self, ip: IpAddr) -> Option<HostingInfo> {
        let guard = self.data.read().expect("enrich rwlock poisoned");
        guard.cloud_hosting.lookup(ip)
    }

    pub fn lookup_rir(&self, asn: Option<u32>, country_code: Option<&str>) -> Option<Rir> {
        let guard = self.data.read().expect("enrich rwlock poisoned");
        if let Some(num) = asn
            && let Some(rir) = lookup_iana_rir(&guard.iana_rir, num)
        {
            return Some(rir);
        }
        drop(guard);
        country_code.and_then(rir_from_country)
    }

    pub fn lookup_starlink(&self, ip: IpAddr) -> Option<GeoFeedHit> {
        let guard = self.data.read().expect("enrich rwlock poisoned");
        guard.starlink.lookup_with_states(ip, &guard.states)
    }

    pub fn lookup_geofeed(&self, ip: IpAddr) -> Option<GeoFeedHit> {
        let guard = self.data.read().expect("enrich rwlock poisoned");
        guard.geofeed.lookup_with_states(ip, &guard.states)
    }
}

fn in_ranges(ip: IpAddr, v4: &[(u32, u32)], v6: &[(u128, u128)]) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip4) => contains_u32(v4, u32::from(ip4)),
        IpAddr::V6(ip6) => contains_u128(v6, u128::from(ip6)),
    }
}

/// Classify `asn.type` (`"hosting"`, `"isp"`, `"business"`, `"education"`, `"government"`)
/// and whether the network is a hosting/datacenter provider.
/// ponytail: OpenASN overrides miss some regional Indonesian/APAC VPS/cloud ASNs (e.g. AS133800
/// Biznet Gio); supplement OpenASN categories with bounded lowercased org/domain keyword checks
/// while excluding pure residential/mobile ISPs (`telekomunikasi`, `biznet networks`, `xl axiata`).
pub fn classify_hosting_and_type(
    org: Option<&str>,
    domain: Option<&str>,
    openasn_category: Option<&str>,
    openasn_hosting: bool,
) -> (bool, Option<&'static str>) {
    let org_lc = org.unwrap_or_default().to_ascii_lowercase();
    let dom_lc = domain.unwrap_or_default().to_ascii_lowercase();

    let is_pure_isp = org_lc.contains("telekomunikasi")
        || org_lc.contains("telkomsel")
        || org_lc.contains("xl axiata")
        || org_lc.contains("indosat")
        || org_lc.contains("biznet networks")
        || org_lc.contains("myrepublic")
        || org_lc.contains("first media")
        || org_lc.contains("link net")
        || org_lc.contains("starlink")
        || dom_lc == "telkomsel.co.id"
        || dom_lc == "biz.net.id"
        || dom_lc == "xl.co.id"
        || dom_lc == "starlink.com";

    let hosting_keyword = !is_pure_isp
        && ([
            "biznetgio",
            "biznet gio",
            "idcloudhost",
            "niagahoster",
            "dewaweb",
            "rumahweb",
            "qwords",
            "cloudkilat",
            "nevacloud",
            "eranyacloud",
            "datacenter",
            "data center",
            "hosting",
            "vps",
            "digitalocean",
            "hetzner",
            "ovh",
            "linode",
            "vultr",
            "amazonaws",
            "google cloud",
            "microsoft azure",
            "alibaba cloud",
            "tencent cloud",
            "oracle cloud",
            "cloudflare",
        ]
        .iter()
        .any(|kw| org_lc.contains(kw) || dom_lc.contains(kw)));

    if openasn_hosting || openasn_category == Some("hosting") || hosting_keyword {
        return (true, Some("hosting"));
    }

    let mapped = match openasn_category {
        Some("isp") => Some("isp"),
        Some("business") => Some("business"),
        Some("education_research") => Some("education"),
        Some("government_admin") => Some("government"),
        _ if is_pure_isp => Some("isp"),
        _ => None,
    };

    (false, mapped)
}

fn rir_from_country(cc: &str) -> Option<Rir> {
    match cc {
        "ID" | "SG" | "AU" | "JP" | "IN" | "CN" | "MY" | "TH" | "VN" | "PH" | "KR" | "TW"
        | "HK" | "NZ" | "BN" | "KH" | "LA" | "MM" | "TL" => Some(Rir::Apnic),
        "US" | "CA" => Some(Rir::Arin),
        "DE" | "FR" | "NL" | "GB" | "CH" | "SE" | "NO" | "FI" | "DK" | "PL" | "ES" | "IT"
        | "AT" | "BE" | "IE" | "PT" | "CZ" | "RO" | "HU" | "GR" | "RU" | "UA" | "TR" => {
            Some(Rir::Ripe)
        }
        "BR" | "AR" | "MX" => Some(Rir::Lacnic),
        "ZA" => Some(Rir::Afrinic),
        _ => None,
    }
}

fn lookup_iana_rir(ranges: &[(u32, u32, Rir)], asn: u32) -> Option<Rir> {
    let idx = ranges.partition_point(|&(start, _, _)| start <= asn);
    if idx == 0 {
        return None;
    }
    let (start, end, rir) = ranges[idx - 1];
    (asn >= start && asn <= end).then_some(rir)
}

fn contains_u32(ranges: &[(u32, u32)], val: u32) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= val);
    idx > 0 && val <= ranges[idx - 1].1
}

fn contains_u128(ranges: &[(u128, u128)], val: u128) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= val);
    idx > 0 && val <= ranges[idx - 1].1
}

type CidrRanges = (Vec<(u32, u32)>, Vec<(u128, u128)>);

/// Parses CIDR lines or bare single IPs (used for iCloud Relay, Spamhaus DROP, FireHOL netsets).
fn load_cidr_ranges(path: &Path) -> Option<CidrRanges> {
    if !path.exists() {
        return None;
    }
    let Ok(file) = File::open(path) else {
        warn!(path = %path.display(), "failed to open CIDR feed");
        return None;
    };

    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        let stripped = line.split(['#', ';']).next().unwrap_or("");
        let cidr = stripped.split(',').next().unwrap_or("").trim();
        if cidr.is_empty() {
            continue;
        }
        if let Some((ip_str, prefix_str)) = cidr.split_once('/') {
            let Ok(prefix) = prefix_str.trim().parse::<u32>() else {
                continue;
            };
            if let Ok(ip4) = ip_str.trim().parse::<Ipv4Addr>() {
                if prefix <= 32 {
                    let raw = u32::from(ip4);
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    let start = raw & mask;
                    let end = start | !mask;
                    v4.push((start, end));
                }
            } else if let Ok(ip6) = ip_str.trim().parse::<Ipv6Addr>()
                && prefix <= 128
            {
                let raw = u128::from(ip6);
                let mask = if prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                let start = raw & mask;
                let end = start | !mask;
                v6.push((start, end));
            }
        } else if let Ok(ip4) = cidr.parse::<Ipv4Addr>() {
            let raw = u32::from(ip4);
            v4.push((raw, raw));
        } else if let Ok(ip6) = cidr.parse::<Ipv6Addr>() {
            let raw = u128::from(ip6);
            v6.push((raw, raw));
        }
    }

    Some((merge_u32(v4), merge_u128(v6)))
}

pub fn merge_u32(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut out = Vec::with_capacity(ranges.len().min(4096));
    let (mut cur_s, mut cur_e) = ranges[0];
    for (s, e) in ranges.into_iter().skip(1) {
        if s <= cur_e.saturating_add(1) {
            cur_e = cur_e.max(e);
        } else {
            out.push((cur_s, cur_e));
            cur_s = s;
            cur_e = e;
        }
    }
    out.push((cur_s, cur_e));
    out
}

pub fn merge_u128(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable();
    let mut out = Vec::with_capacity(ranges.len().min(4096));
    let (mut cur_s, mut cur_e) = ranges[0];
    for (s, e) in ranges.into_iter().skip(1) {
        if s <= cur_e.saturating_add(1) {
            cur_e = cur_e.max(e);
        } else {
            out.push((cur_s, cur_e));
            cur_s = s;
            cur_e = e;
        }
    }
    out.push((cur_s, cur_e));
    out
}

fn load_ip_set(path: &Path) -> Option<HashSet<IpAddr>> {
    if !path.exists() {
        return None;
    }
    let Ok(file) = File::open(path) else {
        warn!(path = %path.display(), "failed to open IP list");
        return None;
    };
    let mut set = HashSet::new();
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        let trimmed = line.split(['#', ';']).next().unwrap_or("").trim();
        let token = trimmed.split_whitespace().next().unwrap_or("");
        if let Ok(ip) = token.parse::<IpAddr>() {
            set.insert(ip.to_canonical());
        }
    }
    Some(set)
}

fn load_iana_asn_csv(path: &Path, out: &mut Vec<(u32, u32, Rir)>) {
    if !path.exists() {
        return;
    }
    let Ok(file) = File::open(path) else {
        warn!(path = %path.display(), "failed to open IANA ASN CSV");
        return;
    };
    for line in BufReader::new(file).lines().map_while(Result::ok).skip(1) {
        let mut cols = line.split(',');
        let num_col = cols.next().unwrap_or("").trim();
        let desc_col = cols.next().unwrap_or("");

        let rir = if desc_col.contains("APNIC") {
            Rir::Apnic
        } else if desc_col.contains("ARIN") {
            Rir::Arin
        } else if desc_col.contains("RIPE") {
            Rir::Ripe
        } else if desc_col.contains("LACNIC") {
            Rir::Lacnic
        } else if desc_col.contains("AFRINIC") {
            Rir::Afrinic
        } else {
            continue;
        };

        if let Some((a, b)) = num_col.split_once('-') {
            if let (Ok(s), Ok(e)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                out.push((s, e, rir));
            }
        } else if let Ok(single) = num_col.parse::<u32>() {
            out.push((single, single, rir));
        }
    }
}

/// Parses `dr5hn/countries-states-cities-database` `states.csv` (`name` col 1, `iso3166_2` col 6).
pub fn load_states_csv(path: &Path) -> Option<HashMap<String, String>> {
    if !path.exists() {
        return None;
    }
    let Ok(file) = File::open(path) else {
        warn!(path = %path.display(), "failed to open ISO states CSV");
        return None;
    };
    let mut map = HashMap::new();
    for line in BufReader::new(file).lines().map_while(Result::ok).skip(1) {
        let cols = split_csv_line(&line, 8);
        if cols.len() >= 7 {
            let name = cols[1].trim();
            let iso3166_2 = cols[6].trim();
            if !name.is_empty() && !iso3166_2.is_empty() {
                map.entry(iso3166_2.to_owned())
                    .or_insert_with(|| name.to_owned());
            }
        }
    }
    Some(map)
}

fn split_csv_line(line: &str, max_cols: usize) -> Vec<String> {
    let mut cols = Vec::with_capacity(max_cols);
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            if in_quotes && chars.peek() == Some(&'"') {
                cur.push('"');
                chars.next();
            } else {
                in_quotes = !in_quotes;
            }
        } else if c == ',' && !in_quotes {
            cols.push(std::mem::take(&mut cur));
            if cols.len() >= max_cols {
                return cols;
            }
        } else {
            cur.push(c);
        }
    }
    cols.push(cur);
    cols
}

fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        !0u32 << (32 - u32::from(prefix))
    }
}

fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        !0u128 << (128 - u32::from(prefix))
    }
}

fn load_proxy_ip_set(path: &Path) -> Option<HashSet<IpAddr>> {
    if !path.exists() {
        return None;
    }
    let Ok(file) = File::open(path) else {
        warn!(path = %path.display(), "failed to open proxy list");
        return None;
    };
    let mut set = HashSet::new();
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        let trimmed = line.split(['#', ';']).next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let no_scheme = trimmed
            .rsplit("://")
            .next()
            .unwrap_or(trimmed)
            .split_whitespace()
            .next()
            .unwrap_or("");
        let host = if let Some(rest) = no_scheme.strip_prefix('[') {
            rest.split(']').next().unwrap_or("")
        } else if no_scheme.bytes().filter(|&b| b == b':').count() == 1 {
            no_scheme.split(':').next().unwrap_or("")
        } else {
            no_scheme
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            set.insert(ip.to_canonical());
        }
    }
    Some(set)
}

pub fn is_mobile_carrier(org: Option<&str>, domain: Option<&str>) -> bool {
    let org_lc = org.unwrap_or_default().to_ascii_lowercase();
    let dom_lc = domain.unwrap_or_default().to_ascii_lowercase();
    [
        "telkomsel",
        "telekomunikasi selular",
        "xl axiata",
        "indosat",
        "smartfren",
        "hutchison 3",
        "tri indonesia",
        "verizon wireless",
        "t-mobile",
        "at&t mobility",
        "vodafone",
        "ntt docomo",
        "softbank",
        "singtel mobile",
        "globe telecom",
        "smart communications",
        "celcom",
        "maxis",
    ]
    .iter()
    .any(|kw| org_lc.contains(kw))
        || [
            "telkomsel.co.id",
            "xl.co.id",
            "indosatooredoo.com",
            "smartfren.com",
            "t-mobile.com",
        ]
        .iter()
        .any(|d| dom_lc == *d)
}

pub fn classify_connection_type(
    is_satellite: bool,
    is_mobile: bool,
    is_hosting: bool,
    is_anycast: bool,
    asn_type: Option<&str>,
) -> &'static str {
    if is_satellite {
        "Satellite"
    } else if is_mobile {
        "Mobile"
    } else if is_hosting || asn_type == Some("hosting") {
        "Hosting / Datacenter"
    } else if is_anycast {
        "Anycast"
    } else if asn_type == Some("education") {
        "Education"
    } else if asn_type == Some("government") {
        "Government"
    } else if asn_type == Some("business") {
        "Business"
    } else {
        "Residential / ISP"
    }
}

#[derive(Clone, Copy)]
struct CloudV4Entry {
    net: u32,
    rank: u8,
    provider: u32,
    domain: u32,
    network: u32,
    region: u32,
    service: u32,
}

#[derive(Clone, Copy)]
struct CloudV6Entry {
    net: u128,
    rank: u8,
    provider: u32,
    domain: u32,
    network: u32,
    region: u32,
    service: u32,
}

pub struct CloudHostingIndex {
    strings: Vec<String>,
    v4_buckets: Vec<Vec<CloudV4Entry>>,
    v6_buckets: BTreeMap<u8, Vec<CloudV6Entry>>,
    v4_count: usize,
    v6_count: usize,
}

impl Default for CloudHostingIndex {
    fn default() -> Self {
        Self {
            strings: vec![String::new()],
            v4_buckets: vec![Vec::new(); 33],
            v6_buckets: BTreeMap::new(),
            v4_count: 0,
            v6_count: 0,
        }
    }
}

impl CloudHostingIndex {
    pub fn total_count(&self) -> usize {
        self.v4_count + self.v6_count
    }

    pub fn load_from_config(cfg: &EnrichConfig) -> Self {
        let mut idx = Self::default();
        let mut intern_map = HashMap::new();

        if let Some(p) = cfg.aws_ip_ranges_path.as_deref() {
            idx.load_aws(p, &mut intern_map);
        }
        if let Some(p) = cfg.gcp_ip_ranges_path.as_deref() {
            idx.load_gcp(
                p,
                "Google Cloud",
                "cloud.google.com",
                None,
                2,
                &mut intern_map,
            );
        }
        if let Some(p) = cfg.gcp_goog_ranges_path.as_deref() {
            idx.load_gcp(
                p,
                "Google",
                "google.com",
                Some("Google Network"),
                1,
                &mut intern_map,
            );
        }
        for path in [cfg.azure_v4_path.as_deref(), cfg.azure_v6_path.as_deref()]
            .into_iter()
            .flatten()
        {
            idx.load_azure(path, &mut intern_map);
        }
        for path in [
            cfg.cloudflare_v4_path.as_deref(),
            cfg.cloudflare_v6_path.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            idx.load_plain_cidrs(
                path,
                "Cloudflare",
                "cloudflare.com",
                Some("CDN / Anycast DNS"),
                2,
                &mut intern_map,
            );
        }
        if let Some(p) = cfg.fastly_ranges_path.as_deref() {
            idx.load_fastly(p, &mut intern_map);
        }
        if let Some(p) = cfg.github_meta_path.as_deref() {
            idx.load_github(p, &mut intern_map);
        }
        if let Some(p) = cfg.oracle_ranges_path.as_deref() {
            idx.load_oracle(p, &mut intern_map);
        }
        if let Some(p) = cfg.digitalocean_csv_path.as_deref() {
            idx.load_geofeed_cloud(
                p,
                "DigitalOcean",
                "digitalocean.com",
                "Droplet / Cloud",
                &mut intern_map,
            );
        }
        if let Some(p) = cfg.linode_csv_path.as_deref() {
            idx.load_geofeed_cloud(
                p,
                "Linode (Akamai)",
                "linode.com",
                "Cloud Compute",
                &mut intern_map,
            );
        }
        if let Some(p) = cfg.vultr_json_path.as_deref() {
            idx.load_vultr(p, &mut intern_map);
        }
        if let Some(p) = cfg.hetzner_v4_path.as_deref() {
            idx.load_plain_cidrs(
                p,
                "Hetzner",
                "hetzner.com",
                Some("Cloud / Dedicated"),
                2,
                &mut intern_map,
            );
        }

        idx.finalize();
        idx
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_cidr_with(
        &mut self,
        intern_map: &mut HashMap<String, u32>,
        cidr: &str,
        provider: &str,
        domain: &str,
        region: Option<&str>,
        service: Option<&str>,
        rank: u8,
    ) {
        let Some((ip_str, prefix_str)) = cidr.trim().split_once('/') else {
            return;
        };
        let Ok(prefix) = prefix_str.trim().parse::<u8>() else {
            return;
        };

        let prov_id = intern(&mut self.strings, intern_map, provider);
        let dom_id = intern(&mut self.strings, intern_map, domain);
        let net_id = intern(&mut self.strings, intern_map, cidr.trim());
        let reg_id = intern(&mut self.strings, intern_map, region.unwrap_or(""));
        let svc_id = intern(&mut self.strings, intern_map, service.unwrap_or(""));

        if let Ok(ip4) = ip_str.trim().parse::<Ipv4Addr>() {
            if prefix == 0 || prefix > 32 {
                return;
            }
            let net = u32::from(ip4) & v4_mask(prefix);
            self.v4_buckets[prefix as usize].push(CloudV4Entry {
                net,
                rank,
                provider: prov_id,
                domain: dom_id,
                network: net_id,
                region: reg_id,
                service: svc_id,
            });
            self.v4_count += 1;
        } else if let Ok(ip6) = ip_str.trim().parse::<Ipv6Addr>()
            && (1..=128).contains(&prefix)
        {
            let net = u128::from(ip6) & v6_mask(prefix);
            self.v6_buckets
                .entry(prefix)
                .or_default()
                .push(CloudV6Entry {
                    net,
                    rank,
                    provider: prov_id,
                    domain: dom_id,
                    network: net_id,
                    region: reg_id,
                    service: svc_id,
                });
            self.v6_count += 1;
        }
    }

    pub fn finalize(&mut self) {
        for bucket in &mut self.v4_buckets {
            bucket.sort_unstable_by(|a, b| a.net.cmp(&b.net).then_with(|| b.rank.cmp(&a.rank)));
        }
        for bucket in self.v6_buckets.values_mut() {
            bucket.sort_unstable_by(|a, b| a.net.cmp(&b.net).then_with(|| b.rank.cmp(&a.rank)));
        }
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<HostingInfo> {
        match ip.to_canonical() {
            IpAddr::V4(ip4) => {
                let raw = u32::from(ip4);
                for prefix in (1u8..=32).rev() {
                    let bucket = &self.v4_buckets[prefix as usize];
                    if bucket.is_empty() {
                        continue;
                    }
                    let target = raw & v4_mask(prefix);
                    let idx = bucket.partition_point(|e| e.net < target);
                    if let Some(hit) = bucket.get(idx)
                        && hit.net == target
                    {
                        return Some(self.materialize(
                            hit.provider,
                            hit.domain,
                            hit.network,
                            hit.region,
                            hit.service,
                        ));
                    }
                }
                None
            }
            IpAddr::V6(ip6) => {
                let raw = u128::from(ip6);
                for (&prefix, bucket) in self.v6_buckets.iter().rev() {
                    if prefix == 0 || prefix > 128 || bucket.is_empty() {
                        continue;
                    }
                    let target = raw & v6_mask(prefix);
                    let idx = bucket.partition_point(|e| e.net < target);
                    if let Some(hit) = bucket.get(idx)
                        && hit.net == target
                    {
                        return Some(self.materialize(
                            hit.provider,
                            hit.domain,
                            hit.network,
                            hit.region,
                            hit.service,
                        ));
                    }
                }
                None
            }
        }
    }

    fn materialize(
        &self,
        provider: u32,
        domain: u32,
        network: u32,
        region: u32,
        service: u32,
    ) -> HostingInfo {
        HostingInfo {
            provider: get_str(&self.strings, provider),
            domain: get_str(&self.strings, domain),
            network: get_str(&self.strings, network),
            region: get_str(&self.strings, region),
            service: get_str(&self.strings, service),
        }
    }

    fn load_aws(&mut self, path: &Path, intern_map: &mut HashMap<String, u32>) {
        let Some(json) = read_json_file(path) else {
            return;
        };
        for key in ["prefixes", "ipv6_prefixes"] {
            let cidr_key = if key == "prefixes" {
                "ip_prefix"
            } else {
                "ipv6_prefix"
            };
            if let Some(list) = json.get(key).and_then(|v| v.as_array()) {
                for item in list {
                    let Some(cidr) = item.get(cidr_key).and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let region = item.get("region").and_then(|v| v.as_str());
                    let service = item.get("service").and_then(|v| v.as_str());
                    let rank = if service == Some("AMAZON") { 1 } else { 2 };
                    self.insert_cidr_with(
                        intern_map,
                        cidr,
                        "Amazon Web Services",
                        "amazonaws.com",
                        region,
                        service,
                        rank,
                    );
                }
            }
        }
    }

    fn load_gcp(
        &mut self,
        path: &Path,
        provider: &str,
        domain: &str,
        default_service: Option<&str>,
        rank: u8,
        intern_map: &mut HashMap<String, u32>,
    ) {
        let Some(json) = read_json_file(path) else {
            return;
        };
        let Some(list) = json.get("prefixes").and_then(|v| v.as_array()) else {
            return;
        };
        for item in list {
            let cidr = item
                .get("ipv4Prefix")
                .or_else(|| item.get("ipv6Prefix"))
                .and_then(|v| v.as_str());
            let Some(cidr) = cidr else {
                continue;
            };
            let region = item.get("scope").and_then(|v| v.as_str());
            let service = item
                .get("service")
                .and_then(|v| v.as_str())
                .or(default_service);
            self.insert_cidr_with(intern_map, cidr, provider, domain, region, service, rank);
        }
    }

    fn load_azure(&mut self, path: &Path, intern_map: &mut HashMap<String, u32>) {
        let Some(json) = read_json_file(path) else {
            self.load_plain_cidrs(
                path,
                "Microsoft Azure",
                "azure.microsoft.com",
                Some("Azure Cloud"),
                0,
                intern_map,
            );
            return;
        };
        let Some(values) = json.get("values").and_then(|v| v.as_array()) else {
            return;
        };
        for item in values {
            let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let Some(props) = item.get("properties") else {
                continue;
            };
            let region = props
                .get("region")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());
            let sys_svc = props
                .get("systemService")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty());
            let service = sys_svc.or_else(|| (!name.is_empty()).then_some(name));
            let rank = if sys_svc.is_some() && region.is_some() {
                3
            } else if region.is_some() {
                2
            } else {
                1
            };
            if let Some(cidrs) = props.get("addressPrefixes").and_then(|v| v.as_array()) {
                for c in cidrs.iter().filter_map(|v| v.as_str()) {
                    self.insert_cidr_with(
                        intern_map,
                        c,
                        "Microsoft Azure",
                        "azure.microsoft.com",
                        region,
                        service,
                        rank,
                    );
                }
            }
        }
    }

    fn load_fastly(&mut self, path: &Path, intern_map: &mut HashMap<String, u32>) {
        let Some(json) = read_json_file(path) else {
            return;
        };
        for key in ["addresses", "ipv6_addresses"] {
            if let Some(list) = json.get(key).and_then(|v| v.as_array()) {
                for cidr in list.iter().filter_map(|v| v.as_str()) {
                    self.insert_cidr_with(
                        intern_map,
                        cidr,
                        "Fastly",
                        "fastly.com",
                        None,
                        Some("Edge CDN"),
                        2,
                    );
                }
            }
        }
    }

    fn load_github(&mut self, path: &Path, intern_map: &mut HashMap<String, u32>) {
        let Some(json) = read_json_file(path) else {
            return;
        };
        let services = [
            ("actions", "GitHub Actions"),
            ("pages", "GitHub Pages"),
            ("packages", "GitHub Packages"),
            ("api", "GitHub API"),
            ("git", "GitHub Git"),
            ("web", "GitHub Web"),
            ("hooks", "GitHub Webhooks"),
            ("dependabot", "Dependabot"),
            ("copilot", "GitHub Copilot"),
            ("importer", "GitHub Importer"),
        ];
        for (key, label) in services {
            if let Some(list) = json.get(key).and_then(|v| v.as_array()) {
                let rank = if key == "actions" { 0 } else { 4 };
                for cidr in list.iter().filter_map(|v| v.as_str()) {
                    self.insert_cidr_with(
                        intern_map,
                        cidr,
                        "GitHub",
                        "github.com",
                        None,
                        Some(label),
                        rank,
                    );
                }
            }
        }
    }

    fn load_oracle(&mut self, path: &Path, intern_map: &mut HashMap<String, u32>) {
        let Some(json) = read_json_file(path) else {
            return;
        };
        let Some(regions) = json.get("regions").and_then(|v| v.as_array()) else {
            return;
        };
        for reg in regions {
            let region = reg.get("region").and_then(|v| v.as_str());
            if let Some(cidrs) = reg.get("cidrs").and_then(|v| v.as_array()) {
                for entry in cidrs {
                    let Some(cidr) = entry.get("cidr").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let service = entry
                        .get("tags")
                        .and_then(|v| v.as_array())
                        .and_then(|t| t.first())
                        .and_then(|v| v.as_str())
                        .or(Some("OCI"));
                    self.insert_cidr_with(
                        intern_map,
                        cidr,
                        "Oracle Cloud",
                        "oracle.com",
                        region,
                        service,
                        2,
                    );
                }
            }
        }
    }

    fn load_plain_cidrs(
        &mut self,
        path: &Path,
        provider: &str,
        domain: &str,
        service: Option<&str>,
        rank: u8,
        intern_map: &mut HashMap<String, u32>,
    ) {
        if !path.exists() {
            return;
        }
        let Ok(file) = File::open(path) else {
            return;
        };
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            let trimmed = line.split(['#', ';']).next().unwrap_or("").trim();
            if trimmed.contains('/') {
                self.insert_cidr_with(intern_map, trimmed, provider, domain, None, service, rank);
            }
        }
    }

    fn load_geofeed_cloud(
        &mut self,
        path: &Path,
        provider: &str,
        domain: &str,
        service: &str,
        intern_map: &mut HashMap<String, u32>,
    ) {
        if !path.exists() {
            return;
        }
        let Ok(file) = File::open(path) else {
            return;
        };
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            let cols = split_csv_line(trimmed, 5);
            let cidr = cols.first().map(|s| s.trim()).unwrap_or("");
            if !cidr.contains('/') {
                continue;
            }
            let city = cols.get(3).map(|s| s.trim()).filter(|s| !s.is_empty());
            let country = cols.get(1).map(|s| s.trim()).filter(|s| !s.is_empty());
            let region = city.or(country);
            self.insert_cidr_with(intern_map, cidr, provider, domain, region, Some(service), 2);
        }
    }

    fn load_vultr(&mut self, path: &Path, intern_map: &mut HashMap<String, u32>) {
        if !path.exists() {
            return;
        }
        if let Some(json) = read_json_file(path)
            && let Some(subnets) = json.get("subnets").and_then(|v| v.as_array())
        {
            for item in subnets {
                let Some(cidr) = item.get("ip_prefix").and_then(|v| v.as_str()) else {
                    continue;
                };
                let region = item
                    .get("city")
                    .or_else(|| item.get("region"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty());
                self.insert_cidr_with(
                    intern_map,
                    cidr,
                    "Vultr",
                    "vultr.com",
                    region,
                    Some("Cloud Compute"),
                    2,
                );
            }
            return;
        }
        self.load_geofeed_cloud(path, "Vultr", "vultr.com", "Cloud Compute", intern_map);
    }
}

fn read_json_file(path: &Path) -> Option<serde_json::Value> {
    use std::io::Read as _;
    if !path.exists() {
        return None;
    }
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => {
            warn!(path = %path.display(), "failed to open cloud feed JSON");
            return None;
        }
    };
    let mut head = [0u8; 64];
    let n = file.read(&mut head).unwrap_or(0);
    let first = head[..n].iter().copied().find(|b| !b.is_ascii_whitespace());
    if !matches!(first, Some(b'{' | b'[')) {
        return None;
    }
    drop(file);
    let file = File::open(path).ok()?;
    match serde_json::from_reader(BufReader::new(file)) {
        Ok(v) => Some(v),
        Err(err) => {
            warn!(path = %path.display(), error = %err, "failed to parse cloud feed JSON");
            None
        }
    }
}

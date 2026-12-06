use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use maxminddb::geoip2;
use maxminddb::{MaxMindDBError, Mmap, Reader};
use serde::{Deserialize, Deserializer, Serialize};
use tracing::{info, warn};

use crate::enrich::{
    EnrichEngine, classify_connection_type, classify_hosting_and_type, is_mobile_carrier,
    is_satellite_asn, timezone_from_coords,
};
use crate::ip2loc::Ip2LocReader;
use crate::model::{
    AsnInfo, CompanyInfo, HostingInfo, IpLocateResponse, IpRecord, PrivacyInfo,
    continent_code_to_name, country_meta, format_asn_string, ip_to_decimal, ip_version_of,
    parse_asn_number,
};

#[derive(Debug, Clone, Default)]
pub struct MmdbConfig {
    pub city_path: Option<PathBuf>,
    pub ip2loc_bin_path: Option<PathBuf>,
    pub ip2location_path: Option<PathBuf>,
    pub fallback_city_path: Option<PathBuf>,
    pub country_path: Option<PathBuf>,
    pub asn_path: Option<PathBuf>,
    pub openasn_path: Option<PathBuf>,
    pub isp_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MmdbStatus {
    pub city_loaded: bool,
    pub ip2location_bin_loaded: bool,
    pub ip2location_loaded: bool,
    pub fallback_city_loaded: bool,
    pub country_loaded: bool,
    pub asn_loaded: bool,
    pub openasn_loaded: bool,
    pub isp_loaded: bool,
}

impl MmdbStatus {
    pub fn any_loaded(&self) -> bool {
        self.city_loaded
            || self.ip2location_bin_loaded
            || self.ip2location_loaded
            || self.fallback_city_loaded
            || self.country_loaded
            || self.asn_loaded
            || self.openasn_loaded
            || self.isp_loaded
    }
}

#[derive(Default)]
struct LoadedMmdbs {
    city: Option<Reader<Mmap>>,
    ip2loc_bin: Option<Ip2LocReader>,
    ip2location: Option<Reader<Mmap>>,
    fallback_city: Option<Reader<Mmap>>,
    country: Option<Reader<Mmap>>,
    asn: Option<Reader<Mmap>>,
    openasn: Option<Reader<Mmap>>,
    isp: Option<Reader<Mmap>>,
}

pub struct MmdbEngine {
    config: MmdbConfig,
    readers: RwLock<LoadedMmdbs>,
}

/// Supports MaxMind GeoLite2-City, DB-IP Lite City, NetworkCats `Merged-IP.mmdb`,
/// and flat `sapics/ip-location-db` `dbip-city-ipv4.mmdb`.
#[derive(Debug, Deserialize)]
pub(crate) struct FlexibleCityRecord {
    city: Option<CityField>,
    country: Option<CountryNested>,
    continent: Option<ContinentNested>,
    subdivisions: Option<Vec<SubdivisionNested>>,
    location: Option<LocationNested>,
    postal: Option<PostalNested>,
    traits: Option<TraitsNested>,
    asn: Option<MergedAsnNested>,
    proxy: Option<MergedProxyNested>,
    // Flat `sapics/ip-location-db` & IP2Location MMDB aliases
    country_code: Option<String>,
    state1: Option<String>,
    state2: Option<String>,
    region_name: Option<String>,
    city_name: Option<String>,
    postcode: Option<String>,
    zip_code: Option<String>,
    time_zone: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CityField {
    Nested {
        names: Option<BTreeMap<String, String>>,
    },
    Flat(String),
}

impl CityField {
    fn into_english(self) -> Option<String> {
        match self {
            Self::Nested { names } => names?.remove("en"),
            Self::Flat(name) => (!name.is_empty()).then_some(name),
        }
    }
}

#[derive(Debug, Deserialize)]
struct SubdivisionNested {
    iso_code: Option<String>,
    names: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct LocationNested {
    latitude: Option<f64>,
    longitude: Option<f64>,
    time_zone: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PostalNested {
    code: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TraitsNested {
    is_anycast: Option<bool>,
    is_satellite_provider: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct MergedAsnNested {
    autonomous_system_number: Option<u32>,
    autonomous_system_organization: Option<String>,
    as_domain: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct MergedProxyNested {
    #[serde(default)]
    is_proxy: bool,
    #[serde(default)]
    is_vpn: bool,
    #[serde(default)]
    is_tor: bool,
    #[serde(default)]
    is_hosting: bool,
    #[serde(default)]
    is_cdn: bool,
    #[serde(default)]
    is_anonymous: bool,
}

#[derive(Debug, Deserialize)]
struct FlexibleCountryRecord {
    country_code: Option<String>,
    country_name: Option<String>,
    continent_code: Option<String>,
    country: Option<CountryNested>,
    continent: Option<ContinentNested>,
}

#[derive(Debug, Deserialize)]
struct CountryNested {
    iso_code: Option<String>,
    is_in_european_union: Option<bool>,
    names: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct ContinentNested {
    code: Option<String>,
    names: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct FlexibleAsnRecord {
    #[serde(default, deserialize_with = "de_opt_asn")]
    asn: Option<u32>,
    name: Option<String>,
    org: Option<String>,
    domain: Option<String>,
    country_code: Option<String>,
    network: Option<String>,
    #[serde(rename = "type")]
    asn_type: Option<String>,
    rir: Option<String>,
    autonomous_system_number: Option<u32>,
    autonomous_system_organization: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct OpenAsnRecord {
    asn: Option<u32>,
    as_org: Option<String>,
    category: Option<String>,
    #[serde(default)]
    bad_asn: bool,
    #[serde(default)]
    vpn_provider: bool,
    #[serde(default)]
    cdn: bool,
    #[serde(default)]
    hosting_extra: bool,
    #[serde(default)]
    vpn_range: bool,
    #[serde(default)]
    datacenter_range: bool,
    core_verdict: Option<String>,
}

fn de_opt_asn<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum AsnVal {
        Int(u64),
        Str(String),
    }

    Option::<AsnVal>::deserialize(deserializer).map(|opt| match opt {
        Some(AsnVal::Int(n)) => u32::try_from(n).ok(),
        Some(AsnVal::Str(s)) => parse_asn_number(&s),
        None => None,
    })
}

struct ExtractedCity {
    country_code: Option<String>,
    country_name: Option<String>,
    is_eu: bool,
    continent_code: Option<String>,
    continent_name: Option<String>,
    subdivision: Option<String>,
    stateprov_code: Option<String>,
    city: Option<String>,
    latitude: Option<f64>,
    longitude: Option<f64>,
    time_zone: Option<String>,
    postal_code: Option<String>,
    is_anycast: bool,
    is_satellite: bool,
    privacy: PrivacyInfo,
    asn_num: Option<u32>,
    asn_org: Option<String>,
    asn_domain: Option<String>,
}

fn extract_city(rec: FlexibleCityRecord) -> ExtractedCity {
    let mut country_code = None;
    let mut country_name = None;
    let mut is_eu = false;
    if let Some(c) = rec.country {
        country_code = c.iso_code;
        country_name = c.names.and_then(|mut m| m.remove("en"));
        is_eu = c.is_in_european_union.unwrap_or(false);
    }
    if country_code.is_none() {
        country_code = rec.country_code.filter(|s| !s.is_empty());
    }

    let mut continent_code = None;
    let mut continent_name = None;
    if let Some(cont) = rec.continent {
        continent_code = cont.code;
        continent_name = cont.names.and_then(|mut m| m.remove("en"));
    }

    let mut subdivision = None;
    let mut stateprov_code = None;
    if let Some(sub) = rec
        .subdivisions
        .and_then(|mut s| (!s.is_empty()).then(|| s.remove(0)))
    {
        subdivision = sub.names.and_then(|mut m| m.remove("en"));
        stateprov_code = sub.iso_code;
    }
    if subdivision.is_none() {
        subdivision = rec
            .state1
            .filter(|s| !s.is_empty() && *s != "-")
            .or_else(|| rec.state2.filter(|s| !s.is_empty() && *s != "-"))
            .or_else(|| rec.region_name.filter(|s| !s.is_empty() && *s != "-"));
    }

    let city = rec
        .city
        .and_then(CityField::into_english)
        .or_else(|| rec.city_name.filter(|s| !s.is_empty() && *s != "-"));

    let (mut latitude, mut longitude, mut time_zone) = (None, None, None);
    if let Some(loc) = rec.location {
        latitude = loc.latitude;
        longitude = loc.longitude;
        time_zone = loc.time_zone.filter(|s| !s.is_empty());
    }
    if latitude.is_none() {
        latitude = rec.latitude;
    }
    if longitude.is_none() {
        longitude = rec.longitude;
    }
    if time_zone.is_none() {
        time_zone = rec.time_zone.filter(|s| !s.is_empty() && *s != "-");
    }

    let postal_code = rec
        .postal
        .and_then(|p| p.code)
        .or(rec.postcode)
        .or(rec.zip_code)
        .filter(|s| !s.is_empty() && *s != "-");

    let mut is_anycast = false;
    let mut is_satellite = false;
    if let Some(traits) = rec.traits {
        is_anycast = traits.is_anycast.unwrap_or(false);
        is_satellite = traits.is_satellite_provider.unwrap_or(false);
    }

    let mut privacy = PrivacyInfo::default();
    if let Some(px) = rec.proxy {
        privacy.is_hosting = px.is_hosting || px.is_cdn;
        // Merged-IP.mmdb flags cloud datacenters and CDNs under proxy.is_proxy;
        // only preserve proxy when it is NOT already a hosting/CDN network.
        privacy.is_proxy = px.is_proxy && !px.is_hosting && !px.is_cdn;
        privacy.is_vpn = px.is_vpn;
        privacy.is_tor = px.is_tor;
        privacy.is_anonymous = px.is_vpn
            || px.is_tor
            || privacy.is_proxy
            || (px.is_anonymous && !px.is_hosting && !px.is_cdn);
        if px.is_cdn {
            is_anycast = true;
        }
    }

    let (asn_num, asn_org, asn_domain) = match rec.asn {
        Some(a) => (
            a.autonomous_system_number.filter(|&n| n > 0),
            a.autonomous_system_organization.filter(|s| !s.is_empty()),
            a.as_domain.filter(|s| !s.is_empty()),
        ),
        None => (None, None, None),
    };

    ExtractedCity {
        country_code,
        country_name,
        is_eu,
        continent_code,
        continent_name,
        subdivision,
        stateprov_code,
        city,
        latitude,
        longitude,
        time_zone,
        postal_code,
        is_anycast,
        is_satellite,
        privacy,
        asn_num,
        asn_org,
        asn_domain,
    }
}

impl MmdbEngine {
    pub fn open(config: MmdbConfig) -> Self {
        let engine = Self {
            config,
            readers: RwLock::new(LoadedMmdbs::default()),
        };
        engine.reload();
        engine
    }

    pub fn reload(&self) -> MmdbStatus {
        let existing = self.readers.read().expect("mmdb rwlock poisoned");
        let city = load_or_keep(
            "city",
            self.config.city_path.as_deref(),
            existing.city.is_some(),
        );
        let ip2loc_bin = load_ip2loc_or_keep(
            self.config.ip2loc_bin_path.as_deref(),
            existing.ip2loc_bin.is_some(),
        );
        let ip2location = load_or_keep(
            "ip2location",
            self.config.ip2location_path.as_deref(),
            existing.ip2location.is_some(),
        );
        let fallback_city = load_or_keep(
            "fallback_city",
            self.config.fallback_city_path.as_deref(),
            existing.fallback_city.is_some(),
        );
        let country = load_or_keep(
            "country",
            self.config.country_path.as_deref(),
            existing.country.is_some(),
        );
        let asn = load_or_keep(
            "asn",
            self.config.asn_path.as_deref(),
            existing.asn.is_some(),
        );
        let openasn = load_or_keep(
            "openasn",
            self.config.openasn_path.as_deref(),
            existing.openasn.is_some(),
        );
        let isp = load_or_keep(
            "isp",
            self.config.isp_path.as_deref(),
            existing.isp.is_some(),
        );
        drop(existing);

        let mut guard = self.readers.write().expect("mmdb rwlock poisoned");
        if city.is_some() || self.config.city_path.is_none() {
            guard.city = city;
        }
        if ip2loc_bin.is_some() || self.config.ip2loc_bin_path.is_none() {
            guard.ip2loc_bin = ip2loc_bin;
        }
        if ip2location.is_some() || self.config.ip2location_path.is_none() {
            guard.ip2location = ip2location;
        }
        if fallback_city.is_some() || self.config.fallback_city_path.is_none() {
            guard.fallback_city = fallback_city;
        }
        if country.is_some() || self.config.country_path.is_none() {
            guard.country = country;
        }
        if asn.is_some() || self.config.asn_path.is_none() {
            guard.asn = asn;
        }
        if openasn.is_some() || self.config.openasn_path.is_none() {
            guard.openasn = openasn;
        }
        if isp.is_some() || self.config.isp_path.is_none() {
            guard.isp = isp;
        }

        MmdbStatus {
            city_loaded: guard.city.is_some(),
            ip2location_bin_loaded: guard.ip2loc_bin.is_some(),
            ip2location_loaded: guard.ip2location.is_some(),
            fallback_city_loaded: guard.fallback_city.is_some(),
            country_loaded: guard.country.is_some(),
            asn_loaded: guard.asn.is_some(),
            openasn_loaded: guard.openasn.is_some(),
            isp_loaded: guard.isp.is_some(),
        }
    }

    pub fn status(&self) -> MmdbStatus {
        let guard = self.readers.read().expect("mmdb rwlock poisoned");
        MmdbStatus {
            city_loaded: guard.city.is_some(),
            ip2location_bin_loaded: guard.ip2loc_bin.is_some(),
            ip2location_loaded: guard.ip2location.is_some(),
            fallback_city_loaded: guard.fallback_city.is_some(),
            country_loaded: guard.country.is_some(),
            asn_loaded: guard.asn.is_some(),
            openasn_loaded: guard.openasn.is_some(),
            isp_loaded: guard.isp.is_some(),
        }
    }

    pub fn lookup(&self, ip: IpAddr, enrich: &EnrichEngine) -> Option<IpRecord> {
        let guard = self.readers.read().expect("mmdb rwlock poisoned");

        let mut country_code: Option<String> = None;
        let mut country_name: Option<String> = None;
        let mut is_eu = false;
        let mut continent_code: Option<String> = None;
        let mut continent_name: Option<String> = None;
        let mut subdivision: Option<String> = None;
        let mut stateprov_code: Option<String> = None;
        let mut city: Option<String> = None;
        let mut latitude: Option<f64> = None;
        let mut longitude: Option<f64> = None;
        let mut time_zone: Option<String> = None;
        let mut postal_code: Option<String> = None;
        let mut is_anycast = false;
        let mut is_satellite = false;
        let mut privacy = PrivacyInfo::default();
        let mut merged_asn_num: Option<u32> = None;
        let mut merged_asn_org: Option<String> = None;
        let mut merged_asn_domain: Option<String> = None;
        let mut city_prefix_len: Option<usize> = None;

        if let Some(reader) = guard.city.as_ref()
            && let Some((rec, prefix_len)) = lookup_opt::<FlexibleCityRecord>(reader, ip)
        {
            city_prefix_len = Some(prefix_len);
            let ex = extract_city(rec);
            country_code = ex.country_code;
            country_name = ex.country_name;
            is_eu = ex.is_eu;
            continent_code = ex.continent_code;
            continent_name = ex.continent_name;
            subdivision = ex.subdivision;
            stateprov_code = ex.stateprov_code;
            city = ex.city;
            latitude = ex.latitude;
            longitude = ex.longitude;
            time_zone = ex.time_zone;
            postal_code = ex.postal_code;
            is_anycast = ex.is_anycast;
            is_satellite = ex.is_satellite;
            privacy = ex.privacy;
            merged_asn_num = ex.asn_num;
            merged_asn_org = ex.asn_org;
            merged_asn_domain = ex.asn_domain;
        }

        let mut coords_replaced = false;

        let need_ip2l = city.is_none()
            || subdivision.is_none()
            || postal_code.is_none()
            || subdivision.is_some();
        let mut ip2l_rec = if need_ip2l {
            guard.ip2loc_bin.as_ref().and_then(|ip2l| ip2l.lookup(ip))
        } else {
            None
        };

        let mut cached_fallback: Option<Option<(FlexibleCityRecord, usize)>> = None;
        let mut consensus_overridden = false;

        if subdivision.is_some()
            && let Some(rec) = ip2l_rec.as_ref()
            && let Some(ip2l_reg) = rec.region.as_deref()
            && !same_region(subdivision.as_deref(), Some(ip2l_reg))
            && (country_code.is_none()
                || rec.country_code.is_none()
                || country_code == rec.country_code)
        {
            let fb = guard
                .fallback_city
                .as_ref()
                .and_then(|r| lookup_opt::<FlexibleCityRecord>(r, ip));
            if let Some((fb_raw, fb_prefix)) = fb {
                let fb_ex = extract_city(fb_raw);
                let fb_cc_ok = (country_code.is_none()
                    || fb_ex.country_code.is_none()
                    || country_code == fb_ex.country_code)
                    && (rec.country_code.is_none()
                        || fb_ex.country_code.is_none()
                        || rec.country_code == fb_ex.country_code);
                if fb_cc_ok && same_region(Some(ip2l_reg), fb_ex.subdivision.as_deref()) {
                    let target_cc = country_code
                        .as_deref()
                        .or(rec.country_code.as_deref())
                        .or(fb_ex.country_code.as_deref());
                    city = canonicalize_ip2loc_city(target_cc, Some(ip2l_reg), rec.city.clone())
                        .or(fb_ex.city);
                    subdivision = Some(ip2l_reg.to_string());
                    if fb_ex.stateprov_code.is_some() {
                        stateprov_code = fb_ex.stateprov_code;
                    }
                    if rec.postal_code.is_some() {
                        postal_code = rec.postal_code.clone();
                    }
                    if let (Some(lat), Some(lon)) = (rec.latitude, rec.longitude) {
                        latitude = Some(lat);
                        longitude = Some(lon);
                        coords_replaced = true;
                    }
                    if city_prefix_len.is_none() {
                        city_prefix_len = Some(fb_prefix);
                    }
                    consensus_overridden = true;
                }
            } else {
                cached_fallback = Some(None);
            }
        }

        // Priority 1 fallback: IP2Location LITE DB11 BIN (clean major city + 5-dec coords + postal).
        if !consensus_overridden
            && (city.is_none() || subdivision.is_none() || postal_code.is_none())
            && let Some(rec) = ip2l_rec.take()
        {
            let country_matches = country_code.is_none()
                || rec.country_code.is_none()
                || country_code == rec.country_code;
            if country_matches {
                let primary_had_city = city.is_some();
                let target_cc = country_code.as_deref().or(rec.country_code.as_deref());
                let target_reg = subdivision.as_deref().or(rec.region.as_deref());
                let canon_city = canonicalize_ip2loc_city(target_cc, target_reg, rec.city);
                let same_city = city.is_some() && city == canon_city;
                if city.is_none() {
                    city = canon_city;
                }
                if subdivision.is_none() {
                    subdivision = rec.region;
                }
                if postal_code.is_none() && (!primary_had_city || same_city) {
                    postal_code = rec.postal_code;
                }
                if ((!primary_had_city && city.is_some()) || latitude.is_none())
                    && let (Some(lat), Some(lon)) = (rec.latitude, rec.longitude)
                {
                    latitude = Some(lat);
                    longitude = Some(lon);
                    coords_replaced = true;
                }
            }
            if country_code.is_none() {
                country_code = rec.country_code;
            }
            if country_name.is_none() {
                country_name = rec.country_name;
            }
        }

        // Priority 2/3 fallback: optional IP2Location MMDB & DB-IP Lite City MMDB.
        let secondary_readers = [guard.ip2location.as_ref(), guard.fallback_city.as_ref()];
        for (idx, reader_opt) in secondary_readers.into_iter().enumerate() {
            if city.is_some() && subdivision.is_some() {
                break;
            }
            let looked = if idx == 1
                && let Some(cached) = cached_fallback.take()
            {
                cached
            } else {
                reader_opt.and_then(|r| lookup_opt::<FlexibleCityRecord>(r, ip))
            };
            if let Some((rec, prefix_len)) = looked {
                let ex = extract_city(rec);
                let country_matches = country_code.is_none()
                    || ex.country_code.is_none()
                    || country_code == ex.country_code;
                if country_matches {
                    let primary_had_city = city.is_some();
                    if city.is_none() {
                        city = ex.city;
                    }
                    if subdivision.is_none() {
                        subdivision = ex.subdivision;
                    }
                    if stateprov_code.is_none() {
                        stateprov_code = ex.stateprov_code;
                    }
                    if postal_code.is_none() {
                        postal_code = ex.postal_code;
                    }
                    if time_zone.is_none() {
                        time_zone = ex.time_zone;
                    }
                    if ((!primary_had_city && city.is_some()) || latitude.is_none())
                        && let (Some(lat), Some(lon)) = (ex.latitude, ex.longitude)
                    {
                        latitude = Some(lat);
                        longitude = Some(lon);
                        coords_replaced = true;
                    }
                }
                if country_code.is_none() {
                    country_code = ex.country_code;
                }
                if country_name.is_none() {
                    country_name = ex.country_name;
                }
                if continent_code.is_none() {
                    continent_code = ex.continent_code;
                }
                if continent_name.is_none() {
                    continent_name = ex.continent_name;
                }
                if !is_eu {
                    is_eu = ex.is_eu;
                }
                if city_prefix_len.is_none() {
                    city_prefix_len = Some(prefix_len);
                }
            }
        }

        // Authoritative operator-declared RFC 8805 feeds (Starlink first, then general GeoFeed).
        let starlink_hit = enrich.lookup_starlink(ip);
        if starlink_hit.is_some() {
            is_satellite = true;
        }
        if let Some(gf) = starlink_hit.or_else(|| enrich.lookup_geofeed(ip)) {
            let gf_country_diff = gf
                .country_code
                .as_deref()
                .is_some_and(|c| country_code.as_deref() != Some(c));
            let gf_city_diff = gf
                .city
                .as_deref()
                .is_some_and(|c| city.as_deref() != Some(c));
            if gf_country_diff {
                country_name = None;
                continent_code = None;
                continent_name = None;
                is_eu = false;
            }
            if gf_country_diff || gf_city_diff {
                latitude = None;
                longitude = None;
                time_zone = None;
            }
            if let Some(gf_cc) = gf.country_code {
                country_code = Some(gf_cc);
            }
            if gf.city.is_some() {
                city = gf.city;
            }
            if gf.subdivision.is_some() {
                subdivision = gf.subdivision;
            }
            if gf.region_code.is_some() {
                stateprov_code = gf.region_code;
            }
            if gf.postal_code.is_some() {
                postal_code = gf.postal_code;
            }
        }

        if let (Some(lat), Some(lon)) = (latitude, longitude)
            && (time_zone.is_none() || coords_replaced)
            && let Some(tz) = timezone_from_coords(lat, lon)
        {
            time_zone = Some(tz);
        }

        if let Some(reader) = guard.country.as_ref()
            && let Some((rec, _)) = lookup_opt::<FlexibleCountryRecord>(reader, ip)
        {
            let cc = rec
                .country_code
                .or_else(|| rec.country.as_ref().and_then(|c| c.iso_code.clone()));
            let cn = rec.country_name.or_else(|| {
                rec.country
                    .as_ref()
                    .and_then(|c| c.names.as_ref()?.get("en").cloned())
            });
            let cont_code = rec
                .continent_code
                .or_else(|| rec.continent.as_ref().and_then(|c| c.code.clone()));
            let cont_name = rec
                .continent
                .as_ref()
                .and_then(|c| c.names.as_ref()?.get("en").cloned());

            if country_code.is_none() {
                country_code = cc;
            }
            if country_name.is_none() {
                country_name = cn;
            }
            if !is_eu {
                is_eu = rec
                    .country
                    .as_ref()
                    .and_then(|c| c.is_in_european_union)
                    .unwrap_or(false);
            }
            if continent_code.is_none() {
                continent_code = cont_code;
            }
            if continent_name.is_none() {
                continent_name = cont_name;
            }
        }

        let mut asn_number: Option<u32> = merged_asn_num;
        let mut asn_route: Option<String> = None;
        let mut asn_netname: Option<String> = None;
        let mut asn_org: Option<String> = merged_asn_org;
        let mut asn_cc: Option<String> = None;
        let mut asn_domain: Option<String> = merged_asn_domain;
        let mut asn_type_raw: Option<String> = None;
        let mut asn_rir_raw: Option<String> = None;

        if let Some(reader) = guard.asn.as_ref()
            && let Some((rec, prefix_len)) = lookup_opt::<FlexibleAsnRecord>(reader, ip)
        {
            if let Some(num) = rec.asn.or(rec.autonomous_system_number).filter(|&n| n > 0) {
                asn_number = Some(num);
            }
            let org_candidate = rec
                .org
                .filter(|s| !s.is_empty())
                .or_else(|| rec.autonomous_system_organization.filter(|s| !s.is_empty()))
                .or_else(|| rec.name.clone().filter(|s| !s.is_empty()));
            if org_candidate.is_some() {
                asn_org = org_candidate;
            }
            if let Some(net) = rec.name.filter(|s| !s.is_empty()) {
                asn_netname = Some(net);
            }
            if let Some(dom) = rec.domain.filter(|s| !s.is_empty()) {
                asn_domain = Some(dom);
            }
            asn_cc = rec.country_code.filter(|s| !s.is_empty());
            asn_route = rec
                .network
                .filter(|s| !s.is_empty())
                .or_else(|| Some(format_cidr(ip, prefix_len)));
            asn_type_raw = rec.asn_type.filter(|s| !s.is_empty());
            asn_rir_raw = rec.rir.filter(|s| !s.is_empty());
        } else if asn_number.is_some()
            && let Some(prefix_len) = city_prefix_len
        {
            asn_route = Some(format_cidr(ip, prefix_len));
        }

        // OpenASN classification & overlay intelligence (`openasn.mmdb`).
        let mut openasn_category: Option<String> = None;
        let mut openasn_hosting = false;
        if let Some(reader) = guard.openasn.as_ref()
            && let Some((rec, prefix_len)) = lookup_opt::<OpenAsnRecord>(reader, ip)
        {
            if asn_number.is_none() {
                asn_number = rec.asn.filter(|&n| n > 0);
            }
            if asn_org.is_none() {
                asn_org = rec.as_org.filter(|s| !s.is_empty());
            }
            if asn_route.is_none() && asn_number.is_some() {
                asn_route = Some(format_cidr(ip, prefix_len));
            }
            let verdict = rec.core_verdict.as_deref();
            if rec.vpn_provider || rec.vpn_range || verdict == Some("vpn") {
                privacy.is_vpn = true;
            }
            if verdict == Some("tor_exit") {
                privacy.is_tor = true;
            }
            if verdict == Some("relay") {
                privacy.is_icloud_relay = true;
            }
            if rec.cdn {
                is_anycast = true;
            }
            openasn_hosting = rec.bad_asn
                || rec.hosting_extra
                || rec.datacenter_range
                || rec.category.as_deref() == Some("hosting")
                || verdict == Some("hosting");
            openasn_category = rec.category.filter(|s| !s.is_empty());
        }

        let mut isp: Option<String> = None;
        let mut organization: Option<String> = None;
        if let Some(reader) = guard.isp.as_ref()
            && let Some((rec, prefix_len)) = lookup_opt::<geoip2::Isp>(reader, ip)
        {
            isp = rec.isp.map(str::to_owned);
            organization = rec.organization.map(str::to_owned);
            if asn_number.is_none() {
                asn_number = rec.autonomous_system_number;
            }
            if asn_org.is_none() {
                asn_org = rec.autonomous_system_organization.map(str::to_owned);
            }
            if asn_route.is_none() {
                asn_route = Some(format_cidr(ip, prefix_len));
            }
        }

        if country_code.is_none()
            && city.is_none()
            && asn_number.is_none()
            && asn_org.is_none()
            && isp.is_none()
            && organization.is_none()
        {
            return None;
        }

        // Apply open enrichment: iCloud Relay, Open Proxies, Tor Exits, IPSum/FireHOL/Blocklist/Spamhaus abuser, Satellite ASN, Cloud Hosting, IANA RIR.
        privacy.is_icloud_relay |= enrich.is_icloud_relay(ip);
        privacy.is_proxy |= enrich.is_open_proxy(ip);
        privacy.is_tor |= enrich.is_tor_exit(ip);
        privacy.is_abuser |= enrich.is_abuser(ip);
        is_satellite |= asn_number.is_some_and(is_satellite_asn);

        let cloud_hosting = enrich.lookup_cloud_hosting(ip);
        let (classified_hosting, classified_type) = classify_hosting_and_type(
            asn_org.as_deref().or(organization.as_deref()),
            asn_domain.as_deref(),
            openasn_category.as_deref(),
            openasn_hosting || privacy.is_hosting || cloud_hosting.is_some(),
        );
        if classified_hosting
            || cloud_hosting.is_some()
            || asn_type_raw
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("hosting"))
        {
            privacy.is_hosting = true;
        }
        // Recompute is_anonymous cleanly (without datacenter/CDN false positives from Merged-IP).
        privacy.is_anonymous =
            privacy.is_proxy || privacy.is_vpn || privacy.is_tor || privacy.is_icloud_relay;

        let is_mobile = is_mobile_carrier(
            asn_org.as_deref().or(organization.as_deref()),
            asn_domain.as_deref(),
        );

        let rir_enum = enrich.lookup_rir(asn_number, asn_cc.as_deref().or(country_code.as_deref()));
        let final_rir = asn_rir_raw.or_else(|| rir_enum.map(|r| r.as_str().to_owned()));
        let mut final_type = asn_type_raw.or_else(|| classified_type.map(str::to_owned));
        if is_satellite || is_mobile {
            final_type = Some("isp".to_owned());
        }

        let hosting = cloud_hosting.or_else(|| {
            (privacy.is_hosting || final_type.as_deref() == Some("hosting")).then(|| HostingInfo {
                provider: asn_org.clone().or_else(|| organization.clone()),
                domain: asn_domain.clone(),
                network: asn_route.clone(),
                region: None,
                service: Some("Hosting / VPS".to_owned()),
            })
        });

        let connection_type = Some(
            classify_connection_type(
                is_satellite,
                is_mobile,
                privacy.is_hosting,
                is_anycast,
                final_type.as_deref(),
            )
            .to_owned(),
        );

        let asn_info =
            (asn_number.is_some() || asn_org.is_some() || asn_route.is_some()).then(|| AsnInfo {
                asn: asn_number.map(format_asn_string),
                route: asn_route,
                netname: asn_netname,
                name: asn_org.clone(),
                country_code: asn_cc.clone(),
                domain: asn_domain.clone(),
                asn_type: final_type.clone(),
                rir: final_rir,
            });

        let company = (asn_org.is_some() || asn_domain.is_some()).then(|| CompanyInfo {
            name: asn_org.clone(),
            domain: asn_domain,
            country_code: asn_cc,
            company_type: final_type,
        });

        let meta = country_code.as_deref().and_then(country_meta);
        if country_name.is_none() {
            country_name = meta.map(|m| m.name.to_owned());
        }
        if continent_code.is_none() {
            continent_code = meta
                .map(|m| m.continent_code)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if continent_name.is_none() {
            continent_name = continent_code
                .as_deref()
                .and_then(continent_code_to_name)
                .map(str::to_owned)
                .or_else(|| {
                    meta.map(|m| m.continent_name)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                });
        }
        if !is_eu {
            is_eu = meta.is_some_and(|m| m.is_eu);
        }

        let org_fallback = organization
            .clone()
            .or_else(|| isp.clone())
            .or_else(|| asn_info.as_ref().and_then(|a| a.name.clone()));

        let locate = IpLocateResponse {
            ip: ip.to_string(),
            ip_version: Some(ip_version_of(ip)),
            decimal: Some(ip_to_decimal(ip)),
            hostname: None,
            country: country_name,
            country_code,
            is_eu,
            city,
            continent: continent_name,
            latitude,
            longitude,
            time_zone,
            postal_code,
            subdivision,
            currency_code: meta
                .map(|m| m.currency_code)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            calling_code: meta
                .map(|m| m.calling_code)
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
            is_anycast,
            is_satellite,
            is_mobile,
            connection_type,
            asn: asn_info,
            privacy,
            company,
            abuse: None,
            hosting,
        };

        Some(IpRecord {
            continent_code,
            stateprov_code,
            asn_number,
            isp: isp.or_else(|| org_fallback.clone()),
            organization: organization.or(org_fallback),
            rir: rir_enum,
            locate,
        })
    }
}

fn same_region(a: Option<&str>, b: Option<&str>) -> bool {
    match (a.map(str::trim), b.map(str::trim)) {
        (Some(x), Some(y)) if !x.is_empty() && !y.is_empty() => x.eq_ignore_ascii_case(y),
        _ => false,
    }
}

fn canonicalize_ip2loc_city(
    cc: Option<&str>,
    region: Option<&str>,
    city: Option<String>,
) -> Option<String> {
    // ponytail: IP2Location LITE DB11 labels the Surabaya centroid (60135, -7.26399,112.73463) as kelurahan "Mergoyoso"; remove if upstream normalizes.
    if cc.is_some_and(|c| c.eq_ignore_ascii_case("ID"))
        && same_region(region, Some("East Java"))
        && city
            .as_deref()
            .is_some_and(|c| c.trim().eq_ignore_ascii_case("Mergoyoso"))
    {
        return Some("Surabaya".to_string());
    }
    city
}

fn load_ip2loc_or_keep(path: Option<&Path>, had_previous: bool) -> Option<Ip2LocReader> {
    let path = path?;
    if !path.exists() {
        warn!(db = "ip2location_bin", path = %path.display(), "IP2Location BIN not found, skipping");
        return None;
    }
    match Ip2LocReader::open(path) {
        Ok(reader) => {
            info!(db = "ip2location_bin", path = %path.display(), "loaded mmap IP2Location BIN");
            Some(reader)
        }
        Err(err) => {
            warn!(db = "ip2location_bin", path = %path.display(), error = %err, had_previous, "failed to open IP2Location BIN");
            None
        }
    }
}

fn load_or_keep(label: &str, path: Option<&Path>, had_previous: bool) -> Option<Reader<Mmap>> {
    let path = path?;
    if !path.exists() {
        warn!(db = label, path = %path.display(), "MMDB file not found, skipping");
        return None;
    }
    match Reader::open_mmap(path) {
        Ok(reader) => {
            info!(db = label, path = %path.display(), "loaded mmap MMDB");
            Some(reader)
        }
        Err(err) => {
            warn!(db = label, path = %path.display(), error = %err, had_previous, "failed to open MMDB");
            None
        }
    }
}

fn lookup_opt<'a, T>(reader: &'a Reader<Mmap>, ip: IpAddr) -> Option<(T, usize)>
where
    T: Deserialize<'a>,
{
    match reader.lookup_prefix::<T>(ip) {
        Ok(res) => Some(res),
        Err(MaxMindDBError::AddressNotFoundError(_)) => None,
        Err(err) => {
            warn!(error = %err, %ip, "MMDB lookup decode error");
            None
        }
    }
}

pub fn format_cidr(ip: IpAddr, prefix_len: usize) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let p = prefix_len.min(32) as u32;
            let mask = if p == 0 { 0 } else { !0u32 << (32 - p) };
            let net = Ipv4Addr::from(u32::from(v4) & mask);
            format!("{net}/{p}")
        }
        IpAddr::V6(v6) => {
            let p = prefix_len.min(128) as u32;
            let mask = if p == 0 { 0 } else { !0u128 << (128 - p) };
            let net = Ipv6Addr::from(u128::from(v6) & mask);
            format!("{net}/{p}")
        }
    }
}

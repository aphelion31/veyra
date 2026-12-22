use std::collections::HashMap;
use std::io::Write as _;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::Path as AxumPath;
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, serve};
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

use crate::auth::{
    OrbitSsoTicket, TokenAuth, mint_token, sha256_hex, sign_orbit_sso_ticket,
    verify_orbit_sso_ticket,
};
use crate::cache::SqliteCache;
use crate::enrich::{
    CloudHostingIndex, EnrichConfig, EnrichEngine, GeoFeedIndex, Rir, classify_connection_type,
    classify_hosting_and_type, is_mobile_carrier, merge_u32, timezone_from_coords,
};
use crate::http::{AppState, Counters, LookupMode, build_router};
use crate::ip2loc::Ip2LocReader;
use crate::mmdb::{MmdbConfig, MmdbEngine, format_cidr};
use crate::model::{
    AsnInfo, CompanyInfo, HostingInfo, IpLocateResponse, IpRecord, PrivacyInfo, country_meta,
    ip_to_decimal, ip_version_of, is_bogon, parse_ip, public_ip,
};
use crate::rdap::{RdapClient, parse_rdap_abuse, parse_rdap_full};
use crate::updater::{
    UpdateFeed, UpdateSummary, Updater, UpdaterConfig, default_feeds, parse_hhmm, secs_until_daily,
};
use crate::upstream::IpLocateClient;

fn sample_locate(ip: &str) -> IpLocateResponse {
    let parsed = ip.parse::<IpAddr>().ok();
    IpLocateResponse {
        ip: ip.to_owned(),
        ip_version: parsed.map(ip_version_of),
        decimal: parsed.map(ip_to_decimal),
        hostname: None,
        country: Some("Indonesia".to_owned()),
        country_code: Some("ID".to_owned()),
        is_eu: false,
        city: Some("Surabaya".to_owned()),
        continent: Some("Asia".to_owned()),
        latitude: Some(-7.24917),
        longitude: Some(112.75083),
        time_zone: Some("Asia/Jakarta".to_owned()),
        postal_code: None,
        subdivision: Some("East Java".to_owned()),
        currency_code: Some("IDR".to_owned()),
        calling_code: Some("62".to_owned()),
        is_anycast: false,
        is_satellite: false,
        is_mobile: false,
        connection_type: Some("Hosting / Datacenter".to_owned()),
        asn: Some(AsnInfo {
            asn: Some("AS23693".to_owned()),
            route: Some("182.8.97.0/24".to_owned()),
            netname: Some("TELKOMSEL-ASN-ID".to_owned()),
            name: Some("PT. Telekomunikasi Selular".to_owned()),
            country_code: Some("ID".to_owned()),
            domain: Some("telkomsel.co.id".to_owned()),
            asn_type: Some("isp".to_owned()),
            rir: Some("APNIC".to_owned()),
        }),
        privacy: PrivacyInfo {
            is_hosting: true,
            ..PrivacyInfo::default()
        },
        company: Some(CompanyInfo {
            name: Some("PT. Telekomunikasi Selular".to_owned()),
            domain: Some("telkomsel.co.id".to_owned()),
            country_code: Some("ID".to_owned()),
            company_type: Some("isp".to_owned()),
        }),
        abuse: None,
        hosting: Some(HostingInfo {
            provider: Some("PT. Telekomunikasi Selular".to_owned()),
            ..HostingInfo::default()
        }),
    }
}

fn empty_state_with(
    dir: &TempDir,
    base_url: Option<String>,
    min_remaining: i64,
    mode: LookupMode,
) -> Arc<AppState> {
    let mmdb = Arc::new(MmdbEngine::open(MmdbConfig::default()));
    let enrich = Arc::new(EnrichEngine::open(EnrichConfig::default()));
    let cache = Arc::new(SqliteCache::open(&dir.path().join("cache.sqlite")).unwrap());
    let upstream = base_url.map(|url| {
        Arc::new(IpLocateClient::new(url, "test-token".to_owned(), 2000, min_remaining).unwrap())
    });

    Arc::new(AppState {
        mmdb,
        enrich,
        cache: Some(cache),
        pg: None,
        auth: Arc::new(TokenAuth::disabled()),
        require_ui_auth: false,
        orbit_sso_secret: None,
        orbit_master_url: None,
        sso_nonces: Default::default(),
        upstream,
        rdap: None,
        rdns: None,
        updater: None,
        cors_origin: "*".to_owned(),
        mode,
        cache_ttl_secs: 3600,
        counters: Counters::default(),
        rdap_inflight: Default::default(),
    })
}

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn body_text(resp: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn bogon_and_public_ip_classification() {
    for non_public in [
        "10.1.2.3",
        "127.0.0.1",
        "100.64.1.1",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "192.0.2.7",
        "198.18.0.1",
        "224.0.0.1",
        "::1",
        "::ffff:192.168.0.1",
        "fe80::1",
        "fc00::1",
        "2001:db8::1",
    ] {
        let parsed = parse_ip(non_public).expect(non_public);
        assert!(is_bogon(parsed), "expected bogon for {non_public}");
        assert_eq!(public_ip(non_public), None, "{non_public}");
    }

    for public in [
        "8.8.8.8",
        "182.8.97.70",
        "103.58.101.31",
        "2001:4860:4860::8888",
    ] {
        let parsed = parse_ip(public).expect(public);
        assert!(!is_bogon(parsed), "expected public for {public}");
        assert!(public_ip(public).is_some(), "{public}");
    }
    assert_eq!(parse_ip("not-an-ip"), None);
    assert_eq!(
        format_cidr("103.58.101.31".parse::<IpAddr>().unwrap(), 22),
        "103.58.100.0/22"
    );
}

#[test]
fn serializes_both_cit_geoip_and_iplocate_contracts() {
    let locate = sample_locate("182.8.97.70");
    let ip: IpAddr = "182.8.97.70".parse().unwrap();
    let rec = IpRecord::from_locate(locate.clone(), ip);
    let cit = rec.to_cit_geoip();

    assert_eq!(cit.country.as_deref(), Some("ID"));
    assert_eq!(cit.stateprov.as_deref(), Some("East Java"));
    assert_eq!(cit.city.as_deref(), Some("Surabaya"));
    assert_eq!(cit.latitude.as_deref(), Some("-7.24917"));
    assert_eq!(cit.longitude.as_deref(), Some("112.75083"));
    assert_eq!(cit.continent.as_deref(), Some("AS"));
    assert_eq!(cit.asn, Some(23693));
    assert_eq!(
        cit.asn_organization.as_deref(),
        Some("PT. Telekomunikasi Selular")
    );
    assert_eq!(cit.asn_network.as_deref(), Some("182.8.97.0/24"));

    let v = serde_json::to_value(&locate).unwrap();
    assert_eq!(v["country"], "Indonesia");
    assert_eq!(v["country_code"], "ID");
    assert_eq!(v["subdivision"], "East Java");
    assert_eq!(v["asn"]["asn"], "AS23693");
    assert_eq!(v["privacy"]["is_hosting"], true);
}

#[test]
fn parses_apnic_and_arin_rdap_abuse_contacts() {
    let apnic = json!({
        "startAddress": "103.58.100.0",
        "endAddress": "103.58.103.255",
        "country": "ID",
        "entities": [{
            "handle": "IRT-BIZNETGIO-ID",
            "roles": ["abuse"],
            "vcardArray": ["vcard", [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", "IRT-BIZNETGIO-ID"],
                ["adr", {"label": "PT Biznet Gio Nusantara\nJl. Jenderal Sudirman Kav.10-11\nJakarta Pusat"}, "text", ["","","","","","",""]],
                ["email", {}, "text", "noc@biznetgio.com"],
                ["email", {"pref": "1"}, "text", "abuse@biznetgio.com"]
            ]]
        }]
    });
    let parsed_apnic = parse_rdap_abuse(&apnic).unwrap();
    assert_eq!(parsed_apnic.name.as_deref(), Some("IRT-BIZNETGIO-ID"));
    assert_eq!(parsed_apnic.email.as_deref(), Some("abuse@biznetgio.com"));
    assert_eq!(parsed_apnic.country_code.as_deref(), Some("ID"));
    assert_eq!(
        parsed_apnic.network.as_deref(),
        Some("103.58.100.0 - 103.58.103.255")
    );
    assert!(
        parsed_apnic
            .address
            .unwrap()
            .contains("PT Biznet Gio Nusantara")
    );

    let arin = json!({
        "startAddress": "8.8.8.0",
        "endAddress": "8.8.8.255",
        "entities": [{
            "handle": "GOGL",
            "roles": ["registrant"],
            "entities": [{
                "handle": "ABUSE5250-ARIN",
                "roles": ["abuse"],
                "vcardArray": ["vcard", [
                    ["adr", {"label": "1600 Amphitheatre Parkway\nMountain View\nCA\n94043\nUnited States"}, "text", ["","","","","","",""]],
                    ["fn", {}, "text", "Abuse"],
                    ["email", {}, "text", "network-abuse@google.com"],
                    ["tel", {"type": ["work", "voice"]}, "text", "+1-650-253-0000"]
                ]]
            }]
        }]
    });
    let parsed_arin = parse_rdap_abuse(&arin).unwrap();
    assert_eq!(parsed_arin.name.as_deref(), Some("Abuse"));
    assert_eq!(
        parsed_arin.email.as_deref(),
        Some("network-abuse@google.com")
    );
    assert_eq!(parsed_arin.phone.as_deref(), Some("+1-650-253-0000"));
    assert_eq!(parsed_arin.network.as_deref(), Some("8.8.8.0 - 8.8.8.255"));
}

#[test]
fn enrich_classifier_and_range_merging() {
    assert_eq!(
        classify_hosting_and_type(
            Some("PT Biznet Gio Nusantara"),
            Some("biznetgio.com"),
            Some("isp"),
            false
        ),
        (true, Some("hosting"))
    );
    assert_eq!(
        classify_hosting_and_type(
            Some("PT. Telekomunikasi Selular"),
            Some("telkomsel.co.id"),
            Some("isp"),
            false
        ),
        (false, Some("isp"))
    );
    assert_eq!(
        classify_hosting_and_type(
            Some("BIZNET NETWORKS"),
            Some("biz.net.id"),
            Some("isp"),
            false
        ),
        (false, Some("isp"))
    );
    assert_eq!(
        merge_u32(vec![(10, 20), (21, 30), (40, 50), (45, 55)]),
        vec![(10, 30), (40, 55)]
    );

    // Offline tzf-rs timezone from (lat, lon)
    assert_eq!(
        timezone_from_coords(37.422, -122.085).as_deref(),
        Some("America/Los_Angeles")
    );
    assert_eq!(
        timezone_from_coords(-33.8688, 151.209).as_deref(),
        Some("Australia/Sydney")
    );
    assert_eq!(
        timezone_from_coords(-7.309, 112.7079).as_deref(),
        Some("Asia/Jakarta")
    );
    assert_eq!(
        timezone_from_coords(-8.1963, 114.945).as_deref(),
        Some("Asia/Makassar")
    );
}

#[test]
fn geofeed_longest_prefix_and_region_mapping() {
    let csv = "\
# comment
51.162.0.0/16,ID,ID-JB,Bandung,40111
51.162.208.0/21,ID,ID-JK,Jakarta,12950
203.0.113.0/24,SG,,,
2001:4860:4860::/48,US,US-CA,Mountain View,94043
";
    let gf = GeoFeedIndex::from_reader(std::io::Cursor::new(csv));

    let hit21 = gf.lookup("51.162.208.5".parse().unwrap()).unwrap();
    assert_eq!(hit21.city.as_deref(), Some("Jakarta"));
    assert_eq!(hit21.subdivision.as_deref(), Some("Jakarta"));
    assert_eq!(hit21.region_code.as_deref(), Some("ID-JK"));
    assert_eq!(hit21.postal_code.as_deref(), Some("12950"));

    let hit16 = gf.lookup("51.162.1.1".parse().unwrap()).unwrap();
    assert_eq!(hit16.city.as_deref(), Some("Bandung"));
    assert_eq!(hit16.subdivision.as_deref(), Some("West Java"));

    // Country-only rows are intentionally skipped
    assert_eq!(gf.lookup("203.0.113.10".parse().unwrap()), None);

    let hit_v6 = gf.lookup("2001:4860:4860::1".parse().unwrap()).unwrap();
    assert_eq!(hit_v6.city.as_deref(), Some("Mountain View"));
    assert_eq!(hit_v6.subdivision.as_deref(), Some("California"));
}

#[tokio::test]
async fn rdap_prefers_301_body_abuse_over_redirect_without_abuse() {
    let target_router = Router::new().route(
        "/idnic",
        get(|| async {
            Json(json!({
                "startAddress": "114.120.0.0",
                "endAddress": "114.126.255.255",
                "country": "ID",
                "entities": [{
                    "handle": "HT318-AP",
                    "roles": ["technical", "administrative"],
                    "vcardArray": ["vcard", [
                        ["fn", {}, "text", "Hostmaster Telkomsel"],
                        ["email", {}, "text", "hostmaster@telkomsel.co.id"]
                    ]]
                }]
            }))
        }),
    );
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        serve(target_listener, target_router).await.unwrap();
    });

    let redirect_router = Router::new().route(
        "/apnic",
        get(move || async move {
            let mut headers = HeaderMap::new();
            headers.insert(
                "location",
                HeaderValue::from_str(&format!("http://{target_addr}/idnic")).unwrap(),
            );
            (
                StatusCode::MOVED_PERMANENTLY,
                headers,
                Json(json!({
                    "startAddress": "114.120.0.0",
                    "endAddress": "114.127.255.255",
                    "country": "ID",
                    "entities": [{
                        "handle": "IRT-IDNIC-ID",
                        "roles": ["abuse"],
                        "vcardArray": ["vcard", [
                            ["fn", {}, "text", "IRT-IDNIC-ID"],
                            ["email", {}, "text", "abuse@idnic.net"]
                        ]]
                    }]
                })),
            )
        }),
    );
    let rdap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rdap_addr = rdap_listener.local_addr().unwrap();
    tokio::spawn(async move {
        serve(rdap_listener, redirect_router).await.unwrap();
    });

    let client = RdapClient::new(2000).unwrap();
    let abuse = client
        .lookup_abuse_url(&format!("http://{rdap_addr}/apnic"))
        .await
        .unwrap();
    assert_eq!(abuse.name.as_deref(), Some("IRT-IDNIC-ID"));
    assert_eq!(abuse.email.as_deref(), Some("abuse@idnic.net"));
}

#[tokio::test]
async fn cit_and_iplocate_routes_edge_cases() {
    let dir = TempDir::new().unwrap();
    let state = empty_state_with(&dir, None, 50, LookupMode::Hybrid);
    state
        .cache
        .as_ref()
        .unwrap()
        .put("8.8.8.8", &sample_locate("8.8.8.8"));
    let app = build_router(state);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/actuator/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        body_json(resp).await,
        json!({ "status": "UP", "version": env!("CARGO_PKG_VERSION") })
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/127.0.0.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/not-an-ip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(body_text(resp).await, "Invalid IP address given");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header("X-Geoip-Address", "8.8.8.8")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(resp.headers().get("x-geoip-country").unwrap(), "ID");
    assert_eq!(resp.headers().get("x-geoip-city").unwrap(), "Surabaya");
    assert_eq!(resp.headers().get("x-geoip-asn").unwrap(), "23693");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header("content-type", "application/json")
                .body(Body::from(r#"["8.8.8.8","127.0.0.1"]"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bulk = body_json(resp).await;
    assert!(bulk.get("8.8.8.8").is_some());
    assert!(bulk.get("127.0.0.1").is_none());

    let too_many = vec!["8.8.8.8"; 101];
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&too_many).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/lookup/127.0.0.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bog = body_json(resp).await;
    assert_eq!(bog["privacy"]["is_bogon"], true);
    assert!(bog["country"].is_null());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/lookup/not-an-ip")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(resp).await,
        json!({ "error": "Invalid IP address" })
    );
}

#[tokio::test]
async fn mock_upstream_caching_quota_guard_and_source_local() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let auth_ok = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);
    let auth_clone = Arc::clone(&auth_ok);

    let mock_router = Router::new().route(
        "/api/lookup/{ip}",
        get(move |AxumPath(ip): AxumPath<String>, headers: HeaderMap| {
            let hits = Arc::clone(&hits_clone);
            let auth = Arc::clone(&auth_clone);
            async move {
                let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                if headers.get("x-api-key").and_then(|v| v.to_str().ok()) == Some("test-token") {
                    auth.fetch_add(1, Ordering::SeqCst);
                }
                let mut out_headers = HeaderMap::new();
                let rem = if n == 1 { "40" } else { "39" };
                out_headers.insert("x-ratelimit-remaining", HeaderValue::from_static(rem));
                out_headers.insert("x-ratelimit-reset", HeaderValue::from_static("4102444800"));
                (out_headers, Json(sample_locate(&ip))).into_response()
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        serve(listener, mock_router).await.unwrap();
    });

    let dir = TempDir::new().unwrap();
    let state = empty_state_with(
        &dir,
        Some(format!("http://{mock_addr}")),
        50,
        LookupMode::Hybrid,
    );
    let app = build_router(Arc::clone(&state));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/182.8.97.70")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-veyra-source").unwrap(), "iplocate");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    assert_eq!(auth_ok.load(Ordering::SeqCst), 1);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/lookup/182.8.97.70")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get("x-veyra-source").unwrap(), "cache");
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/lookup/1.1.1.1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/182.8.97.70?source=local")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[test]
fn reads_real_downloaded_mmdbs_and_enrich_if_present() {
    let data_dir = Path::new("data");
    let merged = data_dir.join("Merged-IP.mmdb");
    let ip2loc_bin = data_dir.join("IP2LOCATION-LITE-DB11.BIN");
    let fallback_city = data_dir.join("dbip-city-lite.mmdb");
    let country = data_dir.join("ip-to-country.mmdb");
    let asn = data_dir.join("ip-to-asn.mmdb");
    let openasn = data_dir.join("openasn.mmdb");
    if !merged.exists()
        || !ip2loc_bin.exists()
        || !fallback_city.exists()
        || !country.exists()
        || !asn.exists()
        || !openasn.exists()
    {
        return;
    }

    // Direct Ip2LocReader check against real DB11.BIN
    let bin_reader = Ip2LocReader::open(&ip2loc_bin).unwrap();
    let g_bin = bin_reader.lookup("8.8.8.8".parse().unwrap()).unwrap();
    assert_eq!(g_bin.city.as_deref(), Some("Mountain View"));
    assert_eq!(g_bin.region.as_deref(), Some("California"));
    assert_eq!(g_bin.postal_code.as_deref(), Some("94043"));
    let biz_bin = bin_reader.lookup("182.253.100.1".parse().unwrap()).unwrap();
    assert_eq!(biz_bin.city.as_deref(), Some("Denpasar"));
    assert_eq!(biz_bin.region.as_deref(), Some("Bali"));
    assert_eq!(biz_bin.postal_code.as_deref(), Some("80236"));
    let xl_bin = bin_reader.lookup("112.215.100.1".parse().unwrap()).unwrap();
    assert_eq!(xl_bin.city.as_deref(), Some("Jakarta"));
    assert_eq!(xl_bin.region.as_deref(), Some("Jakarta"));

    let engine = MmdbEngine::open(MmdbConfig {
        city_path: Some(merged),
        ip2loc_bin_path: Some(ip2loc_bin),
        ip2location_path: None,
        fallback_city_path: Some(fallback_city),
        country_path: Some(country),
        asn_path: Some(asn),
        openasn_path: Some(openasn),
        isp_path: None,
    });
    let enrich = EnrichEngine::open(EnrichConfig {
        icloud_relay_path: Some(data_dir.join("icloud-relay.csv")),
        ipsum_path: Some(data_dir.join("ipsum-l2.txt")),
        iana_asn1_path: Some(data_dir.join("iana-asn-1.csv")),
        iana_asn2_path: Some(data_dir.join("iana-asn-2.csv")),
        geofeed_path: Some(data_dir.join("geofeeds.csv")),
        starlink_path: Some(data_dir.join("starlink-geofeed.csv")),
        tor_exits_path: Some(data_dir.join("tor-exits.txt")),
        spamhaus_v4_path: Some(data_dir.join("spamhaus-drop.txt")),
        spamhaus_v6_path: Some(data_dir.join("spamhaus-dropv6.txt")),
        states_csv_path: Some(data_dir.join("states.csv")),
        open_proxies_path: Some(data_dir.join("open-proxies.txt")),
        firehol_l2_path: Some(data_dir.join("firehol-l2.netset")),
        blocklist_de_path: Some(data_dir.join("blocklist-de.txt")),
        aws_ip_ranges_path: Some(data_dir.join("aws-ip-ranges.json")),
        gcp_ip_ranges_path: Some(data_dir.join("gcp-cloud.json")),
        gcp_goog_ranges_path: Some(data_dir.join("gcp-goog.json")),
        azure_v4_path: Some(data_dir.join("azure-servicetags.json")),
        azure_v6_path: Some(data_dir.join("azure-v6.txt")),
        cloudflare_v4_path: Some(data_dir.join("cloudflare-v4.txt")),
        cloudflare_v6_path: Some(data_dir.join("cloudflare-v6.txt")),
        fastly_ranges_path: Some(data_dir.join("fastly.json")),
        github_meta_path: Some(data_dir.join("github-meta.json")),
        oracle_ranges_path: Some(data_dir.join("oracle-ranges.json")),
        digitalocean_csv_path: Some(data_dir.join("digitalocean.csv")),
        linode_csv_path: Some(data_dir.join("linode.csv")),
        vultr_json_path: Some(data_dir.join("vultr.csv")),
        hetzner_v4_path: Some(data_dir.join("hetzner-v4.txt")),
    });

    let st = engine.status();
    assert!(
        st.city_loaded
            && st.ip2location_bin_loaded
            && st.fallback_city_loaded
            && st.country_loaded
            && st.asn_loaded
            && st.openasn_loaded
    );

    // 1. User Telkomsel IP -> Surabaya + isp + APNIC
    let rec = engine
        .lookup("182.8.97.70".parse().unwrap(), &enrich)
        .unwrap();
    assert_eq!(rec.locate.city.as_deref(), Some("Surabaya"));
    assert_eq!(
        rec.locate.asn.as_ref().unwrap().asn_type.as_deref(),
        Some("isp")
    );
    assert_eq!(
        rec.locate.asn.as_ref().unwrap().rir.as_deref(),
        Some("APNIC")
    );
    assert!(!rec.locate.privacy.is_hosting);

    // 1b. Dynamic Telkomsel Surabaya IP (110.139.29.146): 2-of-3 DB consensus overrides Merged-IP Jakarta fallback
    let sby_telkom = engine
        .lookup("110.139.29.146".parse().unwrap(), &enrich)
        .unwrap();
    assert_eq!(sby_telkom.locate.city.as_deref(), Some("Surabaya"));
    assert_eq!(sby_telkom.locate.subdivision.as_deref(), Some("East Java"));

    // 2. Biznet Gio VPS IP -> Bogor + hosting + APNIC + is_hosting=true
    let vps = engine
        .lookup("103.58.101.31".parse().unwrap(), &enrich)
        .unwrap();
    assert_eq!(vps.locate.city.as_deref(), Some("Bogor"));
    assert!(vps.locate.privacy.is_hosting);
    assert_eq!(
        vps.locate.asn.as_ref().unwrap().asn_type.as_deref(),
        Some("hosting")
    );
    assert_eq!(
        vps.locate.asn.as_ref().unwrap().rir.as_deref(),
        Some("APNIC")
    );

    // 3. Previously null IPv4 cities (8.8.8.8, 112.215.100.1, 182.253.100.1) MUST now have city!
    for ip in ["8.8.8.8", "112.215.100.1", "182.253.100.1"] {
        let r = engine.lookup(ip.parse().unwrap(), &enrich).unwrap();
        assert!(r.locate.city.is_some(), "expected non-null city for {ip}");
    }

    // Anycast IPv6 2001:4860:4860::8888: keeps consistent country="US" (refuses contradictory CA/Montreal)
    let v6 = engine
        .lookup("2001:4860:4860::8888".parse().unwrap(), &enrich)
        .unwrap();
    assert_eq!(v6.locate.country_code.as_deref(), Some("US"));
    assert_eq!(v6.asn_number, Some(15169));
    assert_eq!(v6.locate.asn.as_ref().unwrap().rir.as_deref(), Some("ARIN"));
    assert!(v6.locate.privacy.is_hosting);

    let g = engine.lookup("8.8.8.8".parse().unwrap(), &enrich).unwrap();
    assert_eq!(g.locate.city.as_deref(), Some("Mountain View"));
    assert_eq!(g.locate.postal_code.as_deref(), Some("94043"));
    assert_eq!(g.locate.time_zone.as_deref(), Some("America/Los_Angeles"));
    assert_eq!(g.locate.asn.as_ref().unwrap().rir.as_deref(), Some("ARIN"));
    assert!(g.locate.privacy.is_hosting);

    let biz = engine
        .lookup("182.253.100.1".parse().unwrap(), &enrich)
        .unwrap();
    assert_eq!(biz.locate.city.as_deref(), Some("Denpasar"));
    assert_eq!(biz.locate.subdivision.as_deref(), Some("Bali"));
    assert_eq!(biz.locate.time_zone.as_deref(), Some("Asia/Makassar"));

    let cf = engine.lookup("1.1.1.1".parse().unwrap(), &enrich).unwrap();
    assert_eq!(cf.locate.city.as_deref(), Some("Sydney"));
    assert_eq!(cf.locate.time_zone.as_deref(), Some("Australia/Sydney"));

    // 4. Verify all enrichment datasets + 250-country table loaded cleanly
    let est = enrich.status();
    assert!(est.icloud_relay_v4_ranges > 0);
    assert!(est.abuser_ips > 100);
    assert!(est.iana_asn_ranges > 100);
    if data_dir.join("geofeeds.csv").exists() {
        assert!(est.geofeed_v4_entries > 10000);
    }
    if data_dir.join("starlink-geofeed.csv").exists() {
        assert!(est.starlink_entries > 100);
        let sl = engine
            .lookup("103.228.240.1".parse().unwrap(), &enrich)
            .unwrap();
        assert!(sl.locate.is_satellite);
        assert_eq!(sl.locate.city.as_deref(), Some("Jakarta"));
        assert_eq!(
            sl.locate.asn.as_ref().unwrap().asn_type.as_deref(),
            Some("isp")
        );
        assert_eq!(
            sl.locate.company.as_ref().unwrap().company_type.as_deref(),
            Some("isp")
        );
        assert_eq!(sl.locate.connection_type.as_deref(), Some("Satellite"));
    }

    // Verify clean cloud/DNS/CDN IPs have NO false-positive is_proxy / is_anonymous
    for clean_ip in [
        "8.8.8.8",
        "1.1.1.1",
        "3.5.140.2",
        "20.112.250.133",
        "2606:4700:4700::1111",
        "172.224.224.1",
    ] {
        let r = engine.lookup(clean_ip.parse().unwrap(), &enrich).unwrap();
        assert!(
            !r.locate.privacy.is_proxy,
            "unexpected is_proxy=true for {clean_ip}"
        );
        assert!(
            !r.locate.privacy.is_anonymous,
            "unexpected is_anonymous=true for {clean_ip}"
        );
        assert!(
            r.locate.privacy.is_hosting,
            "expected is_hosting=true for {clean_ip}"
        );
    }

    // Verify cloud hosting attribution from official feeds + OpenASN fallback
    if data_dir.join("aws-ip-ranges.json").exists() {
        let aws = engine
            .lookup("3.5.140.2".parse().unwrap(), &enrich)
            .unwrap();
        let h = aws.locate.hosting.as_ref().unwrap();
        assert_eq!(h.provider.as_deref(), Some("Amazon Web Services"));
        assert_eq!(h.region.as_deref(), Some("ap-northeast-2"));
        assert_eq!(aws.locate.ip_version, Some(4));
        assert_eq!(aws.locate.decimal.as_deref(), Some("50695170"));
    }
    if data_dir.join("azure-servicetags.json").exists() {
        let az = engine
            .lookup("20.112.250.133".parse().unwrap(), &enrich)
            .unwrap();
        let h = az.locate.hosting.as_ref().unwrap();
        assert_eq!(h.provider.as_deref(), Some("Microsoft Azure"));
        assert_eq!(h.region.as_deref(), Some("centralus"));
    }
    if data_dir.join("cloudflare-v6.txt").exists() {
        let cf6 = engine
            .lookup("2606:4700:4700::1111".parse().unwrap(), &enrich)
            .unwrap();
        assert_eq!(
            cf6.locate.hosting.as_ref().unwrap().provider.as_deref(),
            Some("Cloudflare")
        );
        assert_eq!(cf6.locate.ip_version, Some(6));
    }
    assert_eq!(
        vps.locate.hosting.as_ref().unwrap().provider.as_deref(),
        Some("PT Biznet Gio Nusantara")
    );
    assert!(rec.locate.is_mobile);
    assert_eq!(rec.locate.connection_type.as_deref(), Some("Mobile"));
    assert!(!sby_telkom.locate.is_mobile);
    assert_eq!(
        sby_telkom.locate.connection_type.as_deref(),
        Some("Residential / ISP")
    );
    if data_dir.join("firehol-l2.netset").exists() {
        let tor = engine
            .lookup("185.220.101.1".parse().unwrap(), &enrich)
            .unwrap();
        assert!(tor.locate.privacy.is_abuser);
        assert!(tor.locate.privacy.is_tor);
        assert!(tor.locate.privacy.is_anonymous);
    }
    if data_dir.join("tor-exits.txt").exists() {
        assert!(est.tor_exit_ips > 100);
    }
    if data_dir.join("spamhaus-drop.txt").exists() {
        assert!(est.spamhaus_v4_ranges > 50);
    }
    if data_dir.join("states.csv").exists() {
        assert!(est.iso_subdivisions > 1000);
    }
    assert_eq!(enrich.lookup_rir(Some(133800), None), Some(Rir::Apnic));
    assert_eq!(enrich.lookup_rir(Some(15169), None), Some(Rir::Arin));
}

#[test]
fn full_250_countries_metadata() {
    for (code, cur, call, eu) in [
        ("ID", "IDR", "62", false),
        ("US", "USD", "1", false),
        ("DE", "EUR", "49", true),
        ("NG", "NGN", "234", false),
        ("PK", "PKR", "92", false),
        ("EG", "EGP", "20", false),
        ("CL", "CLP", "56", false),
    ] {
        let meta = country_meta(code).expect(code);
        assert_eq!(meta.currency_code, cur, "{code}");
        assert_eq!(meta.calling_code, call, "{code}");
        assert_eq!(meta.is_eu, eu, "{code}");
    }
}

#[tokio::test]
async fn single_field_cors_jsonp_metrics_ui_and_16_scheduled_feeds() {
    let dir = TempDir::new().unwrap();
    let state = empty_state_with(&dir, None, 50, LookupMode::Hybrid);
    state
        .cache
        .as_ref()
        .unwrap()
        .put("8.8.8.8", &sample_locate("8.8.8.8"));
    let app = build_router(state);

    // Single-field API
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/lookup/8.8.8.8/city")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_text(resp).await, "Surabaya");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/lookup/8.8.8.8/unknown_field")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // JSONP callback (valid vs invalid XSS attempt)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/lookup/8.8.8.8?callback=onIpReady")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let js = body_text(resp).await;
    assert!(js.starts_with("/**/onIpReady({"));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/lookup/8.8.8.8?callback=alert(1)")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(body_text(resp).await.starts_with('{'));

    // CORS preflight
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/api/lookup/8.8.8.8")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    assert_eq!(
        resp.headers().get("access-control-allow-origin").unwrap(),
        "*"
    );

    // Prometheus metrics
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_text(resp).await.contains("veyra_requests_total"));

    // Web UI vs API root 404 parity
    let resp = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header("accept", "text/html")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_text(resp).await.contains("Veyra"));

    // Verify default_feeds schedules all 16 feeds
    let mmdb_cfg = MmdbConfig {
        city_path: Some("a".into()),
        ip2loc_bin_path: Some("b".into()),
        ip2location_path: None,
        fallback_city_path: Some("c".into()),
        country_path: Some("d".into()),
        asn_path: Some("e".into()),
        openasn_path: Some("f".into()),
        isp_path: None,
    };
    let enrich_cfg = EnrichConfig {
        icloud_relay_path: Some("1".into()),
        ipsum_path: Some("2".into()),
        tor_exits_path: Some("3".into()),
        spamhaus_v4_path: Some("4".into()),
        spamhaus_v6_path: Some("5".into()),
        iana_asn1_path: Some("6".into()),
        iana_asn2_path: Some("7".into()),
        geofeed_path: Some("8".into()),
        starlink_path: Some("9".into()),
        states_csv_path: Some("10".into()),
        open_proxies_path: Some("11".into()),
        firehol_l2_path: Some("12".into()),
        blocklist_de_path: Some("13".into()),
        aws_ip_ranges_path: Some("14".into()),
        gcp_ip_ranges_path: Some("15".into()),
        gcp_goog_ranges_path: Some("16".into()),
        azure_v4_path: Some("17".into()),
        azure_v6_path: Some("18".into()),
        cloudflare_v4_path: Some("19".into()),
        cloudflare_v6_path: Some("20".into()),
        fastly_ranges_path: Some("21".into()),
        github_meta_path: Some("22".into()),
        oracle_ranges_path: Some("23".into()),
        digitalocean_csv_path: Some("24".into()),
        linode_csv_path: Some("25".into()),
        vultr_json_path: Some("26".into()),
        hetzner_v4_path: Some("27".into()),
    };
    assert_eq!(default_feeds(&mmdb_cfg, &enrich_cfg, false).len(), 33);
}

#[test]
fn updater_daily_schedule_math() {
    assert_eq!(parse_hhmm("00:01"), (0, 1));
    assert_eq!(parse_hhmm("23:59"), (23, 59));
    assert_eq!(parse_hhmm("bad"), (0, 1));

    let wib: i64 = 7 * 3600;
    let base_utc_midnight: u64 = 20_791 * 86_400;
    let wib_23_59_30 = base_utc_midnight + (23 * 3600 + 59 * 60 + 30) - (wib as u64);
    assert_eq!(secs_until_daily(wib_23_59_30, 0, 1, wib), 90);

    let wib_00_01_00 = base_utc_midnight + 60 - (wib as u64);
    assert_eq!(secs_until_daily(wib_00_01_00, 0, 1, wib), 86_400);

    let wib_20_46_00 = base_utc_midnight + (20 * 3600 + 46 * 60) - (wib as u64);
    assert_eq!(
        secs_until_daily(wib_20_46_00, 0, 1, wib),
        3 * 3600 + 15 * 60
    );

    // UTC+0 sanity check: 23:50:00 -> 00:01:00 = 11 minutes
    assert_eq!(
        secs_until_daily(base_utc_midnight + 23 * 3600 + 50 * 60, 0, 1, 0),
        11 * 60
    );
}

#[tokio::test]
async fn updater_streams_plain_and_gzip_with_etag_304_and_size_guard() {
    let plain_payload = "1.2.3.0/24,ID,ID-JK,Jakarta,12950\n".repeat(3);
    let gz_raw = "dbip-city-ok-".repeat(8);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(gz_raw.as_bytes()).unwrap();
    let gz_bytes = encoder.finish().unwrap();

    let plain_clone = plain_payload.clone();
    let gz_clone = gz_bytes.clone();

    let mock_router = Router::new()
        .route(
            "/plain.txt",
            get(move |headers: HeaderMap| {
                let body = plain_clone.clone();
                async move {
                    if headers.get("if-none-match").and_then(|v| v.to_str().ok()) == Some("\"v1\"")
                    {
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    let mut out = HeaderMap::new();
                    out.insert("etag", HeaderValue::from_static("\"v1\""));
                    (out, body).into_response()
                }
            }),
        )
        .route(
            "/db.gz",
            get(move |headers: HeaderMap| {
                let body = gz_clone.clone();
                async move {
                    if headers.get("if-none-match").and_then(|v| v.to_str().ok()) == Some("\"gz1\"")
                    {
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    let mut out = HeaderMap::new();
                    out.insert("etag", HeaderValue::from_static("\"gz1\""));
                    (out, body).into_response()
                }
            }),
        )
        .route("/tiny.bin", get(|| async { "small" }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        serve(listener, mock_router).await.unwrap();
    });

    let dir = TempDir::new().unwrap();
    let plain_dest = dir.path().join("plain.txt");
    let gz_dest = dir.path().join("db.mmdb");
    let tiny_dest = dir.path().join("tiny.bin");
    let existing_good = b"preserve-existing-good-database-contents-over-tiny-response";
    std::fs::write(&tiny_dest, existing_good).unwrap();

    let mmdb = Arc::new(MmdbEngine::open(MmdbConfig::default()));
    let enrich = Arc::new(EnrichEngine::open(EnrichConfig::default()));
    let updater = Updater::new(
        UpdaterConfig {
            enabled: true,
            hour: 0,
            minute: 1,
            tz_offset_hours: 7,
            run_on_boot: false,
            meta_path: dir.path().join(".feed-meta.json"),
            feeds: vec![
                UpdateFeed {
                    name: "plain",
                    url: format!("http://{addr}/plain.txt"),
                    dest: plain_dest.clone(),
                    min_bytes: 20,
                    gzip: false,
                },
                UpdateFeed {
                    name: "gzdb",
                    url: format!("http://{addr}/db.gz"),
                    dest: gz_dest.clone(),
                    min_bytes: 20,
                    gzip: true,
                },
                UpdateFeed {
                    name: "tiny",
                    url: format!("http://{addr}/tiny.bin"),
                    dest: tiny_dest.clone(),
                    min_bytes: 50,
                    gzip: false,
                },
            ],
        },
        mmdb,
        enrich,
        None,
        0,
    )
    .unwrap();

    let sum1 = updater.run_once().await;
    assert_eq!(
        sum1,
        UpdateSummary {
            updated: 2,
            skipped_304: 0,
            failed: 1,
        }
    );
    assert_eq!(std::fs::read_to_string(&plain_dest).unwrap(), plain_payload);
    assert_eq!(std::fs::read_to_string(&gz_dest).unwrap(), gz_raw);
    assert_eq!(std::fs::read(&tiny_dest).unwrap(), existing_good);

    let sum2 = updater.run_once().await;
    assert_eq!(
        sum2,
        UpdateSummary {
            updated: 0,
            skipped_304: 2,
            failed: 1,
        }
    );
}

#[test]
fn sqlite_cache_prunes_expired_rows_and_preserves_fresh() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("prune.sqlite");
    let cache = SqliteCache::open(&db_path).unwrap();

    cache.put("8.8.8.8", &sample_locate("8.8.8.8"));
    cache.put("1.1.1.1", &sample_locate("1.1.1.1"));
    cache.put_rdap("8.8.8.0/24", &None);
    cache.put_rdap("1.1.1.0/24", &None);

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute(
        "UPDATE ip_cache SET fetched_at = 1 WHERE ip = '8.8.8.8'",
        [],
    )
    .unwrap();
    conn.execute(
        "UPDATE rdap_cache SET fetched_at = 1 WHERE net_key = '8.8.8.0/24'",
        [],
    )
    .unwrap();
    drop(conn);

    let pruned = cache.prune_expired(3600);
    assert_eq!(pruned, (1, 1));
    assert_eq!(cache.count(), 1);
    assert_eq!(cache.rdap_count(), 1);
    assert!(cache.get("8.8.8.8", 3600).is_none());
    assert!(cache.get("1.1.1.1", 3600).is_some());
    assert!(cache.get_rdap("8.8.8.0/24", 3600).is_none());
    assert!(cache.get_rdap("1.1.1.0/24", 3600).is_some());
}

#[tokio::test]
async fn bulk_deduplicates_ips_and_invalid_single_field_skips_resolve() {
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&upstream_hits);

    let mock_router = Router::new().route(
        "/api/lookup/{ip}",
        get(move |AxumPath(ip): AxumPath<String>| {
            let hits = Arc::clone(&hits_clone);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                Json(sample_locate(&ip)).into_response()
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        serve(listener, mock_router).await.unwrap();
    });

    let dir = TempDir::new().unwrap();
    let state = empty_state_with(
        &dir,
        Some(format!("http://{mock_addr}")),
        50,
        LookupMode::Hybrid,
    );
    let app = build_router(Arc::clone(&state));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/lookup")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"["8.8.8.8","8.8.8.8"," 8.8.8.8 ","127.0.0.1"]"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bulk = body_json(resp).await;
    assert!(bulk.get("8.8.8.8").is_some());
    assert_eq!(bulk["127.0.0.1"]["privacy"]["is_bogon"], true);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

    let reqs_before = state.counters.requests_total.load(Ordering::Relaxed);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/lookup/1.1.1.1/not_a_real_field")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        state.counters.requests_total.load(Ordering::Relaxed),
        reqs_before
    );
}

#[tokio::test]
async fn cit_routes_and_non_abuse_fields_never_call_rdap() {
    let data_dir = Path::new("data");
    let merged = data_dir.join("Merged-IP.mmdb");
    let asn = data_dir.join("ip-to-asn.mmdb");
    if !merged.exists() || !asn.exists() {
        return;
    }

    let dir = TempDir::new().unwrap();
    let mmdb = Arc::new(MmdbEngine::open(MmdbConfig {
        city_path: Some(merged),
        asn_path: Some(asn),
        ..MmdbConfig::default()
    }));
    let enrich = Arc::new(EnrichEngine::open(EnrichConfig::default()));
    let cache = Arc::new(SqliteCache::open(&dir.path().join("cache.sqlite")).unwrap());
    let rdap = Arc::new(RdapClient::new(1500).unwrap());

    let state = Arc::new(AppState {
        mmdb,
        enrich,
        cache: Some(cache),
        pg: None,
        auth: Arc::new(TokenAuth::disabled()),
        require_ui_auth: false,
        orbit_sso_secret: None,
        orbit_master_url: None,
        sso_nonces: Default::default(),
        upstream: None,
        rdap: Some(rdap),
        rdns: None,
        updater: None,
        cors_origin: "*".to_owned(),
        mode: LookupMode::Local,
        cache_ttl_secs: 3600,
        counters: Counters::default(),
        rdap_inflight: Default::default(),
    });
    let app = build_router(Arc::clone(&state));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/182.8.97.70")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header("X-Geoip-Address", "182.8.97.70")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header("content-type", "application/json")
                .body(Body::from(r#"["182.8.97.70","182.8.97.70"]"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/lookup/182.8.97.70/city")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(state.counters.hits_rdap_live.load(Ordering::Relaxed), 0);
}

#[test]
fn sha256_and_never_expired_sqlite_tokens_work() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    let dir = TempDir::new().unwrap();
    let cache = Arc::new(SqliteCache::open(&dir.path().join("tok.sqlite")).unwrap());
    let (raw, prefix, hash) = mint_token().unwrap();
    assert!(raw.starts_with("veyra_k_"));
    assert_eq!(raw.len(), 72);
    cache
        .insert_token("circleit-compro", &prefix, &hash)
        .unwrap();

    let auth = TokenAuth::new(true, false, "", Some(Arc::clone(&cache)));
    assert!(auth.verify(&raw));
    assert!(!auth.verify("veyra_k_wrong"));
    assert_eq!(cache.list_tokens().len(), 1);
    assert_eq!(cache.revoke_token("circleit-compro").unwrap(), 1);
    assert!(!auth.verify(&raw));
}

#[tokio::test]
async fn api_key_middleware_protects_endpoints_and_allows_health_and_cit_exempt() {
    let dir = TempDir::new().unwrap();
    let mmdb = Arc::new(MmdbEngine::open(MmdbConfig::default()));
    let enrich = Arc::new(EnrichEngine::open(EnrichConfig::default()));
    let cache = Arc::new(SqliteCache::open(&dir.path().join("auth.sqlite")).unwrap());
    cache.put("8.8.8.8", &sample_locate("8.8.8.8"));
    let (raw, prefix, hash) = mint_token().unwrap();
    cache.insert_token("hrissimagro", &prefix, &hash).unwrap();

    let auth = Arc::new(TokenAuth::new(true, true, "", Some(Arc::clone(&cache))));
    let state = Arc::new(AppState {
        mmdb,
        enrich,
        cache: Some(cache),
        pg: None,
        auth,
        require_ui_auth: false,
        orbit_sso_secret: None,
        orbit_master_url: None,
        sso_nonces: Default::default(),
        upstream: None,
        rdap: None,
        rdns: None,
        updater: None,
        cors_origin: "*".to_owned(),
        mode: LookupMode::Hybrid,
        cache_ttl_secs: 3600,
        counters: Counters::default(),
        rdap_inflight: Default::default(),
    });
    let app = build_router(state);

    // Health, readiness, UI, and brand assets remain accessible without token
    for public_path in [
        "/health",
        "/ready",
        "/actuator/health",
        "/ui",
        "/brand/mark.svg",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(public_path)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "path={public_path}");
    }

    // Protected IPLocate & stats endpoints reject unauthenticated callers
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/lookup/8.8.8.8")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/stats")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Valid token works via X-API-Key, Bearer, and ?apikey=
    for req in [
        Request::builder()
            .uri("/api/lookup/8.8.8.8")
            .header("X-API-Key", raw.as_str())
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .uri("/api/lookup/8.8.8.8")
            .header("Authorization", format!("Bearer {raw}"))
            .body(Body::empty())
            .unwrap(),
        Request::builder()
            .uri(format!("/api/lookup/8.8.8.8?apikey={raw}"))
            .body(Body::empty())
            .unwrap(),
    ] {
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // AUTH_EXEMPT_CIT_ROUTES=true preserves legacy cit-geoip callers without API key header
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/8.8.8.8")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Requests arriving via external nginx proxy cannot bypass API key via CIT route exemption
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/8.8.8.8")
                .header("X-Veyra-Proxy", "external")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn orbit_sso_ticket_roundtrip_tamper_expiry_and_replay() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let secret = "shared-sso-test-secret";
    let claims = OrbitSsoTicket {
        email: "admin@circleit.dev".to_owned(),
        name: "Orbit SuperAdmin".to_owned(),
        role: "superadmin".to_owned(),
        exp: now + 60,
        nonce: "nonce-123".to_owned(),
    };
    let ticket = sign_orbit_sso_ticket(secret, &claims).unwrap();
    let nonces = Mutex::new(HashMap::new());

    assert!(verify_orbit_sso_ticket("wrong-secret", &ticket, now, &nonces).is_none());
    let tampered = format!("{ticket}0");
    assert!(verify_orbit_sso_ticket(secret, &tampered, now, &nonces).is_none());

    let parsed = verify_orbit_sso_ticket(secret, &ticket, now, &nonces).expect("valid ticket");
    assert_eq!(parsed.email, "admin@circleit.dev");
    // Replaying the same nonce must fail
    assert!(verify_orbit_sso_ticket(secret, &ticket, now, &nonces).is_none());

    let non_sa = sign_orbit_sso_ticket(
        secret,
        &OrbitSsoTicket {
            role: "user".to_owned(),
            nonce: "nonce-user".to_owned(),
            ..claims.clone()
        },
    )
    .unwrap();
    assert!(verify_orbit_sso_ticket(secret, &non_sa, now, &nonces).is_none());

    let expired = sign_orbit_sso_ticket(
        secret,
        &OrbitSsoTicket {
            exp: now - 5,
            nonce: "nonce-exp".to_owned(),
            ..claims
        },
    )
    .unwrap();
    assert!(verify_orbit_sso_ticket(secret, &expired, now, &nonces).is_none());
}

#[tokio::test]
async fn ui_auth_redirects_unauthenticated_to_login_and_health_exposes_version() {
    let dir = TempDir::new().unwrap();
    let mmdb = Arc::new(MmdbEngine::open(MmdbConfig::default()));
    let enrich = Arc::new(EnrichEngine::open(EnrichConfig::default()));
    let cache = Arc::new(SqliteCache::open(&dir.path().join("ui-auth.sqlite")).unwrap());
    let state = Arc::new(AppState {
        mmdb,
        enrich,
        cache: Some(cache),
        pg: None,
        auth: Arc::new(TokenAuth::disabled()),
        require_ui_auth: true,
        orbit_sso_secret: Some("sso-proxy-secret".to_owned()),
        orbit_master_url: None,
        sso_nonces: Default::default(),
        upstream: None,
        rdap: None,
        rdns: None,
        updater: None,
        cors_origin: "*".to_owned(),
        mode: LookupMode::Local,
        cache_ttl_secs: 3600,
        counters: Counters::default(),
        rdap_inflight: Default::default(),
    });
    let app = build_router(state);

    let ui_resp = app
        .clone()
        .oneshot(Request::builder().uri("/ui").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ui_resp.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        ui_resp.headers().get("location").unwrap().to_str().unwrap(),
        "/login"
    );

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let ticket = sign_orbit_sso_ticket(
        "sso-proxy-secret",
        &OrbitSsoTicket {
            email: "admin@circleit.dev".to_owned(),
            name: "Orbit Admin".to_owned(),
            role: "superadmin".to_owned(),
            exp: now + 60,
            nonce: "proxy-nonce-1".to_owned(),
        },
    )
    .unwrap();

    // Internal Orbit reverse proxy header unlocks /ui and /api/auth/me
    let sso_ui = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui")
                .header("X-Orbit-SuperAdmin", ticket.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sso_ui.status(), StatusCode::OK);

    let sso_me = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/me")
                .header("X-Orbit-SuperAdmin", ticket.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sso_me.status(), StatusCode::OK);
    let me_json = body_json(sso_me).await;
    assert_eq!(me_json["role"], "superadmin");
    assert_eq!(me_json["email"], "admin@circleit.dev");

    // External proxy requests MUST ignore X-Orbit-SuperAdmin header
    let blocked_ui = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ui")
                .header("X-Veyra-Proxy", "external")
                .header("X-Orbit-SuperAdmin", ticket.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(blocked_ui.status(), StatusCode::SEE_OTHER);

    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/login")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);

    let health_resp = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let h = body_json(health_resp).await;
    assert_eq!(h["status"], "UP");
    assert_eq!(h["version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn ui_header_omits_redundant_orbit_back_button() {
    let html = include_str!("ui.html");
    assert!(!html.contains("orbitBackLink"));
    assert!(!html.contains("← Orbit"));
}

#[test]
fn ui_loads_vendored_inkfolk_by_relative_url() {
    // Relative so it resolves under Orbit's /tools/veyra/ prefix as well as at the root.
    let html = include_str!("ui.html");
    assert!(html.contains(r#"<script src="assets/vendor/inkfolk.min.js"></script>"#));
    assert!(!html.contains("ink-folk.vercel.app"));
    assert!(include_str!("../assets/vendor/inkfolk.min.js").contains("createAvatarDataUri"));
}

#[tokio::test]
async fn rdap_follows_referral_past_stub_ranks_abuse_email_and_extracts_org() {
    let apnic_router = Router::new().route(
        "/apnic/1.1.1.1",
        get(|| async {
            Json(json!({
                "name": "APNIC-LABS",
                "country": "AU",
                "startAddress": "1.1.1.0",
                "endAddress": "1.1.1.255",
                "entities": [
                    {
                        "handle": "ORG-ARAD1-AP",
                        "roles": ["registrant"],
                        "vcardArray": ["vcard", [
                            ["kind", {}, "text", "org"],
                            ["fn", {}, "text", "APNIC Research and Development"]
                        ]]
                    },
                    {
                        "handle": "IRT-APNICRANDNET-AU",
                        "roles": ["abuse"],
                        "vcardArray": ["vcard", [
                            ["fn", {}, "text", "IRT-APNICRANDNET-AU"],
                            ["email", {}, "text", "helpdesk@apnic.net"]
                        ]]
                    }
                ]
            }))
        }),
    );
    let apnic_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let apnic_addr = apnic_listener.local_addr().unwrap();
    tokio::spawn(async move {
        serve(apnic_listener, apnic_router).await.unwrap();
    });

    let arin_router = Router::new().route(
        "/arin/1.1.1.1",
        get(move || async move {
            let mut headers = HeaderMap::new();
            headers.insert(
                "location",
                HeaderValue::from_str(&format!("http://{apnic_addr}/apnic/1.1.1.1")).unwrap(),
            );
            (
                StatusCode::MOVED_PERMANENTLY,
                headers,
                Json(json!({
                    "entities": [{
                        "handle": "IRT-APNICRANDNET-AU",
                        "roles": ["abuse"],
                        "vcardArray": ["vcard", [
                            ["fn", {}, "text", "IRT-APNICRANDNET-AU"],
                            ["email", {}, "text", "search-apnic-not-arin@apnic.net"]
                        ]]
                    }]
                })),
            )
        }),
    );
    let arin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let arin_addr = arin_listener.local_addr().unwrap();
    tokio::spawn(async move {
        serve(arin_listener, arin_router).await.unwrap();
    });

    let client = RdapClient::new(2000).unwrap();
    let res = client
        .lookup_url_full(&format!("http://{arin_addr}/arin/1.1.1.1"))
        .await;
    assert_eq!(
        res.abuse.as_ref().and_then(|a| a.email.as_deref()),
        Some("helpdesk@apnic.net")
    );
    assert_eq!(
        res.company_name.as_deref(),
        Some("APNIC Research and Development")
    );
    assert_eq!(res.netname.as_deref(), Some("APNIC-LABS"));

    // RIPE puts individual maintainer before ORG registrant
    let ripe_json = json!({
        "name": "ARTIKEL10",
        "country": "DE",
        "startAddress": "185.220.101.0",
        "endAddress": "185.220.101.255",
        "entities": [
            {
                "handle": "ARTIKEL10-MNT",
                "roles": ["registrant"],
                "vcardArray": ["vcard", [
                    ["kind", {}, "text", "individual"],
                    ["fn", {}, "text", "ARTIKEL10-MNT"]
                ]]
            },
            {
                "handle": "ORG-AE101-RIPE",
                "roles": ["registrant"],
                "vcardArray": ["vcard", [
                    ["kind", {}, "text", "org"],
                    ["fn", {}, "text", "Artikel10 e.V."]
                ]]
            },
            {
                "handle": "AE5603-RIPE",
                "roles": ["abuse"],
                "vcardArray": ["vcard", [
                    ["fn", {}, "text", "Abuse"],
                    ["email", {}, "text", "hostmaster@artikel10.org"],
                    ["email", {}, "text", "abuse@artikel10.org"]
                ]]
            }
        ]
    });
    let parsed_ripe = parse_rdap_full(&ripe_json);
    assert_eq!(parsed_ripe.company_name.as_deref(), Some("Artikel10 e.V."));
    assert_eq!(
        parsed_ripe.abuse.as_ref().and_then(|a| a.email.as_deref()),
        Some("abuse@artikel10.org")
    );
    assert_eq!(
        parsed_ripe.abuse.as_ref().and_then(|a| a.name.as_deref()),
        Some("Artikel10 e.V.")
    );
}

#[test]
fn sqlite_cache_reads_legacy_rdap_and_rdns_entries() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("legacy.sqlite");
    let cache = SqliteCache::open(&db_path).unwrap();

    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    conn.execute(
        "INSERT INTO rdap_cache (net_key, payload, fetched_at) VALUES (?1, ?2, ?3)",
        rusqlite::params![
            "8.8.8.0/24",
            r#"{"address":"1600 Amphitheatre Pkwy","country_code":"US","email":"network-abuse@google.com","name":"Google LLC","network":"8.8.8.0 - 8.8.8.255","phone":"+1-650-253-0000"}"#,
            now
        ],
    )
    .unwrap();
    drop(conn);

    let full = cache.get_rdap_full("8.8.8.0/24", 3600).unwrap();
    assert_eq!(
        full.abuse.as_ref().and_then(|a| a.email.as_deref()),
        Some("network-abuse@google.com")
    );

    cache.put_rdns("8.8.8.8", Some("dns.google"));
    cache.put_rdns("103.58.101.31", None);
    assert_eq!(
        cache.get_rdns("8.8.8.8", 3600),
        Some(Some("dns.google".to_owned()))
    );
    assert_eq!(cache.get_rdns("103.58.101.31", 3600), Some(None));
    assert_eq!(cache.rdns_count(), 2);
}

#[test]
fn cloud_hosting_longest_prefix_rank_and_decimal_helpers() {
    assert_eq!(ip_version_of("8.8.8.8".parse().unwrap()), 4);
    assert_eq!(ip_to_decimal("8.8.8.8".parse().unwrap()), "134744072");
    assert_eq!(ip_version_of("2606:4700:4700::1111".parse().unwrap()), 6);
    assert_eq!(
        ip_to_decimal("2606:4700:4700::1111".parse().unwrap()),
        "50543257694033307102031451402929180945"
    );

    assert!(is_mobile_carrier(
        Some("PT. Telekomunikasi Selular"),
        Some("telkomsel.co.id")
    ));
    assert!(!is_mobile_carrier(
        Some("PT Telekomunikasi Indonesia"),
        Some("telkom.co.id")
    ));
    assert_eq!(
        classify_connection_type(true, false, false, false, Some("isp")),
        "Satellite"
    );
    assert_eq!(
        classify_connection_type(false, true, false, false, Some("isp")),
        "Mobile"
    );
    assert_eq!(
        classify_connection_type(false, false, false, false, Some("isp")),
        "Residential / ISP"
    );

    let mut idx = CloudHostingIndex::default();
    let mut intern = HashMap::new();
    idx.insert_cidr_with(
        &mut intern,
        "20.112.192.0/18",
        "GitHub",
        "github.com",
        None,
        Some("GitHub Actions"),
        0,
    );
    idx.insert_cidr_with(
        &mut intern,
        "20.112.192.0/18",
        "Microsoft Azure",
        "azure.microsoft.com",
        Some("centralus"),
        Some("AzureCloud.centralus"),
        2,
    );
    idx.insert_cidr_with(
        &mut intern,
        "140.82.121.0/24",
        "GitHub",
        "github.com",
        None,
        Some("GitHub Web"),
        4,
    );
    idx.finalize();

    let az_hit = idx.lookup("20.112.250.133".parse().unwrap()).unwrap();
    assert_eq!(az_hit.provider.as_deref(), Some("Microsoft Azure"));
    assert_eq!(az_hit.region.as_deref(), Some("centralus"));

    let gh_hit = idx.lookup("140.82.121.4".parse().unwrap()).unwrap();
    assert_eq!(gh_hit.provider.as_deref(), Some("GitHub"));
    assert_eq!(gh_hit.service.as_deref(), Some("GitHub Web"));
}

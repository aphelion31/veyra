<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/logo_dark.svg">
  <img src="assets/brand/logo.svg" alt="Veyra — Verify everything behind an address" height="64">
</picture>

# Veyra

<p>
  <strong>Verify everything behind an address.</strong><br>
  Inspired by <em>veritas</em> (truth) — built to discover the truth behind IP addresses, networks, ASNs, and domains.<br>
  Self-hosted Rust (Axum 0.8) drop-in engine compatible with <code>iplocate.io</code> and <code>observabilitystack/geoip-api</code> (<code>cit-geoip</code>) — zero API keys, <code>10.4 MiB</code> binary, <code>11.9 MB</code> Alpine image.
</p>

[![Last Commit](https://img.shields.io/github/last-commit/aphelion31/veyra/develop?style=flat-square&logo=github)](https://github.com/aphelion31/veyra/commits/develop)
[![GitHub Stars](https://img.shields.io/github/stars/aphelion31/veyra?style=flat-square&logo=github)](https://github.com/aphelion31/veyra/stargazers)
[![GitHub Release](https://img.shields.io/github/v/release/aphelion31/veyra?style=flat-square&logo=github)](https://github.com/aphelion31/veyra/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/aphelion31/veyra/ci.yml?branch=develop&style=flat-square&logo=githubactions&logoColor=white)](https://github.com/aphelion31/veyra/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-4A3B8F?style=flat-square)](LICENSE)

[![Rust + Axum 0.8](https://img.shields.io/badge/backend-Rust%20%2B%20Axum%200.8-4A3B8F?style=flat-square&logo=rust&logoColor=white)](src/http.rs)
[![6 mmap DBs + 16 Feeds](https://img.shields.io/badge/intelligence-6%20mmap%20DBs%20%2B%2016%20Feeds-161210?style=flat-square)](src/mmdb.rs)

</div>

<div align="center">

  <a href="docs/media/demo.mp4">
    <img src="docs/media/demo.webp" alt="Veyra live walkthrough — Telkomsel, Biznet Gio APNIC RDAP, Starlink Satellite, Batch Verification & Dark Console" width="900">
  </a>

  <p><em>Live walkthrough: Lookup Inspector (Telkomsel, Biznet Gio w/ APNIC RDAP, Starlink ID satellite route, Google 8.8.8.8 cit-geoip parity), Batch Lookup &amp; Engine Telemetry (click for 720p MP4)</em></p>

</div>

<div align="center">

## Quick Start

</div>

```bash
# 1. Fetch the 6 free open geolocation/ASN MMDB+BIN databases and 10 intelligence feeds (~330 MiB into ./data)
chmod +x scripts/update-dbs.sh
./scripts/update-dbs.sh

# 2. Verify lint, tests, and build the release binary
cargo clippy --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked

# 3. Start Veyra locally (http://127.0.0.1:8080/ui)
./target/release/veyra
```

Docker runtime (Orbit-style `docker/axum` + `docker/nginx` non-root uid `1001`, read-only rootfs, daily `00:01 UTC+7` auto-updater):

```bash
cp .env.example .env
mkdir -p ./data && chown -R 1001:1001 ./data
docker compose up -d --build
```

## Install & Ecosystem SDKs

| Ecosystem | Command | Notes |
| --- | --- | --- |
| **Rust (CLI / Server)** | `cargo install --git https://github.com/aphelion31/veyra --tag v1.1.0` | `cargo install veyra` once `CARGO_REGISTRY_TOKEN` publishes to crates.io |
| **Docker (GHCR)** | `docker run -p 8080:8080 ghcr.io/aphelion31/veyra:latest` | Multi-arch `linux/amd64` + `linux/arm64` from [`docker/axum/Dockerfile`](docker/axum/Dockerfile) |
| **Bun / Node (`bunx` + SDK)** | `bunx @aphelion31/veyra` / `bun add @aphelion31/veyra` | Zero-dep JS/TS client + GitHub Release binary runner in [`sdk/js/`](sdk/js/) |
| **PHP (Composer)** | `composer require aphelion31/veyra` | Zero-dep PSR-4 `curl` client in [`sdk/php/`](sdk/php/) ([`composer.json`](composer.json)) |
| **Go** | `go get github.com/aphelion31/veyra/sdk/go@v1.1.0` | Typed Go client in [`sdk/go/`](sdk/go/) |

### Never-Expired API Tokens

```bash
veyra token create circleit-compro     # prints veyra_k_... (SHA-256 hash saved in SQLite WAL)
veyra token list
veyra token revoke circleit-compro
```

Enable auth with `REQUIRE_API_KEY=true` (and optional `AUTH_EXEMPT_CIT_ROUTES=true` so legacy `cit-geoip` `GET /{ip}` callers keep working cleanly alongside token-authenticated `/api/lookup/{ip}` consumers).

<div align="center">

## Benches

</div>

Measured with [`tools/bench.sh`](tools/bench.sh) on macOS `arm64` (Apple M3): [oha](https://github.com/hatoo/oha), `10 s`, `32` concurrent connections against `./target/release/veyra` with all 6 memory-mapped DBs (`Merged-IP.mmdb`, `IP2LOCATION-LITE-DB11.BIN`, `dbip-city-lite.mmdb`, `ip-to-country.mmdb`, `ip-to-asn.mmdb`, `openasn.mmdb`), all 16 intelligence feeds (`665,979` RFC 8805 GeoFeed prefixes, `13,646` Starlink prefixes, `5,295` ISO 3166-2 subdivisions), embedded `tzf-rs`, and warm SQLite WAL RDAP cache (`0` non-200 errors across >4.3M requests).

| Metric | Result | Notes |
| --- | --- | --- |
| **Release binary** (`target/release/veyra`) | **`10.42 MiB`** (`10,931,184 B`) | Single static-asset binary w/ embedded `tzf-dist`, SVG/ICO & Console UI |
| **Cold startup to `/health`** | **`290 ms`** | Loads 6 `mmap` DBs + parses 665k GeoFeed prefixes + ISO states |
| **Idle RSS (host `macOS arm64`)** | **`40.09 MiB`** (`41,056 KiB`) | Ready immediately after dataset load |
| **Alpine Docker image** (`Dockerfile`) | **`11.9 MB`** | Multi-stage `rust:alpine` -> `alpine:3.21` non-root `veyra` (`uid 1000`) |
| `GET /182.8.97.70` (`cit-geoip` parity) | **`106,008 req/s`** · p50 `0.25 ms` · p99 `1.27 ms` | `1,060,452` HTTP `200` responses in `10 s` |
| `GET /api/lookup/8.8.8.8?source=mmdb` | **`119,908 req/s`** · p50 `0.24 ms` · p99 `0.77 ms` | Pure fused MMDB + `tzf-rs` + enrichment (`1,199,408` responses) |
| `GET /api/lookup/103.58.101.31` (cached RDAP) | **`76,288 req/s`** · p50 `0.40 ms` · p99 `0.95 ms` | Full `iplocate.io` schema + SQLite WAL cached APNIC RDAP (`762,979` responses) |
| `GET /api/lookup/8.8.8.8/city` | **`122,387 req/s`** · p50 `0.24 ms` · p99 `0.71 ms` | Single-field extraction, skips external RDAP (`1,224,134` responses) |
| `POST /api/lookup` (5-IP batch) | **`13,768 req/s`** · p50 `1.44 ms` · p99 `11.40 ms` | Deduplicated bounded-parallel batch resolution (`137,795` batches) |

### Footprint vs Java/Spring `observabilitystack/geoip-api` (`cit-geoip`)

| Metric | Old `cit-geoip` | Veyra (`v1.0.0`) | Difference |
| --- | --- | --- | --- |
| **Binary artifact** | `81.0 MiB` (`84,961,368 B`) JVM/native | **`10.42 MiB`** binary (`11.9 MB` Alpine image) | **7.8× smaller artifact** |
| **Container RAM (live Alpine stats)** | `74.4 MiB` | **`63.16 MiB`** (6 mmap DBs + 16 feeds + SQLite + TLS RDAP) | Fits in `<64 MiB` (`128M` compose cap) |
| **Upstream API parity** | `cit-geoip` only | **`cit-geoip` + `iplocate.io` + 5-RIR RDAP + 16 feeds** | Full drop-in replacement without API keys |

<div align="center">

## Screenshots

Captured at `1440×900` (`2×` retina DPR) against the local `--release` `veyra` binary via [`tools/capture-screenshots.mjs`](tools/capture-screenshots.mjs).

<table>
  <tr>
    <td align="center"><a href="docs/screenshots/console-light.png"><img src="docs/screenshots/console-light.png" alt="Veyra Light Console — Biznet Gio VPS with APNIC RDAP" width="440" /></a><br>Light Console (Biznet Gio + APNIC RDAP)</td>
    <td align="center"><a href="docs/screenshots/console-dark.png"><img src="docs/screenshots/console-dark.png" alt="Veyra Dark Console — Starlink Indonesia Satellite Prefix" width="440" /></a><br>Dark Console (Starlink ID + <code>is_satellite</code>)</td>
  </tr>
  <tr>
    <td align="center"><a href="docs/screenshots/cit-geoip-compat.png"><img src="docs/screenshots/cit-geoip-compat.png" alt="Veyra cit-geoip Compatibility Output for Google 8.8.8.8" width="440" /></a><br><code>cit-geoip</code> Compatibility Tab (<code>GET /{ip}</code>)</td>
    <td align="center"><a href="docs/screenshots/bulk-lookup.png"><img src="docs/screenshots/bulk-lookup.png" alt="Veyra Parallel Deduplicated Batch Verification" width="440" /></a><br>Batch Verification (<code>POST /api/lookup</code>)</td>
  </tr>
</table>

<p>
  <a href="docs/screenshots/engine-telemetry.png"><img src="docs/screenshots/engine-telemetry.png" alt="Veyra Engine and 16 Open Intelligence Feeds Telemetry" width="440" /></a><br>
  <em>Engine Telemetry: 6 <code>mmap</code> DBs, 16 Open Feeds &amp; Daily <code>00:01 UTC+7</code> Updater</em>
</p>

</div>

## Architecture (Zero-Key Full Parity)

1. **6 memory-mapped geolocation & ASN databases ([`src/mmdb.rs`](src/mmdb.rs), [`src/ip2loc.rs`](src/ip2loc.rs))**:
   - Primary City + ASN + Proxy: [`NetworkCats/Merged-IP-Data`](https://github.com/NetworkCats/Merged-IP-Data) `Merged-IP.mmdb`
   - Priority Fallback #1 (native binary `mmap` w/ 5-decimal coords & postal codes): [`renfei/ip2location`](https://github.com/renfei/ip2location) `IP2LOCATION-LITE-DB11.BIN` (`IP2LOCATION_IPV6=true` switches to `.IPV6.BIN`)
   - Priority Fallback #2 (country-consistent): [`wp-statistics/DbIP-City-lite`](https://github.com/wp-statistics/DbIP-City-lite) `dbip-city-lite.mmdb`
   - Daily Country & ASN (`iplocate/ip-address-databases`, CC BY-SA 4.0): `ip-to-country.mmdb` & `ip-to-asn.mmdb`
   - Network Type & VPN/DC Overlays: [`openasn/openasn`](https://github.com/openasn/openasn) `openasn.mmdb`
2. **In-memory open feeds, 250 countries, 5,295 subdivisions & `tzf-rs` ([`src/countries.rs`](src/countries.rs), [`src/enrich.rs`](src/enrich.rs))**:
   - **250 ISO 3166-1 countries** (`mledoze/countries`): currency, calling code, continent, `is_eu`
   - **5,295 ISO 3166-2 subdivisions** (`dr5hn/countries-states-cities-database` `states.csv`)
   - **Starlink official RFC 8805 GeoFeed** (`geoip.starlinkisp.net/feed.csv` — `13,646` prefixes + satellite ASN check → `is_satellite: true`)
   - **RFC 8805 Global GeoFeed** (`geolocatemuch.com/geofeeds/validated-all.csv` — `450,974` IPv4 + `215,005` IPv6 operator-published prefixes)
   - **Tor Bulk Exit List** (`check.torproject.org/torbulkexitlist` → `privacy.is_tor`)
   - **Spamhaus DROP v4/v6** + **IPSum Level 3** → `privacy.is_abuser`
   - **Apple iCloud Private Relay** → `privacy.is_icloud_relay`
   - **IANA ASN → RIR** → `asn.rir` (`APNIC` / `ARIN` / `RIPE` / `LACNIC` / `AFRINIC`)
   - **`tzf-rs` (`EmbeddedFinder`)**: exact offline `(lat, lon) -> IANA time_zone`
3. **Cached 5-RIR RDAP w/ in-flight singleflight ([`src/rdap.rs`](src/rdap.rs), [`src/cache.rs`](src/cache.rs), [`src/http.rs`](src/http.rs))**:
   - APNIC `301` body-first parser preserves `"abuse"` contacts before following IDNIC/NIR redirects (`114.122.x.x` / `103.58.x.x`), plus ARIN, RIPE, LACNIC, and AFRINIC RDAP cached per CIDR route in SQLite WAL.
   - `cit-geoip` routes and non-abuse single fields never trigger RDAP calls (`allow_rdap = false`); concurrent requests to the same cold CIDR coalesce through a cancellation-safe `OnceCell` singleflight.
4. **Built-in daily auto-updater + SQLite pruning ([`src/updater.rs`](src/updater.rs))**:
   - Checks all **16 feeds** daily at **`00:01 UTC+7`** via `If-None-Match` (`ETag`) / `If-Modified-Since` (`304 Not Modified`), streaming `.gz`/plain writes to `.new`, enforcing per-feed `min_bytes` sanity checks, atomic `rename`, non-blocking `spawn_blocking` reloads (`SIGUSR1` runs immediately; `SIGHUP` reloads on disk), and daily pruning of expired SQLite cache rows.
5. **Optional `iplocate.io` hybrid fallback ([`src/upstream.rs`](src/upstream.rs))**:
   - Set `IPLOCATE_API_KEY` (and `LOOKUP_MODE=hybrid|auto`) to overlay upstream IPLocate results with SQLite WAL caching and `IPLOCATE_MIN_REMAINING` quota protection.

## Endpoints & Query Parameters

- `GET /{ip}`, `POST /` (JSON array up to 100), `GET /` (`X-Geoip-Address` header -> `204` + `X-Geoip-*` headers) — `cit-geoip` contract (`404` for bare non-HTML root requests)
- `GET /api/lookup/{ip}`, `GET /api/lookup/` (client IP via `X-Forwarded-For` / `X-Real-IP` / peer), `POST /api/lookup` — `iplocate.io` JSON + JSONP (`?callback=...`) + CORS
- `GET /api/lookup/{ip}/{field}` — plain-text single field (`country`, `country_code`, `city`, `subdivision`, `time_zone`, `asn`, `asn_rir`, `is_hosting`, `is_satellite`, `abuse_email`, etc.)
- `GET /ui` (or browser `GET /` with `Accept: text/html`) — embedded Light/Dark Web Console
- `GET /brand/mark.svg`, `GET /favicon.svg`, `GET /favicon.ico` — embedded brand icons
- `GET /health` & `GET /actuator/health` — `{"status":"UP"}`
- `GET /stats` — JSON engine, DB, 16-feed & `00:01 UTC+7` updater telemetry
- `GET /metrics` & `GET /actuator/prometheus` — Prometheus exporter (`veyra_*`)

Query parameters: `?source=local` | `?source=mmdb`, `?refresh=true`, `?rdap=false`, `?callback=<fn>`.
Every lookup response includes `X-Veyra-Source: cache | iplocate | mmdb | bogon`.

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `BIND_ADDR` / `PORT` | `0.0.0.0` / `8080` | HTTP listen address and port |
| `LOOKUP_MODE` | `auto` | `local`/`mmdb`, `hybrid`, or `auto` (`hybrid` only when `IPLOCATE_API_KEY` set) |
| `IPLOCATE_API_KEY` | unset | Optional `iplocate.io` API token for hybrid mode |
| `IPLOCATE_CACHE_DB` | `./data/cache.sqlite` | SQLite WAL path for upstream + RDAP CIDR cache |
| `IPLOCATE_CACHE_TTL_DAYS` | `30` | Cache TTL + daily cleanup cutoff (`0` disables expiry) |
| `IPLOCATE_MIN_REMAINING` | `50` | Reserve daily `X-Ratelimit-Remaining` headroom |
| `RDAP_ENABLED` / `RDAP_TIMEOUT_MS` | `true` / `2500` | Enable/disable 5-RIR RDAP abuse resolution |
| `AUTO_UPDATE_ENABLED` / `AUTO_UPDATE_AT` | `true` / `00:01` | Daily background dataset updater schedule |
| `AUTO_UPDATE_TZ_OFFSET_HOURS` | `7` | Schedule timezone offset (`UTC+7` = WIB) |
| `AUTO_UPDATE_ON_BOOT` | `false` | Set `true` for zero-mount container first boot |
| `REQUIRE_API_KEY` | `false` | Require `X-API-Key` / `Authorization: Bearer` / `?apikey=` on lookup routes |
| `AUTH_EXEMPT_CIT_ROUTES` | `false` | Exempt legacy `cit-geoip` `GET /{ip}` / `POST /` routes when auth is enabled |
| `API_KEYS` | unset | Optional comma-separated static keys in addition to SQLite `veyra token` rows |
| `IP2LOCATION_IPV6` | `false` | Fetch `.IPV6.BIN` instead of IPv4 `DB11.BIN` |
| `CORS_ORIGIN` | `*` | `Access-Control-Allow-Origin` header value |

## Layout & Contributing

```text
src/            Rust engine (axum 0.8, maxminddb, memmap2, rusqlite, flate2, tzf-rs, SHA-256 auth, UI)
docker/         Orbit-style multi-stage production builds (docker/axum, docker/nginx)
sdk/            Multi-ecosystem clients & runners (sdk/js, sdk/php, sdk/go) + composer.json
assets/brand/   Modern Minimalist Tech Indigo (#4A3B8F) vector mark, light/dark lockups, favicon ICO & PNGs
tools/          HTTP smoke suite (smoke.sh), oha bench (bench.sh), Playwright screenshots & demo recorder
scripts/        update-dbs.sh dataset fetcher + VYR-NNN branch/commit hook helpers
docs/           Git/PR workflow docs, retina screenshots, demo.mp4/demo.webp & star chart
.github/        CI (fmt/clippy/build/test), Lint PR, Release binaries/GHCR & star-history workflow
```

Branch & commit conventions match the sister Rust services (`saturn`, `pulsar`, `orbit`, `venus`):

```bash
git config core.hooksPath .githooks
scripts/new-branch.sh feat-your-change   # cuts VYR-NNN/feat-your-change from origin/develop
```

- Work branches follow `VYR-<number>/<type>-<description>` from `develop`; never push directly to `develop` or `master`, and retain merged `VYR-*` branches.
- Commits and PR titles use Conventional Commits in English (`<=72` chars, zero AI co-author lines). See [docs/github/01.GIT-COMMIT.md](docs/github/01.GIT-COMMIT.md), [02.GIT-BRANCH.md](docs/github/02.GIT-BRANCH.md), [03.GIT-PR-FLOW.md](docs/github/03.GIT-PR-FLOW.md).

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --locked
BASE=http://127.0.0.1:8080 ./tools/smoke.sh
```

<div align="center">

## Star History

<a href="https://github.com/aphelion31/veyra/stargazers">
  <img src="docs/images/star-history.svg" alt="aphelion31/veyra cumulative GitHub stars over time" width="800">
</a>

<p><em>Updated automatically by <code>github-actions[bot]</code> via <a href=".github/workflows/update-star-history.yml">update-star-history.yml</a>.</em></p>

</div>

## License

MIT (see [`LICENSE`](LICENSE)). Datasets are loaded locally at runtime/update from their respective upstream open licenses (DB-IP Lite & `iplocate/ip-address-databases` CC BY 4.0 / CC BY-SA 4.0, IP2Location LITE, OpenASN, Starlink RFC 8805, Spamhaus DROP, Tor Project).

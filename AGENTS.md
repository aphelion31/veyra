# AGENTS.md — Veyra

Self-hosted Rust (`axum`) IP intelligence, geolocation, ASN, RFC 8805 GeoFeed, Starlink, threat, and RDAP engine.

> *Verify everything behind an address.*

## Workspace Layout

- `src/` — Rust engine (`main.rs`, `http.rs`, `mmdb.rs`, `ip2loc.rs`, `enrich.rs`, `rdap.rs`, `cache.rs`, `updater.rs`, `upstream.rs`, `model.rs`, `countries.rs`, `ui.html`, `tests.rs`)
- `assets/brand/` — Modern Minimalist Tech Indigo (`#4A3B8F`) vector mark, light/dark lockups, favicon ICO & Apple touch icon
- `tools/` — HTTP smoke test (`smoke.sh`), live `oha` benchmark (`bench.sh`), screenshot & demo capture (`capture-screenshots.mjs`, `record-demo.mjs`)
- `scripts/` — `update-dbs.sh` dataset downloader & `VYR-NNN` git hook/branch scripts
- `docs/` — Git/PR conventions (`docs/github/`), screenshots (`docs/screenshots/`), demo video (`docs/media/`), and star chart (`docs/images/star-history.svg`)

## Rules

- Install local git hooks once: `git config core.hooksPath .githooks`.
- Branches follow `VYR-NNN/<type>-<description>` from `develop`. Never push directly to `develop` or `master`, and never delete merged `VYR-*` branches on merge.
- Commits follow Conventional Commits in English, <=72 chars, zero AI co-author lines.
- **Never commit** `data/`, `target/`, `.env`, SQLite caches, or any `ipk_*` API token.
- Before pushing a PR, verify:
  - `cargo fmt --check`
  - `cargo clippy --all-targets -- -D warnings`
  - `cargo test --locked`

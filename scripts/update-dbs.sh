#!/bin/sh
# Refresh Veyra geolocation MMDBs and enrichment feeds atomically (e.g. RELOAD_CONTAINER=veyra).
set -eu

DATA_DIR="${DATA_DIR:-$(cd "$(dirname "$0")/.." && pwd)/data}"
mkdir -p "$DATA_DIR"
cd "$DATA_DIR"

fetch_file() {
    name="$1"
    url="$2"
    min_bytes="$3"
    tmp="${name}.new"
    echo "Downloading $name..."
    curl -fsSL -o "$tmp" "$url"
    size=$(wc -c < "$tmp" | tr -d ' ')
    if [ "$size" -lt "$min_bytes" ]; then
        echo "ERROR: $name too small ($size bytes < $min_bytes), keeping previous file" >&2
        rm -f "$tmp"
        return 1
    fi
    mv "$tmp" "$name"
    echo "Updated $name ($size bytes)"
}

fetch_gz_file() {
    name="$1"
    url="$2"
    min_bytes="$3"
    tmp="${name}.new"
    echo "Downloading & extracting $name..."
    curl -fsSL "$url" | gunzip -c > "$tmp"
    size=$(wc -c < "$tmp" | tr -d ' ')
    if [ "$size" -lt "$min_bytes" ]; then
        echo "ERROR: $name too small ($size bytes < $min_bytes), keeping previous file" >&2
        rm -f "$tmp"
        return 1
    fi
    mv "$tmp" "$name"
    echo "Updated $name ($size bytes)"
}

fetch_file \
    "Merged-IP.mmdb" \
    "https://github.com/NetworkCats/Merged-IP-Data/releases/latest/download/Merged-IP.mmdb" \
    50000000

IP2LOC_ASSET="IP2LOCATION-LITE-DB11.BIN"
if [ "${IP2LOCATION_IPV6:-false}" = "true" ]; then
    IP2LOC_ASSET="IP2LOCATION-LITE-DB11.IPV6.BIN"
fi
fetch_file \
    "IP2LOCATION-LITE-DB11.BIN" \
    "https://github.com/renfei/ip2location/releases/latest/download/${IP2LOC_ASSET}" \
    50000000

fetch_gz_file \
    "dbip-city-lite.mmdb" \
    "https://raw.githubusercontent.com/wp-statistics/DbIP-City-lite/master/dbip-city-lite.mmdb.gz" \
    80000000

fetch_file \
    "ip-to-country.mmdb" \
    "https://github.com/iplocate/ip-address-databases/raw/main/ip-to-country/ip-to-country.mmdb?download=true" \
    10000000

fetch_file \
    "ip-to-asn.mmdb" \
    "https://github.com/iplocate/ip-address-databases/raw/main/ip-to-asn/ip-to-asn.mmdb?download=true" \
    40000000

fetch_file \
    "openasn.mmdb" \
    "https://github.com/openasn/openasn/releases/download/latest/openasn.mmdb" \
    8000000

fetch_file \
    "icloud-relay.csv" \
    "https://mask-api.icloud.com/egress-ip-ranges.csv" \
    1000000

fetch_file \
    "ipsum-l3.txt" \
    "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt" \
    50000

fetch_file \
    "iana-asn-1.csv" \
    "https://www.iana.org/assignments/as-numbers/as-numbers-1.csv" \
    5000

fetch_file \
    "iana-asn-2.csv" \
    "https://www.iana.org/assignments/as-numbers/as-numbers-2.csv" \
    5000

fetch_file \
    "geofeeds.csv" \
    "https://geolocatemuch.com/geofeeds/validated-all.csv" \
    5000000

fetch_file \
    "starlink-geofeed.csv" \
    "https://geoip.starlinkisp.net/feed.csv" \
    50000

fetch_file \
    "tor-exits.txt" \
    "https://check.torproject.org/torbulkexitlist" \
    5000

fetch_file \
    "spamhaus-drop.txt" \
    "https://www.spamhaus.org/drop/drop.txt" \
    5000

fetch_file \
    "spamhaus-dropv6.txt" \
    "https://www.spamhaus.org/drop/dropv6.txt" \
    500

fetch_file \
    "states.csv" \
    "https://raw.githubusercontent.com/dr5hn/countries-states-cities-database/master/csv/states.csv" \
    200000

if [ -n "${RELOAD_CONTAINER:-}" ]; then
    docker kill -s HUP "$RELOAD_CONTAINER" >/dev/null && echo "Sent SIGHUP to $RELOAD_CONTAINER"
elif [ -n "${RELOAD_PID:-}" ]; then
    kill -HUP "$RELOAD_PID" && echo "Sent SIGHUP to PID $RELOAD_PID"
fi

#!/usr/bin/env bash
# Benchmark target/release/veyra locally with oha (cold startup, RSS, req/s, p50, p99).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

BIN="$ROOT/target/release/veyra"
if [ ! -x "$BIN" ]; then
  cargo build --release --locked
fi

PORT="${BENCH_PORT:-18765}"
CACHE_DB="/tmp/veyra-bench-$$.sqlite"
LOG_FILE="/tmp/veyra-bench-$$.log"
rm -f "$CACHE_DB" "$CACHE_DB-wal" "$CACHE_DB-shm" "$LOG_FILE"

measure_ms() {
  python3 -c 'import time; print(int(time.time()*1000))'
}

T0=$(measure_ms)
BIND_ADDR=127.0.0.1 \
PORT="$PORT" \
LOOKUP_MODE=local \
RDAP_ENABLED=true \
IPLOCATE_CACHE_DB="$CACHE_DB" \
AUTO_UPDATE_ENABLED=false \
"$BIN" >"$LOG_FILE" 2>&1 &
PID=$!
trap 'kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; rm -f "$CACHE_DB" "$CACHE_DB-wal" "$CACHE_DB-shm" "$LOG_FILE"' EXIT

for _ in $(seq 1 200); do
  if curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
    break
  fi
  sleep 0.02
done
T1=$(measure_ms)
STARTUP_MS=$((T1 - T0))

IDLE_RSS_KB=$(ps -o rss= -p "$PID" | tr -d ' ')
BIN_BYTES=$(wc -c < "$BIN" | tr -d ' ')

# Warm RDAP cache once so /api/lookup/103.58.101.31 benchmarks full payload w/ cached RDAP
curl -fsS "http://127.0.0.1:$PORT/api/lookup/103.58.101.31" >/dev/null

echo "BIN_BYTES=$BIN_BYTES STARTUP_MS=$STARTUP_MS IDLE_RSS_KB=$IDLE_RSS_KB"

run_oha() {
  local label="$1"
  shift
  echo "=== $label ==="
  oha -z 10s -c 32 --no-tui "$@" | grep -E '(Requests/sec:|(50|99)(\.0+)?% in|Status code distribution:|\[200\])' || true
}

run_oha "GET /182.8.97.70 (cit-geoip)" "http://127.0.0.1:$PORT/182.8.97.70"
run_oha "GET /api/lookup/8.8.8.8?source=mmdb" "http://127.0.0.1:$PORT/api/lookup/8.8.8.8?source=mmdb"
run_oha "GET /api/lookup/103.58.101.31 (cached RDAP)" "http://127.0.0.1:$PORT/api/lookup/103.58.101.31"
run_oha "GET /api/lookup/8.8.8.8/city" "http://127.0.0.1:$PORT/api/lookup/8.8.8.8/city"
run_oha "POST /api/lookup (5 IPs)" -m POST -H "Content-Type: application/json" -d '["182.8.97.70","103.58.101.31","103.228.240.1","8.8.8.8","127.0.0.1"]' "http://127.0.0.1:$PORT/api/lookup"

LOAD_RSS_KB=$(ps -o rss= -p "$PID" | tr -d ' ')
echo "LOAD_RSS_KB=$LOAD_RSS_KB"

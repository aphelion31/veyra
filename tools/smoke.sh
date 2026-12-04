#!/usr/bin/env bash
# End-to-end HTTP smoke test against a running Veyra instance.
set -euo pipefail

BASE="${BASE:-http://127.0.0.1:8080}"

check_code() {
  local method="$1" url="$2" expected="$3"
  shift 3
  local code
  code=$(curl -s -o /tmp/veyra-smoke-body -w '%{http_code}' -X "$method" "$@" "$BASE$url")
  if [ "$code" != "$expected" ]; then
    echo "FAIL $method $url: expected HTTP $expected, got $code" >&2
    cat /tmp/veyra-smoke-body >&2 || true
    exit 1
  fi
}

check_code GET /health 200
grep -q '"UP"' /tmp/veyra-smoke-body

check_code GET /actuator/health 200
check_code GET /metrics 200
grep -q 'veyra_requests_total' /tmp/veyra-smoke-body

check_code GET /stats 200
grep -q '"geofeed_v4_entries"' /tmp/veyra-smoke-body

check_code GET /ui 200
grep -q 'Verify everything behind an address' /tmp/veyra-smoke-body

check_code GET /brand/mark.svg 200
grep -q '#4A3B8F' /tmp/veyra-smoke-body

check_code GET /favicon.ico 200
check_code GET / 404
check_code GET / 200 -H 'Accept: text/html'
check_code GET / 204 -H 'X-Geoip-Address: 182.8.97.70'
check_code GET /182.8.97.70 200
grep -q '"country":"ID"' /tmp/veyra-smoke-body

check_code POST / 200 -H 'Content-Type: application/json' -d '["8.8.8.8","182.8.97.70","127.0.0.1"]'
grep -q '"8.8.8.8"' /tmp/veyra-smoke-body

check_code GET /127.0.0.1 404
check_code GET /not-an-ip 400
check_code GET /api/lookup/8.8.8.8 200
grep -q '"Mountain View"' /tmp/veyra-smoke-body

check_code GET /api/lookup/8.8.8.8/city 200
grep -qx 'Mountain View' /tmp/veyra-smoke-body

check_code GET /api/lookup/8.8.8.8/not_a_field 404
check_code GET /api/lookup/127.0.0.1 200
grep -q '"is_bogon":true' /tmp/veyra-smoke-body

check_code GET /api/lookup/not-an-ip 400
check_code POST /api/lookup 200 -H 'Content-Type: application/json' -d '["8.8.8.8","8.8.8.8","127.0.0.1"]'
grep -q '"is_bogon":true' /tmp/veyra-smoke-body

check_code OPTIONS /api/lookup/8.8.8.8 204

rm -f /tmp/veyra-smoke-body
echo "PASS: all Veyra HTTP smoke checks passed against $BASE"

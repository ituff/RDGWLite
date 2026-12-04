#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 || ! -x $1 || ! -x $2 || ( $# -eq 3 && $3 != --dns ) ]]; then
  echo "Usage: bash scripts/acme-lab.sh PATH_TO_PEBBLE PATH_TO_PEBBLE_CHALLTESTSRV [--dns]" >&2
  exit 2
fi
pebble=$(realpath -- "$1")
dns=$(realpath -- "$2")
test_name=TestPebbleACME
validity=120
if [[ ${3:-} == --dns ]]; then
  test_name=TestPebbleDNSACME
  validity=24
  export PEBBLE_AUTHZREUSE=0
fi
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
scratch=$(mktemp -d)
dns_pid=
pebble_pid=
cleanup() {
  local status=$?
  trap - EXIT
  if ((status != 0)); then
    tail -n 25 "$scratch/pebble.log" >&2 || true
    tail -n 15 "$scratch/dns.log" >&2 || true
  fi
  if [[ -n $pebble_pid ]]; then kill "$pebble_pid" 2>/dev/null || true; wait "$pebble_pid" || true; fi
  if [[ -n $dns_pid ]]; then kill "$dns_pid" 2>/dev/null || true; wait "$dns_pid" || true; fi
  rm -f -- "$scratch"/{config.json,api.pem,api.key,root.pem,pebble.log,dns.log}
  rmdir -- "$scratch"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost \
  -addext basicConstraints=critical,CA:TRUE \
  -addext keyUsage=critical,digitalSignature,keyCertSign \
  -keyout "$scratch/api.key" -out "$scratch/api.pem" 2>/dev/null
cat > "$scratch/config.json" <<JSON
{
  "pebble": {
    "listenAddress": "127.0.0.1:14000",
    "managementListenAddress": "127.0.0.1:15000",
    "certificate": "$scratch/api.pem",
    "privateKey": "$scratch/api.key",
    "httpPort": 5002,
    "tlsPort": 5001,
    "externalAccountBindingRequired": false,
    "profiles": {"default": {"description": "RDGWLite test certificate", "validityPeriod": $validity}}
  }
}
JSON
"$dns" -dnsserver 127.0.0.1:8053 -defaultIPv4 127.0.0.1 -defaultIPv6 "" \
  -http01 "" -https01 "" -tlsalpn01 "" -doh "" -management 127.0.0.1:8055 \
  >"$scratch/dns.log" 2>&1 &
dns_pid=$!
PEBBLE_VA_NOSLEEP=1 PEBBLE_VA_ALWAYS_VALID=0 PEBBLE_WFE_NONCEREJECT=0 \
  "$pebble" -strict=false -config "$scratch/config.json" -dnsserver 127.0.0.1:8053 \
  >"$scratch/pebble.log" 2>&1 &
pebble_pid=$!
for ((try=1; try<=30; try++)); do
  if curl -fsS --max-time 2 --cacert "$scratch/api.pem" \
      https://localhost:15000/roots/0 -o "$scratch/root.pem" 2>/dev/null; then
    break
  fi
  kill -0 "$pebble_pid" "$dns_pid"
  sleep 0.2
done
test -s "$scratch/root.pem"
HTTPS_PROXY=http://127.0.0.1:1 https_proxy=http://127.0.0.1:1 \
  RDGWLITE_TEST_PEBBLE_API=127.0.0.1:14000 \
  RDGWLITE_TEST_PEBBLE_API_CA="$scratch/api.pem" \
  RDGWLITE_TEST_PEBBLE_ROOT="$scratch/root.pem" \
  RDGWLITE_TEST_PEBBLE_CHALLENGE=127.0.0.1:5002 \
  RDGWLITE_TEST_PEBBLE_DNS_MANAGEMENT=127.0.0.1:8055 \
  go test -count=1 -v -timeout 4m -run "^$test_name$" ./cmd/rdgwlite

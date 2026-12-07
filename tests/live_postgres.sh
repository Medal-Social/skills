#!/usr/bin/env bash
# Live check of `pq_probe.sh tls --starttls postgres` against two throwaway local servers:
#   postgres:17         default settings     -> expect classical-only (exit 1)
#   postgres:18-alpine  ssl_groups with ML-KEM -> expect hybrid-ok (exit 0)
# Needs docker and OpenSSL 3.5+ on this machine. Binds to 127.0.0.1 only and removes
# the containers and the self-signed certificate on exit.
#
#   tests/live_postgres.sh

set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROBE="$ROOT/skills/post-quantum-audit/scripts/pq_probe.sh"
WORK="$(mktemp -d)"
NAMES=(pq-probe-live-classical pq-probe-live-hybrid)
cleanup() { docker rm -f "${NAMES[@]}" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT

OSSL="${OPENSSL:-openssl}"
"$OSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost \
  -keyout "$WORK/server.key" -out "$WORK/server.crt" 2>/dev/null
chmod 644 "$WORK/server.key"   # copied and re-permissioned inside the container

start() { # start NAME IMAGE PORT [extra postgres -c settings...]
  local name="$1" image="$2" port="$3"; shift 3
  docker run -d --rm --name "$name" -e POSTGRES_PASSWORD=probe -p "127.0.0.1:$port:5432" \
    -v "$WORK":/certs:ro --entrypoint sh "$image" -c \
    'cp /certs/server.* /tmp/ && chown postgres /tmp/server.* && chmod 600 /tmp/server.key &&
     exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/tmp/server.crt -c ssl_key_file=/tmp/server.key "$@"' \
    sh "$@" >/dev/null
}
start "${NAMES[0]}" postgres:17 55432
start "${NAMES[1]}" postgres:18-alpine 55433 -c ssl_groups=X25519MLKEM768:X25519:prime256v1

for n in "${NAMES[@]}"; do
  for _ in $(seq 60); do
    docker exec "$n" pg_isready -U postgres -h 127.0.0.1 >/dev/null 2>&1 && break; sleep 1
  done
done

fail=0
expect() { # expect PORT RC PATTERN
  local out rc=0
  out="$(bash "$PROBE" tls "localhost:$1" --starttls postgres)" || rc=$?
  printf '%s\n' "$out"
  if [ "$rc" -eq "$2" ] && printf '%s\n' "$out" | grep -Eq "$3"; then echo "ok   port $1"; else echo "FAIL port $1 (exit $rc)"; fail=1; fi
  echo
}
expect 55432 1 '^RESULT classical-only$'
expect 55433 0 '^RESULT hybrid-ok$'
exit "$fail"

#!/usr/bin/env bash
# pq_probe.sh - does an endpoint negotiate hybrid post-quantum key exchange?
# Part of the Medal Social `post-quantum-audit` skill.
#
#   pq_probe.sh tls  HOST[:PORT] [--starttls postgres|mysql|smtp|imap|pop3|ftp|ldap] [--sni NAME]
#   pq_probe.sh ssh  HOST[:PORT]
#   pq_probe.sh wg   [INTERFACE]        (on the WireGuard host itself, usually as root)
#
# Read-only. `tls` opens handshakes and sends no application data. `ssh` stops
# after key exchange: it offers no credentials and never logs in. `wg` reads
# `wg show` and prints "set" or "none" per peer, never a key.
#
# tls prints three handshakes:
#   hybrid     offer only X25519MLKEM768          -> must succeed
#   classical  offer only X25519 and P-256        -> must succeed (old clients)
#   default    offer this machine's default list  -> shows what a normal client gets
# plus the certificate's signature type, which is classical on every public CA today.
#
# Exit: 0 hybrid accepted (wg: every peer has a preshared key)
#       1 hybrid refused (wg: a peer has none)   2 usage or local tool missing
#       3 no connection (wg: no peers, or wg show failed)
#
# Needs OpenSSL 3.5+ for tls (set OPENSSL=/path/to/openssl) and OpenSSH 9.9+ for ssh.

set -u

die() { echo "error: $*" >&2; exit 2; }
usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

[ $# -ge 1 ] || usage
MODE="$1"; shift
if [ "$MODE" = wg ]; then TARGET="${1:-all}"; [ $# -gt 0 ] && shift
else [ $# -ge 1 ] || usage; TARGET="$1"; shift; fi
STARTTLS=""; SNI=""
while [ $# -gt 0 ]; do
  case "$1" in
    --starttls) STARTTLS="${2:-}"; shift 2 ;;
    --sni) SNI="${2:-}"; shift 2 ;;
    *) usage ;;
  esac
done

case "$TARGET" in
  *[!A-Za-z0-9.:_-]*) die "unexpected characters in target '$TARGET'" ;;
esac
HOST="${TARGET%%:*}"
PORT=""; [ "$HOST" != "$TARGET" ] && PORT="${TARGET##*:}"
case "$HOST" in -*|"") die "bad host '$HOST'" ;; esac
case "$PORT" in *[!0-9]*) die "bad port '$PORT'" ;; esac

with_timeout() {
  if command -v timeout >/dev/null 2>&1; then timeout 15 "$@"
  elif command -v perl >/dev/null 2>&1; then perl -e 'alarm 15; exec @ARGV' -- "$@"
  else "$@"; fi
}

probe_tls() {
  local ossl="" c v
  for c in "${OPENSSL:-}" openssl /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
    [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 || continue
    v="$("$c" version 2>/dev/null)"
    if [[ "$v" =~ ^OpenSSL\ ([0-9]+)\.([0-9]+) ]] &&
       { [ "${BASH_REMATCH[1]}" -gt 3 ] || { [ "${BASH_REMATCH[1]}" -eq 3 ] && [ "${BASH_REMATCH[2]}" -ge 5 ]; }; }; then
      ossl="$c"; break
    fi
  done
  [ -n "$ossl" ] || die "need OpenSSL 3.5 or newer (found: $(openssl version 2>/dev/null || echo none)). LibreSSL cannot offer hybrid groups."
  local dport
  case "$STARTTLS" in
    "") dport=443 ;; postgres) dport=5432 ;; mysql) dport=3306 ;; smtp) dport=25 ;; imap) dport=143 ;;
    ftp) dport=21 ;; pop3) dport=110 ;; ldap) dport=389 ;;
    *) die "unsupported --starttls '$STARTTLS'" ;;
  esac
  PORT="${PORT:-$dport}"; SNI="${SNI:-$HOST}"

  hs() { # hs GROUPS -> "ok <group> <protocol> <sigtype>" | "refused <reason>"
    local args=(s_client -connect "$HOST:$PORT" -servername "$SNI")
    [ -n "$STARTTLS" ] && args+=(-starttls "$STARTTLS")
    [ -n "$1" ] && args+=(-groups "$1")
    local out; out="$(with_timeout "$ossl" "${args[@]}" </dev/null 2>&1)"
    local group proto sig
    proto="$(printf '%s\n' "$out" | sed -n 's/^ *Protocol *: *//p; s/^New, \(TLSv[0-9.]*\),.*/\1/p' | head -n1)"
    group="$(printf '%s\n' "$out" | sed -n 's/^Negotiated TLS1.3 group: *//p' | head -n1)"
    # OpenSSL < 3.5 or a classical group: "Peer Temp Key: X25519, 253 bits" or
    # "Peer Temp Key: ECDH, prime256v1, 256 bits" (the curve is the second field).
    [ -n "$group" ] || group="$(printf '%s\n' "$out" | awk '
      /^(Server|Peer) Temp Key:/ { sub(/^[^:]*: */, ""); split($0, f, /, */)
        if ((f[1] == "ECDH" || f[1] == "DH") && f[2] != "") print f[2]; else print f[1]; exit }')"
    sig="$(printf '%s\n' "$out" | sed -n 's/^Peer signature type: *//p' | head -n1)"
    if [ -n "$group" ] && [ "$group" != "<NULL>" ]; then
      echo "ok ${group} ${proto:-?} cert-sig=${sig:-?}"
    else
      local why
      why="$(printf '%s\n' "$out" | grep -Eo 'alert [a-z ]*[a-z]' | head -n1)"
      [ -n "$why" ] || why="$(printf '%s\n' "$out" | grep -Eim1 'error|refused|timed out|no route|unknown' | cut -c1-110)"
      echo "refused ${why:-no handshake}"
    fi
  }

  echo "target $HOST:$PORT${STARTTLS:+ (starttls $STARTTLS)}  sni $SNI  $("$ossl" version | cut -d' ' -f1-2)"
  local h c d
  h="$(hs X25519MLKEM768)"; c="$(hs X25519:P-256)"; d="$(hs "")"
  printf '  hybrid     %s\n  classical  %s\n  default    %s\n' "$h" "$c" "$d"
  if [[ "$h" != ok* && "$c" != ok* && "$d" != ok* ]]; then echo "RESULT no-connection"; exit 3; fi
  if [[ "$h" == ok*MLKEM* ]]; then
    [[ "$c" == ok* ]] && echo "RESULT hybrid-ok" || echo "RESULT hybrid-ok, classical clients refused"
    exit 0
  fi
  echo "RESULT classical-only"; exit 1
}

probe_ssh() {
  command -v ssh >/dev/null 2>&1 || die "ssh not found"
  local kex="" k
  for k in mlkem768x25519-sha256 sntrup761x25519-sha512; do
    ssh -Q kex 2>/dev/null | grep -qx "$k" && kex="${kex:+$kex,}$k"
  done
  [ -n "$kex" ] || die "this OpenSSH offers no post-quantum key exchange ($(ssh -V 2>&1)); need 9.0+ (sntrup761) or 9.9+ (mlkem768)"
  PORT="${PORT:-22}"
  kx() { # kx ALGORITHMS -> negotiated algorithm, or empty
    with_timeout ssh -vv -p "$PORT" -o BatchMode=yes -o PreferredAuthentications=none -o PubkeyAuthentication=no \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null \
      -o ConnectTimeout=10 ${1:+-o KexAlgorithms="$1"} -- "pq-probe@$HOST" true 2>&1 |
      sed -n 's/^debug1: kex: algorithm: *//p' | head -n1
  }
  local h d hostkey
  h="$(kx "$kex")"; d="$(kx "")"
  hostkey="$(with_timeout ssh -vv -p "$PORT" -o BatchMode=yes -o PreferredAuthentications=none -o PubkeyAuthentication=no \
      -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=10 \
      -- "pq-probe@$HOST" true 2>&1 | sed -n 's/^debug1: kex: host key algorithm: *//p' | head -n1)"
  echo "target $HOST:$PORT  $(ssh -V 2>&1 | cut -d, -f1)"
  printf '  hybrid     %s\n  default    %s\n  host-key   %s\n' "${h:-refused}" "${d:-no connection}" "${hostkey:-?}"
  if [ -z "$h" ] && [ -z "$d" ]; then echo "RESULT no-connection"; exit 3; fi
  if [ -n "$h" ]; then echo "RESULT hybrid-ok"; exit 0; fi
  echo "RESULT classical-only"; exit 1
}

probe_wg() {
  command -v wg >/dev/null 2>&1 || die "wg not found (install wireguard-tools, run on the WireGuard host)"
  case "$TARGET" in *:*) die "bad interface '$TARGET'" ;; esac
  local out
  if ! out="$(wg show "$TARGET" preshared-keys 2>&1)"; then
    echo "wg show $TARGET failed: $(printf '%s\n' "$out" | head -n1 | cut -c1-110)"
    echo "RESULT no-connection (wg show usually needs root)"; exit 3
  fi
  # `wg show IFACE preshared-keys` prints "PEER PSK"; `wg show all ...` prints
  # "IFACE PEER PSK". The PSK column is replaced before anything is printed.
  printf '%s\n' "$out" | awk -v iface="$TARGET" '
    NF == 2 { i = iface; p = $1; k = $2 } NF >= 3 { i = $1; p = $2; k = $3 }
    NF >= 2 { n++; s = (k == "(none)") ? "none" : "set"; if (s == "none") bad++
              printf "  %-10s %s...  %s\n", i, substr(p, 1, 12), s }
    END { if (!n) { print "RESULT no-peers"; exit 3 }
          if (bad) { printf "RESULT %d of %d peers without a preshared key\n", bad, n; exit 1 }
          printf "RESULT all %d peers have a preshared key\n", n }'
  exit $?
}

case "$MODE" in
  tls) probe_tls ;;
  ssh) probe_ssh ;;
  wg)  probe_wg ;;
  *) usage ;;
esac

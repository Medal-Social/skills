"""Run: python3 tests/test_probe.py

Exercises pq_probe.sh without a network: `openssl`, `wg` and `sudo` are replaced
by stubs on PATH. The `tls` cases replay real `openssl s_client -starttls postgres`
output captured from two local servers (tests/fixture/probe/, certificates removed):
  classical-server  postgres:17, default settings (only classical groups)
  hybrid-server     postgres:18-alpine (OpenSSL 3.5), ssl_groups=X25519MLKEM768:X25519:prime256v1

tests/live_postgres.sh runs the same probe against real containers.
"""
import os, re, stat, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROBE = os.path.join(ROOT, "skills", "post-quantum-audit", "scripts", "pq_probe.sh")
HOPS = os.path.join(ROOT, "skills", "post-quantum-audit", "references", "hops.md")
FIX = os.path.join(ROOT, "tests", "fixture", "probe")

STUB_OPENSSL = r"""#!/usr/bin/env bash
if [ "$1" = version ]; then echo "OpenSSL 3.5.0 1 Jan 2026 (stub)"; exit 0; fi
printf '%s\n' "$*" >> "$STUB_LOG"
groups=""; prev=""
for a in "$@"; do [ "$prev" = -groups ] && groups="$a"; prev="$a"; done
case "$groups" in "") kind=default ;; X25519MLKEM768) kind=hybrid ;; *) kind=classical ;; esac
cat "$STUB_FIXTURES/$STUB_SERVER.$kind.txt"
"""
STUB_WG = r"""#!/usr/bin/env bash
printf '%s\n' "$*" >> "$STUB_LOG"
printf '%b' "$STUB_WG_OUT"
exit "${STUB_WG_RC:-0}"
"""
STUB_SUDO = '#!/usr/bin/env bash\nexec "$@"\n'

PSK = "c2VjcmV0LXByZXNoYXJlZC1rZXktbmV2ZXItcHJpbnQ="  # what a real PSK column looks like
PEER_A = "AAAApeerApublickeyAAAAAAAAAAAAAAAAAAAAAAAAAA="
PEER_B = "BBBBpeerBpublickeyBBBBBBBBBBBBBBBBBBBBBBBBBB="

failures = []


def check(name, cond, detail=""):
    print("%s %s" % ("ok  " if cond else "FAIL", name))
    if not cond:
        failures.append(name)
        if detail:
            print("     " + detail.replace("\n", "\n     "))


def make_bin(tmp):
    b = os.path.join(tmp, "bin")
    os.mkdir(b)
    for name, body in (("openssl", STUB_OPENSSL), ("wg", STUB_WG), ("sudo", STUB_SUDO)):
        p = os.path.join(b, name)
        with open(p, "w") as fh:
            fh.write(body)
        os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
    return b


def run(args, env, shell=False):
    cmd = args if shell else ["bash", PROBE] + args
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, shell=shell, timeout=60)
    return r.returncode, r.stdout + r.stderr


def main():
    tmp = tempfile.mkdtemp(prefix="pq-probe-test-")
    stub_bin = make_bin(tmp)
    log = os.path.join(tmp, "calls.log")
    base = dict(os.environ, PATH=stub_bin + os.pathsep + os.environ.get("PATH", ""),
                STUB_LOG=log, STUB_FIXTURES=FIX, OPENSSL=os.path.join(stub_bin, "openssl"))

    # --- tls --starttls postgres, replayed from real captures -------------------
    open(log, "w").close()
    rc, out = run(["tls", "db.example.internal:5432", "--starttls", "postgres"], dict(base, STUB_SERVER="hybrid-server"))
    check("postgres hybrid server -> exit 0", rc == 0, out)
    check("postgres hybrid server -> RESULT hybrid-ok", re.search(r"^RESULT hybrid-ok$", out, re.M), out)
    check("hybrid handshake names X25519MLKEM768", re.search(r"hybrid +ok X25519MLKEM768 TLSv1\.3", out), out)
    check("classical X25519 handshake still accepted", re.search(r"classical +ok X25519 TLSv1\.3", out), out)
    check("certificate signature reported", "cert-sig=ecdsa_secp256r1_sha256" in out, out)
    calls = open(log).read().splitlines()
    check("three handshakes made", len(calls) == 3, "\n".join(calls))
    check("every handshake uses -starttls postgres",
          calls and all(re.search(r"-connect db\.example\.internal:5432 .*-starttls postgres", c) for c in calls), "\n".join(calls))
    check("default handshake sends no -groups", any("-groups" not in c for c in calls), "\n".join(calls))

    open(log, "w").close()
    rc, out = run(["tls", "db.example.internal:5432", "--starttls", "postgres"], dict(base, STUB_SERVER="classical-server"))
    check("postgres classical server -> exit 1", rc == 1, out)
    check("postgres classical server -> RESULT classical-only", "RESULT classical-only" in out, out)
    check("hybrid refusal shows the TLS alert", re.search(r"hybrid +refused alert handshake failure", out), out)
    # Regression: "Peer Temp Key: ECDH, prime256v1, 256 bits" used to be reported as group "ECDH".
    check("P-256 handshake reported by curve name", re.search(r"classical +ok prime256v1 TLSv1\.3", out), out)

    rc, out = run(["tls", "db.example.internal", "--starttls", "postgres"], dict(base, STUB_SERVER="hybrid-server"))
    check("--starttls postgres defaults to port 5432", "target db.example.internal:5432 (starttls postgres)" in out, out)
    rc, out = run(["tls", "app.example.com"], dict(base, STUB_SERVER="hybrid-server"))
    check("plain tls defaults to port 443", "target app.example.com:443" in out, out)
    rc, out = run(["tls", "db.example.internal:5432", "--starttls", "gopher"], dict(base, STUB_SERVER="hybrid-server"))
    check("unknown --starttls protocol rejected", rc == 2, out)
    rc, out = run(["tls", "db;rm -rf /:5432"], dict(base, STUB_SERVER="hybrid-server"))
    check("shell metacharacters in target rejected", rc == 2 and "unexpected characters" in out, out)

    # --- wg mode ------------------------------------------------------------------
    def wg(stdout, rc=0, iface=None):
        open(log, "w").close()
        args = ["wg"] + ([iface] if iface else [])
        return run(args, dict(base, STUB_WG_OUT=stdout, STUB_WG_RC=str(rc)))

    rc, out = wg("%s\t%s\n%s\t(none)\n" % (PEER_A, PSK, PEER_B), iface="wg0")
    check("wg: a peer without PSK -> exit 1", rc == 1, out)
    check("wg: per-peer set/none", re.search(r"wg0 +AAAApeerApub\.\.\. +set", out) and re.search(r"BBBBpeerBpub\.\.\. +none", out), out)
    check("wg: summary counts", "RESULT 1 of 2 peers without a preshared key" in out, out)
    check("wg: never prints the preshared key", PSK not in out and PSK[:12] not in out, out)
    check("wg: asks wg for preshared-keys of the interface", open(log).read().strip() == "show wg0 preshared-keys", open(log).read())

    rc, out = wg("wg0\t%s\t%s\nwg1\t%s\t%s\n" % (PEER_A, PSK, PEER_B, PSK))
    check("wg all: every peer has a PSK -> exit 0", rc == 0 and "RESULT all 2 peers have a preshared key" in out, out)
    check("wg all: interface column read", re.search(r"wg1 +BBBBpeerBpub\.\.\. +set", out), out)
    check("wg all: defaults to `wg show all`", open(log).read().strip() == "show all preshared-keys", open(log).read())
    check("wg all: never prints the preshared key", PSK not in out, out)

    rc, out = wg("")
    check("wg: no peers -> exit 3", rc == 3 and "RESULT no-peers" in out, out)
    rc, out = wg("Unable to access interface: Operation not permitted\n", rc=1, iface="wg0")
    check("wg: wg show failure -> exit 3 with reason", rc == 3 and "Operation not permitted" in out, out)

    # --- the one-liner printed in references/hops.md --------------------------------
    one_liner = next(l.strip() for l in open(HOPS) if l.strip().startswith("sudo wg show"))
    open(log, "w").close()
    r = subprocess.run(["bash", "-c", one_liner], capture_output=True, text=True, timeout=30,
                       env=dict(base, STUB_WG_OUT="%s\t%s\n%s\t(none)\n" % (PEER_A, PSK, PEER_B)))
    check("hops.md one-liner: set/none per peer",
          r.stdout.splitlines() == ["%s set" % PEER_A, "%s none" % PEER_B], r.stdout + r.stderr)
    check("hops.md one-liner: never prints the preshared key", PSK not in r.stdout, r.stdout)

    print()
    if failures:
        print("%d failed" % len(failures))
        return 1
    print("ok: probe tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

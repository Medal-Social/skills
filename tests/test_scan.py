"""Run: python3 tests/test_scan.py"""
import json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN = os.path.join(ROOT, "skills", "post-quantum-audit", "scripts", "pq_scan.py")
out = subprocess.run([sys.executable, SCAN, os.path.join(ROOT, "tests", "fixture"), "--format", "json"],
                     capture_output=True, text=True, check=True).stdout
found = json.loads(out)["findings"]
rules = {(f["rule"], os.path.basename(f["path"])) for f in found}
expected = {
    ("wireguard-no-psk", "wg0.conf"), ("file-encryption-recipient", "backup.sh"),
    ("transport-unencrypted", "backup.sh"), ("tls-group-pinned", "nginx.conf"),
    ("tls-legacy-version", "nginx.conf"), ("kex-asymmetric", "crypto.ts"),
    ("signature-asymmetric", "crypto.ts"), ("weak-random-secret", "crypto.ts"), ("pq-present", "crypto.ts"),
}
missing = expected - rules
assert not missing, "missing: %s" % sorted(missing)
comment = [f for f in found if f["rule"] == "kex-asymmetric" and f["comment"]]
assert len(comment) == 1, "comment line should be flagged as a comment"
assert "qqqqqqqq" not in out, "long tokens must be redacted"
print("ok: %d findings, %d expected rules present" % (len(found), len(expected)))

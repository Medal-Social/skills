"""Run: python3 tests/test_scan.py"""
import json, os, subprocess, sys
sys.dont_write_bytecode = True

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

# Long and minified lines are scanned (they used to be skipped above 2000 chars).
bundle = sorted(f["line"] for f in found if f["rule"] == "weak-random-secret" and f["path"].endswith("bundle.js"))
assert bundle == [2], "minified line must yield one weak-random hit, got %r" % bundle
snip = next(f["snippet"] for f in found if f["rule"] == "weak-random-secret" and f["path"].endswith("bundle.js"))
assert "Math.random" in snip and len(snip) <= 170, "long-line snippet must show the match: %r" % snip

# The window edge: a hit crossing offset 1600 (the first overlap) must still be found.
sys.path.insert(0, os.path.dirname(SCAN))
import pq_scan  # noqa: E402
edge = "x" * 1590 + "n.apiKey=Math.random()" + "y" * 5000
hits = [h for h in pq_scan.scan_file_text(edge, "edge.js") if h["rule"] == "weak-random-secret"]
assert len(hits) == 1, "hit across a window edge missed: %r" % hits
far = "x" * 9000 + ";const sessionKey = Math.random();" + "y" * 9000
assert any(h["rule"] == "weak-random-secret" for h in pq_scan.scan_file_text(far, "far.js")), "hit deep in a long line missed"

# WireGuard: judged per [Peer], and a commented-out PresharedKey does not count.
wg = sorted((os.path.basename(f["path"]), f["line"]) for f in found if f["rule"] == "wireguard-no-psk")
assert wg == [("wg0.conf", 5), ("wg1.conf", 11)], "wireguard per-peer result wrong: %r" % wg

# A 1.4 MB single-line file stays fast.
import time  # noqa: E402
big = ("var q=function(r){return r*2};" * 50000)[:1_400_000]
t0 = time.time()
pq_scan.scan_file_text(big, "big.js")
elapsed = time.time() - t0
assert elapsed < 10, "1.4 MB line took %.1fs" % elapsed
print("ok: long lines, window edges, per-peer WireGuard, 1.4 MB line in %.2fs" % elapsed)
# ...but a Math.random() and a "key" in different statements are not paired.
apart = "x" * 3000 + ";var r = Math.random();" + "z" * 200 + ";var keyboard = 1;"
assert not any(h["rule"] == "weak-random-secret" for h in pq_scan.scan_file_text(apart, "apart.js")), "unrelated statements paired"
print("ok: unrelated statements on one long line are not paired")

# Nested `git worktree` checkouts are skipped; submodules are not.
import shutil, tempfile  # noqa: E402
tmp = tempfile.mkdtemp(prefix="pq-scan-wt-")
try:
    for sub, gitfile in (("wt", "gitdir: /repo/.git/worktrees/wt\n"), ("mod", "gitdir: ../.git/modules/mod\n")):
        os.makedirs(os.path.join(tmp, sub))
        open(os.path.join(tmp, sub, ".git"), "w").write(gitfile)
        open(os.path.join(tmp, sub, "a.ts"), "w").write("const x = createECDH('prime256v1');\n")
    res = json.loads(subprocess.run([sys.executable, SCAN, tmp, "--format", "json"],
                                    capture_output=True, text=True, check=True).stdout)
    paths = sorted({f["path"] for f in res["findings"]})
    assert paths == [os.path.join("mod", "a.ts")], "worktree/submodule handling wrong: %r" % paths
finally:
    shutil.rmtree(tmp)
print("ok: nested worktrees skipped, submodules scanned")

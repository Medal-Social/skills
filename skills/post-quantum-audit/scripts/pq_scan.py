#!/usr/bin/env python3
"""pq_scan.py - read-only inventory of quantum-vulnerable cryptography in a source tree.

Part of the Medal Social `post-quantum-audit` skill.

  python3 pq_scan.py PATH [--format markdown|json] [--include-tests] [--max-per-rule N]

Standard library only. Opens files for reading, makes no network calls, writes
nothing but its report to stdout. Lines that look like key material are never
printed, and long base64 / hex runs are redacted.

Every hit is a CANDIDATE. The scanner matches text; it cannot tell a comment
from a call, or an algorithm you chose from one a third party dictates. Triage
with references/triage.md before reporting anything.
"""

import argparse
import json
import os
import re
import sys

SKIP_DIRS = {
    ".git", "node_modules", "vendor", "third_party", "dist", "build", "out", ".next",
    ".turbo", ".venv", "venv", "__pycache__", "target", "coverage", ".cache", "Pods",
    "DerivedData", ".gradle", ".terraform", "_generated", ".wrangler", ".output", ".svelte-kit", ".nuxt",
}
SKIP_SUFFIXES = (
    ".lock", ".min.js", ".map", ".snap", ".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".ico", ".pdf", ".woff", ".woff2", ".ttf", ".zip", ".gz", ".tgz", ".jar", ".wasm",
    ".mp4", ".mov", ".mp3", ".d.ts",
)
SKIP_NAMES = {"pnpm-lock.yaml", "package-lock.json", "yarn.lock", "Cargo.lock", "go.sum", "poetry.lock"}
DOC_SUFFIXES = (".md", ".mdx", ".rst", ".txt")
TEST_HINT = re.compile(r"(^|/)(tests?|__tests__|e2e|spec|fixtures?|test-fixtures|testdata|mocks?)(/|$)|\.(test|spec)\.")
MAX_BYTES = 1_500_000
LONG_LINE = 2000        # longer lines are scanned in windows of this size
WINDOW_OVERLAP = 400    # so a pattern split across a window edge is still seen
COMMENT = re.compile(r"^\s*(//|#|\*|/\*|--|<!--|;)")
REDACT = re.compile(r"[A-Za-z0-9+/_=-]{40,}")
NEVER_PRINT = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|AGE-SECRET-KEY-")

# (id, severity, title, why it matters, regex)
# Severity is about the quantum threat, in the order the audit should be worked:
#   high   - confidentiality: recorded today, decrypted later
#   medium - signatures: forgeable only once a quantum computer exists
#   low    - weak today for unrelated reasons, or configuration that blocks the upgrade
#   info   - post-quantum already present, or context worth knowing
RULES = [
    ("kex-asymmetric", "high", "Classical key exchange or public-key encryption",
     "Anything sealed with this can be recorded now and opened later.",
     r"\bECDH\b|\bECDH-ES\b|\bX25519\b|\bx25519\b|Curve25519|curve25519|\bX448\b|createECDH|"
     r"DiffieHellman|RSA-OAEP|RSAES|\bECIES\b|crypto_box|sealedbox|sealed_box|\bDHKEM\b|publicEncrypt"),
    ("file-encryption-recipient", "high", "File or backup encrypted to a classical public key",
     "Backups are the longest-lived ciphertext most teams have.",
     r"\bage1(?!pq)[0-9a-z]{30,}|->\s*X25519\b|gpg\s+(-e|--encrypt)|--recipient\b.*\b(gpg|pgp)|sops.*--age"),
    ("transport-unencrypted", "high", "Transport encryption switched off or not verified",
     "No key exchange to upgrade: the hop is readable today.",
     r"sslmode=(disable|allow|prefer)|DO_NOT_REQUIRE_SSL|rejectUnauthorized:\s*false|InsecureSkipVerify:\s*true|"
     r"verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|ssl\s*=\s*off"),
    ("tls-group-pinned", "low", "TLS / SSH key-exchange list set by hand",
     "A hand-written list overrides the library's post-quantum default.",
     r"ssl_ecdh_curve|ssl_groups|ssl_conf_command\s+Groups|SSLOpenSSLConfCmd\s+(Groups|Curves)|^\s*curves\s+\w|"
     r"KexAlgorithms|CurvePreferences|ecdhCurve|setEcdhCurve|tls-groups|GODEBUG=.*tlsmlkem=0"),
    ("tls-legacy-version", "low", "Old TLS versions allowed",
     "Hybrid key exchange needs TLS 1.3.",
     r"TLSv1(\.0|\.1)?(\s|;|'|\"|$)|SSLv3|TLS_1_0|TLS_1_1|MinVersion:\s*tls\.VersionTLS1[01]|min_tls_version.*1\.[01]"),
    ("signature-asymmetric", "medium", "Classical signatures",
     "Not retroactive: a forgery needs a quantum computer at the time of use.",
     r"\b(RS|PS|ES)(256|384|512)\b|\bEdDSA\b|\bEd25519\b|\bed25519\b|\bECDSA\b|RSASSA|RSA-PSS|RSA-SHA(1|256|384|512)|"
     r"secp256[kr]1|prime256v1|\bP-256\b|ssh-keygen\s+.*-t\s+\w+|minisign|cosign\s+sign"),
    ("wireguard-no-psk", "high", "WireGuard peer without a preshared key",
     "WireGuard's handshake is classical; the optional preshared key is its only post-quantum layer.",
     None),  # file-level rule, see scan_file
    ("legacy-primitive", "low", "Primitive that is weak today",
     "Not a quantum finding. Often dictated by a third party; confirm before changing.",
     r"\bMD5\b|\bmd5\(|\bSHA-?1\b|\bsha1\b|HMAC-SHA1|\b3DES\b|\bDES-EDE|\bRC4\b|AES-(128|192|256)-ECB|\bECB\b"),
    ("weak-random-secret", "low", "Non-cryptographic randomness near a secret",
     "Not a quantum finding, but found by the same sweep.",
     # Same statement only ([^;]{0,80}), so one Math.random() in a minified bundle
     # does not pair with every "key" elsewhere on the line.
     r"(Math\.random\(\)|random\.random\(\)|rand\.Intn|java\.util\.Random)[^;\n]{0,80}(?i:token|secret|key|nonce|password|session)|"
     r"(?i:token|secret|key|nonce|password|session)\w*\s*[:=][^;\n]{0,80}(Math\.random\(\)|random\.random\(\))"),
    ("pq-present", "info", "Post-quantum algorithm already in use",
     "Good. Confirm it is hybrid and that the classical half is still there.",
     r"ML-?KEM|mlkem|ML-?DSA|mldsa|SLH-?DSA|X25519MLKEM768|SecP256r1MLKEM768|X-?Wing|sntrup761|age1pq[0-9a-z]+|Kyber|Dilithium"),
]
COMPILED = [(i, s, t, w, re.compile(p)) for i, s, t, w, p in RULES if p]
META = {i: (s, t, w) for i, s, t, w, _ in RULES}
ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def snippet(line, at=0):
    if NEVER_PRINT.search(line):
        return "[key material - line not shown]"
    if len(line) > 160:  # long or minified line: show the text around the match
        start = max(0, at - 40)
        return "..." + REDACT.sub("[redacted]", line[start:start + 160].strip())[:160] + "..."
    return REDACT.sub("[redacted]", line.strip())[:160]


def windows(line):
    """Yield (offset, text). Long lines are scanned in overlapping windows so a
    minified bundle is still covered while every regex runs on bounded input."""
    if len(line) <= LONG_LINE:
        yield 0, line
        return
    step = LONG_LINE - WINDOW_OVERLAP
    for off in range(0, len(line), step):
        yield off, line[off:off + LONG_LINE]
        if off + LONG_LINE >= len(line):
            break


def wireguard_peers_without_psk(lines):
    """Line numbers of [Peer] sections that have no (uncommented) PresharedKey."""
    if not any(l.strip() == "[Interface]" for l in lines):
        return []
    missing, peer_line, has_psk = [], None, False
    for n, l in enumerate(lines + ["[End]"], 1):
        t = l.strip()
        if t.startswith("[") and t.endswith("]"):
            if peer_line is not None and not has_psk:
                missing.append(peer_line)
            peer_line, has_psk = (n if t == "[Peer]" else None), False
        elif peer_line is not None and re.match(r"PresharedKey\s*=\s*\S", t):
            has_psk = True
    return missing


def scan_file(path, rel):
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return []
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError:
        return []
    if b"\x00" in raw[:4096]:
        return []
    return scan_file_text(raw.decode("utf-8", errors="replace"), rel)


def scan_file_text(text, rel):
    out = []
    lines = text.splitlines()
    for n, line in enumerate(lines, 1):
        is_comment = bool(COMMENT.match(line))
        for rid, sev, _title, _why, rx in COMPILED:
            for off, chunk in windows(line):
                m = rx.search(chunk)
                if m:  # one hit per rule per line, even on a long line
                    out.append({"rule": rid, "severity": sev, "path": rel, "line": n,
                                "comment": is_comment, "snippet": snippet(line, off + m.start())})
                    break
    if "[Peer]" in text:
        for n in wireguard_peers_without_psk(lines):
            out.append({"rule": "wireguard-no-psk", "severity": "high", "path": rel, "line": n,
                        "comment": False, "snippet": "[Peer] section with no PresharedKey"})
    return out


def is_other_worktree(path):
    """A nested `git worktree` checkout (its .git is a file pointing at .../worktrees/...).
    Scanning it would report the same code again, once per checkout. Submodules
    (.git pointing at .../modules/...) are part of the project and are kept."""
    try:
        with open(os.path.join(path, ".git"), "r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(4096)
    except OSError:
        return False
    return head.startswith("gitdir:") and "/worktrees/" in head.replace(os.sep, "/")


def walk(root, include_tests, include_docs):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in SKIP_DIRS and not is_other_worktree(os.path.join(dirpath, d)))
        for name in sorted(filenames):
            if name in SKIP_NAMES or name.endswith(SKIP_SUFFIXES):
                continue
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if os.path.islink(path):
                continue
            if not include_docs and name.endswith(DOC_SUFFIXES):
                continue
            if not include_tests and TEST_HINT.search(rel.replace(os.sep, "/")):
                continue
            yield path, rel


def render_markdown(findings, files, cap):
    out = ["# Post-quantum scan (candidates, not conclusions)", "",
           "Scanned %d files, %d candidate lines. Triage every row before reporting it." % (files, len(findings)), ""]
    by_rule = {}
    for f in findings:
        by_rule.setdefault(f["rule"], []).append(f)
    for rid in sorted(by_rule, key=lambda r: (ORDER[META[r][0]], r)):
        sev, title, why = META[rid]
        rows = by_rule[rid]
        code = [r for r in rows if not r["comment"]]
        out += ["## [%s] %s (`%s`)" % (sev, title, rid), "",
                "%s %d hits in %d files; %d on comment lines." % (
                    why, len(rows), len({r["path"] for r in rows}), len(rows) - len(code)), ""]
        shown, per_file = 0, {}
        for r in code + [r for r in rows if r["comment"]]:
            if per_file.get(r["path"], 0) >= 2:
                continue
            per_file[r["path"]] = per_file.get(r["path"], 0) + 1
            out.append("- `%s:%d`%s  %s" % (r["path"], r["line"], " (comment)" if r["comment"] else "", r["snippet"]))
            shown += 1
            if shown >= cap:
                out.append("- ... %d more; rerun with --format json for all of them" % (len(rows) - shown))
                break
        out.append("")
    return "\n".join(out)


def main():
    ap = argparse.ArgumentParser(description="Read-only inventory of quantum-vulnerable cryptography.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--format", choices=["markdown", "json"], default="markdown")
    ap.add_argument("--include-tests", action="store_true", help="also scan tests and fixtures")
    ap.add_argument("--include-docs", action="store_true", help="also scan .md / .rst / .txt")
    ap.add_argument("--max-per-rule", type=int, default=40)
    args = ap.parse_args()
    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        sys.stderr.write("not a directory: %s\n" % root)
        return 2
    findings, files = [], 0
    for path, rel in walk(root, args.include_tests, args.include_docs):
        files += 1
        findings += scan_file(path, rel)
    findings.sort(key=lambda f: (ORDER[f["severity"]], f["rule"], f["path"], f["line"]))
    if args.format == "json":
        json.dump({"files": files, "findings": findings,
                   "rules": {i: {"severity": s, "title": t, "why": w} for i, (s, t, w) in META.items()}},
                  sys.stdout, indent=1)
        sys.stdout.write("\n")
    else:
        sys.stdout.write(render_markdown(findings, files, args.max_per_rule) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())

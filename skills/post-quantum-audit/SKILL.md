---
name: post-quantum-audit
description: Use when asked whether an app, codebase, domain or infrastructure is post-quantum ready, quantum-safe or exposed to "harvest now, decrypt later"; when someone says a site "is post-quantum now" and wants to know what is left; when auditing TLS, SSH, VPN, database, backup or token cryptography for ML-KEM / ML-DSA readiness; or when a post-quantum scanner grade needs explaining.
---

# Post-quantum audit

## Overview

A read-only audit that answers one question honestly: **which of our data could be recorded today and decrypted later, and which hop lets that happen?**

The core idea is a **hop map**. Encryption is not a property of a product; it is a property of each hop between two machines, and of each ciphertext at rest. A green padlock with hybrid key exchange covers one hop: the visitor to the edge. Everything behind it (edge to origin, tunnel, app to database, replication, backups) is a separate hop with its own answer. Most teams that "turned on post-quantum" upgraded the first hop and nothing else.

This skill audits and reports. It changes no code, no configuration and no keys.

## When to use

- "Are we post-quantum ready?" / "What's left after we enabled it on the website?"
- A scanner gave a grade and someone wants to know what it does and does not mean.
- Before writing a migration plan, to get the inventory and the order right.
- Periodically: library defaults and CA support change every few months.

Not for:

- Performing the migration. This skill ends with a ranked list; changing key exchange, token formats or backup keys is separate, reviewed work.
- A general security review. Findings that are not about quantum risk are reported in their own section and kept out of the ranking.
- Compliance attestation. The report is engineering evidence, not a certificate.

## Requirements

| # | Requirement | Level |
|---|---|---|
| 1 | Change nothing. No edits, commits, config changes, key rotation or deploys | MUST |
| 2 | Never read, print or copy private keys, tokens, `.env` values or preshared keys. Report a path or "set / not set" only | MUST NOT |
| 3 | Probe only hosts the user owns or has named. Ask before probing anything inferred from the code | MUST |
| 4 | **Probe, don't infer.** A version number or a vendor's blog post is not evidence that a hop negotiates hybrid key exchange; a handshake is | MUST |
| 5 | Mark every row `verified` (you saw the handshake or the config), `inferred` (from code or docs), or `unknown`. Never present inferred as verified | MUST |
| 6 | Rank confidentiality before signatures, and long-lived data before short-lived | MUST |
| 7 | Triage every scanner hit before reporting it. A raw hit count is not a finding | MUST |
| 8 | Say what is post-quantum, not that the system is "quantum-proof" or "quantum-safe" | MUST |
| 9 | Do not tell the user their cryptography "is broken". Nothing public shows RSA, elliptic curves or ML-KEM broken | MUST NOT |

## Patterns

### 1. Scope

Ask (or work out, then confirm) four things: the public hostnames, where the code and infrastructure config live, which data must stay secret for more than a few years, and which hosts you may probe. If you may not log in to servers, say so in the report: internal hops will be `inferred` at best.

### 2. Draw the hop map

List every hop the data crosses and every place it rests. Use `references/hops.md` as the checklist. A typical web product has ten to fifteen:

```text
visitor -> CDN/edge -> origin proxy -> app -> database -> replica
                    \-> tunnel ->/          \-> cache / queue / object store
admin -> SSH -> servers          app -> third-party APIs
database -> backup file -> offsite storage        secrets store -> CI -> servers
```

### 3. Probe every hop you can reach

```bash
scripts/pq_probe.sh tls app.example.com                       # public HTTPS
scripts/pq_probe.sh tls db.internal:5432 --starttls postgres  # run from inside the network
scripts/pq_probe.sh ssh bastion.example.com                   # stops after key exchange, no login
sudo scripts/pq_probe.sh wg                                   # on a WireGuard host: preshared key set/none per peer
```

`hybrid ok X25519MLKEM768` means that hop is protected against later decryption. `cert-sig=` is the certificate's signature and will be classical: no public certificate authority issues post-quantum certificates yet, and that is expected. Per-hop commands for origins behind a CDN, tunnels, WireGuard and databases are in `references/hops.md`.

### 4. Scan the code and config

```bash
python3 scripts/pq_scan.py /path/to/repo                 # markdown, grouped by rule
python3 scripts/pq_scan.py /path/to/repo --format json   # every hit
```

Standard library only, read-only, no network. It reports candidates in the order the audit should be worked: `high` (confidentiality), `medium` (signatures), `low` (weak today or blocking the upgrade), `info` (post-quantum already present).

### 5. Triage

Open every `high` hit and most `medium` ones. For each, decide with `references/triage.md`:

- Is it code, or a comment that mentions an algorithm?
- Do we choose this algorithm, or does a third party or a standard dictate it?
- What does it protect, and for how long must that stay secret?
- Does it sit inside a hop that is already hybrid? (Then it is a second layer, not the only one.)

Expect to dismiss most of the list. In our own first run, 41 "critical" hash findings were all dictated by other parties' webhook formats, one-time-password standards and a tax-authority file format; the finding that mattered most was two lines in a backup workflow.

### 6. Rank

1. **Stored ciphertext sealed to a classical public key**, especially backups and exports. Long-lived, complete, and usually offsite.
2. **Unencrypted or classical hops that cross a network you do not control**: site-to-site VPN, replication, edge to origin.
3. **Application-level public-key encryption** where you own both ends (pairing, escrow, sealed tokens).
4. **Classical hops inside one private network.**
5. **Long-lived signatures**: update signing, code signing, document signing, internal certificate authorities.
6. **Short-lived signatures**: session and access tokens, TLS certificates. Last, and often blocked on libraries or providers.

Symmetric encryption, HMAC and password hashing are not on this list: a quantum computer weakens them without breaking them. AES-256, ChaCha20, HMAC-SHA-256 and modern password hashes need no change.

### 7. Report

Give the user, in this order:

1. One sentence: what is post-quantum today and what is not.
2. The hop map as a table: hop, what it carries, today's key exchange, status (`hybrid` / `classical` / `unencrypted`), evidence (`verified` / `inferred` / `unknown`).
3. Ranked findings, each with `file:line` or the probe output, what it protects, and the smallest fix.
4. What cannot change yet and who it is waiting on (public CAs, identity providers, a library).
5. Findings that are not quantum-related, separately.
6. What you could not check.

## Common gotchas

| Symptom | What is actually going on |
|---|---|
| "The scanner says A, so we are done" | Public scanners grade the visitor-to-edge hop and the certificate. They cannot see anything behind the edge |
| A stronger certificate curve raised the grade | A larger classical curve is still classical. The certificate is a signature, and signatures are not the urgent half |
| "We use WireGuard, so the link is modern" | WireGuard's handshake is classical. Its optional preshared key is the only post-quantum layer; check that every peer has one |
| The CDN supports post-quantum to origins | Only if your origin's TLS library negotiates it. Probe the origin directly |
| Backups are "encrypted" | Ask to what. A file sealed to a classical public key is exactly what an attacker stores for later |
| App to database is on a private network, so TLS is off | That is an unencrypted hop today, before any quantum question. Report it as such |
| The scanner found hundreds of SHA-1 and elliptic-curve hits | Most are comments, tests, or formats dictated by someone else. Triage before counting |
| Tokens are RS256 or ES256 | Real, but last in line: forging one needs a quantum computer at the moment of use. HS256 tokens are already fine |
| A dependency ships ML-KEM helpers | Building blocks are not a migration. Check whether the framework actually uses them for sessions and tokens |
| The local `openssl` says the group is unknown | macOS ships LibreSSL, which cannot offer hybrid groups. Use OpenSSL 3.5 or newer |

## Reference

- `scripts/pq_probe.sh`: handshake probe for TLS (including STARTTLS databases and mail) and SSH, and a WireGuard preshared-key check.
- `scripts/pq_scan.py`: source and config scanner.
- `references/hops.md`: the hop checklist, with the command that verifies each hop.
- `references/triage.md`: how to classify a scanner hit, and what is not a quantum problem.
- Standards: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA). Check current library and provider support at audit time rather than trusting any table, including this skill.

# Last verified: 2026-12-06

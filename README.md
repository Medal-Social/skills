# Medal Social Skills

Agent skills we use on our own platform at [Medal Social](https://medalsocial.com) and share with the community. Each one started as work we had to do ourselves.

| Skill | What it does |
|---|---|
| [`post-quantum-audit`](skills/post-quantum-audit/SKILL.md) | A read-only, hop-by-hop audit of what an attacker could record today and decrypt later: public TLS, origin, tunnels, databases, replication, SSH, backups and tokens. |

## post-quantum-audit

Turning on post-quantum key exchange at the CDN upgrades one hop: the visitor to the edge. This skill maps every other hop and every stored ciphertext, probes the ones it can reach, scans the code and config for the rest, and ranks what it finds by how long the data must stay secret.

It changes nothing. It ships two small tools you can also run by hand:

```bash
# Does this endpoint negotiate hybrid post-quantum key exchange? (needs OpenSSL 3.5+)
skills/post-quantum-audit/scripts/pq_probe.sh tls app.example.com
skills/post-quantum-audit/scripts/pq_probe.sh tls db.internal:5432 --starttls postgres
skills/post-quantum-audit/scripts/pq_probe.sh ssh server.example.com
sudo skills/post-quantum-audit/scripts/pq_probe.sh wg      # on a WireGuard host: preshared key per peer

# Inventory of quantum-vulnerable cryptography in a source tree (Python 3.9+, no dependencies)
python3 skills/post-quantum-audit/scripts/pq_scan.py /path/to/repo
```

Then ask your agent: *"Run a post-quantum audit of this repo and of example.com."*

### What it is not

An audit by a tool is engineering evidence, not a certificate. The scanner reports candidates, and the skill tells the agent to triage each one and to label everything it did not verify. Nothing here implements cryptography or changes your systems.

## Install

Claude Code:

```text
/plugin marketplace add Medal-Social/skills
/plugin install medal-skills@medal-skills
```

Any agent that reads the Agent Skills format: copy a folder from `skills/` into your agent's skills directory (for Claude Code, `~/.claude/skills/` or `<repo>/.claude/skills/`).

Read a skill and its scripts before you install it. That applies to ours too.

## Tests

```bash
python3 tests/test_scan.py     # scanner, against tests/fixture
python3 tests/test_probe.py    # probe, with stubbed openssl / wg (replays real Postgres handshakes)
tests/live_postgres.sh         # optional: probes two throwaway local Postgres containers (needs docker, OpenSSL 3.5+)
```

## Contributing

Issues and pull requests are welcome, especially false positives and hops we missed. Please do not include real hostnames, keys or customer data in reports.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

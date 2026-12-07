# The hop checklist

One row per hop in the final report. For each: what it carries, how to verify it, and what "done" looks like. Commands are read-only. Replace the example hosts with the user's.

Evidence levels: **verified** means you ran the command and saw the result. **inferred** means you read code, config or documentation. **unknown** means neither.

## 1. Visitor to edge (CDN, load balancer, or the app itself)

```bash
scripts/pq_probe.sh tls www.example.com
```

Probe every public hostname, not only the main one: API, websocket, auth, webhook, admin and staging hosts are often on different certificates or different providers. Done: `hybrid ok` and `classical ok` on every host.

## 2. Edge to origin

The edge terminates the visitor's TLS and opens a second connection to your origin. That second connection is hybrid only if **your origin's** TLS library negotiates it.

```bash
# Straight at the origin, bypassing the edge. Run from a host the origin's firewall accepts.
scripts/pq_probe.sh tls 203.0.113.10:443 --sni app.example.com
```

If the origin only accepts the edge (client certificates, IP allow-list), run the probe on the origin against `127.0.0.1:443`, or read the proxy's configuration and mark the row `inferred`. Look for a hand-written curve or group list in the proxy config: it overrides a post-quantum default.

## 3. Tunnels between edge and origin

Outbound tunnel daemons carry their own transport encryption. Check the daemon's version and its post-quantum setting in the vendor's current documentation, and check the daemon's own logs or metrics for the negotiated curve. Mark `inferred` unless you saw the negotiated value.

## 4. Service to service

Internal HTTP, gRPC and service-mesh traffic. Probe each listener from inside the network with `pq_probe.sh tls`. Clients matter as much as servers: search the code for custom TLS options (curve lists, minimum versions, certificate verification switched off).

## 5. App to database, cache and queue

```bash
scripts/pq_probe.sh tls db.internal:5432 --starttls postgres
scripts/pq_probe.sh tls db.internal:3306 --starttls mysql
scripts/pq_probe.sh tls cache.internal:6380
```

PostgreSQL before 18 negotiates a single group set by `ssl_ecdh_curve` (default `prime256v1`), so it cannot do hybrid key exchange at all. PostgreSQL 18 added `ssl_groups`; with OpenSSL 3.5 underneath, a list that starts with `X25519MLKEM768` does. The probe reports the classical group by name (`prime256v1`, `X25519`), which tells you which case you are in.

First check whether the hop is encrypted at all. `sslmode=disable`, a "do not require SSL" flag, or `ssl = off` on the server means the hop is plaintext; report it as **unencrypted**, which is a finding today regardless of quantum computers. Managed databases: probe the endpoint the same way.

## 6. Replication and site-to-site links

The link between two sites usually carries the whole database and crosses a network you do not control. It ranks high.

WireGuard: the handshake is classical. The optional preshared key adds a symmetric layer that a quantum computer does not break.

```bash
# On the WireGuard host. Prints "set" or "none" per peer, never the key itself;
# exits 1 if any peer has none. Defaults to every interface.
sudo scripts/pq_probe.sh wg wg0

# The same check without the script:
sudo wg show wg0 preshared-keys | awk '{ print $1, ($2 == "(none)" ? "none" : "set") }'
```

In a repository, look at the config templates: a `[Peer]` section with no `PresharedKey` line (a commented-out one counts as none) is the finding (`pq_scan.py` reports this as `wireguard-no-psk`). IPsec: check the configured key-exchange groups. TLS-based VPNs: probe as TLS.

## 7. Admin access (SSH)

```bash
scripts/pq_probe.sh ssh server.example.com
```

The probe stops after key exchange and never logs in. Recent OpenSSH negotiates a hybrid key exchange by default, so the usual finding is a hand-written `KexAlgorithms` line pinning older algorithms, or an old server. Host and user keys are signatures: lower priority, note them and move on.

## 8. Backups, exports and archives

The longest-lived ciphertext most teams own, and the most complete. For each backup job find: where the file goes, how long it is kept, and what it is encrypted **to**.

- A passphrase or a symmetric key (for example AES-256): not a quantum finding.
- A public key or recipient (age, PGP, a cloud KMS asymmetric key, RSA-wrapped data keys): a finding if the key is classical.

```bash
# The second line of an age file names the recipient type. It is not secret.
sed -n 2p backup.age | cut -d' ' -f1-2     # "-> X25519" is classical; "-> mlkem768x25519" is hybrid
```

Remember old backups: changing the recipient protects new files only. Whether to re-encrypt or expire old ones is a decision for the user.

## 9. Application-level public-key encryption

Device pairing, sealed tokens, escrow, end-to-end features, encrypted fields whose data keys are wrapped with RSA or elliptic curves. Found by the scanner as `kex-asymmetric`. For each, record what is sealed, how long it lives, and whether you own both ends. Owning both ends means it can move to a hybrid scheme on your schedule; a third-party client means it cannot.

If the exchange happens inside a TLS connection that is already hybrid, the classical inner layer is a second layer rather than the only one. Say so, and rank it below anything that is the only layer.

## 10. Data at rest

Disk, volume and column encryption with symmetric keys is not a quantum finding. Check how the data keys are protected: a symmetric KMS key is fine, an asymmetric one is a finding.

## 11. Signatures and identity

List them, then rank them last:

- Session and access tokens: note the algorithm. HMAC-based (HS256 and similar) is already fine.
- Single sign-on, passkeys and third-party sign-in: dictated by the provider or the authenticator. Document, do not plan to change.
- TLS certificates: classical on every public CA today.
- Software update, code, container and document signing: these verify for years, so they are the first signatures to move once the tooling supports it.

## 12. Things outside the repository

Ask about them explicitly; a code scan will not find them: the CDN and its settings, the secrets manager, CI runners, the email provider, the identity provider, cloud KMS, managed databases, mobile and desktop apps that pin TLS settings, and any remote-support or device-management tooling.

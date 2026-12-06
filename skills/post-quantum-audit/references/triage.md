# Triage: turning scanner hits into findings

`pq_scan.py` matches text. It will report several hundred lines on a medium-sized codebase, and most are not findings. Work through them in severity order and stop reading a rule once its remaining hits are all of a kind you have already classified.

## Four questions per hit

1. **Is it code?** The scanner marks lines that start like a comment. A comment describing an algorithm points at real code nearby; find that and classify it once.
2. **Who chooses the algorithm?**
   - *We do, both ends*: we can change it.
   - *We do, but clients we ship must follow* (mobile app, browser extension, SDK): we can change it, with a transition where old and new are both accepted.
   - *Someone else does* (a webhook sender's signature format, an identity provider, a payment or tax authority's file format, an authenticator-app standard): document it and move on.
3. **What does it protect, and for how long must that stay secret?** Minutes (a session), until rotated (a credential), or years (personal, health, financial records, a full database copy).
4. **Is it the only layer?** A classical exchange inside an already-hybrid TLS connection is a second layer. A classical exchange that produces a file stored for years is the only layer.

## Rule by rule

| Rule | Usually real when | Usually dismissed when |
|---|---|---|
| `file-encryption-recipient` | A backup, export or archive job encrypts to a public key or recipient | The recipient is already a hybrid one |
| `wireguard-no-psk` | A config or a script that writes one has a `[Peer]` and no `PresharedKey` | A test fixture, or a preshared key is injected from a secret store at install time (confirm on the host) |
| `transport-unencrypted` | A production connection string or env file switches TLS off | Local development, tests, or a deliberately unauthenticated probe of someone else's server |
| `kex-asymmetric` | We seal something to a public key: pairing, escrow, sealed tokens, key wrapping | The line documents a third party's scheme, or a library does it inside a hybrid TLS hop |
| `tls-group-pinned` | A proxy or client lists curves or key-exchange algorithms by hand and the list has no hybrid group | The list already starts with a hybrid group |
| `tls-legacy-version` | TLS 1.0 or 1.1 is allowed | The line is a `TLSv1.2 TLSv1.3` list that the pattern caught |
| `signature-asymmetric` | We issue tokens, sign updates or run an internal certificate authority | We verify someone else's signature in their format |
| `legacy-primitive` | We chose MD5, SHA-1, 3DES or ECB for something security-relevant | One-time-password standards, webhook formats, checksums, cache keys, mandated file formats |
| `weak-random-secret` | The value is the only thing protecting access to something | Lock tokens, retry jitter, UI element ids |
| `pq-present` | Always worth one line in the report: say where post-quantum already is | n/a |

## Not quantum problems

Leave these alone, and say so in the report so nobody "fixes" them later:

- AES-256, ChaCha20-Poly1305 and other modern symmetric ciphers. AES-128 is acceptable; prefer 256 for new long-lived data.
- HMAC with SHA-256 or longer, and SHA-256 inside fixed protocols.
- Password hashing (argon2, scrypt, bcrypt, PBKDF2 with a current iteration count).
- HMAC-signed tokens (HS256 and similar).
- SHA-1 inside time-based one-time passwords and inside third-party webhook signatures: weak hash, sound construction, and not yours to change.

## Things the scanner cannot see

- Cryptography done by a framework without any algorithm name in your code: session cookies, sign-in libraries, encrypted ORM fields.
- Algorithms chosen by an environment variable or a dashboard setting.
- Everything outside the repository: see hop 12 in `hops.md`.

## Writing a finding

Each finding in the report needs five things, and nothing else:

- **Where**: `file:line`, or the probe command and its output.
- **What it protects** and for how long that matters.
- **Why it ranks where it does**: exposure and lifetime.
- **Smallest fix**: one sentence. If the fix is "wait for the provider", say who.
- **Evidence level**: verified, inferred, or unknown.

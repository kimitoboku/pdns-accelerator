# ADR 0010: P5 online-signing key boundary and signing model

Status: Accepted (design; memory-serving slice implemented). Online signing is
available only through `auth-server --dnssec-key-bundle` on the memory backend
and is NSEC-only; handler/SQL signing, NSEC3 online proofs, and automatic
rollover rebuilds remain gated.

## Context

ADR 0008 completed presigned DNSSEC and deliberately kept `OnlineSigning`
fail-closed. PowerDNS stores online-signing material in `cryptokeys`
(`id`, `domain_id`, `flags`, `active`, `published`, `algorithm`, `content`).
`content` is an ISC/BIND-format private key and must never become part of the
bounded resolution facts.

The existing boundaries are:

- `auth-engine` is pure and does not perform I/O or hold secrets.
- `auth-storage` returns facts; it does not decide RCODE or sections.
- The handler protocol is the only Rust/C++ boundary and carries only
  resolution facts. It has no reviewed secret path.
- `domain` 0.13.1 exposes signing behind `unstable-sign` /
  `unstable-crypto-sign`; the `ring` backend supports ECDSA P-256/P-384,
  Ed25519, and RSA, and `SecretKeyBytes::parse_from_bind` parses the BIND/ISC
  private-key format used by `cryptokeys.content`.

Online signing also needs denial proofs. An NSEC successor or NSEC3
closest-encloser/next-closer proof cannot be derived from one query's facts
alone; it needs zone-wide ordering or hashing.

## Decision

### 1. Ownership

- Online signing lives in `auth-dnssec` as an immutable signing context plus a
  signer. `auth-server` wires the key source and signer.
- `auth-engine` stays pure and keeps deciding RCODE, AA, TC, and sections. It
  does not receive private keys.
- `auth-storage` keeps returning facts. It must never return private key
  material.
- Private keys must not appear in `ResolutionContext`, `NameFacts`,
  `ResponsePlan`, handler frames, logs, metrics, or error strings.

### 2. Key transport

- v1 loads keys out-of-band through a `KeySource` owned by the control plane
  (`auth-server`), not through the handler protocol.
- The operator exports each `cryptokeys` row into a directory with a numeric
  key ID shared by three files:
  - `<id>.key` — one BIND-format DNSKEY record line (owner, flags, algorithm,
    public key, optional TTL);
  - `<id>.private` — the exact `cryptokeys.content` text (ISC private-key
    format);
  - `<id>.meta` — `key=value` metadata: required `active` and `published`,
    optional `domain_id`, `ttl`, and `zone`.
- The bundle loader validates owner/zone binding, protocol 3, the zone-key flag,
  the absence of the revoke flag, algorithm, key tag, and that the private and
  public keys match. Private files must be `0600`, must not be symlinks, and are
  size-bounded.
- No new MySQL table and no schema change to PowerDNS are required.
- No handler-protocol key opcode is added in v1. Reading keys directly from a
  database in the serving path would require a separate ADR that defines the
  secret transport, authentication, bounds, and threat model.

### 3. Parsing and accepted algorithms

- Parse `content` with
  `domain::crypto::sign::SecretKeyBytes::parse_from_bind`; build the signing key
  with the `ring` backend.
- v1 accepts algorithms **13 (ECDSAP256SHA256)** and **15 (ED25519)**. Any
  other algorithm makes the zone not ready; it is never served unsigned.
- Additional algorithms (RSA/SHA-256, RSA/SHA-512, ECDSA P-384, Ed448) require
  test vectors, key-size policy, and a follow-up decision.
- Validate that the owner is the zone apex, the zone-key flag is set, the
  algorithm matches, and the computed key tag matches the metadata.
- `active` keys sign; `published` keys appear in the DNSKEY RRset. An active
  key that is not published, a duplicate key tag, or a revoked key used for
  signing makes the zone not ready.
- Key role follows the flags: SEP/KSK signs the DNSKEY RRset, non-SEP/ZSK signs
  other RRsets, and a CSK may sign both. At least one usable key set must
  exist.

### 4. Signing context and proof source

- Build an immutable `SigningContext` per `(zone apex, generation)`. It contains
  the DNSKEY RRset, NSEC/NSEC3 chain material, negative TTL inputs, the key-set
  generation, and the signature validity policy.
- The context is built from the same full-zone snapshot source as P7 (ADR
  0011). Online signing does **not** add per-query DB lookups or new handler
  fields.
- Until a full-build source and the signing context exist, `OnlineSigning`
  stays `SERVFAIL`. This ADR accepts a dependency from online signing onto the
  P7 full-build pipeline.
- A later ADR may add a narrower proof source (for example NSEC3 narrow mode)
  if the full-build dependency proves impractical.

### 5. Per-query signing

- The backend returns zone/facts as today. The engine resolves the unsigned
  sections and the negative-proof structure, and marks an online-signing plan
  for signing instead of returning `SERVFAIL`.
- `auth-dnssec::Signer` attaches RRSIGs to answer/authority RRsets and selects
  NSEC/NSEC3 proofs from the `SigningContext`.
- DO handling matches ADR 0008: signatures are attached for DO=1 or explicit
  DNSSEC RR queries; unsolicited DNSSEC records are stripped when DO=0.
- Missing key, missing proof, unsupported algorithm, expired validity, or any
  signing error becomes `SERVFAIL`. Silent unsigned downgrade is forbidden.

### 6. Signature cache

- Bounded LRU cache with both entry-count and byte limits.
- Key: zone ID, generation, key tag, algorithm, canonical RRset bytes,
  inception, expiration, and signer name.
- Invalidate on zone-generation change, key-set change, algorithm change,
  cache clear, or clock outside `[inception, expiration)`.
- Metrics are aggregate only: hits, misses, evictions, entries, bytes. No QNAME,
  owner name, RDATA, or key material in labels.
- Cache entries are signatures, never private keys.

### 7. Rollover

- Honor `active`/`published` at context build time. Pre-publication means
  published but not signing; retirement means no longer signing but still
  published until the operator removes it.
- KSK/ZSK/CSK roles are derived from flags, not from filenames.
- No automatic key generation, timing, or DNSKEY/DS publication. The operator
  drives rollover and triggers a context rebuild.
- A key-set generation is part of the cache key; a rebuild never reuses
  signatures from the old key set.

### 8. Secret handling

- Use `domain`'s secrecy-backed key bytes; do not implement custom secret
  containers.
- Do not derive or print `Debug`/`Display` for structures that contain keys.
  Error messages are redacted and never echo `content`.
- Key files must be `0600` and outside the repository. Startup fails closed if
  the permission check fails.
- Zeroization on drop follows `domain`/`secrecy`; backend key zeroization is
  delegated to `ring` and documented. Memory locking, HSM, and KMS support are
  deferred and require a separate review.
- Key loading and signing must not create per-query allocations that are
  retained beyond the cache bound.

### 9. Readiness and fail-closed behavior

- Readiness is per zone, not global: an online zone is ready only when its keys,
  context, signer, and cache policy are valid.
- Other unsigned/presigned zones may continue to serve while one online zone is
  not ready.
- A not-ready online zone returns `SERVFAIL`; it is never served unsigned and
  never falls back to a presigned answer.

### 10. Verification

- Key parsing: valid/unsupported algorithms, malformed content, wrong owner,
  wrong key tag, active/published combinations, flags/roles, file permissions.
- Signing: positive, NODATA, NXDOMAIN, wildcard, delegation/DS, DNAME, DO=0/1,
  explicit DNSSEC RR queries, missing proof, bad validity.
- Signature verification with the `domain` validator and fixed-time golden
  vectors; compare RRset bytes with a reference signer where possible.
- Cache: hit/miss, eviction bounds, generation/key/algorithm invalidation,
  expiry boundary.
- Rollover: pre-publish, active, retire, KSK/ZSK/CSK, cache isolation.
- Secret leakage: no key bytes in logs, metrics, errors, or panic messages.
- Resolver conformance: BIND/Unbound/Knot validation for signed positive and
  negative answers.

## Implementation slices

1. Enable `unstable-sign`/`unstable-crypto-sign` for `domain`, update
   `versions.lock` and `deny.toml`, and add the key-bundle parser with no
   serving change. **Done.**
2. Build `SigningContext` from the memory zone snapshot and serve online zones
   in memory mode only; add the signer and cache. **Done for NSEC denial behind
   `--dnssec-key-bundle`; handler/SQL zones and NSEC3 proofs remain out of
   scope.**
3. Wire the P7 full-build source so handler/SQL-backed zones can build a
   signing context. **Open.**
4. Add resolver conformance, NSEC3 Opt-Out fixtures, and operator rollover
   documentation. **Open.**

### Memory-serving slice notes

- `auth-server --dnssec-key-bundle <dir>` loads one `KeyBundle`, builds a
  `SigningContext` for the loaded memory-zone apex, and marks that zone
  `OnlineSigning`.
- `SigningService` wraps `auth-engine`'s unsigned plan into a `PreSigned`-shaped
  fact set, so DO=0/1 stripping and section policy stay in the pure engine.
- The shared cache is bounded by entry count and signature bytes. Signing time
  is quantized so cache keys are stable inside a bucket; key-set replacement
  clears the cache.
- Denial proofs are NSEC only. NSEC3 is not configured by this slice, and a
  bare owner-name set cannot build an NSEC3 Opt-Out chain.
- Delegation referrals are explicitly unsupported and remain `SERVFAIL`; DS
  presence/absence at a cut uses the ordinary signed-answer or NODATA path.
- Explicit DNSKEY, RRSIG, and NSEC queries at existing non-ENT names are
  synthesized and signed. An explicit NSEC query at an empty non-terminal is
  an explicit `SERVFAIL` because the unsigned engine has no answer RRset there.
- An unsigned zonefile is required. A zonefile with existing DNSKEY/RRSIG/
  NSEC/NSEC3 material is rejected at startup.

## Consequences

- Online signing depends on the P7 full-build pipeline; P5 completion is
  partially sequenced after P7 work.
- Keys are not read from MySQL by the serving path. Operators must export
  `cryptokeys` rows to the key source until a separate secret-transport ADR is
  accepted.
- Zones using RSA or other non-reviewed algorithms remain unservable by online
  signing until the algorithm set is expanded with test vectors.
- The fast path memory cost grows by one signing context per published online
  zone, in addition to the name index.
- Rejected alternatives: signing in `auth-storage` (mixes storage and crypto),
  keys in handler frames (no reviewed secret path), per-query DB proof lookups
  (reintroduces query-time SQL and unbounded work), and signing from
  per-query facts alone (cannot construct denial proofs).

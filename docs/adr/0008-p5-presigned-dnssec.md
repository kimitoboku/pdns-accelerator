# ADR 0008: P5 presigned DNSSEC serving

Status: Accepted (P5 presigned serving complete; online signing has a
memory-only NSEC slice behind an explicit key bundle)

## Context

P4 serves unsigned zones correctly but the engine refused every signed zone with
`SERVFAIL` to avoid a silent unsigned downgrade. P5 must serve signed zones from
the same PowerDNS `records` model, select NSEC/NSEC3 denial proofs, honour the
request DO bit, and keep storage failure fail-closed. PowerDNS can store either
fully presigned records or online-signing key material in `cryptokeys`.

## Decision

- Implement presigned DNSSEC first. `DnssecMode::PreSigned` is servable.
  `DnssecMode::OnlineSigning` is now servable only through the memory-backend
  `--dnssec-key-bundle` path and an NSEC-only online-signing context (ADR 0010).
  Handler/SQL online signing and NSEC3 online proofs remain `SERVFAIL`.
- `auth-storage` detects signed zones from RRSIG/NSEC/NSEC3/NSEC3PARAM/DNSKEY
  records unless the caller explicitly selected a mode. The existing
  `NameFacts.denial_candidates` list carries preselected proof RRsets and the
  RRSIGs that cover them, so the handler protocol does not need a new field.
- Memory and SQL adapters select NSEC/NSEC3 proofs for:
  - exact NODATA and empty non-terminal NODATA;
  - NXDOMAIN including canonical-order wrap-around;
  - wildcard expansion and wildcard type mismatch;
  - delegation DS presence/absence;
  - DNAME signatures.
- NSEC ordering uses DNSSEC canonical name order, not raw database or wire
  byte order. NSEC3 uses SHA-1 and Base32hex from the `domain`/OpenSSL DNSSEC
  provider, enforces hash algorithm 1, and rejects more than 150 iterations per
  RFC 9276 guidance.
- The engine attaches RRSIGs to answer and authority RRsets only when DO=1 or
  the query type is RRSIG. Explicit DNSSEC RR queries are answered with DO=0
  but without unsolicited RRSIGs. Unsolicited RRSIG/NSEC/NSEC3/NSEC3PARAM
  records are stripped when DO=0.
- A signed answer without the required signature or denial proof is `SERVFAIL`.
  Partial or unverifiable signed data never becomes `NXDOMAIN` or an unsigned
  answer.
- The SQL reference adapter fetches the zone's DNSSEC rows inside the same
  consistent-snapshot transaction. The C++ handler scans the bounded
  `domain_id` DNSSEC row set only after detecting a signed apex; NSEC3 hashed
  names are kept out of the main zone node map so they cannot create false
  ENTs/wildcards. A dedicated proof index is a P7 optimization, not a P5
  correctness requirement.
- EDNS responses echo the request DO bit when the server understood EDNS.

## Tests

- Engine: signed positive/negative DO=0/1, explicit DNSKEY with DO=0, NODATA
  NSEC/NSEC3, NXDOMAIN NSEC/NSEC3, wildcard signature+proof, missing signature
  `SERVFAIL`, online-signing `SERVFAIL`.
- Storage: automatic signed-zone detection, NSEC/NSEC3 proof selection, NSEC3
  iteration bound, SQL differential for NSEC and NSEC3 zones with DO=0/1.
- Handler: C++ golden tests for NSEC3/NSEC3PARAM parsing, Base32hex, known
  NSEC3 SHA-1 hashes, NSEC/NSEC3 denial selection, live signed NSEC/NSEC3
  differential against the memory adapter, plus the live fault suite.

## Consequences

- Presigned unsigned-PoC zones are now served instead of refused.
- Online signing is available only for the memory backend with an explicit key
  bundle and NSEC denial; other backends must presign zones or remain on the
  existing PowerDNS path.
- The SQL/handler proof path materializes DNSSEC rows; P7 may add a served
  generation/proof index to avoid that work.
- Full DNSSEC conformance still depends on independent validating-resolver and
  NSEC3 Opt-Out/key-rollover fixtures.

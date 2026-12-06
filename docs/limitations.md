# Limitations and experimental status

`pdns-accelerator` is an experimental research prototype. It is **not
production-ready**, has no SLO, and must not be presented as a production DNS
service. This page lists what is intentionally incomplete so the gaps are not
mistaken for finished behavior. The authoritative remaining-work list is
`docs/TODO.md`.

## Resolution behavior

Implemented: authoritative positive answers, NODATA, NXDOMAIN, empty
non-terminals, wildcards, delegation and in-bailiwick glue, DS at a zone cut,
DNAME synthesis, negative TTL, UDP/TCP with EDNS(0), and bounded truncation.

Not implemented or intentionally limited:

- No AXFR/IXFR, NOTIFY, UPDATE, recursion, or administration API.
- No TSIG on ordinary queries.
- CNAME/DNAME chains are returned, not chased server-side.
- `ANY` returns all RRsets at the name; RFC 8482 minimal-answer behavior is not
  implemented.
- The server loads one zone with `--zone-file`, or multiple `*.zone` files with
  `--zone-dir` (the file stem is the apex).
- Only `domain`-based wire parsing/building is supported; no custom codec exists.

## DNSSEC

- Presigned zones are served with selected RRSIG/NSEC/NSEC3 proofs.
- Online signing is limited to the memory backend with
  `--dnssec-key-bundle` and NSEC denial. Positive answers, DNSKEY/RRSIG/NSEC
  queries at existing non-ENT names, NODATA, NXDOMAIN, wildcard cases, and DS
  presence/absence at a cut are signed; handler/SQL signing, NSEC3 online
  proofs, strict referral proofs, and automatic rollover rebuilds are not. An
  explicit NSEC query at an empty non-terminal is an explicit `SERVFAIL`.
  Missing keys or unsupported cases return `SERVFAIL` rather than being served
  unsigned.
- ADR 0010 defines the key boundary: keys are loaded out-of-band by the Rust
  control plane, no key material crosses the handler protocol, and signing uses
  a per-zone `SigningContext`. The key-bundle loader, signing context, signer,
  bounded cache, and rollover policy are wired for the memory slice; the cache
  is cleared on key-set replacement.
- Missing or insufficient proofs return `SERVFAIL`; this is deliberate.
- NSEC3 Opt-Out remains unimplemented.
- Independent validating-resolver conformance is recorded for presigned
  NSEC/NSEC3 and the memory NSEC online slice; see
  `docs/profiling/p5-dnssec-conformance.md` and
  `docs/profiling/p5-online-conformance.md`. Handler/SQL online signing,
  NSEC3 online proofs, referral proof coverage, and non-13 online algorithms
  remain open.
- There is no dedicated signed-proof index; signed zones still materialize the
  zone's DNSSEC rows.

## Storage and indexing

- The SQL adapter behind `--mysql-url` is a **comparison/test reference only**.
  Do not use it as a production fallback.
- P4 positive lookups use candidate-name index seeks. Descendant/ENT checks use
  the ADR 0007 reverse-name index when the optional migration is applied;
  otherwise a safe `records.domain_id` fallback scan remains.
- P7 Name Index has two forms:
  - `--name-index` is a one-shot memory full-build snapshot with explicit
    generation publication.
  - `--cdc-url` (feature `cdc`) runs a GTID-anchored SQL snapshot, continuous
    `mysqlbinlog`/`mysql_common` tail, ordered idempotent applier, automatic
    rebuild, and serving through `CdcIndex` with a health gate and authoritative
    fallback.
  A cooperative external barrier, persisted snapshots, external-writer
  detection, signed proof indexes, and handler 0-RPC are not implemented.
  ADR 0011 defines the contract; the MySQL 8.4.13
  API/privilege/event/retention behavior has been verified by a spike. See
  `docs/p7-cdc.md`.
- The memory backend's zone selection is a linear scan over the loaded zones.
  It is fast for a few zones but falls to ~124k QPS at 1000 zones on the
  benchmark host; the P7 name index uses a suffix-keyed map and stays flat.
- The SQL reference adapter performs a domain-scoped DNSSEC-type scan for
  unsigned zones. Without a `records(domain_id,type)` index, a 1M-row zone
  exceeds the 50 ms query deadline and returns `SERVFAIL` (fail-closed). The
  saturation capture uses a benchmark-only `pdns_ref` index so its resolution
  path can be measured; this is not a production schema change.
- Signed zones are `Unavailable` to the Name Index and fall back to the
  authoritative backend.
- No general query cache exists.
- Storage failure becomes `SERVFAIL`; partial data never becomes `NXDOMAIN`.

## Operations

- No HTTP health, readiness, or metrics endpoint. The handler adapter emits
  aggregate counters when `PDNS_HANDLER_STATS_INTERVAL` is set.
- No built-in TLS, ACL, rate limiting, or DoS protection. The UDP/TCP listener
  is intended for a controlled test network.
- No high availability, failover, or automatic resharding.
- No deployment automation or migration runner. The ADR 0007 migration is a
  manual, additive SQL step.
- No production capacity model or load evidence on fixed hardware.
- Logs and metrics must not contain QNAME, source IP, keys, or RDATA; keep that
  invariant when adding instrumentation.

## Evidence gaps

The repository contains a 5-repetition 1M-record large-zone capture, a quick
benchmark matrix, a one-host 1k-1M-record / 1-1000-zone saturation comparison, a
1M/10M full-build snapshot memory/duration measurement, and SQL statement
counters. It does **not** contain:

- a 10M DNS-serving run, cold/warm-cache matrix, full matrix, or
  fixed-offered-rate latency curves;
- a PowerDNS call-graph/source-counter profile;
- a full-mysqld+plugin ASan/UBSan build;
- a coverage-guided fuzz campaign;
- a 1h or 72h soak result;
- a production baseline on fixed target hardware.

See `docs/benchmarking.md` and `docs/profiling/results/README.md` for what the
existing numbers do and do not mean.

## Build and toolchain

- Default workspace MSRV is Rust 1.87.
- The optional `sql` feature requires Rust 1.89 or newer because of its
  dependency tree. CI checks both.
- MySQL compatibility is pinned to 8.4.13 for the handler adapter; see
  `versions.lock` and ADR 0001.

## Distribution

The MySQL DAEMON plugin is built from the MySQL source tree and loaded into
`mysqld`. Its binary and image distribution are under legal/license review.
No plugin binary or handler image is published. See `NOTICE` and
`mysql-plugin/README.md`.

# Changelog

All notable changes to this project are documented here. The project is
pre-release and does not yet have production support.

## [Unreleased]

### Added

- Rust authoritative DNS data plane with UDP/TCP transport, EDNS, truncation,
  pure resolution engine, memory backend, and zonefile handling.
- SQL reference adapter for the PowerDNS generic-MySQL schema, behind the `sql`
  feature and explicitly not a production fallback.
- MySQL 8.4.13 DAEMON handler plugin with persistent UDS, worker-owned THDs,
  consistent-snapshot reads, bounded materialization, candidate-name index
  seeks, and ADR 0007 reverse-name descendant index.
- Live handler differential/fault suite, C++ golden/ASan tests, and local
  large-zone/matrix/evidence/soak/fuzz tooling.
- Presigned DNSSEC: RRSIG attachment, NSEC/NSEC3 proof selection, DO handling,
  fail-closed signed serving, SQL and C++ signed differentials (ADR 0008).
- P7 Name Index core: immutable full-build snapshot, reversed-label lookup,
  explicit generation publication, fallback policies, and memory-only
  `auth-server --name-index` (ADR 0009).
- Initial OSS project files: MIT/Apache-2.0 licenses, NOTICE, third-party
  inventory, security policy, contribution guide, code of conduct, changelog,
  GitHub templates, toolchain pin, and editor attributes.
- Dependency-license policy (`deny.toml`, `cargo-deny`) for the default and fuzz
  workspaces, plus CI jobs for the SQL differential, C++ golden/ASan, MSRV
  (1.87 and 1.89), and secret scanning.
- Operations, limitations, benchmarking, project/versioning, ADR index, and
  C++ adapter README pages.
- ADR 0010 records the online-signing key boundary (Rust-side signing, out-of-band
  keys, no handler key transport) and ADR 0011 records the GTID-anchored
  snapshot/CDC contract with handler 0-RPC explicitly deferred.
- Online-signing key-bundle loader (`auth-dnssec::keys`): validates Ed25519 and
  ECDSA P-256 keys, `active`/`published`, flags, owner/zone binding, key tags,
  `0600` private files, and builds the DNSKEY RRset.
- Online-signing core modules: `SigningContext` with NSEC/NSEC3 proof material,
  a per-RRset RRSIG signer, a canonical-RRset-digest signature cache with
  entry/byte bounds, and a pure KSK/ZSK/CSK rollover policy.
- Memory-only online signing through `auth-server --dnssec-key-bundle`: matching
  zones are marked `OnlineSigning`, NSEC denial proofs and RRSIGs are attached,
  and handler/SQL, NSEC3 proofs, referrals, missing keys, and signing errors stay
  fail-closed.
- Independent-validator DNSSEC conformance harness for presigned NSEC/NSEC3
  zones (`tools/dnssec_conformance.sh`) plus 38 memory NSEC online-signing
  cases, with BIND `delv`, Unbound, ldns `drill`, and Knot `kdig` (116 total).
- `p7-cdc` control plane: GTID-set parsing/containment, schema fingerprint,
  GTID-anchored consistent snapshot, ordered idempotent CDC applier, and an
  atomic publication gate, with MySQL 8.4.13 integration tests.
- One-shot MySQL binlog transport in `p7-cdc` (feature `binlog`) using external
  `mysqlbinlog` raw files plus `mysql_common` decoding, with GTID/gap/DDL
  handling and a disposable MySQL 8.4.13 integration test.
- MySQL 8.4.13 GTID/binlog spike with a reproducer, raw evidence, and verified
  API/privilege/event/retention behavior under
  `docs/profiling/p7-mysql-gtid-spike.md`.
- Multi-zone memory serving via `auth-server --zone-dir` (one `*.zone` file per
  zone, file stem as apex) and a configurable handler RPC connection pool via
  `--handler-connections`.
- Saturation benchmark harness (`tools/gen_bench_dataset.py`,
  `tools/dnsperf_bench.py`, `tools/run_backend_bench.py`) and a one-host
  comparison of PowerDNS gmysql, memory, name index, SQL reference, and the
  C++ handler across zones, record counts, and NXDOMAIN ratios
  (`docs/profiling/p6-backend-benchmark.md`).

- P7 continuous CDC serving: `p7-cdc` adds an idempotent `MysqlbinlogTail`,
  `CdcRuntime` (full build, catch-up, publication, lag/gap/DDL invalidation,
  automatic rebuild), `CdcIndex` with authoritative fallback, quiescence and
  readiness status, and `auth-server --cdc-url` (feature `cdc`). MySQL 8.4.13
  integration covers continuous updates, quiet ticks, DDL recovery, retention
  gaps, and serving.
- 1M/10M full-snapshot build measurement (`p7-cdc` `snapshot_bench` example)
  and the `docs/profiling/p7-snapshot-rebuild.md` evidence record.
- Blog workload benchmark harness (`tools/gen_blog_dataset.py`,
  `tools/run_blog_bench.py`) covering NXDOMAIN ratios, Kaminsky-style random
  subdomains, REFUSED/mixed RCODE streams, and large TXT over TCP, with the
  captured results in `docs/profiling/blog-workload-benchmark.md`.

### Changed

- TCP responses now write the two-byte length prefix and DNS payload in one
  `write_all` and set `TCP_NODELAY` on accepted connections, avoiding
  Nagle/delayed-ACK stalls on small TCP responses (for example large-TXT
  benchmarks that previously inverted as payload size grew).

- Fixed `--disable-tcp` so the UDP listener remains active instead of exiting
  immediately with the placeholder TCP task.
- P7 is no longer described as a memory-only snapshot: the accepted ADR 0011
  scope now includes continuous tailing and serving publication with fallback.
  External barriers, persisted snapshots, signed proof indexes, and handler
  0-RPC remain deferred.

- Removed the TCP peer-IP field from the debug log to keep the no-source-IP
  logging invariant.
- Marked workspace crates `publish = false`; the optional `sql` feature is
  documented as requiring Rust 1.89.

### Deferred / not production-ready

- Handler/SQL online signing, NSEC3 online proofs, and automatic rollover
  rebuilds.
- External CDC barriers, persisted snapshots, signed proof indexes, and handler
  0-RPC. Continuous tailing and serving publication exist; these remaining
  items do not.
- NSEC3 Opt-Out, full recursive referral conformance, and non-ECDSA online
  signing algorithms.
- 10M DNS-serving measurements (the 10M build memory is measured), PowerDNS
  call-graph profiling, full-mysqld
  sanitizers, 1h/72h soak evidence, and coverage-guided fuzzing.
- The expanded remote CI run, release provenance, and the deferred
  MySQL/PowerDNS legal/license review.

See `docs/TODO.md` and `docs/profiling/p6-hardening.md` for the authoritative
remaining work.

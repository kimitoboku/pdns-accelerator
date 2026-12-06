# AGENTS.md

Instructions for coding agents working in this repository.

## Read first

1. `docs/architecture.md` (current implemented components and runtime flows).
2. `docs/adr/0001`..`0011` (accepted decisions and open gates).
3. `docs/TODO.md` (authoritative remaining work, milestones, and the OSS
   public-readiness gate).
4. `docs/profiling/p3-cpp-handler-adapter.md`,
   `docs/profiling/p4-candidate-index.md`,
   `docs/profiling/p4-powerdns-baseline.md`,
   `docs/profiling/p6-hardening.md`,
   `docs/profiling/p6-backend-benchmark.md`, and
   `docs/profiling/results/README.md` (evidence, deferred items, raw-data
   layout).
5. `README.md` (current status and commands).

The architecture document describes the implemented state; it is not a claim
that the remaining roadmap is complete. Do not implement an unverified MySQL API
by guessing.

## Current milestone

- P1/P2 are implemented: transport facade, pure engine, memory backend.
- Rust-side handler work is implemented: handler protocol, UDS client,
  `auth-server --handler-socket`, and the SQL reference adapter.
- `auth-server --mysql-url` also runs the SQL reference adapter behind the
  `sql` feature.
- `deploy/docker-compose.yml` provides MySQL 8.4, PowerDNS 5.0.10, Poweradmin,
  the Rust data plane, and a `handler` profile for MySQL 8.4.13 plus the C++
  adapter.
- The historical P0 MySQL handler build/API gate passed on MySQL 8.4.13.
  The standalone probe code and `make p0-spike` target were removed after the
  P3 adapter superseded them; ADR 0001 keeps the decision record.
- P3 is complete: `mysql-plugin/adapter` is a dynamic MySQL DAEMON plugin with a
  persistent UDS, worker-owned THDs, a consistent snapshot read path, bounded
  materialization, and live differential/fault tests.
- P4 is implemented for the unsigned PoC: candidate-name index seeks,
  aggregate metrics, and local smoke/large-zone/matrix/soak/fuzz/evidence
  harnesses. The C++ adapter
  uses suffix candidates through `domains.name_index`; the SQL reference uses a
  bounded `name IN (...)` query. Records use `records.nametype_index`; a
  bounded glue pass follows candidate NS records. `tools/dns_bench.py`/`make
  bench` and `tools/gen_pdns_zone.py`/`make large-zone` provide fixture-local
  measurements only.
- ADR 0007 adds an optional `records.name_reversed` generated column and
  `domain_id_name_reversed` index. Descendant/ENT checks use that index when
  present. Without the migration, keep the safe `records.domain_id` fallback;
  do not assume the existing name index can do suffix scans.
- P5 presigned DNSSEC is implemented under ADR 0008: RRSIG attachment,
  NSEC/NSEC3 proof selection, DO handling, and fail-closed signed serving.
  ADR 0010 records the accepted key boundary: Rust-side signing, out-of-band key
  loading, no handler key transport, and a signing context built from the P7
  full-build source. The key loader, signing context, signer, signature cache,
  and rollover policy exist as library modules. A memory-only online-signing
  slice is now wired behind `auth-server --dnssec-key-bundle`: matching zones
  are marked `OnlineSigning`, signed with NSEC denial, and served through the
  shared signature cache. The memory NSEC slice is covered by the
  independent-validator harness (`tools/dnssec_conformance.sh`,
  `docs/profiling/p5-online-conformance.md`). Handler/SQL online signing, NSEC3
  online proofs, rollover rebuild automation, NSEC3 Opt-Out, and non-13
  algorithms remain open.
- P7 Name Index core is implemented under ADR 0009: a full-build immutable
  snapshot, reversed-label exact/ENT/cut/DNAME/wildcard lookup, explicit
  generation publication, and `IndexedStorage` fallback policies. Signed zones
  return `Unavailable`. `auth-server --cdc-url` (feature `cdc`) adds a
  continuous GTID/binlog tail, ordered idempotent apply, publication gate,
  lag/gap/DDL health gating, automatic rebuild, and `CdcIndex` fallback; see
  `docs/p7-cdc.md`. Cooperative external barriers, persisted snapshots, signed
  proof indexes, and a handler 0-RPC path remain open. ADR 0011 defines the
  contract and explicitly defers 0-RPC; the MySQL 8.4.13
  API/privilege/event/retention behavior is verified in
  `docs/profiling/p7-mysql-gtid-spike.md`.
- A 5-repetition 1M-record evidence capture, quick benchmark matrix, fallback
  tests, fuzz harness/seed corpus, PowerDNS SQL statement-count baseline, and a
  one-host 1k-1M-record / 1-1000-zone NXDOMAIN saturation comparison
  (`docs/profiling/p6-backend-benchmark.md`) exist. No PowerDNS
  call-graph/source-counter profile, 10M-record result, fixed-rate latency
  curve, coverage-guided fuzz campaign, 1h soak run, or 72h soak result exists
  yet. Deferred items are marked in `docs/profiling/p6-hardening.md`.
- `docs/TODO.md` is the authoritative roadmap. It includes M3 "OSS public
  readiness" (legal/license review, security, docs, remote CI, release gates)
  and M4 production readiness. OSS publication is a milestone, not evidence of
  production readiness.

## Roadmap and OSS publication gate

Use `docs/TODO.md` for remaining work rather than inferring a roadmap from
individual ADRs or profiling notes.

- Do not claim an OSS release, production readiness, or "public-ready" status
  until the M3 gate in `docs/TODO.md` passes.
- Legal/license review is blocking, especially for distributing a dynamic MySQL
  server plugin and any MySQL source-derived binary. Do not publish a plugin
  binary before that review.
- The OSS gate requires root license/notice files, `SECURITY.md`,
  `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, remote CI, dependency/license audit,
  release provenance, and explicit experimental limitations.
- OSS publication does not imply P5 online signing, P7 external
  barriers/persisted snapshots/signed proof indexes/handler 0-RPC, or P6
  production evidence is complete.

## Commands

Use these before finishing any change:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo clippy -p auth-storage --features sql --all-targets -- -D warnings
cargo clippy -p p7-cdc --features sql --all-targets -- -D warnings
cargo clippy -p p7-cdc --features binlog --all-targets -- -D warnings
make deny
```

`make check` runs the default fmt/clippy/test plus SQL-feature clippy, but not
the SQL differential (it needs MySQL). `make ci-check` additionally runs
`cargo-deny` (install it first) and the fuzz/compose checks; `make secret-scan`
needs `gitleaks`. `tools/test-binlog.sh` runs the disposable MySQL 8.4.13
binlog-transport integration; `make dnssec-conformance` runs the
independent-validator harness (presigned + memory online signing).
`make test-handler` builds the adapter
image and runs the C++ golden/ASan tests, live memory differential, fault suite,
and P4
suffix-index/metric check. `make bench` runs the local DNS load generator against the
compose SQL/PowerDNS/handler endpoints; it is a smoke run, not a baseline.
`make large-zone` loads `large.example.com` into both MySQL containers,
`make bench-large` runs 100% unique-NXDOMAIN load against it, and
`make profile-pdns` captures MySQL statement counters. `make evidence` collects
the 5-rep large-zone, quick matrix, environment, and SQL baseline into
`docs/profiling/results/<timestamp>/`. `make bench-datasets` and
`make bench-backends` generate and run the one-host saturation comparison
(`docs/profiling/p6-backend-benchmark.md`); they assume the tuned/pinned MySQL
containers used by that capture. `make bench-matrix` covers label depth,
DO=0/1, qname distributions, NXDOMAIN ratios, concurrency, and rate.
`make test-sql-legacy` covers the SQL legacy-schema fallback;
`PDNS_FALLBACK_TEST_CONFIRM=1 make test-handler-fallback` is destructive to the
disposable handler DB. `make soak` is a chunked harness; do not claim a 72h run
unless it was actually executed. `make soak-1h` and `make fuzz-10m` are
implemented but were not run here. `make fuzz-seeds` regenerates seeds;
`make fuzz-check` compiles the fuzz crate; `make fuzz` needs cargo-fuzz/nightly.
`make ci-check` is the local CI-equivalent check. The base GitHub Actions
workflow has run on `main`; the expanded SQL/C++/MSRV/license/secret jobs still
need a remote run. `cargo run -p auth-server -- --name-index` builds a P7
generation-1 snapshot over the memory zone; `cargo run -p auth-server --features
cdc -- --cdc-url mysql://...` runs the continuous SQL/binlog path. CDC
integration is `tools/test-binlog.sh`; snapshot memory/rebuild evidence is
`docs/profiling/p7-snapshot-rebuild.md`.

SQL reference differential:

```sh
make mysql-up
make test-sql
make mysql-down
```

Or with an existing MySQL 8.4:

```sh
TEST_MYSQL_URL='mysql://root:test@127.0.0.1:3306/pdns_test' \
  cargo test -p auth-storage --features sql differential -- --nocapture
```

The differential test is skipped when `TEST_MYSQL_URL` is unset.

Handler adapter:

```sh
make handler-up
make test-handler
make handler-down
```

`make test-handler` resets the handler-only MySQL volume unless
`P3_KEEP_HANDLER_DATA=1` is set. It uses a dedicated `pdns-handler-socket`
volume and does not touch the SQL comparison stack's data volume. Set
`PDNS_HANDLER_STATS_INTERVAL=N` to emit aggregate adapter metrics every N
resolved requests; metrics contain no QNAME or RDATA.

Run the server:

```sh
cargo run -p auth-server -- --listen 127.0.0.1:5353
cargo run -p auth-server -- --listen 127.0.0.1:5353 \
  --zone-file zone.txt --dnssec-key-bundle /etc/pdns/keys
```

`--dnssec-key-bundle` is memory-backend only and is rejected with the handler,
SQL, and name-index modes. It marks the loaded zone `OnlineSigning` and signs
with NSEC denial; an unsigned zonefile is required.

Run the full comparison stack:

```sh
make stack-up
make stack-reset   # stop and re-run MySQL init scripts
```

## Architecture invariants

Keep these boundaries; they are the point of the project.

1. `auth-engine` is pure. It must not use sockets, SQL, MySQL ABI, Tokio, or
   handler clients. Storage returns facts; the engine decides RCODE, AA, TC,
   and sections.
2. `auth-storage` returns `ResolutionContext` / `NameFacts`. Do not move
   authoritative response decisions into a backend.
3. `auth-transport` delegates DNS wire parsing/building to `domain`. Do not
   write a custom wire parser, compressor, or EDNS codec.
4. The handler protocol is the only Rust/C++ boundary. Do not expose MySQL
   internals to Rust and do not link MySQL C++ ABI into Rust.
5. Do not add a production SQL fallback. `auth-storage/sql` is a comparison
   adapter behind the `sql` feature.
6. Storage failure must become `SERVFAIL`, never `NXDOMAIN`. Never generate a
   wrong negative answer from partial data.
7. Signed zones must not be silently served unsigned. `PreSigned` zones are
   served with selected RRSIG/NSEC/NSEC3 proofs. `OnlineSigning` is servable
   only through `auth-server --dnssec-key-bundle` on the memory backend; every
   missing key, missing proof, unsupported case, or signing error is
   `SERVFAIL`.
8. No `unsafe` code. Crates use `#![forbid(unsafe_code)]`.

## Handler RPC rules

- Frame and payload schema live in `handler-protocol`.
- `RESOLVE_CONTEXT` payload is bounded: request 4 KiB, response 4 MiB,
  RR/query 1024, RRsets 1024, types 256.
- Names are u16-length-prefixed uncompressed wire names. RDATA is
  `rtype u16 | rdlen u16 | canonical uncompressed RDATA`.
- Any schema change must update golden vectors and ADR 0003. The C++ adapter
  must reproduce the same vectors.
- A timeout, partial frame, or protocol error must discard the connection;
  do not attempt to reuse a stream with unknown framing state.
- `OK` carries exactly one context; `NOT_AUTHORITATIVE` carries none.

## C++ adapter rules (P3/P4 complete, P5 presigned; keep these invariants)

- Pin MySQL 8.4.13. Do not change the server/image/source pin without updating
  `versions.lock` and ADR 0001.
- Implement `handler-protocol` exactly and add C++ golden-vector tests before
  touching MySQL tables. A schema change requires new vectors and ADR 0003.
- Dynamic plugin is verified. Do not switch to a built-in module without an ADR
  and evidence that the dynamic path cannot work.
- One `THD` per worker; never share or migrate it. Use RAII for `TABLE`, MDL,
  transaction, external lock, and index cursor on every error path.
- Prove one `REPEATABLE READ WITH CONSISTENT SNAPSHOT` read view across
  `domains` and `records` with a concurrent-update test. Starting a transaction
  alone is not proof.
- Set `THD::lex->sql_command = SQLCOM_SELECT` before opening tables. Otherwise
  InnoDB's `store_lock` chooses a locking read and the snapshot test fails.
- Persistent worker THDs must call `mdl_context.release_transactional_locks()`
  after commit/rollback in addition to `close_thread_tables()`. A leaked MDL
  blocks later concurrent DDL.
- Materialize bounded facts before socket writes. Do not hold MDL or a read view
  while blocked on a slow client.
- Reuse the same logical search as `compute_name_facts`; differential against
  the memory and SQL adapters. Do not fork RFC behavior in C++.
- Keep zone discovery on suffix candidates via `domains.name_index` and record
  discovery on the bounded name/wildcard/ancestor candidates via
  `records.nametype_index`. Fetch in-bailiwick glue from candidate NS records.
- Use the ADR 0007 `domain_id_name_reversed` index for descendant/ENT checks
  when the generated column and index are present. Seek the reversed-name
  prefix and never fall back to a full zone scan on that path.
- Do not assume `records(name,type)` can answer suffix queries. If the ADR 0007
  migration is absent, keep the safe `domain_id` descendant fallback; never
  return NXDOMAIN from unverified partial data.
- Keep P4 metrics aggregate-only. Do not add QNAME/source/RDATA labels, and do
  not change the handler protocol to expose metrics without an ADR.
- Storage/backend failure must become `SERVFAIL`; partial data must never produce
  `NXDOMAIN`.
- Cover disconnect, partial frame, timeout, queue saturation, DB restart, DDL,
  concurrent update, deadlock, and shutdown. Run ASan/UBSan and leak checks.
- Keep MySQL ABI in C++; never link it into Rust. Do not log QNAME, source IP,
  keys, or RDATA.

## SQL reference rules

- Read one `REPEATABLE READ` transaction `WITH CONSISTENT SNAPSHOT`.
- Discover zones with the bounded query-name suffix candidates; do not scan all
  `domains`. Keep the same logical search as the memory adapter. Reuse
  `compute_name_facts`; do not fork RFC behavior.
- PowerDNS `content`/`prio`: recombine `prio` for MX and SRV; all other types
  use `content` only.
- Treat `type = NULL` as ENT. Empty type strings are invalid, not ENT.
- Do not add a suffix scan/index assumption. Use the ADR 0007 reverse-name
  column/index for `has_descendant`; the legacy `name LIKE '%.name'` query is a
  compatibility fallback for old schemas only.
- `deploy/mysql/init` uses the official PowerDNS 5.0 gmysql schema. Keep it
  compatible with PowerDNS and Poweradmin; do not invent a divergent schema.
- Schema migrations and publication-contract changes require an ADR.

## Coding conventions

- Rust 2021, workspace MSRV 1.87. The optional `sql` comparison feature
  requires 1.89 because of its dependency tree; CI checks both. Current
  toolchain is pinned in `versions.lock` (1.95.0).
- Use `thiserror` for errors, `tracing` for logs, `domain` types for DNS.
- Prefer small functions and explicit bounds. Keep public types documented.
- Do not log QNAME, source IP, keys, or RDATA.
- Do not add comments that merely restate code. Comment RFC/protocol
  non-obvious decisions.
- Keep tests near the code. Add a unit test for every RFC branch you change.
- Do not introduce new dependencies casually; update `versions.lock` and
  explain why.

## Testing expectations

- Engine changes: add cases to `crates/auth-engine/src/lib.rs` tests.
- Storage/facts changes: add memory tests and, if behavior is shared, a SQL
  differential case.
- Transport changes: add wire tests in `crates/auth-transport/src/lib.rs`.
- Handler schema changes: add roundtrip and golden-vector tests in
  `crates/handler-protocol`.
- Handler client changes: test against the in-process UDS mock.
- Handler adapter changes: C++ golden vectors, live `handler-client` differential
  against memory (including signed NSEC/NSEC3 fixtures), and the fault suite;
  run `make test-handler`. ASan/UBSan covers the C++ core/golden tests in the
  image build.
- Candidate/index changes: add C++ planner tests, keep the live differential
  green, and verify the aggregate metrics line, including suffix-index seeks
  and zero descendant fallback scans when ADR 0007 is applied. Do not claim
  performance from `make bench`/`make bench-large`; they are
  load-generator-limited smoke data. `make profile-pdns` counts SQL statements,
  not PowerDNS call-graph CPU.
- DNSSEC changes: add engine cases for DO=0/1, explicit DNSSEC RR queries,
  NODATA/NXDOMAIN, wildcard, delegation, and DNAME; add SQL differential cases
  for NSEC and NSEC3 zones; keep C++ golden proof tests and `make test-handler`
  green. Missing signatures/proofs must stay `SERVFAIL`, and `OnlineSigning`
  must not be served unsigned. Online-signing changes must cover positive,
  NODATA, NXDOMAIN, wildcard, DNSKEY/RRSIG queries, missing-key and unsupported
  proof cases, and cache hit/miss plus key-set replacement invalidation.
- Fault work covers DB restart, UDS disconnect, partial frame, timeout, queue
  saturation, DDL, and shutdown in `make test-handler`; keep that suite green.
- Matrix/fuzz changes: run `make bench-matrix MATRIX_PROFILE=quick` against the
  local stack when practical and `make fuzz-check`; do not claim the full matrix
  or a coverage-guided fuzz campaign unless executed.
- Fallback changes: run `make test-sql-legacy` and, only on a disposable handler
  DB, `PDNS_FALLBACK_TEST_CONFIRM=1 make test-handler-fallback`.
- Evidence changes: use `make evidence` and keep the timestamped directory; do
  not edit a result directory after capture.
- Name Index changes: keep `cargo test -p name-index` green, differential
  against `MemoryStorage` for exact/ENT/wildcard/delegation/DNAME/DS/child
  zones, verify signed zones return `Unavailable`, and reject stale generations.
  CDC changes must keep `tools/test-binlog.sh` green (continuous tail, DDL,
  retention gap, auth-server serving) and must not claim an external barrier,
  persisted snapshot, handler 0-RPC, or production freshness.
- Normalise ordering in differential tests; do not normalise RCODE, AA, TC,
  negative TTL, or section semantics.

Current baseline: default workspace tests pass including the P5 presigned
DNSSEC engine cases. Default `cargo test` does not run the MySQL differential;
the SQL feature adds candidate, reverse-name, DNSSEC differential, and
legacy-fallback cases. `make test-fault` runs the handler-client mock fault
suite; `make test-handler` runs the live P3/P4/P5 suite, including the signed
NSEC/NSEC3 differential, suffix-index, metric-emission, and C++ DNSSEC proof
checks.

## Definition of done for a change

1. Correctness tests pass (including new cases).
2. `cargo fmt --all -- --check` passes.
3. Default clippy `-D warnings` passes.
4. SQL-feature clippy passes if `auth-storage` changed.
5. SQL differential passes if resolution facts or SQL conversion changed.
6. Relevant ADR/README updated when behavior, schema, protocol, or status
   changes.
7. No false claims in docs about unimplemented APIs or measured performance.
8. `docker compose -f deploy/docker-compose.yml config` passes if compose or
   deployment files changed.
9. C++ adapter changes reproduce the golden vectors, pass the handler
   differential and fault suite, and pass ASan/UBSan when that suite exists.
10. `make ci-check` passes when tooling, fuzz, or CI files change.
11. Fallback changes pass `make test-sql-legacy` and, on a disposable handler
    DB, `make test-handler-fallback`; evidence changes use `make evidence`.
12. `docs/TODO.md` is updated when a milestone/item changes. OSS-facing changes
    must satisfy the M3 gate in that file.

## Known gaps (do not fake)

- P4 removed the full-zone scan from the positive path. With the ADR 0007
  reverse-name migration, unique NXDOMAIN also uses an index; without the
  migration, the safe `records.domain_id` fallback remains.
- Full-mysqld+plugin ASan/UBSan is not built. ASan/UBSan currently covers the
  C++ core/golden tests.
- PowerDNS 5.x call-graph/source-counter baseline; the SQL statement-count
  baseline is not a call graph.
- 10M-record, cold/warm-cache, full-matrix, and fixed-rate latency
  measurements; the 1M saturation comparison and quick-matrix smoke are
  single-host fixture results.
- Production benchmark baseline, coverage-guided fuzzing, 1h soak evidence, and
  72h soak. A fuzz harness/seed corpus and CI workflow exist, but CI has not run
  on GitHub yet.
- P5 presigned DNSSEC is implemented, and a memory-only online-signing slice is
  wired behind `auth-server --dnssec-key-bundle` (NSEC denial, bounded cache)
  with 38 independent-validator online cases. Handler/SQL online signing, NSEC3
  online proofs, automatic rollover rebuilds, NSEC3 Opt-Out, and non-13
  algorithms remain open.
- P7 Name Index core is implemented (full-build snapshot, generation publish,
  memory-only `--name-index`, continuous `--cdc-url` with tail/applier/
  publication/health/rebuild). Cooperative external barriers, persisted
  snapshots, external-writer detection, signed-zone proof indexes, handler
  0-RPC, and production stale-snapshot guarantees remain open.
- The SQL backend is reference/test only and must not become a production
  fallback or bypass the handler path.
- CNAME/DNAME are not chased in-server.
- `ANY` is not RFC 8482-minimised.
- OSS publication is not ready: initial license/notice, SECURITY, CONTRIBUTING,
  CODE_OF_CONDUCT, CHANGELOG, and GitHub templates exist, but the
  MySQL/PowerDNS legal review, remote GitHub CI, dependency-license audit,
  SBOM/provenance, and release automation are still open. See `docs/TODO.md`.

# pdns-accelerator

A Rust authoritative DNS data plane prototype that targets the PowerDNS
generic-MySQL schema. The design goal is to improve unique-random-QNAME
NXDOMAIN cost by moving resolution facts and zone discovery into a single
bounded storage RPC instead of the PowerDNS Core / GSQLBackend path.

Current implementation architecture: `docs/architecture.md`

> Status: P1/P2, P3, P4, P5 presigned DNSSEC, the P5 memory online-signing slice,
> and the P7 Name Index core are implemented. The Rust data plane, SQL reference
> adapter, and C++ MySQL handler adapter are tested against MySQL 8.4.13. P4
> includes candidate-name index seeks, an optional reverse-name suffix index,
> aggregate metrics, and local smoke/large-zone/matrix harnesses; a 5-repetition
> 1M-record smoke and a one-host saturation comparison have been run. P5 serves
> presigned RRSIG/NSEC/NSEC3 data and
> can online-sign memory zones with an explicit key bundle (NSEC denial).
> P7 provides a full-build immutable name index with explicit generation
> publication and an experimental continuous CDC serving mode (`--cdc-url`,
> feature `cdc`); external barriers, persisted snapshots, and the handler 0-RPC
> path are deferred. PowerDNS call-graph baseline, 10M serving tuning,
> handler/SQL online signing, and production benchmarks are not complete. Overall remaining work and the OSS
> public-readiness gate are in `docs/TODO.md`; deferred P6/P5/P7 evidence is in
> `docs/profiling/p6-hardening.md`. This is not production-ready.

## Documentation

- `docs/architecture.md` — implemented components and runtime flows.
- `docs/handler-api-architecture.md` — Mermaid diagrams for Handler API, Poweradmin, MySQL, and the primary/replica topology.
- `docs/operations.md` — runtime modes, configuration, rollback, and failure behavior.
- `docs/limitations.md` — experimental scope and known gaps.
- `docs/benchmarking.md` — smoke/evidence/production distinctions and harnesses.
- `docs/p7-cdc.md` — P7 CDC serving, freshness, fallback, status, and runbook.
- `docs/profiling/p7-snapshot-rebuild.md` — 1M/10M snapshot memory and rebuild measurement.
- `docs/project.md` — maintainership, support, versioning, and release cadence.
- `docs/adr/README.md` — architecture decision index.
- `docs/TODO.md` — authoritative remaining work and OSS gate.

## Current status

| Area | State | Notes |
|---|---|---|
| UDP/TCP transport | Implemented | `domain` parser/builder, EDNS, BADVERS, truncation, TCP framing |
| Pure resolution engine | Implemented | positive, NODATA, NXDOMAIN, ENT, wildcard, delegation/glue, DS-at-cut, DNAME, negative TTL, presigned DNSSEC RRSIG/NSEC/NSEC3 |
| Memory backend | Implemented | zonefile loading, multiple zones, DS parent selection |
| Handler RPC schema | Implemented | frame codec, HELLO/PING, bounded `RESOLVE_CONTEXT`, golden vectors |
| Handler UDS client | Implemented | pooled slots, deadlines, reconnect on fault, HELLO revalidation, fault tests, `AuthoritativeStorage` adapter |
| `auth-server` handler mode | Implemented | `--handler-socket` selects the RPC backend |
| SQL reference adapter | Implemented (feature) | consistent snapshot, bounded suffix zone discovery, PowerDNS `content`/`prio`, wired into `auth-server --mysql-url`, differential test |
| MySQL handler C++ adapter | Implemented (P3/P4/P5 presigned) | dynamic DAEMON plugin, UDS RPC, worker-owned THD, consistent snapshot, candidate-name index seeks, reverse-name suffix index for descendant/ENT checks, safe fallback, aggregate metrics; see `docs/profiling/p4-candidate-index.md` |
| Handler live/fault suite | Implemented | C++ golden/ASan (candidate planner and DNSSEC proof selection), live memory differential including signed NSEC/NSEC3 zones, snapshot, queue, timeout, DDL, disconnect, restart, and P4 suffix-index/metrics checks via `make test-handler` |
| ADR 0007 fallback | Verified | C++ legacy-schema script and SQL `legacy_schema_fallback_matches_memory` |
| Evidence archive | 5-rep 1M smoke | `docs/profiling/results/20261205T132658Z/`; 40 runs, 40,000 completed, 0 errors, 0 SERVFAIL |
| P4/P6 profiling harness | Implemented | `tools/dns_bench.py`, `bench_matrix.py`, `gen_pdns_zone.py`, `run_evidence.py`, `mysql_baseline.sh`, `soak.py`, and the saturation harness `gen_bench_dataset.py` / `dnsperf_bench.py` / `run_backend_bench.py`; local evidence only |
| P4 reverse-name index | Implemented (optional migration) | `records.name_reversed` + `domain_id_name_reversed`; removes descendant scan when applied; ADR 0007 |
| PowerDNS SQL baseline | Harness implemented | `tools/mysql_baseline.sh` and `make profile-pdns`; SQL statement counts, not a call graph; see `docs/profiling/p4-powerdns-baseline.md` |
| PowerDNS call-graph baseline | Not complete | compose provides PowerDNS 5.0.10; no call-graph/source-counter profile |
| DNSSEC | Presigned + memory online signing implemented | Presigned RRSIG/NSEC/NSEC3 for positive, NODATA, NXDOMAIN, wildcard, delegation, and DNAME; `--dnssec-key-bundle` online-signs a memory zone with NSEC denial, a bounded signature cache, and fail-closed handling for handler/SQL, NSEC3, referrals, missing keys, and signing errors; independent-validator harness covers presigned NSEC/NSEC3 plus the memory NSEC online slice; ADR 0008 and ADR 0010 |
| Name Index / CDC | Core + continuous CDC serving | memory full-build snapshot/publication; `auth-server --cdc-url` runs a GTID-anchored SQL snapshot, continuous `mysqlbinlog`/`mysql_common` tail, ordered idempotent applier, publication gate, automatic rebuild, and `CdcIndex` fallback with lag/gap/DDL gating; external barriers, persisted snapshots, signed proof indexes, and handler 0-RPC remain open; ADR 0009, ADR 0011, and `docs/p7-cdc.md` |
| Benchmark matrix | Implemented (quick) | `tools/bench_matrix.py`; 24-run quick matrix passed; full 1560-run profile defined but not run |
| Fuzz harness | Implemented | `fuzz/` cargo-fuzz targets + seed corpus; 1000-run non-coverage smoke; no campaign yet |
| Benchmarks / 72h soak | Harness + 1M saturation comparison | 1M 5-rep offered-rate smoke, quick matrix, and a one-host 1k-1M-record / 1-1000-zone / 0-100% NXDOMAIN saturation comparison exist; 10M DNS serving, fixed-rate latency curves, production baseline, call graph, and 72h soak are deferred. See `docs/profiling/p6-backend-benchmark.md` |
| Deferred P6/P5/P7 | Marked | 10M DNS serving, 72h, 1h soak/10min fuzz execution, full-mysqld ASan/UBSan, call graph, expanded remote CI run, handler/SQL online signing, NSEC3 online proofs, rollover automation, external CDC barrier/persisted snapshot/handler 0-RPC |

## What works now

- UDP and TCP on IPv4 or IPv6; TCP length-prefixed framing.
- EDNS(0) payload negotiation, `DO` extraction, BADVERS, unknown options ignored.
- Bounded UDP truncation with `TC`; TCP responses up to 65535 bytes.
- Authoritative positive answers, CNAME returns (no server-side chase),
  NODATA/NXDOMAIN with `min(SOA TTL, SOA.MINIMUM)` negative TTL.
- Empty non-terminals, wildcard synthesis, wildcard type mismatch as NODATA,
  wildcard blocking by ENT.
- Referrals with `AA=0` and in-bailiwick glue; DS at a zone cut answered from
  the parent; parent-zone preference for DS.
- DNAME synthesis for strict descendants and `YXDOMAIN` on name overflow.
- `REFUSED` for non-authoritative names and unsupported class; `SERVFAIL` for
  storage failures and missing signed-zone proofs.
- Presigned DNSSEC serving for DO=1 and explicit DNSSEC RR queries: RRSIGs are
  attached to answer/authority RRsets, NSEC/NSEC3 proofs are selected for
  NODATA/NXDOMAIN/wildcard/delegation cases, and unsolicited DNSSEC records are
  stripped when DO=0. A signed answer without required proof is `SERVFAIL`.
- Memory-backend online signing with `--dnssec-key-bundle`: positive A/AAAA/
  other types, DNSKEY, explicit RRSIG and NSEC queries, NODATA, NXDOMAIN,
  wildcard, wildcard type mismatch, SOA/NSEC proofs, and DS presence/absence at
  a cut. Missing keys, NSEC3 online proof cases, strict referral proofs, and any
  signing error stay `SERVFAIL`. The signature cache is bounded and cleared on
  key-set replacement.
- Bounded handler client protocol: request 4 KiB, response 4 MiB, RR/query
  1024, one in-flight request per connection slot.
- SQL reference adapter over `domains`, `records`, and the PowerDNS
  `name/type/content/ttl/prio/disabled` semantics.
- C++ MySQL handler adapter behind a persistent UDS. It uses one worker-owned
  `THD` per worker, a `REPEATABLE READ WITH CONSISTENT SNAPSHOT` read view
  across `domains` and `records`, candidate-name index seeks through
  `domains.name_index` and `records.nametype_index`, a bounded in-bailiwick
  glue pass, bounded response materialization, and `SERVFAIL` on storage or
  schema failure. With the ADR 0007 migration, descendant/ENT checks use
  `domain_id_name_reversed` instead of scanning the zone.
- The P4 adapter emits aggregate requests/index-seek/rows/descendant-check/
  suffix-index counters when `PDNS_HANDLER_STATS_INTERVAL` is set; it never
  logs QNAME.
- Handler fault coverage: partial frame, bad magic, disconnect, timeout, queue
  saturation, concurrent update snapshot, concurrent DDL, and MySQL restart.

## Known limits and non-goals

- MySQL C++ ABI stays in the plugin; no MySQL internal API is exposed to Rust.
  Plugin binary and handler image distribution are under external legal review;
  no such artifact is published.
- No production SQL fallback. The SQL adapter is comparison-only.
- P4 positive lookups use candidate-name index seeks. Descendant/ENT checks
  use the optional reverse-name suffix index from ADR 0007. Without that
  migration the adapter keeps the safe `records.domain_id` scan; unique
  NXDOMAIN cost then depends on the zone size.
- No PowerDNS Core, GSQLBackend, REST API, or control-plane integration.
- No AXFR/IXFR, NOTIFY, UPDATE, recursion, admin API, or TSIG.
- Presigned DNSSEC is supported. Online signing is limited to the memory
  backend with `--dnssec-key-bundle` and NSEC denial; handler/SQL signing,
  NSEC3 online proofs, strict referral proofs, automatic rollover rebuilds, and
  independent resolver conformance are not served. Missing keys or unsupported
  cases are refused rather than silently downgraded. ADR 0010 accepts the key
  boundary: signing stays in Rust, keys are loaded out-of-band, and no key
  material crosses the handler protocol.
- Online signing rejects a zonefile that already contains DNSKEY/RRSIG/NSEC/
  NSEC3 material, and `--dnssec-key-bundle` is rejected with `--handler-socket`,
  `--mysql-url`, and `--name-index`.
- SQL and handler presigned proof paths materialize the zone's DNSSEC rows for
  signed zones; there is no dedicated proof index yet (P7).
- P7 provides a full-build immutable snapshot, explicit publication, and a
  continuous CDC serving mode (`--cdc-url`, feature `cdc`) with authoritative
  fallback. `p7-cdc` adds the GTID-anchored SQL snapshot, schema fingerprint,
  ordered idempotent applier, publication gate, continuous `mysqlbinlog`/
  `mysql_common` tail, automatic rebuild, and health-gated `CdcIndex`. External
  barriers, persisted snapshots, signed proof indexes, and handler 0-RPC remain
  open; ADR 0011 defines the contract and explicitly defers 0-RPC. The
  MySQL 8.4.13 API, privilege, event, and retention behavior has been verified
  by a spike. Signed zones return `Unavailable` and fall back to the
  authoritative backend. No general query cache exists.
- CNAME/DNAME chains are not chased inside the server. Alias RRsets are returned.
- `ANY` currently returns all RRsets at the name. RFC 8482 minimal-answer policy
  is still an open decision.
- The server loads one memory zone; the library can hold multiple zones.
- `--mysql-url` uses the SQL reference adapter. It is for comparison/testing,
  not a production fallback.
- Fuzz harness/seeds and CI exist, but no coverage-guided fuzz campaign,
  production benchmark baseline, or soak results are present.

## Repository layout

```text
crates/
  auth-server/       # runnable data plane; memory or handler backend
  auth-transport/    # domain facade, UDP/TCP, EDNS, truncation
  auth-engine/       # pure resolution and response plan
  auth-storage/      # contract, memory adapter, zonefile/text RDATA parsing
  auth-storage/sql   # feature-gated SQL reference adapter
  auth-dnssec/       # DNSSEC serving-mode readiness, online signing, key bundle
  handler-client/    # pooled UDS client and storage adapter
  handler-protocol/  # bounded RPC framing, HELLO/PING, RESOLVE_CONTEXT
  name-index/        # P7 immutable full-build snapshot and publication
  p7-cdc/            # P7 snapshot/GTID/schema/applier/publication control plane
mysql-plugin/adapter/ # C++ handler adapter, golden tests, fault probe
tools/               # load generator, matrix, large-zone, baseline, soak, fuzz seeds
fuzz/                # cargo-fuzz targets and seed corpus
deny.toml            # dependency-license policy (default + fuzz)
deploy/              # MySQL 8.4 compose + PowerDNS-shaped schema/seed
docs/TODO.md         # roadmap, milestones, OSS publication gate
docs/adr/            # accepted decisions and open gates
docs/profiling/      # P0 history, P3/P4/P6 evidence
docs/profiling/results/ # raw timestamped evidence
```

## Quick start

```sh
cargo build --workspace
cargo test --workspace
cargo run -p auth-server -- --listen 127.0.0.1:5353
cargo run -p auth-server -- --listen 127.0.0.1:5353 --name-index
# memory online signing (ADR 0010 key bundle; NSEC denial)
cargo run -p auth-server -- \
  --listen 127.0.0.1:5353 \
  --zone-file ./example.zone \
  --dnssec-key-bundle /etc/pdns/online-keys
```

The default demo zone is `example.com.`:

```sh
dig @127.0.0.1 -p 5353 www.example.com A
dig @127.0.0.1 -p 5353 missing.example.com A
dig @127.0.0.1 -p 5353 foo.wild.example.com A
dig +tcp @127.0.0.1 -p 5353 www.example.com A
```

Serve a zonefile instead:

```sh
cargo run -p auth-server -- \
  --listen 127.0.0.1:5353 \
  --zone-file ./example.zone \
  --origin example.com. \
  --zone-id 1
```

Serve multiple memory zones from a directory (the file stem is the apex):

```sh
cargo run -p auth-server -- \
  --listen 127.0.0.1:5353 \
  --zone-dir ./zones
```

Run the experimental continuous P7 CDC path (requires an external
`mysqlbinlog`; see `docs/p7-cdc.md`):

```sh
cargo run -p auth-server --features cdc -- \
  --listen 127.0.0.1:5353 \
  --cdc-url 'mysql://user:pass@127.0.0.1:3306/pdns' \
  --cdc-mysqlbinlog /usr/local/bin/mysqlbinlog \
  --cdc-status-file /tmp/pdns-cdc-status
```

### `auth-server` options

| Option | Environment | Default | Meaning |
|---|---|---|---|
| `--listen` | `AUTH_LISTEN` | `127.0.0.1:5353` | UDP and TCP listen address |
| `--zone-file` | `AUTH_ZONE_FILE` | built-in demo | memory-backend zonefile |
| `--zone-dir` | `AUTH_ZONE_DIR` | unset | memory-backend directory of `*.zone` files; the file stem is the apex |
| `--origin` | `AUTH_ZONE_ORIGIN` | `example.com.` | zone apex for `--zone-file` |
| `--zone-id` | `AUTH_ZONE_ID` | `1` | first zone ID passed to the engine |
| `--disable-tcp` | `AUTH_DISABLE_TCP` | `false` | UDP only |
| `--handler-socket` | `AUTH_HANDLER_SOCKET` | unset | use a handler RPC UDS instead of memory |
| `--handler-connections` | `AUTH_HANDLER_CONNECTIONS` | `1` | pooled handler RPC connections |
| `--mysql-url` | `AUTH_MYSQL_URL` | unset | SQL reference adapter (`--features sql` builds only) |
| `--name-index` | `AUTH_NAME_INDEX` | `false` | build P7 generation 1 over the memory zone (not handler/SQL) |
| `--cdc-url` | `AUTH_CDC_URL` | unset | continuous P7 CDC name index (`--features cdc`); see `docs/p7-cdc.md` |
| `--dnssec-key-bundle` | `AUTH_DNSSEC_KEY_BUNDLE` | unset | memory-only online signing from an ADR 0010 key bundle (NSEC denial; rejected with handler/SQL/name-index) |

## Memory online signing

`--dnssec-key-bundle` loads the ADR 0010 bundle, builds a signing context for
the loaded memory-zone apex, and treats that zone as `OnlineSigning`. The zone
must be unsigned in the zonefile (no DNSKEY/RRSIG/NSEC/NSEC3). Supported proof
cases are positive answers, DNSKEY/RRSIG/NSEC queries at existing non-ENT
names, NODATA, ENT NODATA, NXDOMAIN, wildcard expansion, wildcard type
mismatch, and DS presence/absence at a cut. NSEC3 online proofs, strict referral
proofs, handler/SQL signing, explicit NSEC-at-ENT queries, and rollover rebuild
automation remain `SERVFAIL`/unimplemented.

```sh
dig +dnssec @127.0.0.1 -p 5353 www.example.com A
dig +dnssec @127.0.0.1 -p 5353 missing.example.com A
dig +dnssec @127.0.0.1 -p 5353 example.com DNSKEY
```

## Handler RPC mode

```sh
cargo run -p auth-server -- \
  --listen 127.0.0.1:5353 \
  --handler-socket /run/pdns/handler.sock
```

The server performs HELLO at startup and sends one `RESOLVE_CONTEXT` request per
query. The C++ adapter implements the wire schema in `crates/handler-protocol`
and reproduces its golden vectors. `handler-client` also has an in-process UDS
mock for fault tests. Start the real adapter with `make handler-up`; see
`deploy/README.md`.

## Docker test environment

`deploy/docker-compose.yml` runs MySQL 8.4, PowerDNS 5.0.10, Poweradmin, and
the Rust data plane together:

```sh
make stack-up        # SQL reference comparison stack
make handler-up      # MySQL 8.4.13 + C++ handler + handler-backed auth server
make test-handler    # golden, live differential, snapshot, and fault suite
```

| Service | Endpoint | Notes |
|---|---|---|
| `pdns-accelerator` | `127.0.0.1:5355` UDP/TCP | SQL reference backend |
| `pdns-accelerator-handler` | `127.0.0.1:5356` UDP/TCP | C++ handler backend (`handler` profile) |
| PowerDNS | `127.0.0.1:5354` UDP/TCP | gmysql backend |
| Poweradmin | http://127.0.0.1:8080 | `admin` / `admin-password` |
| MySQL | `127.0.0.1:3306` | test-only credentials |
| MySQL handler | internal UDS volume | `pdns-handler-socket` |

See `deploy/README.md` for credentials, logs, reset, and comparison commands.
The compose seed deliberately omits ENT rows so the SQL and P4 handler
descendant checks are exercised.

## SQL reference adapter

The SQL adapter is behind the `sql` feature and is not a production fallback.
It uses bounded suffix zone discovery, candidate-name record queries, and the
reverse-name index for descendant checks inside one consistent snapshot,
matching the P4 handler's logical search.

```sh
make mysql-up
make test-sql
make mysql-down
```

Or directly:

```sh
TEST_MYSQL_URL='mysql://root:test@127.0.0.1:3306/pdns_test' \
  cargo test -p auth-storage --features sql differential -- --nocapture
```

The test compares memory and SQL resolution facts for positive, NODATA,
NXDOMAIN, ENT, wildcard, referral, DS-at-cut, DNAME, CNAME, and descendant
cases. Ordering is normalised; semantics are not. The Make target creates the
`pdns_test` database before running, so it does not modify the live `pdns`
fixture used by the stack.

## Verification

Current checks:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo clippy -p auth-storage --features sql --all-targets -- -D warnings
```

The handler-client mock fault tests can be run alone:

```sh
make test-fault
make test-sql-legacy
PDNS_FALLBACK_TEST_CONFIRM=1 make test-handler-fallback
```

`make ci-check` runs the local CI-equivalent checks (fmt, clippy, tests,
SQL-feature clippy, cargo-deny, fuzz-harness check, compose config). The base
GitHub Actions workflow has run on `main`; the expanded SQL differential, C++
golden/ASan, MSRV, license-audit, and secret-scan jobs await their first remote
run.

The handler suite builds the MySQL 8.4.13 plugin and runs:

- C++ golden-vector tests plus ASan/UBSan in the image build
- live `handler-client` differential against the memory adapter
- HELLO/PING, partial frame, bad magic, disconnect, and timeout probes
- concurrent-update snapshot, concurrent DDL, queue saturation, and restart
- P4 aggregate index-seek and suffix-index metric emission

```sh
make test-handler
```

The P5 DNSSEC conformance harness generates real NSEC and NSEC3 zones, serves
them from the memory `--zone-file` backend in disposable containers, and
validates them with BIND `delv`, Unbound `unbound-host`, ldns `drill`, and Knot
`kdig`. It also runs 38 online-signing cases against
`--dnssec-key-bundle` and checks that missing/unready keys and a deliberately
unsigned record in a signed zone fail closed. It is local Docker evidence, not a
production-resolver claim:

```sh
make dnssec-conformance
```

See `docs/profiling/p5-dnssec-conformance.md` and
`docs/profiling/p5-online-conformance.md` for the verified/unverified tables and
`docs/profiling/results/<timestamp>/dnssec-conformance/` for raw logs.

P7 CDC control-plane and binlog transport checks:

```sh
TEST_MYSQL_URL=mysql://root:test@127.0.0.1:3306/pdns_test \
  cargo test -p p7-cdc --features sql -- --nocapture
tools/test-binlog.sh
```

`tools/test-binlog.sh` provisions a disposable MySQL 8.4.13 source and a
matching `mysqlbinlog` helper. It runs the one-shot transport test, the
continuous tail/bootstrap-publication/DDL/retention-gap tests, and an
`auth-server --cdc-url` serving smoke with SQL fallback. External barriers,
persisted snapshots, signed proof indexes, and handler 0-RPC remain open; see
`docs/p7-cdc.md`. The 1M/10M snapshot memory and rebuild measurement is in
`docs/profiling/p7-snapshot-rebuild.md`.

The ADR 0007 fallback can be checked without replaying the whole suite. This
drops `name_reversed`/`domain_id_name_reversed` from the disposable handler DB,
probes ENT and unique-NXDOMAIN, verifies `descendant_fallback_scans>0` with
`suffix_index_seeks=0`, then restores the migration via a trap:

```sh
PDNS_FALLBACK_TEST_CONFIRM=1 mysql-plugin/adapter/tests/fallback_test.sh
```

The SQL reference legacy schema is covered by
`legacy_schema_fallback_matches_memory`, which creates a separate database and
is skipped unless `TEST_MYSQL_URL` is set.

Local P4 smoke measurement (requires the SQL and handler stacks):

```sh
make bench
make bench-matrix MATRIX_PROFILE=quick BENCH_DURATION=2 BENCH_RATE=200
make large-zone LARGE_ZONE_RECORDS=1000000
make bench-large
make bench-datasets
make bench-backends
make profile-pdns
make evidence
make soak SOAK_DURATION_HOURS=0.1
make soak-1h
make fuzz-seeds
make fuzz-check
make fuzz-10m
```

`make bench` uses `tools/dns_bench.py`; it is a load-generator-limited smoke
run, not a PowerDNS call-graph baseline. `make large-zone` loads the same
fixture into both MySQL containers. `make bench-datasets` and
`make bench-backends` generate and run the one-host saturation comparison
described in `docs/profiling/p6-backend-benchmark.md`; they assume the tuned,
pinned MySQL containers used by that capture. `make profile-pdns` records MySQL
SQL statement counters for PowerDNS; see `docs/profiling/p4-powerdns-baseline.md`.
`make evidence` runs the 5-repetition large-zone, quick matrix, and SQL
baseline capture into `docs/profiling/results/<timestamp>/`. `make soak` is a
chunked harness; a 72h run has not been performed. `make soak-1h` and
`make fuzz-10m` are implemented but were not run in this environment (wall
clock and cargo-fuzz/nightly availability). `make bench-matrix` covers label
depth, DO=0/1, qname distributions, NXDOMAIN ratios, concurrency, and rate.
`make fuzz-check` compiles the fuzz targets; `make fuzz` needs cargo-fuzz and
nightly.

The default workspace has 183 Rust unit/integration tests; the `sql` feature
adds candidate-zone, reverse-name, DNSSEC differential, legacy-fallback, and P7
CDC snapshot cases. The SQL differential and P7 CDC MySQL tests are skipped
unless `TEST_MYSQL_URL` is set. The binlog transport has a separate disposable
MySQL integration script (`tools/test-binlog.sh`).

## Pinned inputs

See `versions.lock`.

- Rust 1.95.0 for this workspace; MSRV 1.87
- `domain` 0.13.1 with `zonefile`, `ring`, and `unstable-sign`
- MySQL 8.4.13: official `mysql:8.4.13` image, pinned source tarball and
  SHA-256 in `versions.lock`; dynamic handler plugin build/load verified
- Handler runtime: `pdns-mysql-handler:8.4.13` built from that source, with the
  `pdns-handler-socket` UDS volume
- PowerDNS 5.0.10: compose reference only; coarse smoke harness, no
  call-graph baseline yet

## P3/P4/P5 result and next phase

P3 is complete on MySQL 8.4.13: dynamic DAEMON plugin, persistent UDS,
worker-owned `THD`, bounded queue, one consistent snapshot read view, and
`SERVFAIL` on storage/schema failure. P4 adds suffix-candidate zone discovery,
candidate-name record seeks, a bounded glue pass, a reverse-name suffix index
for descendant/ENT checks, aggregate metrics, and a local load generator. With
the ADR 0007 migration, the positive and unique-NXDOMAIN paths no longer scan
the whole zone.

P4 implementation is complete for the unsigned PoC. P3/P4 evidence and residual
risks are recorded in `docs/profiling/p3-cpp-handler-adapter.md`,
`docs/profiling/p4-candidate-index.md`, ADR 0005, ADR 0006, and ADR 0007. The
remaining evidence and production hardening are:

1. PowerDNS 5.0.10 call-graph/source-counter baseline and the A/D/E
   differential measurements (P6 evidence). A SQL statement-count baseline
   exists, but it is not a call graph.
2. Measure 10M-record zones and verify the reverse-name index plan with
   cold/warm caches and deeper labels; 5-rep 1M evidence exists (P6).
3. Additional production hardening: full-mysqld ASan/UBSan, 1h soak/10min fuzz
   execution, 72h soak, and a coverage-guided fuzz campaign (P6). CI exists but
   has not run on GitHub yet.
4. Online DNSSEC signing beyond the memory/NSEC slice (handler/SQL signing,
   NSEC3 online proofs, rollover automation, resolver conformance). The P7
   full-build snapshot, explicit generation API, and continuous CDC serving
   mode exist under ADR 0009/ADR 0011; external barriers, persisted snapshots,
   signed proof indexes, and handler 0-RPC remain deferred. Presigned DNSSEC is
   implemented under ADR 0008, while NSEC3 Opt-Out and referral-following
   conformance remain open.

P5 presigned DNSSEC is implemented under ADR 0008. It serves RRSIGs for
DO=1/explicit DNSSEC queries, selects NSEC/NSEC3 proofs for NODATA, NXDOMAIN,
wildcard, delegation, and DNAME paths, and fails closed when signature or proof
data is missing. The memory backend can also online-sign with
`--dnssec-key-bundle` (NSEC denial, bounded cache, key-set replacement clears the
cache). Handler/SQL online signing, NSEC3 online proofs, automatic rollover
rebuilds, and independent validating-resolver/NSEC3 Opt-Out conformance remain
open.

P7 Name Index core is implemented under ADR 0009: an immutable full-build
snapshot, reversed-label trie lookup for exact/ENT/cut/DNAME/wildcard facts,
strictly newer generation publication, and hit/miss fallback policies. The
memory backend can be run with `cargo run -p auth-server -- --name-index`; the
continuous CDC mode is `cargo run -p auth-server --features cdc -- --cdc-url
mysql://...` and is documented in `docs/p7-cdc.md`. External CDC barriers,
persisted snapshots, signed-zone proof indexes, and the handler 0-RPC fast path
remain deferred.

The exact deferred items and existing preparations are listed in
`docs/profiling/p6-hardening.md`.

## License

Licensed under either of:

- Apache License, Version 2.0 (`LICENSE-APACHE`)
- MIT License (`LICENSE-MIT`)

at your option. Third-party components and the pending MySQL plugin
distribution review are described in `NOTICE` and `THIRD_PARTY.md`.

## Security

This is not production-ready. Do not report vulnerabilities in public issues;
see `SECURITY.md`.

## Contributing

Read `AGENTS.md`, `docs/TODO.md`, and `CONTRIBUTING.md` before changing
behavior, schema, protocol, DNSSEC mode, or publication semantics. Support
scope is described in `SUPPORT.md`.

## Further reading

- `docs/TODO.md` (roadmap, milestones, OSS publication gate)
- `docs/architecture.md` (current components, runtime modes, and data flows)
- `docs/adr/0001-p0-version-pin.md`
- `docs/adr/0002-p1-memory-engine.md`
- `docs/adr/0003-handler-rpc-and-client.md`
- `docs/adr/0004-sql-reference-adapter.md`
- `docs/adr/0005-p3-cpp-handler-adapter.md`
- `docs/adr/0006-p4-candidate-index.md`
- `docs/adr/0007-p4-reverse-name-index.md`
- `docs/adr/0008-p5-presigned-dnssec.md`
- `docs/adr/0009-p7-name-index.md`
- `docs/profiling/p3-cpp-handler-adapter.md`
- `docs/profiling/p4-candidate-index.md`
- `docs/profiling/p4-powerdns-baseline.md`
- `docs/profiling/p6-hardening.md`
- `docs/profiling/results/README.md`

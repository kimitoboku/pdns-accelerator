# P6 hardening and deferred evidence

Status: P6 harnesses and local evidence are implemented. A 5-repetition
large-zone evidence capture, quick matrix, fallback tests, SQL baseline, and a
one-host storage-backend saturation comparison exist. Items that require a long
run, large fixed hardware, Linux kernel tracing, a full mysqld sanitizer build,
or a separate DNSSEC/Name Index milestone are explicitly marked **DEFERRED**
below. Overall milestones and the OSS publication gate are in `docs/TODO.md`.

## Implemented locally

### 1M-record large zone

- `tools/gen_pdns_zone.py` generates the PowerDNS gmysql fixture.
- `make large-zone LARGE_ZONE_RECORDS=1000000` loads both MySQL containers.
- `make bench-large` runs 100% unique-NXDOMAIN load against
  `large.example.com`.

Five repetitions per target, 5 s / 200 offered QPS / 8 workers. The table uses
the median of the five runs:

| Target | Completed | Errors | QPS median | p50 median | p99 median |
|---|---:|---:|---:|---:|---:|
| PowerDNS 5.0.10 | 5000 | 0 | 200.02 | 4.034 ms | 7.630 ms |
| SQL reference | 5000 | 0 | 200.04 | 5.283 ms | 8.369 ms |
| C++ handler | 5000 | 0 | 200.06 | 4.352 ms | 8.015 ms |

Handler aggregate: `zone_index_seeks=5000`, `record_index_seeks=4000`,
`rows_scanned=4273`, `descendant_checks=1000`, `suffix_index_seeks=1000`,
`descendant_fallback_scans=0`, `avg_rows=4.3`.

Raw evidence: `docs/profiling/results/20261205T132658Z/`. The capture contains
15 large-zone runs, 24 matrix runs, environment metadata, and MySQL baseline
snapshots. Totals: 40 runs, 40,000 completed, 0 network errors, 0 SERVFAIL.

Note that the 200 QPS offered-rate measurement above is a smoke run. The
saturation numbers below are separate and much higher.

### Storage-backend saturation comparison

`tools/run_backend_bench.py` compares PowerDNS 5.0.10 gmysql, the memory
backend, the P7 name index, the SQL reference adapter, and the C++ handler on
one Linux host. It varies zones (1, 10, 100, 1000), records per zone
(1k-1M), and NXDOMAIN ratio (0-100%). DNSSEC is off and PowerDNS packet/query
caches are disabled. The server side used five Cortex-X925 cores; the loader
used the other 15 cores. Median of 3x10 s; 0 lost queries and 0 SERVFAIL.

Representative 50% NXDOMAIN results:

| Dataset | PowerDNS | Memory | Name index | SQL reference | Handler |
|---|---:|---:|---:|---:|---:|
| 1 zone, 1M records | 18,768 | 533,127 | 518,473 | 5,281 | 107,726 |
| 1000 zones, 1k records/zone | 19,649 | 123,733 | 581,234 | 5,204 | 101,237 |

The memory backend's linear zone selection is visible at 1000 zones
(~124k QPS, down from ~554k at one zone); the name index stays flat at
~518-581k. The handler is ~5x PowerDNS and stable across zone counts. The SQL
reference adapter is slower than PowerDNS; it is a reference/test adapter and
the benchmark used a dedicated `pdns_ref` schema with an extra
`records(domain_id,type)` index so the adapter's DNSSEC-row scan does not
exceed its 50 ms deadline on 1M rows.

Raw evidence: `docs/profiling/results/20261206T064540Z/dns-backends/`.
Method, caveats, and all tables: `docs/profiling/p6-backend-benchmark.md`.
This is not a 10M-record, cold-cache, fixed-rate-latency, or production-hardware
result.

### Quick benchmark matrix

`tools/bench_matrix.py` covers modes, NXDOMAIN ratios, label depth, qname
distribution (`unique`/`repeated`/`zipf`), EDNS DO=0/1, concurrency, and
offered rate. The full profile defines 1560 valid runs (240 deep-unique
combinations are skipped because they exceed the 255-octet DNS name limit); it
was not executed.

Quick profile result from the same evidence capture: 24 runs, 24,000 completed
requests, 0 errors, 0 SERVFAIL, 5 s per run, 200 offered QPS. Per-target
averages:

| Target | Runs | Completed | Errors | avg p50 | avg p99 |
|---|---:|---:|---:|---:|---:|
| PowerDNS | 8 | 8000 | 0 | 4.825 ms | 11.931 ms |
| SQL reference | 8 | 8000 | 0 | 5.671 ms | 8.629 ms |
| C++ handler | 8 | 8000 | 0 | 4.562 ms | 8.160 ms |

This is a harness smoke result, not a saturation or production baseline.
`tools/bench_matrix.py` also supports `--repetitions`, `--warmup-seconds`, and
`--cache-mode off|warm|cold` with an operator-provided
`--cache-reset-command`. The 5-repetition/cold-cache matrix was not run.

### ADR 0007 fallback verification

- C++ handler: `mysql-plugin/adapter/tests/fallback_test.sh` drops the
  reverse-name column/index from the disposable handler DB, probes ENT and
  unique-NXDOMAIN, verifies `descendant_fallback_scans>0` with
  `suffix_index_seeks=0`, then restores the migration. Run with
  `PDNS_FALLBACK_TEST_CONFIRM=1`.
- SQL reference: `legacy_schema_fallback_matches_memory` creates a separate
  database without `name_reversed`, compares ENT/unique-NXDOMAIN against memory,
  and drops the database afterward. `make test-sql-legacy` runs it.
- Observed C++ fallback metrics: `descendant_checks=2`,
  `suffix_index_seeks=0`, `descendant_fallback_scans=2`.

### PowerDNS SQL statement baseline

`tools/mysql_baseline.sh` and `make profile-pdns` capture MySQL global status
and performance-schema statement counts. A PowerDNS-only 1000-question mixed
run showed `Questions +917`, `Com_stmt_execute +900`, and
`statement/com/Execute +900`. MySQL 8.4 does not digest PowerDNS's native
prepared statements, so the digest table is empty. This is a SQL statement
count, not a call graph. See `p4-powerdns-baseline.md`.

### Soak and fuzz harnesses

- `tools/soak.py` and `make soak` run chunked workloads with error/SERVFAIL
  budgets. Only short smoke runs were executed.
- `fuzz/` contains cargo-fuzz targets for `handler-protocol` frame decoding and
  `ResolveRequest` roundtrips, plus deterministic seed corpus generated by
  `tools/gen_fuzz_seeds.py`.
- `make fuzz-check` passes on the stable toolchain. The plain built binaries
  completed 1000 input runs each without a crash, but this is not a
  coverage-guided campaign.
- `make fuzz` requires `cargo-fuzz` and a nightly toolchain.

### CI

`.github/workflows/ci.yml` runs fmt, workspace clippy/test, SQL-feature clippy,
fuzz-harness check, and `docker compose config`. It has not been executed on
GitHub in this environment.

## DEFERRED

These are marked deferred rather than claimed complete.

| Item | Reason | Existing preparation |
|---|---|---|
| 10M-record zone measurement | Time/disk-heavy; 1M smoke and 1M saturation comparison exist | `make large-zone LARGE_ZONE_RECORDS=10000000`, `make bench-large`, and `tools/run_backend_bench.py` |
| Fixed-rate latency curves / cold-cache matrix | The saturation capture is closed-loop and warm | Add a `-Q`/rate sweep and a cache-reset step to the saturation harness |
| 1h soak + 10min fuzz evidence | Wall-clock/toolchain; short smoke only | `make soak-1h`, `make fuzz-10m`; cargo-fuzz/nightly not installed |
| 72h soak | Wall-clock duration | `make soak SOAK_DURATION_HOURS=72`; short smoke only |
| Full-mysqld+plugin ASan/UBSan | Full server build cost; current ASan/UBSan covers only C++ core/golden tests | C++ core/golden sanitizer build in the adapter image; no full mysqld sanitizer build |
| PowerDNS call-graph/source counters | macOS Docker lacks the perf/eBPF/source-instrumentation setup; SQL baseline is not a call graph | `docs/profiling/p4-powerdns-baseline.md` |
| Expanded GitHub Actions execution | Base workflow ran on `main` (2026-12-05); SQL/C++/MSRV/license/secret jobs need a remote run | `.github/workflows/ci.yml` |
| P5 DNSSEC conformance/online signing | Presigned NSEC/NSEC3 and memory NSEC online signing pass independent-validator conformance (78 + 38 cases); handler/SQL online signing, NSEC3 online proofs, rollover automation, NSEC3 Opt-Out, and non-13 algorithms remain open. ADR 0010 records the key boundary and signing model | `docs/profiling/p5-dnssec-conformance.md`, `docs/profiling/p5-online-conformance.md`, `crates/auth-dnssec`, ADR 0008, ADR 0010 |
| P7 external barrier / persisted snapshot / handler 0-RPC | Full-build snapshot, generation publication, continuous CDC tail, serving publication, automatic rebuild, retention-gap resync, readiness status, and `auth-server --cdc-url` exist. Cooperative external barriers, persisted snapshots, signed proof indexes, and handler 0-RPC remain open (0-RPC is deferred by ADR 0011). 1M/10M build memory is measured | `crates/name-index`, `crates/p7-cdc`, ADR 0009, ADR 0011, `docs/p7-cdc.md`, `docs/profiling/p7-snapshot-rebuild.md`, `tools/test-binlog.sh` |

## Commands

```sh
make bench-matrix MATRIX_PROFILE=quick BENCH_DURATION=2 BENCH_RATE=200
make large-zone LARGE_ZONE_RECORDS=1000000
make bench-large
python3 tools/run_backend_bench.py --output /tmp/pdns-backend-bench
make profile-pdns
make evidence
make soak SOAK_DURATION_HOURS=0.1
make fuzz-seeds
make fuzz-check
make test-sql-legacy
PDNS_FALLBACK_TEST_CONFIRM=1 make test-handler-fallback
```

Do not claim a 10M DNS-serving, 72h, call-graph, full-mysqld-sanitizer, full P5
(online signing/conformance), or full P7 (external barrier/persisted
snapshot/handler 0-RPC) result until the corresponding deferred item is actually
executed. Presigned P5 serving and the P7 full-build snapshot/publication plus
continuous CDC serving scope are implemented and tested.

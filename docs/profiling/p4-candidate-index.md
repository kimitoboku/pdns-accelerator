# P4 candidate-name index and measurement

Status: P4 candidate-index read path, optional reverse-name suffix index, and
local measurement harness are implemented on MySQL 8.4.13. A 1M-record smoke
fixture has been loaded and measured. This is an unsigned P4 PoC and a smoke
measurement, not a PowerDNS call-graph baseline and not a production
performance claim.

## Implementation

- Zone discovery: suffix candidates of the query name are looked up through the
  unique `domains.name_index` in C++ and a bounded `WHERE name IN (...)` query
  in the SQL reference adapter. A selected zone is still opened and read in the
  same `REPEATABLE READ WITH CONSISTENT SNAPSHOT` transaction as `records`.
- Record discovery: candidates are the query name, its in-zone ancestors, and
  the `*.<candidate>` owner for each. Exact candidates are read through
  `records.nametype_index`; no full-zone scan is performed on the positive
  path.
- Glue: candidate delegation NS RDATA is parsed and in-bailiwick A/AAAA targets
  are fetched in a second bounded pass.
- Descendant/ENT checks: ADR 0007 adds `records.name_reversed` as a stored
  generated column and `domain_id_name_reversed (domain_id, name_reversed)`.
  The C++ adapter seeks the reversed-name prefix and scans only matching keys.
  The SQL reference uses `FORCE INDEX (domain_id_name_reversed)` with
  `name_reversed LIKE 'prefix%'`.
- Safety fallback: if the ADR 0007 migration is absent, `has_descendant` keeps
  the safe `records.domain_id` scan and returns an ENT only when an enabled
  descendant exists. This prevents a false NXDOMAIN on unrectified zones
  without requiring a suffix-index assumption.
- Metrics: `PDNS_HANDLER_STATS_INTERVAL=N` emits aggregate adapter counters
  every N resolved requests and at shutdown. Counters are requests, zone index
  seeks, record index seeks, rows scanned, descendant checks, suffix-index
  seeks, and fallback scans. No QNAME or RDATA is logged.

## Commands

```sh
make stack-up
make handler-up
make test-handler
make bench
make large-zone LARGE_ZONE_RECORDS=1000000
make bench-large
make profile-pdns
make bench-matrix MATRIX_PROFILE=quick BENCH_DURATION=2 BENCH_RATE=200
```

Existing volumes need the ADR 0007 migration once:

```sh
docker exec -i pdns-mysql mysql -uroot -ptest pdns \
  < deploy/mysql/init/03-p4-name-reversed.sql
docker exec -i pdns-mysql-handler mysql -uroot -ptest pdns \
  < deploy/mysql/init/03-p4-name-reversed.sql
```

New compose volumes run the file automatically. For a short metrics-focused run:

```sh
PDNS_HANDLER_STATS_INTERVAL=1000 make handler-up
make bench BENCH_DURATION=5 BENCH_CONCURRENCY=8 BENCH_RATE=200
docker logs pdns-mysql-handler 2>&1 | rg 'stats requests='
```

## Smoke measurement

Environment: macOS arm64 Docker, MySQL 8.4.13, PowerDNS 5.0.10 compose fixture,
Rust 1.95.0. The load generator ran for 5 s at 200 offered QPS with 8
concurrent workers and a 90% unique-NXDOMAIN / 10% positive mixed workload.

| Target | Completed | Errors | Achieved QPS | p50 | p99 |
|---|---:|---:|---:|---:|---:|
| PowerDNS 5.0.10 | 1000 | 0 | 200.13 | 3.984 ms | 11.937 ms |
| SQL reference | 1000 | 0 | 199.99 | 5.535 ms | 10.393 ms |
| C++ handler | 1000 | 0 | 200.04 | 4.495 ms | 18.089 ms |

The offered rate was below saturation and the fixture is tiny, so this table
does not establish a performance ordering. It only proves the harness produces
comparable raw fields.

Handler aggregate counters from the same shape of run:

```text
requests=1000 zone_index_seeks=4023 record_index_seeks=4046
rows_scanned=4950 descendant_checks=933 suffix_index_seeks=933
zone_fallback_scans=0 record_fallback_scans=0
descendant_fallback_scans=0 avg_zone_seeks=4.023
avg_record_seeks=4.046 avg_rows=5.0
```

The descendant checks come from unique NXDOMAIN candidates and wildcard misses
whose nearest ancestor is not explicitly rectified. With the ADR 0007
migration, those checks use the reversed-name prefix index; the zone-scan
fallback count is zero. Positive exact lookups use the candidate index path.

## 1M-record large-zone smoke

The same stack was loaded with `large.example.com` and 1,000,000 unique
`r<index>.large.example.com` A records through `make large-zone`. The workload
was 5 s at 200 offered QPS with 8 workers and 100% unique NXDOMAIN. A
5-repetition capture with medians is recorded in `p6-hardening.md`; the table
below is one representative run.

| Target | Completed | Errors | Achieved QPS | p50 | p99 |
|---|---:|---:|---:|---:|---:|
| PowerDNS 5.0.10 | 1000 | 0 | 199.99 | 4.147 ms | 7.031 ms |
| SQL reference | 1000 | 0 | 200.00 | 5.677 ms | 8.582 ms |
| C++ handler | 1000 | 0 | 200.01 | 4.387 ms | 7.750 ms |

Handler aggregate counters for the 1M-record workload:

```text
requests=1000 zone_index_seeks=5000 record_index_seeks=4000
rows_scanned=4273 descendant_checks=1000 suffix_index_seeks=1000
zone_fallback_scans=0 record_fallback_scans=0
descendant_fallback_scans=0 avg_zone_seeks=5.000
avg_record_seeks=4.000 avg_rows=4.3
```

The 1M-record smoke still does not establish the production CPU/QPS gate:
10M records, cold/warm caches, deeper labels, DO=0/1, and saturation sweeps
remain open. It does show that unique NXDOMAIN stays on the bounded candidate
and reverse-name index paths as zone size grows.

## Residual work

- Capture PowerDNS call graphs/source counters for zone discovery, ancestor
  NS/ANY/DNAME, wildcard, SOA, and NSEC/NSEC3 paths.
- Measure 10M-record zones, cold/warm caches, deeper labels, DO=0/1, and
  offered-load saturation with dnsperf/resperf on fixed hardware.
- The 1M smoke is fixture-local; it is not a production CPU/QPS acceptance
  gate.
- Full-mysqld ASan/UBSan, a coverage-guided fuzz campaign, and the 72h soak
  remain open. Fuzz harness/seeds, quick-matrix, and CI exist; see
  `p6-hardening.md`.

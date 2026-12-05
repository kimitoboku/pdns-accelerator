# P4 PowerDNS/MySQL query-count baseline

Status: reproducible SQL statement-count smoke baseline for the compose fixture.
This is **not** a PowerDNS call graph and **not** a `perf`/eBPF source-counter
profile. It counts the SQL traffic that MySQL actually receives, plus the
server-side statement digests that MySQL is able to record.

## What this measures

`tools/mysql_baseline.sh` uses the compose MySQL container (`pdns-mysql`,
database `pdns`) and reads two server-side sources:

- `performance_schema.events_statements_summary_by_digest`, filtered to
  `SCHEMA_NAME = 'pdns'`, for normalised statement text, counts, rows
  examined/sent, and total latency.
- `SHOW GLOBAL STATUS` plus
  `performance_schema.events_statements_summary_global_by_event_name` for
  cumulative statement counters (`Questions`, `Com_select`,
  `Com_stmt_execute`, `statement/com/Execute`, and so on).

`reset` truncates only the digest table. Global status and event-summary
counters are cumulative since MySQL started, so capture a `snapshot` before and
after a workload and subtract the counters to get a workload delta.

## Limitations

- **No PowerDNS call graph.** This does not show which PowerDNS function issued
  a query, how much CPU it used, or where time went inside PowerDNS. It is an
  external SQL statement count from the database side.
- **No `perf`/eBPF/source counters.** Use the PowerDNS call-graph work for that
  evidence.
- **Native prepared statements are not digested on MySQL 8.4.** MySQL
  `performance_schema.events_statements_summary_by_digest` does not record SQL
  text or digests for statements sent through the binary prepared-statement
  protocol (`COM_STMT_PREPARE` / `COM_STMT_EXECUTE`). PowerDNS's gmysql backend
  uses prepared statements, so the digest section can be empty for a
  PowerDNS-only workload even though the queries ran. The global `Com_*` and
  `statement/com/*` counters still count them. This is a MySQL server
  limitation, not a missing workload.
- **Shared schema.** Anything else using the `pdns` schema on `pdns-mysql`
  (Poweradmin, the SQL reference adapter, monitoring) is included. The C++
  handler uses the separate `pdns-mysql-handler` container and therefore does
  not appear in these `pdns-mysql` counters.
- **`make bench` mixes targets.** `make bench` runs PowerDNS (`:5354`), the SQL
  reference adapter (`:5355`, same `pdns` database), and the C++ handler
  (`:5356`, separate MySQL). A report after `make bench` contains PowerDNS plus
  SQL-reference SQL on `pdns-mysql`; it is not PowerDNS-only.
- **Caches and normalisation.** Packet/query caches, connection reuse, and
  digest normalisation mean statement counts are not one-to-one with DNS
  questions. Treat the result as an observed smoke count, not a fixed cost per
  query.
- **Handler-side metrics are separate.** Adapter counters come from
  `PDNS_HANDLER_STATS_INTERVAL`, not from MySQL.

## Commands

```sh
make profile-pdns PROFILE_DURATION=5 PROFILE_RATE=200
```

Or manually:

```sh
tools/mysql_baseline.sh reset
make bench BENCH_DURATION=5 BENCH_CONCURRENCY=8 BENCH_RATE=200
tools/mysql_baseline.sh report
```

Because `make bench` includes the SQL reference adapter on the same database,
`make profile-pdns` runs only PowerDNS. For a manual PowerDNS-only run:

```sh
tools/mysql_baseline.sh reset
python3 tools/dns_bench.py --server 127.0.0.1 --port 5354 --label powerdns \
  --mode mixed --duration 5 --concurrency 8 --rate 200
tools/mysql_baseline.sh report
```

For workload deltas of the cumulative counters:

```sh
tools/mysql_baseline.sh snapshot > before.txt
tools/mysql_baseline.sh reset
python3 tools/dns_bench.py --server 127.0.0.1 --port 5354 --label powerdns \
  --mode mixed --duration 5 --concurrency 8 --rate 200
tools/mysql_baseline.sh snapshot > after.txt
tools/mysql_baseline.sh report
```

For the 1M-record fixture, run `make large-zone LARGE_ZONE_RECORDS=1000000`
and `make bench-large`, then use the same snapshot/report method. The current
observed baseline is the small compose fixture only.

`reset` prints a clear error if the user cannot truncate the performance_schema
table. `report` and `snapshot` print the container name in the error if
`pdns-mysql` is not running.

## Observed smoke run

Environment: macOS arm64 Docker, compose fixture with MySQL 8.4 and PowerDNS
5.0.10, 2026-12-05. The stack was already up. This is a tiny fixture and an
offered rate below saturation; it is evidence that the harness produces raw
counts, not a performance claim.

PowerDNS-only load generator output:

```text
powerdns transport=udp mode=mixed qtype=A concurrency=8 rate=200.0 duration=5.001s
sent=1000 completed=1000 errors=0 late=451 qps=199.96
p50=4.639ms p95=7.15ms p99=7.881ms p999=8.393ms rcodes={0: 110, 3: 890}
```

Counter deltas between `snapshot` before and after that workload:

| Counter | Before | After | Delta |
|---|---:|---:|---:|
| `Questions` | 27080 | 27997 | 917 |
| `Com_select` | 11701 | 12607 | 906 |
| `Com_stmt_execute` | 11637 | 12537 | 900 |
| `Com_stmt_prepare` | 8850 | 8851 | 1 |
| `Com_stmt_close` | 3 | 3 | 0 |
| `statement/com/Execute` | 11637 | 12537 | 900 |
| `statement/com/Prepare` | 8849 | 8850 | 1 |

The digest table contained **0 rows** for `SCHEMA_NAME='pdns'` after this
PowerDNS-only run, which matches the prepared-statement limitation above. The
`Com_stmt_execute` / `statement/com/Execute` delta is the usable query count:
about 900 database executions for 1000 DNS questions in this mixed
90%-NXDOMAIN / 10%-positive fixture. Small extra `Com_select` counts come from
the snapshot/report queries themselves. Do not present these numbers as a
PowerDNS performance result.

## Raw data

Store the following with the profiling record:

- `tools/mysql_baseline.sh snapshot` output before and after the workload.
- `tools/mysql_baseline.sh report` output.
- `tools/dns_bench.py ... --json` output.
- The exact compose image pins and the `make bench` arguments used.

## Residual work

- PowerDNS call-graph/source-counter baseline for zone discovery, ancestor
  NS/ANY/DNAME, wildcard, SOA, and NSEC/NSEC3 paths.
- 10M-record zones, cold/warm caches, DO=0/1, and offered-load saturation on
  fixed hardware. The 1M smoke exists; this baseline uses the small fixture.
- A PowerDNS query-count method that can attribute native prepared statements
  to SQL text, if that evidence is required.

# P6 storage-backend saturation benchmark

Status: local saturation capture, 2026-12-06. This is evidence for comparing
the implemented storage paths on one Linux host. It is **not** a production
capacity plan, a 10M-record result, or a call-graph profile.

Raw capture: `docs/profiling/results/20261206T064540Z/dns-backends/`.
Harness: `tools/gen_bench_dataset.py`, `tools/dnsperf_bench.py`, and
`tools/run_backend_bench.py`.

## 1. Question

Compare PowerDNS 5.0.10 (gmysql) with the project's implemented storage paths
under the same unsigned workload:

- `MemoryStorage` (`auth-server --zone-dir`)
- P7 full-build name index (`auth-server --zone-dir --name-index`)
- SQL reference adapter (`auth-server --mysql-url`)
- C++ MySQL handler plugin (`auth-server --handler-socket`)

The matrix varies:

- zone count: 1, 10, 100, 1000
- records per zone: 1,000, 10,000, 100,000, 1,000,000
- NXDOMAIN ratio: 0%, 25%, 50%, 75%, 100%
- total record count: 1,000 to 1,000,000

DNSSEC is off. The zonefile backend is not compared.

## 2. Environment

| Item | Value |
|---|---|
| Host | aarch64, 20 CPUs, 121 GiB RAM, Linux 6.17.0-1014-nvidia |
| CPU topology | 10x Cortex-X925 (3.90 GHz) + 10x Cortex-A725 (2.81 GHz) |
| Server CPU set | CPUs 5-9 (five Cortex-X925 cores) |
| Loader CPU set | CPUs 0-4,10-19 (the other 15 cores) |
| MySQL | 8.4.13, InnoDB buffer pool 4,697,620,480 bytes (~4.4 GiB) |
| MySQL tuning | `max_connections=500`, `performance_schema=OFF`, `log_bin=OFF`, `skip_name_resolve=ON`, `table_open_cache=8000` |
| PowerDNS | 5.0.10 gmysql, packet/query/negative caches off |
| PowerDNS threads | 8 receiver threads x 8 distributor threads, `reuseport=yes` |
| Handler | MySQL 8.4.13 + C++ `pdns_handler` plugin, 8 workers, 32 RPC connections |
| Load generator | dnsperf 2.14.0 in a host-network container |

The host is heterogeneous. Pinning the server side to the five fast cores and
giving the loader the remaining cores avoids comparing a mixed-core server
against a mostly-fast-core loader. All targets use the same server cpuset.

The auth-server image used by the capture was built from the working tree at
base commit `6bf5079` plus the `--zone-dir`, `--handler-connections`, and
`--disable-tcp` changes committed with this report. The base commit is what
`environment.txt` records.

## 3. Data and workload

Zones are `zNNNN.bench.example.`; each zone has:

- apex SOA, NS, and `ns1` A
- `N` unique `rNNNNN` A records

Query files are deterministic. Positive names use the generated A records.
Negative names are `x<random>.<an existing zone>` and therefore exercise the
negative lookup path inside an authoritative zone, not zone discovery for an
unknown suffix. The 50% files mix positive and negative names in one dnsperf
input.

| Dataset | Zones | Records/zone | Total records | Query files |
|---|---:|---:|---:|---|
| `z1-r1k` | 1 | 1,000 | 1,000 | 50% |
| `z10-r1k` | 10 | 1,000 | 10,000 | 50% |
| `z100-r1k` | 100 | 1,000 | 100,000 | 50% |
| `z1000-r1k` | 1,000 | 1,000 | 1,000,000 | 0/25/50/75/100% |
| `z1-r10k` | 1 | 10,000 | 10,000 | 50% |
| `z1-r100k` | 1 | 100,000 | 100,000 | 50% |
| `z1-r1m` | 1 | 1,000,000 | 1,000,000 | 0/25/50/75/100% |
| `z10-r100k` | 10 | 100,000 | 1,000,000 | 50% |
| `z100-r10k` | 100 | 10,000 | 1,000,000 | 50% |

The 1M-record datasets verify the three MySQL databases have the expected
domain count and `1,000,000 + 3 * zones` rows (1,000,000 A records plus three
fixed records per zone: 1,000,003 for one zone, 1,003,000 for 1000 zones)
before each target starts.

## 4. Method

- Closed-loop dnsperf, UDP, A queries, 10 s per run, 3 repetitions.
- One 3 s warmup per target/dataset before the measured repetitions.
- The reported value is the median of the three repetitions.
- A run is accepted only with 0 lost queries and a SERVFAIL ratio at or below
  0.1%; the capture has 0 failures.
- PowerDNS caches are disabled so the measurement covers the gmysql storage
  path rather than the packet cache.
- The SQL reference adapter uses a separate `pdns_ref` database with an
  additional `records(domain_id, type)` index. This is a benchmark schema
  workaround, explained in section 7; the stock PowerDNS schema and the handler
  database are otherwise unchanged (the handler DB includes ADR 0007's
  reverse-name column/index).

Loader settings were chosen from a small tuning sweep and kept fixed for the
whole matrix:

| Target | Threads / clients / max outstanding |
|---|---|
| PowerDNS | 8 / 16 / 512 |
| Memory | 4 / 8 / 128 |
| Name index | 4 / 8 / 128 |
| SQL reference | 1 / 2 / 8 |
| Handler | 4 / 8 / 128 |

Higher concurrency for the Rust targets increased p99 without a material QPS
gain. The SQL reference adapter is deliberately run below its deadline cliff;
at 2/4/32 it reaches a similar QPS but starts returning SERVFAIL when the
50 ms query deadline is exceeded.

## 5. Results

### 5.1 Saturation at 50% NXDOMAIN

Cells are median QPS (p99 latency at saturation). All runs had 0 lost queries
and 0 SERVFAIL.

| Dataset | Zones | Records/zone | Total | PowerDNS | Memory | Name index | SQL reference | Handler |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `z1-r1k` | 1 | 1,000 | 1,000 | 21,680 (149.5 ms) | 554,513 (0.3 ms) | 537,971 (0.4 ms) | 5,551 (2.4 ms) | 113,176 (6.1 ms) |
| `z10-r1k` | 10 | 1,000 | 10,000 | 21,454 (149.5 ms) | 591,775 (0.2 ms) | 508,595 (0.4 ms) | 5,447 (2.5 ms) | 112,103 (6.3 ms) |
| `z100-r1k` | 100 | 1,000 | 100,000 | 20,058 (178.2 ms) | 439,668 (0.4 ms) | 514,760 (0.4 ms) | 5,362 (2.6 ms) | 107,173 (7.1 ms) |
| `z1000-r1k` | 1,000 | 1,000 | 1,000,000 | 19,649 (149.5 ms) | 123,733 (1.8 ms) | 581,234 (0.3 ms) | 5,204 (2.7 ms) | 101,237 (8.6 ms) |
| `z1-r10k` | 1 | 10,000 | 10,000 | 20,447 (157.7 ms) | 585,462 (0.2 ms) | 533,035 (0.4 ms) | 5,438 (2.5 ms) | 111,020 (6.1 ms) |
| `z1-r100k` | 1 | 100,000 | 100,000 | 19,924 (165.9 ms) | 559,818 (0.3 ms) | 517,102 (0.4 ms) | 5,406 (2.5 ms) | 111,093 (6.3 ms) |
| `z1-r1m` | 1 | 1,000,000 | 1,000,000 | 18,768 (157.7 ms) | 533,127 (0.3 ms) | 518,473 (0.4 ms) | 5,281 (2.6 ms) | 107,726 (7.1 ms) |
| `z10-r100k` | 10 | 100,000 | 1,000,000 | 19,117 (137.2 ms) | 546,891 (0.3 ms) | 532,873 (0.4 ms) | 5,237 (2.6 ms) | 107,163 (7.2 ms) |
| `z100-r10k` | 100 | 10,000 | 1,000,000 | 18,993 (186.4 ms) | 420,058 (0.4 ms) | 522,584 (0.4 ms) | 5,114 (2.7 ms) | 105,210 (7.6 ms) |

Relative to PowerDNS at the same condition:

| Condition | Memory | Name index | SQL reference | Handler |
|---|---:|---:|---:|---:|
| 1 zone, 1M records, 50% NXDOMAIN | 28.4x | 27.6x | 0.28x | 5.7x |
| 1000 zones, 1k records/zone, 50% NXDOMAIN | 6.3x | 29.6x | 0.26x | 5.2x |

### 5.2 Zone-count scaling

At a constant 1,000 records per zone, increasing the zone count from 1 to 1000:

| Target | 1 zone | 10 zones | 100 zones | 1000 zones | Change |
|---|---:|---:|---:|---:|---:|
| PowerDNS | 21,680 | 21,454 | 20,058 | 19,649 | -9.4% |
| Memory | 554,513 | 591,775 | 439,668 | 123,733 | -77.7% |
| Name index | 537,971 | 508,595 | 514,760 | 581,234 | +8.0% |
| SQL reference | 5,551 | 5,447 | 5,362 | 5,204 | -6.3% |
| Handler | 113,176 | 112,103 | 107,173 | 101,237 | -10.5% |

The memory backend's `MemoryStorage::select_zone` scans the zone list and
keeps the longest matching suffix. At 1000 zones that linear scan dominates:
the same data set falls from ~554k to ~124k QPS. The P7 name index uses a
`BTreeMap<Name, ZoneIndex>` suffix lookup and stays flat (the +8% is
run-to-run variance, not a real speedup). This is the clearest measured
justification for the name-index path.

At a fixed total of 1M records, the distribution matters in the same way:

| Dataset | Zones | Records/zone | PowerDNS | Memory | Name index | SQL reference | Handler |
|---|---:|---:|---:|---:|---:|---:|---:|
| `z1-r1m` | 1 | 1,000,000 | 18,768 | 533,127 | 518,473 | 5,281 | 107,726 |
| `z10-r100k` | 10 | 100,000 | 19,117 | 546,891 | 532,873 | 5,237 | 107,163 |
| `z100-r10k` | 100 | 10,000 | 18,993 | 420,058 | 522,584 | 5,114 | 105,210 |
| `z1000-r1k` | 1,000 | 1,000 | 19,649 | 123,733 | 581,234 | 5,204 | 101,237 |

### 5.3 NXDOMAIN ratio

QPS by NXDOMAIN ratio, `z1-r1m` (1 zone, 1M records):

| NXDOMAIN | PowerDNS | Memory | Name index | SQL reference | Handler |
|---:|---:|---:|---:|---:|---:|
| 0% | 21,573 | 581,943 | 510,949 | 5,452 | 110,729 |
| 25% | 19,869 | 549,580 | 549,667 | 5,320 | 108,800 |
| 50% | 18,768 | 533,127 | 518,473 | 5,281 | 107,726 |
| 75% | 17,749 | 503,467 | 506,873 | 5,103 | 106,681 |
| 100% | 16,743 | 476,762 | 524,987 | 4,961 | 105,153 |

QPS by NXDOMAIN ratio, `z1000-r1k` (1000 zones, 1k records/zone):

| NXDOMAIN | PowerDNS | Memory | Name index | SQL reference | Handler |
|---:|---:|---:|---:|---:|---:|
| 0% | 23,041 | 127,785 | 560,480 | 5,549 | 106,415 |
| 25% | 21,213 | 125,949 | 579,129 | 5,485 | 103,191 |
| 50% | 19,649 | 123,733 | 581,234 | 5,204 | 101,237 |
| 75% | 18,558 | 122,010 | 579,419 | 5,062 | 99,411 |
| 100% | 17,226 | 121,166 | 527,754 | 4,986 | 98,245 |

The negative path is consistently more expensive, but the magnitude differs:

- PowerDNS: -22.4% (`z1-r1m`) and -25.2% (`z1000-r1k`) from 0% to 100%.
- Memory: -18.1% at 1M records. At 1000 zones the zone scan dominates, so the
  negative effect is only -5.2%.
- Name index: essentially flat at 1M records (+2.7%, within variance); -5.8%
  at 1000 zones.
- SQL reference: -9.0% and -10.1%.
- Handler: -5.0% and -7.7%.

### 5.4 Latency at saturation

| Dataset | Target | QPS | p50 | p99 |
|---|---|---:|---:|---:|
| `z1-r1m` 50% | PowerDNS | 18,768 | 12.9 ms | 157.7 ms |
| `z1-r1m` 50% | Memory | 533,127 | 0.229 ms | 0.284 ms |
| `z1-r1m` 50% | Name index | 518,473 | 0.233 ms | 0.363 ms |
| `z1-r1m` 50% | SQL reference | 5,281 | 1.391 ms | 2.591 ms |
| `z1-r1m` 50% | Handler | 107,726 | 0.551 ms | 7.104 ms |
| `z1000-r1k` 50% | PowerDNS | 19,649 | 9.6 ms | 149.5 ms |
| `z1000-r1k` 50% | Memory | 123,733 | 0.999 ms | 1.776 ms |
| `z1000-r1k` 50% | Name index | 581,234 | 0.206 ms | 0.291 ms |
| `z1000-r1k` 50% | SQL reference | 5,204 | 1.391 ms | 2.655 ms |
| `z1000-r1k` 50% | Handler | 101,237 | 0.460 ms | 8.575 ms |

The PowerDNS p99 is a closed-loop saturation tail: at 512 outstanding queries
the server is above its service rate, so completed requests include queueing.
The p50 is 8-13 ms. A fixed-offered-rate latency comparison was not captured;
do not compare the PowerDNS p99 directly with the sub-millisecond in-memory
paths as if all targets were at the same load.

## 6. Interpretation

1. **The in-memory paths are an order of magnitude faster than MySQL-backed
   paths.** At 1 zone / 1M records, memory and name index deliver ~520-533k
   QPS on five cores, about 28x PowerDNS gmysql with caches off. The handler
   delivers ~108k QPS, about 5.7x PowerDNS. The SQL reference adapter is
   slower than PowerDNS (~0.28x) because it opens a transaction and issues
   several SQL round trips per query; it is a reference/test adapter, not a
   production serving path.

2. **Zone count is the differentiator for the memory backend.** The linear
   zone lookup makes `MemoryStorage` fall to ~124k QPS at 1000 zones. The P7
   name index keeps ~518-581k QPS across the same range. The handler and
   PowerDNS are much less zone-count-sensitive because they resolve zones via
   indexed SQL lookups and caches.

3. **Record count has a smaller effect than zone count.** Going from 10k to
   1M records in one zone costs memory ~8.9%, name index ~2.7%, handler ~3.0%,
   PowerDNS ~8.2%, and SQL reference ~2.9%. All 1M-record data fits in the
   configured buffer pool/RAM, so these are log/index effects, not a cold-I/O
   cliff.

4. **NXDOMAIN is slower everywhere.** PowerDNS loses 22-25% at 100% NXDOMAIN;
   memory loses 18% in the large single zone; the name index is nearly flat.
   The C++ handler and SQL reference lose 5-10%. A capacity plan that assumes
   all-positive traffic will overestimate negative-path throughput.

5. **The handler is the practical MySQL-backed accelerator path.** It is
   ~5x PowerDNS in this fixture, keeps p99 in the single-digit milliseconds,
   and is stable across zone counts. The remaining gap to the in-memory paths
   is the UDS RPC + MySQL work per query.

## 7. SQL reference caveat (important)

The stock SQL reference adapter, on the stock PowerDNS schema, does not serve
the 1M-record unsigned fixture within its 50 ms query deadline. It runs an
unconditional DNSSEC-row query:

```sql
SELECT name, type, content, ttl, prio FROM records
WHERE domain_id=? AND COALESCE(disabled,0)=0
  AND type IN ('RRSIG','NSEC','NSEC3','NSEC3PARAM','DNSKEY','DS')
```

There is no `(domain_id, type)` index in the official gmysql schema. On 1M
rows the query took about 0.75 s in this capture, so the adapter returned
SERVFAIL (fail-closed) instead of answering. This is a real limitation of the
reference adapter on large unsigned zones, not a benchmark artifact.

To measure the adapter's resolution path rather than that schema gap, the
benchmark loads a separate `pdns_ref` database with
`INDEX domain_id_type (domain_id, type)`. The 5.2-5.6k QPS numbers in this
report are with that benchmark-only index. Do not quote them as stock-schema
SQL-reference performance. The C++ handler keeps the stock schema plus ADR
0007's reverse-name index and does not require this extra index for the same
fixture.

The SQL reference numbers also use a deliberately low loader concurrency
(1 thread / 2 clients / 8 outstanding). At higher concurrency the adapter
exceeds its 50 ms deadline and returns SERVFAIL; that is fail-closed behavior,
not a wrong answer.

## 8. What this does not show

- 10M-record behavior. The 1M fixtures fit in the 4.4 GiB InnoDB buffer pool;
  10M would not necessarily.
- Cold-cache or cache-reset behavior. The workload is warm after the 3 s
  warmup.
- PowerDNS packet-cache throughput. Caches are disabled for the storage-path
  comparison; with caches on, repeated-query throughput is a different
  workload.
- Fixed-offered-rate latency curves or tail latency below saturation.
- TCP, EDNS padding, DNSSEC, ANY minimisation, zone transfers, or CNAME chase.
- Perf/eBPF call graphs, allocator behavior, or per-syscall costs.
- Production hardware, NIC/network effects, TLS, replication, failover, or
  multi-host behavior.
- P7 CDC freshness. The name index is a full-build snapshot, not a
  continuously tailed index.

## 9. Reproduce

Prerequisites: Docker, the compose MySQL/handler containers, the tuned MySQL
settings above, and the `pdns-accelerator-handler:latest` auth-server image
built from the current tree.

Generate the datasets:

```sh
root=/tmp/opencode/bench/datasets
gen() {
  python3 tools/gen_bench_dataset.py --output "$root/$1" \
    --zones "$2" --records-per-zone "$3" \
    --queries-per-ratio 1000000 --ratios "$4"
}
gen z1-r1k 1 1000 0.5
gen z10-r1k 10 1000 0.5
gen z100-r1k 100 1000 0.5
gen z1000-r1k 1000 1000 0,0.25,0.5,0.75,1
gen z1-r10k 1 10000 0.5
gen z1-r100k 1 100000 0.5
gen z1-r1m 1 1000000 0,0.25,0.5,0.75,1
gen z10-r100k 10 100000 0.5
gen z100-r10k 100 10000 0.5
```

Run the matrix:

```sh
python3 tools/run_backend_bench.py \
  --output /tmp/opencode/bench/results-full \
  --dataset-root /tmp/opencode/bench/datasets \
  --server-cores 5-9 \
  --loader-cores 0-4,10-19
```

The runner creates and loads `pdns_ref`, truncates and reloads `pdns` in both
MySQL containers, starts one target at a time, verifies a positive and a
negative sample, warms up, runs the repetitions, and writes `summary.json`,
`summary.csv`, `summary.md`, and `raw/`.

## 10. Raw evidence

`docs/profiling/results/20261206T064540Z/dns-backends/`:

- `summary.md`, `summary.json`, `summary.csv` — aggregated medians
- `raw.jsonl` — one JSON record per dnsperf run
- `raw/` — full dnsperf output including latency histograms
- `environment.txt`, `mysql-and-pins.txt`, `images.txt`, `pdns.conf` — capture
  metadata

The capture has 85 aggregated conditions (dataset x target x ratio) and 255
measured runs (3 repetitions each), with 0 lost queries and 0 SERVFAIL.

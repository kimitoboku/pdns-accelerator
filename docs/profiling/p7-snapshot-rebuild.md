# P7 snapshot memory and rebuild measurement

Status: local 1M/10M measurement, 2026-12-06. This satisfies the M1
"measure snapshot memory, rebuild peak memory (double buffer), and rebuild
duration" item for one fixed Linux host. It is not a production capacity or
10M serving benchmark.

Raw capture: `docs/profiling/results/20261206T073316Z/p7-snapshot/`.
Harness: `crates/p7-cdc/examples/snapshot_bench.rs`.

## 1. What was measured

`SnapshotBuilder::build` performs the control-plane full build described in ADR
0011:

1. capture `P0` from `@@GLOBAL.gtid_executed`;
2. open a read-only `REPEATABLE READ WITH CONSISTENT SNAPSHOT` transaction;
3. read `domains` and `records` with explicit bounds;
4. convert rows into immutable `ZoneSnapshot` data;
5. validate the schema fingerprint and carry the metadata for publication.

The example builds two snapshots and keeps both alive, so the final RSS
includes the double-buffer peak a publisher needs while the previous
generation is still being served. It prints `VmRSS` and `VmHWM` from
`/proc/self/status`.

## 2. Environment

| Item | Value |
|---|---|
| Host | aarch64, 20 CPUs (Cortex-X925/A725), 121 GiB RAM, Linux 6.17.0-1014-nvidia |
| MySQL | 8.4.13, InnoDB buffer pool 4,697,620,480 bytes (~4.4 GiB) |
| MySQL tuning | `max_connections=500`, `performance_schema=OFF`, `log_bin=OFF`, `skip_name_resolve=ON` |
| Schema | official PowerDNS gmysql schema + ADR 0007 `name_reversed`/`domain_id_name_reversed` |
| Build executable | `cargo run --release -p p7-cdc --features sql --example snapshot_bench` |
| Bounds | `max_records=20,000,000`, `max_names=20,000,000`, `max_content_bytes=4 GiB` |
| Dataset | one zone, `r...` A records, 1,000,003 or 10,000,003 rows |

The default `BuildBounds` rejects more than 10,000,000 records. A "10M A
records" zone has 10,000,003 rows because every zone also has SOA, NS, and
`ns1` A rows, so the measurement raised the bound explicitly. Operators must
raise the bound for a 10M-record zone; this is a safety limit, not a serving
limit.

## 3. Results

Two builds were performed per dataset and both results were retained.

### 1M records

Raw: `snapshot-1m.txt`, `rows-1m.txt`.

| Measurement | Value |
|---|---:|
| Rows | 1,000,003 |
| Build 1 | 3,999 ms |
| Build 2 | 4,295 ms |
| RSS after build 1 | 1,159,724 KiB (~1.11 GiB) |
| RSS after build 2 (both held) | 1,807,008 KiB (~1.72 GiB) |
| Peak `VmHWM` | 1,807,008 KiB (~1.72 GiB) |
| Baseline RSS | 2,948 KiB |

### 10M records

Raw: `snapshot-10m.txt`, `rows-10m.txt`.

| Measurement | Value |
|---|---:|
| Rows | 10,000,003 |
| Build 1 | 44,537 ms |
| Build 2 | 50,580 ms |
| RSS after build 1 | 11,560,408 KiB (~11.02 GiB) |
| RSS after build 2 (both held) | 18,046,604 KiB (~17.21 GiB) |
| Peak `VmHWM` | 18,046,604 KiB (~17.21 GiB) |
| Baseline RSS | 2,940 KiB |

Loading the 10M SQL fixture into the dedicated `pdns_snap` database took
1 m 46 s. That load time is fixture setup, not part of the snapshot build.

## 4. Interpretation

- **Build time scales roughly linearly with rows.** 1M -> 10M is 4.0 s -> 44.5 s
  for the first build (11.1x for 10x rows; the extra is MySQL read/allocator
  overhead). The second build is slightly slower (4.3 s / 50.6 s), consistent
  with holding the previous snapshot and allocating a second copy.
- **One 1M snapshot costs about 1.1 GiB RSS; one 10M snapshot about 11 GiB.**
  This includes decoded rows, zone nodes/RRsets, and the intermediate row
  state. The double-buffer peak is about 1.7 GiB at 1M and 17.2 GiB at 10M.
- **A 10M full build fits this 121 GiB host but needs memory planning.** The
  17.2 GiB peak is control-plane memory in addition to the serving index and
  MySQL buffer pool. It is not a per-query cost.
- **The full build is a control-plane operation.** It does not use the handler
  RPC and does not block the serving path; while a generation is building or
  lagging, the serving wrapper uses its authoritative fallback.
- **Publication is a pointer swap.** The measured build is the expensive part;
  the generation swap itself is an `RwLock` update over an `Arc` snapshot.

## 5. What this does not show

- 10M DNS query throughput or latency. The P6 saturation benchmark covers
  1k-1M records; 10M serving is not measured here.
- Cold-cache build time. The MySQL buffer pool was warm after loading the
  fixture; a cold page cache or a smaller buffer pool would be slower.
- Peak memory with a live serving index plus a build. The example holds two
  `BuiltSnapshot` values, which is the intended double-buffer control-plane
  cost, but it does not include a running `auth-server` process's index and
  fallback.
- Production hardware, NUMA placement, cgroup memory limits, or OOM behavior.
- Persisted snapshot load/validation. P7 v1 rebuilds on restart; it does not
  persist snapshot data.

## 6. Reproduce

```sh
# 1M fixture
python3 tools/gen_bench_dataset.py \
  --output /tmp/opencode/bench/datasets/z1-r1m \
  --zones 1 --records-per-zone 1000000 --ratios 0.5

# 10M fixture (SQL only; no zonefiles/queries)
python3 tools/gen_bench_dataset.py \
  --output /tmp/opencode/bench/datasets/z1-r10m \
  --zones 1 --records-per-zone 10000000 \
  --skip-zonefiles --skip-queries

# Dedicated database and schema
docker exec -e MYSQL_PWD=test pdns-mysql mysql -uroot \
  -e "CREATE DATABASE IF NOT EXISTS pdns_snap CHARACTER SET utf8mb4"
docker exec -i -e MYSQL_PWD=test pdns-mysql mysql -uroot pdns_snap \
  < deploy/mysql/init/01-schema.sql
docker exec -i -e MYSQL_PWD=test pdns-mysql mysql -uroot pdns_snap \
  < deploy/mysql/init/03-p4-name-reversed.sql

# Load one fixture, then measure two held builds
docker exec -i -e MYSQL_PWD=test pdns-mysql mysql -uroot pdns_snap \
  < /tmp/opencode/bench/datasets/z1-r1m/pdns.sql
TEST_MYSQL_URL='mysql://root:test@127.0.0.1:3306/pdns_snap' \
  SNAPSHOT_ITERATIONS=2 \
  cargo run --release -p p7-cdc --features sql --example snapshot_bench
```

Repeat the load/measure steps for `z1-r10m` with
`SNAPSHOT_MAX_RECORDS=20000000 SNAPSHOT_MAX_NAMES=20000000`.

## 7. Evidence

`docs/profiling/results/20261206T073316Z/p7-snapshot/`:

- `snapshot-1m.txt`, `rows-1m.txt`
- `snapshot-10m.txt`, `rows-10m.txt`
- `environment.txt` (host, kernel, git base, MySQL settings, dataset metadata)

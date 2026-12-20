# Blog workload benchmark

Status: local one-host capture, 2026-12-20. This is fixture-local evidence for
comparing PowerDNS 5.0.10 gmysql, the C++ MySQL handler over UDS, and the
in-memory `auth-server` backend under four workload shapes. It is **not** a
production capacity plan, a cold-cache result, or a 10M-record measurement.

Raw capture: `docs/profiling/results/20261220T052942Z/blog-benchmark/`.
Harness: `tools/gen_blog_dataset.py` and `tools/run_blog_bench.py`.

## 1. Questions

1. How do the three paths behave as the in-zone NXDOMAIN ratio rises from 0%
   to 100%?
2. How do they handle Kaminsky-style unique random-subdomain NXDOMAIN queries
   at label depths 1, 4, and 8?
3. What happens with REFUSED-only traffic and with mixed
   positive/NXDOMAIN/REFUSED streams?
4. How do they serve large TXT responses (256 B, 1 KiB, 4 KiB, 16 KiB) over
   TCP?

The SQL reference adapter is intentionally excluded. It is a comparison/test
adapter, not a serving path.

## 2. Targets and environment

| Target | Configuration |
|---|---|
| `powerdns` | PowerDNS 5.0.10 gmysql, packet/query/negative caches off, 8 receiver x 8 distributor threads, reuseport on |
| `handler` | `auth-server --handler-socket`, MySQL 8.4.13 + C++ `pdns_handler` plugin, 8 workers, 32 RPC connections |
| `memory` | `auth-server --zone-dir`, `MemoryStorage`, one zonefile |

### Host specifications

| Item | Capture value |
|---|---|
| Hostname | `sparkunn` |
| OS / architecture | Ubuntu 24.04.5 LTS (Noble Numbat), aarch64 |
| Kernel | `Linux 7.0.0-1027-nvidia #28~24.04.1-Ubuntu SMP PREEMPT_DYNAMIC Thu Dec 3 01:49:45 UTC 2026` |
| CPU | ARM 20 logical CPUs (1 thread/core, 1 socket, no SMT): 10x Cortex-X925 up to 3900 MHz + 10x Cortex-A725 up to 2808 MHz |
| CPU caches | L1d 1.3 MiB (20 instances), L1i 1.3 MiB (20 instances), L2 25 MiB (20 instances), L3 24 MiB (2 instances) |
| NUMA | 1 node (`0-19`) |
| Memory | 121 GiB RAM, 15 GiB swap; at capture: 6.2 GiB used, 107 GiB free, 115 GiB available |
| Server CPU set | CPUs `5-9` (PowerDNS/handler/memory targets and both MySQL containers) |
| Loader CPU set | CPUs `0-4,10-19` |
| Container/runtime | Docker Engine 29.6.2, Compose v5.2.0, containerd v2.2.5, runc 1.3.6 |
| Build/load tools | Rust/cargo 1.95.0, dnsperf 2.14.0 |

The captured host details are also retained in
`docs/profiling/results/20261220T052942Z/blog-benchmark/environment.txt`
(`lscpu`, `free -h`, `uname`, Docker, git),
`capture-environment.txt` (tool/compose/MySQL metadata), `images.txt`, and
`mysql-and-pins.txt`. New captures from `tools/run_blog_bench.py` additionally
write the same CPU/memory/OS/cpuset/storage block to `host-info.txt`.

- MySQL: 8.4.13, InnoDB buffer pool 4,697,620,480 bytes (~4.4 GiB),
  `max_connections=500`, `performance_schema=OFF`, `log_bin=OFF`,
  `skip_name_resolve=ON`, `table_open_cache=8000`. The handler database keeps
  the ADR 0007 reverse-name column/index.
- Load generator: dnsperf 2.14.0 in a host-network container.
- Loader settings: PowerDNS 8 threads / 16 clients / 512 outstanding; handler
  and memory 4 threads / 8 clients / 128 outstanding.
- Method: closed-loop saturation, 5 s per run, 5 repetitions, median reported.
  A 2 s warmup runs before each target's measurements. Every target verifies
  positive, NXDOMAIN, REFUSED, and each TXT size before measuring.
- Validity: 225 measured runs, 254,853,544 completed queries, 0 SERVFAIL,
  414 lost queries (all in the PowerDNS 100%-REFUSED run; 0.00016% overall,
  below the 0.1% per-run threshold), 0 validation failures. RCODE mixes matched
  the requested workloads within 1 percentage point.

The fixture is one unsigned zone, `z0000.bench.example.`, with 1,000,000
unique A records plus 4,096 TXT records (1,024 names for each of 256 B, 1,024 B,
4,096 B, and 16,384 B payloads). Total records including SOA/NS/ns1 are
1,004,099. DNSSEC is off.

The capture includes a transport fix made while validating the TXT workload:
`auth-server` now writes the two-byte TCP length prefix and the DNS response in
one write and sets `TCP_NODELAY` on accepted TCP connections. Without that fix,
small TCP responses could hit Nagle/delayed-ACK stalls of roughly 40 ms and the
Large TXT results inverted (larger responses appeared faster). `images.txt` in
the raw directory records the image digest and working-tree state used for this
capture.

## 3. Results

### 3.1 NXDOMAIN ratio

QPS (median) on the 1M-A-record zone:

| Condition | PowerDNS | Handler | Memory |
|---|---:|---:|---:|
| 0% NXDOMAIN | 21,982 | 115,542 | 606,387 |
| 25% NXDOMAIN | 20,506 | 113,770 | 568,942 |
| 50% NXDOMAIN | 19,141 | 111,957 | 533,935 |
| 75% NXDOMAIN | 18,129 | 110,473 | 502,918 |
| 100% NXDOMAIN | 17,165 | 109,521 | 477,388 |

Median p99 latency (ms):

| Condition | PowerDNS | Handler | Memory |
|---|---:|---:|---:|
| 0% NXDOMAIN | 119.8 | 6.6 | 0.2 |
| 25% NXDOMAIN | 157.7 | 7.1 | 0.3 |
| 50% NXDOMAIN | 157.7 | 7.0 | 0.3 |
| 75% NXDOMAIN | 145.4 | 7.4 | 0.3 |
| 100% NXDOMAIN | 149.5 | 7.5 | 0.4 |

The negative path is slower for every target, but the shape differs:

- PowerDNS drops 21.9% from 0% to 100% NXDOMAIN; its latency is already
  saturated at high closed-loop concurrency.
- Handler drops 5.2%; the C++ candidate-index path keeps the gap small.
- Memory drops 21.3% in the single 1M-record zone.

At 0% NXDOMAIN, the handler is 5.3x PowerDNS and memory is 27.6x. At 100%,
those ratios are 6.4x and 27.8x.

### 3.2 Kaminsky-style random subdomains

100% unique NXDOMAIN queries using 8-character random labels at each depth.
Cells are QPS (median p99 latency):

| Condition | PowerDNS | Handler | Memory |
|---|---:|---:|---:|
| Label depth 1 | 17,351 (153.6 ms) | 109,908 (7.1 ms) | 556,883 (0.3 ms) |
| Label depth 4 | 5,714 (380.9 ms) | 83,181 (10.4 ms) | 413,791 (0.5 ms) |
| Label depth 8 | 3,013 (548.9 ms) | 60,768 (11.9 ms) | 278,396 (0.8 ms) |

Deeper random names expose the largest relative separation in this capture:
PowerDNS loses 82.6% of its depth-1 QPS by depth 8, handler loses 44.7%, and
memory loses 50.0%. At depth 8 the handler is 20.2x PowerDNS and memory is
92.4x PowerDNS. This is an emulation of unique random-subdomain NXDOMAIN
queries; it does not spoof transaction IDs or source ports.

### 3.3 REFUSED and mixed RCODE workloads

| Condition | Target | QPS | p99 ms | Observed RCODE ratios |
|---|---|---:|---:|---|
| 100% REFUSED | PowerDNS | 812,246 | 1.55 | REFUSED 100.00% |
| 100% REFUSED | Handler | 185,081 | 2.46 | REFUSED 100.00% |
| 100% REFUSED | Memory | 572,076 | 0.32 | REFUSED 100.00% |
| 50% NXDOMAIN / 50% REFUSED | PowerDNS | 33,380 | 84.99 | NXDOMAIN 50.00%, REFUSED 50.00% |
| 50% NXDOMAIN / 50% REFUSED | Handler | 130,011 | 4.29 | NXDOMAIN 50.00%, REFUSED 50.00% |
| 50% NXDOMAIN / 50% REFUSED | Memory | 587,469 | 0.26 | NXDOMAIN 50.00%, REFUSED 50.00% |
| 25% NOERROR / 25% NXDOMAIN / 50% REFUSED | PowerDNS | 36,838 | 87.04 | NOERROR 25.00%, NXDOMAIN 25.00%, REFUSED 50.00% |
| 25% NOERROR / 25% NXDOMAIN / 50% REFUSED | Handler | 131,660 | 4.16 | NOERROR 25.00%, NXDOMAIN 25.00%, REFUSED 50.00% |
| 25% NOERROR / 25% NXDOMAIN / 50% REFUSED | Memory | 622,194 | 0.25 | NOERROR 25.00%, NXDOMAIN 25.00%, REFUSED 50.00% |

A REFUSED-only stream is the one condition where PowerDNS is fastest: it can
reject an unhosted name without touching the gmysql backend. Handler resolves
the name through its UDS + candidate-zone path without finding a matching
zone; memory still performs zone selection. Mixing in any in-zone NXDOMAIN
forces PowerDNS onto the MySQL path and changes the ranking sharply.

### 3.4 Large TXT responses over TCP

| Payload | Target | QPS | p50 ms | p99 ms | Avg response bytes | Response MiB/s |
|---:|---|---:|---:|---:|---:|---:|
| 256 B | PowerDNS | 1,782 | 247.81 | 892.93 | 317 | 0.5 |
| 256 B | Handler | 82,206 | 1.49 | 2.98 | 346 | 27.1 |
| 256 B | Memory | 574,635 | 0.14 | 0.78 | 346 | 189.6 |
| 1 KiB | PowerDNS | 1,731 | 243.71 | 876.54 | 1,089 | 1.8 |
| 1 KiB | Handler | 74,275 | 1.65 | 3.29 | 1,119 | 79.3 |
| 1 KiB | Memory | 535,915 | 0.15 | 0.84 | 1,119 | 571.9 |
| 4 KiB | PowerDNS | 1,267 | 331.78 | 1,163.26 | 4,173 | 5.0 |
| 4 KiB | Handler | 55,862 | 2.21 | 4.29 | 4,203 | 223.9 |
| 4 KiB | Memory | 481,198 | 0.17 | 0.98 | 4,203 | 1,928.8 |
| 16 KiB | PowerDNS | 578 | 827.39 | 1,687.55 | 16,510 | 9.1 |
| 16 KiB | Handler | 29,185 | 4.29 | 8.57 | 16,541 | 460.4 |
| 16 KiB | Memory | 393,789 | 0.22 | 1.14 | 16,541 | 6,211.9 |

TCP is used so the large RRsets are not UDP-truncated at the 1232-byte policy
limit. All three targets now scale in the expected direction: larger responses
reduce QPS. The memory path is loopback-bandwidth limited at large sizes (the
16 KiB case moves roughly 6,212 MiB/s of response bytes on the measured
5-core server side); do not read that as a WAN or production number.

## 4. Interpretation for the blog

1. **The NXDOMAIN ratio changes the ranking, not just the slope.** PowerDNS
   pays a clear per-negative penalty on gmysql; handler keeps most of its
   positive throughput; memory shows the largest single-zone drop.
2. **Random subdomain depth is expensive for SQL-backed resolution.** At
   depth 8, handler still delivers about 20x PowerDNS and memory about 92x in
   this fixture.
3. **REFUSED is a special fast path for PowerDNS.** REFUSED-only traffic is the
   only case where PowerDNS beats the accelerator targets. As soon as a
   realistic mix includes in-zone NXDOMAIN, the ranking reverses.
4. **Large TXT is a bandwidth/serialization test, not just a lookup test.**
   Handler remains strongly faster than PowerDNS; memory is dramatically faster
   on loopback, with numbers dominated by response copy/bandwidth at 4-16 KiB.
5. **Be explicit about the fixture.** This is one warmed zone, one host, closed
   loop, caches off for PowerDNS, no DNSSEC, and five-server-core pinning.
   The raw per-run dnsperf files and JSON records are retained for re-analysis.

## 5. Raw data and reproduction

The timestamped directory contains:

- `summary.md`, `summary.json`, `summary.csv` — aggregated medians and RCODE
  totals
- `raw.jsonl` — one JSON object per measured run (225 runs)
- `raw/` — full dnsperf output for every run, including latency histograms
- `environment.txt`, `capture-environment.txt`, `images.txt`,
  `mysql-and-pins.txt`, `pdns.conf` — capture metadata
- `dataset-metadata.json` — fixture and query-file manifest

Reproduce with the tuned MySQL 8.4.13 + handler containers and a current
`pdns-accelerator-handler:latest` image:

```sh
python3 tools/gen_blog_dataset.py \
  --output /tmp/opencode/blog-bench/datasets/blog-1m \
  --records 1000000 --query-lines 1000000 \
  --txt-names 1024 --txt-sizes 256,1024,4096,16384

python3 tools/run_blog_bench.py \
  --output /tmp/opencode/blog-bench/results \
  --dataset-root /tmp/opencode/blog-bench/datasets \
  --dataset blog-1m --duration 5 --repetitions 5 \
  --server-cores 5-9 --loader-cores 0-4,10-19
```

## 6. What this does not show

- Production hardware, NICs, multi-host clients, or cold-cache behavior.
- 10M-record serving or long-duration stability.
- PowerDNS packet-cache throughput (caches are disabled to measure the storage
  path).
- PowerDNS call-graph/source-counter cost.
- DNSSEC, UDP truncation behavior for large TXT, ANY minimisation, or CNAME
  chasing.
- A coverage-guided fuzz or 72h soak result.

# Benchmarking and evidence

This page separates three things that are easy to confuse:

| Category | Meaning | Exists here |
|---|---|---|
| Smoke | Local sanity check on a developer/compose machine | Yes |
| Evidence | Reproducible capture with environment metadata and an immutable result directory | 1M-record captures, a quick matrix, DNSSEC conformance, and a one-host storage-backend saturation comparison |
| Production baseline | Fixed target hardware, cold/warm cache, call-graph, sustained load | No |

Nothing in `docs/profiling/results/` is a production baseline, a capacity plan,
or a stability guarantee.

## Harnesses

| Command | What it does | Limits |
|---|---|---|
| `make bench` | DNS load generator against compose endpoints | Smoke only; load-generator limited |
| `make large-zone` | Loads `large.example.com` into both MySQL containers | Fixture setup; 1M records by default |
| `make bench-large` | 100% unique-NXDOMAIN load against the large zone | Smoke only |
| `make bench-matrix` | Label depth, DO=0/1, qname distribution, NXDOMAIN ratio, concurrency, rate | `MATRIX_PROFILE=quick` is the tested profile; the full profile is 1560 runs and has not been run |
| `make profile-pdns` | MySQL statement counters around a PowerDNS-only run | SQL counters, not a call graph |
| `make evidence` | 5-rep large-zone + quick matrix + environment + SQL baseline | Writes a timestamped result directory |
| `tools/gen_bench_dataset.py` | Generates multi-zone zonefiles, gmysql SQL, and NXDOMAIN query files | Fixture setup; not a loader for production data |
| `tools/run_backend_bench.py` | Saturation comparison of PowerDNS, memory, name index, SQL reference, and handler | One host; no fixed-rate latency curve or 10M DNS-serving result |
| `tools/gen_blog_dataset.py` | Generates the 1M-A + large-TXT fixture and query files for NXDOMAIN-ratio, Kaminsky-style, REFUSED/mixed, and TXT workloads | Fixture setup; not a production data loader |
| `tools/run_blog_bench.py` | Runs PowerDNS, handler, and in-memory targets across the blog workload groups and writes raw dnsperf output plus summaries | One host, warm cache, closed-loop saturation measurements |
| `cargo run -p p7-cdc --features sql --example snapshot_bench` | 1M/10M full-snapshot build duration and double-buffer RSS | Control-plane build only; not DNS serving |
| `make soak` / `make soak-1h` | Chunked long-run harness | No soak result has been recorded |
| `make fuzz-check` | Compiles the fuzz crate | Compile-only; needs cargo-fuzz/nightly for execution |
| `make fuzz` / `make fuzz-10m` | Coverage-guided fuzzing | Not run; a 1000-run non-coverage smoke exists |
| `make test-handler` | Live differential and fault suite | Requires Docker; covers correctness, not throughput |

## Evidence rules

- Capture environment metadata with the run (`tools/capture_environment.sh`).
- Keep each result under `docs/profiling/results/<timestamp>/`.
- Do not edit a captured directory after the fact. Copy, annotate separately, or
  archive it.
- Record repetitions, duration, rate, concurrency, zone, query mix, and target
  endpoints with the numbers.
- Report RCODEs, network errors, and SERVFAIL ratio together with latency.
  A latency number without its error profile is not usable.
- Never include QNAME, source IP, RDATA, or key material in metrics or logs.

## What the existing capture shows

`docs/profiling/results/20261205T132658Z/` contains a 5-repetition run over the
1M-record fixture, a quick matrix, and a PowerDNS SQL statement baseline. Its
`summary.json` reports 40 runs / 40,000 completed requests, 0 network errors,
and 0 SERVFAIL. Those are fixture-local smoke results.

`docs/profiling/results/20261206T064540Z/dns-backends/` adds a one-host
saturation comparison at 1-1000 zones, 1k-1M records per zone, and 0-100%
NXDOMAIN. It contains 85 aggregated conditions and 255 runs with 0 lost
queries and 0 SERVFAIL. The server side used five Cortex-X925 cores, PowerDNS
caches were off, and the SQL reference adapter used a benchmark-only
`records(domain_id,type)` index. The headline result is that the memory and
name-index paths reach roughly 28x PowerDNS gmysql at one zone / 1M records,
while the memory path falls to ~6x at 1000 zones because its zone selection is
linear; the name index stays flat. See
`docs/profiling/p6-backend-benchmark.md`.

`docs/profiling/results/20261220T052942Z/blog-benchmark/` adds a three-target
(PowerDNS gmysql, C++ handler, in-memory) capture across an NXDOMAIN-ratio
sweep, Kaminsky-style random-subdomain depths 1/4/8, REFUSED-only and mixed
RCODE streams, and 256 B-16 KiB TXT over TCP. It contains 225 runs with 0
SERVFAIL and 0 validation failures; the raw dnsperf output and aggregate
tables are described in `docs/profiling/blog-workload-benchmark.md`.

The captures do **not** show:

- 10M DNS-serving behavior (the 10M snapshot build measurement exists in
  `docs/profiling/p7-snapshot-rebuild.md`), cold/warm-cache effects, or a full
  matrix;
- fixed-offered-rate latency curves below saturation;
- PowerDNS call-graph/source-counter cost;
- full-mysqld+plugin sanitizer behavior;
- a coverage-guided fuzz campaign;
- 1h or 72h stability;
- behavior on the eventual production hardware.

## Reproduce

Prerequisites: Docker with enough memory for MySQL plus the compose stack, and
a Python 3 interpreter for the load tools.

```sh
make stack-up
make large-zone
make evidence
```

Faster sanity check:

```sh
python3 tools/run_evidence.py --repetitions 1 --duration 0.5 --rate 20 \
  --output-dir /tmp/pdns-evidence-test
```

Saturation comparison (requires the tuned/pinned MySQL containers and the
`pdns-accelerator-handler:latest` auth-server image):

```sh
# Generate the nine datasets described in p6-backend-benchmark.md first.
python3 tools/run_backend_bench.py \
  --output /tmp/pdns-backend-bench \
  --dataset-root /tmp/opencode/bench/datasets \
  --server-cores 5-9 \
  --loader-cores 0-4,10-19
```

The runner creates `pdns_ref`, loads each dataset into the PowerDNS,
reference, and handler MySQL schemas, and writes `summary.json`,
`summary.csv`, `summary.md`, and per-run dnsperf output.

Blog workload comparison (requires the tuned/pinned MySQL and handler
containers and a `pdns-accelerator-handler:latest` image):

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

The runner reloads the fixture into the PowerDNS and handler MySQL schemas,
starts `powerdns`, `handler`, and `memory` targets one at a time with TCP
enabled, verifies positive/NXDOMAIN/REFUSED/TXT samples, and retains raw
dnsperf output and per-run JSON.

Never quote a `make bench` number as a production result. Update
`docs/profiling/p6-hardening.md` and `docs/TODO.md` when a deferred measurement
is actually executed.

## Missing before production claims

- 10M-record 5-repetition run on fixed Linux hardware.
- Cold/warm cache, deep-label, and full-matrix workloads.
- Perf/eBPF or source-instrumented PowerDNS call-graph profile.
- Full-mysqld+plugin ASan/UBSan.
- Coverage-guided fuzz campaign with corpus/crash triage.
- `make soak-1h`, then a 72h soak only after the short run is stable.

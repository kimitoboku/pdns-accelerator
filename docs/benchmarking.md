# Benchmarking and evidence

This page separates three things that are easy to confuse:

| Category | Meaning | Exists here |
|---|---|---|
| Smoke | Local sanity check on a developer/compose machine | Yes |
| Evidence | Reproducible capture with environment metadata and an immutable result directory | One 1M-record capture, one quick matrix |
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

It does **not** show:

- 10M-record behavior, cold/warm-cache effects, or a full matrix;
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

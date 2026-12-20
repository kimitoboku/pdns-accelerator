# Profiling evidence results

This directory holds raw output from `tools/run_evidence.py`. Each run writes a
timestamped subdirectory (`YYYYMMDDTHHMMSSZ`) so evidence stays attributable to a
single capture.

Latest `run_evidence.py` capture: `20261205T132658Z` (5 repetitions, 1M-record
large zone, quick matrix, MySQL baseline). It contains 40 runs / 40,000
completed requests, 0 network errors, and 0 SERVFAIL. Later targeted captures
(DNSSEC conformance and the storage-backend saturation comparison) are listed
below. Treat the contents as immutable; archive or copy a run rather than
editing it in place.

The `20261206T042730Z/gtid-spike/` directory is a separate MySQL 8.4.13
GTID/binlog verification spike, not a performance capture. See
`docs/profiling/p7-mysql-gtid-spike.md`.

The `20261206T045614Z/dnssec-conformance/` directory is an independent-validator
DNSSEC conformance capture over the memory `--zone-file` backend, not a
performance or production-resolver capture. See
`docs/profiling/p5-dnssec-conformance.md`.

`20261206T051021Z/dnssec-conformance/` adds the memory online-signing cases
(`--dnssec-key-bundle`, NSEC denial). See `docs/profiling/p5-online-conformance.md`.

The `20261206T074812Z/p7-cdc/` directory contains the successful
`tools/test-binlog.sh` run: one-shot transport, continuous tail, DDL recovery,
retention-gap resync, and the `auth-server --cdc-url` serving smoke with
fallback. See `docs/p7-cdc.md`.

The `20261206T073316Z/p7-snapshot/` directory contains the 1M/10M full-build
snapshot memory and duration measurement. It is control-plane evidence, not DNS
serving performance; see `docs/profiling/p7-snapshot-rebuild.md`.

The `20261206T064540Z/dns-backends/` directory is a one-host saturation
comparison of PowerDNS 5.0.10 gmysql, the memory backend, the P7 name index,
the SQL reference adapter, and the C++ handler. It covers 1-1000 zones,
1k-1M records per zone, and 0-100% NXDOMAIN with 255 dnsperf runs. It is not a
10M-record or production-capacity result. See
`docs/profiling/p6-backend-benchmark.md`.

The `20261220T052942Z/blog-benchmark/` directory is a three-target
(PowerDNS 5.0.10 gmysql, C++ MySQL handler, and in-memory auth-server)
comparison over one 1M-A-record zone plus large TXT fixtures. It covers the
NXDOMAIN-ratio sweep, Kaminsky-style random-subdomain depths 1/4/8,
REFUSED-only and mixed RCODE workloads, and 256 B-16 KiB TXT responses over
TCP: 225 dnsperf runs with 0 SERVFAIL and 0 validation failures. It is local
closed-loop evidence, not a production capacity result. See
`docs/profiling/blog-workload-benchmark.md`.

## What this is (and is not)

The data is **fixture-local smoke and large-zone evidence** gathered against the
compose stack. It is load-generator-limited and machine-local. It is **not** a
production baseline, **not** a 10M-record result, and **not** a 72h soak. Do not
quote these numbers as production performance or long-duration stability proof.

## Directory layout

A run directory contains:

- `environment.txt` — UTC time, host/toolchain versions, compose images,
  running stack, MySQL versions, and the redacted compose config.
- `large-zone.jsonl` — one JSON object per repeated large-zone run. Each record
  has `target`, `repetition_index`, a UTC `timestamp`, and the `dns_bench`
  payload (latency percentiles, QPS, RCODE counts, errors). This suite uses
  100% unique-NXDOMAIN queries under `large.example.com.`.
- `matrix-quick.jsonl` — per-run and summary JSON from
  `tools/bench_matrix.py --profile quick` (also `matrix-quick.log` for stdout and
  stderr).
- `mysql-baseline-before.txt` / `mysql-baseline-after.txt` — MySQL global status
  and `performance_schema` snapshots around the PowerDNS-only run.
- `mysql-baseline-report.txt` — top statement digests and counters after the
  PowerDNS-only run.
- `mysql-baseline-reset.txt` — result of the `performance_schema` digest reset.
  If truncation lacked privilege, the runner records it and continues; the
  before/after counters are then cumulative since the last successful reset.
- `mysql-baseline-powerdns.json` — raw JSON for the PowerDNS-only run used for
  the baseline.
- `summary.json` — run counts, network errors, SERVFAIL counts/ratios, output
  paths, per-section skip flags, and the overall pass/fail verdict.

The runner exits non-zero on a hard failure, on any network error, or when the
overall SERVFAIL ratio exceeds `0.001`.

## Reproduce

From the repository root with the stack up and `large.example.com` loaded into
both MySQL containers (`make stack-up` / `make handler-up`, then
`make large-zone`):

```sh
python3 tools/run_evidence.py
```

Defaults are 5 repetitions, 5s per run, 200 QPS, concurrency 8, zone
`large.example.com.`, and targets `powerdns,sql-reference,handler`. The output
directory defaults to `docs/profiling/results/<UTC timestamp>`.

Faster local check:

```sh
python3 tools/run_evidence.py --repetitions 1 --duration 0.5 --rate 20 \
  --output-dir /tmp/pdns-evidence-test
```

Skip sections that are not relevant to a given capture with `--skip-large`,
`--skip-matrix`, or `--skip-baseline`.

Only capture environment metadata:

```sh
bash tools/capture_environment.sh docs/profiling/results/<timestamp>/environment.txt
```

## Archive raw data

Keep the whole run directory together, for example:

```sh
tar -czf "pdns-evidence-$(basename docs/profiling/results/<timestamp>).tar.gz" \
  -C docs/profiling/results <timestamp>
```

Do not commit large raw archives unless a profiling record explicitly calls for
it. If a result is cited in a profile document, keep the timestamped directory
and reference it by name.

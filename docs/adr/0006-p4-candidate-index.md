# ADR 0006: P4 candidate-name index seeks and metrics

Status: Accepted (P4 candidate-index path implemented on MySQL 8.4.13; ADR 0007 adds the reverse-name suffix index)

## Context

P3 proved correctness and fault behavior with a full-zone scan through
`records.domain_id`. That path reads every record in the selected zone for every
query and does not use the existing `domains.name` or `records(name,type)`
indexes. P4 needs bounded fact discovery for the query name, measurable
RPC/index-seek counts, and a local comparison harness before claiming any
performance result.

## Decision

- Discover zones only through suffix candidates of the query name and the
  existing unique `domains.name_index` (C++) or a bounded `name IN (...)` query
  (SQL reference). The same query still uses one
  `REPEATABLE READ WITH CONSISTENT SNAPSHOT` read view for `domains` and
  `records`.
- Fetch records for the bounded candidate set built from the query name:
  the name itself, its in-zone ancestors, and the wildcard owner for each
  candidate. Exact name rows are read through `records.nametype_index` with
  `key_copy`, `ha_index_read_map`, and `ha_index_next_same`.
- Fetch in-bailiwick glue targets named by candidate delegation NS records in a
  second bounded candidate pass. Do not materialize unrelated zone records.
- Preserve the no-false-negative rule: if the nearest absent ancestor has no
  explicit `type = NULL` ENT row, use the ADR 0007 reverse-name suffix index
  when present, otherwise perform a bounded descendant check through the
  `domain_id` index before returning NXDOMAIN. The `domain_id` path is a
  correctness fallback for schemas without the migration, not a suffix-index
  assumption.
- Add aggregate adapter metrics selected by
  `PDNS_HANDLER_STATS_INTERVAL` (0 disables): requests, zone index seeks,
  record index seeks, rows scanned, descendant checks, suffix-index seeks, and
  fallback scans. Metrics never include QNAME, source address, keys, or RDATA.
- Keep the handler protocol unchanged. Add `tools/dns_bench.py` and
  `make bench` for local mixed positive/NXDOMAIN smoke measurements. A smoke
  run is not a PowerDNS baseline or a production benchmark.
- Keep the existing conservative DNSSEC gate. Candidate fetches include the
  apex, so a valid signed zone's apex RRSIG is still detected; full proof
  selection remains P5.

## Consequences

- Positive and wildcard paths no longer scan the whole zone. The fixture
  metrics are roughly four zone index seeks and four record index seeks per
  query.
- Unique NXDOMAIN under an unrectified zone uses the ADR 0007 reverse-name
  suffix index when that migration is installed. Without it, the safe
  `records.domain_id` descendant scan remains. The measured NXDOMAIN CPU/QPS
  gate still requires 10M-record and PowerDNS call-graph baseline work.
- The adapter still opens `domains` and `records` in one consistent snapshot.
  No protocol or schema change is required for the candidate path.
- Local benchmark output is load-generator-limited; PowerDNS call-graph
  profiling, 10M-record measurements, and the 72h soak remain open.

## Tests

- C++ golden tests for the candidate-name planner, including outside-zone and
  apex cases.
- Live `handler-client` differential against the memory adapter for exact,
  ENT, NXDOMAIN, wildcard, delegation/glue, DS-at-cut, DNAME, SOA, and ANY.
- `make test-handler` fault suite plus checks that the P4 aggregate metrics are
  emitted, contain non-zero index seeks, use suffix-index seeks, and report
  zero descendant fallback scans with the ADR 0007 migration.
- `make bench` smoke run with `tools/dns_bench.py`.

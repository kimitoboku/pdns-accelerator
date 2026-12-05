# ADR 0007: P4 reverse-name suffix index for descendant checks

Status: Accepted (optional P4 migration; fallback preserved)

## Context

ADR 0006 removed the full-zone scan from positive lookups but kept a safe
`records.domain_id` descendant scan when the nearest absent ancestor has no
explicit `type = NULL` ENT row. That scan is required to avoid a false NXDOMAIN
on unrectified zones, and it leaves unique NXDOMAIN dependent on zone size.

The existing `records(name,type)` index cannot answer suffix/descendant
queries. A reverse-name index can: a strict descendant of `name` has a reversed
owner beginning with `REVERSE(name) + "."`. MySQL 8.4 supports stored generated
columns and composite indexes, so the index can be added without changing the
PowerDNS SQL statements.

## Decision

- Add an optional migration, `deploy/mysql/init/03-p4-name-reversed.sql`, with:
  - `records.name_reversed VARCHAR(255) GENERATED ALWAYS AS (REVERSE(name)) STORED`
  - `INDEX domain_id_name_reversed (domain_id, name_reversed)`
- Keep the official PowerDNS gmysql tables and columns intact. The generated
  column is maintained by MySQL and is omitted by PowerDNS/Poweradmin writes.
- In the C++ adapter, use `domain_id_name_reversed` for descendant/ENT checks
  when the column and index are present. Seek to the first reversed key greater
  than or equal to the prefix, then scan only keys with that prefix. Do not scan
  `domain_id` on this path.
- Preserve the old `records.domain_id` scan as a compatibility fallback when the
  migration has not been applied. The fallback remains correct but is not the
  P4 optimized path.
- In the SQL reference adapter, use
  `FORCE INDEX (domain_id_name_reversed)` with
  `name_reversed LIKE 'prefix%'` and fall back to the legacy
  `name LIKE '%.name'` query only if MySQL reports an unknown column/index
  (`1054`/`1176`).
- Add aggregate counters for suffix-index seeks and descendant fallback scans.
  Metrics remain aggregate-only; no QNAME, source, keys, or RDATA.
- Existing deployments must apply the migration once. New compose volumes run
  the file automatically through `/docker-entrypoint-initdb.d`.

## Consequences

- Unique NXDOMAIN and ENT checks no longer scan a zone when the migration is
  installed. The C++ handler and SQL reference use the same prefix rule.
- The index costs one generated string per record and one composite index. This
  is a storage/write-amplification tradeoff, not a protocol change.
- The migration is compatible with the PowerDNS 5.0 gmysql schema used by this
  repository; it is not part of the upstream schema and must be deployed
  explicitly.
- If the index is absent, behavior remains safe but the P4 NXDOMAIN improvement
  is not available.
- PowerDNS call-graph profiling, 10M-record measurements, and the 72h soak
  are separate P6 evidence items.

## Tests

- C++ golden test for reversed text.
- Live handler differential for exact, ENT, unique NXDOMAIN, wildcard,
  delegation/glue, DS-at-cut, DNAME, SOA, and ANY.
- Handler fault suite verifies `suffix_index_seeks > 0` and
  `descendant_fallback_scans=0` for an unrectified unique-NXDOMAIN query.
- SQL differential runs against a test schema with the generated column and
  index.

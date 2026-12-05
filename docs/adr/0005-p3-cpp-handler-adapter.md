# ADR 0005: P3 C++ MySQL handler adapter

Status: Accepted (P3 complete on MySQL 8.4.13; P4 read-path changes in ADR 0006)

## Context

P0 proved that a dynamic MySQL DAEMON plugin built from the pinned 8.4.13
source loads into the official `mysql:8.4.13` image and can resolve the
THD/MDL/index/snapshot symbols. P3 needed to turn that boundary into a working
adapter behind `handler-protocol` without exposing MySQL C++ ABI to Rust.

## Decision

- Build `mysql-plugin/adapter` as the dynamic DAEMON plugin `pdns_handler`.
  It owns a persistent UDS (default `/run/pdns/handler.sock`).
- Use a bounded connection pool plus a bounded resolve-worker queue. Protocol
  faults (bad magic/version/opcode, partial frame, oversized frame) discard the
  connection. Queue saturation returns `OVERLOADED`.
- One persistent worker-owned `THD` per resolve worker. A query uses one
  `REPEATABLE READ` transaction started with
  `WITH CONSISTENT SNAPSHOT`, opens `domains` and `records`, materializes a
  bounded `ResolutionContext`, commits, closes tables, and releases
  transactional MDL before writing the response.
- Set `THD::lex->sql_command = SQLCOM_SELECT` before opening tables. Without
  this, InnoDB's `store_lock` can choose a locking read and the consistent
  snapshot is not the snapshot used by the cursor.
- P3 read `domains` with a table scan and `records` through the `domain_id`
  index with `key_copy`, `ha_index_read_map`, and `ha_index_next_same`. P4
  supersedes this with suffix-candidate zone discovery and
  `records.nametype_index` seeks; see ADR 0006. Disabled records are skipped;
  `type = NULL` is an ENT; empty type strings are invalid.
- Port the same logical search as `compute_name_facts`: zone selection, cuts,
  DNAME, exact/ENT, closest-encloser wildcard, SOA, delegation NS, and glue.
  RDATA is parsed into canonical uncompressed wire form inside C++.
- Bound response materialization before socket writes. Storage/schema failure
  maps to `SERVFAIL`, never `NXDOMAIN`.
- If a zone contains RRSIG/NSEC/NSEC3/DNSKEY records, mark it `PreSigned` so the
  engine refuses it with `SERVFAIL` instead of silently serving a signed zone as
  unsigned. Full presigned proof selection remains P5.
- Keep ASan/UBSan on the C++ core/golden test. The full mysqld+plugin sanitizer
  build remains future hardening.

## Tests

- C++ golden vectors for HELLO/PING and `RESOLVE_CONTEXT`, plus frame/error
  vectors, resolver paths, and RDATA encoders. Built and run under ASan/UBSan
  in the adapter image build.
- Live `handler-client` differential against the memory adapter for positive,
  NODATA, NXDOMAIN, implicit ENT, wildcard, referral, DS-at-cut, DNAME, CNAME,
  SOA, and ANY.
- `make test-handler` fault suite: HELLO/PING, partial frame, bad magic,
  disconnect, deadline, queue saturation, concurrent-update snapshot,
  concurrent DDL, and MySQL restart.
- End-to-end `auth-server --handler-socket` responses compared with the SQL
  reference backend for the compose fixture; 99 query/type combinations matched.

## Consequences

- P3 is complete; the Rust side can run against memory, SQL reference, or the
  real MySQL handler adapter.
- P4 adds candidate-name index seeks, bounded glue fetching, the optional
  ADR 0007 reverse-name suffix index, and aggregate metrics. Without the
  migration, a safe descendant scan remains for unrectified zones; see ADR 0006
  and ADR 0007.
- The adapter supports the unsigned fixture types plus common unsigned RR
  types. DNSSEC records trigger the conservative `PreSigned` gate; actual proof
  selection and full signed-zone parsing remain P5.
- The `auth` column is preserved but not yet used to suppress non-authoritative
  records; delegation handling relies on the zone-cut path and matches the
  SQL/memory differential fixture.
- Full-mysqld ASan/UBSan, fuzzing, PowerDNS baseline profiling, and soak
  testing remain open.

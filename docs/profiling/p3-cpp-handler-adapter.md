# P3 C++ MySQL handler adapter

Status: implemented and tested on MySQL 8.4.13. This record covers P3
correctness and fault behavior. The P3 full-zone read path is superseded by the
P4 candidate-index path in `docs/profiling/p4-candidate-index.md`; this record
is retained as the P3 correctness/fault evidence.

## Environment

- MySQL server: `8.4.13` (official `mysql:8.4.13` image)
- Source: pinned tarball and SHA-256 in `versions.lock`
- Builder: Oracle Linux 9 `aarch64`, GCC 11.5.0, CMake 3.31.8
- Host: macOS arm64, Docker 28.5.1
- Adapter image: `pdns-mysql-handler:8.4.13`
- UDS volume: `pdns-handler-socket` mounted at `/run/pdns`
- Handler-backed data plane: `pdns-accelerator-handler` on host port 5356

## Build and run

```sh
make handler-up
make test-handler
```

`make test-handler` resets the dedicated handler MySQL volume unless
`P3_KEEP_HANDLER_DATA=1`. It builds the plugin from the pinned source, runs the
C++ golden/ASan tests during the image build, starts MySQL plus the Rust
handler-backed server, and runs the live differential and fault suite.

Direct image build:

```sh
docker build -f mysql-plugin/adapter/Dockerfile -t pdns-mysql-handler:8.4.13 .
```

## Implementation evidence

- Plugin: `pdns_handler` loads as `ACTIVE` / `DAEMON` from
  `/usr/lib64/mysql/plugin/pdns_handler.so`.
- Worker model: 8 persistent resolve workers (configurable), 32 connection
  workers, bounded resolve queue (256), bounded accepted-connection queue.
- Read path: one `REPEATABLE READ WITH CONSISTENT SNAPSHOT` transaction per
  query; `domains` scan; `records` scan through the `domain_id` index using
  `key_copy`, `ha_index_read_map`, and `ha_index_next_same`.
- `THD::lex->sql_command = SQLCOM_SELECT` forces InnoDB non-locking reads.
- The query commits, closes tables, and calls
  `mdl_context.release_transactional_locks()` before writing the response.
- The resolver mirrors `compute_name_facts`: zone selection, delegation,
  DNAME, exact/ENT, wildcard, SOA, glue, and negative facts.
- Tests use the test-only `PDNS_HANDLER_TEST_DELAY_AFTER_DOMAINS_MS` environment
  variable to widen the window between reading `domains` and `records`. The
  default is 0; it is not a production behavior.
- RDATA is encoded as canonical uncompressed wire data for A, AAAA, NS, CNAME,
  SOA, PTR, MX, TXT/SPF, SRV, DNAME, DS, DNSKEY, SSHFP, TLSA, CAA, NAPTR,
  HINFO, RP, AFSDB, RRSIG, NSEC, and RFC 3597 unknown types. Unsupported input
  is an explicit schema error, not a silent drop.
- Zones containing RRSIG/NSEC/NSEC3/DNSKEY records are marked `PreSigned`, so
  the engine returns `SERVFAIL` until P5 proof selection exists.

## Test evidence

`make test-handler` completed with:

- C++ golden tests: pass, including ASan/UBSan in the image build.
- Live handler/memory differential: pass for 12 fixture cases.
- HELLO/PING: pass.
- Partial frame, bad magic, disconnect: adapter recovers; pass.
- Deadline probe: `DEADLINE` status.
- Concurrent-update snapshot: query returned the old `192.0.2.10` while a
  concurrent commit changed the row to `192.0.2.11`.
- Concurrent DDL: `ALTER TABLE records ADD INDEX` waited for the active read
  transaction, then completed; the query returned the snapshot answer.
- Queue saturation: with one worker and queue size one, 6 of 8 concurrent
  requests returned `OVERLOADED`; the others completed.
- MySQL restart: plugin and UDS recovered; HELLO and resolve passed.
- End-to-end handler vs SQL reference: 99 query/type combinations matched on the
  compose fixture.

## Residual risks

- P3 used a correctness-first zone scan via `records.domain_id`. P4 replaced the
  positive path with candidate-name index seeks and added aggregate metrics;
  ADR 0007 adds the reverse-name suffix index for descendant/ENT checks. The
  safe `domain_id` fallback remains for schemas without that migration.
- ASan/UBSan covers the C++ core/golden tests. It does not cover the full mysqld
  process with the loaded plugin.
- The `auth` column is preserved but not yet used to filter non-authoritative
  records; DNSSEC, NSEC/NSEC3, and signed-zone proofs are P5.
- No PowerDNS 5.0.10 call-graph baseline, 10M-record measurement, 72h soak,
  or coverage-guided fuzz campaign exists yet. A 1M-record smoke, quick matrix,
  fuzz seeds/harness, and CI workflow exist; the P4 smoke load generator is not
  a baseline.
- The adapter is pinned to the MySQL 8.4.13 source/image pair. Any pin change
  requires ADR 0001 and `versions.lock` updates.

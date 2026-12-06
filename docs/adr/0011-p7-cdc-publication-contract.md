# ADR 0011: P7 snapshot, CDC, and publication contract

Status: Accepted; continuous CDC tail and serving publication are implemented
(2026-12-06). The P7 fast path remains opt-in and falls back to the authoritative
backend. Cooperative external barriers, persisted snapshots, signed proof
indexes, and handler 0-RPC remain open; 0-RPC is explicitly deferred below.

## Context

ADR 0009 implemented an immutable name index and explicit generation
publication, but left the MySQL source, CDC/GTID handoff, publication barrier,
external-writer detection, signed proof index, and handler 0-RPC open.

The deployment model must be assumed:

- MySQL is the source of truth and PowerDNS/Poweradmin are **uncooperative
  external writers**. They will not update an accelerator-specific table or
  call a publication hook.
- The C++ handler is the authoritative MySQL read path for ordinary queries.
- The handler protocol is optimized for bounded per-query facts, not bulk zone
  export.
- A 0-RPC index cannot provide per-query freshness when writers can commit at
  any time.

## Decision

### 1. Component roles

- Snapshot building and CDC are **control-plane** work. They must not turn the
  SQL adapter into a production query fallback.
- A full build uses a dedicated read-only MySQL connection with a consistent
  snapshot. It does not use the per-query handler RPC for bulk export.
- The CDC reader is a separate control-plane component from the serving path.
  It may initially run in the `auth-server` process behind an explicit feature,
  but it owns its own MySQL connection and never serves a query.
- The binlog transport is implemented in `p7-cdc` (`binlog` feature): it
  invokes external `mysqlbinlog --read-from-remote-server --raw` and parses the
  raw files with `mysql_common::binlog::EventStreamReader`. The continuous
  tail re-opens from the last applied GTID on each poll; `auth-server --cdc-url`
  wires publication into `CdcIndex`. Byte-position resume and a cooperative
  external barrier remain open.
- No PowerDNS table or schema is extended or modified. Publication metadata is
  kept with the in-memory generation, not in a new SQL table.

### 2. MySQL prerequisites and verification gate

Required server configuration:

- `log_bin = ON`
- `binlog_format = ROW`
- `binlog_row_image = FULL`
- `binlog_row_metadata = MINIMAL` (the 8.4.13 default); column names and
  generated-column status come from the schema fingerprint, not event metadata
- `gtid_mode = ON`
- `enforce_gtid_consistency = ON`
- `binlog_checksum = CRC32`
- binlog retention longer than the maximum rebuild + catch-up window

A configuration mismatch disables CDC and the authoritative fast path. It must
not silently degrade.

The MySQL 8.4.13 API/privilege/event-shape part of this contract was verified by
`docs/profiling/p7-mysql-gtid-spike.md`. The implementation uses those observed
facts rather than assumptions:

- `SELECT @@GLOBAL.gtid_executed` works without a special privilege.
- `SHOW BINARY LOG STATUS`, `SHOW BINARY LOGS`, `SHOW REPLICA STATUS`,
  `CHANGE REPLICATION SOURCE TO`, and `START REPLICA` are the current names.
- `SHOW MASTER STATUS`, `SHOW MASTER LOGS`, `SHOW SLAVE STATUS`,
  `CHANGE MASTER TO`, and `START SLAVE` are **removed** in 8.4.13
  (`ERROR 1064`), not legacy aliases.
- The grant names remain `REPLICATION SLAVE` (binlog dump) and
  `REPLICATION CLIENT` (log status); `REPLICATION REPLICA` is invalid syntax.
- A row transaction is `Gtid` + `BEGIN` + `Table_map`/row events + `Xid`. DDL is
  a `Query` event with `rbr_only=no` and its own GTID, without a separate `Xid`.
- Retention loss surfaces as `ERROR 1220` (`SHOW BINLOG EVENTS`), a
  `mysqlbinlog` "Could not find first log file name" error, or
  `Last_IO_Errno: 13114` / fatal `1236` for GTID auto-position. The response is
  rebuild, not resume.

Anything not established by the spike remains unverified; do not implement it
from guesses.

### 3. Snapshot anchoring

1. Capture `P0 = @@GLOBAL.gtid_executed` on the dedicated connection.
2. Open `REPEATABLE READ` with `CONSISTENT SNAPSHOT`.
3. Build the snapshot from `domains` and `records` and record `P0`, build
   start/end time, and a schema fingerprint.
4. Start CDC from `P0`.

`P0` may precede the snapshot read view, so some transactions can appear both in
the snapshot and in the replay. This is acceptable only because replay is
**ordered and idempotent**:

- `binlog_format=ROW` with `binlog_row_image=FULL`;
- events are applied by primary key as upsert/delete of the full row image;
- no delta arithmetic, counters, or "apply once" assumptions;
- transactions are applied atomically in commit order.

If idempotent replay cannot be established for an event type, the generation is
marked invalid and serving falls back.

### 4. CDC rules

- Apply only `domains` and `records` row changes, plus schema/config events used
  for invalidation.
- Group events by transaction; never publish between statements of one
  transaction.
- Track `applied_gtid`. A gap, unknown event, missing/expired binlog file,
  checksum failure, parse failure, or reconnect beyond retention invalidates the
  generation. Observed retention failures (`ERROR 1220`, `mysqlbinlog` missing
  file, `Last_IO_Errno: 13114` / `1236`) require a rebuild, never a gap skip.
- Any DDL affecting `domains`/`records`, or a schema-fingerprint mismatch,
  invalidates the generation. DDL is a `Query` event with `rbr_only=no` and its
  own GTID; do not wait for a row-transaction `Xid`. There is no online schema
  migration.
- Generated columns are present in row images. `records.name_reversed` appears
  as an ordinary column in `INSERT`, `UPDATE` before/after, and `DELETE`
  images. The consumer must derive the column list and generated status from the
  schema fingerprint (`information_schema.columns`) and ignore or recompute
  such columns; `binlog_row_metadata=FULL` names the column but does not mark it
  generated.
- Unsupported row shapes (unexpected columns, generated-column handling,
  non-InnoDB storage, `sql_log_bin=0` writes) fail closed. Writes that bypass
  the binlog are unsupported; configuration checks reduce the risk but are not a
  complete detector.
- External writers are allowed and captured through the binlog. They do not
  participate in a barrier, which is why the freshness contract below is
  limited.

### 5. Publication

- `Generation(u64)` stays a monotonic serving identifier. It is process-local
  in v1; restart discards the snapshot and rebuilds.
- Each published generation carries metadata: `generation`, `p0_gtid`,
  `target_gtid`, `built_at`, and `schema_fingerprint`.
- `target_gtid` is the current `@@GLOBAL.gtid_executed` captured when the
  completed snapshot is offered for publication. Publication waits until CDC
  covers it.
- Publish only when:
  - `applied_gtid` covers `target_gtid`;
  - the schema fingerprint still matches;
  - the generation is strictly newer than the current one;
  - the snapshot build and CDC apply refer to the same zone schema.
- The swap is atomic (`PublishedNameIndex::publish`). Readers see one
  generation and must never combine facts from two generations.
- On restart, resync by rebuilding. Do not reuse an in-memory or on-disk
  snapshot without validating metadata and fingerprint.
- A persisted snapshot, if added later, must reject stale, corrupt, or
  fingerprint-mismatched generations.

### 6. Freshness contract

- A 0-RPC index cannot guarantee per-query freshness with uncooperative
  external writers. This ADR does not claim it.
- The fast path is **opt-in**. Operators must accept a documented staleness
  window or control all writers.
- A control-plane monitor compares current `gtid_executed` with `applied_gtid`
  and reports lag in transactions and time. If lag exceeds the configured
  threshold, CDC errors, or the monitor cannot read the position, the fast path
  is disabled and queries go to the handler. A retention gap requires rebuilding
  the snapshot; it is never resumed from a partial GTID set.
- `IndexPolicy::Authoritative` is allowed only when one of these is true:
  - all writers are quiesced/controlled; or
  - an external barrier proves no writes beyond `target_gtid` for the lifetime
    of the generation.
- Otherwise the index may be used only in a mode that explicitly tolerates
  stale hits; it must not be described as strongly consistent.
- Readiness reports at least: `snapshot_generation`, `applied_gtid`, `lag`,
  `index_policy`, `cdc_state`, and `schema_fingerprint`. A report must not
  contain QNAME, RDATA, or credentials.

### 7. Signed zones

- A signed zone remains `IndexLookup::Unavailable` and falls back until a signed
  proof index exists.
- ADR 0010's `SigningContext` may later supply a signed generation, but no
  signed fast path is accepted by this ADR.
- Do not serve an unsigned or partially signed answer from the index.

### 8. Handler 0-RPC

- Handler 0-RPC is **explicitly not implemented**.
- Reasons: no per-query freshness with external writers, no signed proof index,
  no measured benefit, and no status/health contract for a serving generation.
- The handler remains the authoritative MySQL read path. The index is an
  optional accelerator with fallback.
- Revisit only with a new ADR after CDC, a signed proof index, and benchmark
  evidence exist. Do not describe the current P7 path as a 0-RPC production
  path.

### 9. Metrics and security

- Counters: builds, successful/failed publications, CDC events, apply lag,
  gaps, schema mismatches, fallback reason, memory, and generation age.
- No QNAME, owner name, RDATA, key material, or SQL credentials in metrics or
  logs.
- Replication credentials are scoped to `REPLICATION SLAVE` (binlog dump),
  `REPLICATION CLIENT` (`SHOW BINARY LOG STATUS`/`SHOW BINARY LOGS`), and read
  access to the PowerDNS schema; they are not superuser credentials. If
  `performance_schema.binary_log_status` is used, it needs `SELECT` on that
  table. `SELECT @@GLOBAL.gtid_executed` needs no special privilege.
- Production replication auth (TLS or a documented public-key path) is still an
  open decision; the spike used a disposable, no-TLS setup.
- Snapshot and CDC failures become fallback, not stale authoritative answers.

## Verification plan

- Unit/model tests for ordered idempotent row application and generation
  metadata.
- MySQL 8.4.13 integration: snapshot under concurrent writes, CDC catch-up,
  no mixed-generation answer, gap/lag fallback, DDL invalidation, retention
  loss, DB restart, and publisher restart/rebuild.
- Differential: indexed answers versus the handler for positive, NODATA,
  NXDOMAIN, ENT, wildcard, delegation, DS, DNAME, and signed-zone fallback;
  normalize ordering only, not RCODE/AA/TC/negative TTL.
- Freshness: lag threshold, monitor failure, and authoritative-policy gate.
- Failure injection: CDC disconnect, malformed event, schema change, stale
  generation publication, and memory/backpressure limits.

API/privilege/event-shape facts are already covered by
`docs/profiling/p7-mysql-gtid-spike.md`; the one-shot transport is covered by
`crates/p7-cdc/tests/binlog_mysql.rs`. `crates/p7-cdc/tests/cdc_pipeline_mysql.rs`
and `tools/test-binlog.sh` cover continuous tailing, bootstrap/publication,
quiet ticks, DDL invalidation/rebuild, retention-gap resync, and an
`auth-server --cdc-url` serving smoke with fallback. Concurrent publication
boundaries are covered by
`publish::tests::concurrent_readers_never_mix_generations`. A cooperative
external barrier and production freshness proof remain open.

## Consequences

- P7 remains an opt-in accelerator. No production freshness or 0-RPC claim is
  made.
- CDC requires operating ROW/FULL/GTID binlogs and an external `mysqlbinlog`;
  the MySQL 8.4.13 behavior is verified by the spike.
- The PowerDNS schema stays compatible; publication metadata is not persisted in
  a new table.
- A strict-consistency deployment requires writer cooperation or quiescence,
  which PowerDNS/Poweradmin do not provide by default.
- Rejected alternatives: a new PowerDNS publication/barrier table (schema
  divergence), per-query GTID checks (defeats the fast path), assuming external
  writers will call a hook, bulk zone export over the per-query handler
  protocol, and persisting snapshots without fingerprint validation.

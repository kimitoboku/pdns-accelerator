# P7 CDC serving guide

Status: experimental. The P7 name index is an optional accelerator. The
handler/authoritative DB path remains the source of truth. Signed zones remain
unavailable to the index, and handler 0-RPC is explicitly deferred by ADR 0011.

## 1. What runs

`auth-server --cdc-url <mysql-url>` (feature `cdc`) starts two things:

1. the UDP/TCP authoritative server, with a `CdcIndex` facade;
2. a blocking control-plane runtime (`p7-cdc::CdcRuntime`) that builds a full
   snapshot, tails the MySQL binlog, and publishes generations.

The server answers from the index only while the health record is `active`.
While the snapshot is building, catching up, lagging, invalidated, rebuilding,
or failed, queries go to the authoritative fallback:

- `--handler-socket` is set: the C++ handler over UDS;
- otherwise: the SQL reference adapter against `--cdc-url`.

The fallback is intentionally allowed to be slower; it is the safety path.

## 2. Gap-free handoff

The runtime implements the ADR 0011 contract:

1. capture `P0 = @@GLOBAL.gtid_executed`;
2. build a consistent snapshot under a read-only
   `REPEATABLE READ WITH CONSISTENT SNAPSHOT` transaction;
3. seed `CdcState` from the snapshot rows at `P0`;
4. tail the binlog from `P0`;
5. apply transactions in commit order, skipping GTIDs already covered
   (idempotent replay);
6. capture a `target_gtid` and publish only when `applied_gtid` covers it,
   the schema fingerprint and source match, and the generation is strictly
   newer;
7. swap the index atomically through `PublishedNameIndex`.

The tail is re-opened from the last successfully applied GTID on every poll.
That makes the resume rule small and auditable. The transport still fetches
whole files through `mysqlbinlog --raw`; byte-position resume is a future
optimization, not a correctness requirement.

A transaction that is not committed at the end of the active file is dropped by
the source and picked up on the next poll. A DDL, unknown event, schema
mismatch, or retention gap invalidates the generation; it is never skipped.

## 3. Configuration

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--cdc-url` | `AUTH_CDC_URL` | unset | MySQL control-plane URL; selects CDC mode |
| `--cdc-binlog-dir` | `AUTH_CDC_BINLOG_DIR` | temp `/pdns-cdc-binlog` | temporary raw binlog directory |
| `--cdc-mysqlbinlog` | `AUTH_CDC_MYSQLBINLOG` | `mysqlbinlog` | matching mysqlbinlog binary or wrapper |
| `--cdc-poll-ms` | `AUTH_CDC_POLL_MS` | `1000` | tail/control loop interval |
| `--cdc-publish-ms` | `AUTH_CDC_PUBLISH_MS` | `5000` | minimum generation publication interval |
| `--cdc-retry-ms` | `AUTH_CDC_RETRY_MS` | `5000` | retry after build failure/invalidation |
| `--cdc-max-lag` | `AUTH_CDC_MAX_LAG` | `1000` | maximum transaction lag while active |
| `--cdc-require-quiescence` | `AUTH_CDC_REQUIRE_QUIESCENCE` | false | require a quiet GTID window before publish |
| `--cdc-quiescence-ms` | `AUTH_CDC_QUIESCENCE_MS` | `100` | quiescence observation window |
| `--cdc-status-file` | `AUTH_CDC_STATUS_FILE` | unset | atomic readiness/status record |
| `--cdc-keep-binlogs` | `AUTH_CDC_KEEP_BINLOGS` | false | keep fetched raw files for debugging |

`--cdc-url` cannot be combined with `--zone-file`, `--zone-dir`,
`--mysql-url`, `--name-index`, or `--dnssec-key-bundle`. `--handler-socket` is
allowed and selects the handler fallback.

The MySQL URL needs read access to `domains`/`records`/`information_schema`,
`SELECT @@GLOBAL.gtid_executed`, and the binlog privileges used by the
transport (`REPLICATION SLAVE`/`REPLICATION CLIENT` or the equivalent). The
source must have `log_bin=ON`, `binlog_format=ROW`,
`binlog_row_image=FULL`, `gtid_mode=ON`, `enforce_gtid_consistency=ON`, and
`binlog_checksum=CRC32`.

The server image does not ship `mysqlbinlog`. Provide a matching client via
`--cdc-mysqlbinlog` (for example, a wrapper that runs the 8.4.13 client in a
sidecar). `tools/test-binlog.sh` shows the disposable test wiring.

## 4. Freshness and policy

- The index is opt-in. `IndexPolicy::FallbackOnMiss` is the default: unknown
  zones and signed zones go to the authoritative fallback.
- `--cdc-max-lag` bounds the observed transaction lag. Above the bound, the
  health state becomes `lagging`, the fast path is disabled, and the fallback
  serves until the tail catches up.
- `--cdc-require-quiescence` reads `gtid_executed` before and after the
  configured window. If it moved, or `applied_gtid` does not cover it, the
  generation is not published and the fast path stays on fallback. This is a
  practical quiescence check, not an external transaction barrier.
- `Authoritative` policy is only safe when writers are quiesced/controlled or
  an external barrier proves no writes beyond `target_gtid`. The server's CDC
  mode intentionally uses `FallbackOnMiss`; do not change it without a
  reviewed barrier.
- Signed zones are `IndexLookup::Unavailable` and always fall back. There is no
  signed-proof index in this version.

## 5. Readiness and metrics

`--cdc-status-file` is written atomically on every control-loop tick. It
contains aggregate-only fields:

```text
state=active
generation=4
applied_gtid=...
target_gtid=...
lag_transactions=0
schema_fingerprint=...
index_policy=fallback_on_miss
fast_path_enabled=true
snapshot_build_ms=...
publications=3
rebuilds=1
events_applied=...
last_update_ms=...
last_error=-
```

States: `starting`, `building`, `catching_up`, `active`, `lagging`,
`invalidated`, `rebuilding`, `failed`. It never contains QNAME, RDATA, source
addresses, SQL text, or credentials.

The control plane also logs state/generation/lag changes. It does not expose an
HTTP endpoint; use the status file or the process log in this experimental
version.

## 6. Runbook

### Start

```sh
auth-server \
  --listen 127.0.0.1:5353 \
  --cdc-url 'mysql://user:pass@db/pdns' \
  --cdc-mysqlbinlog /usr/local/bin/mysqlbinlog-8.4.13 \
  --cdc-binlog-dir /var/tmp/pdns-cdc \
  --cdc-status-file /run/pdns/cdc-status \
  --cdc-poll-ms 1000 \
  --cdc-publish-ms 5000 \
  --cdc-max-lag 1000
```

`dig` queries are answered by the fallback until the status becomes `active`.

### Verify

```sh
grep -E '^(state|generation|lag_transactions|fast_path_enabled)=' /run/pdns/cdc-status
dig @127.0.0.1 -p 5353 www.example.com A
```

### Normal update

A committed `domains`/`records` change advances `gtid_executed`; the next poll
tails it, applies it, and publishes a new generation at most every
`--cdc-publish-ms`.

### DDL or schema change

The tail emits a DDL event and invalidates the generation. The status becomes
`invalidated`, the fast path is disabled, and the fallback answers. After
`--cdc-retry-ms`, the runtime builds a new full snapshot with the new schema and
republishes. Verify the status returns to `active`.

### Retention gap

If the binlog needed to bridge `applied_gtid` was purged, the tail reports a
gap, the generation is invalidated, and the fast path falls back. Resync by
rebuilding (automatic after `--cdc-retry-ms`, or restart the process). Do not
try to resume from a partial GTID set.

### Rollback / emergency fallback

- Stop the server and restart without `--cdc-url` to use the handler or SQL
  path; the index is optional.
- If the fallback is the handler, keep `--handler-socket` configured.
- The index is process-local. A restart discards it and rebuilds; there is no
  persisted snapshot to roll back.

### Shutdown

Stop the process. The runtime is a `spawn_blocking` task; process exit ends it.
Temporary binlog files are removed unless `--cdc-keep-binlogs` is set.

## 7. Verification

```sh
tools/test-binlog.sh
```

This starts a disposable MySQL 8.4.13 source and a matching `mysqlbinlog`
helper, then runs:

- the one-shot transport integration test;
- the continuous tail test (bootstrap, update, insert, quiet tick, DDL
  invalidation, rebuild);
- the retention-gap test (purge after P0, invalidate, rebuild);
- an `auth-server --cdc-url` serving smoke (initial answer, continuous update,
  DDL fallback, rebuilt index).

The tests are serialized (`--test-threads=1`) because they share one MySQL
source and its binlog retention state. The recorded local run is
`docs/profiling/results/20261206T074812Z/p7-cdc/test-binlog.log`.

## 8. Limitations

- Handler 0-RPC is not implemented; handlers remain the authoritative path.
- No signed-proof index; signed zones always fall back.
- `mysqlbinlog` must be supplied out of band; the auth image does not include it.
- Tail polls by re-fetching from the last applied GTID; large active files can
  make catch-up IO-heavy. Byte-position resume is future work.
- No persisted snapshot. Restart rebuilds from scratch.
- No external writer barrier beyond the quiescence window.
- The SQL fallback is the reference adapter, not a production fallback. On a
  large unsigned zone its domain-scoped DNSSEC-type scan can exceed the 50 ms
  query deadline; use `--handler-socket` for the handler fallback on large
  zones.
- No HTTP readiness endpoint or Prometheus exporter; the status file and logs
  are the readiness surface.
- This is not a production capacity claim. See `docs/profiling/p7-snapshot-rebuild.md`
  for the 1M/10M build memory/duration and `docs/limitations.md` for the open
  items.

# P7 MySQL 8.4.13 GTID/binlog verification spike

Status: **completed disposable-container spike**. This is **not** a production
baseline, not a CDC implementation, and not a performance measurement. It
verifies the specific MySQL 8.4.13 APIs, privileges, event shapes, and retention
behavior that ADR 0011 depends on. It does not prove production freshness,
throughput, or long-duration stability.

Evidence: `docs/profiling/results/20261206T042730Z/gtid-spike/`
Reproducer: `tools/gtid_spike.sh`

## What was run

Environment observed by the script:

```text
UTC: 2026-12-06T04:27:30Z
Linux sparkunn 6.17.0-1014-nvidia ... aarch64
docker server 29.6.2
image: mysql:8.4.13
image id: sha256:dda33f32f0a2dce4cdbf3ffc3ea4db2a99d8f3fa4f22ad41986995f5b9fa46e5
repo digests: ["mysql@sha256:dda33f32f0a2dce4cdbf3ffc3ea4db2a99d8f3fa4f22ad41986995f5b9fa46e5"]
```

Three disposable containers were created on a dedicated network
(`pdns-gtid-spike-net`) with names and a port that do not collide with the
compose stack (`pdns-mysql`, `pdns-mysql-handler`, port 3306):

- `pdns-gtid-spike-src` — source, published on `127.0.0.1:13306`.
- `pdns-gtid-spike-rpl` — replica, no published port.
- `pdns-gtid-spike-tools` — idle `mysql:8.4.13` helper used to run
  `mysqlbinlog`.

The official `mysql:8.4.13` server image does **not** contain `mysqlbinlog`
(`mysql`, `mysqladmin`, `mysqldump`, and `mysqlsh` exist; `mysqlbinlog` does
not). The helper installs the matching 8.4.13 client RPM from
`repo.mysql.com`:

```sh
microdnf download mysql-community-client mysql-community-client-plugins \
  mysql-community-common mysql-community-libs
rpm -i --force --nodeps --noscripts /tmp/rpms/*.rpm
mysqlbinlog --version
# mysqlbinlog  Ver 8.4.13 for Linux on aarch64 (MySQL Community Server - GPL)
```

That install is a spike workaround, not a deployment recommendation. If the
client install fails, the script records an `UNVERIFIED` blocker for row-image
decoding and exits non-zero instead of guessing.

## Exact commands

The source container:

```sh
docker run -d --name pdns-gtid-spike-src --network pdns-gtid-spike-net \
  -p 127.0.0.1:13306:3306 \
  -e MYSQL_ROOT_PASSWORD='<redacted>' \
  -e MYSQL_DATABASE=pdns_spike \
  mysql:8.4.13 \
  --server-id=4130 \
  --log-bin=/var/lib/mysql/binlog \
  --binlog-format=ROW \
  --binlog-row-image=FULL \
  --gtid-mode=ON \
  --enforce-gtid-consistency=ON \
  --binlog-expire-logs-seconds=86400 \
  --character-set-server=utf8mb4 \
  --collation-server=utf8mb4_0900_ai_ci
```

The replica container:

```sh
docker run -d --name pdns-gtid-spike-rpl --network pdns-gtid-spike-net \
  -e MYSQL_ROOT_PASSWORD='<redacted>' \
  -e MYSQL_DATABASE=pdns_spike \
  mysql:8.4.13 \
  --server-id=4131 \
  --log-bin=/var/lib/mysql/binlog \
  --binlog-format=ROW \
  --binlog-row-image=FULL \
  --gtid-mode=ON \
  --enforce-gtid-consistency=ON \
  --read-only=ON \
  --skip-replica-start=ON \
  --relay-log=relay-bin \
  --character-set-server=utf8mb4 \
  --collation-server=utf8mb4_0900_ai_ci
```

The fixture is the repository schema:

```sh
docker exec -i -e MYSQL_PWD='<redacted>' pdns-gtid-spike-src \
  mysql -uroot pdns_spike < deploy/mysql/init/01-schema.sql
docker exec -i -e MYSQL_PWD='<redacted>' pdns-gtid-spike-src \
  mysql -uroot pdns_spike < deploy/mysql/init/02-seed.sql
docker exec -i -e MYSQL_PWD='<redacted>' pdns-gtid-spike-src \
  mysql -uroot pdns_spike < deploy/mysql/init/03-p4-name-reversed.sql
```

The replica schema was applied manually and its GTID position was provisioned
with `SET GLOBAL gtid_purged` instead of replaying the source's history:

```sql
RESET BINARY LOGS AND GTIDS;
SET GLOBAL gtid_purged='5a3b6b75-f12d-11f1-a174-a66001aa3c8a:1-42';
CHANGE REPLICATION SOURCE TO
  SOURCE_HOST='pdns-gtid-spike-src',
  SOURCE_PORT=3306,
  SOURCE_USER='cdc',
  SOURCE_PASSWORD='<redacted>',
  SOURCE_AUTO_POSITION=1,
  GET_SOURCE_PUBLIC_KEY=1;
START REPLICA;
```

This is disclosed as a limitation: the retention failure below is a real
server-side GTID auto-position failure, but the replica was not built by a full
historical replay. The catch-up write and the generated-column value were
applied through normal replication.

Re-run:

```sh
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="docs/profiling/results/$TS/gtid-spike"
mkdir -p "$OUT"
GTID_SPIKE_OUT_DIR="$OUT" bash tools/gtid_spike.sh 2>&1 | tee "$OUT/run.log"
```

The script removes any previous spike containers with the same names, recreates
the network, and removes all containers/network on exit unless
`GTID_SPIKE_KEEP=1` is set. It fails loudly if an expected-success command or
assertion fails, and exits `2` if a decode section is left unverified.

## Verified facts

All rows below were observed in the evidence run. "Verified" means the script
asserted the exact behavior or the raw output is in `run.log`.

| Fact | Observed in 8.4.13 | Evidence |
|---|---|---|
| Server version | `8.4.13`, MySQL Community Server - GPL | `run.log`, `SELECT VERSION()` |
| `log_bin` | `1` | `run.log` |
| `binlog_format` | `ROW` (setting it emits a deprecation warning) | `run.log` |
| `binlog_row_image` | `FULL` | `run.log` |
| `gtid_mode` | `ON` | `run.log` |
| `enforce_gtid_consistency` | `ON` | `run.log` |
| `binlog_expire_logs_seconds` | `86400` (set explicitly) | `run.log` |
| `binlog_row_metadata` default | `MINIMAL` | `run.log` |
| `SELECT @@GLOBAL.gtid_executed` | Works for a SELECT-only user | `run.log` |
| `SHOW BINARY LOG STATUS` | Works; returns `File`, `Position`, `Executed_Gtid_Set` | `run.log` |
| `SHOW BINARY LOGS` | Works | `run.log` |
| `SHOW MASTER STATUS` | **Removed**: `ERROR 1064` syntax error | `run.log` |
| `SHOW MASTER LOGS` | **Removed**: `ERROR 1064` syntax error | `run.log` |
| `SHOW REPLICA STATUS` | Works (empty on the source, populated on the replica) | `run.log` |
| `SHOW SLAVE STATUS` | **Removed**: `ERROR 1064` syntax error | `run.log` |
| `CHANGE REPLICATION SOURCE TO` | Works | `run.log` |
| `CHANGE MASTER TO` | **Removed**: `ERROR 1064` syntax error | `run.log` |
| `START REPLICA` | Works; with no source it fails `ERROR 1200` | `run.log` |
| `START SLAVE` | **Removed**: `ERROR 1064` syntax error | `run.log` |
| Grantable replication privileges | `REPLICATION SLAVE`, `REPLICATION CLIENT` | `SHOW PRIVILEGES` |
| `GRANT REPLICATION REPLICA` | **Invalid syntax**: `ERROR 1064` | `run.log` |
| `SHOW BINARY LOG STATUS` privilege | `REPLICATION CLIENT` or `SUPER` | `ERROR 1227` for a SELECT-only user |
| Binlog dump privilege | `REPLICATION SLAVE` | `ERROR ... REPLICATION SLAVE privilege(s)` |
| `performance_schema.binary_log_status` | Needs `SELECT` on it | `ERROR 1142` for a SELECT-only user |
| ROW INSERT/UPDATE/DELETE | Emitted as `Write_rows`/`Update_rows`/`Delete_rows` | `SHOW BINLOG EVENTS`, decoded file |
| Transaction grouping | One `Gtid` covers all statements in an explicit transaction | `run.log` row-event section |
| Generated column in row image | `records.name_reversed` appears as `@11` with its stored value | `row-events-decoded.txt` |
| Generated column with `binlog_row_metadata=FULL` | Named `` `name_reversed` `` alongside base columns; no generated marker is shown | `generated-column-full-metadata.txt` |
| Generated column with `MINIMAL` | Table metadata has no column names | `row-events-decoded.txt` |
| DDL on `records` | A `Query` event with literal SQL and `rbr_only=no` | `ddl-decoded.txt` |
| DDL transaction shape | `Gtid` + `Query`; no separate `BEGIN`/`Xid` sequence | `SHOW BINLOG EVENTS`, `ddl-decoded.txt` |
| Purged file read | `SHOW BINLOG EVENTS`: `ERROR 1220 ... Could not find target log` | `run.log` |
| Purged/missing file via `mysqlbinlog` | `Could not find first log file name in binary log index file` | `run.log` |
| GTID auto-position past retention | `Last_IO_Errno: 13114`, `Last_IO_Error` contains fatal `1236` and the missing GTID range | `replica-status-after-purge.txt` |
| Generated column on replica | Catch-up row has `name_reversed = elpmaxe.puhctac` | `run.log` |

## Key observed outputs

### Configuration and position

```text
--- source> SELECT @@log_bin, @@binlog_format, @@binlog_row_image, @@gtid_mode,
             @@enforce_gtid_consistency, @@binlog_expire_logs_seconds,
             @@binlog_row_metadata, @@server_id;
+-----------+-----------------+--------------------+-------------+----------------------------+------------------------------+-----------------------+-------------+
| @@log_bin | @@binlog_format | @@binlog_row_image | @@gtid_mode | @@enforce_gtid_consistency | @@binlog_expire_logs_seconds | @@binlog_row_metadata | @@server_id |
+-----------+-----------------+--------------------+-------------+----------------------------+------------------------------+-----------------------+-------------+
|         1 | ROW             | FULL               | ON          | ON                         |                        86400 | MINIMAL               |        4130 |
+-----------+-----------------+--------------------+-------------+----------------------------+------------------------------+-----------------------+-------------+

--- source> SELECT @@GLOBAL.gtid_executed AS gtid_executed, @@GLOBAL.gtid_purged AS gtid_purged;
+------------------------------------------+-------------+
| gtid_executed                            | gtid_purged |
+------------------------------------------+-------------+
| 5a3b6b75-f12d-11f1-a174-a66001aa3c8a:1-6 |             |
+------------------------------------------+-------------+
```

`SHOW BINARY LOG STATUS` before the fixture schema:

```text
+---------------+----------+--------------+------------------+------------------------------------------+
| File          | Position | Binlog_Do_DB | Binlog_Ignore_DB | Executed_Gtid_Set                        |
+---------------+----------+--------------+------------------+------------------------------------------+
| binlog.000003 |      198 |              |                  | 5a3b6b75-f12d-11f1-a174-a66001aa3c8a:1-6 |
+---------------+----------+--------------+------------------+------------------------------------------+
```

### 8.4 naming is removal, not just deprecation

Observed exact errors:

```text
ERROR 1064 (42000): ... near 'MASTER STATUS' at line 1
ERROR 1064 (42000): ... near 'MASTER LOGS' at line 1
ERROR 1064 (42000): ... near 'SLAVE STATUS' at line 1
ERROR 1064 (42000): ... near 'MASTER TO MASTER_HOST='invalid.example'' at line 1
ERROR 1064 (42000): ... near 'SLAVE' at line 1
```

The current names work:

```text
SHOW BINARY LOG STATUS;      -- works
SHOW BINARY LOGS;            -- works
SHOW REPLICA STATUS;         -- works
CHANGE REPLICATION SOURCE TO ...; -- works
START REPLICA;               -- works
```

The privilege names are still `REPLICATION SLAVE` and `REPLICATION CLIENT`:

```text
Replication client  Server Admin  To ask where the slave or master servers are
Replication slave   Server Admin  To read binary log events from the master
```

`GRANT REPLICATION REPLICA ON *.* TO ...` is a syntax error.

`binlog_format` is deprecated but still settable:

```text
2026-12-06T04:27:31.481741Z 0 [Warning] [MY-011070] [Server]
  'binlog_format' is deprecated and will be removed in a future release.

mysql> SET GLOBAL binlog_format='STATEMENT'; SHOW WARNINGS;
+---------+------+--------------------------------------------------------------------------+
| Warning | 1287 | '@@binlog_format' is deprecated and will be removed in a future release. |
+---------+------+--------------------------------------------------------------------------+
```

The script restores `ROW` immediately.

### Row/FULL events and the generated column

The explicit transaction produced one GTID (`...:34`) followed by `BEGIN`,
`Table_map`, `Write_rows`/`Update_rows`/`Delete_rows`, and `Xid`:

```text
| binlog.000004 |  198 | Gtid       | ... | ...:34 |
| binlog.000004 |  277 | Query      | ... | BEGIN |
| binlog.000004 |  358 | Table_map  | ... | table_id: 88 (pdns_spike.domains) |
| binlog.000004 |  443 | Write_rows | ... | table_id: 88 flags: STMT_END_F |
| binlog.000004 |  506 | Table_map  | ... | table_id: 102 (pdns_spike.records) |
| binlog.000004 |  591 | Write_rows | ... | table_id: 102 flags: STMT_END_F |
| binlog.000004 |  690 | Table_map  | ... | table_id: 102 (pdns_spike.records) |
| binlog.000004 |  775 | Update_rows| ... | table_id: 102 flags: STMT_END_F |
| binlog.000004 |  941 | Table_map  | ... | table_id: 102 (pdns_spike.records) |
| binlog.000004 | 1026 | Delete_rows| ... | table_id: 102 flags: STMT_END_F |
| binlog.000004 | 1127 | Xid        | ... | COMMIT /* xid=232 */ |
```

With the default `binlog_row_metadata=MINIMAL`, the decoded table metadata has
no column names:

```text
# Columns(BIGINT NOT NULL,
#         INT,
#         VARCHAR(255) CHARSET latin1 COLLATE latin1_swedish_ci,
#         ...
#         TINYINT,
#         VARCHAR(255) CHARSET latin1 COLLATE latin1_swedish_ci)
```

The row image has eleven values, including the generated column:

```text
### INSERT INTO `pdns_spike`.`records`
### SET
###   @1=12 /* LONGINT ... */
###   @2=99 /* INT ... */
###   @3='gen.example' ...
###   ...
###   @10=1 /* TINYINT ... */
###   @11='elpmaxe.neg' /* VARSTRING(255) ... */
```

The same column is present in the `UPDATE` before/after images
(`@11='elpmaxe.neg'` in `WHERE`, `@11='elpmaxe.2neg'` in `SET`) and in the
`DELETE` `WHERE` image.

With `binlog_row_metadata=FULL`, the table metadata names the column but does
not mark it generated:

```text
# Columns(`id` BIGINT NOT NULL,
#         `domain_id` INT,
#         `name` VARCHAR(255) ...,
#         ...
#         `auth` TINYINT,
#         `name_reversed` VARCHAR(255) CHARSET latin1 COLLATE latin1_swedish_ci)
# Primary Key(id)
...
###   @11='elpmaxe.atem' ...
```

The schema itself is the only place that identifies it as generated:

```text
| name_reversed | STORED GENERATED | reverse(`name`) |
```

A normal replica applied a later insert and ended with the correct generated
value. The event shape above shows the value was present in the row image; this
run did not instrument whether the replica used the logged value or recomputed
it:

```text
+-----------------+-----------------+
| name            | name_reversed   |
+-----------------+-----------------+
| catchup.example | elpmaxe.puhctac |
+-----------------+-----------------+
```

### DDL

`ALTER TABLE records ADD COLUMN spike_ddl_marker INT NULL` produced a `Query`
event in its own GTID, with `rbr_only=no` and the literal SQL:

```text
| binlog.000008 | 198 | Gtid  | ... | SET @@SESSION.GTID_NEXT= '...:41' |
| binlog.000008 | 275 | Query | ... | use `pdns_spike`; ALTER TABLE pdns_spike.records ADD COLUMN spike_ddl_marker INT NULL /* xid=307 */ |
| binlog.000008 | 442 | Rotate| ... | binlog.000009;pos=4 |
```

The decoded event contains `use `pdns_spike`` and the `ALTER TABLE` text. There
is no separate `BEGIN` or `Xid` event around the DDL; the `Xid` appears in the
`Query` comment. The script then dropped the marker column to restore the
fixture.

### Retention and GTID auto-position

After `PURGE BINARY LOGS TO 'binlog.000010'`, `@@GLOBAL.gtid_purged` advanced to
the full executed set:

```text
+-------------------------------------------+-------------------------------------------+
| @@GLOBAL.gtid_executed                    | @@GLOBAL.gtid_purged                      |
+-------------------------------------------+-------------------------------------------+
| 5a3b6b75-f12d-11f1-a174-a66001aa3c8a:1-42 | 5a3b6b75-f12d-11f1-a174-a66001aa3c8a:1-42 |
+-------------------------------------------+-------------------------------------------+
```

Reading the purged `binlog.000001`:

```text
ERROR 1220 (HY000): Error when executing command SHOW BINLOG EVENTS:
  Could not find target log
ERROR: Got error reading packet from server:
  Could not find first log file name in binary log index file
```

A disposable replica at `...:1-44` was then pointed at a source whose logs had
been purged through `...:1-46`:

```text
Replica_IO_Running: No
Replica_SQL_Running: Yes
Last_IO_Errno: 13114
Last_IO_Error: Got fatal error 1236 from source when reading data from binary log:
  'Cannot replicate because the source purged required binary logs. ...
   The GTID set sent by the replica is '5a3b6b75-...:1-44',
   and the missing transactions are '5a3b6b75-...:45-46''
Executed_Gtid_Set: 5a3b6b75-...:1-44
```

The source log recorded the matching warning:

```text
[Warning] [MY-011809] [Server] Cannot replicate to server ... because the
present server has purged required binary logs. ... The missing transactions
are '5a3b6b75-...:45-46'.
```

## Unverified / blocked

| Item | Status | Reason |
|---|---|---|
| Automatic expiry under `binlog_expire_logs_seconds` | **Not verified** | The run set `86400` but did not wait for expiry; retention loss was forced with `PURGE BINARY LOGS`. |
| Production retention window | **Not verified** | No production write rate, rebuild time, or long-duration observation. |
| Concurrent snapshot + CDC catch-up | **Not verified** | No CDC implementation; only a provisioned replica catch-up. |
| Replica built by full historical replay | **Not verified** | Replica was provisioned with `SET GLOBAL gtid_purged` and a manually applied schema. |
| TLS / production replication auth | **Not verified** | Local Docker network, no TLS; `GET_SOURCE_PUBLIC_KEY=1` was used with a default-plugin user. |
| `sql_log_bin=0` writer bypass | **Not verified** | Not exercised. |
| Checksum corruption, malformed events, DB restart, queue/backpressure | **Not verified** | Not exercised by this spike. |
| `binlog_row_image=MINIMAL` update shapes | **Not verified** | The run used `FULL`; only `binlog_row_metadata` MINIMAL vs FULL was compared. |
| Non-InnoDB tables / `STATEMENT` mixed traffic | **Not verified** | Not exercised. |
| MySQL versions other than 8.4.13 | **Not verified** | Single pinned image. |
| Performance / throughput / 1M+ records | **Not verified** | This is not a load test. |
| CDC implementation, publication barrier, handler 0-RPC | **Not implemented** | Out of scope for this spike. |

## Implications for ADR 0011

1. **Command naming must be corrected to removal language.** In 8.4.13,
   `SHOW MASTER STATUS`, `SHOW MASTER LOGS`, `SHOW SLAVE STATUS`,
   `CHANGE MASTER TO`, and `START SLAVE` are not "legacy" aliases that still
   work; they are syntax errors. Use `SHOW BINARY LOG STATUS`,
   `SHOW BINARY LOGS`, `SHOW REPLICA STATUS`, `CHANGE REPLICATION SOURCE TO`,
   and `START REPLICA`.

2. **Do not rename the privileges.** The grantable names in 8.4.13 remain
   `REPLICATION SLAVE` and `REPLICATION CLIENT`; `REPLICATION REPLICA` is not
   valid grant syntax. The CDC reader needs:
   - `SELECT` on the PowerDNS schema for the row/table mapping and, if used,
     `performance_schema.binary_log_status`;
   - `REPLICATION SLAVE` to dump binlogs;
   - `REPLICATION CLIENT` (or `SUPER`) to read `SHOW BINARY LOG STATUS` and
     `SHOW BINARY LOGS`.
   `SELECT @@GLOBAL.gtid_executed` needs no special privilege.

3. **Generated columns are in the row image.** ADR 0007 `records.name_reversed`
   appears as an ordinary column in `INSERT`, `UPDATE` before/after, and
   `DELETE` images, with the stored value. A CDC consumer must not assume the
   row image has only the 10 base columns. It must derive the column list and
   generated-column status from its schema snapshot (or
   `information_schema.columns.extra` / `generation_expression`) and either
   ignore or recompute `name_reversed`. Treating it as a base column is only
   safe if the generation is rebuilt whenever that schema changes.

4. **`binlog_row_metadata` matters.** The default is `MINIMAL`. Under MINIMAL
   the table-map event has no column names, so ordinal mapping must come from
   the consumer's own schema fingerprint, not from the event. `FULL` adds names,
   but it does **not** mark a generated column as generated. The ADR should
   state which mode is required and include the column set/generated status in
   the schema fingerprint.

5. **DDL is a Query event, not a row event.** A DDL statement is a `Query`
   event with `rbr_only=no`, the literal SQL, and its own GTID. In this run
   there was no separate `BEGIN`/`Xid` sequence around it; the `Xid` was in the
   `Query` comment. A CDC consumer that only understands
   `BEGIN`/`Table_map`/`*_rows`/`Xid` must still detect and invalidate on
   `Query` events affecting `domains`/`records`, and must not wait for an `Xid`
   that will not arrive.

6. **Retention loss is fatal and gives a missing range, not a resume point.**
   `PURGE BINARY LOGS` advances `gtid_purged`. Reading a purged file fails with
   `ERROR 1220` (`SHOW BINLOG EVENTS`) or
   `Could not find first log file name in binary log index file`
   (`mysqlbinlog`). A replica using `SOURCE_AUTO_POSITION=1` fails with
   `Last_IO_Errno: 13114` and a `Last_IO_Error` containing fatal `1236` and the
   missing GTID range. ADR 0011's rule to invalidate the generation and fall
   back is correct; do not attempt to skip the gap or resume from a partial
   set.

7. **Snapshot position and CDC position are separate, as ADR 0011 assumes.**
   `@@GLOBAL.gtid_executed` is readable by a SELECT-only user, so the snapshot
   connection does not need replication privileges. `SHOW BINARY LOG STATUS`
   does need `REPLICATION CLIENT`; the CDC connection must have it in addition
   to `REPLICATION SLAVE` and schema `SELECT`.

8. **`binlog_format` is deprecated but still settable in 8.4.13.** Startup
   emits `MY-011070`; `SET GLOBAL binlog_format='STATEMENT'` still works and
   emits warning 1287. The configuration gate must continue to verify `ROW`
   at runtime, but should not depend on the variable being available in future
   releases. This run did not test a future removal.

9. **Replication auth needs an explicit decision.** With a default-plugin user
   and no TLS, `GET_SOURCE_PUBLIC_KEY=1` was used for the disposable replica.
   A production CDC connection should use TLS or a documented public-key path;
   ADR 0011's credential scoping is consistent with the privilege split above,
   but the auth-plugin detail should be written down.

10. **The ADR 0007 migration is itself a DDL invalidation event.** Adding
    `name_reversed` is a `Query` event and changes the `records` column count.
    A generation built before the migration and a CDC stream started after it
    do not share a schema fingerprint. The publication contract must include
    the generated column and its index in the fingerprint, and must reject a
    generation from the other shape.

## Suggested ADR/TODO corrections

- ADR 0011 §2: replace "`SHOW MASTER STATUS` is legacy" with "removed in 8.4;
  use `SHOW BINARY LOG STATUS`"; list the other removed names explicitly.
- ADR 0011 §2/§9: keep `REPLICATION SLAVE`/`REPLICATION CLIENT` as the grant
  names; add the `SHOW BINARY LOG STATUS` privilege requirement and the
  `performance_schema.binary_log_status` SELECT requirement if that view is
  used.
- ADR 0011 §4: state that generated columns appear in row images and must be
  ignored/recomputed from a schema fingerprint; add `binlog_row_metadata` to
  the configuration/fingerprint contract.
- ADR 0011 §4: state that DDL is a `Query` event with `rbr_only=no` and no
  separate `Xid`; invalidate on it rather than waiting for a row transaction.
- ADR 0011 §4/§6: record the observed retention failure semantics (`1220` for
  `SHOW BINLOG EVENTS`, `mysqlbinlog` "Could not find first log file name",
  `1236`/`13114` for auto-position) and that the response is rebuild, not
  resume.
- `docs/TODO.md`: the 8.4.13 API/privilege/event-shape portion of the P7 CDC
  gate can be marked verified by this spike. The remaining P7 items
  (concurrent snapshot + CDC catch-up, publication barriers, external-writer
  detection, signed proof index, 0-RPC) stay open.
- `AGENTS.md` known gaps: no change required by this spike; the production
  baseline, CDC, and 0-RPC gaps remain.

## Evidence files

`docs/profiling/results/20261206T042730Z/gtid-spike/`:

- `run.log` — full labeled run output, including command echoes (passwords
  redacted), assertions, and observed tables.
- `row-events-decoded.txt` — full `mysqlbinlog` decode of the INSERT/UPDATE/
  DELETE transaction under `binlog_row_metadata=MINIMAL`.
- `generated-column-full-metadata.txt` — full decode of the
  `binlog_row_metadata=FULL` insert, including column names.
- `ddl-decoded.txt` — full decode of the `ALTER TABLE` Query event.
- `replica-status-after-purge.txt` — full `SHOW REPLICA STATUS\G` after the
  retention failure.

Do not edit these files in place; capture a new timestamped run instead.

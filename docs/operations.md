# Operations guide

Status: experimental test deployment only. There is no production SLO,
failover guarantee, or supported upgrade path. See `docs/limitations.md`.

## Runtime modes

| Mode | Start | Backend | Intended use |
|---|---|---|---|
| Memory demo | `cargo run -p auth-server` | Built-in `example.com.` fixture | Protocol/engine smoke |
| Zonefile | `cargo run -p auth-server -- --zone-file ./example.zone --origin example.com. --zone-id 1` | One memory zone | Fixture experiments |
| Zone directory | `cargo run -p auth-server -- --zone-dir ./zones` | One memory zone per `*.zone` file | Multi-zone memory experiments |
| Online signing | `cargo run -p auth-server -- --zone-file ./example.zone --dnssec-key-bundle /path/to/keys` | Memory zone + ADR 0010 signing context | Memory-only NSEC online-signing evaluation |
| Name Index | `cargo run -p auth-server -- --name-index` | Memory zone + P7 snapshot | P7 one-shot evaluation only |
| CDC name index | `cargo run -p auth-server --features cdc -- --cdc-url mysql://...` | `CdcIndex` + continuous P7 snapshot/CDC | Experimental P7 serving; see `docs/p7-cdc.md` |
| Handler | `cargo run -p auth-server -- --handler-socket /run/pdns/handler.sock` | C++ MySQL plugin over UDS | P3/P4/P5 comparison |
| SQL reference | `cargo run -p auth-server --features sql -- --mysql-url mysql://...` | Rust MySQL client | Comparison/testing only |

The SQL reference mode is **not** a production fallback. The supported
data-plane boundary is the handler protocol over UDS. The CDC mode is an
optional experimental accelerator: it requires an external `mysqlbinlog`,
uses the handler or SQL adapter as fallback, and never serves a signed zone
from the index. See `docs/p7-cdc.md`.

## Configuration

CLI flags have environment equivalents:

| Flag | Environment | Default |
|---|---|---|
| `--listen` | `AUTH_LISTEN` | `127.0.0.1:5353` |
| `--zone-file` | `AUTH_ZONE_FILE` | none |
| `--zone-dir` | `AUTH_ZONE_DIR` | none |
| `--origin` | `AUTH_ZONE_ORIGIN` | `example.com.` |
| `--zone-id` | `AUTH_ZONE_ID` | `1` |
| `--disable-tcp` | `AUTH_DISABLE_TCP` | false |
| `--handler-socket` | `AUTH_HANDLER_SOCKET` | none |
| `--handler-connections` | `AUTH_HANDLER_CONNECTIONS` | `1` |
| `--mysql-url` | `AUTH_MYSQL_URL` | none |
| `--cdc-url` | `AUTH_CDC_URL` | none |
| `--cdc-binlog-dir` | `AUTH_CDC_BINLOG_DIR` | temp `/pdns-cdc-binlog` |
| `--cdc-mysqlbinlog` | `AUTH_CDC_MYSQLBINLOG` | `mysqlbinlog` |
| `--cdc-poll-ms` | `AUTH_CDC_POLL_MS` | `1000` |
| `--cdc-publish-ms` | `AUTH_CDC_PUBLISH_MS` | `5000` |
| `--cdc-retry-ms` | `AUTH_CDC_RETRY_MS` | `5000` |
| `--cdc-max-lag` | `AUTH_CDC_MAX_LAG` | `1000` |
| `--cdc-require-quiescence` | `AUTH_CDC_REQUIRE_QUIESCENCE` | false |
| `--cdc-quiescence-ms` | `AUTH_CDC_QUIESCENCE_MS` | `100` |
| `--cdc-status-file` | `AUTH_CDC_STATUS_FILE` | none |
| `--cdc-keep-binlogs` | `AUTH_CDC_KEEP_BINLOGS` | false |
| `--name-index` | `AUTH_NAME_INDEX` | false |
| `--dnssec-key-bundle` | `AUTH_DNSSEC_KEY_BUNDLE` | none |

The handler adapter uses `PDNS_HANDLER_SOCKET`, `PDNS_HANDLER_DB`, and
`PDNS_HANDLER_STATS_INTERVAL`. The compose stack is documented in
`deploy/README.md`.

## Start and verify

```sh
cargo build --release -p auth-server
cargo run --release -p auth-server -- --listen 127.0.0.1:5353

dig @127.0.0.1 -p 5353 www.example.com A
dig @127.0.0.1 -p 5353 missing.example.com A
dig +tcp @127.0.0.1 -p 5353 www.example.com A
```

For online signing:

```sh
cargo run -p auth-server -- \
  --listen 127.0.0.1:5353 \
  --zone-file ./example.zone \
  --dnssec-key-bundle /path/to/online-keys

dig +dnssec @127.0.0.1 -p 5353 www.example.com A
dig +dnssec @127.0.0.1 -p 5353 example.com DNSKEY
dig +dnssec @127.0.0.1 -p 5353 missing.example.com A
```

The zonefile must be unsigned. `--dnssec-key-bundle` is rejected with the
handler, SQL, and name-index modes.

For the handler path:

```sh
make handler-up
make test-handler
dig @127.0.0.1 -p 5356 www.example.com A
```

## Observability

- The data plane has no HTTP health/readiness endpoint. Use process liveness,
  listener reachability, and a known-good DNS query for manual checks.
- The C++ adapter emits aggregate request/index-seek/rows/descendant-check/
  suffix-index counters every `PDNS_HANDLER_STATS_INTERVAL` requests. Metrics
  contain no QNAME, source IP, keys, or RDATA.
- `tracing` logs are the only other operational signal. Keep the no-label
  logging invariant.

Do not expose the compose ports to an untrusted network.

## Failure behavior

- Backend/storage failure becomes `SERVFAIL`, never `NXDOMAIN`.
- A signed zone without required signatures/proofs becomes `SERVFAIL`.
- Memory online signing returns `SERVFAIL` for missing keys, NSEC3 online proof
  cases, strict referral proofs, or any signing error. `OnlineSigning` without
  a ready key context is never served unsigned.
- The handler client discards a connection after a timeout, partial frame, or
  protocol error; it does not reuse unknown framing state.

## Rollback and recovery

There is no migration runner or versioned release process yet.

1. Stop the running `auth-server`.
2. Restore the previous binary/config pair and restart.
3. If the optional ADR 0007 migration was applied, it is additive: a generated
   column and an index. PowerDNS ignores both. Verify the current schema before
   dropping anything; dropping requires a maintenance window.
4. Do not "roll back" by switching to `--mysql-url` in production. It is a
   reference adapter, not a supported fallback.

The P7 Name Index has no persistent generation store yet. Restarting rebuilds
the in-memory snapshot; there is no resync or stale-snapshot guarantee.

## Capacity and HA

No capacity model, autoscaling, quorum, or failover is implemented. The compose
stack is a single MySQL instance plus a single data-plane process. Treat any
throughput number in `docs/profiling/results/` as fixture-local smoke data, not
a capacity plan.

## Security notes

- Do not log QNAME, source IP, keys, or RDATA.
- The compose credentials are test defaults; change them before any shared use.
- The plugin and handler image are not published while the distribution review
  is open.
- Report vulnerabilities through the process in `SECURITY.md`.

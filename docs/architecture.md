# Current architecture

Status date: 2026-12-06

This document describes the architecture that is implemented today, not a
redesign proposal. The project is an experimental authoritative DNS data-plane
prototype and is not production-ready. For remaining work, see
`docs/TODO.md`; for accepted decisions, see `docs/adr/`.

## 1. Scope and non-goals

The data plane accepts ordinary authoritative DNS queries and serves answers
from one of four backend modes:

1. in-memory zone data loaded from a zonefile or the built-in demo zone;
2. the same memory data behind the P7 immutable name index;
3. the SQL reference adapter over the PowerDNS generic-MySQL schema;
4. the C++ MySQL handler adapter over a persistent Unix-domain socket (UDS).

The project deliberately does not implement a control plane, PowerDNS Core
integration, GSQLBackend replacement, REST API, AXFR/IXFR, NOTIFY, UPDATE,
recursion, TSIG, or an admin API. The SQL reference adapter is for comparison
and testing only; it is not a production fallback. The C++ handler is the
intended MySQL path in this prototype.

## 2. System context

```mermaid
flowchart LR
  C[DNS client] -->|UDP/TCP| T[auth-transport]

  subgraph Rust[auth-server process]
    T --> E[auth-engine]
    E --> S[AuthoritativeStorage]
    S --> M[MemoryStorage]
    S --> I[IndexedStorage]
    S --> Q[SqlStorage]
    S --> H[HandlerStorage]
    I --> P[NameIndexSnapshot]
  end

  H -->|persistent UDS| A[C++ pdns_handler]
  A -->|THD + index cursors| DB[(MySQL InnoDB)]
  Q -->|SQL snapshot| DB
  CP[PowerDNS / Poweradmin] --> DB
```

The Rust process owns DNS transport and response policy. It never links MySQL
C++ ABI. The C++ plugin runs inside `mysqld`, owns worker THDs and index
cursors, and exchanges only the bounded `handler-protocol` payload. PowerDNS
and Poweradmin are present in the compose fixture for schema/reference
comparison; they are not in the accelerator's serving data path.

## 3. Runtime modes

| Mode | Selected by | Storage | Intended use |
|---|---|---|---|
| Memory | default, `--zone-file`, or `--zone-dir` | `MemoryStorage` | Local development and engine tests; optional `--dnssec-key-bundle` online signing |
| Indexed memory | `--name-index` | `IndexedStorage<MemoryStorage>` | P7 full-build snapshot smoke path |
| SQL reference | `--mysql-url` with `sql` feature | `SqlStorage` | Differential tests and benchmarks |
| Handler | `--handler-socket` | `HandlerStorage` | MySQL-backed P3/P4/P5 path |
| CDC name index | `--cdc-url` with `cdc` feature | `CdcIndex` + `p7-cdc` | P7 continuous snapshot/CDC serving with authoritative fallback |

Backend selection in `auth-server` is ordered: handler if configured, otherwise
SQL if configured at build time and requested, otherwise memory. `--name-index`
is rejected with the handler or SQL backends and currently works only with the
memory backend. `--zone-file` loads one memory zone; `--zone-dir` loads one
`*.zone` file per zone and uses the file stem as the apex.

```sh
cargo run -p auth-server -- --listen 127.0.0.1:5353
cargo run -p auth-server -- --name-index --zone-file zone.txt
cargo run -p auth-server -- --zone-dir ./zones
cargo run -p auth-server --features sql -- --mysql-url mysql://...
cargo run -p auth-server -- --handler-socket /run/pdns/handler.sock
```

## 4. Component responsibilities

### 4.1 `auth-server`

`crates/auth-server/src/main.rs` is the process entry point. It parses CLI
arguments, selects a backend, wraps it in `Arc`, and starts UDP and TCP
listeners. It logs the selected source but not query names. TCP can be disabled
with `--disable-tcp`. The process exits when a listener exits or Ctrl-C is
received; there is no separate readiness endpoint or graceful drain protocol.
`--dnssec-key-bundle <dir>` is memory-backend only: it loads an ADR 0010 key
bundle, marks the loaded zone `OnlineSigning`, and wraps memory storage in the
online-signing service. It is rejected with handler, SQL, and name-index modes.

### 4.2 `auth-transport`

`crates/auth-transport` owns socket lifecycle and DNS request/response framing.
It delegates parsing and composition to the `domain` crate; it does not contain
a custom wire codec.

For each packet it:

1. parses the DNS message and drops responses (`QR=1`) or malformed headers;
2. validates one question, QUERY opcode, IN class, and EDNS version;
3. rejects AXFR/IXFR with `REFUSED` and unsupported opcodes with `NOTIMP`;
4. extracts `DO`, advertised UDP payload, and a request deadline;
5. canonicalises the QNAME into `QueryContext`;
6. calls the pure engine;
7. builds a bounded response, adding EDNS/OPT when appropriate;
8. applies UDP truncation with `TC`, or uses TCP length-prefix framing.

UDP handling spawns a task per received packet without admission control. TCP
handles multiple length-prefixed queries per connection and has an idle timeout.
Both paths share the same DNS handler and engine.

### 4.3 `auth-engine`

`crates/auth-engine` is pure. It receives already-materialised
`ResolutionContext` facts and decides RCODE, AA, TC, and sections. It does not
open sockets, SQL connections, MySQL transactions, or handler clients.

The current resolution policy is:

- non-authoritative name -> `REFUSED`;
- storage/protocol failure -> `SERVFAIL`, never `NXDOMAIN`;
- delegation -> referral with `AA=0`, NS, and in-bailiwick glue;
- strict-ancestor DNAME -> DNAME plus synthesized CNAME, or `YXDOMAIN` on
  name-length overflow;
- exact name -> requested RRset, CNAME fallback, or NODATA with SOA;
- ENT -> NODATA;
- absent name -> wildcard answer/NODATA or NXDOMAIN with SOA;
- negative TTL uses `min(SOA TTL, SOA.MINIMUM)`;
- CNAME/DNAME chains are returned, not chased in-server;
- `ANY` returns all available RRsets and is not RFC 8482-minimised;
- `OnlineSigning` -> `SERVFAIL` unless a completed online-signing service has
  converted the facts to signed `PreSigned` facts; `PreSigned` -> attach required
  RRSIG/proofs or `SERVFAIL`.

### 4.4 `auth-storage`

`crates/auth-storage` defines the backend contract and the storage facts:

- `QueryContext`: canonical QNAME, QTYPE, QCLASS, DO, deadline;
- `ResolutionContext`: `NotAuthoritative` or `Authoritative(zone, facts)`;
- `ZoneContext`: zone ID, apex, SOA, and `DnssecMode`;
- `NameFacts`: exact state/types, closest encloser, wildcard, delegation, DNAME,
  RRsets, and DNSSEC denial candidates;
- `Rrset`, `NameContext`, `DelegationContext`;
- `StorageError`.

The memory adapter builds an immutable zone and implements the shared
`compute_name_facts` logical search. The SQL reference adapter also uses that
search so RFC behavior is not forked. The C++ adapter mirrors it in C++.

`auth-storage` also owns presigned DNSSEC proof selection (`DnssecData`) and the
PowerDNS `content`/`prio` conversion used by the SQL adapter.

### 4.5 `auth-dnssec`

`crates/auth-dnssec` owns DNSSEC readiness policy, the online-signing key
loader, `SigningContext`, `Signer`, bounded signature cache, rollover policy,
and the memory-serving integration. `service::SigningService` builds one context
per online zone from the memory snapshot, signs positive and NSEC-negative
answers through the shared cache, and returns a `PreSigned`-shaped fact set.
`service::OnlineSigningStorage` wraps a backend; it signs `OnlineSigning`
contexts and passes unsigned/presigned contexts through unchanged. Any signing
error leaves the original context in place, so the engine returns `SERVFAIL`.

Online signing is enabled only by `auth-server --dnssec-key-bundle` on the
memory backend. NSEC is the only denial mechanism in this slice; NSEC3 online
proofs, delegation referrals, handler/SQL signing, and automatic rollover
rebuilds remain unsupported and fail closed.

### 4.6 `handler-protocol`

`crates/handler-protocol` is the only Rust/C++ boundary. It defines:

- the 20-byte frame header: magic, version, opcode, request ID, payload length;
- `HELLO`, `PING`, `RESOLVE_CONTEXT` opcodes;
- status values: `OK`, `NOT_AUTHORITATIVE`, `INVALID`, `OVERLOADED`,
  `DEADLINE`, `INTERNAL`, `SCHEMA_MISMATCH`;
- the bounded `RESOLVE_CONTEXT` request/response payload schema;
- golden-vector tests shared in spirit with the C++ tests.

The request and response payloads carry only resolution facts. MySQL THD, MDL,
transaction, table, and cursor types never cross this boundary.

### 4.7 `handler-client`

`crates/handler-client` is the Rust UDS client and implements
`AuthoritativeStorage`. It supports multiple connection slots, with one
in-flight request per slot. `auth-server --handler-connections` controls the
pool size (default 1).

On connect it performs `HELLO` and validates the protocol version and maximum
request/response sizes. Reconnect, HELLO, and the request share the query
deadline. A timeout, partial frame, protocol violation, or I/O error discards the
connection; the next request reconnects and performs a fresh HELLO. Status
mapping is explicit: `NOT_AUTHORITATIVE` becomes the storage non-authoritative
result; deadline becomes a timeout; schema mismatch remains
readiness-relevant; other failures become backend failures and ultimately
`SERVFAIL`.

### 4.8 `name-index`

`crates/name-index` implements the P7 core:

- an immutable `NameIndexSnapshot` built from `ZoneSnapshot` data;
- a reversed-label trie for exact, ENT, cut, DNAME, wildcard, and closest
  encloser lookup;
- longest-match zone selection, including parent-zone preference for DS;
- `PublishedNameIndex`, an explicit generation swap that rejects stale
  generations;
- `IndexedStorage`, which applies `FallbackOnMiss` or `Authoritative` policy.

Signed zones return `IndexLookup::Unavailable`; they fall back to the
authoritative backend until a DNSSEC proof index exists. `auth-server
--name-index` builds a one-shot snapshot from memory storage. `auth-server
--cdc-url` (feature `cdc`) instead runs `p7-cdc::CdcRuntime`: it builds a
GTID-anchored consistent snapshot over the SQL schema, continuously tails
`mysqlbinlog`/`mysql_common`, applies transactions, publishes strictly newer
generations, and serves through `CdcIndex` with lag/gap/DDL health gating and an
authoritative fallback. A cooperative external barrier, persisted snapshots,
external-writer detection, a signed proof index, and the handler 0-RPC path are
not implemented.

ADR 0011 defines the control-plane contract (GTID-anchored consistent snapshot,
ordered idempotent ROW/FULL replay, schema-fingerprint invalidation, and opt-in
bounded staleness) and explicitly defers handler 0-RPC. The MySQL 8.4.13
API/privilege/event/retention behavior is verified in
`docs/profiling/p7-mysql-gtid-spike.md`. `docs/p7-cdc.md` documents the serving
mode, freshness policy, status fields, and runbook; 1M/10M build memory and
duration are in `docs/profiling/p7-snapshot-rebuild.md`.

### 4.9 C++ MySQL handler adapter

`mysql-plugin/adapter` is a dynamic MySQL DAEMON plugin named `pdns_handler`.
It is built against the pinned MySQL 8.4.13 source and listens on a persistent
UDS (default `/run/pdns/handler.sock`) with socket mode `0660`.

The process/plugin thread model is:

- accept thread: accepts UDS clients into a bounded connection queue;
- connection workers: read frames, answer HELLO/PING, enqueue resolve requests,
  wait for the assigned worker, and write the response;
- resolve workers: each owns one persistent MySQL `THD` and processes queued
  requests. THDs are never shared or migrated between workers.

Defaults are 8 resolve workers, 32 connection workers, a 256-request resolve
queue, and a 128-connection accept queue. These are configurable through
`PDNS_HANDLER_*` environment variables. A full resolve queue returns
`OVERLOADED`; a full accept queue closes the newly accepted connection.

A resolve request follows this lifecycle:

1. decode and validate the bounded request; reject non-IN class;
2. compute the deadline from receipt time;
3. start a read-only `REPEATABLE READ` transaction with a consistent snapshot;
4. force `THD::lex->sql_command = SQLCOM_SELECT` so InnoDB uses non-locking
   reads;
5. open the allowlisted `domains` and `records` tables;
6. discover zone candidates through `domains.name_index`, falling back to a
   full `domains` scan only if that index is absent;
7. select the longest matching zone, with parent preference for a child-apex DS;
8. fetch candidate records through `records.nametype_index`, or a full-zone
   `domain_id` fallback if that index is absent;
9. perform descendant/ENT checks through `domain_id_name_reversed` when the ADR
   0007 generated column/index exists, otherwise use the safe `domain_id`
   scan;
10. fetch in-bailiwick A/AAAA glue for candidate delegation NS targets;
11. detect a signed apex and, when present, materialise the zone's DNSSEC rows;
12. build a bounded `ResolutionContext` using the same logical search as the
    memory adapter;
13. commit/close tables and release transactional MDL before writing to the
    socket;
14. encode a bounded response frame.

The C++ resolver caps materialized rows at 1,000,000 and cumulative
name/content bytes at 64 MiB, in addition to the protocol RR/RRset/type and
frame bounds. The adapter skips disabled records, treats `type = NULL` as an
ENT, rejects empty type strings and invalid TTL/content, and uses the `prio`
column for MX and SRV. The `auth` column is read and carried in the internal
model but is not used to suppress non-authoritative records yet.

### 4.10 MySQL schema and deployment

The compose fixture uses the official PowerDNS 5.0 generic-MySQL schema:
`domains`, `records`, `supermasters`, `comments`, `domainmetadata`,
`cryptokeys`, and `tsigkeys`. The data path uses only `domains` and `records`.

Relevant existing indexes:

- unique `domains.name_index(name)`;
- `records.nametype_index(name, type)`;
- `records.domain_id`.

The optional P4 migration adds a stored generated column
`records.name_reversed = REVERSE(name)` and
`records.domain_id_name_reversed(domain_id, name_reversed)`. It is not part of
the upstream PowerDNS schema and must be applied explicitly to existing
volumes.

`deploy/docker-compose.yml` provides:

- `mysql`: MySQL 8.4 for the SQL/PowerDNS comparison stack;
- `powerdns`: PowerDNS Auth 5.0.10;
- `poweradmin`: Poweradmin UI;
- `pdns-accelerator`: Rust server using `--mysql-url`;
- `mysql-handler` and `pdns-accelerator-handler`: the `handler` profile, with a
  separate MySQL volume and a shared `pdns-handler-socket` volume.

Host ports are `3306` (MySQL), `5354` (PowerDNS), `5355` (SQL reference),
`5356` (handler-backed Rust server), and `8080` (Poweradmin). These are
development defaults, not a production deployment.

## 5. End-to-end query flow

```mermaid
sequenceDiagram
  participant C as DNS client
  participant T as auth-transport
  participant E as auth-engine
  participant B as Backend
  participant A as C++ handler
  participant D as MySQL/InnoDB

  C->>T: UDP/TCP DNS query
  T->>T: parse, validate, EDNS, canonicalise
  T->>E: resolve(QueryContext)
  E->>B: resolve_context(QueryContext)
  alt handler backend (SQL reference follows the same fact contract)
    B->>A: RESOLVE_CONTEXT over UDS
    A->>D: consistent-snapshot indexed reads
    D-->>A: bounded candidate rows
    A-->>B: bounded ResolutionContext facts
  end
  B-->>E: logical facts
  E-->>T: ResponsePlan
  T-->>C: encoded response / TC
```

The engine never sees transport bytes or database rows. The backend never
decides the final RCODE, AA, or section layout. That separation is the main
architectural invariant.

## 6. Backend operation in detail

### 6.1 Memory backend

`MemoryZone::from_zonefile` builds immutable nodes, cuts, DNAMEs, and ENT names.
`--zone-dir` builds one zone per `*.zone` file. `MemoryStorage` selects the
longest matching zone with a linear scan over its zone list; for QTYPE=DS it
prefers the parent zone when one exists. The scan is cheap for a few zones but
becomes visible at 1000 zones (see `docs/profiling/p6-backend-benchmark.md`);
the P7 name index uses a suffix-keyed map instead. `compute_name_facts` walks the suffix path from
apex to QNAME to find the first cut or strict-ancestor DNAME, then classifies
the QNAME as Present, ENT, or Absent, and finds the closest encloser and
wildcard. DNSSEC proof candidates are added when the zone is signed.

This backend is deterministic and snapshot-based. It is used as the reference
for SQL and C++ differentials.

### 6.2 SQL reference backend

`SqlStorage` runs the synchronous MySQL work on a blocking worker. It opens one
read-only `REPEATABLE READ` transaction `WITH CONSISTENT SNAPSHOT` and reads
`domains` and `records` in that transaction.

Zone discovery uses bounded suffix candidates:
`SELECT ... FROM domains WHERE name IN (...)`.
Record discovery uses the query name, its in-zone ancestors, and wildcard
owners in a bounded `IN (...)` query. When an absent ancestor might be an
unrectified ENT, it checks for an enabled descendant through
`domain_id_name_reversed`; on an old schema it falls back to the legacy
`name LIKE '%.name'` check. Signed zones also fetch all DNSSEC rows for the
selected zone.

The SQL adapter converts `content`/`prio` and calls the same
`compute_name_facts` routine as memory. It is covered by the SQL differential
suite and must not be used as a production serving fallback.

### 6.3 C++ handler backend

The handler path is the MySQL-backed serving prototype. It combines a bounded
RPC with one consistent snapshot per query and index seeks on the existing
PowerDNS indexes. The important properties are:

- one persistent THD per resolve worker;
- one consistent read view across zone and record discovery;
- no full-zone scan on the normal positive path;
- a safe descendant fallback when the optional reverse-name index is absent;
- bounded response materialization before socket writes;
- aggregate-only metrics on demand.

`PDNS_HANDLER_STATS_INTERVAL=N` emits counters every N resolved requests and at
shutdown. The counters are requests, zone index seeks, record index seeks, rows
scanned, descendant checks, suffix-index seeks, and fallback scans. They never
include QNAME, source address, keys, or RDATA.

### 6.4 P7 indexed backends

There are two serving forms:

**One-shot memory snapshot (`--name-index`)**

1. `NameIndexSnapshot::from_memory_storage(Generation(1), storage)` builds a
   reversed-label trie from every zone snapshot;
2. `PublishedNameIndex` holds the current `Arc` snapshot and rejects publication
   of a generation that is not strictly newer;
3. `IndexedStorage` returns a hit from the snapshot, falls back for
   `Unavailable` (signed zones) or, with `FallbackOnMiss`, for misses;
4. with `Authoritative` policy, a miss is treated as non-authoritative because
   the snapshot is assumed complete.

The server uses `Authoritative` for `--name-index`. This is a local full-build
smoke path with no refresh, not a production freshness contract.

**Continuous CDC (`--cdc-url`)**

1. `CdcRuntime` captures `P0`, builds a bounded full snapshot, and seeds
   `CdcState`;
2. `MysqlbinlogTail` re-opens the one-shot transport from the last applied
   GTID, so replay is ordered, idempotent, and gap-aware;
3. `Publisher` publishes only when `applied_gtid` covers the captured target,
   the source/schema/P0 match, and the generation is strictly newer;
4. `CdcIndex` serves hits only while `CdcHealth` is `active`; lag, gaps, DDL,
   unknown events, rebuilds, and failures fall back to the authoritative
   backend;
5. invalidation triggers a full rebuild after `--cdc-retry-ms`; restart also
   rebuilds because v1 has no persisted snapshot.

The default policy is `FallbackOnMiss`; signed zones always fall back. Handler
0-RPC remains deferred.

## 7. Handler protocol contract

```text
magic u32 "PDNS" | version u16 | opcode u16 | request_id u64 |
payload_len u32 | payload
```

Wire values are network byte order. Names in the payload are u16-length
prefixed, uncompressed wire names. RDATA is `rtype u16 | rdlen u16 | canonical
uncompressed RDATA`.

Bounds:

| Item | Bound |
|---|---:|
| Request frame payload | 4 KiB |
| Response frame payload | 4 MiB |
| RR records per query | 1024 |
| RRsets | 1024 |
| Types | 256 |
| Frame header | 20 bytes |

`OK` carries exactly one `ResolutionContext`; `NOT_AUTHORITATIVE` carries none;
all other statuses carry no context. A partial frame, bad magic/version, unknown
opcode/status, or length mismatch is a protocol error and tears down the
connection. A connection with unknown framing state is never reused.

## 8. DNSSEC behavior

DNSSEC modes are:

- `Unsigned`: normal unsigned serving.
- `PreSigned`: serve stored signatures and proofs.
- `OnlineSigning`: memory backend only, behind `--dnssec-key-bundle`; signed at
  query time from an immutable per-zone context and served through the
  `PreSigned` attachment path. Missing keys, unsupported proof cases, or signing
  errors are `SERVFAIL`.

For presigned zones, storage supplies RRSIGs plus NSEC/NSEC3 denial candidates.
The engine attaches signatures for DO=1 or explicit DNSSEC queries and strips
unsolicited DNSSEC records when DO=0. It selects proofs for positive,
NODATA, NXDOMAIN, wildcard, delegation, DS-at-cut, and DNAME paths. Missing
signatures or proofs are `SERVFAIL`, never an unsigned downgrade. NSEC3
iterations above 150 are rejected.

For online-signing zones, `SigningService` signs answer/authority RRsets, the
DNSKEY RRset, SOA, DNAME, and NSEC denial proofs. Supported negative cases are
exact NODATA, ENT NODATA, NXDOMAIN, wildcard expansion, and wildcard type
mismatch; DS presence/absence at a cut follows the ordinary answer/NODATA path.
Strict delegation referrals, NSEC3 chains, and any missing key/proof material
are explicit `SERVFAIL`. The signature cache is bounded by entry count and
bytes; key-set replacement clears it.

The SQL and C++ paths currently materialise the selected zone's DNSSEC rows
when a signed apex is detected; there is no dedicated DNSSEC proof index. P7
returns `Unavailable` for signed zones and falls back to the backend. Online
signing, `cryptokeys` loading, signature caching, rollover, NSEC3 Opt-Out, and
independent validating-resolver conformance remain open.

## 9. Data and schema semantics

- `domains.name` values are PowerDNS names without a trailing dot; the adapters
  normalise them into DNS names.
- `records.type = NULL` is an explicit ENT.
- An empty type string is invalid, not an ENT.
- `disabled` rows are skipped.
- `content` is parsed as PowerDNS/RFC zonefile-style RDATA; MX/SRV recombine
  `prio` with `content`; all other types use `content` only.
- Unknown RR types preserve RFC 3597 representation.
- The C++ and SQL paths both prefer the parent zone for a child-apex DS query.
- The `auth` column is preserved in the model but is not yet used to filter
  records.
- The only schema change is the optional ADR 0007 generated column/index.

## 10. Failure and resource semantics

| Condition | Current behavior |
|---|---|
| Malformed request / bad question count | Drop or `FORMERR` |
| Unsupported opcode | `NOTIMP` |
| Unsupported EDNS version | `BADVERS` |
| Non-IN class | `REFUSED` |
| AXFR/IXFR | `REFUSED` |
| Non-authoritative QNAME | `REFUSED` |
| Storage/backend failure | `SERVFAIL` |
| Handler timeout / deadline | `SERVFAIL` (storage timeout) |
| Handler overload | `SERVFAIL` (backend error) |
| Missing presigned proof/signature | `SERVFAIL` |
| `OnlineSigning` without a ready key context | `SERVFAIL` |
| Online-signing unsupported proof/referral/NSEC3 case | `SERVFAIL` |
| Partial/unknown handler frame | Drop connection; next request reconnects |
| Handler resolve-queue saturation | `OVERLOADED`; maps to storage failure |
| Handler accept-queue saturation | Close the newly accepted connection |
| TCP read timeout | Close connection |

Current defaults are provisional: 1232-byte UDP/EDNS payload, 65535-byte TCP
response cap, 50 ms query deadline, 30 s TCP idle timeout, 8 handler workers,
256 resolve queue, and 32 handler connection workers. UDP admission control is
not implemented.

## 11. Security and trust boundaries

- The handler UDS is local and mode `0660`; it must not be exposed to untrusted
  users or networks.
- MySQL C++ ABI, THD, MDL, transactions, and cursors stay inside the plugin.
- The Rust side has no `unsafe` code and no MySQL linker dependency.
- The SQL reference transaction is read-only with a consistent snapshot.
- Logs and aggregate metrics must not contain QNAME, source IP, RDATA, keys, or
  secrets.
- The compose passwords and API keys are test defaults, not production secrets.
- No client ACL, TSIG, query-rate policy, or remote handler transport exists.
- The MySQL plugin is built with the MySQL plugin license (GPL); distribution
  and PowerDNS/Poweradmin licensing still require legal review.
- ASan/UBSan currently cover the C++ core/golden tests, not the full
  `mysqld` + plugin process.

## 12. Observability

The Rust server uses structured `tracing` logs at startup and for fatal listener
or storage errors. The C++ adapter provides aggregate counters behind
`PDNS_HANDLER_STATS_INTERVAL`, including fallback-scan counters. There is no
Prometheus endpoint, latency histogram, readiness endpoint, or per-zone metrics
yet. Metrics are intentionally aggregate-only.

## 13. Known limits and non-claims

- Not production-ready; no SLO, failover, rollback, or freshness guarantee.
- No cooperative external CDC barrier, persisted snapshot, or handler 0-RPC.
- P7 signed zones fall back; no signed-proof index exists. CDC uses an external
  `mysqlbinlog` and re-fetches from the last applied GTID.
- Online signing is memory-only, NSEC-only, and operator-restart driven; no
  handler/SQL signing, NSEC3 online proofs, automatic rollover rebuilds, or
  independent resolver conformance.
- No dedicated DNSSEC proof index.
- CNAME/DNAME chains are not chased.
- `ANY` is not RFC 8482-minimised.
- One memory zone per server process.
- SQL reference is not a production fallback.
- No recursion, AXFR/IXFR, NOTIFY, UPDATE, TSIG, or admin API.
- No cache or query admission control; per-packet UDP tasks are unbounded.
- Without the optional reverse-name index, unique NXDOMAIN/ENT checks fall back
  to a `records.domain_id` scan. Without `records.nametype_index`, record
  discovery falls back to a full-zone `domain_id` scan.
- PowerDNS call-graph, 10M-record, full-mysqld sanitizer, 1h/72h soak, and
  coverage-guided fuzz evidence are not complete.
- Remote CI, legal/license review, dependency/license audit, SBOM/provenance,
  and release automation are not complete.

## 14. Source map

| Area | Main implementation |
|---|---|
| Process/backend selection | `crates/auth-server/src/main.rs` |
| UDP/TCP/EDNS/truncation | `crates/auth-transport/src/lib.rs` |
| Pure resolution policy | `crates/auth-engine/src/lib.rs` |
| Storage contract/memory/DNSSEC facts | `crates/auth-storage/src/lib.rs` |
| SQL reference adapter | `crates/auth-storage/src/sql.rs` |
| DNSSEC readiness/online signing | `crates/auth-dnssec/src/lib.rs`, `service.rs`, `signing.rs` |
| Handler frame/payload | `crates/handler-protocol/src/lib.rs`, `resolve.rs` |
| Handler UDS client | `crates/handler-client/src/lib.rs` |
| P7 snapshot/publication | `crates/name-index/src/lib.rs`, `crates/p7-cdc/src` |
| C++ plugin/threads | `mysql-plugin/adapter/src/plugin.cc` |
| C++ MySQL reads | `mysql-plugin/adapter/src/mysql_reader.cc` |
| C++ resolver/proofs | `mysql-plugin/adapter/src/resolver.cc` |
| C++ RDATA/NSEC helpers | `mysql-plugin/adapter/src/wire.cc` |
| Schema/fixtures | `deploy/mysql/init/`, `deploy/pdns/` |
| Compose topology | `deploy/docker-compose.yml` |
| Benchmark/evidence tooling | `tools/`, `docs/profiling/` |

## 15. Related documents

- `docs/TODO.md`
- `docs/adr/0001-p0-version-pin.md`
- `docs/adr/0003-handler-rpc-and-client.md`
- `docs/adr/0005-p3-cpp-handler-adapter.md`
- `docs/adr/0006-p4-candidate-index.md`
- `docs/adr/0007-p4-reverse-name-index.md`
- `docs/adr/0008-p5-presigned-dnssec.md`
- `docs/adr/0009-p7-name-index.md`
- `docs/profiling/p3-cpp-handler-adapter.md`
- `docs/profiling/p4-candidate-index.md`
- `docs/profiling/p6-hardening.md`

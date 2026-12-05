# ADR 0001: P0 version pin and feasibility gates

Status: Accepted (historical P0 gates; P0 probe removed after P3 superseded it; P3/P4/P5 presigned runtime completed)

## Context

Design v4 requires P0 to verify the `domain` API and the MySQL handler plugin
before committing to the Handler fast path. The current development host is
macOS and does not provide a MySQL source tree or PowerDNS reference build.

## Decision

- Pin `domain = 0.13.1` with the `zonefile` and `ring` features. MSRV is
  1.87. The `ring` feature provides the shared NSEC3/crypto provider used by
  P5; see ADR 0008.
- Pin Rust 1.95.0 for this repository.
- Build the Rust data plane in the order required by design section 17:
  contract tests -> memory engine -> SQL reference -> handler integration.
- The historical MySQL handler build gate passed on MySQL 8.4.13 with a
  standalone P0 DAEMON probe. That probe and the `make p0-spike` target were
  removed after the P3 adapter superseded them. A built-in module is not
  required for API access.
- P3 later exercised the worker-owned THD, table open, index cursor, MDL,
  transaction, and consistent-snapshot paths and implemented the
  `RESOLVE_CONTEXT` facts path. See ADR 0005 and
  `docs/profiling/p3-cpp-handler-adapter.md`.

## Evidence

`domain` gates exercised by a throwaway executable and by this workspace:

- `Name::from_str`, `make_canonical`, `ends_with`, `iter_suffixes`, `parent`
- `Message::from_octets`, question/answer section iteration, `msg.opt()`
- `MessageBuilder` question/answer/authority/additional, `set_push_limit`
- EDNS OPT read/write (`udp_payload_size`, `version`, `dnssec_ok`, `OptRcode`)
- zonefile parsing (`Zonefile`, `Entry::Record`) including TXT/CNAME/MX/SOA
- RFC 3597 unknown RDATA is representable via `ZoneRecordData::Unknown`

Historical MySQL 8.4.13 plugin evidence (the P0 probe code and command were
removed; the record remains in `docs/profiling/p0-mysql-plugin-spike.md`):

- Dynamic `MYSQL_DAEMON_PLUGIN` builds from the 8.4.13 source tarball and loads
  into the official 8.4.13 image (`PLUGIN_STATUS=ACTIVE`).
- `THD`, `handler`, `MDL_request`, `trans_begin`,
  `ha_start_consistent_snapshot`, `ha_index_read_map`, and
  `ha_index_next_same` are exported by `mysqld` and resolve at load time.
- The probe executes `MDL_request::init_with_source` at runtime.
- The source tarball checksum is pinned in `mysql-plugin/adapter/Dockerfile`
  and `versions.lock` for the current adapter build.

## Open gates

- PowerDNS 5.x baseline profiling.
- Collation and `content`/`prio` conversion fixtures from a real schema.
- Full-mysqld+plugin ASan/UBSan, 10M-record, and soak testing (P6 work).
- PowerDNS call-graph/source-counter baseline (profiling remains incomplete).

P3 completed the handler runtime gate and P4 added candidate-name index seeks,
the optional ADR 0007 reverse-name suffix index, and aggregate metrics. The
handler path is used by `auth-server --handler-socket`, and the
`RESOLVE_CONTEXT` schema is implemented by both Rust and C++.

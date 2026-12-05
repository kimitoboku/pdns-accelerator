# ADR 0003: Handler RPC schema and UDS client

Status: Accepted (Rust client and C++ adapter implemented)

## Context

The data plane needs a bounded contract to the MySQL handler adapter.
The contract must be independent of MySQL C++ ABI and testable without MySQL.

## Decision

Frame (network byte order):

```text
magic u32 "PDNS" | version u16 | opcode u16 | request_id u64 | payload_len u32 | payload
```

Opcodes: `HELLO=1`, `PING=2`, `RESOLVE_CONTEXT=3`.
Response payload starts with `Status u16`: `OK`, `NOT_AUTHORITATIVE`,
`INVALID`, `OVERLOADED`, `DEADLINE`, `INTERNAL`, `SCHEMA_MISMATCH`.
`OK` carries exactly one `ResolutionContext`; `NOT_AUTHORITATIVE` carries none.

`RESOLVE_CONTEXT` request: `qname` (u16 length + uncompressed wire name),
`qtype u16`, `qclass u16`, flags u8 (DO), deadline_ms u32.

`RESOLVE_CONTEXT` response: all names are u16-length-prefixed uncompressed wire
names; RDATA is `rtype u16 | rdlen u16 | canonical uncompressed RDATA`.
Counts are bounded before allocation (`RR/query 1024`, `RRsets 1024`,
`types 256`), and frame size is bounded by request 4 KiB / response 4 MiB.

The Rust client keeps one in-flight request per UDS slot. A timeout, partial
frame, protocol violation, or I/O error discards the connection; the next
request reconnects and performs HELLO. HELLO is validated on every connect,
including a lazy reconnect. Reconnect, HELLO, and the request share the query
deadline, so a hung adapter cannot exceed it. `OK`/`NOT_AUTHORITATIVE`
responses keep the connection. `schema mismatch` maps to a readiness-relevant
storage error.

Fault tests in `handler-client` cover disconnect, partial frame, protocol
violation, timeout, HELLO validation on reconnect, and shutdown/restart
recovery. The live P3/P4 suite also covers DB restart, concurrent DDL,
concurrent-update snapshot, queue saturation, and deadline behavior.

Golden vectors live in `handler-protocol` tests. The C++ adapter in
`mysql-plugin/adapter` reproduces them and is used by
`auth-server --handler-socket`.

## Consequences

- `auth-server` can now run against memory or a handler UDS endpoint.
- No MySQL symbol, THD, MDL, or transaction API is assumed by the Rust side.
- The P0 MySQL build/load gate is passed (dynamic plugin on 8.4.13) and the P3
  C++ adapter implements the runtime THD/cursor/MDL lifecycle, consistent
  snapshot, bounded UDS service, and live fault suite. SQL reference comparison
  remains a separate adapter.
- P4 adds suffix-candidate zone discovery, candidate-name record seeks, and
  the ADR 0007 reverse-name suffix index for descendant/ENT checks. The safe
  `records.domain_id` fallback remains for schemas without that migration.
  See ADR 0005, ADR 0006, ADR 0007, and the P3/P4 profiling records.

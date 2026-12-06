# Architecture decision records

Accepted decisions for this repository. An ADR is required for changes to the
handler protocol, schema assumptions/migrations, DNSSEC mode, storage
publication contract, or any decision that is expensive to reverse.

| ADR | Decision | Status |
|---|---|---|
| [0001](0001-p0-version-pin.md) | P0 version pin and feasibility gates | Accepted (P0 probe removed; pin retained) |
| [0002](0002-p1-memory-engine.md) | P1/P2 memory engine slice | Accepted |
| [0003](0003-handler-rpc-and-client.md) | Handler RPC schema and UDS client | Accepted |
| [0004](0004-sql-reference-adapter.md) | SQL reference adapter | Accepted (reference only) |
| [0005](0005-p3-cpp-handler-adapter.md) | P3 C++ MySQL handler adapter | Accepted (P3 complete) |
| [0006](0006-p4-candidate-index.md) | P4 candidate-name index seeks and metrics | Accepted |
| [0007](0007-p4-reverse-name-index.md) | P4 reverse-name suffix index | Accepted (optional migration) |
| [0008](0008-p5-presigned-dnssec.md) | P5 presigned DNSSEC serving | Accepted (online signing gated) |
| [0009](0009-p7-name-index.md) | P7 immutable name index and publication | Accepted (core + ADR 0011 CDC serving; 0-RPC deferred) |
| [0010](0010-p5-online-signing-boundary.md) | P5 online-signing key boundary and signing model | Accepted (memory/NSEC serving slice implemented; handler/SQL and NSEC3 open) |
| [0011](0011-p7-cdc-publication-contract.md) | P7 snapshot, CDC, and publication contract | Accepted (continuous CDC/serving implemented; external barrier/persisted snapshot/signed proof index/0-RPC open) |

## Conventions

- Number sequentially: `NNNN-short-slug.md`.
- State the status in the first lines: Proposed, Accepted, Superseded, or
  Rejected, with the scope/limits in parentheses.
- Record context, decision, consequences, alternatives, and verification.
- Do not rewrite an accepted decision to match later behavior. Add a new ADR
  that supersedes it and link both directions.
- The handler protocol schema also requires updated golden vectors and a
  matching C++ implementation; see `AGENTS.md`.
- Roadmap status stays in `docs/TODO.md`; ADRs record decisions, not promises.

## Open decisions tracked elsewhere

- Distribution/license model for the MySQL plugin (external review, tracked in
  `docs/TODO.md`).
- A secret-transport design for database-resident keys, if the out-of-band key
  export from ADR 0010 proves impractical.
- A signed-zone proof index and a future 0-RPC status contract, if ADR 0011's
  deferred handler fast path is revisited.

# ADR 0002: P1/P2 memory engine slice

Status: Accepted

## Context

The design requires correctness before optimization. The first vertical slice
must exercise the storage contract, pure resolution, and transports without a
database or the C++ handler.

## Decision

- `auth-storage` defines owned domain types, `QueryContext`, `ResolutionContext`,
  `NameFacts`, and the `AuthoritativeStorage` future-returning trait.
- `MemoryStorage` implements zone selection, ENT derivation, delegation/glue,
  DNAME, and wildcard facts from zonefile input.
- `auth-engine` is pure and returns a `ResponsePlan`. RCODE/AA/section choices
  live in the engine, not the backend.
- `auth-transport` delegates wire handling to `domain`, validates requests, and
  enforces EDNS/truncation limits.
- Signed zones are refused (`SERVFAIL`) until P5 rather than served unsigned.
- CNAME chasing is not performed yet. The server returns the CNAME RRset; any
  bounded in-server chain remains future hardening, not a P4 requirement.

## Consequences

- P1/P2 tests can run on any host with Rust.
- SQL reference and handler RPC were implemented as independent follow-up milestones.
- The current ANY policy returns all RRsets at the name. RFC 8482 minimal
  answers are a production policy decision for a later ADR.

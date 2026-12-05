# pdns-accelerator roadmap and TODO

Status date: 2026-12-06

This file is the authoritative remaining-work plan. `README.md` describes the
current state; `docs/profiling/p6-hardening.md` holds benchmark/fuzz/soak
evidence and deferred measurement items; ADRs hold accepted decisions.

Initial OSS hygiene files (licenses, NOTICE/THIRD_PARTY, SECURITY, CONTRIBUTING,
CoC, CHANGELOG, templates, toolchain pin) now exist. Legal review, remote CI,
dependency-license audit, SBOM/provenance, and release automation are still
open; file existence is not an OSS release.

## Current baseline

Implemented and locally verified:

- P1/P2 transport facade, pure engine, memory backend.
- P3 C++ MySQL handler adapter: persistent UDS, worker-owned THD, consistent
  snapshot, bounded materialization, live differential/fault suite.
- P4 candidate-name index seeks, optional ADR 0007 reverse-name index,
  aggregate metrics, large-zone/matrix/evidence harnesses.
- P5 presigned DNSSEC: RRSIG attachment, NSEC/NSEC3 proof selection, DO
  handling, fail-closed signed serving, SQL/C++ live signed differentials.
- P7 Name Index core: immutable full-build snapshot, reversed-label lookup,
  explicit generation publication, `IndexedStorage` fallback policies, and
  `auth-server --name-index` for the memory backend.
- 5-repetition 1M-record evidence, quick matrix, SQL statement baseline,
  C++ golden/ASan, handler fault suite, fuzz harness/seed corpus, local
  CI-equivalent check.

Not implemented or not yet evidenced:

- Online DNSSEC signing/key loading/signature cache/rollover.
- MySQL CDC/GTID handoff, automatic publication barriers, handler 0-RPC.
- PowerDNS call-graph profile, 10M-record run, cold/warm/full matrix,
  coverage-guided fuzz campaign, 1h/72h soak, full-mysqld sanitizer.
- GitHub Actions remote execution and OSS publication gates.

Do not convert any item below into a claim until its verification command has
actually been run and its evidence is recorded.

## Milestones

| ID | Milestone | Exit gate |
|---|---|---|
| M0 | P5 completion | Online signing, DNSSEC conformance, and key/cache/rollover tests pass; docs updated. |
| M1 | P7 completion | Gap-free MySQL CDC/publication and handler 0-RPC are proven, or explicitly rejected by ADR. |
| M2 | P6 production evidence | 10M/call-graph/sanitizer/soak/fuzz/GitHub CI evidence exists on the target platform. |
| M3 | OSS public readiness | Legal, license, security, docs, CI, and release gates in this file pass. |
| M4 | Production readiness | Operational SLO, rollback, freshness, security review, and load evidence are accepted. |

M3 does not require M0/M1/M2 to be feature-complete if the public release is
explicitly labelled experimental and the limitations are documented. It does
require the legal/license gate to pass before any binary or source release.

## M0: P5 completion

### Online signing and keys

- [ ] Decide and record the key boundary in an ADR: whether online signing lives
      in the Rust engine, `auth-storage`, or the C++ adapter. Do not leak key
      material through the handler protocol without a reviewed secret path.
- [ ] Parse PowerDNS `cryptokeys.content` (ISC private-key format) using the
      verified `domain` DNSSEC API; support only reviewed algorithms.
- [ ] Honour `cryptokeys.active`/`published`, key flags, algorithm, and zone
      binding; reject unsupported or inconsistent keys.
- [ ] Implement bounded signature cache keyed by zone generation, key tag,
      algorithm, RRset canonical bytes, inception, and expiration.
- [ ] Implement KSK/ZSK rollover and pre-publication/retirement behavior.
- [ ] Define secret handling: no QNAME/RDATA/key logging, redacted errors,
      zeroization/evaluation if a secret-handling crate is added.
- [ ] Keep `OnlineSigning` fail-closed until all of the above exist.

### DNSSEC conformance

- [ ] Validate positive, NODATA, NXDOMAIN, wildcard, delegation, DS-at-cut, and
      DNAME responses with independent validating resolvers (BIND/Unbound/Knot).
- [ ] Add NSEC3 Opt-Out fixtures and DS-absence/delegation proofs.
- [ ] Verify `NSEC3PARAM`, `NSEC3NARROW`, `PRESIGNED`, and other PowerDNS
      metadata semantics.
- [ ] Verify DO=0 explicit DNSSEC RR queries and DO=1 responses byte-for-byte
      against conformance fixtures.
- [ ] Verify signature cache invalidation at generation/key rollover and on
      restart.
- [ ] Measure signing/hash latency and cache hit/eviction without labels that
      contain QNAME/source data.

## M1: P7 completion

### Snapshot source and rebuild

- [ ] Add a bounded full-snapshot builder from the SQL reference adapter and/or
      handler path; record source generation and build time.
- [ ] Decide whether full builds scan all zones or use a control-plane export;
      do not add an unbounded per-query scan.
- [ ] Measure snapshot memory, rebuild peak memory (double buffer), and rebuild
      duration for 1M/10M names.
- [ ] Add restart/resync behavior and reject stale/corrupt snapshots.

### CDC and publication contract

- [ ] Define the MySQL CDC/GTID contract in an ADR: binlog position, transaction
      grouping, gap detection, schema-change handling, and generation binding.
- [ ] Implement gap-free handoff from full build to CDC.
- [ ] Implement atomic publication with a DB commit/publication barrier when
      immediate consistency is required.
- [ ] Detect external SQL writers that can bypass the barrier; disable the
      authoritative fast path when freshness cannot be proven.
- [ ] Disable the snapshot fast path on CDC lag, gap, schema change, or
      unsupported data, and return to the DB path.
- [ ] Add generation/staleness metrics and readiness checks.

### Fast path and proofs

- [ ] Add a signed-zone proof index, or keep signed zones `Unavailable` and
      document that limitation; do not serve unsigned proofs.
- [ ] Wire the snapshot into the handler/SQL path and prove 0 RPC for an
      explicitly published generation.
- [ ] Add differential tests across publication boundaries and concurrent
      updates: no answer may mix facts from two generations.
- [ ] Benchmark 0-RPC vs handler path and record CPU, memory, RPC/query, and
      p50/p99/p999 without claiming production performance.
- [ ] Document operator rollout, rollback, resync, and emergency DB fallback.

## M2: P6 production evidence

- [ ] Run 10M-record 5-repetition measurements on fixed Linux hardware.
- [ ] Run cold/warm cache, deep-label, full matrix, and mixed workloads.
- [ ] Capture PowerDNS 5.x call-graph/source counters (perf/eBPF or source
      instrumentation), not just SQL statement counts.
- [ ] Build and run full-mysqld+plugin ASan/UBSan; keep C++ core/golden ASan.
- [ ] Run `make soak-1h` and record evidence.
- [ ] Run a coverage-guided fuzz campaign with cargo-fuzz/nightly and record
      corpus/crash triage.
- [ ] Run the GitHub Actions workflow on a real remote, then enable branch
      protection.
- [ ] Execute a 72h soak only when the shorter runs are stable.
- [ ] Add raw results under `docs/profiling/results/<timestamp>/`; do not edit a
      captured result directory.

## M3: OSS public readiness

### Legal and licensing (blocking)

- [ ] Legal review of distributing a dynamic MySQL server plugin and any MySQL
      source-derived binary; document GPL implications and distribution model.
- [ ] Review PowerDNS schema/image/seed licensing and attribution.
- [x] Add root `LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`, and third-party
      notices; reconcile with `Cargo.toml` `MIT OR Apache-2.0`.
- [ ] Run a dependency/license audit (`cargo-deny` or equivalent) and add it to
      CI.
- [ ] Decide whether the C++ plugin is in this repository, a separate
      distribution, or not shipped as a binary until legal sign-off.

### Security and source hygiene

- [x] Add `SECURITY.md`: supported versions, vulnerability reporting, threat
      model, and an explicit "not production-ready" statement.
- [ ] Scan for secrets/private URLs/keys; remove `.DS_Store` and other local
      artifacts from the repository.
- [ ] Audit logging/metrics for QNAME, source IP, keys, and RDATA leakage.
- [x] Add Dependabot and a documented dependency-update policy.
- [ ] Add SBOM/provenance generation for release artifacts.

### Documentation and community

- [x] Add `CONTRIBUTING.md` with build/test commands, ADR/commit expectations,
      and the no-false-claims rule.
- [x] Add `CODE_OF_CONDUCT.md`, issue templates, and pull-request template.
- [x] Add an architecture page (`docs/architecture.md`) with current
      components, runtime modes, data flows, and limitations.
- [ ] Add deployment, operations, rollback, and limitations pages; link ADRs
      and current status from each page.
- [ ] Add an ADR index and a short "what is experimental" page.
- [ ] Add benchmark methodology and clearly separate smoke data, evidence, and
      production claims.
- [ ] Define maintainers, support expectations, release cadence, and versioning
      (0.x experimental is acceptable if labelled).

### CI and release

- [ ] Run `make ci-check` on GitHub, plus SQL-feature/differential service,
      C++ golden/ASan, fuzz-check, compose config, and cargo-deny.
- [ ] Add a Rust MSRV job (1.87) and stable/current toolchain coverage.
- [ ] Add a release workflow: tag, changelog, checksums, signed image/artifact,
      Docker image publishing, and provenance attestation.
- [x] Add `CHANGELOG.md` and release notes that state the experimental status,
      deferred items, and known limitations.
- [ ] Verify reproducibility of the MySQL source pin, Cargo lockfile, and
      container builds.
- [ ] Review GitHub repository metadata, description, topics, and license
      display before public announcement.

### OSS release gate

Do not announce an OSS release until all are true:

- [ ] Legal/license review signed off.
- [x] `LICENSE-*`, `NOTICE`, `SECURITY.md`, `CONTRIBUTING.md`, and
      `CODE_OF_CONDUCT.md` exist.
- [ ] Remote CI is green (including SQL/C++/fuzz/compose).
- [ ] No secrets, private keys, or private URLs in the tree.
- [ ] Release artifact has checksums/provenance and a rollback note.
- [ ] README and docs state experimental status and deferred work without
      claiming production readiness.
- [x] Issue/PR templates and an explicit support path (`SUPPORT.md`) exist.

## M4: Production readiness (after OSS)

- [ ] Define SLOs, error budgets, capacity model, and on-call/runbook ownership.
- [ ] Prove replica freshness, snapshot publication, rollback, and failover.
- [ ] Complete an external security review and dependency-risk review.
- [ ] Run sustained production-like load/soak on the target platform.
- [ ] Decide whether `OnlineSigning`, P7 0-RPC, and SQL fallback are supported
      production paths or explicitly unsupported.

## Cross-cutting invariants

- [ ] `auth-engine` remains pure; storage returns facts, engine decides RCODE/AA/TC/sections.
- [ ] `auth-transport` keeps using `domain` for wire parsing/building.
- [ ] The handler protocol remains the only Rust/C++ boundary.
- [ ] Storage/backend failure becomes `SERVFAIL`, never `NXDOMAIN`.
- [ ] Signed zones are never served unsigned; online signing stays fail-closed.
- [ ] No `unsafe` code in Rust crates.
- [ ] No QNAME/source/RDATA/key logging.
- [ ] Any schema, DNSSEC-mode, handler-protocol, or publication-contract change
      gets an ADR and updated golden/differential tests.
- [ ] Update `README.md`, `AGENTS.md`, `docs/TODO.md`, and the relevant ADR when
      behavior or status changes.

## Immediate priority

1. Start the M3 legal/license review, especially the MySQL plugin distribution
   question. This is the largest OSS publication blocker.
2. Complete the remaining OSS hygiene/CI items: legal review, remote CI,
   dependency-license audit, SBOM/provenance, and release automation.
3. Record an ADR for the P5 online-signing key boundary, then implement the
   smallest fail-closed key/cache slice.
4. Record an ADR for P7 CDC/publication semantics before writing CDC code.
5. Schedule the Linux 10M/call-graph/sanitizer/soak runs once the above design
   decisions are stable.

# pdns-accelerator roadmap and TODO

Status date: 2026-12-06

This file is the authoritative remaining-work plan. `README.md` describes the
current state; `docs/profiling/p6-hardening.md` holds benchmark/fuzz/soak
evidence and deferred measurement items; ADRs hold accepted decisions.

Initial OSS hygiene files (licenses, NOTICE/THIRD_PARTY, SECURITY, CONTRIBUTING,
CoC, CHANGELOG, templates, toolchain pin) now exist. The expanded remote CI run,
SBOM/provenance, and release automation are still open; the legal/license review
is deferred by the owner for now. File existence is not an OSS release.

## Current baseline

Implemented and locally verified:

- P1/P2 transport facade, pure engine, memory backend.
- P3 C++ MySQL handler adapter: persistent UDS, worker-owned THD, consistent
  snapshot, bounded materialization, live differential/fault suite.
- P4 candidate-name index seeks, optional ADR 0007 reverse-name index,
  aggregate metrics, large-zone/matrix/evidence harnesses.
- P5 presigned DNSSEC: RRSIG attachment, NSEC/NSEC3 proof selection, DO
  handling, fail-closed signed serving, SQL/C++ live signed differentials.
  A memory-only online-signing slice loads the ADR 0010 key bundle, builds the
  signing context, serves positive/NSEC-negative answers through a bounded
  signature cache, and stays `SERVFAIL` for handler/SQL, NSEC3 online proofs,
  and strict delegation referrals.
- P7 Name Index core: immutable full-build snapshot, reversed-label lookup,
  explicit generation publication, `IndexedStorage` fallback policies, and
  `auth-server --name-index` for the memory backend.
- P7 MySQL 8.4.13 GTID/binlog spike: API names, privileges, ROW/FULL event
  shapes, generated-column behavior, DDL events, and retention failure modes
  verified in `docs/profiling/p7-mysql-gtid-spike.md`.
- P7 CDC control plane and one-shot transport: GTID set, schema fingerprint,
  consistent snapshot, ordered idempotent applier, publication gate, and
  `mysqlbinlog`/`mysql_common` batch transport with MySQL 8.4.13 integration
  tests. Continuous tailing and serving publication are not wired.
- 5-repetition 1M-record evidence, quick matrix, SQL statement baseline,
  C++ golden/ASan, handler fault suite, fuzz harness/seed corpus, local
  CI-equivalent check.

Not implemented or not yet evidenced:

- Online signing beyond the memory/NSEC slice: handler/SQL signing contexts,
  NSEC3 online proofs, automatic rollover rebuilds, and resolver conformance.
- MySQL CDC/GTID handoff, automatic publication barriers, and handler 0-RPC
  (0-RPC is explicitly deferred by ADR 0011).
- PowerDNS call-graph profile, 10M-record run, cold/warm/full matrix,
  coverage-guided fuzz campaign, 1h/72h soak, full-mysqld sanitizer.
- GitHub Actions remote execution of the full CI matrix and OSS publication
  gates.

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

- [x] Decide and record the key boundary in an ADR: whether online signing lives
      in the Rust engine, `auth-storage`, or the C++ adapter. Do not leak key
      material through the handler protocol without a reviewed secret path.
      Recorded in ADR 0010: signing stays in `auth-dnssec`, keys are loaded by
      the control plane, and no key material crosses the handler protocol.
- [x] Parse PowerDNS `cryptokeys.content` (ISC private-key format) using the
      verified `domain` DNSSEC API; support only reviewed algorithms. ADR 0010
      limits v1 to ECDSAP256SHA256 and ED25519; the bundle loader validates and
      builds the DNSKEY RRset. Memory serving is wired; handler/SQL serving is
      still disabled.
- [x] Honour `cryptokeys.active`/`published`, key flags, algorithm, and zone
      binding; reject unsupported or inconsistent keys.
- [x] Implement bounded signature cache keyed by zone generation, key tag,
      algorithm, RRset canonical bytes, inception, and expiration.
- [ ] Implement the per-generation `SigningContext`, per-query signer, and
      NSEC/NSEC3 proof source (ADR 0010). The context, signer, and NSEC proofs
      are wired for the memory backend; NSEC3 online proofs remain open.
- [ ] Implement KSK/ZSK rollover and pre-publication/retirement behavior. The
      loader selects active SEP/non-SEP roles and key-set replacement clears the
      cache; automatic timing/rebuild policy is still open.
- [x] Define secret handling: no QNAME/RDATA/key logging, redacted errors,
      secrecy-backed key bytes, `0600` private files, and no symlinks.
- [x] Keep `OnlineSigning` fail-closed: memory/NSEC serving is explicit via
      `--dnssec-key-bundle`; missing keys, unsupported proofs, handler/SQL, and
      all signing errors remain `SERVFAIL`.

### DNSSEC conformance

- [x] Validate positive, NODATA, NXDOMAIN, wildcard, delegation, DS-at-cut, and
      DNAME responses with independent validating resolvers (BIND delv, Unbound,
      and ldns drill). Local evidence and the rerun harness are in
      `docs/profiling/p5-dnssec-conformance.md` and
      `tools/dnssec_conformance.sh`.
- [x] Run independent-validator conformance for the memory NSEC online-signing
      slice (`--dnssec-key-bundle`), including DO=0/1, DNSKEY/RRSIG/NSEC,
      NODATA/ENT/NXDOMAIN/wildcard/DNAME, and fail-closed controls. See
      `docs/profiling/p5-online-conformance.md` (38 online cases; 116 total).
- [ ] Repeat the validator matrix with a Knot validating resolver and a
      recursive resolver that follows referrals end-to-end. The current BIND
      `delv` and Unbound runs are forwarder-style and the referral response is
      checked structurally, not followed to the child server.
- [ ] Add NSEC3 Opt-Out fixtures and DS-absence/delegation proofs.
- [ ] Verify `NSEC3PARAM`, `NSEC3NARROW`, `PRESIGNED`, and other PowerDNS
      metadata semantics.
- [ ] Verify DO=0 explicit DNSSEC RR queries and DO=1 responses byte-for-byte
      against conformance fixtures.
- [ ] Verify signature cache invalidation at generation/key rollover and on
      restart.
- [ ] Measure signing/hash latency and cache hit/eviction without labels that
      contain QNAME/source data.
- [ ] Add independent-validator coverage for handler/SQL online signing once
      those paths exist.

## M1: P7 completion

### Snapshot source and rebuild

- [x] Add a bounded full-snapshot builder from a dedicated read-only SQL
      connection (not the per-query handler protocol); record source generation
      and build time. Implemented in `p7-cdc` with bounds and GTID anchoring.
- [x] Decide whether full builds scan all zones or use a control-plane export;
      do not add an unbounded per-query scan. `p7-cdc` scans `domains`/`records`
      on a dedicated control-plane connection with explicit bounds.
- [ ] Measure snapshot memory, rebuild peak memory (double buffer), and rebuild
      duration for 1M/10M names.
- [ ] Add restart/resync behavior and reject stale/corrupt snapshots beyond the
      in-memory metadata validation.

### CDC and publication contract

- [x] Define the MySQL CDC/GTID contract in an ADR: binlog position, transaction
      grouping, gap detection, schema-change handling, and generation binding.
      Recorded in ADR 0011; a MySQL 8.4.13 API/privilege spike is required
      before implementation.
- [x] Verify the MySQL 8.4.13 GTID/binlog APIs, privileges, event shapes, and
      retention behavior; see `docs/profiling/p7-mysql-gtid-spike.md`.
- [x] Implement the one-shot MySQL binlog transport (`mysqlbinlog` raw files +
      `mysql_common` parser) with GTID/transaction/DDL/gap decoding and an
      integration test.
- [ ] Implement gap-free handoff from full build to CDC, including continuous
      tailing and serving publication. Snapshot/applier/publication gate and
      one-shot transport exist in `p7-cdc`; they are not wired into the server.
- [x] Implement the atomic publication gate: GTID coverage, schema fingerprint,
      source/P0 match, and a strictly newer generation before the swap.
- [ ] Require writer quiescence or an external barrier when immediate consistency
      is required (ADR 0011).
- [ ] Add configuration and schema checks for binlog-bypassing writes; document
      that complete detection is not possible (ADR 0011).
- [ ] Disable the snapshot fast path on CDC lag, gap, schema change, or
      unsupported data, and return to the DB path.
- [ ] Add generation/staleness metrics and readiness checks.

### Fast path and proofs

- [ ] Add a signed-zone proof index, or keep signed zones `Unavailable` and
      document that limitation; do not serve unsigned proofs.
- [x] Explicitly defer handler 0-RPC (ADR 0011); the handler remains the
      authoritative MySQL path. Revisit with a new ADR after CDC, a signed proof
      index, and benchmark evidence.
- [ ] Add differential tests across publication boundaries and concurrent
      updates: no answer may mix facts from two generations.
- [ ] Benchmark snapshot-backed serving versus the handler path only if 0-RPC is
      revisited; record CPU, memory, RPC/query, and p50/p99/p999 without claiming
      production performance.
- [ ] Document operator rollout, rollback, resync, and emergency DB fallback.

## M2: P6 production evidence

- [ ] Run 10M-record 5-repetition measurements on fixed Linux hardware.
- [x] Capture a one-host saturation comparison of PowerDNS gmysql, memory,
      P7 name index, SQL reference, and the C++ handler across 1-1000 zones,
      1k-1M records/zone, and 0-100% NXDOMAIN (`docs/profiling/p6-backend-benchmark.md`).
      This is not a 10M, fixed-rate-latency, or production-hardware result.
- [ ] Run cold/warm cache, deep-label, full matrix, and fixed-rate latency
      workloads.
- [ ] Capture PowerDNS 5.x call-graph/source counters (perf/eBPF or source
      instrumentation), not just SQL statement counts.
- [ ] Build and run full-mysqld+plugin ASan/UBSan; keep C++ core/golden ASan.
- [ ] Run `make soak-1h` and record evidence.
- [ ] Run a coverage-guided fuzz campaign with cargo-fuzz/nightly and record
      corpus/crash triage.
- [x] Run the existing CI workflow on GitHub (`main` run `47537585083`,
      2026-12-05, success).
- [ ] Extend remote CI to the SQL differential, C++ golden/ASan, and
      dependency-license jobs, then enable branch protection.
- [ ] Execute a 72h soak only when the shorter runs are stable.
- [ ] Add raw results under `docs/profiling/results/<timestamp>/`; do not edit a
      captured result directory.

## M3: OSS public readiness

### Legal and licensing (blocking)

- [ ] Legal review of distributing a dynamic MySQL server plugin and any MySQL
      source-derived binary; document GPL implications and distribution model.
      An internal review package is kept locally and is not published; external
      sign-off is still pending.
- [x] Prepare an internal review package: artifact inventory, distribution
      options, interim policy, and counsel questions.
- [ ] Review PowerDNS schema/image/seed licensing and attribution.
- [x] Add root `LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`, and third-party
      notices; reconcile with `Cargo.toml` `MIT OR Apache-2.0`.
- [x] Run a dependency/license audit (`cargo-deny` or equivalent) and add it to
      CI. Root and fuzz workspaces pass; CI runs both.
- [ ] Decide whether the C++ plugin is in this repository, a separate
      distribution, or not shipped as a binary until legal sign-off.

### Security and source hygiene

- [x] Add `SECURITY.md`: supported versions, vulnerability reporting, threat
      model, and an explicit "not production-ready" statement.
- [x] Scan for secrets/private URLs/keys; remove `.DS_Store` and other local
      artifacts from the repository. `gitleaks` is clean on history and the
      working tree; CI runs a secret-scan job.
- [x] Audit logging/metrics for QNAME, source IP, keys, and RDATA leakage.
      Removed the TCP peer-IP debug field; handler metrics stay aggregate-only.
- [x] Add Dependabot and a documented dependency-update policy.
- [ ] Add SBOM/provenance generation for release artifacts.

### Documentation and community

- [x] Add `CONTRIBUTING.md` with build/test commands, ADR/commit expectations,
      and the no-false-claims rule.
- [x] Add `CODE_OF_CONDUCT.md`, issue templates, and pull-request template.
- [x] Add an architecture page (`docs/architecture.md`) with current
      components, runtime modes, data flows, and limitations.
- [x] Add deployment, operations, rollback, and limitations pages; link ADRs
      and current status from each page (`docs/operations.md`,
      `docs/limitations.md`).
- [x] Add an ADR index (`docs/adr/README.md`) and a short "what is
      experimental" page (`docs/limitations.md`).
- [x] Add benchmark methodology and clearly separate smoke data, evidence, and
      production claims (`docs/benchmarking.md`).
- [x] Define maintainers, support expectations, release cadence, and versioning
      (0.x experimental is acceptable if labelled) in `docs/project.md`.

### CI and release

- [x] Run the `make ci-check`-equivalent steps (fmt, clippy, tests, SQL
      clippy, fuzz check, compose config) on GitHub.
- [x] Add SQL differential service, C++ golden/ASan, and cargo-deny jobs to the
      workflow.
- [ ] Run the expanded workflow remotely and confirm all new jobs are green.
- [x] Add a Rust MSRV job (1.87, plus 1.89 for the SQL feature).
- [ ] Add a stable-channel toolchain job; the pinned current toolchain (1.95)
      is already tested.
- [ ] Add a release workflow: tag, changelog, checksums, signed image/artifact,
      Docker image publishing, and provenance attestation.
- [x] Add `CHANGELOG.md` and release notes that state the experimental status,
      deferred items, and known limitations.
- [ ] Verify reproducibility of the MySQL source pin, Cargo lockfile, and
      container builds.
- [ ] Review GitHub repository metadata, description, topics, and license
      display before public announcement. Current state: repository is public,
      description/topics are empty, and GitHub shows Apache-2.0 only rather
      than `MIT OR Apache-2.0`.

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

1. The legal/license review is deferred by the owner for now. Keep the plugin
   binary and handler image unpublished and revisit the review before any
   release; the M3 gate remains open.
2. Finish the OSS hygiene/CI items: first remote run of the expanded workflow,
   SBOM/provenance, and release automation.
3. Continue ADR 0010 beyond the memory/NSEC slice: handler/SQL signing contexts,
   NSEC3 online proofs, delegation-referral proofs, automatic rollover
   rebuilds, and resolver conformance.
4. Implement the full-build/CDC handoff per ADR 0011 using the verified
   8.4.13 spike; keep the fast path opt-in and 0-RPC deferred.
5. Schedule the Linux 10M/call-graph/sanitizer/soak runs once the above design
   decisions are stable.

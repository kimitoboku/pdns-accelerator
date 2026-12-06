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
- P7 CDC control plane and serving publication: GTID set, schema fingerprint,
  consistent snapshot, ordered idempotent applier, publication gate,
  `mysqlbinlog`/`mysql_common` transport, continuous tail, automatic rebuild,
  readiness status, and `auth-server --cdc-url` with `CdcIndex` fallback.
  MySQL 8.4.13 integration covers continuous updates, quiet ticks, DDL
  invalidation, retention gaps, and serving. External barriers, persisted
  snapshots, signed proof indexes, and handler 0-RPC remain open.
- 5-repetition 1M-record evidence, quick matrix, SQL statement baseline,
  C++ golden/ASan, handler fault suite, fuzz harness/seed corpus, local
  CI-equivalent check.

Not implemented or not yet evidenced:

- Online signing beyond the memory/NSEC slice: handler/SQL signing contexts,
  NSEC3 online proofs, automatic rollover rebuilds, and resolver conformance.
- External CDC barriers, persisted snapshot validation, signed proof indexes,
  and handler 0-RPC (0-RPC is explicitly deferred by ADR 0011).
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
| M1 | P7 completion | Gap-free MySQL CDC/publication and handler 0-RPC are proven, or explicitly rejected by ADR. **Complete for the accepted ADR 0011 scope (2026-12-06): continuous CDC/publication is proven; 0-RPC is explicitly deferred by ADR 0011.** |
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

Status: complete for the accepted ADR 0011 scope (2026-12-06). Gap-free
full-build -> CDC handoff, continuous tailing, serving publication with
fallback, lag/gap/DDL invalidation, automatic rebuild, readiness status, and
retention-gap resync are covered by MySQL 8.4.13 integration tests. Handler
0-RPC is explicitly rejected/deferred by ADR 0011. External barriers,
persisted snapshots, and a signed proof index remain documented limitations,
not hidden claims.

### Snapshot source and rebuild

- [x] Add a bounded full-snapshot builder from a dedicated read-only SQL
      connection (not the per-query handler protocol); record source generation
      and build time. Implemented in `p7-cdc` with bounds and GTID anchoring.
- [x] Decide whether full builds scan all zones or use a control-plane export;
      do not add an unbounded per-query scan. `p7-cdc` scans `domains`/`records`
      on a dedicated control-plane connection with explicit bounds.
- [x] Measure snapshot memory, rebuild peak memory (double buffer), and rebuild
      duration for 1M/10M names. See `docs/profiling/p7-snapshot-rebuild.md`
      (1M: ~4.0 s, ~1.1 GiB one snapshot, ~1.7 GiB double buffer; 10M: ~44.5 s,
      ~11.0 GiB one snapshot, ~17.2 GiB double buffer).
- [x] Add restart/resync behavior and reject stale/corrupt snapshots beyond the
      in-memory metadata validation. V1 is process-local: restart discards the
      snapshot and rebuilds; `SnapshotMetadata::validate_restart` rejects
      source/schema changes. No persisted snapshot is loaded, so a stale binary
      snapshot cannot be served.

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
- [x] Implement gap-free handoff from full build to CDC, including continuous
      tailing and serving publication. `p7-cdc::CdcRuntime` builds at `P0`,
      tails from the last applied GTID, applies and publishes only covered
      targets, and `auth-server --cdc-url` serves through `CdcIndex` with
      fallback. See `docs/p7-cdc.md` and `tools/test-binlog.sh`.
- [x] Implement the atomic publication gate: GTID coverage, schema fingerprint,
      source/P0 match, and a strictly newer generation before the swap.
- [x] Require writer quiescence or an external barrier when immediate consistency
      is required (ADR 0011). `--cdc-require-quiescence` reads
      `gtid_executed` across the configured window and refuses to publish if it
      moves or `applied_gtid` does not cover it. This is a quiescence check;
      a cooperative external barrier remains an operator integration.
- [x] Add configuration and schema checks for binlog-bypassing writes; document
      that complete detection is not possible (ADR 0011). The transport
      rejects `log_bin=OFF`, non-ROW, non-FULL, non-GTID, and inconsistent
      sources; `sql_log_bin=0` and other bypasses remain unsupported and are
      documented in `docs/p7-cdc.md`.
- [x] Disable the snapshot fast path on CDC lag, gap, schema change, or
      unsupported data, and return to the DB path. `CdcHealth` gates
      `CdcIndex`; states `lagging`, `invalidated`, `rebuilding`, and `failed`
      always use the fallback.
- [x] Add generation/staleness metrics and readiness checks. Aggregate-only
      `--cdc-status-file` reports state, generation, applied/target GTID, lag,
      schema fingerprint, policy, build/publication counters, and last update;
      no QNAME/RDATA/credentials.

### Fast path and proofs

- [x] Add a signed-zone proof index, or keep signed zones `Unavailable` and
      document that limitation; do not serve unsigned proofs. Signed zones
      remain `Unavailable` and fall back; see ADR 0011 §7 and `docs/p7-cdc.md`.
- [x] Explicitly defer handler 0-RPC (ADR 0011); the handler remains the
      authoritative MySQL path. Revisit with a new ADR after CDC, a signed proof
      index, and benchmark evidence.
- [x] Add differential tests across publication boundaries and concurrent
      updates: no answer may mix facts from two generations.
      `publish::tests::concurrent_readers_never_mix_generations` runs four
      readers across a generation swap; each hit is verified as a complete
      generation-1 or generation-2 answer.
- [x] Benchmark snapshot-backed serving versus the handler path only if 0-RPC is
      revisited; record CPU, memory, RPC/query, and p50/p99/p999 without claiming
      production performance. Not applicable in this scope: ADR 0011 explicitly
      defers handler 0-RPC; the P6 saturation comparison is separate and does
      not claim 0-RPC.
- [x] Document operator rollout, rollback, resync, and emergency DB fallback.
      See `docs/p7-cdc.md` (runbook, status fields, DDL/gap recovery, fallback).

## M2: P6 production evidence

- [ ] Run 10M-record 5-repetition DNS-serving measurements on fixed Linux
      hardware. The 10M full-build snapshot memory/duration is measured in
      `docs/profiling/p7-snapshot-rebuild.md`; that is not a serving result.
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
4. The P7 full-build/CDC handoff and serving publication are implemented for
   the ADR 0011 scope. Next are a cooperative external barrier, persisted
   snapshot validation, a signed proof index, and only then (after a new ADR)
   handler 0-RPC.
5. Schedule the Linux 10M DNS-serving/call-graph/sanitizer/soak runs once the
   above design decisions are stable. The 10M full-build snapshot memory and
   duration are already measured in `docs/profiling/p7-snapshot-rebuild.md`.

# Contributing

This is an experimental DNS data-plane prototype. Correctness, bounded resource
use, and explicit non-claims matter more than feature count.

## Before you start

Read, in order:

1. `AGENTS.md`
2. `docs/architecture.md`
3. `docs/TODO.md`
4. the relevant ADR and profiling record
5. `README.md`

If a change affects a schema, DNSSEC mode, handler protocol, or snapshot
publication contract, add/update an ADR first.

## Prerequisites

- Rust 1.95.0 (default MSRV 1.87; the optional `sql` feature needs 1.89);
  `rust-toolchain.toml` pins the current toolchain.
- `cargo-deny` 0.22 or newer for `make deny` / `make ci-check`.
- `gitleaks` for the optional `make secret-scan`.
- MySQL 8.4.13/Docker only for SQL and handler tests.
- Python 3 for tooling.
- A C++20 compiler and OpenSSL development headers for the C++ adapter.

## Required checks

Run at minimum:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo clippy -p auth-storage --features sql --all-targets -- -D warnings
cargo clippy -p p7-cdc --features sql --all-targets -- -D warnings
cargo clippy -p p7-cdc --features binlog --all-targets -- -D warnings
make deny
make ci-check
```

`make ci-check` includes the dependency-license audit; install `cargo-deny`
first. `make secret-scan` requires `gitleaks` and is also run in CI.

For SQL/handler/P7 changes, also run the relevant live suite:

```sh
make test-sql
make test-sql-legacy
make test-handler
TEST_MYSQL_URL=mysql://root:test@127.0.0.1:3306/pdns_test \
  cargo test -p p7-cdc --features sql -- --nocapture
tools/test-binlog.sh
make dnssec-conformance
```

`tools/test-binlog.sh` uses disposable MySQL 8.4.13 containers and does not
touch the compose volumes. `make dnssec-conformance` runs the presigned and
memory online-signing validator harness in Docker.

`PDNS_FALLBACK_TEST_CONFIRM=1 make test-handler-fallback` is destructive to the
disposable handler DB. `make soak-1h`, `make fuzz-10m`, and the 72h soak are
long-running; do not claim them unless actually run.

## Documentation contributions

Documentation-only changes are welcome while the project is pre-release.

- Keep a docs-only PR limited to documentation; do not mix in code, schema, or
  deployment changes.
- Use `docs/architecture.md` for the implemented state and `docs/TODO.md` for
  remaining work. Do not move deferred work into the "implemented" section
  without evidence.
- Describe unverified behavior as deferred, not implemented, or smoke evidence
  only. Do not add production-readiness or benchmark claims.
- Remove obsolete paths and links. Check local Markdown links before opening a
  PR, and run `git diff --check`.
- Do not edit a captured directory under `docs/profiling/results/`; add a new
  timestamped capture instead.
- If a PR was closed, do not silently reuse or force-push it. Address the
  feedback in a new focused PR unless a maintainer says otherwise.

Docs-only changes do not require the SQL/handler suites unless they change
commands, fixtures, or behavior descriptions that those suites verify.

## Code expectations

- Keep `auth-engine` pure; storage returns facts and the engine decides
  RCODE/AA/TC/sections.
- Use `domain` for DNS wire parsing/building; do not add a custom parser.
- Keep MySQL ABI in C++ and the handler protocol as the only Rust/C++ boundary.
- Storage failure becomes `SERVFAIL`; never an incorrect `NXDOMAIN`.
- No `unsafe` Rust.
- Do not log QNAME, source IP, RDATA, keys, or secrets.
- Add tests for RFC branches and keep differential tests semantics-preserving.
- Do not claim performance or implementation status that is not evidenced.

## Pull requests

- Explain the problem, the chosen behavior, and the tests run.
- Keep unrelated refactors out of a correctness fix.
- Update `README.md`, `AGENTS.md`, `docs/TODO.md`, and the relevant ADR when
  status or behavior changes.
- Do not commit generated build output, local `.DS_Store`, secrets, private
  keys, or private URLs.
- Dependency updates are proposed weekly by Dependabot. Review license,
  provenance, and pin changes before merging; do not auto-merge the MySQL or
  C++ adapter image/toolchain pins without the ADR/reproducibility review.
- By submitting a contribution, you agree it may be distributed under the
  project's MIT OR Apache-2.0 license.

## Security

Do not report vulnerabilities in public issues. See `SECURITY.md`.

## Conduct

Participation is governed by `CODE_OF_CONDUCT.md`.

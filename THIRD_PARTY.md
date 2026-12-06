# Third-party components

This file is a practical inventory, not a complete legal audit. Refresh it with
the dependency audit tracked in `docs/TODO.md` before any public release.

## Main components

| Component | Use | License / status | Notes |
|---|---|---|---|
| `domain` 0.13.1 | DNS wire/zonefile/DNSSEC primitives | BSD-3-Clause | Rust crate, pinned in `Cargo.lock` |
| `octseq` 0.6.1 | DNS octet sequences | BSD-3-Clause | Transitive dependency of `domain` |
| Rust workspace crates | build/test | licenses resolved by Cargo metadata | Run `cargo-deny`/license audit before release |
| `ring` 0.17.14 | crypto backend used by `domain` | Apache-2.0 AND ISC | Transitive dependency |
| `secrecy` 0.10.3 | secret-key bytes in `domain` signing | Apache-2.0 OR MIT | Transitive dependency of the `unstable-sign` feature |
| `zeroize` 1.9.2 | secret zeroization in `secrecy`/`domain` | Apache-2.0 OR MIT | Transitive dependency |
| `mysql` 28.0.4 | SQL reference adapter client | MIT/Apache-2.0 | Rust client library; not MySQL server code |
| TOKIO / tracing / thiserror / clap | runtime and CLI | MIT/Apache-2.0 family | Exact versions in `Cargo.lock` |
| OpenSSL / `libcrypto` | C++ NSEC3 SHA-1 provider | Apache-2.0 (OpenSSL 3) | System library in the adapter image |
| MySQL 8.4.13 | handler compatibility target | GPLv2 + Universal FOSS Exception (upstream `LICENSE`) | Source tarball downloaded at image build; plugin binary distribution review is blocking |
| PowerDNS 5.0.10 | reference/compose comparison | GPL-2.0 (upstream `COPYING`) | Compose image; not linked into Rust |
| PowerDNS gmysql schema | `deploy/mysql/init/01-schema.sql` | GPL-2.0 (copied from PowerDNS 5.0) | Verbatim schema copy with source comment; license treatment in legal review |
| Poweradmin | compose UI | GPL-3.0 (upstream `LICENSE`) | Compose image only |
| Python standard library | benchmark/tooling scripts | PSF license | No vendored scripts |
| `libfuzzer-sys` / cargo-fuzz | fuzz harness | (MIT OR Apache-2.0) AND NCSA | Fuzz crate is outside the default workspace |

## Vendored source

The repository does not vendor MySQL or PowerDNS source. The MySQL source
tarball is downloaded during the adapter Docker build and is pinned by SHA-256
in `versions.lock` and `mysql-plugin/adapter/Dockerfile`. The PowerDNS 5.0
gmysql schema is copied into `deploy/mysql/init/01-schema.sql`; its license
treatment is part of the pending legal review.

## Required follow-up

- Run a machine-readable dependency/license audit and attach it to CI.
- Record the final decision for distributing the MySQL DAEMON plugin and the
  handler image in the internal distribution review.
- Add any required notices for container images and release artifacts.
- Keep `Cargo.lock`, `versions.lock`, and image pins reproducible.

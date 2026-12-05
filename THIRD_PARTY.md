# Third-party components

This file is a practical inventory, not a complete legal audit. Refresh it with
the dependency audit tracked in `docs/TODO.md` before any public release.

## Main components

| Component | Use | License / status | Notes |
|---|---|---|---|
| `domain` 0.13.1 | DNS wire/zonefile/DNSSEC primitives | BSD-3-Clause | Rust crate, pinned in `Cargo.lock` |
| Rust workspace crates | build/test | licenses resolved by Cargo metadata | Run `cargo-deny`/license audit before release |
| `ring` 0.17 | crypto backend used by `domain` | See upstream license | Transitive dependency |
| TOKIO / tracing / thiserror / clap | runtime and CLI | MIT/Apache-2.0 family | Exact versions in `Cargo.lock` |
| OpenSSL / `libcrypto` | C++ NSEC3 SHA-1 provider | Apache-2.0 (OpenSSL 3) | System library in the adapter image |
| MySQL 8.4.13 | handler compatibility target | GPLv2 (upstream) | Source tarball downloaded at image build; plugin distribution review pending |
| PowerDNS 5.0.10 | reference/compose comparison | See upstream license | Compose image only; not linked into Rust |
| Poweradmin | compose UI | See upstream license | Compose image only |
| Python standard library | benchmark/tooling scripts | PSF license | No vendored scripts |
| `libfuzzer-sys` / cargo-fuzz | fuzz harness | See upstream licenses | Fuzz crate is outside the default workspace |

## Vendored source

The repository does not vendor MySQL or PowerDNS source. The MySQL source
tarball is downloaded during the adapter Docker build and is pinned by SHA-256
in `versions.lock` and `mysql-plugin/adapter/Dockerfile`.

## Required follow-up

- Run a machine-readable dependency/license audit and attach it to CI.
- Record the final decision for distributing the MySQL DAEMON plugin.
- Add any required notices for container images and release artifacts.
- Keep `Cargo.lock`, `versions.lock`, and image pins reproducible.

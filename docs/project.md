# Project, support, and versioning

## Maintainers

The repository owner is the current maintainer. There is no maintainer team,
succession plan, or guaranteed response time yet. Maintainer roles and a
release owner should be defined before an OSS release; see `docs/TODO.md` (M3).

## Support

- Use GitHub issues for reproducible bugs and design questions.
- Follow `SECURITY.md` for vulnerabilities; do not open a public issue for a
  suspected secret or exploit.
- `SUPPORT.md` describes the scope of best-effort help.
- There is no SLA, on-call rotation, or commercial support.

## Versioning

- The project is at `0.x` and is explicitly experimental.
- Breaking changes to crates, the handler protocol, configuration, or schema
  assumptions are allowed between `0.x` minor releases.
- The handler protocol has its own version in the HELLO handshake. A wire-schema
  change requires golden vectors and an ADR (`docs/adr/0003-...`).
- MySQL compatibility is pinned separately in `versions.lock`.
- No `1.0` promise is implied by any tag or container tag.

## Release cadence

There is no scheduled release train. A release requires the OSS gate in
`docs/TODO.md`, including the distribution/license review. Until that gate
passes, do not expect binaries, plugin images, or versioned artifacts.

When a release process exists, each release should state:

- the experimental status and known limitations;
- the exact commit, Cargo lockfile, and MySQL pin;
- checksums/provenance and the artifact's license;
- the rollback note and the evidence that exists (and does not exist).

## Contribution and decisions

- Read `CONTRIBUTING.md` before sending a change.
- Run the checks in `AGENTS.md`; `make ci-check` covers the default local
  equivalent.
- Architecture decisions go through `docs/adr/`; remaining work stays in
  `docs/TODO.md`.
- Inbound contributions are accepted under `MIT OR Apache-2.0` (inbound =
  outbound). There is no CLA. A DCO may be added before a public release.
- Do not add a dependency without updating `deny.toml`/`versions.lock` when the
  license or pin policy requires it.

## Licensing

The project is offered under `MIT OR Apache-2.0`. Third-party components are
listed in `THIRD_PARTY.md`; see `NOTICE` for the distribution caveat around the
MySQL plugin.

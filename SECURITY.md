# Security policy

## Project status

`pdns-accelerator` is an experimental research prototype. It is not
production-ready and no version is currently supported for production use.
See `README.md`, `docs/TODO.md`, and the ADRs for the exact limitations.

## Supported versions

| Version | Supported |
|---|---|
| `main` (pre-release) | No production support; best-effort fixes only |
| Released tags | None yet |

## Reporting a vulnerability

Do not open a public issue for a suspected vulnerability.

Use GitHub's private vulnerability reporting / Security Advisory feature for
this repository. If that is unavailable, contact the repository maintainers
through the private security channel listed in the repository profile. Include:

- affected revision and component;
- impact and attack prerequisites;
- reproduction steps or a minimal proof of concept;
- whether secrets, data corruption, or denial of service are involved;
- any suggested fix.

Do not include real production credentials, private keys, customer QNAMEs, or
personal data. Use synthetic fixtures.

## Scope

In scope:

- Rust DNS data plane, engine, transport, storage facts, and handler client;
- handler protocol framing and bounds;
- C++ MySQL handler adapter and its memory/transaction lifecycle;
- SQL/reference adapters used for comparison;
- tooling that processes untrusted input;
- container and deployment defaults shipped in this repository.

Out of scope:

- vulnerabilities in MySQL, PowerDNS, Poweradmin, Docker, or the host OS itself;
- misconfiguration of a fork or production deployment;
- denial of service caused by intentionally unbounded third-party settings;
- issues that require an already-compromised host or database writer.

## Security expectations

- The handler UDS must not be exposed to untrusted users or networks.
- Do not expose the SQL reference adapter as a production fallback.
- Do not log QNAME, source IP, RDATA, keys, or credentials.
- Keep `versions.lock`/`Cargo.lock` pins and re-run the dependency/license audit.
- Treat `OnlineSigning` and P7 0-RPC as unsupported until their ADR gates pass.

## Disclosure

We will make a best-effort attempt to acknowledge reports and coordinate a
fix/disclosure timeline. There is no bug bounty or guaranteed response SLA.

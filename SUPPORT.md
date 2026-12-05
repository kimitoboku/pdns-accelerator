# Support

`pdns-accelerator` is an experimental research prototype. There is no
production support, response SLA, or guaranteed compatibility.

## Where to ask

- Usage, design, and roadmap questions: GitHub issue using the feature-request
  template.
- Reproducible bugs: GitHub issue using the bug-report template.
- Security vulnerabilities: use the private Security Advisory channel described
  in `SECURITY.md`; do not open a public issue.
- Current limitations and remaining work: `README.md`, `docs/TODO.md`, and the
  ADRs.

## What to include

Use synthetic fixtures. Do not paste real QNAMEs, customer data, credentials,
private keys, or production logs. Include the commit, toolchain, OS, backend,
and the exact commands/queries needed to reproduce the issue.

## Not supported

- Production deployments or emergency incident response.
- Third-party MySQL/PowerDNS/Poweradmin configuration.
- `OnlineSigning` or P7 handler 0-RPC until their ADR gates pass.
- Claims of production readiness or benchmark numbers not reproduced from the
  recorded evidence.

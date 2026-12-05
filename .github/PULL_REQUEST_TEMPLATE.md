## Summary

Describe the problem and the smallest safe change.

## Test plan

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] SQL-feature clippy / SQL differential if storage changed
- [ ] `make test-handler` if the C++ adapter or handler protocol changed
- [ ] Docs/ADR updated when status, schema, protocol, DNSSEC mode, or publication changed

## Claims and limitations

- [ ] No production-readiness or unmeasured-performance claim was added.
- [ ] `docs/TODO.md` status was updated for milestone changes.
- [ ] No QNAME, source IP, RDATA, secrets, or private keys were added to logs/fixtures.
- [ ] Security issues are reported through `SECURITY.md`, not a public PR/issue.

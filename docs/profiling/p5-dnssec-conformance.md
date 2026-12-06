# P5 presigned DNSSEC independent-validator conformance

Status: local Docker harness implemented and passing for presigned NSEC and NSEC3
zones over the memory `--zone-file` backend. The same harness now also covers
memory online signing with `--dnssec-key-bundle` (NSEC denial); see
`docs/profiling/p5-online-conformance.md`. Online signing was not exercised by
the presigned capture below. NSEC3 Opt-Out, key rollover, and a production
recursive-resolver matrix are not covered.

Evidence (presigned capture): `docs/profiling/results/20261206T045614Z/dnssec-conformance/`
(78 PASS / 0 FAIL). The combined presigned + online capture is
`docs/profiling/results/20261206T051021Z/dnssec-conformance/` (116 PASS / 0
FAIL).

Harness: `tools/dnssec_conformance.sh` (`make dnssec-conformance`).

## What was run

The harness:

1. Builds the tools image from
   `tools/dnssec-conformance/Dockerfile` (`ubuntu:24.04` digest pinned) with
   BIND 9.18.39, ldns 1.8.3, Unbound 1.19.2, and Knot 3.3.4 utilities.
2. Builds `auth-server` from this worktree with `deploy/Dockerfile.auth`.
3. Generates one ECDSAP256SHA256 (algorithm 13) NSEC zone with BIND
   `dnssec-keygen`/`dnssec-signzone` and one NSEC3 zone with
   `ldns-keygen`/`ldns-signzone`. The NSEC3 fixture uses SHA-1, salt
   `AABBCCDD`, and 0 iterations; it is not Opt-Out.
4. Starts three disposable presigned `auth-server` containers on a dedicated
   Docker network: NSEC, NSEC3, and a broken zone that is the signed NSEC zone
   plus one unsigned `A` record. The online section adds a fourth container
   with an unsigned zone and a key bundle. No host DNS port is published; the
   containers listen on internal port 15353.
5. Exports a zone-apex KSK as the trust anchor for BIND `delv`, Unbound
   `unbound-host`, and ldns `drill`.
6. Runs 78 labeled presigned cases (plus 38 online cases in the current
   harness) and writes all stdout/stderr to the evidence directory.

Exact commands:

```sh
bash -n tools/dnssec_conformance.sh
bash tools/dnssec_conformance.sh
# equivalent:
make dnssec-conformance
```

Observed result for the presigned capture:

```text
PASS=78 FAIL=0
evidence: docs/profiling/results/20261206T045614Z/dnssec-conformance
```

The current harness also runs the online section and reports
`presigned_pass=78 online_pass=38 pass=116 fail=0`; see
`docs/profiling/p5-online-conformance.md`.

Capture environment: Linux `aarch64`, Docker 29.6.2, auth-server image built from
commit `807f036c40c2`, BIND 9.18.39, ldns 1.8.3, Unbound 1.19.2, Knot 3.3.4.
The raw image IDs and tool versions are in `environment.txt` and `summary.txt`.

## Fixture coverage

Both zones contain positive data, NODATA names, an empty non-terminal, a
wildcard, a CNAME, a DNAME, a signed delegation with DS, and an insecure
delegation without DS. The zone template is small and is committed under
`tools/dnssec-conformance/zones/`.

| Case class | NSEC | NSEC3 | Independent check |
|---|---|---|---|
| Positive A, MX, TXT, DNSKEY | yes | yes | `delv` "fully validated" |
| NODATA at an existing name | yes | yes | `delv` negative validated |
| NODATA at an empty non-terminal | yes | yes | `delv` negative validated |
| NXDOMAIN | yes | yes | `delv` negative validated; `dig` proof records |
| Wildcard expansion and wildcard type mismatch | yes | yes | `delv` positive/negative |
| Delegation DS present | yes | yes | `delv` positive; `drill` chase success |
| Delegation DS absent | yes | yes | `delv` negative; `drill` chase success |
| Referral NS/DS/NSEC/NSEC3 and glue | yes | yes | `dig` structural checks |
| DNAME plus synthesized CNAME | yes | yes | `delv` and `unbound-host` follow to target |
| Explicit DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM | yes | yes | `dig` records and RRSIGs |
| DO=0 stripping, DO=1 signatures/proofs | yes | yes | `dig`, `kdig` |
| UDP and TCP | yes | yes | `delv`, `dig`, `kdig` |
| Missing signature in a signed zone | n/a | n/a | `dig` SERVFAIL and `delv` resolution failure |

The 78 cases are 39 NSEC, 36 NSEC3, and 3 negative-control cases. The case labels
and verdicts are in `results.txt`; each case has a raw log in `logs/`.

Representative observed answers:

- NSEC positive `www.dnssec.example. A`: `delv` reported `; fully validated` and
  returned `192.0.2.10` plus `RRSIG A`.
- NSEC NXDOMAIN: `dig +dnssec` returned `NXDOMAIN` with the apex `SOA`/`RRSIG
  SOA` and covering `NSEC`/`RRSIG NSEC`.
- NSEC3 NXDOMAIN: `dig +dnssec` returned `NXDOMAIN` with `NSEC3`/`RRSIG NSEC3`
  closest-encloser and next-closer proofs; `delv` reported `; negative response,
  fully validated`.
- NSEC3 wildcard: `foo.wild.dnssec.example. A` validated with the wildcard RRSIG
  and NSEC3 denial proofs.
- Delegation: `child.dnssec.example. DS` validated positively; the referral
  carried `NS`, `DS`, `RRSIG DS`, and glue. `insecure.dnssec.example. DS`
  validated as NODATA with an `NSEC` or `NSEC3` proof.
- DNAME: the answer contained `DNAME` plus `RRSIG DNAME` and a synthesized
  `CNAME`; `delv` and `unbound-host` followed it to the wildcard target and
  validated `192.0.2.77`.
- Negative control: `dig +dnssec unsigned.dnssec.example. A` returned
  `SERVFAIL` with `ANSWER: 0`; `delv` returned `resolution failed: failure` and
  no `192.0.2.200` answer. The same broken server still validated a signed name,
  confirming the SERVFAIL was specific to the missing signature.

## Verified and unverified

| Capability | Status | Notes |
|---|---|---|
| Presigned NSEC serving | Verified | Positive, NODATA, ENT, NXDOMAIN, wildcard, DS, insecure delegation, DNAME, CNAME, DNSKEY |
| Presigned NSEC3 serving | Verified | SHA-1, salt `AABBCCDD`, 0 iterations, non-Opt-Out |
| DO=0 stripping | Verified | Positive and NXDOMAIN; no unsolicited RRSIG/NSEC/NSEC3 |
| DO=1 signatures and proofs | Verified | RRSIG attachment and NSEC/NSEC3 denial proofs |
| Explicit DNSSEC RR queries | Verified | DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM at DO=0/1 where applicable |
| UDP and TCP | Verified | Positive and negative validation over both transports |
| Missing signature fails closed | Verified | `SERVFAIL`, not an unsigned or NXDOMAIN answer |
| BIND `delv` validation | Verified | Algorithm 13, zone-apex trust anchor |
| Unbound `unbound-host` validation | Verified | `(secure)` verdicts for positive, negative, wildcard, DS, DNAME |
| ldns `drill -S` signature chase | Verified | Positive, NXDOMAIN, wildcard, DS, insecure DS |
| Knot `kdig` wire/transport check | Verified as a query tool | Not used as a validator |
| Online signing (memory, NSEC) | Verified in the online section | See `docs/profiling/p5-online-conformance.md`; handler/SQL online signing remains unverified |
| NSEC3 Opt-Out | **Unverified** | Fixture signed without `-A`; no Opt-Out proof |
| NSEC3 iterations > 0 and the 150-iteration bound | **Unverified** | Fixture uses 0 iterations |
| NSEC3 narrow mode / PowerDNS metadata semantics | **Unverified** | Not exercised |
| Key rollover, pre-publication, retirement, expiry | **Unverified** | Not exercised |
| RSA, Ed25519, ECDSA P-384, Ed448 | **Unverified** | Only algorithm 13 was signed |
| Root trust chain and full recursion | **Unverified** | Trust anchor is the zone apex; validators query the auth server directly |
| Recursive follow-through of referrals | **Unverified** | `delv` reports non-improving referrals when pointed at the auth server; referral structure is checked separately |
| SQL reference adapter and C++ handler adapter | **Unverified** | Memory `--zone-file` backend only |
| PowerDNS serving comparison | **Unverified** | Not run |
| Production resolver or hardware | **Unverified** | Local Docker only |
| Load/performance | **Unverified** | This harness measures correctness only |

## Findings and limitations

- **BIND NSEC3 zonefile TTLs.** BIND 9.18.39 `dnssec-signzone -3` writes
  `NSEC3PARAM` with TTL 0 while the other apex records use the zone TTL. The
  resulting zonefile has an apex RRSIG RRset with mixed TTLs. The memory
  `--zone-file` parser rejects it with
  `InvalidData("inconsistent TTL for dnssec.example RRSIG")`. The harness
  therefore signs the NSEC3 fixture with `ldns-signzone 1.8.3`, using a uniform
  TTL. This is an observed zonefile-ingest compatibility issue; Rust changes were
  out of scope. It does not show a validator failure, and the SQL/C++ ingestion
  paths were not tested.
- **Forwarder-style validation.** `delv` and `unbound-host` are pointed at the
  authoritative server through a zone-apex trust anchor. They validate the
  answer and denial proofs, but they do not iterate from the root. `delv`
  rejects an authoritative referral as a non-improving referral; the harness
  checks referral structure and validates the DS or DS-absence proof separately.
- **DNAME CNAME synthesis.** The synthesized `CNAME` has no RRSIG, which is
  expected because its signature comes from the DNAME RRSIG. `delv` and
  `unbound-host` validate the DNAME and follow the target.
- **Not a production resolver.** The validators and server run in disposable
  local containers on an internal Docker network. No host DNS port is published.
- **This presigned capture is not online signing.** The presigned cases cover
  `DnssecMode::PreSigned` only. The online section covers the memory
  `--dnssec-key-bundle` path with NSEC denial; see
  `docs/profiling/p5-online-conformance.md`. No handler/SQL online-signing claim
  is made.
- **NSEC3 Opt-Out is not covered.** The NSEC3 zone has flags 0; no opt-out
  response was produced or validated.
- **Evidence is fixture-local.** It is a correctness capture from one machine,
  not a performance baseline, production readiness, or a 72h soak.

## Evidence layout

`docs/profiling/results/20261206T045614Z/dnssec-conformance/` contains:

- `summary.txt` — pass/fail counts, image IDs, commit, internal port.
- `environment.txt` — host, Docker, and validator/signer versions.
- `results.txt` — one labeled PASS/FAIL line per case.
- `logs/` — raw stdout/stderr for every case and signer/build step.
- `zones/` — the unsigned fixture zones, public signed zones, and public trust
  anchors. No private keys are copied.
- `build-auth.log` / `build-tools.log` — image build output.

The result directory is immutable; a rerun creates a new UTC timestamp directory.

## Re-run

From the repository root with Docker available:

```sh
bash -n tools/dnssec_conformance.sh
bash tools/dnssec_conformance.sh
```

The default evidence path is
`docs/profiling/results/<UTC timestamp>/dnssec-conformance/`. The harness refuses
to overwrite an existing directory. Useful overrides:

```sh
DNSSEC_EVIDENCE_DIR=/tmp/pdns-dnssec-conformance \
DNSSEC_PORT=15353 \
DNSSEC_TOOL_TIMEOUT=30 \
  bash tools/dnssec_conformance.sh
```

`DNSSEC_KEEP_WORKDIR=1` keeps the temporary signing directory for debugging; it
contains generated test private keys and is not copied into evidence. The
default is to remove it on exit.

Requirements: Docker with Linux containers, outbound network only when the
pinned `ubuntu:24.04` digest or the `rust:1.95-bookworm` builder image is not
already present. No `sudo`, host DNS port, or production secrets are required.

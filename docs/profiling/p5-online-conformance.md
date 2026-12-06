# P5 memory online-signing independent-validator conformance

Status: local Docker harness implemented and passing for the memory
`--zone-file` backend with `--dnssec-key-bundle` and NSEC denial (ADR 0010,
memory-serving slice). This capture covers algorithm 13 (ECDSAP256SHA256), a
KSK/ZSK pair, DO=0/1, UDP/TCP, positive, NODATA, ENT, NXDOMAIN, wildcard, DNAME,
and fail-closed startup/referral controls. Handler/SQL online signing, NSEC3
online proofs, NSEC3 Opt-Out, key rollover, and algorithms other than 13 remain
unverified.

Evidence: `docs/profiling/results/20261206T051021Z/dnssec-conformance/`
(combined harness capture: 78 presigned PASS + 38 online PASS / 0 FAIL).

Harness: `tools/dnssec_conformance.sh` (the same script as the presigned
conformance run; `make dnssec-conformance`).

The presigned coverage is documented separately in
`docs/profiling/p5-dnssec-conformance.md`.

## What was run

The harness keeps all 78 presigned NSEC/NSEC3 cases and adds an online-signing
section that:

1. Builds the tools image and the `auth-server` image from this worktree.
2. Generates one unsigned zone from
   `tools/dnssec-conformance/zones/zone-nsec.in` (no DNSKEY/RRSIG/NSEC/NSEC3
   material) and one algorithm-13 key bundle with BIND `dnssec-keygen`:
   a KSK (flags 257) and a ZSK (flags 256). The private text is BIND's
   `cryptokeys.content`-compatible format, kept verbatim.
3. Starts a fourth disposable `auth-server` container on the same dedicated
   Docker network with
   `--zone-file /zones/zone.unsigned --dnssec-key-bundle /zones/keys-bundle`.
   No host DNS port is published; the container listens on internal port 15353.
4. Exports the KSK public DNSKEY as the zone-apex trust anchor for BIND `delv`,
   Unbound `unbound-host`, and ldns `drill`, using the same anchor extraction
   as the presigned fixture.
5. Runs the online cases with `delv`, `unbound-host`, `drill`, `dig`, and
   `kdig`, then exercises the fail-closed startup controls with
   `docker run`/`docker wait` and no network.

Exact commands:

```sh
bash -n tools/dnssec_conformance.sh
bash tools/dnssec_conformance.sh
# equivalent:
make dnssec-conformance
```

Observed result:

```text
presigned_pass=78  presigned_fail=0
online_pass=38     online_fail=0
pass=116           fail=0
evidence: docs/profiling/results/20261206T051021Z/dnssec-conformance
```

Capture environment: Linux `aarch64`, Docker 29.6.2, git revision
`06d3e8a88bda`, BIND 9.18.39, ldns 1.8.3, Unbound 1.19.2, Knot 3.3.4. The raw
image IDs and tool versions are in `environment.txt` and `summary.txt`:

- auth image: `pdns-accelerator-auth:dnssec-conformance-06d3e8a88bda`
  (`sha256:1b0adaef70773513df4a01c324630ac67ffb676ff40658190dec029cbf6e79d6`)
- tools image: `pdns-dnssec-conformance-tools:24.04`
  (`sha256:ea3a6b912f132f088336b23052c2059c80aa1e1a230358c89775843f70940acf`)

## Key bundle and trust-anchor flow

The bundle layout matches ADR 0010. Numeric stems identify each key; the public
record, private text, and metadata are separate files:

```text
keys-bundle/
  1.key       # BIND DNSKEY line: dnssec.example. IN DNSKEY 257 3 13 ...
  1.private   # BIND private text, mode 0600 (KSK)
  1.meta      # active=true / published=true / ttl=300 / domain_id=1 / zone=dnssec.example.
  2.key       # ZSK, flags 256
  2.private   # mode 0600
  2.meta      # same metadata
```

The harness creates the keys with:

```sh
ksk=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -n ZONE dnssec.example.)
zsk=$(dnssec-keygen -q -a ECDSAP256SHA256 -n ZONE dnssec.example.)
# copy into keys-bundle/1.* and keys-bundle/2.* and add .meta
chmod 0600 keys-bundle/1.private keys-bundle/2.private
```

The server command is:

```sh
auth-server \
  --listen 0.0.0.0:15353 \
  --zone-file /zones/zone.unsigned \
  --origin dnssec.example. \
  --dnssec-key-bundle /zones/keys-bundle
```

The trust anchor is the public KSK DNSKEY extracted from the generated
`K*.key` file into:

- `anchor.dnskey` — one `dnssec.example. IN DNSKEY 257 3 13 ...` line;
- `anchor.delv.conf` — `trust-anchors { dnssec.example. static-key 257 3 13
  "..."; };`.

`delv` uses `-a /work/gen-online/anchor.delv.conf`, `unbound-host` uses
`trust-anchor-file: "/work/gen-online/anchor.dnskey"`, and `drill` uses
`-k /work/gen-online/anchor.dnskey`. The private key files are never copied into
the evidence directory; only the public `.key` files and `.meta` sidecars are
captured under `zones/online.keys/`.

## Fixture coverage

The unsigned fixture is the same small zone template used for presigned NSEC:
positive A/AAAA/MX/TXT, an exact TXT-only name, an empty non-terminal, a
wildcard, a CNAME, a DNAME, a signed delegation owner, and an insecure
delegation owner. The online section adds 38 cases:

| Case class | Cases | Independent check |
|---|---|---|
| Positive A (UDP), A (TCP), AAAA, MX, TXT | 5 | `delv` "fully validated"; `unbound-host` `(secure)`; `drill` chase success |
| DNSKEY positive | 1 | `delv` validates the KSK-signed DNSKEY RRset |
| NODATA at an exact name | 1 | `delv` `; negative response, fully validated` |
| NODATA at an empty non-terminal | 1 | `delv` negative validated |
| NXDOMAIN (UDP and TCP) | 2 | `delv` negative validated; NSEC cover |
| Wildcard positive | 1 | `delv` positive; `unbound-host` `(secure)`; `drill` chase success |
| Wildcard type mismatch | 1 | `delv` wildcard NODATA validated |
| DNAME plus synthesized CNAME | 1 | `delv` and `unbound-host` follow to `192.0.2.77` |
| DO=0 positive / NODATA / NXDOMAIN / wildcard | 4 | `dig`; no unsolicited RRSIG/NSEC and no DO echo |
| DO=1 positive / NODATA / NXDOMAIN / wildcard | 4 | `dig`; RRSIG plus NSEC/RRSIG NSEC proofs |
| DO=0 DNSKEY / DO=1 DNSKEY | 2 | `dig`; DNSKEY present, RRSIG only with DO |
| Explicit RRSIG at DO=0 | 1 | `dig`; RRSIG returned for the base RRsets |
| Explicit NSEC at DO=1 | 1 | `dig`; synthesized NSEC plus RRSIG NSEC |
| Knot `kdig` over TCP with DO=1 | 1 | wire/transport check |
| `unbound-host` positive / NXDOMAIN / wildcard / DNAME | 4 | `(secure)` verdicts |
| `drill -S` positive / NXDOMAIN / wildcard | 3 | signature chase success |
| Name below a delegation cut | 2 | `dig` `SERVFAIL`/`ANSWER: 0`; `delv` `resolution failed` |
| Missing bundle at startup | 1 | non-zero exit, no serving log |
| Unready bundle (`active=false`) at startup | 1 | non-zero exit, no serving log |
| Group/world-readable private file at startup | 1 | non-zero exit, no serving log |

Total online cases: 38 (13 `delv`, 13 `dig`/`kdig`, 4 `unbound-host`, 3 `drill`,
2 referral controls, 3 startup controls). Total harness cases: 116.

Representative observed answers:

- Online positive `www.dnssec.example. A`: `delv` reported `; fully validated`
  and returned `192.0.2.10` plus `RRSIG A` with key tag 36966 (the ZSK).
- Online `dnssec.example. DNSKEY`: `delv` validated a two-key DNSKEY RRset
  (KSK key tag 20623, ZSK key tag 36966); the RRset RRSIG used the KSK.
- Online NODATA at `txtonly.dnssec.example. A`: `delv` reported
  `; negative response, fully validated` with the exact-name NSEC.
- Online NODATA at the `ent.dnssec.example.` empty non-terminal: `delv`
  validated an NSEC at the ENT.
- Online NXDOMAIN: `delv` validated the covering NSEC and wildcard-absence
  proof; `dig +dnssec` exposed `NSEC`/`RRSIG NSEC` and `SOA`/`RRSIG SOA`.
- Online wildcard `foo.wild.dnssec.example. A`: validated `192.0.2.99`; the
  AAAA query at the same name validated as wildcard NODATA.
- Online DNAME: `bot.dname.dnssec.example. A` returned `DNAME` plus
  `RRSIG DNAME` and a synthesized CNAME; `delv` and `unbound-host` followed it
  to `bot.target.dnssec.example.` and validated `192.0.2.77`.
- Referral limitation: `www.child.dnssec.example. A` returned `SERVFAIL` with
  `ANSWER: 0`; `delv` reported `resolution failed: failure`. This is the
  documented memory-slice limitation, not partial unsigned data.

## Startup fail-closed controls

The three startup controls run the auth image with `--network none` and
`--listen 127.0.0.1:0`, wait for the container to exit, and assert that it
exited non-zero without logging `starting authoritative data plane`:

| Control | Observed log | Verdict |
|---|---|---|
| `--dnssec-key-bundle /zones/missing-keys` | `Error: Io(... NotFound ...)` | PASS: no server started |
| bundle with `active=false`, `published=true` | `Error: KeysNotReady` | PASS: no server started |
| bundle `1.private` mode `0644` | `Error: Invalid("... private key file must be 0600")` | PASS: no server started |

If any control regressed into serving, `docker wait` would time out and the
case would fail. No unsigned answer is possible because the process never
reaches the transport listeners.

## Verified and unverified

| Capability | Status | Notes |
|---|---|---|
| Memory online signing, NSEC denial | Verified | Unsigned zone plus algorithm-13 KSK/ZSK bundle |
| Positive A/AAAA/MX/TXT and DNSKEY | Verified | `delv` fully validated; `unbound-host` secure; `drill` chase |
| NODATA at exact name and ENT | Verified | `delv` negative fully validated; NSEC at the name |
| NXDOMAIN | Verified | `delv` negative fully validated; NSEC cover and wildcard proof |
| Wildcard positive and type mismatch | Verified | `delv` positive and wildcard NODATA |
| DNAME plus synthesized CNAME | Verified | `delv`/`unbound-host` follow to the target; only DNAME is signed |
| Explicit RRSIG and NSEC queries | Verified | `dig` structural checks; explicit NSEC synthesized and signed |
| DO=0 stripping | Verified | No unsolicited RRSIG/NSEC; DO not echoed |
| DO=1 signatures and proofs | Verified | RRSIG on answers, SOA, and NSEC proofs |
| UDP and TCP | Verified | `delv` over both; `kdig +tcp` with DO=1 |
| KSK/ZSK role separation | Verified | KSK signs DNSKEY, ZSK signs data RRsets |
| Fail-closed referral | Verified as a documented limitation | Name below a cut is `SERVFAIL`; no partial answer |
| Missing/unready/insecure key bundle | Verified | Startup exits non-zero; never serves unsigned |
| NSEC3 online proofs | **Unverified** | Memory slice is NSEC-only |
| NSEC3 Opt-Out | **Unverified** | Not built; context rejects Opt-Out |
| Referral/glue online signing | **Unverified / unsupported** | Explicit `SERVFAIL` in this slice |
| DS at a delegation cut | **Unverified** | Not included in the online case set |
| Key rollover, pre-publication, retirement | **Unverified** | Only load-time `active`/`published` combinations tested |
| Ed25519 (algorithm 15) | **Unverified** | Accepted by the loader; not conformance-tested |
| RSA, ECDSA P-384, Ed448 | **Unverified** | Loader rejects them; no fixture |
| Handler/SQL online signing | **Unverified** | Memory `--zone-file` backend only |
| P7 full-build/CDC/GTID handoff | **Verified separately** | `p7-cdc` continuous tail, publication, DDL, retention, and serving tests; not part of this DNSSEC harness |
| P7 handler 0-RPC | **Deferred** | ADR 0011 explicitly defers 0-RPC |
| Multi-zone bundle serving | **Unverified** | Loader supports multiple zones; server wires one |
| Signature cache hits/misses/invalidation | **Unverified in this harness** | Library unit tests only |
| Signature expiry/time-bucket boundaries and clock skew | **Unverified** | Fixed bounded validity in the run |
| Root trust chain and full recursion | **Unverified** | Zone-apex trust anchor; validators query the auth server directly |
| Production resolver, hardware, load/performance | **Unverified** | Local Docker correctness capture only |

## Findings and limitations

- **Referrals are deliberately fail-closed.** The memory online-signing slice
  returns `SERVFAIL` for a name below a delegation cut. This is documented in
  ADR 0010 and is not a silent unsigned or partial answer. A resolver pointed
  at a delegation target is expected to follow the referral from the parent
  server; this harness only records the current limitation.
- **DNAME target chasing is resolver-side.** The server returns the DNAME plus
  the synthesized CNAME and does not chase it. `delv` and `unbound-host`
  follow the target with a follow-up query to the same server, which validates
  the wildcard-signed `A` at `bot.target.dnssec.example.`.
- **Startup error text is fail-closed but not uniform.** The missing-bundle,
  unready-bundle, and permission controls exit non-zero before serving, but the
  process currently prints the Rust `Error:`/`Debug` form (for example
  `Error: Io(...)`). The harness asserts non-zero exit and the absence of the
  serving log, not a specific human-readable message.
- **Only NSEC denial.** The online section does not claim NSEC3 proofs or
  Opt-Out. `Nsec3Params` exists in the library, but the memory-serving slice
  builds an NSEC context only.
- **Unsigned zonefile required.** A zonefile with existing
  DNSKEY/RRSIG/NSEC/NSEC3 material is rejected at startup; the fixture is
  therefore `zone-nsec.in`, not a signed zone.
- **Not a production resolver.** All servers and validators run in disposable
  local containers on an internal Docker network. No host DNS port is
  published.
- **Evidence is fixture-local.** It is a correctness capture from one machine,
  not a performance baseline, production readiness, or a long-duration soak.

## Evidence layout

`docs/profiling/results/20261206T051021Z/dnssec-conformance/` contains:

- `summary.txt` — combined and per-section pass/fail counts, image IDs, commit,
  internal port.
- `environment.txt` — host, Docker, and validator/signer versions.
- `results.txt` — one labeled PASS/FAIL line per case (78 presigned, 38 online).
- `logs/` — raw stdout/stderr for every case, including the online startup
  controls.
- `zones/` — the unsigned and public signed fixture zones, public trust
  anchors, and `online.keys/` with public `.key`/`.meta` files only. No private
  key is copied.
- `build-auth.log` / `build-tools.log` — image build output.

The result directory is immutable; a rerun creates a new UTC timestamp
directory.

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

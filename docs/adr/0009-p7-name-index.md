# ADR 0009: P7 immutable name index and publication

Status: Accepted (P7 core full-build/publish; continuous CDC serving added by ADR 0011; external barrier/persisted snapshot/signed proof index/handler 0-RPC open)

## Context

P4/P5 made the DB/handler path correct, but every query still crosses the
handler RPC. Design section 10 defines an optional immutable Name Index for a
0-RPC fast path. A safe index must not turn stale hints into authoritative
answers, must keep zone/name/delegation/wildcard/DNAME facts in one generation,
and must not answer signed zones without a proof index.

## Decision

- Implement a full-build immutable snapshot over `ZoneSnapshot` data. The
  snapshot is built explicitly; it is not updated in place.
- Each zone gets a reversed-label trie of immutable names. Lookups traverse
  labels and select the longest matching zone. The snapshot stores exact names,
  ENTs, cuts (with glue), DNAMEs, RRsets, type bitmaps, and zone SOA context.
- DS-at-cut selection prefers the parent zone, matching the memory/SQL/C++
  logical search.
- A signed zone returns `IndexLookup::Unavailable`; the caller must fall back to
  the DB/handler path. No unsigned answer or unsigned negative proof is
  generated for a signed zone. A DNSSEC proof index remains future work.
- Publication is an explicit generation swap over `RwLock<Arc<Snapshot>>`.
  `publish` rejects generations that are not strictly newer. `Generation(1)` is
  the initial local snapshot; operators own the monotonic sequence.
- `IndexedStorage` supports two policies:
  - `FallbackOnMiss`: use hits, fall back for zones outside the snapshot and
    unavailable signed zones.
  - `Authoritative`: additionally treat misses as `NotAuthoritative`; only safe
    for a complete published snapshot whose writer/publication barrier is
    controlled.
- `auth-server --name-index` builds `Generation(1)` from the memory zone and
  serves through `IndexedStorage<MemoryStorage>` with `Authoritative` policy.
  ADR 0011 adds the SQL-backed `--cdc-url` mode: a full build, continuous
  binlog tail, publication gate, and `CdcIndex` fallback.
- No cooperative external barrier, persisted snapshot, external-writer
  detection, signed proof index, or handler 0-RPC path is implemented. Those
  remain required before production claims.

## Tests

- Differential lookup against `MemoryStorage` for positive, NODATA, NXDOMAIN,
  ENT, wildcard, wildcard type mismatch, CNAME, DNAME, delegation, DS-at-cut,
  child-zone selection, and non-authoritative names.
- Signed zones return `Unavailable`.
- Stale generation publication is rejected; a newer generation is installed.
- `IndexedStorage` uses no fallback on a hit, falls back on miss/unavailable,
  and honors authoritative-miss policy.
- `auth-server --name-index` is smoke-tested with UDP positive and NXDOMAIN
  queries.

## Consequences

- The P7 index core is usable as a safe full-build accelerator and publication
  API. ADR 0011 implements continuous MySQL CDC/publication with fallback;
  external barriers, persisted snapshots, and signed proof indexes remain open.
- Signed zones and unknown zones still take the authoritative DB/handler path.
- Memory use is one immutable copy of indexed zone names/RRsets per published
  generation; rebuilds require a second copy during construction.
- A production rollout still needs generation provenance, write-path control,
  CDC gap detection, restart/resync, and measurement of 0-RPC benefit.

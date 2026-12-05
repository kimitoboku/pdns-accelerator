# ADR 0004: SQL reference adapter

Status: Accepted (reference only; not a production fallback)

## Context

Design section 15 compares the Rust engine over a SQL adapter and over the
handler adapter to separate engine gains from handler gains. The SQL adapter
must use the same logical search and the same MySQL schema, but it is not a
production data path.

## Decision

- Add `auth_storage::sql::SqlStorage` behind the `sql` feature.
- `auth-server --mysql-url` uses it only when built with
  `--features sql`; the default server remains memory/handler-only.
- One `REPEATABLE READ` read-only transaction is started
  `WITH CONSISTENT SNAPSHOT`; zone selection, candidate records, glue, and SOA
  are read inside it.
- P4 performs zone discovery with a bounded suffix-name query against
  `domains.name`, using the same suffix candidates as the C++ handler.
- P4 descendant/ENT checks use the ADR 0007 `records.name_reversed` column and
  `domain_id_name_reversed` index when present; the legacy `name LIKE '%.name'`
  query remains a compatibility fallback.
- The adapter performs one candidate-name query for the query path (all
  suffixes under the apex plus `*.` forms), then one glue query only when a
  delegation exists.
- `content`/`prio` conversion is explicit: MX and SRV recombine `prio` with
  `content`, all other types keep `content`. Textual RDATA uses the same
  zonefile parser as fixtures.
- Resolution facts are produced by the same `compute_name_facts` routine as the
  memory adapter. RFC decisions stay in `auth-engine`.
- The adapter defaults to `Unsigned`. DNSSEC metadata handling remains P5.

## Tests

`TEST_MYSQL_URL=... cargo test -p auth-storage --features sql differential`
compares the SQL context against the memory context for positive, NODATA,
NXDOMAIN, ENT, wildcard, referral, DS-at-cut, DNAME, CNAME, and descendant
cases. Ordering is normalised before comparison, not semantics.

`deploy/docker-compose.yml` runs MySQL 8.4, PowerDNS 5.0.10 with the official
gmysql schema, Poweradmin, and `pdns-accelerator` (SQL reference backend). The
compose world is a comparison environment, not a production deployment.

## Open

- Collation fixtures against a real PowerDNS schema.
- Structured `EXPLAIN`/`SHOW CREATE TABLE` capture and index comparison.
- SQL differential under concurrent updates and DDL (the handler adapter has its own P3 snapshot/DDL tests; the SQL comparison remains open).

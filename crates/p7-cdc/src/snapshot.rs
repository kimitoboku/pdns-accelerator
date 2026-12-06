//! MySQL 8.4 full-build snapshot reader.
//!
//! The builder owns a dedicated connection, captures `P0` before opening a
//! `REPEATABLE READ WITH CONSISTENT SNAPSHOT` transaction, reads `domains` and
//! `records` once, and records the observed schema fingerprint. It does not
//! serve queries and does not use the handler RPC.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::SystemTime;

use auth_storage::ZoneSnapshot;
use mysql::prelude::Queryable;
use mysql::{AccessMode, Conn, IsolationLevel, Opts, TxOpts};
use name_index::Generation;

use crate::apply::CdcState;
use crate::error::{CdcError, CdcResult};
use crate::gtid::GtidSet;
use crate::metadata::{SnapshotMetadata, SourceIdentity};
use crate::publish::PublicationCandidate;
use crate::row::{build_zones, BuildBounds, StoredDomain, StoredRecord};
use crate::schema::{load_schema, SchemaMetadata};

const DOMAINS_QUERY: &str = "SELECT id, name FROM domains ORDER BY id";
const RECORDS_QUERY: &str = "\
    SELECT id, domain_id, name, `type`, content, ttl, prio, disabled, auth \
    FROM records ORDER BY domain_id, id";

/// Raw rows retained alongside the immutable zones so CDC can seed from them.
#[derive(Clone, Debug)]
pub struct SnapshotRows {
    pub domains: Vec<StoredDomain>,
    pub records: Vec<StoredRecord>,
}

/// A completed snapshot that has not necessarily been offered yet.
#[derive(Clone, Debug)]
pub struct BuiltSnapshot {
    pub metadata: SnapshotMetadata,
    pub schema: SchemaMetadata,
    pub zones: Vec<ZoneSnapshot>,
    pub rows: SnapshotRows,
    pub bounds: BuildBounds,
}

impl BuiltSnapshot {
    /// Captures the current `gtid_executed` as the publication target.
    pub fn with_target(mut self, target_gtid: GtidSet) -> CdcResult<Self> {
        self.metadata.offer(target_gtid)?;
        Ok(self)
    }

    pub fn into_candidate(self) -> PublicationCandidate {
        PublicationCandidate::new(self.metadata, self.zones)
    }

    /// Seeds mutable CDC state at `P0` from the snapshot rows.
    pub fn into_state(self) -> CdcResult<CdcState> {
        let p0 = self.metadata.p0_gtid.clone();
        CdcState::from_rows(
            self.schema,
            self.rows.domains,
            self.rows.records,
            p0,
            self.bounds,
        )
    }
}

type SnapshotHook = Arc<dyn Fn() + Send + Sync>;

/// Configurable full-build reader.
pub struct SnapshotBuilder {
    opts: Opts,
    bounds: BuildBounds,
    snapshot_open_hook: Option<SnapshotHook>,
}

impl SnapshotBuilder {
    pub fn new(url: &str) -> CdcResult<Self> {
        let opts = Opts::from_url(url).map_err(|err| CdcError::Backend(err.to_string()))?;
        Ok(Self::from_opts(opts))
    }

    pub fn from_opts(opts: Opts) -> Self {
        Self {
            opts,
            bounds: BuildBounds::default(),
            snapshot_open_hook: None,
        }
    }

    pub fn with_bounds(mut self, bounds: BuildBounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// Runs after the consistent-snapshot transaction is open and before any
    /// row is read. Intended for tests that need to commit a concurrent write at
    /// exactly that point.
    pub fn with_snapshot_open_hook<F>(mut self, hook: F) -> Self
    where
        F: Fn() + Send + Sync + 'static,
    {
        self.snapshot_open_hook = Some(Arc::new(hook));
        self
    }

    /// Reads `@@GLOBAL.gtid_executed` on a fresh dedicated connection.
    pub fn capture_gtid(&self) -> CdcResult<GtidSet> {
        let mut conn = self.connection()?;
        read_gtid(&mut conn)
    }

    /// Builds one immutable generation.
    pub fn build(&self, generation: Generation) -> CdcResult<BuiltSnapshot> {
        let build_started_at = SystemTime::now();
        let mut conn = self.connection()?;
        let database = read_database(&mut conn)?;
        let server_uuid = read_server_uuid(&mut conn)?;
        let p0_gtid = read_gtid(&mut conn)?;

        let tx_opts = TxOpts::default()
            .set_isolation_level(Some(IsolationLevel::RepeatableRead))
            .set_with_consistent_snapshot(true)
            .set_access_mode(Some(AccessMode::ReadOnly));
        let mut tx = conn
            .start_transaction(tx_opts)
            .map_err(|err| CdcError::Backend(err.to_string()))?;

        if let Some(hook) = &self.snapshot_open_hook {
            hook();
        }

        let schema = load_schema(&mut tx, &database)?;
        schema.validate_powerdns().map_err(CdcError::Schema)?;

        let domains = fetch_domains(&mut tx, &self.bounds)?;
        let records = fetch_records(&mut tx, &self.bounds)?;
        let zones = build_zones(&domains, &records, &self.bounds)?;

        tx.commit()
            .map_err(|err| CdcError::Backend(err.to_string()))?;
        let built_at = SystemTime::now();

        let metadata = SnapshotMetadata::new(
            generation,
            SourceIdentity::new(server_uuid, database),
            p0_gtid,
            build_started_at,
            built_at,
            schema.fingerprint().clone(),
        )?;

        Ok(BuiltSnapshot {
            metadata,
            schema,
            zones,
            rows: SnapshotRows { domains, records },
            bounds: self.bounds.clone(),
        })
    }

    fn connection(&self) -> CdcResult<Conn> {
        Conn::new(self.opts.clone()).map_err(|err| CdcError::Backend(err.to_string()))
    }
}

fn read_database(conn: &mut Conn) -> CdcResult<String> {
    let database: Option<Option<String>> = conn
        .query_first("SELECT DATABASE()")
        .map_err(|err| CdcError::Backend(err.to_string()))?;
    database
        .flatten()
        .filter(|name| !name.is_empty())
        .ok_or_else(|| CdcError::Backend("connection has no selected database".to_string()))
}

fn read_server_uuid(conn: &mut Conn) -> CdcResult<String> {
    conn.query_first("SELECT @@GLOBAL.server_uuid")
        .map_err(|err| CdcError::Backend(err.to_string()))?
        .ok_or_else(|| CdcError::Backend("server_uuid is unavailable".to_string()))
}

fn read_gtid(conn: &mut Conn) -> CdcResult<GtidSet> {
    let value: Option<String> = conn
        .query_first("SELECT @@GLOBAL.gtid_executed")
        .map_err(|err| CdcError::Backend(err.to_string()))?;
    let set = GtidSet::from_sql(value.as_deref())?;
    Ok(set.unwrap_or_default())
}

fn fetch_domains<Q: mysql::prelude::Queryable + ?Sized>(
    queryable: &mut Q,
    bounds: &BuildBounds,
) -> CdcResult<Vec<StoredDomain>> {
    let rows: Vec<(i64, String)> = queryable
        .exec(DOMAINS_QUERY, ())
        .map_err(|err| CdcError::Backend(err.to_string()))?;
    if rows.len() as u64 > bounds.max_zones {
        return Err(CdcError::BoundExceeded {
            resource: "zones",
            limit: bounds.max_zones,
        });
    }
    Ok(rows
        .into_iter()
        .map(|(id, name)| StoredDomain { id, name })
        .collect())
}

type RecordRow = (
    i64,
    Option<i64>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
);

fn fetch_records<Q: mysql::prelude::Queryable + ?Sized>(
    queryable: &mut Q,
    bounds: &BuildBounds,
) -> CdcResult<Vec<StoredRecord>> {
    let rows: Vec<RecordRow> = queryable
        .exec(RECORDS_QUERY, ())
        .map_err(|err| CdcError::Backend(err.to_string()))?;
    if rows.len() as u64 > bounds.max_records {
        return Err(CdcError::BoundExceeded {
            resource: "records",
            limit: bounds.max_records,
        });
    }

    let mut records = Vec::with_capacity(rows.len());
    let mut bytes = 0u64;
    for (id, domain_id, name, rtype, content, ttl, prio, disabled, auth) in rows {
        bytes = bytes
            .saturating_add(name.as_deref().map_or(0, str::len) as u64)
            .saturating_add(content.as_deref().map_or(0, str::len) as u64);
        if bytes > bounds.max_content_bytes {
            return Err(CdcError::BoundExceeded {
                resource: "content bytes",
                limit: bounds.max_content_bytes,
            });
        }
        records.push(StoredRecord {
            id,
            domain_id,
            name,
            rtype,
            content,
            ttl,
            prio,
            disabled,
            auth,
        });
    }
    Ok(records)
}

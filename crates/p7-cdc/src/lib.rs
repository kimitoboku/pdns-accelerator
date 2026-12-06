//! P7 CDC snapshot and publication control plane.
//!
//! This crate implements the control-plane half of ADR 0011:
//!
//! - [`gtid`] models MySQL executed GTID sets, containment, and union.
//! - [`schema`] fingerprints the `domains`/`records` shape observed through
//!   `information_schema`, including generated columns and indexes.
//! - [`metadata`] carries generation, `P0`/target GTIDs, build times, source
//!   identity, and the schema fingerprint for restart validation.
//! - [`snapshot`] (feature `sql`) builds an immutable snapshot from a consistent
//!   MySQL read view.
//! - [`events`] and [`apply`] define transaction-sized row/DDL events and an
//!   ordered idempotent applier.
//! - [`publish`] gates generation publication on GTID coverage, matching schema,
//!   and a strictly newer generation, then swaps atomically through
//!   [`name_index::PublishedNameIndex`].
//! - [`binlog`] (feature `binlog`) decodes MySQL binlog files using the
//!   external `mysqlbinlog --raw` client and the pure-Rust decoder from
//!   `mysql_common`.
//! - [`tail`] (feature `binlog`) re-opens the transport from the last applied
//!   GTID for continuous, idempotent catch-up.
//! - [`runtime`] (features `sql` + `binlog`) builds, tails, publishes, and
//!   rebuilds generations; [`serve`] gates the index on health and fallback.
//!   Handler 0-RPC remains out of scope by ADR 0011.
//!
//! [`events::BinlogSource`] remains the transport boundary. No live CDC
//! serving path or handler 0-RPC path is claimed here.

#![forbid(unsafe_code)]

pub mod apply;
#[cfg(feature = "binlog")]
pub mod binlog;
pub mod error;
pub mod events;
pub mod gtid;
pub mod health;
pub mod metadata;
pub mod publish;
pub mod row;
#[cfg(all(feature = "sql", feature = "binlog"))]
pub mod runtime;
pub mod schema;
pub mod serve;
#[cfg(feature = "sql")]
pub mod snapshot;
#[cfg(feature = "binlog")]
pub mod tail;
#[cfg(test)]
mod test_support;

pub use apply::{ApplyOutcome, CdcState, CdcStatus, InvalidationReason};
pub use error::{CdcError, CdcResult};
pub use events::{BinlogSource, CdcEvent, DdlEvent, GapEvent, RowChange, SyntheticSource};
pub use gtid::{GtidError, GtidSet, GtidUuid, Interval, TransactionGtid};
pub use health::{
    read_fast_path_enabled, shared_health, CdcHealth, CdcHealthState, SharedCdcHealth,
};
pub use metadata::{SnapshotMetadata, SourceIdentity};
pub use publish::{PublicationCandidate, Publisher};
pub use row::{build_zones, BuildBounds, CellValue, RowImage, StoredDomain, StoredRecord};
#[cfg(all(feature = "sql", feature = "binlog"))]
pub use runtime::{CdcRuntime, CdcRuntimeConfig, CdcTick};
pub use schema::{
    ColumnMetadata, IndexColumn, IndexMetadata, SchemaFingerprint, SchemaMetadata, TableMetadata,
    TableName,
};
pub use serve::CdcIndex;
#[cfg(feature = "sql")]
pub use snapshot::{BuiltSnapshot, SnapshotBuilder, SnapshotRows};
#[cfg(feature = "binlog")]
pub use tail::{MysqlSourceFactory, MysqlbinlogTail, TailOutcome, TailSourceFactory, TailStop};

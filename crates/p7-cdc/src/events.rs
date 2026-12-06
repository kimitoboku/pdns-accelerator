//! CDC input model.
//!
//! The model is transport-neutral so ordering, idempotency, and invalidation
//! can be tested without a live replication stream. The optional `binlog`
//! feature decodes `Gtid`/`Query`/`Table_map`/`*_rows`/`Xid` into these
//! transaction-sized events; [`SyntheticSource`] remains the deterministic test
//! source.

#![forbid(unsafe_code)]

use std::collections::VecDeque;

use crate::error::CdcResult;
use crate::gtid::{GtidSet, TransactionGtid};
use crate::row::RowImage;
use crate::schema::TableName;

/// A full-row change from one transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RowChange {
    Insert {
        table: TableName,
        after: RowImage,
    },
    /// `before` and `after` are full row images. The primary key must not move.
    Update {
        table: TableName,
        before: RowImage,
        after: RowImage,
    },
    Delete {
        table: TableName,
        before: RowImage,
    },
}

impl RowChange {
    pub fn table(&self) -> TableName {
        match self {
            Self::Insert { table, .. }
            | Self::Update { table, .. }
            | Self::Delete { table, .. } => *table,
        }
    }
}

/// A DDL statement that changes the consumed schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DdlEvent {
    pub gtid: TransactionGtid,
    pub schema: Option<String>,
    pub statement: String,
}

/// An explicit gap reported by a source (purged logs, checksum failure, or an
/// unknown range). It is never skipped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GapEvent {
    /// Range the source could not provide.
    pub missing: GtidSet,
    pub reason: String,
}

/// One atomically applied unit from a binlog source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CdcEvent {
    /// A complete row transaction, including transactions with no changes to
    /// `domains`/`records` (so `applied_gtid` still advances).
    Transaction {
        gtid: TransactionGtid,
        changes: Vec<RowChange>,
    },
    /// DDL is a `Query` event with its own GTID and no separate `Xid`.
    Ddl(DdlEvent),
    /// An event the transport could not classify. Fail closed.
    Unknown {
        gtid: Option<TransactionGtid>,
        reason: String,
    },
    /// The source cannot bridge a range. Fail closed and rebuild.
    Gap(GapEvent),
}

impl CdcEvent {
    pub fn transaction(gtid: TransactionGtid, changes: Vec<RowChange>) -> Self {
        Self::Transaction { gtid, changes }
    }

    pub fn gtid(&self) -> Option<&TransactionGtid> {
        match self {
            Self::Transaction { gtid, .. } => Some(gtid),
            Self::Ddl(ddl) => Some(&ddl.gtid),
            Self::Unknown { gtid, .. } => gtid.as_ref(),
            Self::Gap(_) => None,
        }
    }
}

/// Ordered source of CDC events.
///
/// Implementations must return transactions in commit order and must not skip a
/// GTID silently. Retention loss or an unreadable event is reported as
/// [`CdcEvent::Gap`] or [`CdcEvent::Unknown`].
pub trait BinlogSource {
    /// Returns the next event or `None` when the stream is currently drained.
    fn next_event(&mut self) -> CdcResult<Option<CdcEvent>>;

    /// Position the source resumes from, when known.
    fn start_position(&self) -> Option<&GtidSet> {
        None
    }
}

/// Deterministic in-memory source used by tests and by future transport tests.
#[derive(Clone, Debug, Default)]
pub struct SyntheticSource {
    events: VecDeque<CdcEvent>,
    start: Option<GtidSet>,
}

impl SyntheticSource {
    pub fn new(events: impl IntoIterator<Item = CdcEvent>) -> Self {
        Self {
            events: events.into_iter().collect(),
            start: None,
        }
    }

    pub fn with_start_position(mut self, start: GtidSet) -> Self {
        self.start = Some(start);
        self
    }

    pub fn push(&mut self, event: CdcEvent) {
        self.events.push_back(event);
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

impl BinlogSource for SyntheticSource {
    fn next_event(&mut self) -> CdcResult<Option<CdcEvent>> {
        Ok(self.events.pop_front())
    }

    fn start_position(&self) -> Option<&GtidSet> {
        self.start.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_source_preserves_order() {
        let uuid: crate::gtid::GtidUuid = "5a3b6b75-f12d-11f1-a174-a66001aa3c8a".parse().unwrap();
        let first = TransactionGtid::new(uuid.clone(), 1).unwrap();
        let second = TransactionGtid::new(uuid, 2).unwrap();
        let mut source = SyntheticSource::new([
            CdcEvent::transaction(first.clone(), Vec::new()),
            CdcEvent::transaction(second.clone(), Vec::new()),
        ]);
        assert_eq!(source.next_event().unwrap().unwrap().gtid(), Some(&first));
        assert_eq!(source.next_event().unwrap().unwrap().gtid(), Some(&second));
        assert!(source.next_event().unwrap().is_none());
    }
}

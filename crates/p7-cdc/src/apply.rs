//! Ordered, idempotent application of CDC events.
//!
//! State starts from a full snapshot at `P0`. Every transaction is applied
//! atomically by primary key, and a transaction already covered by
//! `applied_gtid` is skipped. That combination makes a replay from `P0`
//! converge even when some transactions also appear in the snapshot read view.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crate::error::{CdcError, CdcResult};
use crate::events::{CdcEvent, GapEvent, RowChange};
use crate::gtid::{GtidSet, TransactionGtid};
use crate::row::{build_zones, BuildBounds, RowImage, StoredDomain, StoredRecord};
use crate::schema::{SchemaMetadata, TableName};

/// Why a generation can no longer be published.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvalidationReason {
    Ddl,
    UnknownEvent,
    Gap,
    SchemaMismatch,
    InvalidRow,
    OutOfOrder,
}

/// Generation state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CdcStatus {
    Active,
    Invalidated {
        reason: InvalidationReason,
        detail: String,
    },
}

impl CdcStatus {
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }
}

/// Result of applying one source event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    Applied,
    /// The transaction was already covered by `applied_gtid`; no row was touched.
    AlreadyApplied,
    /// The event invalidated the generation instead of producing a partial one.
    Invalidated,
}

/// Mutable control-plane state seeded from one immutable snapshot.
#[derive(Clone, Debug)]
pub struct CdcState {
    schema: SchemaMetadata,
    bounds: BuildBounds,
    status: CdcStatus,
    p0_gtid: GtidSet,
    applied_gtid: GtidSet,
    domains: BTreeMap<i64, StoredDomain>,
    records: BTreeMap<i64, StoredRecord>,
    content_bytes: u64,
    events_applied: u64,
    last_gtid: Option<TransactionGtid>,
}

impl CdcState {
    pub fn new(schema: SchemaMetadata, bounds: BuildBounds) -> CdcResult<Self> {
        schema.validate_powerdns().map_err(CdcError::Schema)?;
        Ok(Self {
            schema,
            bounds,
            status: CdcStatus::Active,
            p0_gtid: GtidSet::new(),
            applied_gtid: GtidSet::new(),
            domains: BTreeMap::new(),
            records: BTreeMap::new(),
            content_bytes: 0,
            events_applied: 0,
            last_gtid: None,
        })
    }

    /// Seeds state from the rows read by the snapshot builder. `p0_gtid` is the
    /// position CDC resumes from, so transactions at or below `P0` are skipped.
    pub fn from_rows(
        schema: SchemaMetadata,
        domains: Vec<StoredDomain>,
        records: Vec<StoredRecord>,
        p0_gtid: GtidSet,
        bounds: BuildBounds,
    ) -> CdcResult<Self> {
        schema.validate_powerdns().map_err(CdcError::Schema)?;
        let mut state = Self {
            schema,
            bounds,
            status: CdcStatus::Active,
            p0_gtid: p0_gtid.clone(),
            applied_gtid: p0_gtid,
            domains: BTreeMap::new(),
            records: BTreeMap::new(),
            content_bytes: 0,
            events_applied: 0,
            last_gtid: None,
        };
        for domain in domains {
            if state.domains.insert(domain.id, domain).is_some() {
                return Err(CdcError::Storage(auth_storage::StorageError::InvalidData(
                    "duplicate domain primary key in snapshot".to_string(),
                )));
            }
        }
        for record in records {
            state.insert_seed_record(record)?;
        }
        state.check_bounds()?;
        Ok(state)
    }

    pub fn schema(&self) -> &SchemaMetadata {
        &self.schema
    }

    pub fn bounds(&self) -> &BuildBounds {
        &self.bounds
    }

    pub fn status(&self) -> &CdcStatus {
        &self.status
    }

    pub fn is_active(&self) -> bool {
        self.status.is_active()
    }

    /// Snapshot position this state was seeded from.
    pub fn p0_gtid(&self) -> &GtidSet {
        &self.p0_gtid
    }

    pub fn applied_gtid(&self) -> &GtidSet {
        &self.applied_gtid
    }

    pub fn last_gtid(&self) -> Option<&TransactionGtid> {
        self.last_gtid.as_ref()
    }

    pub fn events_applied(&self) -> u64 {
        self.events_applied
    }

    pub fn domains(&self) -> impl Iterator<Item = &StoredDomain> {
        self.domains.values()
    }

    pub fn records(&self) -> impl Iterator<Item = &StoredRecord> {
        self.records.values()
    }

    /// Builds immutable zones from the current state, or fails if invalidated.
    pub fn snapshots(&self) -> CdcResult<Vec<auth_storage::ZoneSnapshot>> {
        if let CdcStatus::Invalidated { reason, detail } = &self.status {
            return Err(CdcError::Invalidated(format!("{reason:?}: {detail}")));
        }
        let domains: Vec<StoredDomain> = self.domains.values().cloned().collect();
        let records: Vec<StoredRecord> = self.records.values().cloned().collect();
        build_zones(&domains, &records, &self.bounds)
    }

    /// Applies one event. Transactions already in `applied_gtid` are skipped.
    pub fn apply(&mut self, event: CdcEvent) -> CdcResult<ApplyOutcome> {
        if let CdcStatus::Invalidated { reason, detail } = &self.status {
            return Err(CdcError::Invalidated(format!("{reason:?}: {detail}")));
        }

        match event {
            CdcEvent::Transaction { gtid, changes } => self.apply_transaction(gtid, changes),
            CdcEvent::Ddl(ddl) => {
                self.record_gtid(&ddl.gtid);
                Ok(self.invalidate(
                    InvalidationReason::Ddl,
                    "DDL touching the consumed schema".to_string(),
                ))
            }
            CdcEvent::Unknown { gtid, reason } => {
                if let Some(gtid) = gtid {
                    self.record_gtid(&gtid);
                }
                Ok(self.invalidate(InvalidationReason::UnknownEvent, reason))
            }
            CdcEvent::Gap(GapEvent { missing, reason }) => Ok(self.invalidate(
                InvalidationReason::Gap,
                format!("missing {missing}: {reason}"),
            )),
        }
    }

    fn apply_transaction(
        &mut self,
        gtid: TransactionGtid,
        changes: Vec<RowChange>,
    ) -> CdcResult<ApplyOutcome> {
        let transaction_set = gtid.as_set();
        if self.applied_gtid.covers(&transaction_set) {
            return Ok(ApplyOutcome::AlreadyApplied);
        }

        // A sequence below the highest applied sequence for this UUID but not
        // covered means the stream left a hole. A future transport must report
        // filtered-out transactions as empty transactions so sequence numbers
        // stay contiguous.
        if let Some(intervals) = self.applied_gtid.intervals_for(gtid.uuid()) {
            if let Some(highest) = intervals.last() {
                if gtid.sequence() <= highest.end() {
                    return Err(self.gap_error(format!(
                        "transaction {gtid} is below the applied range but not covered"
                    )));
                }
            }
        }

        for change in changes {
            if let Err(err) = self.apply_change(change) {
                let detail = err.to_string();
                self.invalidate(InvalidationReason::InvalidRow, detail);
                return Err(err);
            }
            if let Err(err) = self.check_bounds() {
                let detail = err.to_string();
                self.invalidate(InvalidationReason::InvalidRow, detail);
                return Err(err);
            }
        }

        self.applied_gtid.extend(&transaction_set);
        self.events_applied = self.events_applied.saturating_add(1);
        self.last_gtid = Some(gtid);
        Ok(ApplyOutcome::Applied)
    }

    fn apply_change(&mut self, change: RowChange) -> CdcResult<()> {
        let table = change.table();
        match change {
            RowChange::Insert { after, .. } => {
                ensure_image_table(table, &after)?;
                match table {
                    TableName::Domains => {
                        let row = after.to_domain(&self.schema)?;
                        self.domains.insert(row.id, row);
                    }
                    TableName::Records => {
                        let row = after.to_record(&self.schema)?;
                        self.upsert_record(row);
                    }
                }
            }
            RowChange::Update { before, after, .. } => {
                ensure_image_table(table, &before)?;
                ensure_image_table(table, &after)?;
                match table {
                    TableName::Domains => {
                        let before = before.to_domain(&self.schema)?;
                        let after = after.to_domain(&self.schema)?;
                        if before.id != after.id {
                            return Err(CdcError::InvalidEvent(
                                "domains UPDATE moved the primary key".to_string(),
                            ));
                        }
                        self.domains.insert(after.id, after);
                    }
                    TableName::Records => {
                        let before = before.to_record(&self.schema)?;
                        let after = after.to_record(&self.schema)?;
                        if before.id != after.id {
                            return Err(CdcError::InvalidEvent(
                                "records UPDATE moved the primary key".to_string(),
                            ));
                        }
                        self.upsert_record(after);
                    }
                }
            }
            RowChange::Delete { before, .. } => {
                ensure_image_table(table, &before)?;
                match table {
                    TableName::Domains => {
                        let row = before.to_domain(&self.schema)?;
                        self.domains.remove(&row.id);
                    }
                    TableName::Records => {
                        let row = before.to_record(&self.schema)?;
                        self.remove_record(&row.id);
                    }
                }
            }
        }
        Ok(())
    }

    fn insert_seed_record(&mut self, record: StoredRecord) -> CdcResult<()> {
        if self.records.contains_key(&record.id) {
            return Err(CdcError::Storage(auth_storage::StorageError::InvalidData(
                "duplicate record primary key in snapshot".to_string(),
            )));
        }
        self.content_bytes = self.content_bytes.saturating_add(record_bytes(&record));
        self.records.insert(record.id, record);
        Ok(())
    }

    fn upsert_record(&mut self, record: StoredRecord) {
        if let Some(previous) = self.records.insert(record.id, record.clone()) {
            self.content_bytes = self.content_bytes.saturating_sub(record_bytes(&previous));
        }
        self.content_bytes = self.content_bytes.saturating_add(record_bytes(&record));
    }

    fn remove_record(&mut self, id: &i64) {
        if let Some(previous) = self.records.remove(id) {
            self.content_bytes = self.content_bytes.saturating_sub(record_bytes(&previous));
        }
    }

    fn record_gtid(&mut self, gtid: &TransactionGtid) {
        self.applied_gtid.extend(&gtid.as_set());
        self.last_gtid = Some(gtid.clone());
    }

    fn invalidate(&mut self, reason: InvalidationReason, detail: String) -> ApplyOutcome {
        tracing::warn!(?reason, "P7 CDC generation invalidated");
        self.status = CdcStatus::Invalidated { reason, detail };
        ApplyOutcome::Invalidated
    }

    fn gap_error(&mut self, detail: String) -> CdcError {
        self.invalidate(InvalidationReason::OutOfOrder, detail.clone());
        CdcError::Gap(detail)
    }

    fn check_bounds(&self) -> CdcResult<()> {
        check("zones", self.domains.len() as u64, self.bounds.max_zones)?;
        check(
            "records",
            self.records.len() as u64,
            self.bounds.max_records,
        )?;
        check(
            "content bytes",
            self.content_bytes,
            self.bounds.max_content_bytes,
        )
    }
}

fn ensure_image_table(expected: TableName, image: &RowImage) -> CdcResult<()> {
    if expected != image.table {
        return Err(CdcError::InvalidEvent(format!(
            "change table {expected} does not match row image table {}",
            image.table
        )));
    }
    Ok(())
}

fn check(resource: &'static str, value: u64, limit: u64) -> CdcResult<()> {
    if value > limit {
        return Err(CdcError::BoundExceeded { resource, limit });
    }
    Ok(())
}

fn record_bytes(record: &StoredRecord) -> u64 {
    record.name.as_deref().map_or(0, str::len) as u64
        + record.content.as_deref().map_or(0, str::len) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::DdlEvent;
    use crate::gtid::{GtidUuid, TransactionGtid};
    use crate::row::CellValue;
    use crate::test_support::{domain, record, schema, soa};

    fn gtid(sequence: u64) -> TransactionGtid {
        TransactionGtid::new(
            GtidUuid::parse("5a3b6b75-f12d-11f1-a174-a66001aa3c8a").unwrap(),
            sequence,
        )
        .unwrap()
    }

    fn seed_state() -> CdcState {
        CdcState::from_rows(
            schema(true),
            vec![domain(1, "example.com")],
            vec![
                soa(1, 1),
                record(2, 1, "www.example.com", Some("A"), "192.0.2.1"),
            ],
            GtidSet::parse("5a3b6b75-f12d-11f1-a174-a66001aa3c8a:1-5").unwrap(),
            BuildBounds::default(),
        )
        .unwrap()
    }

    fn insert(record: StoredRecord) -> CdcEvent {
        CdcEvent::transaction(
            gtid(100),
            vec![RowChange::Insert {
                table: TableName::Records,
                after: record.to_row_image(),
            }],
        )
    }

    #[test]
    fn duplicate_transaction_is_skipped() {
        let mut state = seed_state();
        let event = insert(record(3, 1, "new.example.com", Some("A"), "192.0.2.3"));
        assert_eq!(state.apply(event.clone()).unwrap(), ApplyOutcome::Applied);
        assert_eq!(state.apply(event).unwrap(), ApplyOutcome::AlreadyApplied);
        assert_eq!(state.records().count(), 3);
    }

    #[test]
    fn replay_from_p0_converges() {
        let initial_domains = vec![domain(1, "example.com")];
        let initial_records = vec![
            soa(1, 1),
            record(2, 1, "www.example.com", Some("A"), "192.0.2.1"),
        ];
        let p0 = GtidSet::parse("5a3b6b75-f12d-11f1-a174-a66001aa3c8a:1-5").unwrap();
        let mut live = CdcState::from_rows(
            schema(true),
            initial_domains.clone(),
            initial_records.clone(),
            p0.clone(),
            BuildBounds::default(),
        )
        .unwrap();

        let updated = record(2, 1, "www.example.com", Some("A"), "192.0.2.99");
        let events = [
            CdcEvent::transaction(
                gtid(6),
                vec![RowChange::Update {
                    table: TableName::Records,
                    before: record(2, 1, "www.example.com", Some("A"), "192.0.2.1").to_row_image(),
                    after: updated.to_row_image(),
                }],
            ),
            insert(record(3, 1, "new.example.com", Some("A"), "192.0.2.3")),
        ];
        for event in events.iter().cloned() {
            assert_eq!(live.apply(event).unwrap(), ApplyOutcome::Applied);
        }

        let mut replay = CdcState::from_rows(
            schema(true),
            initial_domains,
            initial_records,
            p0,
            BuildBounds::default(),
        )
        .unwrap();
        for event in events {
            assert_eq!(replay.apply(event).unwrap(), ApplyOutcome::Applied);
        }

        assert_eq!(
            live.snapshots().unwrap().len(),
            replay.snapshots().unwrap().len()
        );
        assert_eq!(
            live.records().cloned().collect::<Vec<_>>(),
            replay.records().cloned().collect::<Vec<_>>()
        );
        assert_eq!(live.applied_gtid(), replay.applied_gtid());
    }

    #[test]
    fn generated_column_in_image_is_ignored() {
        let mut state = seed_state();
        let mut image = record(3, 1, "gen.example.com", Some("A"), "192.0.2.3").to_row_image();
        image.insert(
            "name_reversed",
            CellValue::Bytes(b"moc.elpmaxe.neg".to_vec()),
        );
        let event = CdcEvent::transaction(
            gtid(7),
            vec![RowChange::Insert {
                table: TableName::Records,
                after: image,
            }],
        );
        assert_eq!(state.apply(event).unwrap(), ApplyOutcome::Applied);
        assert!(state.records().any(|record| record.id == 3));
    }

    #[test]
    fn ddl_unknown_and_gap_invalidate() {
        for event in [
            CdcEvent::Ddl(DdlEvent {
                gtid: gtid(8),
                schema: Some("pdns".to_string()),
                statement: "ALTER TABLE records ADD COLUMN x INT".to_string(),
            }),
            CdcEvent::Unknown {
                gtid: Some(gtid(9)),
                reason: "unrecognized row event".to_string(),
            },
            CdcEvent::Gap(GapEvent {
                missing: GtidSet::parse("5a3b6b75-f12d-11f1-a174-a66001aa3c8a:7-9").unwrap(),
                reason: "purged".to_string(),
            }),
        ] {
            let mut state = seed_state();
            assert_eq!(state.apply(event).unwrap(), ApplyOutcome::Invalidated);
            assert!(!state.is_active());
            assert!(state.snapshots().is_err());
            assert!(state
                .apply(CdcEvent::transaction(gtid(200), Vec::new()))
                .is_err());
        }
    }

    #[test]
    fn hole_below_applied_range_invalidates() {
        let mut state = CdcState::from_rows(
            schema(true),
            vec![domain(1, "example.com")],
            vec![soa(1, 1)],
            GtidSet::parse("5a3b6b75-f12d-11f1-a174-a66001aa3c8a:1-2:4-5").unwrap(),
            BuildBounds::default(),
        )
        .unwrap();
        let event = CdcEvent::transaction(gtid(3), Vec::new());
        assert!(matches!(state.apply(event), Err(CdcError::Gap(_))));
        assert!(!state.is_active());
    }

    #[test]
    fn update_delete_and_disabled_toggle_converge() {
        let mut state = seed_state();
        let before = record(2, 1, "www.example.com", Some("A"), "192.0.2.1");
        let mut disabled = before.clone();
        disabled.disabled = Some(1);
        state
            .apply(CdcEvent::transaction(
                gtid(10),
                vec![RowChange::Update {
                    table: TableName::Records,
                    before: before.to_row_image(),
                    after: disabled.to_row_image(),
                }],
            ))
            .unwrap();
        assert!(!state.snapshots().unwrap().iter().any(|zone| zone
            .iter_nodes()
            .any(|(name, _)| name.to_string() == "www.example.com")));

        state
            .apply(CdcEvent::transaction(
                gtid(11),
                vec![RowChange::Delete {
                    table: TableName::Records,
                    before: disabled.to_row_image(),
                }],
            ))
            .unwrap();
        assert!(!state.records().any(|record| record.id == 2));
        // Deleting an already missing primary key is an idempotent no-op for a
        // later duplicate replay.
        state
            .apply(CdcEvent::transaction(
                gtid(12),
                vec![RowChange::Delete {
                    table: TableName::Records,
                    before: disabled.to_row_image(),
                }],
            ))
            .unwrap();
    }

    #[test]
    fn primary_key_change_is_rejected() {
        let mut state = seed_state();
        let before = record(2, 1, "www.example.com", Some("A"), "192.0.2.1");
        let after = record(20, 1, "www.example.com", Some("A"), "192.0.2.1");
        let event = CdcEvent::transaction(
            gtid(20),
            vec![RowChange::Update {
                table: TableName::Records,
                before: before.to_row_image(),
                after: after.to_row_image(),
            }],
        );
        assert!(state.apply(event).is_err());
        assert!(!state.is_active());
    }

    #[test]
    fn empty_transaction_advances_position() {
        let mut state = seed_state();
        assert_eq!(
            state
                .apply(CdcEvent::transaction(gtid(6), Vec::new()))
                .unwrap(),
            ApplyOutcome::Applied
        );
        assert!(state
            .applied_gtid()
            .covers(&GtidSet::parse("5a3b6b75-f12d-11f1-a174-a66001aa3c8a:1-6").unwrap()));
    }

    #[test]
    fn bounds_are_enforced() {
        let mut state = CdcState::from_rows(
            schema(true),
            vec![domain(1, "example.com")],
            vec![soa(1, 1)],
            GtidSet::new(),
            BuildBounds {
                max_records: 1,
                ..BuildBounds::default()
            },
        )
        .unwrap();
        assert!(state
            .apply(insert(record(
                2,
                1,
                "x.example.com",
                Some("A"),
                "192.0.2.2"
            )))
            .is_err());
        assert!(!state.is_active());
    }
}

//! Continuous binlog tail built on the one-shot MySQL transport.
//!
//! Each poll opens a fresh [`MysqlbinlogSource`] from the last successfully
//! applied GTID. The source skips covered transactions, reads the currently
//! visible binlog files, and returns new transactions in commit order. A
//! transaction at the end of the active file that is not yet committed is
//! dropped by the source and picked up on the next poll. Re-polling from the
//! applied GTID makes the tail idempotent and gap-free at the GTID level.
//!
//! The transport still fetches whole files through `mysqlbinlog --raw`; this
//! implementation trades fetch bandwidth for a small, auditable resume rule.
//! A future transport can add byte-position resume without changing the
//! controller contract.

#![forbid(unsafe_code)]

use crate::binlog::{MysqlbinlogConfig, MysqlbinlogSource};
use crate::error::CdcResult;
use crate::events::{BinlogSource, CdcEvent};
use crate::gtid::GtidSet;
use crate::schema::SchemaMetadata;

/// Why the tail stopped producing events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailStop {
    /// DDL touching the consumed schema; a rebuild is required.
    Ddl,
    /// Unknown/unsupported event; fail closed.
    Unknown,
    /// The source could not bridge a GTID range; a rebuild is required.
    Gap,
}

impl TailStop {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ddl => "ddl",
            Self::Unknown => "unknown",
            Self::Gap => "gap",
        }
    }
}

/// Result of one catch-up poll.
#[derive(Clone, Debug)]
pub struct TailOutcome {
    pub events: u64,
    pub applied: GtidSet,
    pub stop: Option<TailStop>,
}

/// Factory used by the tail. Tests provide synthetic batches; production uses
/// [`MysqlSourceFactory`].
pub trait TailSourceFactory {
    fn open(&mut self, start: &GtidSet) -> CdcResult<Box<dyn BinlogSource>>;
}

/// Production factory over the one-shot MySQL transport.
pub struct MysqlSourceFactory {
    config: MysqlbinlogConfig,
    schema: SchemaMetadata,
}

impl MysqlSourceFactory {
    pub fn new(config: MysqlbinlogConfig, schema: SchemaMetadata) -> Self {
        Self { config, schema }
    }

    pub fn config(&self) -> &MysqlbinlogConfig {
        &self.config
    }
}

impl TailSourceFactory for MysqlSourceFactory {
    fn open(&mut self, start: &GtidSet) -> CdcResult<Box<dyn BinlogSource>> {
        let mut config = self.config.clone();
        config.start_gtid = start.clone();
        Ok(Box::new(MysqlbinlogSource::new(
            config,
            self.schema.clone(),
        )?))
    }
}

/// Idempotent continuous tail. `applied` advances only after the consumer
/// successfully applied an event.
pub struct MysqlbinlogTail<F: TailSourceFactory = MysqlSourceFactory> {
    factory: F,
    applied: GtidSet,
    stopped: Option<TailStop>,
}

impl<F: TailSourceFactory> MysqlbinlogTail<F> {
    pub fn new(factory: F, start: GtidSet) -> Self {
        Self {
            factory,
            applied: start,
            stopped: None,
        }
    }

    /// Last successfully applied position.
    pub fn applied(&self) -> &GtidSet {
        &self.applied
    }

    /// Stop reason, once a DDL/gap/unknown event has been observed.
    pub fn stopped(&self) -> Option<TailStop> {
        self.stopped
    }

    pub fn factory(&self) -> &F {
        &self.factory
    }

    /// Polls the source once and applies every event through `apply`.
    ///
    /// The callback is invoked before the GTID is marked applied. If the
    /// callback fails, the tail returns an error and the event is replayed on
    /// the next poll.
    pub fn catch_up<C>(&mut self, mut apply: C) -> CdcResult<TailOutcome>
    where
        C: FnMut(CdcEvent) -> CdcResult<()>,
    {
        if let Some(stop) = self.stopped {
            return Ok(TailOutcome {
                events: 0,
                applied: self.applied.clone(),
                stop: Some(stop),
            });
        }

        let mut source = self.factory.open(&self.applied)?;
        let mut events = 0u64;
        while let Some(event) = source.next_event()? {
            let (gtid, stop) = match &event {
                CdcEvent::Transaction { gtid, .. } => (Some(gtid.clone()), None),
                CdcEvent::Ddl(ddl) => (Some(ddl.gtid.clone()), Some(TailStop::Ddl)),
                CdcEvent::Unknown { gtid, .. } => (gtid.clone(), Some(TailStop::Unknown)),
                CdcEvent::Gap(_) => (None, Some(TailStop::Gap)),
            };
            apply(event)?;
            if let Some(gtid) = gtid {
                self.applied.extend(&gtid.as_set());
            }
            events = events.saturating_add(1);
            if let Some(stop) = stop {
                self.stopped = Some(stop);
                break;
            }
        }

        Ok(TailOutcome {
            events,
            applied: self.applied.clone(),
            stop: self.stopped,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    use crate::events::{DdlEvent, GapEvent, SyntheticSource};
    use crate::gtid::{GtidUuid, TransactionGtid};

    const UUID: &str = "5a3b6b75-f12d-11f1-a174-a66001aa3c8a";

    fn gtid(sequence: u64) -> TransactionGtid {
        TransactionGtid::new(UUID.parse::<GtidUuid>().unwrap(), sequence).unwrap()
    }

    struct BatchFactory {
        batches: VecDeque<Vec<CdcEvent>>,
        starts: Vec<GtidSet>,
    }

    impl BatchFactory {
        fn new(batches: Vec<Vec<CdcEvent>>) -> Self {
            Self {
                batches: batches.into(),
                starts: Vec::new(),
            }
        }
    }

    impl TailSourceFactory for BatchFactory {
        fn open(&mut self, start: &GtidSet) -> CdcResult<Box<dyn BinlogSource>> {
            self.starts.push(start.clone());
            let batch = self.batches.pop_front().unwrap_or_default();
            Ok(Box::new(SyntheticSource::new(batch)))
        }
    }

    fn transaction(sequence: u64) -> CdcEvent {
        CdcEvent::transaction(gtid(sequence), Vec::new())
    }

    #[test]
    fn polls_from_the_last_applied_gtid() {
        let mut tail = MysqlbinlogTail::new(
            BatchFactory::new(vec![
                vec![transaction(1), transaction(2)],
                vec![transaction(3)],
            ]),
            GtidSet::new(),
        );

        let first = tail.catch_up(|_| Ok(())).unwrap();
        assert_eq!(first.events, 2);
        assert_eq!(tail.applied().to_string(), format!("{UUID}:1-2"));

        let second = tail.catch_up(|_| Ok(())).unwrap();
        assert_eq!(second.events, 1);
        assert_eq!(tail.applied().to_string(), format!("{UUID}:1-3"));
        assert_eq!(tail.factory().starts[1].to_string(), format!("{UUID}:1-2"));
    }

    #[test]
    fn ddl_stops_and_advances_the_applied_gtid() {
        let ddl = CdcEvent::Ddl(DdlEvent {
            gtid: gtid(1),
            schema: Some("pdns".to_string()),
            statement: "ALTER TABLE records ADD COLUMN marker INT".to_string(),
        });
        let mut tail = MysqlbinlogTail::new(
            BatchFactory::new(vec![vec![ddl], vec![transaction(2)]]),
            GtidSet::new(),
        );

        let first = tail.catch_up(|_| Ok(())).unwrap();
        assert_eq!(first.stop, Some(TailStop::Ddl));
        assert_eq!(tail.applied().to_string(), format!("{UUID}:1"));

        let second = tail.catch_up(|_| Ok(())).unwrap();
        assert_eq!(second.events, 0);
        assert_eq!(second.stop, Some(TailStop::Ddl));
    }

    #[test]
    fn gap_stops_without_advancing() {
        let gap = CdcEvent::Gap(GapEvent {
            missing: GtidSet::parse(&format!("{UUID}:2-3")).unwrap(),
            reason: "purged".to_string(),
        });
        let mut tail = MysqlbinlogTail::new(BatchFactory::new(vec![vec![gap]]), GtidSet::new());
        let outcome = tail.catch_up(|_| Ok(())).unwrap();
        assert_eq!(outcome.stop, Some(TailStop::Gap));
        assert!(tail.applied().is_empty());
    }

    #[test]
    fn apply_failure_does_not_advance() {
        let mut tail = MysqlbinlogTail::new(
            BatchFactory::new(vec![vec![transaction(1)], vec![transaction(1)]]),
            GtidSet::new(),
        );
        let error = tail
            .catch_up(|_| Err(crate::error::CdcError::InvalidEvent("test".to_string())))
            .unwrap_err();
        assert!(matches!(error, crate::error::CdcError::InvalidEvent(_)));
        assert!(tail.applied().is_empty());

        let outcome = tail.catch_up(|_| Ok(())).unwrap();
        assert_eq!(outcome.events, 1);
        assert_eq!(tail.applied().to_string(), format!("{UUID}:1"));
    }
}

//! GTID set parsing, containment, and union.
//!
//! MySQL emits executed GTIDs as `uuid:1-5:8,uuid2:1-2`. A set is a map from
//! source UUID to inclusive sequence intervals. Empty strings are valid and
//! mean "no transactions"; absence of a value is represented by `None` so a
//! caller cannot mistake an unread position for an empty one.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

/// A syntactically valid MySQL source UUID, stored lowercase.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GtidUuid(String);

impl GtidUuid {
    /// Parses the canonical `8-4-4-4-12` hexadecimal form.
    pub fn parse(text: &str) -> Result<Self, GtidError> {
        let bytes = text.as_bytes();
        if bytes.len() != 36 {
            return Err(GtidError::InvalidUuid(text.to_string()));
        }
        for (index, byte) in bytes.iter().enumerate() {
            match index {
                8 | 13 | 18 | 23 => {
                    if *byte != b'-' {
                        return Err(GtidError::InvalidUuid(text.to_string()));
                    }
                }
                _ => {
                    if !byte.is_ascii_hexdigit() {
                        return Err(GtidError::InvalidUuid(text.to_string()));
                    }
                }
            }
        }
        Ok(Self(text.to_ascii_lowercase()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for GtidUuid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for GtidUuid {
    type Err = GtidError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// One inclusive transaction interval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Interval {
    start: u64,
    end: u64,
}

impl Interval {
    pub fn new(start: u64, end: u64) -> Result<Self, GtidError> {
        if start == 0 || end == 0 || end < start {
            return Err(GtidError::InvalidInterval(start, end));
        }
        Ok(Self { start, end })
    }

    pub fn single(sequence: u64) -> Result<Self, GtidError> {
        Self::new(sequence, sequence)
    }

    pub fn start(&self) -> u64 {
        self.start
    }

    pub fn end(&self) -> u64 {
        self.end
    }

    pub fn contains(&self, other: &Interval) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    pub fn transaction_count(&self) -> u64 {
        self.end - self.start + 1
    }

    fn merge(self, other: Self) -> Self {
        Self {
            start: self.start.min(other.start),
            end: self.end.max(other.end),
        }
    }

    fn is_adjacent_or_overlapping(&self, other: &Self) -> bool {
        self.start <= other.end.saturating_add(1) && other.start <= self.end.saturating_add(1)
    }
}

impl fmt::Display for Interval {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(formatter, "{}", self.start)
        } else {
            write!(formatter, "{}-{}", self.start, self.end)
        }
    }
}

/// A MySQL executed-GTID set.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GtidSet {
    intervals: BTreeMap<GtidUuid, Vec<Interval>>,
}

impl GtidSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses a textual `gtid_executed` value. An empty string is an empty set.
    pub fn parse(text: &str) -> Result<Self, GtidError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(Self::new());
        }
        let mut set = Self::new();
        for part in trimmed.split(',') {
            let part = part.trim();
            if part.is_empty() {
                return Err(GtidError::EmptySegment);
            }
            let mut fields = part.split(':');
            let uuid = fields
                .next()
                .filter(|uuid| !uuid.is_empty())
                .ok_or(GtidError::MissingUuid)?;
            let uuid = GtidUuid::parse(uuid)?;
            let mut saw_interval = false;
            for field in fields {
                let interval = parse_interval(field.trim())?;
                set.insert_interval(uuid.clone(), interval);
                saw_interval = true;
            }
            if !saw_interval {
                return Err(GtidError::MissingInterval(uuid.to_string()));
            }
        }
        Ok(set)
    }

    /// Distinguishes "not read" (`None`) from a genuinely empty executed set.
    pub fn from_sql(value: Option<&str>) -> Result<Option<Self>, GtidError> {
        value.map(Self::parse).transpose()
    }

    pub fn is_empty(&self) -> bool {
        self.intervals.is_empty()
    }

    pub fn uuids(&self) -> impl Iterator<Item = &GtidUuid> {
        self.intervals.keys()
    }

    pub fn intervals_for(&self, uuid: &GtidUuid) -> Option<&[Interval]> {
        self.intervals.get(uuid).map(Vec::as_slice)
    }

    /// Total number of transactions, used for reported lag.
    pub fn transaction_count(&self) -> u64 {
        self.intervals
            .values()
            .flat_map(|intervals| intervals.iter())
            .fold(0u64, |total, interval| {
                total.saturating_add(interval.transaction_count())
            })
    }

    /// Inserts one transaction sequence and keeps the interval list canonical.
    pub fn insert_sequence(&mut self, uuid: GtidUuid, sequence: u64) -> Result<(), GtidError> {
        self.insert_interval(uuid, Interval::single(sequence)?);
        Ok(())
    }

    pub fn insert_interval(&mut self, uuid: GtidUuid, interval: Interval) {
        let intervals = self.intervals.entry(uuid).or_default();
        intervals.push(interval);
        intervals.sort_unstable();
        let mut merged: Vec<Interval> = Vec::with_capacity(intervals.len());
        for interval in intervals.drain(..) {
            match merged.last_mut() {
                Some(previous) if previous.is_adjacent_or_overlapping(&interval) => {
                    *previous = previous.merge(interval);
                }
                _ => merged.push(interval),
            }
        }
        *intervals = merged;
    }

    /// Returns true when every transaction in `target` is present in `self`.
    ///
    /// An empty target is covered by every set, including an empty set.
    pub fn covers(&self, target: &GtidSet) -> bool {
        target.intervals.iter().all(|(uuid, target_intervals)| {
            let Some(applied_intervals) = self.intervals.get(uuid) else {
                return false;
            };
            target_intervals.iter().all(|target_interval| {
                applied_intervals
                    .iter()
                    .any(|applied_interval| applied_interval.contains(target_interval))
            })
        })
    }

    /// Returns a canonical union without mutating either input.
    pub fn union(&self, other: &GtidSet) -> GtidSet {
        let mut combined = self.clone();
        for (uuid, intervals) in &other.intervals {
            for interval in intervals {
                combined.insert_interval(uuid.clone(), *interval);
            }
        }
        combined
    }

    /// Merges `other` into this set.
    pub fn extend(&mut self, other: &GtidSet) {
        for (uuid, intervals) in &other.intervals {
            for interval in intervals {
                self.insert_interval(uuid.clone(), *interval);
            }
        }
    }

    pub fn from_transaction(transaction: &TransactionGtid) -> Self {
        let mut set = Self::new();
        set.insert_interval(
            transaction.uuid.clone(),
            Interval::single(transaction.sequence)
                .expect("a transaction sequence is always non-zero"),
        );
        set
    }
}

impl fmt::Display for GtidSet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first_uuid = true;
        for (uuid, intervals) in &self.intervals {
            if !first_uuid {
                formatter.write_str(",")?;
            }
            first_uuid = false;
            write!(formatter, "{uuid}")?;
            for interval in intervals {
                write!(formatter, ":{interval}")?;
            }
        }
        Ok(())
    }
}

impl FromStr for GtidSet {
    type Err = GtidError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

/// One transaction identity (`uuid:sequence`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransactionGtid {
    uuid: GtidUuid,
    sequence: u64,
}

impl TransactionGtid {
    pub fn new(uuid: GtidUuid, sequence: u64) -> Result<Self, GtidError> {
        if sequence == 0 {
            return Err(GtidError::InvalidInterval(0, 0));
        }
        Ok(Self { uuid, sequence })
    }

    pub fn parse(text: &str) -> Result<Self, GtidError> {
        let (uuid, sequence) = text
            .trim()
            .split_once(':')
            .ok_or(GtidError::MissingSequence)?;
        let uuid = GtidUuid::parse(uuid)?;
        let sequence = sequence
            .parse::<u64>()
            .map_err(|_| GtidError::InvalidSequence(sequence.to_string()))?;
        Self::new(uuid, sequence)
    }

    pub fn uuid(&self) -> &GtidUuid {
        &self.uuid
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn as_set(&self) -> GtidSet {
        GtidSet::from_transaction(self)
    }
}

impl fmt::Display for TransactionGtid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.uuid, self.sequence)
    }
}

impl FromStr for TransactionGtid {
    type Err = GtidError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::parse(text)
    }
}

fn parse_interval(text: &str) -> Result<Interval, GtidError> {
    if text.is_empty() {
        return Err(GtidError::EmptyInterval);
    }
    match text.split_once('-') {
        Some((start, end)) => {
            let start = start
                .parse::<u64>()
                .map_err(|_| GtidError::InvalidSequence(start.to_string()))?;
            let end = end
                .parse::<u64>()
                .map_err(|_| GtidError::InvalidSequence(end.to_string()))?;
            Interval::new(start, end)
        }
        None => {
            let sequence = text
                .parse::<u64>()
                .map_err(|_| GtidError::InvalidSequence(text.to_string()))?;
            Interval::single(sequence)
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GtidError {
    #[error("invalid source UUID {0:?}")]
    InvalidUuid(String),
    #[error("invalid GTID interval {0}-{1}")]
    InvalidInterval(u64, u64),
    #[error("invalid GTID sequence {0:?}")]
    InvalidSequence(String),
    #[error("empty GTID segment")]
    EmptySegment,
    #[error("GTID segment is missing a source UUID")]
    MissingUuid,
    #[error("GTID source {0} has no intervals")]
    MissingInterval(String),
    #[error("transaction GTID is missing a sequence")]
    MissingSequence,
    #[error("empty GTID interval")]
    EmptyInterval,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uuid(text: &str) -> GtidUuid {
        GtidUuid::parse(text).unwrap()
    }

    const A: &str = "5a3b6b75-f12d-11f1-a174-a66001aa3c8a";
    const B: &str = "8d1f2c34-0000-11f1-8c22-0242ac120002";

    #[test]
    fn parses_single_and_multiple_intervals() {
        let set = GtidSet::parse(&format!("{A}:1-5:8")).unwrap();
        assert_eq!(set.intervals_for(&uuid(A)).unwrap().len(), 2);
        assert_eq!(
            set.intervals_for(&uuid(A)).unwrap()[0],
            Interval::new(1, 5).unwrap()
        );
        assert_eq!(
            set.intervals_for(&uuid(A)).unwrap()[1],
            Interval::new(8, 8).unwrap()
        );
        assert_eq!(set.transaction_count(), 6);
    }

    #[test]
    fn parses_multiple_sources_and_roundtrips() {
        let text = format!("{A}:1-5:8,{B}:1-2");
        let set = GtidSet::parse(&text).unwrap();
        assert_eq!(set.to_string(), text);
        assert_eq!(set.uuids().count(), 2);
        assert_eq!(set.transaction_count(), 8);
    }

    #[test]
    fn canonicalises_overlapping_and_adjacent_intervals() {
        let set = GtidSet::parse(&format!("{A}:1-3:4-8:6-10")).unwrap();
        assert_eq!(set.to_string(), format!("{A}:1-10"));
    }

    #[test]
    fn empty_input_is_an_empty_set() {
        let set = GtidSet::parse("   ").unwrap();
        assert!(set.is_empty());
        assert_eq!(set.transaction_count(), 0);
        assert_eq!(set.to_string(), "");
        assert!(GtidSet::from_sql(None).unwrap().is_none());
        assert!(GtidSet::from_sql(Some("")).unwrap().unwrap().is_empty());
    }

    #[test]
    fn containment_handles_disjoint_intervals_and_sources() {
        let applied = GtidSet::parse(&format!("{A}:1-10,{B}:1-2")).unwrap();
        assert!(applied.covers(&GtidSet::parse(&format!("{A}:1-5:8,{B}:2")).unwrap()));
        assert!(!applied.covers(&GtidSet::parse(&format!("{A}:1-11")).unwrap()));
        assert!(!applied.covers(&GtidSet::parse(&format!("{A}:1-5:9-11")).unwrap()));
        assert!(!applied
            .covers(&GtidSet::parse("5a3b6b75-f12d-11f1-a174-a66001aa3c8a:1-3:12").unwrap()));
        assert!(!applied.covers(&GtidSet::parse(&format!("{B}:3")).unwrap()));
    }

    #[test]
    fn empty_target_is_covered_but_empty_applied_is_not() {
        let empty = GtidSet::new();
        assert!(empty.covers(&GtidSet::new()));
        assert!(GtidSet::parse(&format!("{A}:1-2")).unwrap().covers(&empty));
        assert!(!empty.covers(&GtidSet::parse(&format!("{A}:1")).unwrap()));
    }

    #[test]
    fn union_merges_sources_and_intervals() {
        let left = GtidSet::parse(&format!("{A}:1-3,{B}:5")).unwrap();
        let right = GtidSet::parse(&format!("{A}:4-6,{B}:1-4")).unwrap();
        let combined = left.union(&right);
        assert_eq!(combined.to_string(), format!("{A}:1-6,{B}:1-5"));
        let mut extended = left.clone();
        extended.extend(&right);
        assert_eq!(extended, combined);
    }

    #[test]
    fn transaction_gtid_roundtrip_and_set() {
        let transaction = TransactionGtid::parse(&format!("{A}:42")).unwrap();
        assert_eq!(transaction.to_string(), format!("{A}:42"));
        let set = transaction.as_set();
        assert!(set.covers(&GtidSet::parse(&format!("{A}:42")).unwrap()));
        assert!(!set.covers(&GtidSet::parse(&format!("{A}:41")).unwrap()));
    }

    #[test]
    fn rejects_malformed_input() {
        for text in [
            "not-a-uuid:1".to_string(),
            A.to_string(),
            format!("{A}:0"),
            format!("{A}:5-1"),
            format!("{A}:1,,{B}:2"),
            format!("{A}:1,"),
            format!("{A}:1-"),
            ":1-2".to_string(),
            format!("{A}:x"),
            format!("{A}:1-2-3"),
        ] {
            assert!(GtidSet::parse(&text).is_err(), "should reject {text:?}");
        }
    }

    #[test]
    fn uuid_is_case_insensitive() {
        let upper = A.to_ascii_uppercase();
        let set = GtidSet::parse(&format!("{upper}:1")).unwrap();
        assert_eq!(set.to_string(), format!("{A}:1"));
    }
}

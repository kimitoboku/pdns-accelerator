//! Publication gate and atomic generation swap.

#![forbid(unsafe_code)]

use auth_storage::ZoneSnapshot;
use name_index::{Generation, IndexPolicy, NameIndexSnapshot, PublishedNameIndex};

use crate::apply::CdcState;
use crate::error::{CdcError, CdcResult};
use crate::gtid::GtidSet;
use crate::metadata::SnapshotMetadata;
use crate::schema::SchemaFingerprint;

/// A completed build that is ready to be offered for publication.
#[derive(Clone, Debug)]
pub struct PublicationCandidate {
    pub metadata: SnapshotMetadata,
    pub zones: Vec<ZoneSnapshot>,
}

impl PublicationCandidate {
    pub fn new(metadata: SnapshotMetadata, zones: Vec<ZoneSnapshot>) -> Self {
        Self { metadata, zones }
    }
}

/// Publication gate over the immutable name index.
///
/// Starts at generation 0 with an empty snapshot. A candidate is installed only
/// when its target is covered, its schema fingerprint still matches, its source
/// matches the current generation, and its generation is strictly newer.
pub struct Publisher {
    index: PublishedNameIndex,
    current: Option<SnapshotMetadata>,
}

impl Publisher {
    pub fn new(policy: IndexPolicy) -> Self {
        let empty = NameIndexSnapshot::build(Generation(0), Vec::new());
        Self::with_index(PublishedNameIndex::new(empty, policy))
    }

    /// Wraps an existing published index. The first candidate must still be
    /// strictly newer than that index's generation.
    pub fn with_index(index: PublishedNameIndex) -> Self {
        Self {
            index,
            current: None,
        }
    }

    pub fn index(&self) -> &PublishedNameIndex {
        &self.index
    }

    pub fn current_metadata(&self) -> Option<&SnapshotMetadata> {
        self.current.as_ref()
    }

    pub fn current_generation(&self) -> Generation {
        self.index.snapshot().generation()
    }

    /// Installs `candidate` if every publication condition holds.
    pub fn publish(
        &mut self,
        candidate: PublicationCandidate,
        applied_gtid: &GtidSet,
        current_fingerprint: &SchemaFingerprint,
    ) -> CdcResult<Generation> {
        let metadata = &candidate.metadata;
        metadata.validate()?;

        let target = metadata
            .target_gtid
            .as_ref()
            .ok_or_else(|| CdcError::Publication("candidate has no target_gtid".to_string()))?;
        if !applied_gtid.covers(target) {
            return Err(CdcError::Publication(format!(
                "applied GTID {applied_gtid} does not cover target {target}"
            )));
        }
        if &metadata.schema_fingerprint != current_fingerprint {
            return Err(CdcError::Publication(format!(
                "candidate schema {} does not match current schema {}",
                metadata.schema_fingerprint, current_fingerprint
            )));
        }
        if let Some(current) = &self.current {
            if current.source != metadata.source {
                return Err(CdcError::Publication(format!(
                    "candidate source {}:{} does not match published source {}:{}",
                    metadata.source.server_uuid,
                    metadata.source.database,
                    current.source.server_uuid,
                    current.source.database
                )));
            }
            if metadata.generation <= current.generation {
                return Err(CdcError::Publication(format!(
                    "candidate generation {} is not newer than {}",
                    metadata.generation.0, current.generation.0
                )));
            }
        } else if metadata.generation <= Generation(0) {
            return Err(CdcError::Publication(
                "candidate generation must be positive".to_string(),
            ));
        }

        let snapshot = NameIndexSnapshot::build(metadata.generation, candidate.zones);
        self.index
            .publish(snapshot)
            .map_err(|err| CdcError::Publication(err.to_string()))?;
        let generation = metadata.generation;
        self.current = Some(candidate.metadata);
        Ok(generation)
    }

    /// Convenience gate that additionally requires an active CDC state and a
    /// fingerprint shared by the snapshot, the CDC state, and the live schema.
    pub fn publish_from_state(
        &mut self,
        state: &CdcState,
        candidate: PublicationCandidate,
        current_fingerprint: &SchemaFingerprint,
    ) -> CdcResult<Generation> {
        if let crate::apply::CdcStatus::Invalidated { reason, detail } = state.status() {
            return Err(CdcError::Publication(format!(
                "CDC state is invalidated ({reason:?}): {detail}"
            )));
        }
        if state.schema().fingerprint() != &candidate.metadata.schema_fingerprint {
            return Err(CdcError::Publication(
                "candidate schema fingerprint does not match the CDC state".to_string(),
            ));
        }
        if state.schema().fingerprint() != current_fingerprint {
            return Err(CdcError::Publication(
                "CDC state schema does not match the live schema".to_string(),
            ));
        }
        if state.p0_gtid() != &candidate.metadata.p0_gtid {
            return Err(CdcError::Publication(
                "candidate P0 does not match the CDC state P0".to_string(),
            ));
        }
        self.publish(candidate, state.applied_gtid(), current_fingerprint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::build_zones;
    use crate::row::BuildBounds;
    use crate::test_support::{domain, record, schema, signed_records, soa};
    use auth_storage::{Name, Rtype};
    use name_index::{IndexLookup, NameIndex};
    use std::str::FromStr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{Duration, UNIX_EPOCH};

    const UUID: &str = "5a3b6b75-f12d-11f1-a174-a66001aa3c8a";

    fn metadata(generation: u64) -> SnapshotMetadata {
        SnapshotMetadata::new(
            Generation(generation),
            crate::metadata::SourceIdentity::new(UUID, "pdns"),
            GtidSet::parse(&format!("{UUID}:1-5")).unwrap(),
            UNIX_EPOCH + Duration::from_secs(10),
            UNIX_EPOCH + Duration::from_secs(11),
            schema(true).fingerprint().clone(),
        )
        .unwrap()
        .with_target(GtidSet::parse(&format!("{UUID}:1-8")).unwrap())
        .unwrap()
    }

    fn candidate(zones: Vec<ZoneSnapshot>) -> PublicationCandidate {
        PublicationCandidate::new(metadata(1), zones)
    }

    fn zones() -> Vec<ZoneSnapshot> {
        zones_with("192.0.2.1")
    }

    fn zones_with(address: &str) -> Vec<ZoneSnapshot> {
        build_zones(
            &[domain(1, "example.com")],
            &[
                soa(1, 1),
                record(2, 1, "www.example.com", Some("A"), address),
            ],
            &BuildBounds::default(),
        )
        .unwrap()
    }

    fn candidate_for(generation: u64, address: &str) -> PublicationCandidate {
        PublicationCandidate::new(metadata(generation), zones_with(address))
    }

    fn state() -> CdcState {
        CdcState::from_rows(
            schema(true),
            vec![domain(1, "example.com")],
            vec![
                soa(1, 1),
                record(2, 1, "www.example.com", Some("A"), "192.0.2.1"),
            ],
            GtidSet::parse(&format!("{UUID}:1-5")).unwrap(),
            BuildBounds::default(),
        )
        .unwrap()
    }

    #[test]
    fn publishes_covered_candidate() {
        let mut publisher = Publisher::new(IndexPolicy::FallbackOnMiss);
        let applied = GtidSet::parse(&format!("{UUID}:1-8")).unwrap();
        let generation = publisher
            .publish(candidate(zones()), &applied, schema(true).fingerprint())
            .unwrap();
        assert_eq!(generation, Generation(1));
        assert_eq!(publisher.current_generation(), Generation(1));
        assert_eq!(
            publisher.current_metadata().unwrap().target_gtid,
            Some(applied)
        );
    }

    #[test]
    fn concurrent_readers_never_mix_generations() {
        let mut publisher = Publisher::new(IndexPolicy::FallbackOnMiss);
        let applied = GtidSet::parse(&format!("{UUID}:1-8")).unwrap();
        publisher
            .publish(
                candidate_for(1, "192.0.2.1"),
                &applied,
                schema(true).fingerprint(),
            )
            .unwrap();
        let index = publisher.index().clone();
        let barrier = Arc::new(Barrier::new(5));
        let stop = Arc::new(AtomicBool::new(false));
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let index = index.clone();
                let barrier = Arc::clone(&barrier);
                let stop = Arc::clone(&stop);
                thread::spawn(move || {
                    barrier.wait();
                    let name = Name::from_str("www.example.com.").unwrap();
                    let mut seen = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        let IndexLookup::Hit(hit) = index.lookup(&name, Rtype::A) else {
                            panic!("expected a hit");
                        };
                        let address = hit
                            .facts
                            .rrsets
                            .iter()
                            .find(|rrset| rrset.rtype() == Rtype::A)
                            .and_then(|rrset| rrset.data.first())
                            .map(ToString::to_string)
                            .expect("A record");
                        match hit.generation.0 {
                            1 => assert_eq!(address, "192.0.2.1"),
                            2 => assert_eq!(address, "192.0.2.2"),
                            other => panic!("unexpected generation {other}"),
                        }
                        seen += 1;
                    }
                    assert!(seen > 0, "reader did not observe a lookup");
                })
            })
            .collect();

        barrier.wait();
        thread::sleep(Duration::from_millis(10));
        publisher
            .publish(
                candidate_for(2, "192.0.2.2"),
                &applied,
                schema(true).fingerprint(),
            )
            .unwrap();
        thread::sleep(Duration::from_millis(10));
        stop.store(true, Ordering::Relaxed);
        for reader in readers {
            reader.join().unwrap();
        }
        assert_eq!(publisher.current_generation(), Generation(2));
        let IndexLookup::Hit(hit) = publisher
            .index()
            .lookup(&Name::from_str("www.example.com.").unwrap(), Rtype::A)
        else {
            panic!("expected final hit");
        };
        assert_eq!(hit.generation, Generation(2));
    }

    #[test]
    fn rejects_missing_target_and_uncovered_target() {
        let mut publisher = Publisher::new(IndexPolicy::FallbackOnMiss);
        let no_target = PublicationCandidate::new(
            SnapshotMetadata::new(
                Generation(1),
                metadata(1).source,
                GtidSet::parse(&format!("{UUID}:1-5")).unwrap(),
                UNIX_EPOCH,
                UNIX_EPOCH + Duration::from_secs(1),
                schema(true).fingerprint().clone(),
            )
            .unwrap(),
            zones(),
        );
        assert!(publisher
            .publish(no_target, &GtidSet::new(), schema(true).fingerprint())
            .is_err());

        let applied = GtidSet::parse(&format!("{UUID}:1-7")).unwrap();
        assert!(publisher
            .publish(candidate(zones()), &applied, schema(true).fingerprint())
            .is_err());
    }

    #[test]
    fn rejects_fingerprint_generation_and_source_changes() {
        let mut publisher = Publisher::new(IndexPolicy::FallbackOnMiss);
        let applied = GtidSet::parse(&format!("{UUID}:1-8")).unwrap();
        let wrong_schema = SchemaFingerprint::parse("ffffffffffffffffffffffffffffffff").unwrap();
        assert!(publisher
            .publish(candidate(zones()), &applied, &wrong_schema)
            .is_err());

        publisher
            .publish(candidate(zones()), &applied, schema(true).fingerprint())
            .unwrap();
        assert!(publisher
            .publish(candidate(zones()), &applied, schema(true).fingerprint())
            .is_err());

        let mut next = candidate(zones());
        next.metadata.generation = Generation(2);
        next.metadata.source =
            crate::metadata::SourceIdentity::new("8d1f2c34-0000-11f1-8c22-0242ac120002", "pdns");
        assert!(publisher
            .publish(next, &applied, schema(true).fingerprint())
            .is_err());
    }

    #[test]
    fn publish_from_state_requires_active_matching_state() {
        let mut publisher = Publisher::new(IndexPolicy::FallbackOnMiss);
        let mut state = state();
        let mut candidate = candidate(zones());
        candidate.metadata.target_gtid = Some(GtidSet::parse(&format!("{UUID}:1-5")).unwrap());
        publisher
            .publish_from_state(&state, candidate.clone(), schema(true).fingerprint())
            .unwrap();

        state
            .apply(crate::events::CdcEvent::Gap(crate::events::GapEvent {
                missing: GtidSet::parse(&format!("{UUID}:9")).unwrap(),
                reason: "purged".to_string(),
            }))
            .unwrap();
        let mut next = candidate;
        next.metadata.generation = Generation(2);
        assert!(publisher
            .publish_from_state(&state, next, schema(true).fingerprint())
            .is_err());
    }

    #[test]
    fn publish_from_state_rejects_p0_mismatch() {
        let mut publisher = Publisher::new(IndexPolicy::FallbackOnMiss);
        let state = state();
        let mut candidate = candidate(zones());
        candidate.metadata.target_gtid = Some(GtidSet::parse(&format!("{UUID}:1-5")).unwrap());
        candidate.metadata.p0_gtid = GtidSet::parse(&format!("{UUID}:1-4")).unwrap();
        assert!(publisher
            .publish_from_state(&state, candidate, schema(true).fingerprint())
            .is_err());
    }

    #[test]
    fn signed_zone_remains_unavailable_after_publication() {
        let mut publisher = Publisher::new(IndexPolicy::FallbackOnMiss);
        let signed_zones = build_zones(
            &[domain(5, "signed.example")],
            &signed_records(5),
            &BuildBounds::default(),
        )
        .unwrap();
        let applied = GtidSet::parse(&format!("{UUID}:1-8")).unwrap();
        publisher
            .publish(
                candidate(signed_zones),
                &applied,
                schema(true).fingerprint(),
            )
            .unwrap();
        assert!(matches!(
            publisher
                .index()
                .lookup(&Name::from_str("www.signed.example.").unwrap(), Rtype::A),
            name_index::IndexLookup::Unavailable
        ));
    }
}

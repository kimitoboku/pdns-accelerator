//! Serving facade for a CDC-published name index.
//!
//! The fast path is used only when the control plane reports `Active` and the
//! index can answer. Signed zones and misses fall back to the authoritative
//! backend. When CDC is lagging, invalidated, rebuilding, or failed, every
//! query falls back; a stale generation is never served as authoritative.

#![forbid(unsafe_code)]

use auth_storage::{AuthoritativeStorage, QueryContext, ResolutionContext, StorageError};
use name_index::{IndexLookup, IndexPolicy, NameIndex, PublishedNameIndex};

use crate::health::{read_fast_path_enabled, SharedCdcHealth};

/// Storage facade combining a published index with an authoritative fallback
/// and the control-plane health gate.
pub struct CdcIndex<S> {
    index: PublishedNameIndex,
    fallback: S,
    health: SharedCdcHealth,
}

impl<S> CdcIndex<S> {
    pub fn new(index: PublishedNameIndex, fallback: S, health: SharedCdcHealth) -> Self {
        Self {
            index,
            fallback,
            health,
        }
    }

    pub fn index(&self) -> &PublishedNameIndex {
        &self.index
    }

    pub fn health(&self) -> &SharedCdcHealth {
        &self.health
    }

    pub fn fallback(&self) -> &S {
        &self.fallback
    }
}

impl<S: AuthoritativeStorage> AuthoritativeStorage for CdcIndex<S> {
    async fn resolve_context(
        &self,
        query: &QueryContext,
    ) -> Result<ResolutionContext, StorageError> {
        if !read_fast_path_enabled(&self.health) {
            return self.fallback.resolve_context(query).await;
        }

        match self.index.lookup(&query.qname, query.qtype) {
            IndexLookup::Hit(hit) => Ok(ResolutionContext::Authoritative(hit.zone, hit.facts)),
            IndexLookup::Unavailable => self.fallback.resolve_context(query).await,
            IndexLookup::Miss if self.index.policy() == IndexPolicy::Authoritative => {
                Ok(ResolutionContext::NotAuthoritative)
            }
            IndexLookup::Miss => self.fallback.resolve_context(query).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use auth_storage::{Name, ResolutionContext, Rtype};
    use domain::base::iana::Class;
    use name_index::{Generation, IndexPolicy, NameIndexSnapshot, PublishedNameIndex};

    use super::*;
    use crate::health::{shared_health, CdcHealthState};
    use crate::row::{build_zones, BuildBounds};
    use crate::test_support::{domain, record, signed_records, soa};

    #[derive(Clone)]
    struct CountingStorage {
        calls: Arc<AtomicUsize>,
    }

    impl CountingStorage {
        fn new() -> Self {
            Self {
                calls: Arc::new(AtomicUsize::new(0)),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::Relaxed)
        }
    }

    impl AuthoritativeStorage for CountingStorage {
        async fn resolve_context(
            &self,
            _query: &QueryContext,
        ) -> Result<ResolutionContext, StorageError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(ResolutionContext::NotAuthoritative)
        }
    }

    fn query(name: &str) -> QueryContext {
        QueryContext::new(
            Name::from_str(name).unwrap(),
            Rtype::A,
            Class::IN,
            false,
            Some(Instant::now() + Duration::from_secs(5)),
        )
    }

    fn unsigned_index() -> PublishedNameIndex {
        let zones = build_zones(
            &[domain(1, "example.com")],
            &[
                soa(1, 1),
                record(2, 1, "example.com", Some("NS"), "ns1.example.com."),
                record(3, 1, "ns1.example.com", Some("A"), "192.0.2.53"),
                record(4, 1, "www.example.com", Some("A"), "192.0.2.1"),
            ],
            &BuildBounds::default(),
        )
        .unwrap();
        PublishedNameIndex::new(
            NameIndexSnapshot::build(Generation(1), zones),
            IndexPolicy::FallbackOnMiss,
        )
    }

    fn signed_index() -> PublishedNameIndex {
        let zones = build_zones(
            &[domain(1, "signed.example")],
            &signed_records(1),
            &BuildBounds::default(),
        )
        .unwrap();
        PublishedNameIndex::new(
            NameIndexSnapshot::build(Generation(1), zones),
            IndexPolicy::FallbackOnMiss,
        )
    }

    #[tokio::test]
    async fn inactive_health_always_uses_fallback() {
        let fallback = CountingStorage::new();
        let health = shared_health(IndexPolicy::FallbackOnMiss);
        let storage = CdcIndex::new(unsigned_index(), fallback.clone(), health);
        let result = storage
            .resolve_context(&query("www.example.com."))
            .await
            .unwrap();
        assert!(matches!(result, ResolutionContext::NotAuthoritative));
        assert_eq!(fallback.calls(), 1);
    }

    #[tokio::test]
    async fn active_health_serves_hits_without_fallback() {
        let fallback = CountingStorage::new();
        let health = shared_health(IndexPolicy::FallbackOnMiss);
        health.write().unwrap().state = CdcHealthState::Active;
        let storage = CdcIndex::new(unsigned_index(), fallback.clone(), health);
        let result = storage
            .resolve_context(&query("www.example.com."))
            .await
            .unwrap();
        assert!(matches!(result, ResolutionContext::Authoritative(_, _)));
        assert_eq!(fallback.calls(), 0);
    }

    #[tokio::test]
    async fn active_signed_zone_falls_back() {
        let fallback = CountingStorage::new();
        let health = shared_health(IndexPolicy::FallbackOnMiss);
        health.write().unwrap().state = CdcHealthState::Active;
        let storage = CdcIndex::new(signed_index(), fallback.clone(), health);
        let result = storage
            .resolve_context(&query("www.signed.example."))
            .await
            .unwrap();
        assert!(matches!(result, ResolutionContext::NotAuthoritative));
        assert_eq!(fallback.calls(), 1);
    }

    #[tokio::test]
    async fn authoritative_miss_does_not_fall_back() {
        let fallback = CountingStorage::new();
        let health = shared_health(IndexPolicy::Authoritative);
        health.write().unwrap().state = CdcHealthState::Active;
        let index = PublishedNameIndex::new(
            NameIndexSnapshot::build(
                Generation(1),
                build_zones(
                    &[domain(1, "example.com")],
                    &[soa(1, 1)],
                    &BuildBounds::default(),
                )
                .unwrap(),
            ),
            IndexPolicy::Authoritative,
        );
        let storage = CdcIndex::new(index, fallback.clone(), health);
        let result = storage
            .resolve_context(&query("outside.example."))
            .await
            .unwrap();
        assert!(matches!(result, ResolutionContext::NotAuthoritative));
        assert_eq!(fallback.calls(), 0);
    }
}

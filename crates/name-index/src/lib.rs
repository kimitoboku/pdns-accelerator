//! Optional immutable name index (P7).
//!
//! The index is a full-build snapshot over immutable zone data. It is not the
//! default serving path and does not implement MySQL CDC. Publication is an
//! explicit generation swap; signed zones return `Unavailable` so callers fall
//! back to the authoritative DB/handler path until a DNSSEC proof index exists.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use auth_storage::{
    AuthoritativeStorage, DelegationContext, DnssecMode, MemoryStorage, Name, NameContext,
    NameFacts, NameState, QueryContext, ResolutionContext, Rrset, Rtype, StorageError, ZoneContext,
    ZoneSnapshot,
};
use domain::base::ToName;

/// Monotonic identifier of a published serving snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Generation(pub u64);

/// Result of an index probe.
#[derive(Clone, Debug)]
pub enum IndexLookup {
    /// The immutable snapshot can answer this query.
    Hit(Box<IndexHit>),
    /// No indexed zone covers the qname.
    Miss,
    /// The index cannot answer safely (signed zone, unsupported data).
    Unavailable,
}

/// A fully materialized answer from one published generation.
#[derive(Clone, Debug)]
pub struct IndexHit {
    pub generation: Generation,
    pub zone: ZoneContext,
    pub facts: NameFacts,
}

/// Immutable snapshot contract.
pub trait NameIndex: Send + Sync {
    fn generation(&self) -> Generation;
    fn lookup(&self, qname: &Name, qtype: Rtype) -> IndexLookup;
}

#[derive(Clone, Debug)]
struct NameData {
    owner: Name,
    state: NameState,
    types: Vec<Rtype>,
    rrsets: Vec<Rrset>,
    delegation: Option<DelegationContext>,
    dname: Option<Rrset>,
}

#[derive(Clone, Debug, Default)]
struct TrieNode {
    children: BTreeMap<Vec<u8>, TrieNode>,
    data: Option<NameData>,
}

#[derive(Clone, Debug)]
struct ZoneIndex {
    context: ZoneContext,
    signed: bool,
    root: TrieNode,
}

/// Immutable name-index snapshot over one or more zones.
#[derive(Clone, Debug)]
pub struct NameIndexSnapshot {
    generation: Generation,
    zones: BTreeMap<Name, Arc<ZoneIndex>>,
}

impl NameIndexSnapshot {
    /// Builds a snapshot. Signed zones are retained for zone selection but
    /// their trie is not built because proof-index selection is not available.
    pub fn build(generation: Generation, zones: impl IntoIterator<Item = ZoneSnapshot>) -> Self {
        let mut indexed = BTreeMap::new();
        for zone in zones {
            let context = zone.context().clone();
            let signed = context.dnssec_mode != DnssecMode::Unsigned;
            let root = if signed {
                TrieNode::default()
            } else {
                build_zone_trie(&zone)
            };
            indexed.insert(
                context.apex.clone(),
                Arc::new(ZoneIndex {
                    context,
                    signed,
                    root,
                }),
            );
        }
        Self {
            generation,
            zones: indexed,
        }
    }

    pub fn from_memory_storage(generation: Generation, storage: &MemoryStorage) -> Self {
        Self::build(
            generation,
            storage.zones().iter().map(|zone| zone.snapshot()),
        )
    }

    pub fn generation(&self) -> Generation {
        self.generation
    }

    pub fn lookup(&self, qname: &Name, qtype: Rtype) -> IndexLookup {
        let mut canonical = qname.clone();
        canonical.make_canonical();
        let longest = canonical
            .iter_suffixes()
            .find_map(|suffix| self.zones.get(&suffix.to_vec()));
        let zone = if qtype == Rtype::DS {
            canonical
                .iter_suffixes()
                .filter(|suffix| suffix.to_vec() != canonical)
                .find_map(|suffix| self.zones.get(&suffix.to_vec()))
                .or(longest)
        } else {
            longest
        };
        let Some(zone) = zone else {
            return IndexLookup::Miss;
        };
        if zone.signed {
            return IndexLookup::Unavailable;
        }

        let mut node = &zone.root;
        let mut closest_node = None;
        let mut closest_data: Option<&NameData> = None;
        let mut exact_data: Option<&NameData> = None;
        for label in reversed_labels(&canonical) {
            let Some(child) = node.children.get(&label) else {
                break;
            };
            node = child;
            let Some(data) = &node.data else {
                continue;
            };
            if let Some(delegation) = &data.delegation {
                if !(data.owner == canonical && qtype == Rtype::DS) {
                    return IndexLookup::Hit(Box::new(IndexHit {
                        generation: self.generation,
                        zone: zone.context.clone(),
                        facts: NameFacts {
                            delegation: Some(delegation.clone()),
                            ..NameFacts::default()
                        },
                    }));
                }
            }
            if let Some(dname) = &data.dname {
                if data.owner != canonical {
                    return IndexLookup::Hit(Box::new(IndexHit {
                        generation: self.generation,
                        zone: zone.context.clone(),
                        facts: NameFacts {
                            dname: Some(dname.clone()),
                            ..NameFacts::default()
                        },
                    }));
                }
            }
            if data.state != NameState::Absent {
                closest_node = Some(node);
                closest_data = Some(data);
            }
            if data.owner == canonical {
                exact_data = Some(data);
            }
        }

        let facts = match exact_data {
            Some(data) => match data.state {
                NameState::Present => NameFacts {
                    exact: NameState::Present,
                    exact_types: data.types.clone(),
                    closest_encloser: Some(NameContext::new(
                        data.owner.clone(),
                        data.types.clone(),
                        data.rrsets.clone(),
                    )),
                    rrsets: data.rrsets.clone(),
                    ..NameFacts::default()
                },
                NameState::Ent => NameFacts {
                    exact: NameState::Ent,
                    closest_encloser: Some(NameContext::new(
                        data.owner.clone(),
                        Vec::new(),
                        Vec::new(),
                    )),
                    ..NameFacts::default()
                },
                NameState::Absent => return IndexLookup::Miss,
            },
            None => {
                let Some(closest) = closest_data else {
                    return IndexLookup::Miss;
                };
                let wildcard = closest_node
                    .and_then(|node| node.children.get(b"*".as_slice()))
                    .and_then(|node| node.data.as_ref())
                    .filter(|data| data.state == NameState::Present && !data.rrsets.is_empty())
                    .map(|data| {
                        NameContext::new(
                            data.owner.clone(),
                            data.types.clone(),
                            data.rrsets.clone(),
                        )
                    });
                let closest_context = if closest.state == NameState::Present {
                    NameContext::new(
                        closest.owner.clone(),
                        closest.types.clone(),
                        closest.rrsets.clone(),
                    )
                } else {
                    NameContext::new(closest.owner.clone(), Vec::new(), Vec::new())
                };
                NameFacts {
                    exact: NameState::Absent,
                    closest_encloser: Some(closest_context),
                    wildcard,
                    ..NameFacts::default()
                }
            }
        };

        IndexLookup::Hit(Box::new(IndexHit {
            generation: self.generation,
            zone: zone.context.clone(),
            facts,
        }))
    }
}

impl NameIndex for NameIndexSnapshot {
    fn generation(&self) -> Generation {
        self.generation
    }

    fn lookup(&self, qname: &Name, qtype: Rtype) -> IndexLookup {
        NameIndexSnapshot::lookup(self, qname, qtype)
    }
}

fn build_zone_trie(zone: &ZoneSnapshot) -> TrieNode {
    let mut root = TrieNode::default();
    for (name, rrsets) in zone.iter_nodes() {
        let types = rrsets.iter().map(Rrset::rtype).collect();
        insert_name(
            &mut root,
            name,
            NameData {
                owner: name.clone(),
                state: NameState::Present,
                types,
                rrsets: rrsets.to_vec(),
                delegation: None,
                dname: None,
            },
        );
    }
    for name in zone.iter_ents() {
        insert_name(
            &mut root,
            name,
            NameData {
                owner: name.clone(),
                state: NameState::Ent,
                types: Vec::new(),
                rrsets: Vec::new(),
                delegation: None,
                dname: None,
            },
        );
    }
    for (name, dname) in zone.iter_dnames() {
        if let Some(data) = get_name_mut(&mut root, name) {
            data.dname = Some(dname.clone());
        }
    }
    for (name, delegation) in zone.iter_delegations() {
        if let Some(data) = get_name_mut(&mut root, name) {
            data.delegation = Some(delegation.clone());
        }
    }
    root
}

fn insert_name(root: &mut TrieNode, name: &Name, data: NameData) {
    let mut node = root;
    for label in reversed_labels(name) {
        node = node.children.entry(label).or_default();
    }
    node.data = Some(data);
}

fn get_name_mut<'a>(root: &'a mut TrieNode, name: &Name) -> Option<&'a mut NameData> {
    let mut node = root;
    for label in reversed_labels(name) {
        node = node.children.get_mut(&label)?;
    }
    node.data.as_mut()
}

fn reversed_labels(name: &Name) -> Vec<Vec<u8>> {
    let mut labels: Vec<Vec<u8>> = name.iter().map(|label| label.as_ref().to_vec()).collect();
    labels.reverse();
    labels
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexPolicy {
    /// Use hits; fall back on misses and unavailable zones.
    FallbackOnMiss,
    /// Treat misses as non-authoritative for a complete published snapshot.
    Authoritative,
}

#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    #[error("snapshot generation {new} is not newer than {current}")]
    StaleGeneration { current: u64, new: u64 },
    #[error("name-index publication lock is poisoned")]
    Poisoned,
}

/// Atomically published generation and serving policy.
#[derive(Clone, Debug)]
pub struct PublishedNameIndex {
    current: Arc<RwLock<Arc<NameIndexSnapshot>>>,
    policy: IndexPolicy,
}

impl PublishedNameIndex {
    pub fn new(snapshot: NameIndexSnapshot, policy: IndexPolicy) -> Self {
        Self {
            current: Arc::new(RwLock::new(Arc::new(snapshot))),
            policy,
        }
    }

    pub fn policy(&self) -> IndexPolicy {
        self.policy
    }

    pub fn snapshot(&self) -> Arc<NameIndexSnapshot> {
        Arc::clone(&self.current.read().expect("name-index lock poisoned"))
    }

    pub fn publish(&self, snapshot: NameIndexSnapshot) -> Result<(), PublishError> {
        let mut current = self.current.write().map_err(|_| PublishError::Poisoned)?;
        if snapshot.generation <= current.generation {
            return Err(PublishError::StaleGeneration {
                current: current.generation.0,
                new: snapshot.generation.0,
            });
        }
        *current = Arc::new(snapshot);
        Ok(())
    }
}

impl NameIndex for PublishedNameIndex {
    fn generation(&self) -> Generation {
        self.snapshot().generation
    }

    fn lookup(&self, qname: &Name, qtype: Rtype) -> IndexLookup {
        self.snapshot().lookup(qname, qtype)
    }
}

/// Storage facade that uses the index and falls back to the authoritative
/// backend when the snapshot cannot answer.
pub struct IndexedStorage<S> {
    index: PublishedNameIndex,
    fallback: S,
}

impl<S> IndexedStorage<S> {
    pub fn new(index: PublishedNameIndex, fallback: S) -> Self {
        Self { index, fallback }
    }

    pub fn index(&self) -> &PublishedNameIndex {
        &self.index
    }

    pub fn fallback(&self) -> &S {
        &self.fallback
    }
}

impl<S: AuthoritativeStorage> AuthoritativeStorage for IndexedStorage<S> {
    async fn resolve_context(
        &self,
        query: &QueryContext,
    ) -> Result<ResolutionContext, StorageError> {
        match self.index.lookup(&query.qname, query.qtype) {
            IndexLookup::Hit(hit) => Ok(ResolutionContext::Authoritative(hit.zone, hit.facts)),
            IndexLookup::Unavailable => self.fallback.resolve_context(query).await,
            IndexLookup::Miss if self.index.policy == IndexPolicy::Authoritative => {
                Ok(ResolutionContext::NotAuthoritative)
            }
            IndexLookup::Miss => self.fallback.resolve_context(query).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth_storage::{MemoryZone, Name, Rtype, ZoneContext};
    use domain::base::iana::Class;
    use std::str::FromStr;
    use std::time::Instant;

    const PARENT_ZONE: &str = r#"
example.com.        3600 IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300
example.com.        3600 IN NS  ns1.example.com.
ns1.example.com.    3600 IN A   192.0.2.53
example.com.         300 IN A   192.0.2.1
www.example.com.     300 IN A   192.0.2.10
alias.example.com.   300 IN CNAME www.example.com.
*.wild.example.com.  120 IN A   192.0.2.99
deep.ent.example.com. 60 IN A   192.0.2.77
child.example.com.  3600 IN NS  ns.child.example.com.
ns.child.example.com. 3600 IN A 192.0.2.54
dname.example.com.   300 IN DNAME target.example.net.
"#;

    const CHILD_ZONE: &str = r#"
child.example.com.    3600 IN SOA ns.child.example.com. hostmaster.child.example.com. 1 7200 3600 1209600 300
child.example.com.    3600 IN NS  ns.child.example.com.
ns.child.example.com. 3600 IN A   192.0.2.54
www.child.example.com. 60 IN A    192.0.2.55
"#;

    const SIGNED_ZONE: &str = r#"
signed.example. 3600 IN SOA ns1.signed.example. hostmaster.signed.example. 1 7200 3600 1209600 300
signed.example. 3600 IN NS ns1.signed.example.
signed.example. 3600 IN DNSKEY 257 3 13 AwEAAQ==
signed.example. 3600 IN RRSIG SOA 13 2 3600 20300101000000 20200101000000 12345 signed.example. AAAA
signed.example. 3600 IN NSEC www.signed.example. SOA NS DNSKEY RRSIG NSEC
signed.example. 3600 IN RRSIG NSEC 13 2 3600 20300101000000 20200101000000 12345 signed.example. AAAA
ns1.signed.example. 3600 IN A 192.0.2.80
"#;

    fn memory() -> MemoryStorage {
        let parent =
            MemoryZone::from_zonefile(1, Name::from_str("example.com.").unwrap(), PARENT_ZONE)
                .unwrap();
        let child =
            MemoryZone::from_zonefile(2, Name::from_str("child.example.com.").unwrap(), CHILD_ZONE)
                .unwrap();
        let signed =
            MemoryZone::from_zonefile(3, Name::from_str("signed.example.").unwrap(), SIGNED_ZONE)
                .unwrap();
        MemoryStorage::new(vec![parent, child, signed])
    }

    fn query(name: &str, rtype: Rtype) -> QueryContext {
        QueryContext::new(
            Name::from_str(name).unwrap(),
            rtype,
            Class::IN,
            false,
            Some(Instant::now() + std::time::Duration::from_secs(5)),
        )
    }

    fn normalize(mut context: ResolutionContext) -> (ZoneContext, NameFacts) {
        match &mut context {
            ResolutionContext::Authoritative(zone, facts) => {
                zone.soa.data.sort();
                facts.exact_types.sort_by_key(|rtype| rtype.to_int());
                facts.rrsets = normalize_rrsets(std::mem::take(&mut facts.rrsets));
                facts.denial_candidates =
                    normalize_rrsets(std::mem::take(&mut facts.denial_candidates));
                facts.dname = facts.dname.take().map(normalize_rrset);
                if let Some(mut ce) = facts.closest_encloser.take() {
                    ce.types.sort_by_key(|rtype| rtype.to_int());
                    ce.rrsets = normalize_rrsets(ce.rrsets);
                    facts.closest_encloser = Some(ce);
                }
                if let Some(mut wildcard) = facts.wildcard.take() {
                    wildcard.types.sort_by_key(|rtype| rtype.to_int());
                    wildcard.rrsets = normalize_rrsets(wildcard.rrsets);
                    facts.wildcard = Some(wildcard);
                }
                if let Some(mut delegation) = facts.delegation.take() {
                    delegation.ns = normalize_rrset(delegation.ns);
                    delegation.glue = normalize_rrsets(delegation.glue);
                    facts.delegation = Some(delegation);
                }
                (zone.clone(), facts.clone())
            }
            other => panic!("expected authoritative context, got {other:?}"),
        }
    }

    fn normalize_rrsets(mut rrsets: Vec<Rrset>) -> Vec<Rrset> {
        for rrset in &mut rrsets {
            rrset.data.sort();
        }
        rrsets.sort_by(|left, right| {
            left.owner
                .cmp(&right.owner)
                .then_with(|| left.rtype().to_int().cmp(&right.rtype().to_int()))
        });
        rrsets
    }

    fn normalize_rrset(mut rrset: Rrset) -> Rrset {
        rrset.data.sort();
        rrset
    }

    #[tokio::test]
    async fn differential_against_memory_storage() {
        let memory = memory();
        let index = NameIndexSnapshot::from_memory_storage(Generation(1), &memory);
        let cases = [
            ("example.com.", Rtype::SOA),
            ("example.com.", Rtype::DS),
            ("www.example.com.", Rtype::A),
            ("www.example.com.", Rtype::MX),
            ("missing.example.com.", Rtype::A),
            ("ent.example.com.", Rtype::A),
            ("deep.ent.example.com.", Rtype::A),
            ("foo.ent.example.com.", Rtype::A),
            ("wild.example.com.", Rtype::A),
            ("foo.wild.example.com.", Rtype::A),
            ("foo.wild.example.com.", Rtype::MX),
            ("alias.example.com.", Rtype::A),
            ("dname.example.com.", Rtype::A),
            ("host.dname.example.com.", Rtype::A),
            ("example.com.", Rtype::ANY),
            ("child.example.com.", Rtype::A),
            ("child.example.com.", Rtype::DS),
            ("www.child.example.com.", Rtype::A),
            ("missing.child.example.com.", Rtype::A),
            ("example.net.", Rtype::A),
        ];
        for (name, rtype) in cases {
            let query = query(name, rtype);
            let expected = memory.resolve_context(&query).await.unwrap();
            let actual = match index.lookup(&query.qname, query.qtype) {
                IndexLookup::Hit(hit) => ResolutionContext::Authoritative(hit.zone, hit.facts),
                IndexLookup::Miss => ResolutionContext::NotAuthoritative,
                IndexLookup::Unavailable => panic!("unexpected unavailable for {name} {rtype}"),
            };
            if matches!(expected, ResolutionContext::NotAuthoritative) {
                assert!(matches!(actual, ResolutionContext::NotAuthoritative));
            } else {
                assert_eq!(
                    normalize(expected),
                    normalize(actual),
                    "name-index mismatch for {name} {rtype}"
                );
            }
        }
    }

    #[tokio::test]
    async fn signed_zone_is_unavailable() {
        let index = NameIndexSnapshot::from_memory_storage(Generation(1), &memory());
        assert!(matches!(
            index.lookup(&Name::from_str("www.signed.example.").unwrap(), Rtype::A),
            IndexLookup::Unavailable
        ));
    }

    #[tokio::test]
    async fn publication_rejects_stale_generation() {
        let memory = memory();
        let first = NameIndexSnapshot::from_memory_storage(Generation(2), &memory);
        let published = PublishedNameIndex::new(first, IndexPolicy::FallbackOnMiss);
        assert_eq!(published.generation(), Generation(2));
        let stale = NameIndexSnapshot::from_memory_storage(Generation(1), &memory);
        assert!(published.publish(stale).is_err());
        let newer = NameIndexSnapshot::from_memory_storage(Generation(3), &memory);
        published.publish(newer).unwrap();
        assert_eq!(published.generation(), Generation(3));
    }

    #[tokio::test]
    async fn authoritative_policy_answers_misses_without_fallback() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingStorage {
            calls: AtomicUsize,
            inner: MemoryStorage,
        }

        impl AuthoritativeStorage for CountingStorage {
            async fn resolve_context(
                &self,
                query: &QueryContext,
            ) -> Result<ResolutionContext, StorageError> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.inner.resolve_context(query).await
            }
        }

        let memory = memory();
        let index = NameIndexSnapshot::from_memory_storage(Generation(1), &memory);
        let published = PublishedNameIndex::new(index, IndexPolicy::Authoritative);
        let fallback = CountingStorage {
            calls: AtomicUsize::new(0),
            inner: memory,
        };
        let storage = IndexedStorage::new(published, fallback);

        let hit = storage
            .resolve_context(&query("missing.example.com.", Rtype::A))
            .await
            .unwrap();
        assert!(matches!(hit, ResolutionContext::Authoritative(_, _)));
        assert_eq!(storage.fallback().calls.load(Ordering::Relaxed), 0);

        let miss = storage
            .resolve_context(&query("example.net.", Rtype::A))
            .await
            .unwrap();
        assert!(matches!(miss, ResolutionContext::NotAuthoritative));
        assert_eq!(storage.fallback().calls.load(Ordering::Relaxed), 0);

        let signed = storage
            .resolve_context(&query("www.signed.example.", Rtype::A))
            .await
            .unwrap();
        assert!(matches!(signed, ResolutionContext::Authoritative(_, _)));
        assert_eq!(storage.fallback().calls.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn indexed_storage_uses_fallback_on_miss_and_signed() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingStorage {
            calls: AtomicUsize,
            inner: MemoryStorage,
        }

        impl AuthoritativeStorage for CountingStorage {
            async fn resolve_context(
                &self,
                query: &QueryContext,
            ) -> Result<ResolutionContext, StorageError> {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.inner.resolve_context(query).await
            }
        }

        let memory = memory();
        let index = NameIndexSnapshot::from_memory_storage(Generation(1), &memory);
        let published = PublishedNameIndex::new(index, IndexPolicy::FallbackOnMiss);
        let fallback = CountingStorage {
            calls: AtomicUsize::new(0),
            inner: memory,
        };
        let storage = IndexedStorage::new(published, fallback);

        let hit = storage
            .resolve_context(&query("www.example.com.", Rtype::A))
            .await
            .unwrap();
        assert!(matches!(hit, ResolutionContext::Authoritative(_, _)));
        assert_eq!(storage.fallback().calls.load(Ordering::Relaxed), 0);

        let miss = storage
            .resolve_context(&query("example.net.", Rtype::A))
            .await
            .unwrap();
        assert!(matches!(miss, ResolutionContext::NotAuthoritative));
        assert_eq!(storage.fallback().calls.load(Ordering::Relaxed), 1);

        let signed = storage
            .resolve_context(&query("www.signed.example.", Rtype::A))
            .await
            .unwrap();
        assert!(matches!(signed, ResolutionContext::Authoritative(_, _)));
        assert_eq!(storage.fallback().calls.load(Ordering::Relaxed), 2);
    }
}

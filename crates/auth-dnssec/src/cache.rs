//! Bounded online-signing signature cache (ADR 0010, section 6).
//!
//! The cache stores already-produced RRSIG values keyed by zone identity, key
//! set generation, key tag, algorithm, canonical RRset digest, and signature
//! validity. It is intentionally standalone: it does not load keys, sign
//! RRsets, or decide serving behavior. A caller must build the key from the
//! same RRset and RRSIG it inserts.
//!
//! Eviction is least-recently-used and bounded by both entry count and total
//! signature bytes. Metrics are aggregate only; the cache never logs or
//! labels entries with owner names, RDATA, or key material.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};

use auth_storage::{Name, Rrset};
use domain::base::cmp::CanonicalOrd;
use domain::base::iana::SecurityAlgorithm;
use domain::crypto::common::{DigestBuilder, DigestType};
use domain::rdata::dnssec::Timestamp;
use domain::rdata::Rrsig;

/// Errors produced while computing a canonical RRset digest.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CacheError {
    #[error("cannot compute a canonical RRset digest for an empty RRset")]
    EmptyRrset,
    #[error("failed to compose canonical RRset bytes")]
    Compose,
    #[error("SHA-256 digest did not produce 32 octets")]
    DigestLength,
}

/// Identity and validity of one cached signature.
///
/// Every field participates in equality and hashing. Changing the zone,
/// generation, key tag, algorithm, RRset content, or validity window therefore
/// produces a distinct key and cannot reuse an old signature.
///
/// The zone apex is also the RRSIG signer name for a zone-signing key. No
/// private key material is part of the key.
#[derive(Clone, Debug)]
pub struct SignatureCacheKey {
    /// Zone apex in canonical (lowercase) form; also the RRSIG signer name.
    pub zone_apex: Name,
    /// Optional PowerDNS zone id, when the zone has one.
    pub zone_id: Option<i64>,
    /// Zone/key-set generation. A rebuild starts a new generation.
    pub generation: u64,
    /// DNSKEY key tag of the signing key.
    pub key_tag: u16,
    /// DNSSEC algorithm of the signing key.
    pub algorithm: SecurityAlgorithm,
    /// SHA-256 digest of the RFC 4034 canonical RRset.
    pub rrset_digest: [u8; 32],
    /// RRSIG inception time.
    pub inception: Timestamp,
    /// RRSIG expiration time (exclusive).
    pub expiration: Timestamp,
}

impl SignatureCacheKey {
    /// Builds a key for a zone identified by its apex.
    ///
    /// `zone_apex` is canonicalised before it is stored. Use
    /// [`with_zone_id`][Self::with_zone_id] to bind a PowerDNS zone id.
    pub fn new(
        mut zone_apex: Name,
        generation: u64,
        key_tag: u16,
        algorithm: SecurityAlgorithm,
        rrset_digest: [u8; 32],
        inception: Timestamp,
        expiration: Timestamp,
    ) -> Self {
        zone_apex.make_canonical();
        Self {
            zone_apex,
            zone_id: None,
            generation,
            key_tag,
            algorithm,
            rrset_digest,
            inception,
            expiration,
        }
    }

    /// Adds a PowerDNS zone id to the key.
    #[must_use]
    pub fn with_zone_id(mut self, zone_id: i64) -> Self {
        self.zone_id = Some(zone_id);
        self
    }

    /// Whether `now` lies in the half-open validity window
    /// `[inception, expiration)`.
    ///
    /// The comparison uses DNSSEC serial-number arithmetic. An indeterminate
    /// comparison (a timestamp pair more than half the serial space apart) is
    /// treated as out of the window.
    #[must_use]
    pub fn is_valid_at(&self, now: Timestamp) -> bool {
        matches!(
            now.partial_cmp(&self.inception),
            Some(Ordering::Greater | Ordering::Equal)
        ) && matches!(now.partial_cmp(&self.expiration), Some(Ordering::Less))
    }
}

impl PartialEq for SignatureCacheKey {
    fn eq(&self, other: &Self) -> bool {
        self.zone_apex == other.zone_apex
            && self.zone_id == other.zone_id
            && self.generation == other.generation
            && self.key_tag == other.key_tag
            && self.algorithm == other.algorithm
            && self.rrset_digest == other.rrset_digest
            && self.inception.into_int() == other.inception.into_int()
            && self.expiration.into_int() == other.expiration.into_int()
    }
}

impl Eq for SignatureCacheKey {}

impl Hash for SignatureCacheKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.zone_apex.hash(state);
        self.zone_id.hash(state);
        self.generation.hash(state);
        self.key_tag.hash(state);
        self.algorithm.to_int().hash(state);
        self.rrset_digest.hash(state);
        self.inception.into_int().hash(state);
        self.expiration.into_int().hash(state);
    }
}

/// Computes the SHA-256 digest of the RFC 4034 canonical RRset bytes.
///
/// Records are ordered by canonical RDATA order. Each record is composed as
/// owner name (canonical, uncompressed), type, class, original TTL, RDLENGTH,
/// and canonical RDATA. The digest is a cache key, not a signature.
pub fn canonical_rrset_digest(rrset: &Rrset) -> Result<[u8; 32], CacheError> {
    let mut records: Vec<_> = rrset.records().collect();
    if records.is_empty() {
        return Err(CacheError::EmptyRrset);
    }
    records.sort_by(|left, right| {
        left.rtype()
            .cmp(&right.rtype())
            .then_with(|| left.data().canonical_cmp(right.data()))
    });

    let mut digest = DigestBuilder::new(DigestType::Sha256);
    let mut buf = Vec::new();
    for record in &records {
        buf.clear();
        record
            .compose_canonical(&mut buf)
            .map_err(|_| CacheError::Compose)?;
        digest.update(&buf);
    }
    digest
        .finish()
        .as_ref()
        .try_into()
        .map_err(|_| CacheError::DigestLength)
}

/// Aggregate cache counters.
///
/// Counters contain no owner names, RDATA, or key material. `hits` and
/// `misses` count lookups, `evictions` counts capacity- or byte-driven
/// removals, and `clears` counts explicit [`SignatureCache::clear`] calls.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SignatureCacheStats {
    /// Successful lookups.
    pub hits: u64,
    /// Failed lookups, including expired entries removed on lookup.
    pub misses: u64,
    /// Entries removed because an entry-count or byte bound was exceeded.
    pub evictions: u64,
    /// Explicit [`SignatureCache::clear`] calls.
    pub clears: u64,
}

struct CacheEntry {
    signature: Rrsig<Vec<u8>, Name>,
    bytes: usize,
    tick: u64,
}

/// A bounded LRU cache of already-produced RRSIG values.
///
/// The cache is bounded by both entry count and the sum of
/// [`Rrsig::signature`] lengths. Inserting an entry larger than the byte bound
/// is refused, leaving the cache unchanged. An entry whose validity window no
/// longer contains the lookup time is removed and counted as a miss.
pub struct SignatureCache {
    max_entries: usize,
    max_bytes: usize,
    entries: HashMap<SignatureCacheKey, CacheEntry>,
    /// Access order: lowest tick is least recently used.
    order: BTreeMap<u64, SignatureCacheKey>,
    bytes: usize,
    tick: u64,
    stats: SignatureCacheStats,
}

impl SignatureCache {
    /// Creates an empty cache bounded by entry count and signature bytes.
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            max_entries,
            max_bytes,
            entries: HashMap::new(),
            order: BTreeMap::new(),
            bytes: 0,
            tick: 0,
            stats: SignatureCacheStats::default(),
        }
    }

    /// Configured maximum number of entries.
    #[must_use]
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Configured maximum total signature bytes.
    #[must_use]
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Current number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the cache currently holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Current total signature bytes.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Aggregate counters. Lookup and eviction counters are cumulative across
    /// [`clear`][Self::clear]; only `clears` changes on a clear.
    #[must_use]
    pub fn stats(&self) -> SignatureCacheStats {
        self.stats
    }

    /// Looks up a signature using the current wall clock.
    ///
    /// A key outside its validity window is removed and counted as a miss.
    pub fn get(&mut self, key: &SignatureCacheKey) -> Option<&Rrsig<Vec<u8>, Name>> {
        self.get_at(key, Timestamp::now())
    }

    /// Looks up a signature at a caller-supplied time.
    ///
    /// This is the deterministic form of [`get`][Self::get]; it is useful for
    /// boundary tests and for a serving path that already has one query time.
    pub fn get_at(
        &mut self,
        key: &SignatureCacheKey,
        now: Timestamp,
    ) -> Option<&Rrsig<Vec<u8>, Name>> {
        if !key.is_valid_at(now) {
            self.remove(key);
            self.stats.misses = self.stats.misses.saturating_add(1);
            return None;
        }

        if !self.entries.contains_key(key) {
            self.stats.misses = self.stats.misses.saturating_add(1);
            return None;
        }

        let tick = self.next_tick();
        let old_tick = {
            let entry = self.entries.get_mut(key).expect("entry was checked above");
            let old_tick = entry.tick;
            entry.tick = tick;
            old_tick
        };
        self.order.remove(&old_tick);
        self.order.insert(tick, key.clone());
        self.stats.hits = self.stats.hits.saturating_add(1);
        self.entries.get(key).map(|entry| &entry.signature)
    }

    /// Inserts an already-produced signature.
    ///
    /// Returns `false` without changing the cache when the entry's signature
    /// bytes exceed the byte bound or when the cache has no entry capacity.
    /// Replacing an existing key does not count as a hit, miss, or eviction.
    #[must_use]
    pub fn insert(&mut self, key: SignatureCacheKey, signature: Rrsig<Vec<u8>, Name>) -> bool {
        let entry_bytes = signature.signature().len();
        if self.max_entries == 0 || entry_bytes > self.max_bytes {
            return false;
        }

        if let Some(old) = self.entries.remove(&key) {
            self.order.remove(&old.tick);
            self.bytes = self.bytes.saturating_sub(old.bytes);
        }

        let tick = self.next_tick();
        self.order.insert(tick, key.clone());
        self.entries.insert(
            key,
            CacheEntry {
                signature,
                bytes: entry_bytes,
                tick,
            },
        );
        self.bytes = self.bytes.saturating_add(entry_bytes);

        while self.entries.len() > self.max_entries || self.bytes > self.max_bytes {
            if !self.evict_one() {
                break;
            }
        }
        true
    }

    /// Drops every entry and resets `len`/`bytes` to zero.
    ///
    /// The `clears` counter is incremented. Cumulative `hits`, `misses`, and
    /// `evictions` are intentionally preserved so metrics remain monotonic.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.bytes = 0;
        self.stats.clears = self.stats.clears.saturating_add(1);
    }

    fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn remove(&mut self, key: &SignatureCacheKey) -> Option<CacheEntry> {
        let entry = self.entries.remove(key)?;
        self.order.remove(&entry.tick);
        self.bytes = self.bytes.saturating_sub(entry.bytes);
        Some(entry)
    }

    fn evict_one(&mut self) -> bool {
        let Some((_, key)) = self.order.pop_first() else {
            return false;
        };
        let Some(entry) = self.entries.remove(&key) else {
            return false;
        };
        self.bytes = self.bytes.saturating_sub(entry.bytes);
        self.stats.evictions = self.stats.evictions.saturating_add(1);
        true
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    use auth_storage::{Rdata, Rtype, Ttl};
    use domain::rdata::{Aaaa, A};

    use super::*;

    fn now() -> Timestamp {
        Timestamp::from(1_500)
    }

    fn name(text: &str) -> Name {
        Name::from_str(text).unwrap()
    }

    fn a(octets: [u8; 4]) -> Rdata {
        Rdata::A(A::new(Ipv4Addr::from(octets)))
    }

    fn rrset(ttl: u32, data: Vec<Rdata>) -> Rrset {
        Rrset::new(name("www.example.com."), Ttl::from_secs(ttl), data).unwrap()
    }

    fn digest(rrset: &Rrset) -> [u8; 32] {
        canonical_rrset_digest(rrset).unwrap()
    }

    fn key(seed: u8) -> SignatureCacheKey {
        SignatureCacheKey::new(
            name("example.com."),
            7,
            100 + u16::from(seed),
            SecurityAlgorithm::ED25519,
            [seed; 32],
            Timestamp::from(1_000),
            Timestamp::from(2_000),
        )
    }

    fn signature(bytes: usize) -> Rrsig<Vec<u8>, Name> {
        Rrsig::new(
            Rtype::A,
            SecurityAlgorithm::ED25519,
            2,
            Ttl::from_secs(300),
            Timestamp::from(2_000),
            Timestamp::from(1_000),
            100,
            name("example.com."),
            vec![0x5a; bytes],
        )
        .unwrap()
    }

    #[test]
    fn digest_is_order_independent() {
        let first = rrset(
            300,
            vec![a([192, 0, 2, 1]), a([192, 0, 2, 2]), a([192, 0, 2, 3])],
        );
        let second = rrset(
            300,
            vec![a([192, 0, 2, 3]), a([192, 0, 2, 1]), a([192, 0, 2, 2])],
        );
        assert_eq!(digest(&first), digest(&second));
    }

    #[test]
    fn digest_is_ttl_sensitive() {
        let data = vec![a([192, 0, 2, 1]), a([192, 0, 2, 2])];
        assert_ne!(digest(&rrset(300, data.clone())), digest(&rrset(301, data)));
    }

    #[test]
    fn digest_is_rdata_sensitive() {
        assert_ne!(
            digest(&rrset(300, vec![a([192, 0, 2, 1])])),
            digest(&rrset(300, vec![a([192, 0, 2, 2])]))
        );
    }

    #[test]
    fn digest_is_type_sensitive() {
        let a_rrset = rrset(300, vec![a([192, 0, 2, 1])]);
        let aaaa_rrset = rrset(300, vec![Rdata::Aaaa(Aaaa::new(Ipv6Addr::LOCALHOST))]);
        assert_ne!(digest(&a_rrset), digest(&aaaa_rrset));
    }

    #[test]
    fn hit_and_miss_counts() {
        let mut cache = SignatureCache::new(4, 1024);
        assert!(cache.get_at(&key(1), now()).is_none());
        assert_eq!(cache.stats().misses, 1);

        assert!(cache.insert(key(1), signature(10)));
        assert_eq!(cache.get_at(&key(1), now()).unwrap().signature().len(), 10);
        assert_eq!(cache.stats().hits, 1);
        assert_eq!(cache.stats().misses, 1);
    }

    #[test]
    fn lru_evicts_least_recently_used() {
        let mut cache = SignatureCache::new(2, 1024);
        assert!(cache.insert(key(1), signature(10)));
        assert!(cache.insert(key(2), signature(10)));
        assert!(cache.get_at(&key(1), now()).is_some());

        assert!(cache.insert(key(3), signature(10)));
        assert_eq!(cache.len(), 2);
        assert!(cache.get_at(&key(1), now()).is_some());
        assert!(cache.get_at(&key(2), now()).is_none());
        assert!(cache.get_at(&key(3), now()).is_some());
        assert_eq!(cache.stats().evictions, 1);
    }

    #[test]
    fn entry_count_bound_is_enforced() {
        let mut cache = SignatureCache::new(2, 1024);
        for seed in 0..4 {
            assert!(cache.insert(key(seed), signature(10)));
        }
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.bytes(), 20);
        assert_eq!(cache.stats().evictions, 2);
    }

    #[test]
    fn byte_bound_is_enforced() {
        let mut cache = SignatureCache::new(10, 25);
        assert!(cache.insert(key(1), signature(10)));
        assert!(cache.insert(key(2), signature(10)));
        assert_eq!(cache.bytes(), 20);

        assert!(cache.insert(key(3), signature(10)));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.bytes(), 20);
        assert!(cache.get_at(&key(1), now()).is_none());
        assert!(cache.get_at(&key(2), now()).is_some());
        assert!(cache.get_at(&key(3), now()).is_some());
        assert_eq!(cache.stats().evictions, 1);
    }

    #[test]
    fn oversized_entry_is_refused() {
        let mut cache = SignatureCache::new(10, 5);
        assert!(!cache.insert(key(1), signature(6)));
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.bytes(), 0);
        assert_eq!(cache.stats().evictions, 0);

        let mut no_entries = SignatureCache::new(0, 1024);
        assert!(!no_entries.insert(key(1), signature(1)));
        assert!(no_entries.is_empty());
    }

    #[test]
    fn all_key_components_are_distinct() {
        let base = key(1);
        let variants = [
            base.clone(),
            SignatureCacheKey {
                zone_apex: name("other.example."),
                ..base.clone()
            },
            base.clone().with_zone_id(42),
            SignatureCacheKey {
                generation: base.generation + 1,
                ..base.clone()
            },
            SignatureCacheKey {
                key_tag: base.key_tag + 1,
                ..base.clone()
            },
            SignatureCacheKey {
                algorithm: SecurityAlgorithm::ECDSAP256SHA256,
                ..base.clone()
            },
            SignatureCacheKey {
                rrset_digest: [0xab; 32],
                ..base.clone()
            },
            SignatureCacheKey {
                inception: Timestamp::from(1_001),
                ..base.clone()
            },
            SignatureCacheKey {
                expiration: Timestamp::from(2_001),
                ..base.clone()
            },
        ];
        let unique: HashSet<_> = variants.into_iter().collect();
        assert_eq!(unique.len(), 9);
    }

    #[test]
    fn validity_window_is_half_open() {
        let entry = key(1);
        assert!(!entry.is_valid_at(Timestamp::from(999)));
        assert!(entry.is_valid_at(Timestamp::from(1_000)));
        assert!(entry.is_valid_at(Timestamp::from(1_999)));
        assert!(!entry.is_valid_at(Timestamp::from(2_000)));
    }

    #[test]
    fn expired_entry_is_removed_and_counted_as_miss() {
        let mut cache = SignatureCache::new(4, 1024);
        assert!(cache.insert(key(1), signature(10)));
        assert_eq!(cache.bytes(), 10);

        assert!(cache.get_at(&key(1), Timestamp::from(2_000)).is_none());
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.bytes(), 0);
        assert_eq!(cache.stats().misses, 1);
        assert_eq!(cache.stats().evictions, 0);
    }

    #[test]
    fn clear_resets_entries_and_preserves_cumulative_counters() {
        let mut cache = SignatureCache::new(4, 1024);
        assert!(cache.insert(key(1), signature(10)));
        assert!(cache.get_at(&key(1), now()).is_some());
        assert!(cache.get_at(&key(2), now()).is_none());
        assert_eq!(cache.stats().hits, 1);
        assert_eq!(cache.stats().misses, 1);

        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.bytes(), 0);
        assert_eq!(cache.stats().clears, 1);
        assert_eq!(cache.stats().hits, 1);
        assert_eq!(cache.stats().misses, 1);
        assert!(cache.get_at(&key(1), now()).is_none());
        assert_eq!(cache.stats().misses, 2);
    }
}

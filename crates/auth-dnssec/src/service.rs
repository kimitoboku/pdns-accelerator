//! Online-signing serving integration (ADR 0010, memory slice).
//!
//! [`SigningService`] owns one immutable [`SigningContext`] per online zone and
//! a shared, bounded [`SignatureCache`]. [`OnlineSigningStorage`] wraps a
//! backend and turns an `OnlineSigning` resolution context into a fully signed,
//! `PreSigned`-shaped context that the pure engine can attach without moving any
//! policy into storage.
//!
//! The implementation is deliberately narrow: denial proofs are NSEC only. An
//! operator has no NSEC3 parameter source in this slice, and NSEC3 Opt-Out
//! cannot be built from a bare owner-name set. Delegation referrals are also
//! left fail-closed. Any unsupported case returns an error and the wrapper
//! leaves the zone in `OnlineSigning`, so the engine emits `SERVFAIL`; an
//! unsigned answer is never produced.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use auth_engine::resolve_context as resolve_unsigned;
use auth_storage::{
    AuthoritativeStorage, DnssecMode, Name, NameFacts, NameState, QueryContext, Rdata,
    ResolutionContext, Rrset, Rtype, StorageError, Ttl, ZoneContext, ZoneSnapshot,
};
use domain::base::iana::Rcode;
use domain::rdata::dnssec::{RtypeBitmap, Timestamp};
use domain::rdata::{Nsec, Rrsig};

use crate::cache::{
    canonical_rrset_digest, SignatureCache, SignatureCacheKey, SignatureCacheStats,
};
use crate::keys::ZoneKeySet;
use crate::signing::{SignatureValidity, SigningContext, SigningError};

/// Default maximum number of signatures held by the shared cache.
pub const DEFAULT_SIGNATURE_CACHE_ENTRIES: usize = 4096;

/// Default maximum total signature bytes held by the shared cache.
pub const DEFAULT_SIGNATURE_CACHE_BYTES: usize = 8 * 1024 * 1024;

/// Snapshot generation used by the current memory-only online-signing slice.
pub const DEFAULT_ONLINE_SIGNING_GENERATION: u64 = 1;

/// Default inception skew for online signatures.
pub const DEFAULT_SIGNATURE_INCEPTION_SKEW_SECS: u32 = 300;

/// Default signature validity for online signatures.
pub const DEFAULT_SIGNATURE_VALIDITY_SECS: u32 = 3600;

/// Default bucket used to quantize signing time so cache keys are stable.
pub const DEFAULT_SIGNATURE_TIME_BUCKET_SECS: u32 = 300;

/// Returns the default bounded signature validity policy.
pub fn default_signature_validity() -> SignatureValidity {
    SignatureValidity::new(
        DEFAULT_SIGNATURE_INCEPTION_SKEW_SECS,
        DEFAULT_SIGNATURE_VALIDITY_SECS,
    )
    .expect("default signature validity is within policy bounds")
}

/// Facts plus the zone context after online signing.
#[derive(Clone, Debug)]
pub struct SignedResponse {
    /// Zone context with `DnssecMode::PreSigned` so the pure engine attaches the
    /// supplied signatures and proofs.
    pub zone: ZoneContext,
    /// Facts augmented with RRSIG RRsets and denial candidates.
    pub facts: NameFacts,
}

struct ZoneSigning {
    zone_id: i64,
    context: SigningContext,
    types: BTreeMap<Name, Vec<Rtype>>,
    soa: Rrset,
    nsec_ttl: Ttl,
    cache: Arc<Mutex<SignatureCache>>,
}

/// Online-signing service shared by every request for the configured zones.
pub struct SigningService {
    zones: BTreeMap<Name, ZoneSigning>,
    cache: Arc<Mutex<SignatureCache>>,
}

impl std::fmt::Debug for SigningService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningService")
            .field("zones", &self.zones.keys().collect::<Vec<_>>())
            .field(
                "cache_entries",
                &self.cache.lock().ok().map(|cache| cache.len()),
            )
            .finish_non_exhaustive()
    }
}

impl SigningService {
    /// Creates an empty service with the default cache bounds.
    pub fn new() -> Self {
        Self::with_cache_bounds(
            DEFAULT_SIGNATURE_CACHE_ENTRIES,
            DEFAULT_SIGNATURE_CACHE_BYTES,
        )
    }

    /// Creates an empty service with explicit cache bounds.
    pub fn with_cache_bounds(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            zones: BTreeMap::new(),
            cache: Arc::new(Mutex::new(SignatureCache::new(max_entries, max_bytes))),
        }
    }

    /// Builds a service with one online zone.
    pub fn from_zone(
        zone: &ZoneContext,
        snapshot: &ZoneSnapshot,
        keys: ZoneKeySet,
        generation: u64,
        validity: SignatureValidity,
    ) -> Result<Self, SigningError> {
        let mut service = Self::new();
        service.add_zone(zone, snapshot, keys, generation, validity)?;
        Ok(service)
    }

    /// Adds or replaces one online zone and clears the signature cache.
    ///
    /// Clearing on replacement is intentionally conservative: a key-set,
    /// generation, or zone-data change must never reuse an old signature.
    pub fn add_zone(
        &mut self,
        zone: &ZoneContext,
        snapshot: &ZoneSnapshot,
        keys: ZoneKeySet,
        generation: u64,
        validity: SignatureValidity,
    ) -> Result<(), SigningError> {
        let signing = ZoneSigning::new(
            zone,
            snapshot,
            keys,
            generation,
            validity,
            Arc::clone(&self.cache),
        )?;
        self.zones.insert(signing.context.apex().clone(), signing);
        self.clear_cache()?;
        Ok(())
    }

    /// Whether an online-signing context exists for `apex`.
    pub fn serves(&self, apex: &Name) -> bool {
        self.zones.contains_key(apex)
    }

    /// Aggregate signature-cache counters.
    pub fn cache_stats(&self) -> Result<SignatureCacheStats, SigningError> {
        Ok(self
            .cache
            .lock()
            .map_err(|_| SigningError::CacheUnavailable)?
            .stats())
    }

    /// Current number of cached signatures.
    pub fn cache_len(&self) -> Result<usize, SigningError> {
        Ok(self
            .cache
            .lock()
            .map_err(|_| SigningError::CacheUnavailable)?
            .len())
    }

    /// Current total cached signature bytes.
    pub fn cache_bytes(&self) -> Result<usize, SigningError> {
        Ok(self
            .cache
            .lock()
            .map_err(|_| SigningError::CacheUnavailable)?
            .bytes())
    }

    /// Drops every cached signature. Cumulative counters are preserved.
    pub fn clear_cache(&self) -> Result<(), SigningError> {
        self.cache
            .lock()
            .map_err(|_| SigningError::CacheUnavailable)?
            .clear();
        Ok(())
    }

    /// Signs one RRset through the bounded cache.
    ///
    /// This is the direct counterpart to [`crate::Signer::sign_rrset`] for
    /// callers that already have a fully prepared RRset. Serving uses
    /// [`sign_context`][Self::sign_context] so section policy stays in the pure
    /// engine.
    pub fn sign_rrset(
        &self,
        apex: &Name,
        rrset: &Rrset,
        now: Timestamp,
    ) -> Result<Rrsig<Vec<u8>, Name>, SigningError> {
        let signer = self.zones.get(apex).ok_or(SigningError::ZoneNotReady)?;
        signer.sign(rrset, now)
    }

    /// Signs one authoritative context, returning a `PreSigned`-shaped context.
    ///
    /// The caller must only invoke this for an `OnlineSigning` zone. Every
    /// unsupported or incomplete case returns an error; the caller is expected
    /// to leave the original context untouched so the engine fails closed.
    pub fn sign_context(
        &self,
        query: &QueryContext,
        zone: &ZoneContext,
        facts: &NameFacts,
    ) -> Result<SignedResponse, SigningError> {
        if zone.dnssec_mode != DnssecMode::OnlineSigning {
            return Err(SigningError::ZoneNotReady);
        }
        let signer = self
            .zones
            .get(&zone.apex)
            .ok_or(SigningError::ZoneNotReady)?;

        let mut facts = facts.clone();
        signer.inject_dnskey(query, &mut facts);
        signer.inject_nsec(query, &mut facts)?;
        let mut signed_facts = facts.clone();

        let unsigned_zone = ZoneContext {
            dnssec_mode: DnssecMode::Unsigned,
            ..zone.clone()
        };
        let plan = resolve_unsigned(
            query,
            &ResolutionContext::Authoritative(unsigned_zone, facts.clone()),
        );
        if plan.rcode == Rcode::SERVFAIL {
            return Err(SigningError::SignatureGeneration);
        }

        let now = Timestamp::now();
        let mut denial = Vec::new();

        if facts.delegation.is_some() {
            return Err(SigningError::UnsupportedReferral);
        }

        if plan.rcode == Rcode::NXDOMAIN {
            signer.add_nxdomain_proof(&query.qname, &facts, &mut denial, now)?;
            signer.add_soa_signature(&mut denial, now)?;
        } else if facts.dname.is_some() {
            signer.sign_dname(&plan, &mut denial, now)?;
        } else if !plan.answer.is_empty() {
            signer.sign_positive(query, &facts, &plan, &mut signed_facts, &mut denial, now)?;
        } else if query.qtype == Rtype::RRSIG && signable_rrsig_source(&facts).is_some() {
            // An explicit RRSIG query is a NODATA plan before signatures exist;
            // sign every base RRset so the second engine pass can return them.
            signer.sign_positive(query, &facts, &plan, &mut signed_facts, &mut denial, now)?;
        } else if plan
            .authority
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::SOA)
        {
            signer.add_nodata_proof(query, &facts, &mut denial, now)?;
            signer.add_soa_signature(&mut denial, now)?;
        } else if plan.rcode == Rcode::NOERROR {
            return Err(SigningError::UnsupportedProofCase);
        }
        // Other error responses (for example YXDOMAIN) carry no RRsets that
        // need a signature proof.

        signed_facts.denial_candidates = denial;
        let signed_zone = ZoneContext {
            dnssec_mode: DnssecMode::PreSigned,
            ..zone.clone()
        };
        Ok(SignedResponse {
            zone: signed_zone,
            facts: signed_facts,
        })
    }
}

impl Default for SigningService {
    fn default() -> Self {
        Self::new()
    }
}

impl ZoneSigning {
    fn new(
        zone: &ZoneContext,
        snapshot: &ZoneSnapshot,
        keys: ZoneKeySet,
        generation: u64,
        validity: SignatureValidity,
        cache: Arc<Mutex<SignatureCache>>,
    ) -> Result<Self, SigningError> {
        let apex = zone.apex.clone();
        let cuts: Vec<Name> = snapshot
            .iter_delegations()
            .map(|(name, _)| name.clone())
            .collect();
        let dnames: Vec<Name> = snapshot
            .iter_dnames()
            .map(|(name, _)| name.clone())
            .collect();

        let mut names = BTreeSet::new();
        let mut types: BTreeMap<Name, Vec<Rtype>> = BTreeMap::new();
        for (name, rrsets) in snapshot.iter_nodes() {
            if is_occluded(name, &apex, &cuts, &dnames) {
                continue;
            }
            names.insert(name.clone());
            types.insert(name.clone(), rrsets.iter().map(Rrset::rtype).collect());
        }
        for name in snapshot.iter_ents() {
            if is_occluded(name, &apex, &cuts, &dnames) {
                continue;
            }
            names.insert(name.clone());
            types.entry(name.clone()).or_default();
        }
        names.insert(apex.clone());
        types.entry(apex.clone()).or_default().push(Rtype::DNSKEY);

        let context = SigningContext::build(apex, generation, keys, names, None, validity)?;
        let nsec_ttl = zone.negative_ttl();
        Ok(Self {
            zone_id: zone.id,
            context,
            types,
            soa: zone.soa.clone(),
            nsec_ttl,
            cache,
        })
    }

    fn inject_dnskey(&self, query: &QueryContext, facts: &mut NameFacts) {
        if query.qname != *self.context.apex() {
            return;
        }
        if !facts
            .rrsets
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::DNSKEY)
        {
            facts.rrsets.push(self.context.dnskey_rrset().clone());
        }
        if !facts.exact_types.contains(&Rtype::DNSKEY) {
            facts.exact_types.push(Rtype::DNSKEY);
        }
    }

    /// Makes an explicit NSEC query answerable for an existing name.
    ///
    /// The NSEC RRset is synthesized before the unsigned engine pass, then the
    /// ordinary positive-answer path signs it. Absent names still follow the
    /// NODATA/NXDOMAIN proof path.
    fn inject_nsec(&self, query: &QueryContext, facts: &mut NameFacts) -> Result<(), SigningError> {
        if query.qtype != Rtype::NSEC || facts.exact == NameState::Absent {
            return Ok(());
        }
        if facts.exact == NameState::Ent {
            // An ENT has no authoritative RRsets in the unsigned plan, so the
            // engine cannot answer an explicit NSEC query there. Fail closed
            // rather than emit a misleading NODATA.
            return Err(SigningError::UnsupportedProofCase);
        }
        if facts
            .rrsets
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::NSEC)
        {
            return Ok(());
        }
        let next = self.context.nsec_successor(&query.qname)?;
        let rrset = self.nsec_rrset(query.qname.clone(), next)?;
        if !facts.exact_types.contains(&Rtype::NSEC) {
            facts.exact_types.push(Rtype::NSEC);
        }
        facts.rrsets.push(rrset);
        Ok(())
    }

    fn cache_generation(&self) -> u64 {
        self.context
            .generation()
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            ^ self.context.key_set_generation()
    }

    /// Quantizes `now` so the cache key does not change every second.
    ///
    /// The bucket is at most a quarter of the configured validity, so a
    /// signature produced near the end of a bucket still has useful lifetime.
    fn validity_window(&self, now: Timestamp) -> (Timestamp, Timestamp) {
        let validity = self.context.validity();
        let bucket = (validity.validity() / 4).clamp(1, DEFAULT_SIGNATURE_TIME_BUCKET_SECS);
        let quantized = (now.into_int() / bucket) * bucket;
        validity.window(quantized)
    }

    fn sign(&self, rrset: &Rrset, now: Timestamp) -> Result<Rrsig<Vec<u8>, Name>, SigningError> {
        let (key_tag, algorithm) = self
            .context
            .signing_key_info(rrset.rtype())
            .ok_or(SigningError::MissingSigningKey)?;
        let (inception, expiration) = self.validity_window(now);
        let digest =
            canonical_rrset_digest(rrset).map_err(|_| SigningError::SignatureGeneration)?;
        let key = SignatureCacheKey::new(
            self.context.apex().clone(),
            self.cache_generation(),
            key_tag,
            algorithm,
            digest,
            inception,
            expiration,
        )
        .with_zone_id(self.zone_id);

        {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| SigningError::CacheUnavailable)?;
            if let Some(signature) = cache.get_at(&key, now) {
                return Ok(signature.clone());
            }
        }

        let signature = self
            .context
            .signer()
            .sign_rrset(rrset, inception, expiration)?;
        {
            let mut cache = self
                .cache
                .lock()
                .map_err(|_| SigningError::CacheUnavailable)?;
            let _ = cache.insert(key, signature.clone());
        }
        Ok(signature)
    }

    fn rrsig_rrset(&self, covered: &Rrset, signature: Rrsig<Vec<u8>, Name>) -> Rrset {
        Rrset {
            owner: covered.owner.clone(),
            ttl: covered.ttl,
            data: vec![Rdata::Rrsig(signature)],
        }
    }

    fn add_soa_signature(&self, out: &mut Vec<Rrset>, now: Timestamp) -> Result<(), SigningError> {
        let signature = self.sign(&self.soa, now)?;
        push_unique(out, self.rrsig_rrset(&self.soa, signature));
        Ok(())
    }

    fn add_nodata_proof(
        &self,
        query: &QueryContext,
        facts: &NameFacts,
        out: &mut Vec<Rrset>,
        now: Timestamp,
    ) -> Result<(), SigningError> {
        if facts.exact == NameState::Absent && facts.wildcard.is_some() {
            self.add_nsec_cover_absent(&query.qname, out, now)?;
            let wildcard = facts
                .wildcard
                .as_ref()
                .ok_or(SigningError::UnsupportedProofCase)?;
            self.add_nsec_exact(&wildcard.owner, out, now)?;
        } else {
            self.add_nsec_exact(&query.qname, out, now)?;
        }
        Ok(())
    }

    fn add_nxdomain_proof(
        &self,
        qname: &Name,
        facts: &NameFacts,
        out: &mut Vec<Rrset>,
        now: Timestamp,
    ) -> Result<(), SigningError> {
        self.add_nsec_cover_absent(qname, out, now)?;
        let closest = facts
            .closest_encloser
            .as_ref()
            .ok_or(SigningError::UnsupportedProofCase)?;
        let wildcard = wildcard_name(&closest.owner)?;
        self.add_nsec_cover_absent(&wildcard, out, now)?;
        Ok(())
    }

    fn add_nsec_cover_absent(
        &self,
        name: &Name,
        out: &mut Vec<Rrset>,
        now: Timestamp,
    ) -> Result<(), SigningError> {
        let proof = self.context.nsec_proof_for_absent(name)?;
        self.add_nsec(proof.owner, proof.next, out, now)
    }

    fn add_nsec_exact(
        &self,
        name: &Name,
        out: &mut Vec<Rrset>,
        now: Timestamp,
    ) -> Result<(), SigningError> {
        let next = self.context.nsec_successor(name)?;
        self.add_nsec(name.clone(), next, out, now)
    }

    fn add_nsec(
        &self,
        owner: Name,
        next: Name,
        out: &mut Vec<Rrset>,
        now: Timestamp,
    ) -> Result<(), SigningError> {
        let rrset = self.nsec_rrset(owner, next)?;
        let signature = self.sign(&rrset, now)?;
        let rrsig = self.rrsig_rrset(&rrset, signature);
        push_unique(out, rrset);
        push_unique(out, rrsig);
        Ok(())
    }

    fn nsec_rrset(&self, owner: Name, next: Name) -> Result<Rrset, SigningError> {
        let mut builder = RtypeBitmap::<Vec<u8>>::builder();
        if let Some(types) = self.types.get(&owner) {
            for rtype in types {
                builder
                    .add(*rtype)
                    .map_err(|_| SigningError::SignatureGeneration)?;
            }
        }
        builder
            .add(Rtype::NSEC)
            .map_err(|_| SigningError::SignatureGeneration)?;
        builder
            .add(Rtype::RRSIG)
            .map_err(|_| SigningError::SignatureGeneration)?;
        if owner == *self.context.apex() {
            builder
                .add(Rtype::DNSKEY)
                .map_err(|_| SigningError::SignatureGeneration)?;
        }
        let nsec = Nsec::new(next, builder.finalize());
        Rrset::new(owner, self.nsec_ttl, vec![Rdata::Nsec(nsec)])
            .map_err(|_| SigningError::SignatureGeneration)
    }

    fn sign_dname(
        &self,
        plan: &auth_engine::ResponsePlan,
        out: &mut Vec<Rrset>,
        now: Timestamp,
    ) -> Result<(), SigningError> {
        for rrset in &plan.answer {
            if rrset.rtype() != Rtype::DNAME {
                continue;
            }
            let signature = self.sign(rrset, now)?;
            push_unique(out, self.rrsig_rrset(rrset, signature));
        }
        Ok(())
    }

    fn sign_positive(
        &self,
        query: &QueryContext,
        facts: &NameFacts,
        plan: &auth_engine::ResponsePlan,
        out: &mut NameFacts,
        denial: &mut Vec<Rrset>,
        now: Timestamp,
    ) -> Result<(), SigningError> {
        let wildcard = facts.exact == NameState::Absent && facts.wildcard.is_some();

        if query.qtype == Rtype::RRSIG {
            let source = if wildcard {
                facts
                    .wildcard
                    .as_ref()
                    .map(|wildcard| wildcard.rrsets.as_slice())
                    .unwrap_or(&[])
            } else {
                facts.rrsets.as_slice()
            };
            for rrset in source {
                if rrset.rtype() == Rtype::RRSIG {
                    continue;
                }
                let signature = self.sign(rrset, now)?;
                let rrsig = self.rrsig_rrset(rrset, signature);
                if wildcard {
                    if let Some(wildcard_out) = &mut out.wildcard {
                        push_unique(&mut wildcard_out.rrsets, rrsig);
                    }
                } else {
                    push_unique(&mut out.rrsets, rrsig);
                }
            }
        } else {
            for rrset in &plan.answer {
                if rrset.rtype() == Rtype::RRSIG {
                    continue;
                }
                let source = if wildcard {
                    facts
                        .wildcard
                        .as_ref()
                        .and_then(|wildcard| {
                            wildcard.rrsets.iter().find(|candidate| {
                                candidate.rtype() == rrset.rtype()
                                    && candidate.ttl == rrset.ttl
                                    && candidate.data == rrset.data
                            })
                        })
                        .ok_or(SigningError::UnsupportedProofCase)?
                } else {
                    rrset
                };
                let signature = self.sign(source, now)?;
                let rrsig = self.rrsig_rrset(source, signature);
                if wildcard {
                    if let Some(wildcard_out) = &mut out.wildcard {
                        push_unique(&mut wildcard_out.rrsets, rrsig);
                    }
                } else {
                    push_unique(&mut out.rrsets, rrsig);
                }
            }
        }

        if wildcard {
            self.add_nsec_cover_absent(&query.qname, denial, now)?;
        }
        Ok(())
    }
}

/// Backend wrapper that signs `OnlineSigning` contexts and passes everything
/// else through unchanged.
pub struct OnlineSigningStorage<S> {
    inner: S,
    signing: SigningService,
}

impl<S> OnlineSigningStorage<S> {
    /// Wraps `inner` with an online-signing service.
    pub fn new(inner: S, signing: SigningService) -> Self {
        Self { inner, signing }
    }

    /// The wrapped backend.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// The online-signing service.
    pub fn signing(&self) -> &SigningService {
        &self.signing
    }
}

impl<S: AuthoritativeStorage> AuthoritativeStorage for OnlineSigningStorage<S> {
    async fn resolve_context(
        &self,
        query: &QueryContext,
    ) -> Result<ResolutionContext, StorageError> {
        let context = self.inner.resolve_context(query).await?;
        match &context {
            ResolutionContext::Authoritative(zone, facts)
                if zone.dnssec_mode == DnssecMode::OnlineSigning =>
            {
                match self.signing.sign_context(query, zone, facts) {
                    Ok(signed) => Ok(ResolutionContext::Authoritative(signed.zone, signed.facts)),
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "online signing failed; leaving zone fail-closed"
                        );
                        Ok(context)
                    }
                }
            }
            _ => Ok(context),
        }
    }
}

fn is_occluded(name: &Name, apex: &Name, cuts: &[Name], dnames: &[Name]) -> bool {
    if !name.ends_with(apex) {
        return true;
    }
    cuts.iter()
        .chain(dnames.iter())
        .any(|owner| name != owner && name.ends_with(owner))
}

fn wildcard_name(owner: &Name) -> Result<Name, SigningError> {
    use std::str::FromStr;
    Name::from_str(&format!("*.{owner}")).map_err(|_| SigningError::NameTooLong)
}

/// The RRsets an explicit RRSIG query can sign, if any.
fn signable_rrsig_source(facts: &NameFacts) -> Option<&[Rrset]> {
    if facts.exact == NameState::Absent {
        let wildcard = facts.wildcard.as_ref()?;
        if wildcard
            .rrsets
            .iter()
            .any(|rrset| rrset.rtype() != Rtype::RRSIG)
        {
            return Some(&wildcard.rrsets);
        }
        return None;
    }
    if facts
        .rrsets
        .iter()
        .any(|rrset| rrset.rtype() != Rtype::RRSIG)
    {
        Some(&facts.rrsets)
    } else {
        None
    }
}

fn push_unique(out: &mut Vec<Rrset>, rrset: Rrset) {
    if !out.contains(&rrset) {
        out.push(rrset);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth_storage::{MemoryStorage, MemoryZone, MemoryZoneBuilder};
    use domain::base::iana::Class;
    use domain::base::{Message, MessageBuilder, Record};
    use domain::crypto::sign::{generate, GenerateParams};
    use domain::dnssec::common::display_as_bind;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::str::FromStr;
    use std::time::Instant;

    const ZONE: &str = r#"
example.com.        3600 IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300
example.com.        3600 IN NS  ns1.example.com.
ns1.example.com.    3600 IN A   192.0.2.53
www.example.com.     300 IN A   192.0.2.10
www.example.com.     300 IN AAAA 2001:db8::10
alias.example.com.   300 IN CNAME www.example.com.
*.wild.example.com.  120 IN A   192.0.2.99
deep.ent.example.com. 60 IN A   192.0.2.77
dname.example.com.   300 IN DNAME target.example.net.
child.example.com.  3600 IN NS  ns.child.example.com.
ns.child.example.com. 3600 IN A 192.0.2.54
"#;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("pdns-service-{tag}-{}-{nanos}", std::process::id()));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn write_file(path: &Path, text: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(not(unix))]
    fn write_file(path: &Path, text: &str, _mode: u32) {
        fs::write(path, text).unwrap();
    }

    fn apex() -> Name {
        Name::from_str("example.com.").unwrap()
    }

    fn write_key(dir: &Path, id: u64, flags: u16) -> u16 {
        let zone = apex();
        let (secret, dnskey) = generate(&GenerateParams::Ed25519, flags).unwrap();
        let tag = dnskey.key_tag();
        let mut private = String::new();
        secret.format_as_bind(&mut private).unwrap();
        let record = Record::new(zone, Class::IN, Ttl::from_secs(3600), dnskey);
        let public = display_as_bind(&record).to_string();
        write_file(&dir.join(format!("{id}.key")), &public, 0o644);
        write_file(&dir.join(format!("{id}.private")), &private, 0o600);
        write_file(
            &dir.join(format!("{id}.meta")),
            "active=true\npublished=true\nttl=3600\n",
            0o644,
        );
        tag
    }

    fn online_zone() -> MemoryZone {
        let mut builder = MemoryZoneBuilder::new(1, apex()).unwrap();
        builder.insert_zonefile(ZONE).unwrap();
        let builder = builder.with_dnssec_mode(DnssecMode::OnlineSigning);
        builder.build().unwrap()
    }

    fn service_from(dir: &Path, zone: &MemoryZone) -> SigningService {
        let bundle = crate::keys::KeyBundle::load(dir).unwrap();
        let keys = bundle.into_zone(&apex()).unwrap();
        SigningService::from_zone(
            zone.context(),
            &zone.snapshot(),
            keys,
            DEFAULT_ONLINE_SIGNING_GENERATION,
            default_signature_validity(),
        )
        .unwrap()
    }

    fn query(name: &str, rtype: Rtype, dnssec_ok: bool) -> QueryContext {
        QueryContext::new(
            Name::from_str(name).unwrap(),
            rtype,
            Class::IN,
            dnssec_ok,
            Some(Instant::now() + std::time::Duration::from_millis(50)),
        )
    }

    async fn resolve(
        storage: &MemoryStorage,
        service: &SigningService,
        name: &str,
        rtype: Rtype,
        dnssec_ok: bool,
    ) -> auth_engine::ResponsePlan {
        let query = query(name, rtype, dnssec_ok);
        let context = storage.resolve_context(&query).await.unwrap();
        let signed = match context {
            ResolutionContext::Authoritative(zone, facts) => {
                match service.sign_context(&query, &zone, &facts) {
                    Ok(signed) => ResolutionContext::Authoritative(signed.zone, signed.facts),
                    Err(_) => ResolutionContext::Authoritative(zone, facts),
                }
            }
            other => other,
        };
        auth_engine::resolve_context(&query, &signed)
    }

    fn has_signature(plan: &auth_engine::ResponsePlan, covered: Rtype) -> bool {
        plan.answer
            .iter()
            .chain(plan.authority.iter())
            .any(|rrset| rrset.rrsigs_covering(covered).is_some())
    }

    fn has_rrset(plan: &auth_engine::ResponsePlan, rtype: Rtype) -> bool {
        plan.answer
            .iter()
            .chain(plan.authority.iter())
            .any(|rrset| rrset.rtype() == rtype)
    }

    #[tokio::test]
    async fn online_positive_a_and_aaaa_with_do_semantics() {
        let dir = TempDir::new("positive");
        write_key(dir.path(), 1, 257);
        let zone = online_zone();
        let service = service_from(dir.path(), &zone);
        let storage = MemoryStorage::new(vec![zone]);

        let signed = resolve(&storage, &service, "www.example.com.", Rtype::A, true).await;
        assert_eq!(signed.rcode, Rcode::NOERROR);
        assert!(signed.answer.iter().any(|rrset| rrset.rtype() == Rtype::A));
        assert!(has_signature(&signed, Rtype::A));

        let aaaa = resolve(&storage, &service, "www.example.com.", Rtype::AAAA, true).await;
        assert!(aaaa.answer.iter().any(|rrset| rrset.rtype() == Rtype::AAAA));
        assert!(has_signature(&aaaa, Rtype::AAAA));

        let unsigned = resolve(&storage, &service, "www.example.com.", Rtype::A, false).await;
        assert_eq!(unsigned.rcode, Rcode::NOERROR);
        assert!(unsigned
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::A));
        assert!(!unsigned
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::RRSIG));
    }

    #[tokio::test]
    async fn online_nodata_has_soa_and_nsec_proofs() {
        let dir = TempDir::new("nodata");
        write_key(dir.path(), 1, 257);
        let zone = online_zone();
        let service = service_from(dir.path(), &zone);
        let storage = MemoryStorage::new(vec![zone]);

        let plan = resolve(&storage, &service, "www.example.com.", Rtype::MX, true).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan.answer.is_empty());
        assert!(has_rrset(&plan, Rtype::SOA));
        assert!(has_rrset(&plan, Rtype::NSEC));
        assert!(has_signature(&plan, Rtype::SOA));
        assert!(has_signature(&plan, Rtype::NSEC));

        let unsigned = resolve(&storage, &service, "www.example.com.", Rtype::MX, false).await;
        assert!(unsigned
            .authority
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::SOA));
        assert!(!unsigned
            .authority
            .iter()
            .any(|rrset| rrset.is_dnssec_type()));

        let ent = resolve(&storage, &service, "ent.example.com.", Rtype::A, true).await;
        assert_eq!(ent.rcode, Rcode::NOERROR);
        assert!(ent.answer.is_empty());
        assert!(has_rrset(&ent, Rtype::SOA));
        assert!(has_rrset(&ent, Rtype::NSEC));
        assert!(has_signature(&ent, Rtype::NSEC));
    }

    #[tokio::test]
    async fn online_nxdomain_has_proofs_only_with_do() {
        let dir = TempDir::new("nxdomain");
        write_key(dir.path(), 1, 257);
        let zone = online_zone();
        let service = service_from(dir.path(), &zone);
        let storage = MemoryStorage::new(vec![zone]);

        let plan = resolve(&storage, &service, "missing.example.com.", Rtype::A, true).await;
        assert_eq!(plan.rcode, Rcode::NXDOMAIN);
        assert!(has_rrset(&plan, Rtype::SOA));
        assert!(has_rrset(&plan, Rtype::NSEC));
        assert!(has_signature(&plan, Rtype::SOA));
        assert!(has_signature(&plan, Rtype::NSEC));

        let unsigned = resolve(&storage, &service, "missing.example.com.", Rtype::A, false).await;
        assert_eq!(unsigned.rcode, Rcode::NXDOMAIN);
        assert!(!unsigned
            .authority
            .iter()
            .any(|rrset| rrset.is_dnssec_type()));
    }

    #[tokio::test]
    async fn online_wildcard_signs_wildcard_and_proves_qname() {
        let dir = TempDir::new("wildcard");
        write_key(dir.path(), 1, 257);
        let zone = online_zone();
        let service = service_from(dir.path(), &zone);
        let storage = MemoryStorage::new(vec![zone]);

        let plan = resolve(&storage, &service, "foo.wild.example.com.", Rtype::A, true).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::A
                && rrset.owner.to_string().starts_with("foo.wild")));
        assert!(has_signature(&plan, Rtype::A));
        assert!(has_rrset(&plan, Rtype::NSEC));
        assert!(has_signature(&plan, Rtype::NSEC));

        let unsigned = resolve(&storage, &service, "foo.wild.example.com.", Rtype::A, false).await;
        assert!(unsigned
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::A));
        assert!(!unsigned
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::RRSIG));
    }

    #[tokio::test]
    async fn online_explicit_dnskey_and_rrsig_queries() {
        let dir = TempDir::new("explicit");
        write_key(dir.path(), 1, 257);
        let zone = online_zone();
        let service = service_from(dir.path(), &zone);
        let storage = MemoryStorage::new(vec![zone]);

        let dnskey_do0 = resolve(&storage, &service, "example.com.", Rtype::DNSKEY, false).await;
        assert!(dnskey_do0
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::DNSKEY));
        assert!(!dnskey_do0
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::RRSIG));

        let dnskey_do1 = resolve(&storage, &service, "example.com.", Rtype::DNSKEY, true).await;
        assert!(dnskey_do1
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::DNSKEY));
        assert!(has_signature(&dnskey_do1, Rtype::DNSKEY));

        let rrsig = resolve(&storage, &service, "www.example.com.", Rtype::RRSIG, false).await;
        assert!(rrsig
            .answer
            .iter()
            .any(|rrset| rrset.rrsigs_covering(Rtype::A).is_some()));
        assert!(rrsig
            .answer
            .iter()
            .any(|rrset| rrset.rrsigs_covering(Rtype::AAAA).is_some()));

        let nsec_do0 = resolve(&storage, &service, "www.example.com.", Rtype::NSEC, false).await;
        assert!(nsec_do0
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::NSEC));
        assert!(!nsec_do0
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::RRSIG));

        let nsec_do1 = resolve(&storage, &service, "www.example.com.", Rtype::NSEC, true).await;
        assert!(nsec_do1
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::NSEC));
        assert!(has_signature(&nsec_do1, Rtype::NSEC));

        let ent_nsec = resolve(&storage, &service, "ent.example.com.", Rtype::NSEC, true).await;
        assert_eq!(ent_nsec.rcode, Rcode::SERVFAIL);
    }

    #[tokio::test]
    async fn online_missing_key_context_stays_servfail() {
        let dir = TempDir::new("missing");
        write_key(dir.path(), 1, 257);
        let zone = online_zone();
        let _unused = service_from(dir.path(), &zone);
        let storage = MemoryStorage::new(vec![zone]);
        let empty = SigningService::new();

        let plan = resolve(&storage, &empty, "www.example.com.", Rtype::A, true).await;
        assert_eq!(plan.rcode, Rcode::SERVFAIL);
        assert!(plan.answer.is_empty());
    }

    #[tokio::test]
    async fn online_referral_is_explicitly_servfail() {
        let dir = TempDir::new("referral");
        write_key(dir.path(), 1, 257);
        let zone = online_zone();
        let service = service_from(dir.path(), &zone);
        let storage = MemoryStorage::new(vec![zone]);

        let plan = resolve(&storage, &service, "www.child.example.com.", Rtype::A, true).await;
        assert_eq!(plan.rcode, Rcode::SERVFAIL);
        assert!(!plan.authoritative);
        assert!(plan.answer.is_empty());
    }

    #[tokio::test]
    async fn online_cache_hits_and_key_set_replacement_invalidates() {
        let first_dir = TempDir::new("cache-first");
        let first_tag = write_key(first_dir.path(), 1, 257);
        let zone = online_zone();
        let mut service = service_from(first_dir.path(), &zone);
        let storage = MemoryStorage::new(vec![zone.clone()]);

        let _ = resolve(&storage, &service, "www.example.com.", Rtype::A, true).await;
        let first_stats = service.cache_stats().unwrap();
        assert!(first_stats.misses >= 1);
        assert!(service.cache_len().unwrap() >= 1);

        let _ = resolve(&storage, &service, "www.example.com.", Rtype::A, true).await;
        let second_stats = service.cache_stats().unwrap();
        assert!(second_stats.hits >= 1);

        let second_dir = TempDir::new("cache-second");
        let second_tag = write_key(second_dir.path(), 1, 257);
        assert_ne!(first_tag, second_tag);
        let bundle = crate::keys::KeyBundle::load(second_dir.path()).unwrap();
        let keys = bundle.into_zone(&apex()).unwrap();
        service
            .add_zone(
                zone.context(),
                &zone.snapshot(),
                keys,
                DEFAULT_ONLINE_SIGNING_GENERATION + 1,
                default_signature_validity(),
            )
            .unwrap();
        assert_eq!(service.cache_len().unwrap(), 0);
        assert!(service.cache_stats().unwrap().clears >= 2);

        let _ = resolve(&storage, &service, "www.example.com.", Rtype::A, true).await;
        let third_stats = service.cache_stats().unwrap();
        assert!(third_stats.misses > second_stats.misses);
    }

    #[tokio::test]
    async fn online_signing_storage_passes_unsigned_zones_through() {
        let dir = TempDir::new("unsigned-passthrough");
        write_key(dir.path(), 1, 257);
        let unsigned = MemoryZone::from_zonefile(1, apex(), ZONE).unwrap();
        let service = SigningService::new();
        let storage = OnlineSigningStorage::new(MemoryStorage::new(vec![unsigned]), service);
        let query = query("www.example.com.", Rtype::A, true);
        let context = storage.resolve_context(&query).await.unwrap();
        match context {
            ResolutionContext::Authoritative(zone, facts) => {
                assert_eq!(zone.dnssec_mode, DnssecMode::Unsigned);
                assert!(!facts
                    .rrsets
                    .iter()
                    .any(|rrset| rrset.rtype() == Rtype::RRSIG));
            }
            _ => panic!("expected authoritative"),
        }
    }

    #[tokio::test]
    async fn online_signing_wire_response_attaches_rrsig_for_do() {
        let dir = TempDir::new("wire");
        write_key(dir.path(), 1, 257);
        let zone = online_zone();
        let service = service_from(dir.path(), &zone);
        let storage = OnlineSigningStorage::new(MemoryStorage::new(vec![zone]), service);

        let signed = wire_query(&storage, "www.example.com.", Rtype::A, true).await;
        assert_eq!(signed.header().rcode(), Rcode::NOERROR);
        assert!(signed
            .answer()
            .unwrap()
            .filter_map(Result::ok)
            .any(|record| record.rtype() == Rtype::RRSIG));

        let unsigned = wire_query(&storage, "www.example.com.", Rtype::A, false).await;
        assert!(!unsigned
            .answer()
            .unwrap()
            .filter_map(Result::ok)
            .any(|record| record.rtype() == Rtype::RRSIG));
    }

    #[tokio::test]
    async fn online_dname_signs_dname_only() {
        let dir = TempDir::new("dname");
        write_key(dir.path(), 1, 257);
        let zone = online_zone();
        let service = service_from(dir.path(), &zone);
        let storage = MemoryStorage::new(vec![zone]);

        let plan = resolve(
            &storage,
            &service,
            "host.dname.example.com.",
            Rtype::A,
            true,
        )
        .await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::DNAME));
        assert!(plan
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::CNAME));
        assert!(has_signature(&plan, Rtype::DNAME));
        assert!(!has_signature(&plan, Rtype::CNAME));

        let unsigned = resolve(
            &storage,
            &service,
            "host.dname.example.com.",
            Rtype::A,
            false,
        )
        .await;
        assert!(!unsigned
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::RRSIG));
    }

    #[tokio::test]
    async fn online_ds_absence_at_cut_uses_nsec() {
        let dir = TempDir::new("ds-absence");
        write_key(dir.path(), 1, 257);
        let zone = online_zone();
        let service = service_from(dir.path(), &zone);
        let storage = MemoryStorage::new(vec![zone]);

        let plan = resolve(&storage, &service, "child.example.com.", Rtype::DS, true).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan.answer.is_empty());
        assert!(has_rrset(&plan, Rtype::SOA));
        assert!(has_rrset(&plan, Rtype::NSEC));

        let (owner, nsec) = find_nsec(&plan).expect("DS absence NSEC");
        assert_eq!(owner, &Name::from_str("child.example.com.").unwrap());
        assert!(nsec.types().contains(Rtype::NS));
        assert!(!nsec.types().contains(Rtype::DS));
    }

    #[tokio::test]
    async fn online_nsec_records_have_expected_owners_and_bitmaps() {
        let dir = TempDir::new("nsec-shape");
        write_key(dir.path(), 1, 257);
        let zone = online_zone();
        let service = service_from(dir.path(), &zone);
        let storage = MemoryStorage::new(vec![zone]);

        let nodata = resolve(&storage, &service, "www.example.com.", Rtype::MX, true).await;
        let (owner, nsec) = find_nsec(&nodata).expect("NODATA NSEC");
        assert_eq!(owner, &Name::from_str("www.example.com.").unwrap());
        assert!(nsec.types().contains(Rtype::A));
        assert!(nsec.types().contains(Rtype::AAAA));
        assert!(nsec.types().contains(Rtype::RRSIG));
        assert!(nsec.types().contains(Rtype::NSEC));
        assert!(!nsec.types().contains(Rtype::MX));

        let nxdomain = resolve(&storage, &service, "missing.example.com.", Rtype::A, true).await;
        let missing = Name::from_str("missing.example.com.").unwrap();
        let nsecs: Vec<_> = nxdomain.authority.iter().filter_map(nsec_data).collect();
        assert_eq!(nsecs.len(), 2, "NXDOMAIN needs qname and wildcard proofs");
        for (owner, nsec) in &nsecs {
            assert_ne!(*owner, &missing);
            assert_ne!(nsec.next_name(), &missing);
            assert!(nsec.types().contains(Rtype::RRSIG));
            assert!(nsec.types().contains(Rtype::NSEC));
        }

        let wildcard = resolve(&storage, &service, "foo.wild.example.com.", Rtype::A, true).await;
        assert!(find_nsec(&wildcard).is_some());
    }

    fn nsec_data(rrset: &Rrset) -> Option<(&Name, &Nsec<Vec<u8>, Name>)> {
        match rrset.data.first() {
            Some(Rdata::Nsec(nsec)) => Some((&rrset.owner, nsec)),
            _ => None,
        }
    }

    fn find_nsec(plan: &auth_engine::ResponsePlan) -> Option<(&Name, &Nsec<Vec<u8>, Name>)> {
        plan.answer
            .iter()
            .chain(plan.authority.iter())
            .find_map(nsec_data)
    }

    async fn wire_query<S: AuthoritativeStorage>(
        storage: &S,
        name: &str,
        rtype: Rtype,
        dnssec_ok: bool,
    ) -> Message<Vec<u8>> {
        use auth_transport::{handle_packet, TransportPolicy};

        let mut builder = MessageBuilder::new_vec();
        builder.header_mut().set_id(7);
        builder.header_mut().set_rd(true);
        let mut question = builder.question();
        question
            .push((&Name::from_str(name).unwrap(), rtype))
            .unwrap();
        let mut additional = question.additional();
        additional
            .opt(|opt| {
                opt.set_udp_payload_size(1232);
                opt.set_version(0);
                opt.set_dnssec_ok(dnssec_ok);
                Ok(())
            })
            .unwrap();
        let packet = additional.finish();
        let response = handle_packet(storage, &packet, false, &TransportPolicy::default())
            .await
            .expect("response");
        Message::from_octets(response).unwrap()
    }
}

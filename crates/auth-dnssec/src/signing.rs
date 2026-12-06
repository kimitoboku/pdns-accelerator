//! Online-signing core (ADR 0010).
//!
//! This module owns the immutable per-`(apex, generation)` signing context and
//! the signer that produces RRSIGs from it. It is additive library code: it is
//! not wired into `auth-engine`, `auth-transport`, `auth-server`, or the
//! handler path, and [`check_readiness`](crate::check_readiness) still rejects
//! [`DnssecMode::OnlineSigning`](auth_storage::DnssecMode::OnlineSigning) until
//! a signature cache and server integration exist.
//!
//! The context is built from a full-zone owner-name set. Denial proofs need
//! zone-wide ordering (NSEC) or zone-wide hashing (NSEC3), so they cannot be
//! derived from one query's facts. Names are canonicalised and augmented with
//! their in-zone ancestors (empty non-terminals) before the proof chains are
//! precomputed.
//!
//! Proof cases this module cannot implement correctly are returned as explicit
//! errors rather than guessed. In particular, NSEC3 Opt-Out is rejected at
//! build time: the name set alone cannot distinguish signed from unsigned
//! delegations, so an Opt-Out chain cannot be constructed safely.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Bound::{Excluded, Unbounded};

use auth_storage::{Name, Rrset, Rtype, MAX_NSEC3_ITERATIONS};
use domain::base::iana::{Class, Nsec3HashAlgorithm, SecurityAlgorithm};
use domain::base::name::{NameBuilder, ToName};
use domain::dnssec::common::nsec3_hash;
use domain::dnssec::sign::denial::nsec3::mk_hashed_nsec3_owner_name;
use domain::dnssec::sign::records::Rrset as DomainRrset;
use domain::dnssec::sign::signatures::rrsigs::sign_rrset as domain_sign_rrset;
use domain::rdata::dnssec::Timestamp;
use domain::rdata::nsec3::{Nsec3Salt, OwnerHash};
use domain::rdata::{Nsec3param, Rrsig};

use crate::keys::ZoneKeySet;

/// Maximum accepted inception skew, in seconds.
pub const MAX_INCEPTION_SKEW_SECS: u32 = 3600;

/// Maximum accepted signature validity, in seconds.
pub const MAX_SIGNATURE_VALIDITY_SECS: u32 = 14 * 24 * 60 * 60;

/// The only NSEC3 hash algorithm understood by this module (SHA-1).
const NSEC3_HASH_ALGORITHM: Nsec3HashAlgorithm = Nsec3HashAlgorithm::SHA1;

/// RFC 5155 Opt-Out flag in the NSEC3PARAM flags field.
const NSEC3_OPT_OUT_FLAG: u8 = 0x01;

/// Errors produced by context construction, proof selection, and signing.
///
/// Every message is redacted: it never contains key bytes, key text, QNAMEs, or
/// RDATA. Numeric fields are policy bounds or algorithm numbers only.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SigningError {
    #[error("online signing requires at least one zone owner name")]
    EmptyNames,
    #[error("zone owner name is outside the signing apex")]
    NameOutsideZone,
    #[error("key set apex does not match the signing apex")]
    KeyApexMismatch,
    #[error("zone keys are not ready for online signing")]
    KeysNotReady,
    #[error("NSEC3 iteration count {0} exceeds policy limit {1}")]
    ExcessiveNsec3Iterations(u16, u16),
    #[error("NSEC3 salt exceeds the 255-octet limit")]
    InvalidNsec3Salt,
    #[error("unsupported NSEC3 hash algorithm")]
    UnsupportedNsec3Algorithm,
    #[error("unsupported NSEC3 flags")]
    UnsupportedNsec3Flags,
    #[error("NSEC3 Opt-Out proofs are not supported")]
    UnsupportedNsec3OptOut,
    #[error("NSEC3 hashing failed")]
    Nsec3Hash,
    #[error("NSEC3 hash collision detected")]
    Nsec3HashCollision,
    #[error("NSEC3 hash chain is empty")]
    Nsec3EmptyChain,
    #[error("zone has no NSEC3 parameters")]
    Nsec3NotConfigured,
    #[error("closest encloser is not in the zone name set")]
    ClosestEncloserMissing,
    #[error("query name is outside the signing apex")]
    QueryOutsideZone,
    #[error("name is present in the zone; use the exact proof path")]
    NameExists,
    #[error("cannot sign an empty RRset")]
    EmptyRrset,
    #[error("RRset owner is outside the signing apex")]
    RrsetOutsideZone,
    #[error("no usable signing key for the RRset type")]
    MissingSigningKey,
    #[error("unsupported DNSSEC algorithm {0}")]
    UnsupportedAlgorithm(u8),
    #[error("RRSIG RRsets must not be signed")]
    RrsigMustNotBeSigned,
    #[error("signature generation failed")]
    SignatureGeneration,
    #[error("signature field verification failed")]
    SignatureVerification,
    #[error("invalid signature validity policy")]
    InvalidValidityPolicy,
    #[error("name exceeds the DNS name length limit")]
    NameTooLong,
    #[error("no online-signing context is ready for the zone")]
    ZoneNotReady,
    #[error("delegation referral proofs are not implemented for online signing")]
    UnsupportedReferral,
    #[error("this denial-proof case is not implemented for online signing")]
    UnsupportedProofCase,
    #[error("signature cache is unavailable")]
    CacheUnavailable,
}

/// Bounded signature validity policy.
///
/// The signer never invents an unbounded lifetime. A caller may either use the
/// explicit `(inception, expiration)` signing methods or derive a window from a
/// current time with [`Signer::sign_rrset_at`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureValidity {
    inception_skew: u32,
    validity: u32,
}

impl SignatureValidity {
    /// Creates a policy, rejecting zero-length or over-long windows.
    pub fn new(inception_skew: u32, validity: u32) -> Result<Self, SigningError> {
        if inception_skew > MAX_INCEPTION_SKEW_SECS
            || validity == 0
            || validity > MAX_SIGNATURE_VALIDITY_SECS
        {
            return Err(SigningError::InvalidValidityPolicy);
        }
        Ok(Self {
            inception_skew,
            validity,
        })
    }

    /// Seconds the inception is moved into the past.
    pub fn inception_skew(&self) -> u32 {
        self.inception_skew
    }

    /// Signature validity in seconds.
    pub fn validity(&self) -> u32 {
        self.validity
    }

    /// Returns the `(inception, expiration)` window around `now`.
    ///
    /// Wrapping arithmetic matches the serial-number semantics of DNSSEC
    /// timestamps.
    pub fn window(&self, now: u32) -> (Timestamp, Timestamp) {
        (
            Timestamp::from(now.wrapping_sub(self.inception_skew)),
            Timestamp::from(now.wrapping_add(self.validity)),
        )
    }
}

/// NSEC3 parameters for algorithm 1 (SHA-1).
///
/// Construction enforces the serving iteration bound and the 255-octet salt
/// limit. Flags are validated when a [`SigningContext`] is built; Opt-Out is
/// rejected there because a bare owner-name set cannot build a correct Opt-Out
/// chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nsec3Params {
    flags: u8,
    iterations: u16,
    salt: Vec<u8>,
}

impl Nsec3Params {
    /// Creates parameters with no flags.
    pub fn new(iterations: u16, salt: Vec<u8>) -> Result<Self, SigningError> {
        if iterations > MAX_NSEC3_ITERATIONS {
            return Err(SigningError::ExcessiveNsec3Iterations(
                iterations,
                MAX_NSEC3_ITERATIONS,
            ));
        }
        if salt.len() > Nsec3Salt::<()>::MAX_LEN {
            return Err(SigningError::InvalidNsec3Salt);
        }
        Ok(Self {
            flags: 0,
            iterations,
            salt,
        })
    }

    /// Sets the NSEC3PARAM flags. Validation happens at context build time.
    #[must_use]
    pub fn with_flags(mut self, flags: u8) -> Self {
        self.flags = flags;
        self
    }

    /// The only accepted hash algorithm.
    pub fn algorithm(&self) -> Nsec3HashAlgorithm {
        NSEC3_HASH_ALGORITHM
    }

    /// NSEC3PARAM flags.
    pub fn flags(&self) -> u8 {
        self.flags
    }

    /// Additional hash iterations.
    pub fn iterations(&self) -> u16 {
        self.iterations
    }

    /// Salt octets (empty for no salt).
    pub fn salt(&self) -> &[u8] {
        &self.salt
    }

    fn to_domain_param(&self) -> Result<Nsec3param<Vec<u8>>, SigningError> {
        let salt = Nsec3Salt::from_octets(self.salt.clone())
            .map_err(|_| SigningError::InvalidNsec3Salt)?;
        Ok(Nsec3param::new(
            self.algorithm(),
            self.flags,
            self.iterations,
            salt,
        ))
    }
}

/// The NSEC record covering an absent name.
///
/// `owner` is the existing predecessor and `next` is its canonical NSEC next
/// domain name. The pair covers the queried absent name and wraps from the
/// last zone name back to the apex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NsecProof {
    pub owner: Name,
    pub next: Name,
}

/// An NSEC3 record whose owner hash matches a queried hash exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nsec3Match {
    pub owner: Name,
    pub hash: Vec<u8>,
    pub next_hash: Vec<u8>,
}

/// An NSEC3 record whose hash interval covers `covered_hash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nsec3Cover {
    pub owner: Name,
    pub hash: Vec<u8>,
    pub next_hash: Vec<u8>,
    pub covered_hash: Vec<u8>,
}

/// Precomputed NSEC3 proof material for a query name.
///
/// All hashes are RFC 5155 SHA-1 hashes produced by `domain`, never a local
/// hash implementation. `next_closer` is `None` when the query name is an
/// existing name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nsec3Proof {
    pub closest_encloser: Name,
    pub closest_encloser_hash: Vec<u8>,
    pub closest_encloser_match: Nsec3Match,
    pub next_closer: Option<Name>,
    pub next_closer_hash: Option<Vec<u8>>,
    pub next_closer_cover: Option<Nsec3Cover>,
    pub wildcard: Name,
    pub wildcard_hash: Vec<u8>,
    pub wildcard_match: Option<Nsec3Match>,
    pub wildcard_cover: Option<Nsec3Cover>,
}

struct Nsec3Entry {
    owner: Name,
    hash: Vec<u8>,
}

struct Nsec3Context {
    params: Nsec3Params,
    domain_param: Nsec3param<Vec<u8>>,
    by_hash: BTreeMap<Vec<u8>, Nsec3Entry>,
    hash_by_name: BTreeMap<Name, Vec<u8>>,
}

impl Nsec3Context {
    fn build(
        apex: &Name,
        names: &BTreeSet<Name>,
        params: Nsec3Params,
    ) -> Result<Self, SigningError> {
        let domain_param = params.to_domain_param()?;
        if domain_param.hash_algorithm() != NSEC3_HASH_ALGORITHM {
            return Err(SigningError::UnsupportedNsec3Algorithm);
        }
        if domain_param.flags() & !NSEC3_OPT_OUT_FLAG != 0 {
            return Err(SigningError::UnsupportedNsec3Flags);
        }
        if domain_param.flags() & NSEC3_OPT_OUT_FLAG != 0 {
            // Owner names alone cannot identify unsigned delegations, so a
            // correct Opt-Out chain cannot be built from this input.
            return Err(SigningError::UnsupportedNsec3OptOut);
        }

        let mut by_hash = BTreeMap::new();
        let mut hash_by_name = BTreeMap::new();
        for name in names {
            let hash = hash_name(&domain_param, name)?;
            let owner = mk_hashed_nsec3_owner_name(
                name,
                domain_param.hash_algorithm(),
                domain_param.iterations(),
                domain_param.salt(),
                apex,
            )
            .map_err(|_| SigningError::Nsec3Hash)?;
            if by_hash
                .insert(
                    hash.clone(),
                    Nsec3Entry {
                        owner,
                        hash: hash.clone(),
                    },
                )
                .is_some()
            {
                return Err(SigningError::Nsec3HashCollision);
            }
            hash_by_name.insert(name.clone(), hash);
        }

        Ok(Self {
            params,
            domain_param,
            by_hash,
            hash_by_name,
        })
    }

    fn hash_name(&self, name: &Name) -> Result<Vec<u8>, SigningError> {
        hash_name(&self.domain_param, name)
    }

    fn match_for_hash(&self, hash: &[u8]) -> Result<Option<Nsec3Match>, SigningError> {
        let Some(entry) = self.by_hash.get(hash) else {
            return Ok(None);
        };
        Ok(Some(Nsec3Match {
            owner: entry.owner.clone(),
            hash: entry.hash.clone(),
            next_hash: self.next_hash(hash)?,
        }))
    }

    fn next_hash(&self, hash: &[u8]) -> Result<Vec<u8>, SigningError> {
        self.by_hash
            .range((Excluded(hash.to_vec()), Unbounded))
            .next()
            .or_else(|| self.by_hash.iter().next())
            .map(|(next, _)| next.clone())
            .ok_or(SigningError::Nsec3EmptyChain)
    }

    fn cover_for_hash(&self, hash: &[u8]) -> Result<Nsec3Cover, SigningError> {
        let target = hash.to_vec();
        let (predecessor, entry) = self
            .by_hash
            .range(..target.clone())
            .next_back()
            .or_else(|| self.by_hash.iter().next_back())
            .ok_or(SigningError::Nsec3EmptyChain)?;
        Ok(Nsec3Cover {
            owner: entry.owner.clone(),
            hash: predecessor.clone(),
            next_hash: self.next_hash(predecessor)?,
            covered_hash: target,
        })
    }
}

fn hash_name(param: &Nsec3param<Vec<u8>>, name: &Name) -> Result<Vec<u8>, SigningError> {
    let hash: OwnerHash<Vec<u8>> = nsec3_hash(
        name,
        param.hash_algorithm(),
        param.iterations(),
        param.salt(),
    )
    .map_err(|_| SigningError::Nsec3Hash)?;
    Ok(hash.into_octets())
}

fn wildcard_name(name: &Name) -> Result<Name, SigningError> {
    let mut builder = NameBuilder::<Vec<u8>>::new();
    builder
        .append_label(b"*")
        .map_err(|_| SigningError::NameTooLong)?;
    builder
        .append_origin(name)
        .map_err(|_| SigningError::NameTooLong)
}

/// Immutable signing material for one zone generation.
///
/// The context owns the validated key set, a canonical (and ancestor-complete)
/// owner-name set, optional precomputed NSEC3 material, and the signature
/// validity policy. Build it from the same full-zone snapshot source as P7 and
/// replace it atomically when the generation changes.
pub struct SigningContext {
    apex: Name,
    generation: u64,
    keys: ZoneKeySet,
    names: BTreeSet<Name>,
    nsec3: Option<Nsec3Context>,
    validity: SignatureValidity,
}

impl fmt::Debug for SigningContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningContext")
            .field("apex", &self.apex)
            .field("generation", &self.generation)
            .field("key_set_generation", &self.keys.key_set_generation())
            .field("key_count", &self.keys.keys().count())
            .field("name_count", &self.names.len())
            .field(
                "nsec3_iterations",
                &self.nsec3.as_ref().map(|ctx| ctx.params.iterations()),
            )
            .field("validity", &self.validity)
            .finish_non_exhaustive()
    }
}

impl SigningContext {
    /// Builds a context from a validated key set and a zone owner-name set.
    ///
    /// The input names must all be inside `apex`; the set is then augmented
    /// with in-zone ancestor names so empty non-terminals participate in the
    /// NSEC and NSEC3 chains.
    ///
    /// `names` must be the authoritative denial-chain name set: caller-side
    /// filtering for glue or names below delegation cuts belongs to the
    /// snapshot build, because this type has no record data with which to
    /// detect cuts.
    pub fn build(
        mut apex: Name,
        generation: u64,
        keys: ZoneKeySet,
        names: impl IntoIterator<Item = Name>,
        nsec3: Option<Nsec3Params>,
        validity: SignatureValidity,
    ) -> Result<Self, SigningError> {
        apex.make_canonical();
        if keys.apex() != &apex {
            return Err(SigningError::KeyApexMismatch);
        }
        if !keys.is_ready() {
            return Err(SigningError::KeysNotReady);
        }

        let mut provided = BTreeSet::new();
        for mut name in names {
            name.make_canonical();
            if !name.ends_with(&apex) {
                return Err(SigningError::NameOutsideZone);
            }
            provided.insert(name);
        }
        if provided.is_empty() {
            return Err(SigningError::EmptyNames);
        }

        let mut ordered = BTreeSet::new();
        for name in &provided {
            for suffix in name.iter_suffixes() {
                if suffix.label_count() < apex.label_count() {
                    break;
                }
                ordered.insert(suffix.to_vec());
            }
        }
        ordered.insert(apex.clone());

        let nsec3 = match nsec3 {
            Some(params) => Some(Nsec3Context::build(&apex, &ordered, params)?),
            None => None,
        };

        Ok(Self {
            apex,
            generation,
            keys,
            names: ordered,
            nsec3,
            validity,
        })
    }

    /// Zone apex this context signs.
    pub fn apex(&self) -> &Name {
        &self.apex
    }

    /// Snapshot generation this context was built for.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Generation identifier of the key set.
    pub fn key_set_generation(&self) -> u64 {
        self.keys.key_set_generation()
    }

    /// DNSKEY RRset containing every published key.
    pub fn dnskey_rrset(&self) -> &Rrset {
        self.keys.dnskey_rrset()
    }

    /// Key tag and algorithm of the key selected for `rtype`.
    ///
    /// This is public cache-key metadata only; it exposes no key bytes.
    pub fn signing_key_info(&self, rtype: Rtype) -> Option<(u16, SecurityAlgorithm)> {
        let key = self.keys.signing_key_for(rtype)?;
        Some((key.dnskey().key_tag(), key.algorithm()))
    }

    /// Signature validity policy.
    pub fn validity(&self) -> SignatureValidity {
        self.validity
    }

    /// NSEC3 parameters, when the context was built with NSEC3.
    pub fn nsec3_params(&self) -> Option<&Nsec3Params> {
        self.nsec3.as_ref().map(|ctx| &ctx.params)
    }

    /// Canonical owner names participating in the denial chains, including
    /// empty non-terminals.
    pub fn names(&self) -> impl Iterator<Item = &Name> {
        self.names.iter()
    }

    /// Creates a signer borrowing this context.
    pub fn signer(&self) -> Signer<'_> {
        Signer { context: self }
    }

    /// Canonical NSEC successor, wrapping from the last name back to the apex.
    ///
    /// For a name that is not present, this returns the next existing name
    /// after its canonical position.
    pub fn nsec_successor(&self, name: &Name) -> Result<Name, SigningError> {
        let name = self.canonical_zone_name(name)?;
        self.names
            .range((Excluded(name), Unbounded))
            .next()
            .or_else(|| self.names.iter().next())
            .cloned()
            .ok_or(SigningError::EmptyNames)
    }

    /// Canonical NSEC predecessor, wrapping from the apex back to the last
    /// name.
    ///
    /// For a name that is not present, this returns the existing name just
    /// before its canonical position.
    pub fn nsec_predecessor(&self, name: &Name) -> Result<Name, SigningError> {
        let name = self.canonical_zone_name(name)?;
        self.names
            .range(..name)
            .next_back()
            .or_else(|| self.names.iter().next_back())
            .cloned()
            .ok_or(SigningError::EmptyNames)
    }

    /// Returns the NSEC record that covers an absent name.
    ///
    /// A name that exists is rejected: NODATA uses the NSEC at the name
    /// itself, which is a different proof.
    pub fn nsec_proof_for_absent(&self, name: &Name) -> Result<NsecProof, SigningError> {
        let name = self.canonical_zone_name(name)?;
        if self.names.contains(&name) {
            return Err(SigningError::NameExists);
        }
        let owner = self
            .names
            .range(..name)
            .next_back()
            .or_else(|| self.names.iter().next_back())
            .cloned()
            .ok_or(SigningError::EmptyNames)?;
        let next = self
            .names
            .range((Excluded(owner.clone()), Unbounded))
            .next()
            .or_else(|| self.names.iter().next())
            .cloned()
            .ok_or(SigningError::EmptyNames)?;
        Ok(NsecProof { owner, next })
    }

    /// Returns precomputed NSEC3 closest-encloser, next-closer, and wildcard
    /// hash material for `qname`.
    ///
    /// The query name must be inside the apex. Exact hashes come from the
    /// precomputed chain; the next-closer and wildcard hashes are computed with
    /// `domain`'s RFC 5155 hash function because those names are normally
    /// absent. A hash that unexpectedly matches an existing chain entry is a
    /// collision and fails closed.
    pub fn nsec3_proof(&self, qname: &Name) -> Result<Nsec3Proof, SigningError> {
        let nsec3 = self
            .nsec3
            .as_ref()
            .ok_or(SigningError::Nsec3NotConfigured)?;
        let qname = self.canonical_zone_name(qname)?;

        let suffixes: Vec<Name> = qname
            .iter_suffixes()
            .take_while(|suffix| suffix.label_count() >= self.apex.label_count())
            .map(|suffix| suffix.to_vec())
            .collect();
        let encloser_index = suffixes
            .iter()
            .position(|suffix| self.names.contains(suffix))
            .ok_or(SigningError::ClosestEncloserMissing)?;
        let closest_encloser = suffixes[encloser_index].clone();
        let closest_encloser_hash = nsec3
            .hash_by_name
            .get(&closest_encloser)
            .cloned()
            .ok_or(SigningError::ClosestEncloserMissing)?;
        let closest_encloser_match = nsec3
            .match_for_hash(&closest_encloser_hash)?
            .ok_or(SigningError::ClosestEncloserMissing)?;

        let (next_closer, next_closer_hash, next_closer_cover) = if encloser_index == 0 {
            (None, None, None)
        } else {
            let next_closer = suffixes[encloser_index - 1].clone();
            let hash = nsec3.hash_name(&next_closer)?;
            if nsec3.by_hash.contains_key(&hash) {
                return Err(SigningError::Nsec3HashCollision);
            }
            let cover = nsec3.cover_for_hash(&hash)?;
            (Some(next_closer), Some(hash), Some(cover))
        };

        let wildcard = wildcard_name(&closest_encloser)?;
        let wildcard_hash = nsec3.hash_name(&wildcard)?;
        let wildcard_match = nsec3.match_for_hash(&wildcard_hash)?;
        let (wildcard_match, wildcard_cover) =
            match (self.names.contains(&wildcard), wildcard_match) {
                (true, Some(entry)) => (Some(entry), None),
                (false, None) => (None, Some(nsec3.cover_for_hash(&wildcard_hash)?)),
                // A wildcard hash must be present exactly when the wildcard
                // name is in the chain. Anything else is a collision.
                _ => return Err(SigningError::Nsec3HashCollision),
            };

        Ok(Nsec3Proof {
            closest_encloser,
            closest_encloser_hash,
            closest_encloser_match,
            next_closer,
            next_closer_hash,
            next_closer_cover,
            wildcard,
            wildcard_hash,
            wildcard_match,
            wildcard_cover,
        })
    }

    fn canonical_zone_name(&self, name: &Name) -> Result<Name, SigningError> {
        let mut name = name.clone();
        name.make_canonical();
        if !name.ends_with(&self.apex) {
            return Err(SigningError::QueryOutsideZone);
        }
        Ok(name)
    }
}

/// Produces RRSIGs from a [`SigningContext`].
///
/// This type intentionally has no signature cache; caching is a separate
/// concern (ADR 0010 section 6).
pub struct Signer<'a> {
    context: &'a SigningContext,
}

impl fmt::Debug for Signer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer")
            .field("context", &self.context)
            .finish()
    }
}

impl<'a> Signer<'a> {
    /// Signs one RRset with the generation-appropriate key.
    ///
    /// The owner must be inside the apex and the RRset must not be an RRSIG.
    /// Every field of the generated RRSIG is verified before it is returned;
    /// any mismatch or missing key is an error, never an unsigned fallback.
    pub fn sign_rrset(
        &self,
        rrset: &Rrset,
        inception: Timestamp,
        expiration: Timestamp,
    ) -> Result<Rrsig<Vec<u8>, Name>, SigningError> {
        if rrset.data.is_empty() {
            return Err(SigningError::EmptyRrset);
        }
        if !rrset.owner.ends_with(&self.context.apex) {
            return Err(SigningError::RrsetOutsideZone);
        }

        let rtype = rrset.rtype();
        if rtype == Rtype::RRSIG {
            return Err(SigningError::RrsigMustNotBeSigned);
        }

        let key = self
            .context
            .keys
            .signing_key_for(rtype)
            .ok_or(SigningError::MissingSigningKey)?;
        let algorithm = key.algorithm();
        let algorithm_number = algorithm.to_int();
        if !matches!(algorithm_number, 13 | 15) {
            return Err(SigningError::UnsupportedAlgorithm(algorithm_number));
        }
        if key.owner() != &self.context.apex {
            return Err(SigningError::KeyApexMismatch);
        }

        let records: Vec<_> = rrset.records().collect();
        let domain_rrset =
            DomainRrset::new_from_owned(&records).map_err(|_| SigningError::SignatureGeneration)?;
        let record = domain_sign_rrset(key, &domain_rrset, inception, expiration)
            .map_err(|_| SigningError::SignatureGeneration)?;

        if record.owner() != &rrset.owner
            || record.class() != Class::IN
            || record.ttl() != rrset.ttl
        {
            return Err(SigningError::SignatureVerification);
        }

        let rrsig = record.into_data();
        if rrsig.type_covered() != rtype
            || rrsig.algorithm() != algorithm
            || rrsig.key_tag() != key.dnskey().key_tag()
            || rrsig.signer_name() != &self.context.apex
            || rrsig.original_ttl() != rrset.ttl
            || rrsig.labels() != rrset.owner.rrsig_label_count()
            || rrsig.inception() != inception
            || rrsig.expiration() != expiration
        {
            return Err(SigningError::SignatureVerification);
        }

        Ok(rrsig)
    }

    /// Signs an RRset using the context validity policy around `now`.
    pub fn sign_rrset_at(
        &self,
        rrset: &Rrset,
        now: u32,
    ) -> Result<Rrsig<Vec<u8>, Name>, SigningError> {
        let (inception, expiration) = self.context.validity.window(now);
        self.sign_rrset(rrset, inception, expiration)
    }

    /// Signs the zone DNSKEY RRset with the SEP/KSK (or CSK) key.
    pub fn sign_dnskey_rrset(
        &self,
        inception: Timestamp,
        expiration: Timestamp,
    ) -> Result<Rrsig<Vec<u8>, Name>, SigningError> {
        self.sign_rrset(self.context.keys.dnskey_rrset(), inception, expiration)
    }

    /// Signs the DNSKEY RRset using the context validity policy around `now`.
    pub fn sign_dnskey_rrset_at(&self, now: u32) -> Result<Rrsig<Vec<u8>, Name>, SigningError> {
        let (inception, expiration) = self.context.validity.window(now);
        self.sign_dnskey_rrset(inception, expiration)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::str::FromStr;

    use auth_storage::{Rdata, Ttl};
    use domain::base::iana::SecurityAlgorithm;
    use domain::base::{Record, ToName};
    use domain::crypto::sign::{generate, GenerateParams};
    use domain::dnssec::common::display_as_bind;
    use domain::rdata::nsec3::Nsec3Salt;
    use domain::rdata::A;

    use super::*;
    use crate::keys::KeyBundle;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("pdns-signing-{tag}-{}-{nanos}", std::process::id()));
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

    fn name(text: &str) -> Name {
        Name::from_str(text).unwrap()
    }

    fn test_validity() -> SignatureValidity {
        SignatureValidity::new(300, 3600).unwrap()
    }

    fn generated_ed25519(apex: &Name, flags: u16) -> (String, String) {
        let (secret, dnskey) = generate(&GenerateParams::Ed25519, flags).unwrap();
        let mut private = String::new();
        secret.format_as_bind(&mut private).unwrap();
        let record = Record::new(apex.clone(), Class::IN, Ttl::from_secs(3600), dnskey);
        let public = display_as_bind(&record).to_string();
        (private, public)
    }

    fn key_set(zone: &Name, active: bool) -> (String, ZoneKeySet) {
        let dir = TempDir::new(if active { "ready" } else { "unready" });
        let (private, public) = generated_ed25519(zone, 257);
        write_file(&dir.path().join("1.key"), &public, 0o644);
        write_file(&dir.path().join("1.private"), &private, 0o600);
        write_file(
            &dir.path().join("1.meta"),
            &format!("active={active}\npublished=true\nttl=3600\n"),
            0o644,
        );
        let bundle = KeyBundle::load(dir.path()).unwrap();
        let keys = bundle.into_zone(zone).unwrap();
        (private, keys)
    }

    fn context_with(
        name_list: &[&str],
        nsec3: Option<Nsec3Params>,
    ) -> (SigningContext, String, u16) {
        let zone = name("example.com.");
        let (private, keys) = key_set(&zone, true);
        let key_tag = keys.keys().next().unwrap().key_tag;
        let names: Vec<Name> = name_list.iter().map(|text| name(text)).collect();
        let context = SigningContext::build(zone, 1, keys, names, nsec3, test_validity()).unwrap();
        (context, private, key_tag)
    }

    fn a_rrset(owner: &str, addr: [u8; 4]) -> Rrset {
        Rrset::new(
            name(owner),
            Ttl::from_secs(3600),
            vec![Rdata::A(A::from_octets(addr[0], addr[1], addr[2], addr[3]))],
        )
        .unwrap()
    }

    fn expected_hash(name: &Name) -> Vec<u8> {
        let salt = Nsec3Salt::<Vec<u8>>::empty();
        let hash: OwnerHash<Vec<u8>> =
            nsec3_hash(name, Nsec3HashAlgorithm::SHA1, 0, &salt).unwrap();
        hash.into_octets()
    }

    #[test]
    fn signs_a_rrset_with_expected_fields() {
        let (context, _private, key_tag) =
            context_with(&["example.com.", "www.example.com."], None);
        let rrset = a_rrset("www.example.com.", [192, 0, 2, 1]);
        let inception = Timestamp::from(1_700_000_000);
        let expiration = Timestamp::from(1_700_003_600);

        let rrsig = context
            .signer()
            .sign_rrset(&rrset, inception, expiration)
            .unwrap();

        assert_eq!(rrsig.type_covered(), Rtype::A);
        assert_eq!(rrsig.algorithm(), SecurityAlgorithm::ED25519);
        assert_eq!(rrsig.key_tag(), key_tag);
        assert_eq!(rrsig.labels(), 3);
        assert_eq!(rrsig.original_ttl(), Ttl::from_secs(3600));
        assert_eq!(rrsig.signer_name(), &name("example.com."));
        assert_eq!(rrsig.inception(), inception);
        assert_eq!(rrsig.expiration(), expiration);
        assert_eq!(rrsig.signature().len(), 64);
    }

    #[test]
    fn signs_dnskey_rrset_with_the_sep_key() {
        let (context, _private, key_tag) = context_with(&["example.com."], None);
        let rrsig = context
            .signer()
            .sign_dnskey_rrset(
                Timestamp::from(1_700_000_000),
                Timestamp::from(1_700_003_600),
            )
            .unwrap();

        assert_eq!(rrsig.type_covered(), Rtype::DNSKEY);
        assert_eq!(rrsig.key_tag(), key_tag);
        assert_eq!(rrsig.labels(), 2);
        assert_eq!(rrsig.signer_name(), &name("example.com."));
    }

    #[test]
    fn ed25519_signatures_are_deterministic() {
        let (context, _private, _key_tag) =
            context_with(&["example.com.", "www.example.com."], None);
        let rrset = a_rrset("www.example.com.", [192, 0, 2, 1]);
        let inception = Timestamp::from(1_700_000_000);
        let expiration = Timestamp::from(1_700_003_600);

        let first = context
            .signer()
            .sign_rrset(&rrset, inception, expiration)
            .unwrap();
        let second = context
            .signer()
            .sign_rrset(&rrset, inception, expiration)
            .unwrap();
        assert_eq!(first.signature(), second.signature());

        let changed = a_rrset("www.example.com.", [192, 0, 2, 2]);
        let changed = context
            .signer()
            .sign_rrset(&changed, inception, expiration)
            .unwrap();
        assert_ne!(first.signature(), changed.signature());
    }

    #[test]
    fn nsec_successor_and_predecessor_wrap() {
        let (context, _private, _key_tag) =
            context_with(&["example.com.", "a.example.com.", "c.example.com."], None);
        let apex = name("example.com.");
        let a = name("a.example.com.");
        let c = name("c.example.com.");

        assert_eq!(context.nsec_successor(&apex).unwrap(), a);
        assert_eq!(context.nsec_successor(&a).unwrap(), c);
        assert_eq!(context.nsec_successor(&c).unwrap(), apex);

        assert_eq!(context.nsec_predecessor(&apex).unwrap(), c);
        assert_eq!(context.nsec_predecessor(&a).unwrap(), apex);
        assert_eq!(context.nsec_predecessor(&c).unwrap(), a);
    }

    #[test]
    fn nsec_proof_for_absent_name() {
        let (context, _private, _key_tag) =
            context_with(&["example.com.", "a.example.com.", "c.example.com."], None);

        let proof = context
            .nsec_proof_for_absent(&name("b.example.com."))
            .unwrap();
        assert_eq!(proof.owner, name("a.example.com."));
        assert_eq!(proof.next, name("c.example.com."));

        let proof = context
            .nsec_proof_for_absent(&name("zzz.example.com."))
            .unwrap();
        assert_eq!(proof.owner, name("c.example.com."));
        assert_eq!(proof.next, name("example.com."));

        assert_eq!(
            context.nsec_proof_for_absent(&name("a.example.com.")),
            Err(SigningError::NameExists)
        );
    }

    #[test]
    fn nsec3_proof_material_for_absent_name() {
        let params = Nsec3Params::new(0, Vec::new()).unwrap();
        let (context, _private, _key_tag) = context_with(
            &["example.com.", "a.example.com.", "c.example.com."],
            Some(params),
        );
        let apex = name("example.com.");
        let qname = name("missing.example.com.");

        let proof = context.nsec3_proof(&qname).unwrap();
        assert_eq!(proof.closest_encloser, apex);
        assert_eq!(proof.closest_encloser_hash, expected_hash(&apex));
        assert_eq!(
            proof.closest_encloser_match.hash,
            proof.closest_encloser_hash
        );
        assert_eq!(
            proof.closest_encloser_match.owner.label_count(),
            apex.label_count() + 1
        );
        assert_eq!(
            proof
                .closest_encloser_match
                .owner
                .parent()
                .unwrap()
                .to_vec(),
            apex
        );

        assert_eq!(proof.next_closer, Some(qname.clone()));
        let next_hash = expected_hash(&qname);
        assert_eq!(
            proof.next_closer_hash.as_deref(),
            Some(next_hash.as_slice())
        );
        let cover = proof.next_closer_cover.unwrap();
        assert_eq!(cover.covered_hash, next_hash);
        assert_eq!(cover.owner.label_count(), apex.label_count() + 1);
        assert_eq!(cover.owner.parent().unwrap().to_vec(), apex);

        let wildcard = name("*.example.com.");
        assert_eq!(proof.wildcard, wildcard);
        assert_eq!(proof.wildcard_hash, expected_hash(&wildcard));
        assert!(proof.wildcard_match.is_none());
        assert!(proof.wildcard_cover.is_some());
    }

    #[test]
    fn nsec3_closest_encloser_can_be_below_the_apex() {
        let params = Nsec3Params::new(0, Vec::new()).unwrap();
        let (context, _private, _key_tag) = context_with(
            &["example.com.", "a.example.com.", "c.example.com."],
            Some(params),
        );

        let proof = context.nsec3_proof(&name("x.a.example.com.")).unwrap();
        assert_eq!(proof.closest_encloser, name("a.example.com."));
        assert_eq!(proof.next_closer, Some(name("x.a.example.com.")));
        assert!(proof.next_closer_cover.is_some());

        // An existing name is its own closest encloser and has no next closer.
        let proof = context.nsec3_proof(&name("a.example.com.")).unwrap();
        assert_eq!(proof.closest_encloser, name("a.example.com."));
        assert!(proof.next_closer.is_none());
        assert!(proof.next_closer_cover.is_none());
    }

    #[test]
    fn nsec3_wildcard_match_when_wildcard_exists() {
        let params = Nsec3Params::new(0, Vec::new()).unwrap();
        let (context, _private, _key_tag) =
            context_with(&["example.com.", "*.example.com."], Some(params));

        let proof = context.nsec3_proof(&name("missing.example.com.")).unwrap();
        assert_eq!(proof.wildcard, name("*.example.com."));
        assert_eq!(proof.wildcard_hash, expected_hash(&name("*.example.com.")));
        assert!(proof.wildcard_match.is_some());
        assert!(proof.wildcard_cover.is_none());
    }

    #[test]
    fn excessive_nsec3_iterations_fail_closed() {
        assert_eq!(
            Nsec3Params::new(MAX_NSEC3_ITERATIONS + 1, Vec::new()),
            Err(SigningError::ExcessiveNsec3Iterations(
                MAX_NSEC3_ITERATIONS + 1,
                MAX_NSEC3_ITERATIONS
            ))
        );

        let params = Nsec3Params::new(0, Vec::new()).unwrap().with_flags(1);
        let zone = name("example.com.");
        let (_private, keys) = key_set(&zone, true);
        assert_eq!(
            SigningContext::build(
                zone,
                1,
                keys,
                vec![name("example.com.")],
                Some(params),
                test_validity(),
            )
            .unwrap_err(),
            SigningError::UnsupportedNsec3OptOut
        );
    }

    #[test]
    fn build_rejects_empty_and_out_of_zone_names() {
        let zone = name("example.com.");

        let (_private, keys) = key_set(&zone, true);
        assert_eq!(
            SigningContext::build(zone.clone(), 1, keys, Vec::new(), None, test_validity(),)
                .unwrap_err(),
            SigningError::EmptyNames
        );

        let (_private, keys) = key_set(&zone, true);
        assert_eq!(
            SigningContext::build(
                zone,
                1,
                keys,
                vec![name("www.other.example.")],
                None,
                test_validity(),
            )
            .unwrap_err(),
            SigningError::NameOutsideZone
        );
    }

    #[test]
    fn build_rejects_unready_key_set() {
        let zone = name("example.com.");
        let (_private, keys) = key_set(&zone, false);
        assert_eq!(
            SigningContext::build(
                zone,
                1,
                keys,
                vec![name("example.com.")],
                None,
                test_validity(),
            )
            .unwrap_err(),
            SigningError::KeysNotReady
        );
    }

    #[test]
    fn signing_outside_apex_fails_closed() {
        let (context, _private, _key_tag) = context_with(&["example.com."], None);
        let rrset = a_rrset("outside.example.", [192, 0, 2, 1]);
        assert_eq!(
            context.signer().sign_rrset(
                &rrset,
                Timestamp::from(1_700_000_000),
                Timestamp::from(1_700_003_600),
            ),
            Err(SigningError::RrsetOutsideZone)
        );
    }

    #[test]
    fn debug_and_error_output_redact_key_material() {
        let (context, private, _key_tag) =
            context_with(&["example.com.", "www.example.com."], None);
        let key_line = private
            .lines()
            .find(|line| line.starts_with("PrivateKey:"))
            .unwrap();
        let key_material = key_line.split_once(':').unwrap().1.trim();
        assert!(!key_material.is_empty());

        let context_debug = format!("{context:?}");
        let signer_debug = format!("{:?}", context.signer());
        assert!(!context_debug.contains(key_material));
        assert!(!signer_debug.contains(key_material));
        assert!(!context_debug.contains("PrivateKey"));

        let error = context
            .nsec_proof_for_absent(&name("outside.example."))
            .unwrap_err();
        let rendered = format!("{error} {error:?}");
        assert!(!rendered.contains(key_material));
        assert!(!rendered.contains("outside.example"));
    }

    #[test]
    fn invalid_validity_policies_are_rejected() {
        assert_eq!(
            SignatureValidity::new(0, 0),
            Err(SigningError::InvalidValidityPolicy)
        );
        assert_eq!(
            SignatureValidity::new(MAX_INCEPTION_SKEW_SECS + 1, 3600),
            Err(SigningError::InvalidValidityPolicy)
        );
        assert_eq!(
            SignatureValidity::new(0, MAX_SIGNATURE_VALIDITY_SECS + 1),
            Err(SigningError::InvalidValidityPolicy)
        );
    }
}

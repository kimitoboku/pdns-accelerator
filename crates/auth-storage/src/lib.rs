//! Storage contract shared by the pure authoritative engine and backends.
//!
//! The engine never talks to MySQL or to the handler RPC directly. A backend
//! returns *facts* in a [`ResolutionContext`]; deciding RCODE, AA, and response
//! sections is the engine's job.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use domain::base::cmp::CanonicalOrd;
use domain::base::iana::Class;
use domain::base::name::FlattenInto;
use domain::base::{Name as DomainName, RecordData, ToName};
use domain::dnssec::common::nsec3_hash;
use domain::rdata::{Nsec3param, ZoneRecordData};
use domain::zonefile::inplace::{Entry, Zonefile};

pub use domain::base::{Rtype, Ttl};

/// Owned domain name used throughout the data plane.
pub type Name = DomainName<Vec<u8>>;

/// Owned RDATA. `ZoneRecordData` keeps the original RR type, including
/// RFC 3597 unknown types.
pub type Rdata = ZoneRecordData<Vec<u8>, Name>;

/// An owned resource record.
pub type Record = domain::base::Record<Name, Rdata>;

/// DNSSEC serving mode negotiated for a zone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnssecMode {
    /// Unsigned zone.
    Unsigned,
    /// Fully signed zone served from PowerDNS `records` (P5).
    PreSigned,
    /// Online signing with keys from `cryptokeys` (not served yet).
    OnlineSigning,
}

impl DnssecMode {
    pub fn is_servable(&self) -> bool {
        matches!(self, DnssecMode::PreSigned)
    }
}

/// Maximum NSEC3 iterations accepted while serving (RFC 9276 guidance).
pub const MAX_NSEC3_ITERATIONS: u16 = 150;

/// Canonical query passed to the storage layer.
#[derive(Clone, Debug)]
pub struct QueryContext {
    pub qname: Name,
    pub qtype: Rtype,
    pub qclass: Class,
    pub dnssec_ok: bool,
    pub deadline: Option<Instant>,
}

impl QueryContext {
    /// Creates a context and canonicalises the owner name (ASCII lowercase).
    pub fn new(
        mut qname: Name,
        qtype: Rtype,
        qclass: Class,
        dnssec_ok: bool,
        deadline: Option<Instant>,
    ) -> Self {
        qname.make_canonical();
        Self {
            qname,
            qtype,
            qclass,
            dnssec_ok,
            deadline,
        }
    }
}

/// A resource record set for a single owner and type.
#[derive(Clone, Debug, PartialEq)]
pub struct Rrset {
    pub owner: Name,
    pub ttl: Ttl,
    pub data: Vec<Rdata>,
}

impl Rrset {
    pub fn new(owner: Name, ttl: Ttl, data: Vec<Rdata>) -> Result<Self, StorageError> {
        let Some(first) = data.first() else {
            return Err(StorageError::InvalidData("empty RRset".into()));
        };
        let rtype = first.rtype();
        if data.iter().any(|item| item.rtype() != rtype) {
            return Err(StorageError::InvalidData(
                "mixed record types in one RRset".into(),
            ));
        }
        Ok(Self { owner, ttl, data })
    }

    pub fn from_records(records: Vec<Record>) -> Result<Self, StorageError> {
        let Some(first) = records.first() else {
            return Err(StorageError::InvalidData("empty RRset".into()));
        };
        let owner = first.owner().clone();
        let ttl = first.ttl();
        let rtype = first.rtype();
        let mut data = Vec::with_capacity(records.len());
        for record in records {
            if record.owner() != &owner || record.ttl() != ttl || record.rtype() != rtype {
                return Err(StorageError::InvalidData(
                    "records do not form a single RRset".into(),
                ));
            }
            data.push(record.into_data());
        }
        Self::new(owner, ttl, data)
    }

    pub fn rtype(&self) -> Rtype {
        self.data[0].rtype()
    }

    pub fn records(&self) -> impl Iterator<Item = Record> + '_ {
        self.data
            .iter()
            .map(|data| Record::new(self.owner.clone(), Class::IN, self.ttl, data.clone()))
    }

    pub fn with_owner(&self, owner: Name) -> Self {
        Self {
            owner,
            ttl: self.ttl,
            data: self.data.clone(),
        }
    }

    pub fn with_ttl(&self, ttl: Ttl) -> Self {
        Self {
            owner: self.owner.clone(),
            ttl,
            data: self.data.clone(),
        }
    }

    /// Returns the RRSIG records in this RRset that cover `rtype`.
    pub fn rrsigs_covering(&self, rtype: Rtype) -> Option<Self> {
        if self.rtype() != Rtype::RRSIG {
            return None;
        }
        let data: Vec<Rdata> = self
            .data
            .iter()
            .filter(|data| matches!(data, Rdata::Rrsig(rrsig) if rrsig.type_covered() == rtype))
            .cloned()
            .collect();
        if data.is_empty() {
            None
        } else {
            Some(Self {
                owner: self.owner.clone(),
                ttl: self.ttl,
                data,
            })
        }
    }

    pub fn is_dnssec_type(&self) -> bool {
        matches!(
            self.rtype(),
            Rtype::RRSIG
                | Rtype::NSEC
                | Rtype::NSEC3
                | Rtype::NSEC3PARAM
                | Rtype::DNSKEY
                | Rtype::DS
        )
    }
}

/// Parses one PowerDNS-style textual RDATA value into an owned record.
///
/// `content` uses zonefile syntax; relative names are resolved against
/// `origin` (normally the zone apex). This is used by the SQL reference adapter
/// so `content`/`prio` conversion is exercised by the same parser as fixtures.
pub fn parse_record_content(
    owner: &Name,
    ttl: Ttl,
    rtype: Rtype,
    content: &str,
    origin: &Name,
) -> Result<Record, StorageError> {
    if content.trim().is_empty() {
        return Err(StorageError::InvalidData(format!(
            "empty content for {owner} {rtype}"
        )));
    }
    let mut owner_text = owner.to_string();
    if !owner_text.ends_with('.') {
        owner_text.push('.');
    }
    let line = format!("{owner_text} {} IN {rtype} {content}\n", ttl.as_secs());
    let origin: DomainName<Bytes> = DomainName::from_str(&origin.to_string())
        .map_err(|err| StorageError::InvalidData(format!("invalid origin: {err}")))?;
    let mut zonefile = Zonefile::new();
    zonefile.set_origin(origin);
    zonefile.extend_from_slice(line.as_bytes());
    let entry = zonefile
        .next_entry()
        .map_err(|err| StorageError::InvalidData(err.to_string()))?
        .ok_or_else(|| StorageError::InvalidData("missing record entry".into()))?;
    let scanned = match entry {
        Entry::Record(scanned) => scanned,
        Entry::Include { .. } => {
            return Err(StorageError::InvalidData(
                "$INCLUDE is not valid record content".into(),
            ))
        }
    };
    let owner: Name = scanned
        .owner()
        .clone()
        .try_flatten_into()
        .map_err(|_| StorageError::InvalidData("owner name too long".into()))?;
    let data: Rdata = scanned
        .data()
        .clone()
        .try_flatten_into()
        .map_err(|_| StorageError::InvalidData("RDATA name too long".into()))?;
    Ok(Record::new(owner, scanned.class(), scanned.ttl(), data))
}

/// Parses a PowerDNS database name (stored without a trailing dot).
pub fn parse_db_name(text: &str) -> Result<Name, StorageError> {
    let trimmed = text.trim_end_matches('.');
    let absolute = format!("{trimmed}.");
    Name::from_str(&absolute)
        .map_err(|err| StorageError::InvalidData(format!("invalid DB name {text:?}: {err}")))
}

/// Facts about a single name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameState {
    Absent,
    /// Empty non-terminal: the name exists only because descendants exist.
    Ent,
    Present,
}

#[derive(Clone, Debug, PartialEq)]
pub struct NameContext {
    pub owner: Name,
    pub types: Vec<Rtype>,
    /// Populated for wildcard candidates.
    pub rrsets: Vec<Rrset>,
}

impl NameContext {
    pub fn new(owner: Name, types: Vec<Rtype>, rrsets: Vec<Rrset>) -> Self {
        Self {
            owner,
            types,
            rrsets,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct DelegationContext {
    pub owner: Name,
    pub ns: Rrset,
    pub glue: Vec<Rrset>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ZoneContext {
    pub id: i64,
    pub apex: Name,
    pub soa: Rrset,
    pub dnssec_mode: DnssecMode,
}

impl ZoneContext {
    pub fn soa_minimum(&self) -> Option<Ttl> {
        self.soa.data.iter().find_map(|data| match data {
            Rdata::Soa(soa) => Some(soa.minimum()),
            _ => None,
        })
    }

    /// RFC 2308 negative TTL: `min(SOA TTL, SOA.MINIMUM)`.
    pub fn negative_ttl(&self) -> Ttl {
        match self.soa_minimum() {
            Some(minimum) => Ttl::from_secs(self.soa.ttl.as_secs().min(minimum.as_secs())),
            None => self.soa.ttl,
        }
    }
}

/// Facts returned by a backend for one query.
#[derive(Clone, Debug, PartialEq)]
pub struct NameFacts {
    pub exact: NameState,
    pub exact_types: Vec<Rtype>,
    pub closest_encloser: Option<NameContext>,
    pub wildcard: Option<NameContext>,
    pub delegation: Option<DelegationContext>,
    pub dname: Option<Rrset>,
    pub rrsets: Vec<Rrset>,
    pub denial_candidates: Vec<Rrset>,
}

impl Default for NameFacts {
    fn default() -> Self {
        Self {
            exact: NameState::Absent,
            exact_types: Vec::new(),
            closest_encloser: None,
            wildcard: None,
            delegation: None,
            dname: None,
            rrsets: Vec::new(),
            denial_candidates: Vec::new(),
        }
    }
}

/// Result of asking a backend about one name.
///
/// The variant is kept inline to mirror the design contract; boxing the facts
/// is a measurement-driven optimization for the handler materialization path.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum ResolutionContext {
    NotAuthoritative,
    Authoritative(ZoneContext, NameFacts),
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("backend failure: {0}")]
    Backend(String),
    #[error("deadline exceeded")]
    Timeout,
    #[error("invalid stored data: {0}")]
    InvalidData(String),
    #[error("schema mismatch: {0}")]
    SchemaMismatch(String),
}

/// Backend contract. Static dispatch is the default; `dyn` is not supported
/// until a boxed-future variant is evaluated.
pub trait AuthoritativeStorage: Send + Sync {
    fn resolve_context(
        &self,
        query: &QueryContext,
    ) -> impl Future<Output = Result<ResolutionContext, StorageError>> + Send;
}

// ---------------------------------------------------------------------------
// Memory adapter
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
struct Node {
    rrsets: Vec<Rrset>,
}

impl Node {
    fn rrset(&self, rtype: Rtype) -> Option<&Rrset> {
        self.rrsets.iter().find(|rrset| rrset.rtype() == rtype)
    }

    fn types(&self) -> Vec<Rtype> {
        self.rrsets.iter().map(Rrset::rtype).collect()
    }

    fn context(&self, owner: Name) -> NameContext {
        NameContext::new(owner, self.types(), self.rrsets.clone())
    }
}

#[derive(Clone, Debug, Default)]
struct DnssecData {
    nsec: Vec<Rrset>,
    nsec3: BTreeMap<String, Rrset>,
    nsec3param: Option<Nsec3param<Vec<u8>>>,
    rrsigs: BTreeMap<Name, Rrset>,
    ds: BTreeMap<Name, Rrset>,
    signed: bool,
}

impl DnssecData {
    fn from_nodes(nodes: &BTreeMap<Name, Node>) -> Self {
        let mut data = Self::default();
        for (owner, node) in nodes {
            for rrset in &node.rrsets {
                match rrset.rtype() {
                    Rtype::RRSIG => {
                        data.signed = true;
                        data.rrsigs.insert(owner.clone(), rrset.clone());
                    }
                    Rtype::NSEC => {
                        data.signed = true;
                        data.nsec.push(rrset.clone());
                    }
                    Rtype::NSEC3 => {
                        data.signed = true;
                        if let Some(label) = nsec3_owner_label(owner) {
                            data.nsec3.insert(label, rrset.clone());
                        }
                    }
                    Rtype::NSEC3PARAM => {
                        data.signed = true;
                        if let Some(Rdata::Nsec3param(param)) = rrset.data.first() {
                            data.nsec3param = Some(param.clone());
                        }
                    }
                    Rtype::DNSKEY => data.signed = true,
                    Rtype::DS => {
                        data.ds.insert(owner.clone(), rrset.clone());
                    }
                    _ => {}
                }
            }
        }
        data.nsec
            .sort_by(|left, right| left.owner.canonical_cmp(&right.owner));
        data
    }

    fn select(
        &self,
        apex: &Name,
        qname: &Name,
        qtype: Rtype,
        facts: &NameFacts,
    ) -> Result<Vec<Rrset>, StorageError> {
        if !self.signed {
            return Ok(Vec::new());
        }
        if let Some(param) = &self.nsec3param {
            if param.iterations() > MAX_NSEC3_ITERATIONS {
                return Err(StorageError::InvalidData(format!(
                    "NSEC3 iteration count {} exceeds {}",
                    param.iterations(),
                    MAX_NSEC3_ITERATIONS
                )));
            }
        }

        let mut out = Vec::new();
        self.push_rrsig(&mut out, apex, Rtype::SOA);

        if let Some(delegation) = &facts.delegation {
            if let Some(ds) = self.ds.get(&delegation.owner) {
                push_unique(&mut out, ds.clone());
                self.push_rrsig(&mut out, &delegation.owner, Rtype::DS);
            } else {
                self.add_proof(&mut out, &delegation.owner)?;
            }
            return Ok(out);
        }
        if let Some(dname) = &facts.dname {
            self.push_rrsig(&mut out, &dname.owner, Rtype::DNAME);
            return Ok(out);
        }

        match facts.exact {
            NameState::Present => {
                let matching = facts.rrsets.iter().any(|rrset| rrset.rtype() == qtype);
                let cname = facts
                    .rrsets
                    .iter()
                    .any(|rrset| rrset.rtype() == Rtype::CNAME);
                if qtype == Rtype::ANY || (matching && qtype != Rtype::RRSIG) || cname {
                    return Ok(out);
                }
                self.add_proof(&mut out, qname)?;
            }
            NameState::Ent => {
                self.add_proof(&mut out, qname)?;
            }
            NameState::Absent => {
                if let Some(wildcard) = &facts.wildcard {
                    if self.nsec3param.is_some() {
                        let Some(closest_encloser) = &facts.closest_encloser else {
                            return Err(StorageError::InvalidData(
                                "signed wildcard answer without closest encloser".into(),
                            ));
                        };
                        self.add_nsec3(&mut out, &closest_encloser.owner)?;
                        if let Some(next_closer) = next_closer(qname, &closest_encloser.owner) {
                            self.add_nsec3(&mut out, &next_closer)?;
                        }
                    } else {
                        self.add_proof(&mut out, qname)?;
                    }
                    self.add_wildcard_type_proof(&mut out, wildcard, qtype)?;
                } else {
                    self.add_nxdomain_proof(&mut out, qname, facts)?;
                }
            }
        }
        Ok(out)
    }

    fn add_nxdomain_proof(
        &self,
        out: &mut Vec<Rrset>,
        qname: &Name,
        facts: &NameFacts,
    ) -> Result<(), StorageError> {
        let Some(closest_encloser) = &facts.closest_encloser else {
            return Err(StorageError::InvalidData(
                "signed NXDOMAIN without closest encloser".into(),
            ));
        };
        if self.nsec3param.is_some() {
            self.add_nsec3(out, &closest_encloser.owner)?;
            if let Some(next_closer) = next_closer(qname, &closest_encloser.owner) {
                self.add_nsec3(out, &next_closer)?;
            }
            if let Ok(wildcard) = wildcard_name(&closest_encloser.owner) {
                self.add_nsec3(out, &wildcard)?;
            }
        } else {
            self.add_nsec(out, qname)?;
            if let Ok(wildcard) = wildcard_name(&closest_encloser.owner) {
                self.add_nsec(out, &wildcard)?;
            }
        }
        Ok(())
    }

    fn add_wildcard_type_proof(
        &self,
        out: &mut Vec<Rrset>,
        wildcard: &NameContext,
        qtype: Rtype,
    ) -> Result<(), StorageError> {
        if qtype == Rtype::ANY {
            return Ok(());
        }
        let wildcard_has_type = wildcard.rrsets.iter().any(|rrset| rrset.rtype() == qtype);
        let wildcard_has_cname = wildcard
            .rrsets
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::CNAME);
        if wildcard_has_type || (qtype != Rtype::CNAME && wildcard_has_cname) {
            return Ok(());
        }
        self.add_proof(out, &wildcard.owner)
    }

    fn add_proof(&self, out: &mut Vec<Rrset>, name: &Name) -> Result<(), StorageError> {
        if self.nsec3param.is_some() {
            self.add_nsec3(out, name)
        } else {
            self.add_nsec(out, name)
        }
    }

    fn add_nsec(&self, out: &mut Vec<Rrset>, name: &Name) -> Result<(), StorageError> {
        let proof = self
            .nsec_exact(name)
            .or_else(|| self.nsec_cover(name))
            .ok_or_else(|| StorageError::InvalidData("signed zone has no NSEC proof".into()))?;
        push_unique(out, proof.clone());
        self.push_rrsig(out, &proof.owner, Rtype::NSEC);
        Ok(())
    }

    fn add_nsec3(&self, out: &mut Vec<Rrset>, name: &Name) -> Result<(), StorageError> {
        let proof = match self.nsec3_exact(name)? {
            Some(exact) => Some(exact),
            None => self.nsec3_cover(name)?,
        }
        .ok_or_else(|| StorageError::InvalidData("signed zone has no NSEC3 proof".into()))?;
        push_unique(out, proof.clone());
        self.push_rrsig(out, &proof.owner, Rtype::NSEC3);
        Ok(())
    }

    fn nsec_exact(&self, name: &Name) -> Option<&Rrset> {
        self.nsec.iter().find(|rrset| rrset.owner == *name)
    }

    fn nsec_cover(&self, name: &Name) -> Option<&Rrset> {
        if self.nsec.is_empty() {
            return None;
        }
        let mut best = None;
        for rrset in &self.nsec {
            match rrset.owner.canonical_cmp(name) {
                Ordering::Greater => break,
                Ordering::Equal | Ordering::Less => best = Some(rrset),
            }
        }
        best.or_else(|| self.nsec.last())
    }

    fn nsec3_exact(&self, name: &Name) -> Result<Option<&Rrset>, StorageError> {
        let Some(param) = &self.nsec3param else {
            return Ok(None);
        };
        let label = nsec3_name_label(name, param)?;
        Ok(self.nsec3.get(&label))
    }

    fn nsec3_cover(&self, name: &Name) -> Result<Option<&Rrset>, StorageError> {
        let Some(param) = &self.nsec3param else {
            return Ok(None);
        };
        if self.nsec3.is_empty() {
            return Ok(None);
        }
        let label = nsec3_name_label(name, param)?;
        let mut best = None;
        for (key, rrset) in &self.nsec3 {
            if key.as_str() > label.as_str() {
                break;
            }
            best = Some(rrset);
        }
        Ok(best.or_else(|| self.nsec3.values().last()))
    }

    fn push_rrsig(&self, out: &mut Vec<Rrset>, owner: &Name, covered: Rtype) {
        if let Some(rrsig) = self
            .rrsigs
            .get(owner)
            .and_then(|rrset| rrset.rrsigs_covering(covered))
        {
            push_unique(out, rrsig);
        }
    }
}

fn push_unique(out: &mut Vec<Rrset>, rrset: Rrset) {
    if !out.contains(&rrset) {
        out.push(rrset);
    }
}

fn nsec3_owner_label(owner: &Name) -> Option<String> {
    let mut labels = owner.iter();
    let first = labels.next()?;
    let label = std::str::from_utf8(first.as_ref()).ok()?;
    Some(label.to_ascii_lowercase())
}

fn nsec3_name_label(name: &Name, param: &Nsec3param<Vec<u8>>) -> Result<String, StorageError> {
    let hash: domain::rdata::nsec3::OwnerHash<Vec<u8>> = nsec3_hash(
        name,
        param.hash_algorithm(),
        param.iterations(),
        param.salt(),
    )
    .map_err(|err| StorageError::InvalidData(format!("NSEC3 hash failed: {err}")))?;
    Ok(hash.to_string().to_ascii_lowercase())
}

fn wildcard_name(owner: &Name) -> Result<Name, StorageError> {
    Name::from_str(&format!("*.{}", owner))
        .map_err(|err| StorageError::InvalidData(format!("invalid wildcard name: {err}")))
}

fn next_closer(qname: &Name, closest_encloser: &Name) -> Option<Name> {
    let target = closest_encloser.label_count().checked_add(1)?;
    qname
        .iter_suffixes()
        .find(|suffix| suffix.label_count() == target && suffix.ends_with(closest_encloser))
        .map(|suffix| suffix.to_vec())
}

/// In-memory immutable zone used by P1/P2 and by contract tests.
#[derive(Clone, Debug)]
pub struct MemoryZone {
    context: ZoneContext,
    nodes: BTreeMap<Name, Node>,
    cuts: BTreeMap<Name, Rrset>,
    dnames: BTreeMap<Name, Rrset>,
    ent_names: BTreeSet<Name>,
    dnssec: DnssecData,
}

/// Immutable, transport-ready view of one zone for a name-index build.
#[derive(Clone, Debug)]
pub struct ZoneSnapshot {
    context: ZoneContext,
    nodes: BTreeMap<Name, Node>,
    delegations: BTreeMap<Name, DelegationContext>,
    dnames: BTreeMap<Name, Rrset>,
    ent_names: BTreeSet<Name>,
}

impl ZoneSnapshot {
    pub fn context(&self) -> &ZoneContext {
        &self.context
    }

    pub fn iter_nodes(&self) -> impl Iterator<Item = (&Name, &[Rrset])> {
        self.nodes
            .iter()
            .map(|(name, node)| (name, node.rrsets.as_slice()))
    }

    pub fn iter_delegations(&self) -> impl Iterator<Item = (&Name, &DelegationContext)> {
        self.delegations.iter()
    }

    pub fn iter_dnames(&self) -> impl Iterator<Item = (&Name, &Rrset)> {
        self.dnames.iter()
    }

    pub fn iter_ents(&self) -> impl Iterator<Item = &Name> {
        self.ent_names.iter()
    }
}

/// Builder for a [`MemoryZone`].
#[derive(Clone, Debug)]
pub struct MemoryZoneBuilder {
    id: i64,
    apex: Name,
    dnssec_mode: DnssecMode,
    nodes: BTreeMap<Name, Node>,
    explicit_ents: BTreeSet<Name>,
}

impl MemoryZoneBuilder {
    pub fn new(id: i64, mut apex: Name) -> Result<Self, StorageError> {
        apex.make_canonical();
        if !apex.is_root() && apex.label_count() == 0 {
            return Err(StorageError::InvalidData("invalid zone apex".into()));
        }
        Ok(Self {
            id,
            apex,
            dnssec_mode: DnssecMode::Unsigned,
            nodes: BTreeMap::new(),
            explicit_ents: BTreeSet::new(),
        })
    }

    pub fn with_dnssec_mode(mut self, mode: DnssecMode) -> Self {
        self.dnssec_mode = mode;
        self
    }

    pub fn apex(&self) -> &Name {
        &self.apex
    }

    pub fn insert_record(&mut self, record: Record) -> Result<(), StorageError> {
        if record.class() != Class::IN {
            return Err(StorageError::InvalidData(format!(
                "unsupported class {:?}",
                record.class()
            )));
        }
        if !record.owner().ends_with(&self.apex) {
            return Err(StorageError::InvalidData(format!(
                "record owner {} is outside zone {}",
                record.owner(),
                self.apex
            )));
        }
        let owner = record.owner().clone();
        let ttl = record.ttl();
        let data = record.into_data();
        let rtype = data.rtype();

        let node = self.nodes.entry(owner.clone()).or_default();
        if let Some(existing) = node.rrsets.iter_mut().find(|rrset| rrset.rtype() == rtype) {
            if existing.ttl != ttl {
                return Err(StorageError::InvalidData(format!(
                    "inconsistent TTL for {} {}",
                    owner, rtype
                )));
            }
            existing.data.push(data);
        } else {
            node.rrsets.push(Rrset::new(owner, ttl, vec![data])?);
        }
        Ok(())
    }

    pub fn insert_rrset(&mut self, rrset: Rrset) -> Result<(), StorageError> {
        for record in rrset.records() {
            self.insert_record(record)?;
        }
        Ok(())
    }

    /// Marks an explicit empty non-terminal (PowerDNS `records.type = NULL`).
    pub fn insert_ent(&mut self, name: Name) -> Result<(), StorageError> {
        if !name.ends_with(&self.apex) {
            return Err(StorageError::InvalidData(format!(
                "ENT {} is outside zone {}",
                name, self.apex
            )));
        }
        self.explicit_ents.insert(name);
        Ok(())
    }

    /// Parses a zonefile fragment. `$ORIGIN` defaults to the zone apex.
    pub fn insert_zonefile(&mut self, text: &str) -> Result<usize, StorageError> {
        let origin: DomainName<Bytes> = DomainName::from_str(&self.apex.to_string())
            .map_err(|err| StorageError::InvalidData(format!("invalid origin: {err}")))?;
        let mut zonefile = Zonefile::new();
        zonefile.set_origin(origin);
        zonefile.extend_from_slice(text.as_bytes());

        let mut inserted = 0;
        while let Some(entry) = zonefile
            .next_entry()
            .map_err(|err| StorageError::InvalidData(err.to_string()))?
        {
            match entry {
                Entry::Record(scanned) => {
                    let owner: Name = scanned
                        .owner()
                        .clone()
                        .try_flatten_into()
                        .map_err(|_| StorageError::InvalidData("owner name too long".into()))?;
                    let data: Rdata = scanned
                        .data()
                        .clone()
                        .try_flatten_into()
                        .map_err(|_| StorageError::InvalidData("RDATA name too long".into()))?;
                    let record = Record::new(owner, scanned.class(), scanned.ttl(), data);
                    self.insert_record(record)?;
                    inserted += 1;
                }
                Entry::Include { .. } => {
                    return Err(StorageError::InvalidData(
                        "$INCLUDE is not supported by the memory adapter".into(),
                    ));
                }
            }
        }
        Ok(inserted)
    }

    pub fn build(self) -> Result<MemoryZone, StorageError> {
        let apex_node = self
            .nodes
            .get(&self.apex)
            .ok_or_else(|| StorageError::InvalidData("missing zone apex".into()))?;
        let soa = apex_node
            .rrset(Rtype::SOA)
            .cloned()
            .ok_or_else(|| StorageError::InvalidData("missing SOA at apex".into()))?;

        let owners: Vec<Name> = self.nodes.keys().cloned().collect();
        let mut ent_names = self.explicit_ents;
        for owner in owners {
            let mut current = owner.parent().map(|parent| parent.to_vec());
            while let Some(name) = current {
                if name == self.apex || !name.ends_with(&self.apex) {
                    break;
                }
                if !self.nodes.contains_key(&name) {
                    ent_names.insert(name.clone());
                }
                current = name.parent().map(|parent| parent.to_vec());
            }
        }

        let mut cuts = BTreeMap::new();
        let mut dnames = BTreeMap::new();
        for (name, node) in &self.nodes {
            if name != &self.apex {
                for rrset in &node.rrsets {
                    match rrset.rtype() {
                        Rtype::NS if name.ends_with(&self.apex) => {
                            cuts.insert(name.clone(), rrset.clone());
                        }
                        Rtype::DNAME => {
                            dnames.insert(name.clone(), rrset.clone());
                        }
                        _ => {}
                    }
                }
            }
        }

        let dnssec = DnssecData::from_nodes(&self.nodes);
        let dnssec_mode = if self.dnssec_mode == DnssecMode::Unsigned && dnssec.signed {
            DnssecMode::PreSigned
        } else {
            self.dnssec_mode
        };
        let context = ZoneContext {
            id: self.id,
            apex: self.apex,
            soa,
            dnssec_mode,
        };
        Ok(MemoryZone {
            context,
            nodes: self.nodes,
            cuts,
            dnames,
            ent_names,
            dnssec,
        })
    }
}

impl MemoryZone {
    pub fn from_zonefile(id: i64, apex: Name, text: &str) -> Result<Self, StorageError> {
        let mut builder = MemoryZoneBuilder::new(id, apex)?;
        builder.insert_zonefile(text)?;
        builder.build()
    }

    pub fn context(&self) -> &ZoneContext {
        &self.context
    }

    /// Clones the immutable zone data needed to build a P7 name index.
    pub fn snapshot(&self) -> ZoneSnapshot {
        let delegations = self
            .cuts
            .iter()
            .map(|(owner, ns)| (owner.clone(), delegation_context(owner, ns, &self.nodes)))
            .collect();
        ZoneSnapshot {
            context: self.context.clone(),
            nodes: self.nodes.clone(),
            delegations,
            dnames: self.dnames.clone(),
            ent_names: self.ent_names.clone(),
        }
    }

    fn name_facts(&self, qname: &Name, qtype: Rtype) -> Result<NameFacts, StorageError> {
        let mut facts = compute_name_facts(
            &self.context.apex,
            qname,
            qtype,
            &self.nodes,
            &self.cuts,
            &self.dnames,
            &self.ent_names,
        );
        if self.context.dnssec_mode != DnssecMode::Unsigned {
            facts.denial_candidates =
                self.dnssec
                    .select(&self.context.apex, qname, qtype, &facts)?;
        }
        Ok(facts)
    }
}

fn compute_name_facts(
    apex: &Name,
    qname: &Name,
    qtype: Rtype,
    nodes: &BTreeMap<Name, Node>,
    cuts: &BTreeMap<Name, Rrset>,
    dnames: &BTreeMap<Name, Rrset>,
    ent_names: &BTreeSet<Name>,
) -> NameFacts {
    let mut path: Vec<Name> = qname
        .iter_suffixes()
        .filter(|suffix| suffix.ends_with(apex))
        .map(|suffix| suffix.to_vec())
        .collect();
    path.reverse();

    let mut delegation = None;
    let mut dname = None;
    for name in &path {
        if name == apex {
            continue;
        }
        if let Some(ns) = cuts.get(name) {
            if name == qname && qtype == Rtype::DS {
                // DS at the cut belongs to the parent zone. Fall through to
                // exact-name handling instead of returning a referral.
                break;
            }
            delegation = Some(delegation_context(name, ns, nodes));
            break;
        }
        if let Some(owner) = dnames.get(name) {
            if name != qname {
                dname = Some(owner.clone());
                break;
            }
        }
    }

    let mut facts = NameFacts::default();
    if let Some(delegation) = delegation {
        facts.delegation = Some(delegation);
        return facts;
    }
    if let Some(dname) = dname {
        facts.dname = Some(dname);
        return facts;
    }

    if let Some(node) = nodes.get(qname) {
        facts.exact = NameState::Present;
        facts.exact_types = node.types();
        facts.rrsets = node.rrsets.clone();
        facts.closest_encloser = Some(node.context(qname.clone()));
        return facts;
    }
    if ent_names.contains(qname) {
        facts.exact = NameState::Ent;
        facts.closest_encloser = Some(NameContext::new(qname.clone(), Vec::new(), Vec::new()));
        return facts;
    }

    // Absent: find closest encloser and an optional wildcard.
    let mut closest_encloser = None;
    for suffix in qname
        .iter_suffixes()
        .skip(1)
        .filter(|suffix| suffix.ends_with(apex))
    {
        let candidate = suffix.to_vec();
        if let Some(node) = nodes.get(&candidate) {
            closest_encloser = Some(node.context(candidate));
            break;
        }
        if ent_names.contains(&candidate) {
            closest_encloser = Some(NameContext::new(candidate, Vec::new(), Vec::new()));
            break;
        }
    }
    facts.closest_encloser = closest_encloser.clone();

    if let Some(ce) = closest_encloser {
        if let Ok(wildcard_name) = Name::from_str(&format!("*.{}", ce.owner)) {
            if let Some(node) = nodes.get(&wildcard_name) {
                if !node.rrsets.is_empty() {
                    facts.wildcard = Some(NameContext::new(
                        wildcard_name,
                        node.types(),
                        node.rrsets.clone(),
                    ));
                }
            }
        }
    }
    facts
}

fn delegation_context(owner: &Name, ns: &Rrset, nodes: &BTreeMap<Name, Node>) -> DelegationContext {
    let mut glue: Vec<Rrset> = Vec::new();
    for data in &ns.data {
        if let Rdata::Ns(ns) = data {
            let target = ns.nsdname();
            if !target.ends_with(owner) {
                continue;
            }
            let Some(node) = nodes.get(target) else {
                continue;
            };
            for rrset in &node.rrsets {
                let rtype = rrset.rtype();
                if (rtype == Rtype::A || rtype == Rtype::AAAA)
                    && !glue
                        .iter()
                        .any(|existing| existing.owner == rrset.owner && existing.rtype() == rtype)
                {
                    glue.push(rrset.clone());
                }
            }
        }
    }
    DelegationContext {
        owner: owner.clone(),
        ns: ns.clone(),
        glue,
    }
}

/// In-memory storage over a set of immutable zones.
#[derive(Clone, Debug, Default)]
pub struct MemoryStorage {
    zones: Vec<Arc<MemoryZone>>,
}

impl MemoryStorage {
    pub fn new(zones: Vec<MemoryZone>) -> Self {
        let mut zones: Vec<Arc<MemoryZone>> = zones.into_iter().map(Arc::new).collect();
        zones.sort_by_key(|zone| std::cmp::Reverse(zone.context.apex.label_count()));
        Self { zones }
    }

    pub fn add_zone(&mut self, zone: MemoryZone) {
        self.zones.push(Arc::new(zone));
        self.zones
            .sort_by_key(|zone| std::cmp::Reverse(zone.context.apex.label_count()));
    }

    pub fn zones(&self) -> &[Arc<MemoryZone>] {
        &self.zones
    }

    fn select_zone(&self, qname: &Name, qtype: Rtype) -> Option<&Arc<MemoryZone>> {
        let longest = self
            .zones
            .iter()
            .filter(|zone| qname.ends_with(&zone.context.apex))
            .max_by_key(|zone| zone.context.apex.label_count());

        if qtype == Rtype::DS {
            let parent = self
                .zones
                .iter()
                .filter(|zone| zone.context.apex != *qname && qname.ends_with(&zone.context.apex))
                .max_by_key(|zone| zone.context.apex.label_count());
            if parent.is_some() {
                return parent;
            }
        }
        longest
    }
}

impl AuthoritativeStorage for MemoryStorage {
    fn resolve_context(
        &self,
        query: &QueryContext,
    ) -> impl Future<Output = Result<ResolutionContext, StorageError>> + Send {
        let selected = self.select_zone(&query.qname, query.qtype).map(|zone| {
            (
                zone.context.clone(),
                zone.name_facts(&query.qname, query.qtype),
            )
        });
        async move {
            match selected {
                Some((context, facts)) => Ok(ResolutionContext::Authoritative(context, facts?)),
                None => Ok(ResolutionContext::NotAuthoritative),
            }
        }
    }
}

#[cfg(feature = "sql")]
pub mod sql;

#[cfg(test)]
mod tests {
    use super::*;

    const ZONE: &str = r#"
example.com.        3600 IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300
example.com.        3600 IN NS  ns1.example.com.
ns1.example.com.    3600 IN A   192.0.2.53
www.example.com.     300 IN A   192.0.2.10
www.example.com.     300 IN AAAA 2001:db8::10
alias.example.com.   300 IN CNAME www.example.com.
*.wild.example.com.  120 IN A   192.0.2.99
deep.ent.example.com. 60 IN A   192.0.2.77
child.example.com.  3600 IN NS  ns.child.example.com.
ns.child.example.com. 3600 IN A 192.0.2.54
dname.example.com.   300 IN DNAME target.example.net.
"#;

    fn zone() -> MemoryZone {
        MemoryZone::from_zonefile(1, Name::from_str("example.com.").unwrap(), ZONE).unwrap()
    }

    fn query(name: &str, rtype: Rtype) -> QueryContext {
        QueryContext::new(Name::from_str(name).unwrap(), rtype, Class::IN, false, None)
    }

    #[tokio::test]
    async fn positive_and_negative_facts() {
        let storage = MemoryStorage::new(vec![zone()]);

        let positive = storage
            .resolve_context(&query("WWW.example.com.", Rtype::A))
            .await
            .unwrap();
        match positive {
            ResolutionContext::Authoritative(_, facts) => {
                assert_eq!(facts.exact, NameState::Present);
                assert!(facts.rrsets.iter().any(|rrset| rrset.rtype() == Rtype::A));
            }
            _ => panic!("expected authoritative"),
        }

        let absent = storage
            .resolve_context(&query("nope.example.com.", Rtype::A))
            .await
            .unwrap();
        match absent {
            ResolutionContext::Authoritative(_, facts) => {
                assert_eq!(facts.exact, NameState::Absent);
                assert!(facts.closest_encloser.is_some());
                assert!(facts.wildcard.is_none());
            }
            _ => panic!("expected authoritative"),
        }
    }

    #[tokio::test]
    async fn ent_and_wildcard_facts() {
        let storage = MemoryStorage::new(vec![zone()]);

        let ent = storage
            .resolve_context(&query("ent.example.com.", Rtype::A))
            .await
            .unwrap();
        match ent {
            ResolutionContext::Authoritative(_, facts) => {
                assert_eq!(facts.exact, NameState::Ent);
            }
            _ => panic!("expected authoritative"),
        }

        let wildcard = storage
            .resolve_context(&query("foo.wild.example.com.", Rtype::A))
            .await
            .unwrap();
        match wildcard {
            ResolutionContext::Authoritative(_, facts) => {
                assert_eq!(facts.exact, NameState::Absent);
                assert!(facts.wildcard.is_some());
            }
            _ => panic!("expected authoritative"),
        }
    }

    fn child_zone() -> MemoryZone {
        MemoryZone::from_zonefile(
            2,
            Name::from_str("child.example.com.").unwrap(),
            r#"
child.example.com.    3600 IN SOA ns.child.example.com. hostmaster.child.example.com. 1 7200 3600 1209600 300
child.example.com.    3600 IN NS  ns.child.example.com.
ns.child.example.com. 3600 IN A   192.0.2.54
"#,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn delegation_returns_referral_with_glue() {
        let storage = MemoryStorage::new(vec![zone()]);
        let referral = storage
            .resolve_context(&query("www.child.example.com.", Rtype::A))
            .await
            .unwrap();
        match referral {
            ResolutionContext::Authoritative(zone, facts) => {
                assert_eq!(zone.apex, Name::from_str("example.com.").unwrap());
                let delegation = facts.delegation.expect("delegation");
                assert_eq!(delegation.glue.len(), 1);
            }
            _ => panic!("expected authoritative"),
        }
    }

    #[tokio::test]
    async fn ds_prefers_parent_zone() {
        let storage = MemoryStorage::new(vec![zone(), child_zone()]);
        let ds = storage
            .resolve_context(&query("child.example.com.", Rtype::DS))
            .await
            .unwrap();
        match ds {
            ResolutionContext::Authoritative(zone, facts) => {
                assert_eq!(zone.apex, Name::from_str("example.com.").unwrap());
                assert!(facts.delegation.is_none());
                assert_eq!(facts.exact, NameState::Present);
            }
            _ => panic!("expected authoritative"),
        }

        let child = storage
            .resolve_context(&query("www.child.example.com.", Rtype::A))
            .await
            .unwrap();
        match child {
            ResolutionContext::Authoritative(zone, _) => {
                assert_eq!(zone.apex, Name::from_str("child.example.com.").unwrap());
            }
            _ => panic!("expected authoritative"),
        }
    }

    #[tokio::test]
    async fn not_authoritative() {
        let storage = MemoryStorage::new(vec![zone()]);
        let result = storage
            .resolve_context(&query("example.net.", Rtype::A))
            .await
            .unwrap();
        assert!(matches!(result, ResolutionContext::NotAuthoritative));
    }

    #[test]
    fn negative_ttl_uses_soa_minimum() {
        let zone = zone();
        assert_eq!(zone.context.negative_ttl().as_secs(), 300);
    }
}

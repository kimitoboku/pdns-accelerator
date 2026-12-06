//! Pure authoritative resolution.
//!
//! The engine consumes [`ResolutionContext`] facts from a storage backend and
//! produces a section plan. It never opens sockets, SQL connections, or MySQL
//! handler transactions.

#![forbid(unsafe_code)]

use auth_storage::{
    AuthoritativeStorage, DnssecMode, Name, NameContext, NameFacts, NameState, QueryContext, Rdata,
    ResolutionContext, Rrset, ZoneContext,
};
use domain::base::iana::Rcode;
use domain::base::name::FlattenInto;
use domain::base::Rtype;

/// Maximum number of CNAME/DNAME substitutions performed inside one response.
/// The current implementation returns the alias without chasing; the limit is
/// kept here so bounded chasing can be added without changing the contract.
pub const MAX_ALIAS_CHAIN: usize = 8;

#[derive(Clone, Debug)]
pub struct ResponsePlan {
    pub rcode: Rcode,
    pub authoritative: bool,
    pub truncated: bool,
    pub answer: Vec<Rrset>,
    pub authority: Vec<Rrset>,
    pub additional: Vec<Rrset>,
}

impl ResponsePlan {
    pub fn new(rcode: Rcode, authoritative: bool) -> Self {
        Self {
            rcode,
            authoritative,
            truncated: false,
            answer: Vec::new(),
            authority: Vec::new(),
            additional: Vec::new(),
        }
    }

    pub fn servfail() -> Self {
        Self::new(Rcode::SERVFAIL, false)
    }

    pub fn refused() -> Self {
        Self::new(Rcode::REFUSED, false)
    }
}

/// Resolves a query through a backend. Storage failures become `SERVFAIL` and
/// are never converted into `NXDOMAIN`.
pub async fn resolve<S: AuthoritativeStorage>(storage: &S, query: &QueryContext) -> ResponsePlan {
    match storage.resolve_context(query).await {
        Ok(context) => resolve_context(query, &context),
        Err(err) => {
            tracing_error(&err);
            ResponsePlan::servfail()
        }
    }
}

fn tracing_error(err: &auth_storage::StorageError) {
    tracing::warn!(error = %err, "storage resolve failed");
}

/// Pure resolution over already-fetched facts.
pub fn resolve_context(query: &QueryContext, context: &ResolutionContext) -> ResponsePlan {
    match context {
        ResolutionContext::NotAuthoritative => ResponsePlan::refused(),
        ResolutionContext::Authoritative(zone, facts) => resolve_authoritative(query, zone, facts),
    }
}

fn resolve_authoritative(
    query: &QueryContext,
    zone: &ZoneContext,
    facts: &NameFacts,
) -> ResponsePlan {
    if zone.dnssec_mode == DnssecMode::OnlineSigning {
        // Online signing still needs a key source and signature cache. Do not
        // silently serve an online-signing zone unsigned.
        return ResponsePlan::servfail();
    }

    let mut plan = resolve_unsigned(query, zone, facts);
    if zone.dnssec_mode == DnssecMode::PreSigned && !apply_dnssec(query, zone, facts, &mut plan) {
        return ResponsePlan::servfail();
    }
    plan
}

fn apply_dnssec(
    query: &QueryContext,
    zone: &ZoneContext,
    facts: &NameFacts,
    plan: &mut ResponsePlan,
) -> bool {
    let include = query.dnssec_ok || query.qtype == Rtype::RRSIG;
    if !include {
        strip_dnssec(plan, query.qtype);
        return true;
    }

    let any_with_answer = query.qtype == Rtype::ANY && !plan.answer.is_empty();
    let dname_present = plan
        .answer
        .iter()
        .any(|rrset| rrset.rtype() == Rtype::DNAME);
    if !any_with_answer {
        let answer = std::mem::take(&mut plan.answer);
        for rrset in answer {
            if rrset.rtype() == Rtype::RRSIG || (rrset.rtype() == Rtype::CNAME && dname_present) {
                plan.answer.push(rrset);
                continue;
            }
            let Some(signature) = find_signature(facts, &rrset) else {
                return false;
            };
            plan.answer.push(rrset);
            push_unique(&mut plan.answer, signature);
        }
    }

    let negative = plan
        .authority
        .iter()
        .any(|rrset| rrset.rtype() == Rtype::SOA);
    let referral = !plan.authoritative
        && plan
            .authority
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::NS);
    let wildcard_answer =
        facts.exact == NameState::Absent && facts.wildcard.is_some() && !plan.answer.is_empty();

    for candidate in &facts.denial_candidates {
        let keep = if negative {
            is_soa_signature(candidate) || is_proof_rrset(candidate)
        } else if referral {
            facts.delegation.as_ref().is_some_and(|delegation| {
                candidate.owner == delegation.owner || is_proof_rrset(candidate)
            })
        } else if wildcard_answer {
            is_proof_rrset(candidate)
        } else {
            false
        };
        if keep {
            push_unique(&mut plan.authority, candidate.clone());
        }
    }

    if negative && (!plan.authority.iter().any(is_soa_signature) || !has_proof(&plan.authority)) {
        return false;
    }
    if referral {
        let has_ds = plan
            .authority
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::DS);
        if has_ds {
            let has_ds_sig = plan
                .authority
                .iter()
                .any(|rrset| rrset.rrsigs_covering(Rtype::DS).is_some());
            if !has_ds_sig {
                return false;
            }
        } else if !has_proof(&plan.authority) {
            return false;
        }
    }
    if wildcard_answer && !has_proof(&plan.authority) {
        return false;
    }

    // The engine only serves a signed zone when the storage layer supplied the
    // facts needed to authenticate the answer. A missing signature is a
    // SERVFAIL, never an unsigned downgrade.
    let _ = zone;
    true
}

fn strip_dnssec(plan: &mut ResponsePlan, qtype: Rtype) {
    let keep = |rrset: &Rrset| {
        !matches!(
            rrset.rtype(),
            Rtype::RRSIG | Rtype::NSEC | Rtype::NSEC3 | Rtype::NSEC3PARAM
        ) || rrset.rtype() == qtype
    };
    plan.answer.retain(keep);
    plan.authority.retain(keep);
    plan.additional.retain(keep);
}

fn find_signature(facts: &NameFacts, rrset: &Rrset) -> Option<Rrset> {
    let wildcard = facts.exact == NameState::Absent && facts.wildcard.is_some();
    if wildcard {
        if let Some(wildcard) = &facts.wildcard {
            if let Some(signature) = wildcard
                .rrsets
                .iter()
                .filter(|candidate| candidate.rtype() == Rtype::RRSIG)
                .find_map(|rrsig| rrsig.rrsigs_covering(rrset.rtype()))
            {
                return Some(signature.with_owner(rrset.owner.clone()));
            }
        }
    } else if let Some(signature) = facts
        .rrsets
        .iter()
        .filter(|candidate| candidate.rtype() == Rtype::RRSIG)
        .find_map(|rrsig| rrsig.rrsigs_covering(rrset.rtype()))
    {
        return Some(signature);
    }

    facts
        .denial_candidates
        .iter()
        .filter(|candidate| candidate.rtype() == Rtype::RRSIG && candidate.owner == rrset.owner)
        .find_map(|rrsig| rrsig.rrsigs_covering(rrset.rtype()))
}

fn is_soa_signature(rrset: &Rrset) -> bool {
    rrset.rrsigs_covering(Rtype::SOA).is_some()
}

fn is_proof_rrset(rrset: &Rrset) -> bool {
    matches!(rrset.rtype(), Rtype::NSEC | Rtype::NSEC3)
        || rrset.rrsigs_covering(Rtype::NSEC).is_some()
        || rrset.rrsigs_covering(Rtype::NSEC3).is_some()
}

fn has_proof(rrsets: &[Rrset]) -> bool {
    let has_record = rrsets
        .iter()
        .any(|rrset| matches!(rrset.rtype(), Rtype::NSEC | Rtype::NSEC3));
    let has_signature = rrsets.iter().any(|rrset| {
        rrset.rrsigs_covering(Rtype::NSEC).is_some()
            || rrset.rrsigs_covering(Rtype::NSEC3).is_some()
    });
    has_record && has_signature
}

fn push_unique(out: &mut Vec<Rrset>, rrset: Rrset) {
    if !out.contains(&rrset) {
        out.push(rrset);
    }
}

fn resolve_unsigned(query: &QueryContext, zone: &ZoneContext, facts: &NameFacts) -> ResponsePlan {
    if let Some(delegation) = &facts.delegation {
        let mut plan = ResponsePlan::new(Rcode::NOERROR, false);
        plan.authority.push(delegation.ns.clone());
        plan.additional.extend(delegation.glue.clone());
        return plan;
    }

    if let Some(dname) = &facts.dname {
        return synthesize_dname(query, dname);
    }

    match facts.exact {
        NameState::Present => resolve_present(query, zone, facts),
        NameState::Ent => negative(zone, false),
        NameState::Absent => match &facts.wildcard {
            Some(wildcard) => resolve_wildcard(query, zone, wildcard),
            None => negative(zone, true),
        },
    }
}

fn resolve_present(query: &QueryContext, zone: &ZoneContext, facts: &NameFacts) -> ResponsePlan {
    let mut plan = ResponsePlan::new(Rcode::NOERROR, true);

    if query.qtype == domain::base::Rtype::ANY {
        plan.answer.extend(facts.rrsets.iter().cloned());
        if plan.answer.is_empty() {
            plan.authority.push(zone.soa.with_ttl(zone.negative_ttl()));
        }
        return plan;
    }

    let matching: Vec<Rrset> = facts
        .rrsets
        .iter()
        .filter(|rrset| rrset.rtype() == query.qtype)
        .cloned()
        .collect();
    if !matching.is_empty() {
        plan.answer.extend(matching);
        return plan;
    }

    if query.qtype != domain::base::Rtype::CNAME {
        if let Some(cname) = facts
            .rrsets
            .iter()
            .find(|rrset| rrset.rtype() == domain::base::Rtype::CNAME)
        {
            plan.answer.push(cname.clone());
            return plan;
        }
    }

    // NODATA.
    plan.authority.push(zone.soa.with_ttl(zone.negative_ttl()));
    plan
}

fn resolve_wildcard(
    query: &QueryContext,
    zone: &ZoneContext,
    wildcard: &NameContext,
) -> ResponsePlan {
    let mut plan = ResponsePlan::new(Rcode::NOERROR, true);
    let rrsets = wildcard
        .rrsets
        .iter()
        .map(|rrset| rrset.with_owner(query.qname.clone()));

    if query.qtype == domain::base::Rtype::ANY {
        plan.answer.extend(rrsets);
        if plan.answer.is_empty() {
            plan.authority.push(zone.soa.with_ttl(zone.negative_ttl()));
        }
        return plan;
    }

    let mut found = false;
    for rrset in rrsets {
        if rrset.rtype() == query.qtype {
            plan.answer.push(rrset);
            found = true;
        }
    }
    if found {
        return plan;
    }

    if query.qtype != domain::base::Rtype::CNAME {
        if let Some(cname) = wildcard
            .rrsets
            .iter()
            .find(|rrset| rrset.rtype() == domain::base::Rtype::CNAME)
        {
            plan.answer.push(cname.with_owner(query.qname.clone()));
            return plan;
        }
    }

    // Wildcard owner exists but has no requested type: NODATA.
    plan.authority.push(zone.soa.with_ttl(zone.negative_ttl()));
    plan
}

fn negative(zone: &ZoneContext, nxdomain: bool) -> ResponsePlan {
    let rcode = if nxdomain {
        Rcode::NXDOMAIN
    } else {
        Rcode::NOERROR
    };
    let mut plan = ResponsePlan::new(rcode, true);
    plan.authority.push(zone.soa.with_ttl(zone.negative_ttl()));
    plan
}

fn synthesize_dname(query: &QueryContext, dname: &Rrset) -> ResponsePlan {
    let target = dname.data.iter().find_map(|data| match data {
        Rdata::Dname(dname) => Some(dname.dname()),
        _ => None,
    });
    let Some(target) = target else {
        return ResponsePlan::servfail();
    };

    let Some(synthesized) = replace_suffix(&query.qname, &dname.owner, target) else {
        return ResponsePlan::new(Rcode::YXDOMAIN, true);
    };

    let mut plan = ResponsePlan::new(Rcode::NOERROR, true);
    plan.answer.push(dname.clone());
    let cname: Rdata = domain::rdata::Cname::new(synthesized).into();
    let cname_rrset = Rrset {
        owner: query.qname.clone(),
        ttl: dname.ttl,
        data: vec![cname],
    };
    plan.answer.push(cname_rrset);
    plan
}

/// Replaces the `owner` suffix of `qname` with `target`.
fn replace_suffix(qname: &Name, owner: &Name, target: &Name) -> Option<Name> {
    let prefix = qname.clone().strip_suffix(owner).ok()?;
    prefix.chain(target.clone()).ok()?.try_flatten_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth_storage::{MemoryStorage, MemoryZone, MemoryZoneBuilder, Rtype};
    use domain::base::iana::Class;
    use std::str::FromStr;
    use std::time::Instant;

    const ZONE: &str = r#"
example.com.        3600 IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300
example.com.        3600 IN NS  ns1.example.com.
ns1.example.com.    3600 IN A   192.0.2.53
www.example.com.     300 IN A   192.0.2.10
www.example.com.     300 IN TXT "hello"
alias.example.com.   300 IN CNAME www.example.com.
*.wild.example.com.  120 IN A   192.0.2.99
deep.ent.example.com. 60 IN A   192.0.2.77
child.example.com.  3600 IN NS  ns.child.example.com.
ns.child.example.com. 3600 IN A 192.0.2.54
dname.example.com.   300 IN DNAME target.example.net.
"#;

    fn storage() -> MemoryStorage {
        let zone =
            MemoryZone::from_zonefile(1, Name::from_str("example.com.").unwrap(), ZONE).unwrap();
        MemoryStorage::new(vec![zone])
    }

    fn query(name: &str, rtype: Rtype) -> QueryContext {
        QueryContext::new(
            Name::from_str(name).unwrap(),
            rtype,
            Class::IN,
            false,
            Some(Instant::now() + std::time::Duration::from_millis(50)),
        )
    }

    async fn run(name: &str, rtype: Rtype) -> ResponsePlan {
        resolve(&storage(), &query(name, rtype)).await
    }

    #[tokio::test]
    async fn positive_a() {
        let plan = run("www.example.com.", Rtype::A).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan.authoritative);
        assert_eq!(plan.answer.len(), 1);
        assert_eq!(plan.answer[0].rtype(), Rtype::A);
    }

    #[tokio::test]
    async fn nodata_has_negative_soa() {
        let plan = run("www.example.com.", Rtype::MX).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan.authoritative);
        assert!(plan.answer.is_empty());
        assert_eq!(plan.authority[0].rtype(), Rtype::SOA);
        assert_eq!(plan.authority[0].ttl.as_secs(), 300);
    }

    #[tokio::test]
    async fn nxdomain_has_negative_soa() {
        let plan = run("nope.example.com.", Rtype::A).await;
        assert_eq!(plan.rcode, Rcode::NXDOMAIN);
        assert!(plan.authoritative);
        assert_eq!(plan.authority[0].rtype(), Rtype::SOA);
    }

    #[tokio::test]
    async fn ent_is_nodata_not_nxdomain() {
        let plan = run("ent.example.com.", Rtype::A).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan.answer.is_empty());
    }

    #[tokio::test]
    async fn cname_answered_without_chase() {
        let plan = run("alias.example.com.", Rtype::A).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert_eq!(plan.answer.len(), 1);
        assert_eq!(plan.answer[0].rtype(), Rtype::CNAME);
    }

    #[tokio::test]
    async fn wildcard_synthesis() {
        let plan = run("foo.wild.example.com.", Rtype::A).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert_eq!(plan.answer.len(), 1);
        assert_eq!(plan.answer[0].owner.to_string(), "foo.wild.example.com");
    }

    #[tokio::test]
    async fn wildcard_type_mismatch_is_nodata() {
        let plan = run("foo.wild.example.com.", Rtype::MX).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan.answer.is_empty());
        assert_eq!(plan.authority[0].rtype(), Rtype::SOA);
    }

    #[tokio::test]
    async fn delegation_is_not_authoritative() {
        let plan = run("www.child.example.com.", Rtype::A).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(!plan.authoritative);
        assert_eq!(plan.authority[0].rtype(), Rtype::NS);
        assert_eq!(plan.additional[0].rtype(), Rtype::A);
    }

    #[tokio::test]
    async fn ds_at_cut_is_nodata() {
        let plan = run("child.example.com.", Rtype::DS).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan.authoritative);
        assert!(plan.answer.is_empty());
        assert_eq!(plan.authority[0].rtype(), Rtype::SOA);
    }

    #[tokio::test]
    async fn dname_synthesis() {
        let plan = run("host.dname.example.com.", Rtype::A).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert_eq!(plan.answer.len(), 2);
        assert_eq!(plan.answer[0].rtype(), Rtype::DNAME);
        assert_eq!(plan.answer[1].rtype(), Rtype::CNAME);
        match &plan.answer[1].data[0] {
            Rdata::Cname(cname) => {
                assert_eq!(cname.cname().to_string(), "host.target.example.net");
            }
            _ => panic!("expected CNAME"),
        }
    }

    #[tokio::test]
    async fn dname_at_owner_is_nodata_for_other_types() {
        let plan = run("dname.example.com.", Rtype::A).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan.answer.is_empty());
    }

    #[tokio::test]
    async fn dname_overflow_is_yxdomain() {
        let mut builder =
            MemoryZoneBuilder::new(1, Name::from_str("example.com.").unwrap()).unwrap();
        let target = format!(
            "{}.{}.{}.example.net.",
            "b".repeat(63),
            "b".repeat(63),
            "b".repeat(63)
        );
        let zone_text = format!(
            "example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300\nd.example.com. 60 IN DNAME {}\n",
            target
        );
        builder.insert_zonefile(&zone_text).unwrap();
        let zone = builder.build().unwrap();

        let qname = format!("{}.d.example.com.", "c".repeat(63));
        let result = resolve(&MemoryStorage::new(vec![zone]), &query(&qname, Rtype::A)).await;
        assert_eq!(result.rcode, Rcode::YXDOMAIN);
    }

    #[tokio::test]
    async fn any_returns_all_rrsets() {
        let plan = run("www.example.com.", Rtype::ANY).await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert_eq!(plan.answer.len(), 2);
    }

    #[tokio::test]
    async fn not_authoritative_is_refused() {
        let plan = run("example.net.", Rtype::A).await;
        assert_eq!(plan.rcode, Rcode::REFUSED);
        assert!(!plan.authoritative);
    }

    const SIGNED_ZONE: &str = r#"
example.com.        3600 IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300
example.com.        3600 IN NS  ns1.example.com.
example.com.        3600 IN DNSKEY 257 3 13 AwEAAQ==
example.com.        3600 IN RRSIG SOA 13 2 3600 20300101000000 20200101000000 12345 example.com. AAAA
example.com.        3600 IN RRSIG NSEC 13 2 3600 20300101000000 20200101000000 12345 example.com. AAAA
ns1.example.com.    3600 IN A   192.0.2.53
ns1.example.com.    3600 IN RRSIG A 13 3 3600 20300101000000 20200101000000 12345 example.com. AAAA
ns1.example.com.    3600 IN NSEC www.example.com. A RRSIG NSEC
ns1.example.com.    3600 IN RRSIG NSEC 13 3 3600 20300101000000 20200101000000 12345 example.com. AAAA
www.example.com.     300 IN A   192.0.2.10
www.example.com.     300 IN RRSIG A 13 3 300 20300101000000 20200101000000 12345 example.com. AAAA
www.example.com.     300 IN NSEC example.com. A RRSIG NSEC
www.example.com.     300 IN RRSIG NSEC 13 3 300 20300101000000 20200101000000 12345 example.com. AAAA
example.com.        3600 IN NSEC ns1.example.com. SOA NS DNSKEY RRSIG NSEC
"#;

    fn signed_storage() -> MemoryStorage {
        let zone =
            MemoryZone::from_zonefile(1, Name::from_str("example.com.").unwrap(), SIGNED_ZONE)
                .unwrap();
        MemoryStorage::new(vec![zone])
    }

    fn signed_query(name: &str, rtype: Rtype, dnssec_ok: bool) -> QueryContext {
        QueryContext::new(
            Name::from_str(name).unwrap(),
            rtype,
            Class::IN,
            dnssec_ok,
            Some(Instant::now() + std::time::Duration::from_millis(50)),
        )
    }

    #[tokio::test]
    async fn signed_positive_attaches_rrsig_only_with_do() {
        let plan = resolve(
            &signed_storage(),
            &signed_query("www.example.com.", Rtype::A, true),
        )
        .await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan.authoritative);
        assert!(plan.answer.iter().any(|rrset| rrset.rtype() == Rtype::A));
        assert!(plan
            .answer
            .iter()
            .any(|rrset| rrset.rrsigs_covering(Rtype::A).is_some()));

        let plan = resolve(
            &signed_storage(),
            &signed_query("www.example.com.", Rtype::A, false),
        )
        .await;
        assert_eq!(plan.answer.len(), 1);
        assert_eq!(plan.answer[0].rtype(), Rtype::A);
    }

    #[tokio::test]
    async fn signed_nodata_includes_nsec_proof() {
        let plan = resolve(
            &signed_storage(),
            &signed_query("www.example.com.", Rtype::AAAA, true),
        )
        .await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan.answer.is_empty());
        assert!(plan
            .authority
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::SOA));
        assert!(plan
            .authority
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::NSEC));
        assert!(plan
            .authority
            .iter()
            .any(|rrset| rrset.rrsigs_covering(Rtype::NSEC).is_some()));
        assert!(plan.authority.iter().any(is_soa_signature));
    }

    #[tokio::test]
    async fn signed_nxdomain_includes_nsec_proof_only_with_do() {
        let plan = resolve(
            &signed_storage(),
            &signed_query("missing.example.com.", Rtype::A, true),
        )
        .await;
        assert_eq!(plan.rcode, Rcode::NXDOMAIN);
        assert!(plan
            .authority
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::NSEC));
        assert!(plan
            .authority
            .iter()
            .any(|rrset| rrset.rrsigs_covering(Rtype::NSEC).is_some()));

        let plan = resolve(
            &signed_storage(),
            &signed_query("missing.example.com.", Rtype::A, false),
        )
        .await;
        assert_eq!(plan.rcode, Rcode::NXDOMAIN);
        assert!(!plan.authority.iter().any(|rrset| rrset.is_dnssec_type()));
    }

    #[tokio::test]
    async fn signed_explicit_dnskey_works_without_do() {
        let plan = resolve(
            &signed_storage(),
            &signed_query("example.com.", Rtype::DNSKEY, false),
        )
        .await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::DNSKEY));
        assert!(!plan
            .answer
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::RRSIG));
    }

    const NSEC3_ZONE: &str = r#"
example.com.        3600 IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300
example.com.        3600 IN NS  ns1.example.com.
example.com.        3600 IN DNSKEY 257 3 13 AwEAAQ==
example.com.        3600 IN RRSIG SOA 13 2 3600 20300101000000 20200101000000 12345 example.com. AAAA
example.com.        3600 IN NSEC3PARAM 1 0 0 -
onib9mgub9h0rml3cdf5bgrj59dkjhvk.example.com. 3600 IN NSEC3 1 0 0 - GUFVRA2SFIO8RSFP7UO41E8AD1KR41FH SOA NS DNSKEY RRSIG NSEC3PARAM
onib9mgub9h0rml3cdf5bgrj59dkjhvk.example.com. 3600 IN RRSIG NSEC3 13 3 3600 20300101000000 20200101000000 12345 example.com. AAAA
ns1.example.com.    3600 IN A   192.0.2.53
ns1.example.com.    3600 IN RRSIG A 13 3 3600 20300101000000 20200101000000 12345 example.com. AAAA
gufvra2sfio8rsfp7uo41e8ad1kr41fh.example.com. 3600 IN NSEC3 1 0 0 - MIFDNDT3NFF3OD53O7TLA1HRFF95JKUK A RRSIG
gufvra2sfio8rsfp7uo41e8ad1kr41fh.example.com. 3600 IN RRSIG NSEC3 13 3 3600 20300101000000 20200101000000 12345 example.com. AAAA
www.example.com.     300 IN A   192.0.2.10
www.example.com.     300 IN RRSIG A 13 3 300 20300101000000 20200101000000 12345 example.com. AAAA
mifdndt3nff3od53o7tla1hrff95jkuk.example.com. 300 IN NSEC3 1 0 0 - ONIB9MGUB9H0RML3CDF5BGRJ59DKJHVK A RRSIG
mifdndt3nff3od53o7tla1hrff95jkuk.example.com. 300 IN RRSIG NSEC3 13 3 300 20300101000000 20200101000000 12345 example.com. AAAA
"#;

    fn nsec3_storage() -> MemoryStorage {
        let zone =
            MemoryZone::from_zonefile(1, Name::from_str("example.com.").unwrap(), NSEC3_ZONE)
                .unwrap();
        MemoryStorage::new(vec![zone])
    }

    #[tokio::test]
    async fn signed_nsec3_nodata_and_nxdomain_proofs() {
        let nodata = resolve(
            &nsec3_storage(),
            &signed_query("www.example.com.", Rtype::AAAA, true),
        )
        .await;
        assert_eq!(nodata.rcode, Rcode::NOERROR);
        assert!(nodata.authority.iter().any(|rrset| {
            rrset.rtype() == Rtype::NSEC3 && rrset.owner.to_string().starts_with("mifdndt3")
        }));
        assert!(nodata
            .authority
            .iter()
            .any(|rrset| rrset.rrsigs_covering(Rtype::NSEC3).is_some()));

        let nxdomain = resolve(
            &nsec3_storage(),
            &signed_query("missing.example.com.", Rtype::A, true),
        )
        .await;
        assert_eq!(nxdomain.rcode, Rcode::NXDOMAIN);
        assert!(nxdomain.authority.iter().any(|rrset| {
            rrset.rtype() == Rtype::NSEC3 && rrset.owner.to_string().starts_with("onib9mgub")
        }));
        assert!(nxdomain
            .authority
            .iter()
            .any(|rrset| rrset.rrsigs_covering(Rtype::NSEC3).is_some()));
    }

    const SIGNED_WILDCARD_ZONE: &str = r#"
example.com.        3600 IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300
example.com.        3600 IN NS  ns1.example.com.
example.com.        3600 IN DNSKEY 257 3 13 AwEAAQ==
example.com.        3600 IN RRSIG SOA 13 2 3600 20300101000000 20200101000000 12345 example.com. AAAA
example.com.        3600 IN NSEC *.example.com. SOA NS DNSKEY RRSIG NSEC
example.com.        3600 IN RRSIG NSEC 13 2 3600 20300101000000 20200101000000 12345 example.com. AAAA
*.example.com.       120 IN A   192.0.2.99
*.example.com.       120 IN RRSIG A 13 2 120 20300101000000 20200101000000 12345 example.com. AAAA
*.example.com.       120 IN NSEC example.com. A RRSIG NSEC
*.example.com.       120 IN RRSIG NSEC 13 2 120 20300101000000 20200101000000 12345 example.com. AAAA
"#;

    #[tokio::test]
    async fn signed_wildcard_has_signature_and_denial_proof() {
        let zone = MemoryZone::from_zonefile(
            1,
            Name::from_str("example.com.").unwrap(),
            SIGNED_WILDCARD_ZONE,
        )
        .unwrap();
        let plan = resolve(
            &MemoryStorage::new(vec![zone]),
            &signed_query("foo.example.com.", Rtype::A, true),
        )
        .await;
        assert_eq!(plan.rcode, Rcode::NOERROR);
        assert!(plan
            .answer
            .iter()
            .any(|rrset| rrset.rrsigs_covering(Rtype::A).is_some()));
        assert!(plan
            .authority
            .iter()
            .any(|rrset| rrset.rtype() == Rtype::NSEC));
        assert!(plan
            .authority
            .iter()
            .any(|rrset| rrset.rrsigs_covering(Rtype::NSEC).is_some()));
    }

    #[tokio::test]
    async fn online_signing_is_not_served_until_implemented() {
        let mut builder =
            MemoryZoneBuilder::new(1, Name::from_str("example.com.").unwrap()).unwrap();
        builder = builder.with_dnssec_mode(DnssecMode::OnlineSigning);
        builder
            .insert_zonefile(
                r#"
example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300
example.com. 3600 IN NS ns1.example.com.
ns1.example.com. 3600 IN A 192.0.2.53
"#,
            )
            .unwrap();
        let zone = builder.build().unwrap();
        let plan = resolve(
            &MemoryStorage::new(vec![zone]),
            &signed_query("ns1.example.com.", Rtype::A, false),
        )
        .await;
        assert_eq!(plan.rcode, Rcode::SERVFAIL);
    }

    #[tokio::test]
    async fn signed_answer_without_signature_servfails() {
        let unsigned_zone = r#"
example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300
example.com. 3600 IN NS ns1.example.com.
example.com. 3600 IN DNSKEY 257 3 13 AwEAAQ==
example.com. 3600 IN NSEC ns1.example.com. SOA NS DNSKEY RRSIG NSEC
ns1.example.com. 3600 IN A 192.0.2.53
ns1.example.com. 3600 IN NSEC example.com. A RRSIG NSEC
"#;
        let zone =
            MemoryZone::from_zonefile(1, Name::from_str("example.com.").unwrap(), unsigned_zone)
                .unwrap();
        let plan = resolve(
            &MemoryStorage::new(vec![zone]),
            &signed_query("ns1.example.com.", Rtype::A, true),
        )
        .await;
        assert_eq!(plan.rcode, Rcode::SERVFAIL);
    }
}

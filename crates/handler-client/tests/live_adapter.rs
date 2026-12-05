use std::str::FromStr;
use std::time::{Duration, Instant};

use auth_storage::{
    AuthoritativeStorage, MemoryStorage, MemoryZone, Name, QueryContext, ResolutionContext, Rrset,
    Rtype,
};
use domain::base::iana::Class;
use handler_client::{HandlerConfig, HandlerStorage};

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

const SIGNED_ZONE: &str = r#"
signed.example.       3600 IN SOA ns1.signed.example. hostmaster.signed.example. 2024010101 7200 3600 1209600 300
signed.example.       3600 IN NS  ns1.signed.example.
signed.example.       3600 IN DNSKEY 257 3 13 AwEAAQ==
signed.example.       3600 IN RRSIG SOA 13 2 3600 20300101000000 20200101000000 12345 signed.example. AAAA
signed.example.       3600 IN NSEC www.signed.example. SOA NS DNSKEY RRSIG NSEC
signed.example.       3600 IN RRSIG NSEC 13 2 3600 20300101000000 20200101000000 12345 signed.example. AAAA
ns1.signed.example.   3600 IN A   192.0.2.80
ns1.signed.example.   3600 IN RRSIG A 13 3 3600 20300101000000 20200101000000 12345 signed.example. AAAA
ns1.signed.example.   3600 IN NSEC signed.example. A RRSIG NSEC
ns1.signed.example.   3600 IN RRSIG NSEC 13 3 3600 20300101000000 20200101000000 12345 signed.example. AAAA
www.signed.example.   300 IN A   192.0.2.81
www.signed.example.   300 IN RRSIG A 13 3 300 20300101000000 20200101000000 12345 signed.example. AAAA
www.signed.example.   300 IN NSEC signed.example. A RRSIG NSEC
www.signed.example.   300 IN RRSIG NSEC 13 3 300 20300101000000 20200101000000 12345 signed.example. AAAA
"#;

const SIGNED_NSEC3_ZONE: &str = r#"
nsec3.example.        3600 IN SOA ns1.nsec3.example. hostmaster.nsec3.example. 2024010101 7200 3600 1209600 300
nsec3.example.        3600 IN NS  ns1.nsec3.example.
nsec3.example.        3600 IN DNSKEY 257 3 13 AwEAAQ==
nsec3.example.        3600 IN RRSIG SOA 13 2 3600 20300101000000 20200101000000 12345 nsec3.example. AAAA
nsec3.example.        3600 IN NSEC3PARAM 1 0 0 -
krsatb3pjbkrjutskf89t5ms899d2udp.nsec3.example. 3600 IN NSEC3 1 0 0 - M0RJVNUVJO5M8AVPLR4U8I6AMU23N1A5 SOA NS DNSKEY RRSIG NSEC3PARAM
krsatb3pjbkrjutskf89t5ms899d2udp.nsec3.example. 3600 IN RRSIG NSEC3 13 3 3600 20300101000000 20200101000000 12345 nsec3.example. AAAA
dijg48ij5eb81n7a79n7loen1at85fi6.nsec3.example. 3600 IN NSEC3 1 0 0 - KRSATB3PJBKRJUTSKF89T5MS899D2UDP A RRSIG
dijg48ij5eb81n7a79n7loen1at85fi6.nsec3.example. 3600 IN RRSIG NSEC3 13 3 3600 20300101000000 20200101000000 12345 nsec3.example. AAAA
www.nsec3.example.    300 IN A   192.0.2.82
www.nsec3.example.    300 IN RRSIG A 13 3 300 20300101000000 20200101000000 12345 nsec3.example. AAAA
m0rjvnuvjo5m8avplr4u8i6amu23n1a5.nsec3.example. 300 IN NSEC3 1 0 0 - DIJG48IJ5EB81N7A79N7LOEN1AT85FI6 A RRSIG
m0rjvnuvjo5m8avplr4u8i6amu23n1a5.nsec3.example. 300 IN RRSIG NSEC3 13 3 300 20300101000000 20200101000000 12345 nsec3.example. AAAA
"#;

fn memory() -> MemoryStorage {
    let zone =
        MemoryZone::from_zonefile(1, Name::from_str("example.com.").unwrap(), PARENT_ZONE).unwrap();
    let signed =
        MemoryZone::from_zonefile(2, Name::from_str("signed.example.").unwrap(), SIGNED_ZONE)
            .unwrap();
    let signed_nsec3 = MemoryZone::from_zonefile(
        3,
        Name::from_str("nsec3.example.").unwrap(),
        SIGNED_NSEC3_ZONE,
    )
    .unwrap();
    MemoryStorage::new(vec![zone, signed, signed_nsec3])
}

fn normalize(context: ResolutionContext) -> ResolutionContext {
    match context {
        ResolutionContext::Authoritative(mut zone, mut facts) => {
            zone.soa = normalize_rrset(zone.soa);
            facts.exact_types.sort_by_key(|rtype| rtype.to_int());
            facts.rrsets = normalize_rrsets(facts.rrsets);
            facts.denial_candidates = normalize_rrsets(facts.denial_candidates);
            facts.dname = facts.dname.map(normalize_rrset);
            if let Some(mut ce) = facts.closest_encloser {
                ce.types.sort_by_key(|rtype| rtype.to_int());
                ce.rrsets = normalize_rrsets(ce.rrsets);
                facts.closest_encloser = Some(ce);
            }
            if let Some(mut wildcard) = facts.wildcard {
                wildcard.types.sort_by_key(|rtype| rtype.to_int());
                wildcard.rrsets = normalize_rrsets(wildcard.rrsets);
                facts.wildcard = Some(wildcard);
            }
            if let Some(mut delegation) = facts.delegation {
                delegation.ns = normalize_rrset(delegation.ns);
                delegation.glue = normalize_rrsets(delegation.glue);
                facts.delegation = Some(delegation);
            }
            ResolutionContext::Authoritative(zone, facts)
        }
        other => other,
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
async fn live_handler_differential() {
    let Ok(socket) = std::env::var("TEST_HANDLER_SOCKET") else {
        eprintln!("TEST_HANDLER_SOCKET not set; skipping live handler differential");
        return;
    };
    let handler =
        HandlerStorage::connect(HandlerConfig::new(socket).with_deadline(Duration::from_secs(5)))
            .await
            .unwrap();
    let memory = memory();
    let mut cases = vec![
        ("www.example.com.", Rtype::A, false),
        ("www.example.com.", Rtype::MX, false),
        ("missing.example.com.", Rtype::A, false),
        ("ent.example.com.", Rtype::A, false),
        ("wild.example.com.", Rtype::A, false),
        ("deep.ent.example.com.", Rtype::A, false),
        ("missing.ent.example.com.", Rtype::A, false),
        ("foo.ent.example.com.", Rtype::A, false),
        ("foo.wild.example.com.", Rtype::A, false),
        ("foo.wild.example.com.", Rtype::MX, false),
        ("ns.child.example.com.", Rtype::A, false),
        ("www.child.example.com.", Rtype::A, false),
        ("child.example.com.", Rtype::A, false),
        ("child.example.com.", Rtype::DS, false),
        ("host.dname.example.com.", Rtype::A, false),
        ("alias.example.com.", Rtype::A, false),
        ("example.com.", Rtype::SOA, false),
        ("example.com.", Rtype::ANY, false),
    ];
    if std::env::var("TEST_HANDLER_SIGNED").as_deref() == Ok("1") {
        cases.extend([
            ("www.signed.example.", Rtype::A, false),
            ("www.signed.example.", Rtype::A, true),
            ("www.signed.example.", Rtype::AAAA, true),
            ("missing.signed.example.", Rtype::A, false),
            ("missing.signed.example.", Rtype::A, true),
            ("signed.example.", Rtype::DNSKEY, false),
            ("www.nsec3.example.", Rtype::A, true),
            ("www.nsec3.example.", Rtype::AAAA, true),
            ("missing.nsec3.example.", Rtype::A, true),
        ]);
    }
    for (name, rtype, dnssec_ok) in cases {
        let query = QueryContext::new(
            Name::from_str(name).unwrap(),
            rtype,
            Class::IN,
            dnssec_ok,
            Some(Instant::now() + Duration::from_secs(5)),
        );
        let expected = memory.resolve_context(&query).await.unwrap();
        let actual = handler.resolve_context(&query).await.unwrap();
        assert_eq!(
            normalize(expected),
            normalize(actual),
            "live handler differential mismatch for {name} {rtype} do={dnssec_ok}"
        );
    }
}

//! SQL reference adapter (comparison only, not a production fallback).
//!
//! The adapter reads the PowerDNS gmysql tables inside one read-only
//! `REPEATABLE READ` transaction started `WITH CONSISTENT SNAPSHOT`. It fetches
//! candidate names for the query path, uses the ADR 0007 reverse-name index for
//! descendant checks when present, and delegates the resolution facts to the
//! same `compute_name_facts` routine used by the memory adapter, so Engine
//! semantics can be compared without duplicating RFC logic.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::Instant;

use domain::base::{RecordData, ToName};
use mysql::prelude::Queryable;
use mysql::{AccessMode, IsolationLevel, Params, Pool, TxOpts, Value};

use crate::{
    compute_name_facts, parse_db_name, parse_record_content, AuthoritativeStorage, DnssecData,
    DnssecMode, Name, Node, QueryContext, Rdata, ResolutionContext, Rrset, Rtype, StorageError,
    Ttl, ZoneContext,
};

#[derive(Clone, Debug)]
pub struct SqlStorage {
    pool: Pool,
}

impl SqlStorage {
    pub fn new(url: &str) -> Result<Self, mysql::Error> {
        Ok(Self {
            pool: Pool::new(url)?,
        })
    }

    pub fn from_pool(pool: Pool) -> Self {
        Self { pool }
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }
}

impl AuthoritativeStorage for SqlStorage {
    async fn resolve_context(
        &self,
        query: &QueryContext,
    ) -> Result<ResolutionContext, StorageError> {
        let pool = self.pool.clone();
        let query = query.clone();
        let result = tokio::task::spawn_blocking(move || resolve_sync(&pool, &query)).await;
        match result {
            Ok(result) => result,
            Err(err) => Err(StorageError::Backend(format!("mysql worker failed: {err}"))),
        }
    }
}

struct DbZone {
    id: i64,
    apex: Name,
}

type RawRow = (String, Option<String>, Option<String>, i64, i64);

struct DbRow {
    name: String,
    rtype: Option<String>,
    content: Option<String>,
    ttl: i64,
    prio: i64,
}

fn resolve_sync(pool: &Pool, query: &QueryContext) -> Result<ResolutionContext, StorageError> {
    check_deadline(query)?;

    let mut conn = pool.get_conn().map_err(map_mysql)?;
    let tx_opts = TxOpts::default()
        .set_isolation_level(Some(IsolationLevel::RepeatableRead))
        .set_with_consistent_snapshot(true)
        .set_access_mode(Some(AccessMode::ReadOnly));
    let mut tx = conn.start_transaction(tx_opts).map_err(map_mysql)?;

    let domains = fetch_domains(&mut tx, &query.qname)?;
    let Some(zone) = select_zone(domains, &query.qname, query.qtype)? else {
        return Ok(ResolutionContext::NotAuthoritative);
    };

    let candidates = candidate_names(&zone.apex, &query.qname);
    let rows = fetch_records(&mut tx, zone.id, &candidates)?;
    let mut nodes = BTreeMap::new();
    let mut ent_names = BTreeSet::new();
    for row in rows {
        insert_row(&mut nodes, &mut ent_names, row, &zone.apex)?;
    }

    // PowerDNS data should be rectified, but the reference adapter must not
    // emit a false negative for unrectified zones. Check each absent ancestor
    // (including QNAME) for descendants and treat it as an ENT.
    for suffix in query
        .qname
        .iter_suffixes()
        .filter(|suffix| suffix.ends_with(&zone.apex))
    {
        let name = suffix.to_vec();
        if name != zone.apex
            && !nodes.contains_key(&name)
            && !ent_names.contains(&name)
            && has_descendant(&mut tx, zone.id, &name)?
        {
            ent_names.insert(name);
        }
    }

    let mut cuts = BTreeMap::new();
    let mut dnames = BTreeMap::new();
    for (name, node) in &nodes {
        if name == &zone.apex {
            continue;
        }
        for rrset in &node.rrsets {
            match rrset.rtype() {
                Rtype::NS if name.ends_with(&zone.apex) => {
                    cuts.insert(name.clone(), rrset.clone());
                }
                Rtype::DNAME => {
                    dnames.insert(name.clone(), rrset.clone());
                }
                _ => {}
            }
        }
    }

    let mut glue_targets = BTreeSet::new();
    for (owner, ns) in &cuts {
        for data in &ns.data {
            if let Rdata::Ns(record) = data {
                let target = record.nsdname();
                if target.ends_with(owner) {
                    glue_targets.insert(target.clone());
                }
            }
        }
    }
    if !glue_targets.is_empty() {
        let names: Vec<String> = glue_targets.iter().map(name_to_db).collect();
        for row in fetch_records(&mut tx, zone.id, &names)? {
            insert_row(&mut nodes, &mut ent_names, row, &zone.apex)?;
        }
    }

    let apex_node = nodes.get(&zone.apex).ok_or_else(|| {
        StorageError::InvalidData(format!("missing apex records for {}", zone.apex))
    })?;
    let soa = apex_node
        .rrset(Rtype::SOA)
        .cloned()
        .ok_or_else(|| StorageError::InvalidData(format!("missing SOA for {}", zone.apex)))?;

    let mut dnssec_nodes = BTreeMap::new();
    let mut dnssec_ents = BTreeSet::new();
    for row in fetch_dnssec_records(&mut tx, zone.id)? {
        insert_row(&mut dnssec_nodes, &mut dnssec_ents, row, &zone.apex)?;
    }
    let dnssec = DnssecData::from_nodes(&dnssec_nodes);
    let apex_signed = apex_node.rrsets.iter().any(|rrset| {
        matches!(
            rrset.rtype(),
            Rtype::RRSIG | Rtype::NSEC | Rtype::NSEC3 | Rtype::NSEC3PARAM | Rtype::DNSKEY
        )
    });
    let dnssec_mode = if dnssec.signed || apex_signed {
        DnssecMode::PreSigned
    } else {
        DnssecMode::Unsigned
    };

    let mut facts = compute_name_facts(
        &zone.apex,
        &query.qname,
        query.qtype,
        &nodes,
        &cuts,
        &dnames,
        &ent_names,
    );
    if dnssec_mode == DnssecMode::PreSigned {
        facts.denial_candidates = dnssec.select(&zone.apex, &query.qname, query.qtype, &facts)?;
    }
    check_deadline(query)?;

    let context = ZoneContext {
        id: zone.id,
        apex: zone.apex,
        soa,
        dnssec_mode,
    };
    Ok(ResolutionContext::Authoritative(context, facts))
}

fn candidate_zone_names(qname: &Name) -> Vec<String> {
    qname
        .iter_suffixes()
        .map(|suffix| name_to_db(&suffix.to_vec()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn fetch_domains<Q: Queryable + ?Sized>(
    queryable: &mut Q,
    qname: &Name,
) -> Result<Vec<(i64, String)>, StorageError> {
    let names = candidate_zone_names(qname);
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = vec!["?"; names.len()].join(",");
    let sql = format!("SELECT id, name FROM domains WHERE name IN ({placeholders})");
    let params = Params::Positional(names.into_iter().map(Value::from).collect());
    queryable
        .exec_map(sql, params, |(id, name)| (id, name))
        .map_err(map_mysql)
}

fn select_zone(
    domains: Vec<(i64, String)>,
    qname: &Name,
    qtype: Rtype,
) -> Result<Option<DbZone>, StorageError> {
    let mut zones = Vec::with_capacity(domains.len());
    for (id, name) in domains {
        zones.push(DbZone {
            id,
            apex: parse_db_name(&name)?,
        });
    }

    let longest = zones
        .iter()
        .filter(|zone| qname.ends_with(&zone.apex))
        .max_by_key(|zone| zone.apex.label_count());

    if qtype == Rtype::DS {
        let parent = zones
            .iter()
            .filter(|zone| zone.apex != *qname && qname.ends_with(&zone.apex))
            .max_by_key(|zone| zone.apex.label_count());
        if let Some(parent) = parent {
            return Ok(Some(DbZone {
                id: parent.id,
                apex: parent.apex.clone(),
            }));
        }
    }

    Ok(longest.map(|zone| DbZone {
        id: zone.id,
        apex: zone.apex.clone(),
    }))
}

fn candidate_names(apex: &Name, qname: &Name) -> Vec<String> {
    let mut names = BTreeSet::new();
    for suffix in qname
        .iter_suffixes()
        .filter(|suffix| suffix.ends_with(apex))
    {
        let name = suffix.to_vec();
        names.insert(name_to_db(&name));
        if let Ok(wildcard) = Name::from_str(&format!("*.{}", name)) {
            names.insert(name_to_db(&wildcard));
        }
    }
    names.into_iter().collect()
}

fn fetch_records<Q: Queryable + ?Sized>(
    queryable: &mut Q,
    domain_id: i64,
    names: &[String],
) -> Result<Vec<DbRow>, StorageError> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    let placeholders = vec!["?"; names.len()].join(",");
    let sql = format!(
        "SELECT name, `type`, content, ttl, prio FROM records \
         WHERE domain_id=? AND COALESCE(disabled,0)=0 AND name IN ({placeholders})"
    );
    let mut params = Vec::with_capacity(names.len() + 1);
    params.push(Value::from(domain_id));
    for name in names {
        params.push(Value::from(name.clone()));
    }
    let rows: Vec<RawRow> = queryable
        .exec_map(sql, Params::Positional(params), |row| row)
        .map_err(map_mysql)?;
    Ok(rows
        .into_iter()
        .map(|(name, rtype, content, ttl, prio)| DbRow {
            name,
            rtype,
            content,
            ttl,
            prio,
        })
        .collect())
}

fn fetch_dnssec_records<Q: Queryable + ?Sized>(
    queryable: &mut Q,
    domain_id: i64,
) -> Result<Vec<DbRow>, StorageError> {
    let sql = "SELECT name, `type`, content, ttl, prio FROM records \
               WHERE domain_id=? AND COALESCE(disabled,0)=0 \
               AND `type` IN ('RRSIG','NSEC','NSEC3','NSEC3PARAM','DNSKEY','DS')";
    let rows: Vec<RawRow> = queryable
        .exec_map(sql, (domain_id,), |row| row)
        .map_err(map_mysql)?;
    Ok(rows
        .into_iter()
        .map(|(name, rtype, content, ttl, prio)| DbRow {
            name,
            rtype,
            content,
            ttl,
            prio,
        })
        .collect())
}

fn has_descendant<Q: Queryable + ?Sized>(
    queryable: &mut Q,
    domain_id: i64,
    qname: &Name,
) -> Result<bool, StorageError> {
    let prefix = reverse_name(&name_to_db(qname));
    let mut pattern = escape_like(&prefix);
    if !prefix.is_empty() {
        pattern.push('.');
    }
    pattern.push('%');
    let sql = "SELECT 1 FROM records FORCE INDEX (domain_id_name_reversed) \
               WHERE domain_id=? AND COALESCE(disabled,0)=0 \
               AND name_reversed LIKE ? ESCAPE '!' LIMIT 1";
    let indexed: Result<Option<(u8,)>, mysql::Error> =
        queryable.exec_first(sql, (domain_id, pattern));
    match indexed {
        Ok(found) => Ok(found.is_some()),
        Err(mysql::Error::MySqlError(err)) if err.code == 1054 || err.code == 1176 => {
            let legacy_pattern = format!("%.{}", escape_like(&name_to_db(qname)));
            let legacy_sql = "SELECT 1 FROM records \
                              WHERE domain_id=? AND COALESCE(disabled,0)=0 \
                              AND name LIKE ? ESCAPE '!' LIMIT 1";
            let found: Option<(u8,)> = queryable
                .exec_first(legacy_sql, (domain_id, legacy_pattern))
                .map_err(map_mysql)?;
            Ok(found.is_some())
        }
        Err(err) => Err(map_mysql(err)),
    }
}

fn reverse_name(name: &str) -> String {
    name.chars().rev().collect()
}

fn insert_row(
    nodes: &mut BTreeMap<Name, Node>,
    ent_names: &mut BTreeSet<Name>,
    row: DbRow,
    apex: &Name,
) -> Result<(), StorageError> {
    let owner = parse_db_name(&row.name)?;
    let Some(rtype) = row.rtype else {
        ent_names.insert(owner);
        return Ok(());
    };
    if rtype.trim().is_empty() {
        return Err(StorageError::InvalidData(format!(
            "empty type string for {}",
            row.name
        )));
    }
    let rtype = Rtype::from_str(rtype.trim())
        .map_err(|_| StorageError::InvalidData(format!("unknown record type {:?}", row.name)))?;
    let ttl = u32::try_from(row.ttl).map_err(|_| {
        StorageError::InvalidData(format!("invalid TTL {} for {}", row.ttl, row.name))
    })?;
    let content = row.content.unwrap_or_default();
    let content = apply_priority(rtype, content, row.prio);
    let record = parse_record_content(&owner, Ttl::from_secs(ttl), rtype, &content, apex)?;
    add_record(nodes, record)
}

fn add_record(nodes: &mut BTreeMap<Name, Node>, record: crate::Record) -> Result<(), StorageError> {
    let owner = record.owner().clone();
    let ttl = record.ttl();
    let data = record.into_data();
    let rtype = data.rtype();
    let node = nodes.entry(owner.clone()).or_default();
    if let Some(existing) = node.rrsets.iter_mut().find(|rrset| rrset.rtype() == rtype) {
        if existing.ttl != ttl {
            return Err(StorageError::InvalidData(format!(
                "inconsistent TTL for {owner} {rtype}"
            )));
        }
        existing.data.push(data);
    } else {
        node.rrsets.push(Rrset::new(owner, ttl, vec![data])?);
    }
    Ok(())
}

/// PowerDNS stores MX/SRV priority in the `prio` column and the remainder in
/// `content`. Every other type keeps the full textual RDATA in `content`.
fn apply_priority(rtype: Rtype, content: String, prio: i64) -> String {
    if matches!(rtype, Rtype::MX | Rtype::SRV) {
        format!("{prio} {content}")
    } else {
        content
    }
}

fn name_to_db(name: &Name) -> String {
    name.to_string().trim_end_matches('.').to_ascii_lowercase()
}

fn escape_like(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(ch, '!' | '%' | '_') {
            escaped.push('!');
        }
        escaped.push(ch);
    }
    escaped
}

fn check_deadline(query: &QueryContext) -> Result<(), StorageError> {
    if query
        .deadline
        .is_some_and(|deadline| Instant::now() >= deadline)
    {
        Err(StorageError::Timeout)
    } else {
        Ok(())
    }
}

fn map_mysql(err: mysql::Error) -> StorageError {
    StorageError::Backend(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MemoryStorage, MemoryZone};
    use std::time::{Duration, Instant};

    const PARENT_ZONE: &str = r#"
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
delegated.example.com. 3600 IN NS ns.delegated.example.com.
ns.delegated.example.com. 3600 IN A 192.0.2.55
dname.example.com.   300 IN DNAME target.example.net.
"#;

    const CHILD_ZONE: &str = r#"
child.example.com.    3600 IN SOA ns.child.example.com. hostmaster.child.example.com. 1 7200 3600 1209600 300
child.example.com.    3600 IN NS  ns.child.example.com.
ns.child.example.com. 3600 IN A   192.0.2.54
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

    #[test]
    fn candidate_zone_names_cover_suffixes() {
        let qname = Name::from_str("www.Child.Example.COM.").unwrap();
        let names = candidate_zone_names(&qname);
        for expected in [
            "www.child.example.com",
            "child.example.com",
            "example.com",
            "com",
        ] {
            assert!(names.iter().any(|name| name == expected), "{names:?}");
        }
    }

    #[test]
    fn reverse_name_matches_suffix_prefix() {
        assert_eq!(reverse_name("a.example.com"), "moc.elpmaxe.a");
        assert_eq!(reverse_name(""), "");
    }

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
        let signed_nsec3 = MemoryZone::from_zonefile(
            4,
            Name::from_str("nsec3.example.").unwrap(),
            SIGNED_NSEC3_ZONE,
        )
        .unwrap();
        MemoryStorage::new(vec![parent, child, signed, signed_nsec3])
    }

    #[tokio::test]
    async fn differential_memory_vs_sql() {
        let Ok(url) = std::env::var("TEST_MYSQL_URL") else {
            eprintln!("TEST_MYSQL_URL not set; skipping SQL differential");
            return;
        };
        let pool = Pool::new(url.as_str()).unwrap();
        setup(&pool).unwrap();

        let sql = SqlStorage::from_pool(pool);
        let memory = memory();
        let cases = [
            ("www.example.com.", Rtype::A),
            ("www.example.com.", Rtype::MX),
            ("missing.example.com.", Rtype::A),
            ("ent.example.com.", Rtype::A),
            ("foo.wild.example.com.", Rtype::A),
            ("www.child.example.com.", Rtype::A),
            ("www.delegated.example.com.", Rtype::A),
            ("child.example.com.", Rtype::DS),
            ("host.dname.example.com.", Rtype::A),
            ("alias.example.com.", Rtype::A),
            ("deep.ent.example.com.", Rtype::A),
            ("www.signed.example.", Rtype::A),
            ("www.signed.example.", Rtype::AAAA),
            ("missing.signed.example.", Rtype::A),
            ("www.nsec3.example.", Rtype::A),
            ("www.nsec3.example.", Rtype::AAAA),
            ("missing.nsec3.example.", Rtype::A),
        ];

        for (name, rtype) in cases {
            for dnssec_ok in [false, true] {
                let query = QueryContext::new(
                    Name::from_str(name).unwrap(),
                    rtype,
                    domain::base::iana::Class::IN,
                    dnssec_ok,
                    Some(Instant::now() + Duration::from_secs(5)),
                );
                let expected = memory.resolve_context(&query).await.unwrap();
                let actual = sql.resolve_context(&query).await.unwrap();
                assert_eq!(
                    normalize(expected),
                    normalize(actual),
                    "differential mismatch for {name} {rtype} do={dnssec_ok}"
                );
            }
        }
    }

    struct DropDatabase {
        pool: Pool,
        name: String,
    }

    impl Drop for DropDatabase {
        fn drop(&mut self) {
            if let Ok(mut conn) = self.pool.get_conn() {
                let _ = conn.query_drop(format!("DROP DATABASE IF EXISTS `{}`", self.name));
            }
        }
    }

    #[tokio::test]
    async fn legacy_schema_fallback_matches_memory() {
        let Ok(url) = std::env::var("TEST_MYSQL_URL") else {
            eprintln!("TEST_MYSQL_URL not set; skipping SQL legacy fallback test");
            return;
        };
        let opts = mysql::Opts::from_url(&url).unwrap();
        let base_pool =
            Pool::new(mysql::OptsBuilder::from_opts(opts.clone()).db_name::<String>(None)).unwrap();
        let legacy_db = "pdns_legacy_fallback_test";
        {
            let mut conn = base_pool.get_conn().unwrap();
            conn.query_drop(format!("DROP DATABASE IF EXISTS `{legacy_db}`"))
                .unwrap();
            conn.query_drop(format!("CREATE DATABASE `{legacy_db}`"))
                .unwrap();
        }

        // Declared before the legacy pool so the database is dropped after the
        // adapter connections close, even if an assertion panics.
        let _cleanup = DropDatabase {
            pool: base_pool.clone(),
            name: legacy_db.to_string(),
        };
        let pool =
            Pool::new(mysql::OptsBuilder::from_opts(opts).db_name(Some(legacy_db.to_string())))
                .unwrap();
        setup_legacy(&pool).unwrap();
        let sql = SqlStorage::from_pool(pool);
        let memory = memory();

        for (name, rtype) in [
            ("ent.example.com.", Rtype::A),
            ("missing.example.com.", Rtype::A),
            ("deep.ent.example.com.", Rtype::A),
        ] {
            let query = QueryContext::new(
                Name::from_str(name).unwrap(),
                rtype,
                domain::base::iana::Class::IN,
                false,
                Some(Instant::now() + Duration::from_secs(5)),
            );
            let expected = memory.resolve_context(&query).await.unwrap();
            let actual = sql.resolve_context(&query).await.unwrap();
            assert_eq!(
                normalize(expected),
                normalize(actual),
                "legacy schema differential mismatch for {name} {rtype}"
            );
        }
    }

    fn setup(pool: &Pool) -> Result<(), StorageError> {
        let mut conn = pool.get_conn().map_err(map_mysql)?;
        conn.query_drop("DROP TABLE IF EXISTS records")
            .map_err(map_mysql)?;
        conn.query_drop("DROP TABLE IF EXISTS domains")
            .map_err(map_mysql)?;
        conn.query_drop(
            "CREATE TABLE domains (\
                id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,\
                name VARCHAR(255) NOT NULL,\
                INDEX name_index (name)\
             ) ENGINE=InnoDB",
        )
        .map_err(map_mysql)?;
        conn.query_drop(
            "CREATE TABLE records (\
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,\
                domain_id INT NOT NULL,\
                name VARCHAR(255) NOT NULL,\
                `type` VARCHAR(10) NULL,\
                content TEXT NULL,\
                ttl INT NOT NULL,\
                prio INT NOT NULL DEFAULT 0,\
                disabled TINYINT NOT NULL DEFAULT 0,\
                ordername VARCHAR(255) NULL,\
                auth TINYINT NOT NULL DEFAULT 1,\
                name_reversed VARCHAR(255) \
                    GENERATED ALWAYS AS (REVERSE(name)) STORED,\
                INDEX name_index (name),\
                INDEX domain_id (domain_id),\
                INDEX domain_id_name_reversed (domain_id, name_reversed)\
             ) ENGINE=InnoDB",
        )
        .map_err(map_mysql)?;
        conn.exec_drop(
            "INSERT INTO domains (id, name) VALUES (?, ?)",
            (1, "example.com"),
        )
        .map_err(map_mysql)?;
        conn.exec_drop(
            "INSERT INTO domains (id, name) VALUES (?, ?)",
            (2, "child.example.com"),
        )
        .map_err(map_mysql)?;
        conn.exec_drop(
            "INSERT INTO domains (id, name) VALUES (?, ?)",
            (3, "signed.example"),
        )
        .map_err(map_mysql)?;
        conn.exec_drop(
            "INSERT INTO domains (id, name) VALUES (?, ?)",
            (4, "nsec3.example"),
        )
        .map_err(map_mysql)?;

        let parent =
            MemoryZone::from_zonefile(1, Name::from_str("example.com.").unwrap(), PARENT_ZONE)
                .unwrap();
        let child =
            MemoryZone::from_zonefile(2, Name::from_str("child.example.com.").unwrap(), CHILD_ZONE)
                .unwrap();
        let signed =
            MemoryZone::from_zonefile(3, Name::from_str("signed.example.").unwrap(), SIGNED_ZONE)
                .unwrap();
        let signed_nsec3 = MemoryZone::from_zonefile(
            4,
            Name::from_str("nsec3.example.").unwrap(),
            SIGNED_NSEC3_ZONE,
        )
        .unwrap();
        seed_zone(&mut conn, 1, &parent)?;
        seed_zone(&mut conn, 2, &child)?;
        seed_zone(&mut conn, 3, &signed)?;
        seed_zone(&mut conn, 4, &signed_nsec3)?;
        Ok(())
    }

    // Legacy PowerDNS schema without the ADR 0007 generated column/index. The
    // adapter must fall back to the domain_id descendant query.
    fn setup_legacy(pool: &Pool) -> Result<(), StorageError> {
        let mut conn = pool.get_conn().map_err(map_mysql)?;
        conn.query_drop("DROP TABLE IF EXISTS records")
            .map_err(map_mysql)?;
        conn.query_drop("DROP TABLE IF EXISTS domains")
            .map_err(map_mysql)?;
        conn.query_drop(
            "CREATE TABLE domains (\
                id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,\
                name VARCHAR(255) NOT NULL,\
                INDEX name_index (name)\
             ) ENGINE=InnoDB",
        )
        .map_err(map_mysql)?;
        conn.query_drop(
            "CREATE TABLE records (\
                id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,\
                domain_id INT NOT NULL,\
                name VARCHAR(255) NOT NULL,\
                `type` VARCHAR(10) NULL,\
                content TEXT NULL,\
                ttl INT NOT NULL,\
                prio INT NOT NULL DEFAULT 0,\
                disabled TINYINT NOT NULL DEFAULT 0,\
                ordername VARCHAR(255) NULL,\
                auth TINYINT NOT NULL DEFAULT 1,\
                INDEX name_index (name),\
                INDEX domain_id (domain_id)\
             ) ENGINE=InnoDB",
        )
        .map_err(map_mysql)?;
        conn.exec_drop(
            "INSERT INTO domains (id, name) VALUES (?, ?)",
            (1, "example.com"),
        )
        .map_err(map_mysql)?;
        conn.exec_drop(
            "INSERT INTO domains (id, name) VALUES (?, ?)",
            (2, "child.example.com"),
        )
        .map_err(map_mysql)?;

        let parent =
            MemoryZone::from_zonefile(1, Name::from_str("example.com.").unwrap(), PARENT_ZONE)
                .unwrap();
        let child =
            MemoryZone::from_zonefile(2, Name::from_str("child.example.com.").unwrap(), CHILD_ZONE)
                .unwrap();
        seed_zone(&mut conn, 1, &parent)?;
        seed_zone(&mut conn, 2, &child)?;
        Ok(())
    }

    fn seed_zone<Q: Queryable + ?Sized>(
        queryable: &mut Q,
        domain_id: i64,
        zone: &MemoryZone,
    ) -> Result<(), StorageError> {
        for (name, node) in &zone.nodes {
            for rrset in &node.rrsets {
                for data in &rrset.data {
                    let (prio, content) = split_priority(rrset.rtype(), &data.to_string());
                    queryable
                        .exec_drop(
                            "INSERT INTO records \
                             (domain_id, name, `type`, content, ttl, prio, disabled, auth) \
                             VALUES (?, ?, ?, ?, ?, ?, 0, 1)",
                            (
                                domain_id,
                                name_to_db(name),
                                rrset.rtype().to_string(),
                                content,
                                rrset.ttl.as_secs(),
                                prio,
                            ),
                        )
                        .map_err(map_mysql)?;
                }
            }
        }
        Ok(())
    }

    fn split_priority(rtype: Rtype, content: &str) -> (u32, String) {
        if matches!(rtype, Rtype::MX | Rtype::SRV) {
            if let Some((prio, rest)) = content.split_once(' ') {
                if let Ok(prio) = prio.parse() {
                    return (prio, rest.to_string());
                }
            }
        }
        (0, content.to_string())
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
}

//! MySQL 8.4 integration tests for the P7 snapshot control plane.
//!
//! These tests are skipped unless `TEST_MYSQL_URL` is set. They create and drop
//! their own disposable databases and never touch the compose stack database.
#![cfg(feature = "sql")]

use std::str::FromStr;
use std::sync::{Arc, Barrier};
use std::thread;

use auth_storage::{Name, Rtype};
use mysql::prelude::Queryable;
use mysql::{Conn, Opts, OptsBuilder, Pool};
use name_index::{Generation, IndexLookup, IndexPolicy, NameIndex};

use p7_cdc::publish::Publisher;
use p7_cdc::row::BuildBounds;
use p7_cdc::schema::load_schema;
use p7_cdc::{SnapshotBuilder, SnapshotMetadata};

const SCHEMA_SQL: &str = include_str!("../../../deploy/mysql/init/01-schema.sql");
const REVERSED_SQL: &str = include_str!("../../../deploy/mysql/init/03-p4-name-reversed.sql");

struct TestDatabase {
    base_pool: Pool,
    name: String,
    opts: Opts,
}

impl TestDatabase {
    fn create(test_name: &str) -> Option<Self> {
        let url = std::env::var("TEST_MYSQL_URL").ok()?;
        let opts = Opts::from_url(&url).expect("TEST_MYSQL_URL is not a valid MySQL URL");
        let base_opts = OptsBuilder::from_opts(opts.clone()).db_name::<String>(None);
        let base_pool = Pool::new(base_opts).expect("connect to TEST_MYSQL_URL");
        let name = format!("p7_cdc_{}_{}", test_name, std::process::id());

        let mut conn = base_pool.get_conn().expect("base connection");
        conn.query_drop(format!("DROP DATABASE IF EXISTS `{name}`"))
            .expect("drop old test database");
        conn.query_drop(format!("CREATE DATABASE `{name}` CHARACTER SET utf8mb4"))
            .expect("create test database");

        let opts: Opts = OptsBuilder::from_opts(opts)
            .db_name(Some(name.clone()))
            .into();
        Some(Self {
            base_pool,
            name,
            opts,
        })
    }

    fn conn(&self) -> Conn {
        Conn::new(self.opts.clone()).expect("connect to test database")
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        if let Ok(mut conn) = self.base_pool.get_conn() {
            let _ = conn.query_drop(format!("DROP DATABASE IF EXISTS `{}`", self.name));
        }
    }
}

fn apply_script(conn: &mut Conn, script: &str) {
    let script = script
        .lines()
        .filter(|line| !line.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n");
    for statement in script.split(';') {
        let statement = statement.trim();
        if !statement.is_empty() {
            conn.query_drop(statement)
                .unwrap_or_else(|err| panic!("failed to apply {statement:?}: {err}"));
        }
    }
}

fn setup(conn: &mut Conn) {
    apply_script(conn, SCHEMA_SQL);
    apply_script(conn, REVERSED_SQL);
    conn.query_drop("INSERT INTO domains (id, name, type) VALUES (1, 'example.com', 'NATIVE')")
        .unwrap();
    conn.query_drop(
        "INSERT INTO records \
         (domain_id, name, `type`, content, ttl, prio, disabled, auth) VALUES \
         (1, 'example.com', 'SOA', 'ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300', 3600, 0, 0, 1), \
         (1, 'example.com', 'NS', 'ns1.example.com.', 3600, 0, 0, 1), \
         (1, 'ns1.example.com', 'A', '192.0.2.53', 3600, 0, 0, 1), \
         (1, 'www.example.com', 'A', '192.0.2.1', 300, 0, 0, 1), \
         (1, 'mail.example.com', 'MX', 'mail.example.com.', 300, 10, 0, 1), \
         (1, '_sip._tcp.example.com', 'SRV', '5 443 target.example.com.', 300, 20, 0, 1), \
         (1, 'ent.example.com', NULL, NULL, NULL, 0, 0, 1), \
         (1, 'disabled.example.com', 'A', '192.0.2.2', 300, 0, 1, 1), \
         (1, 'ns2.example.com', 'A', '192.0.2.54', 300, 0, 0, 0)",
    )
    .unwrap();
}

fn has_node(zone: &auth_storage::ZoneSnapshot, name: &str) -> bool {
    zone.iter_nodes()
        .any(|(owner, _)| owner.to_string() == name)
}

fn has_ent(zone: &auth_storage::ZoneSnapshot, name: &str) -> bool {
    zone.iter_ents().any(|owner| owner.to_string() == name)
}

fn rrset_text(zone: &auth_storage::ZoneSnapshot, name: &str, rtype: Rtype) -> Option<String> {
    zone.iter_nodes().find_map(|(owner, rrsets)| {
        if owner.to_string() != name {
            return None;
        }
        rrsets
            .iter()
            .find(|rrset| rrset.rtype() == rtype)
            .map(|rrset| rrset.data[0].to_string())
    })
}

#[test]
fn snapshot_capture_conversion_and_publication_metadata() {
    let Some(database) = TestDatabase::create("snapshot") else {
        eprintln!("TEST_MYSQL_URL not set; skipping P7 snapshot integration test");
        return;
    };
    let mut conn = database.conn();
    setup(&mut conn);

    let builder = SnapshotBuilder::from_opts(database.opts.clone());
    let built = builder.build(Generation(1)).expect("build snapshot");

    assert_eq!(built.metadata.generation, Generation(1));
    assert_eq!(built.metadata.source.database, database.name);
    assert!(!built.metadata.source.server_uuid.is_empty());
    assert_eq!(
        &built.metadata.schema_fingerprint,
        built.schema.fingerprint()
    );
    assert!(built.schema.has_name_reversed_column());
    assert!(built.schema.has_reversed_index());
    assert!(built.metadata.built_at >= built.metadata.build_started_at);

    assert_eq!(built.zones.len(), 1);
    let zone = &built.zones[0];
    assert_eq!(zone.context().id, 1);
    assert!(has_node(zone, "www.example.com"));
    assert!(has_ent(zone, "ent.example.com"));
    assert!(!has_node(zone, "disabled.example.com"));
    assert!(has_node(zone, "ns2.example.com"), "auth=0 glue is retained");
    assert!(
        rrset_text(zone, "mail.example.com", Rtype::MX)
            .unwrap()
            .starts_with("10 "),
        "MX priority is recombined from records.prio"
    );
    assert!(
        rrset_text(zone, "_sip._tcp.example.com", Rtype::SRV)
            .unwrap()
            .starts_with("20 "),
        "SRV priority is recombined from records.prio"
    );

    // Disabled rows stay in the bounded row set so CDC can observe a later
    // enabled/disabled update; assembly excludes them from serving data.
    assert!(built
        .rows
        .records
        .iter()
        .any(|record| record.name.as_deref() == Some("disabled.example.com")));

    let state = built.clone().into_state().expect("seed CDC state");
    assert!(state.is_active());
    assert_eq!(state.applied_gtid(), &built.metadata.p0_gtid);

    let current = builder.capture_gtid().expect("capture current GTID");
    assert!(
        current.covers(&built.metadata.p0_gtid),
        "the captured position must not regress"
    );

    let fingerprint = built.schema.fingerprint().clone();
    let source = built.metadata.source.clone();
    let p0 = built.metadata.p0_gtid.clone();
    built
        .metadata
        .validate_restart(&source, &fingerprint)
        .expect("restart validation");
    let wrong = p7_cdc::SchemaFingerprint::parse("ffffffffffffffffffffffffffffffff").unwrap();
    assert!(built.metadata.validate_restart(&source, &wrong).is_err());

    // Without a live CDC transport the candidate is offered at P0 only. A real
    // follow-up transport must advance applied_gtid to the post-build target.
    let candidate = built.with_target(p0.clone()).unwrap().into_candidate();
    let mut publisher = Publisher::new(IndexPolicy::FallbackOnMiss);
    let generation = publisher
        .publish_from_state(&state, candidate, &fingerprint)
        .expect("publish P0-covered candidate");
    assert_eq!(generation, Generation(1));
    assert_eq!(publisher.current_metadata().unwrap().target_gtid, Some(p0));
    assert!(matches!(
        publisher
            .index()
            .lookup(&Name::from_str("www.example.com.").unwrap(), Rtype::A),
        IndexLookup::Hit(_)
    ));

    // The metadata record is the intended restart/resync key.
    let record = publisher.current_metadata().unwrap().to_record();
    let decoded = SnapshotMetadata::from_record(&record).unwrap();
    decoded.validate_restart(&source, &fingerprint).unwrap();
}

#[test]
fn consistent_snapshot_ignores_concurrent_commit() {
    let Some(database) = TestDatabase::create("consistency") else {
        eprintln!("TEST_MYSQL_URL not set; skipping P7 consistency integration test");
        return;
    };
    let mut conn = database.conn();
    setup(&mut conn);

    let start = Arc::new(Barrier::new(2));
    let done = Arc::new(Barrier::new(2));
    let writer_opts = database.opts.clone();
    let writer_start = Arc::clone(&start);
    let writer_done = Arc::clone(&done);
    let writer = thread::spawn(move || {
        let mut writer = Conn::new(writer_opts).expect("writer connection");
        writer_start.wait();
        writer
            .query_drop(
                "INSERT INTO records \
                 (domain_id, name, `type`, content, ttl, prio, disabled, auth) \
                 VALUES (1, 'concurrent.example.com', 'A', '192.0.2.99', 300, 0, 0, 1)",
            )
            .expect("concurrent insert");
        writer_done.wait();
    });

    let hook_start = Arc::clone(&start);
    let hook_done = Arc::clone(&done);
    let builder = SnapshotBuilder::from_opts(database.opts.clone())
        .with_bounds(BuildBounds::default())
        .with_snapshot_open_hook(move || {
            hook_start.wait();
            hook_done.wait();
        });
    let built = builder.build(Generation(1)).expect("build snapshot");
    writer.join().expect("writer thread");

    assert!(
        !has_node(&built.zones[0], "concurrent.example.com"),
        "the snapshot read view must not see a commit after it opened"
    );

    let after = SnapshotBuilder::from_opts(database.opts.clone())
        .build(Generation(2))
        .expect("second snapshot");
    assert!(
        has_node(&after.zones[0], "concurrent.example.com"),
        "a later snapshot must see the committed row"
    );
    assert_eq!(
        after.schema.fingerprint(),
        built.schema.fingerprint(),
        "DML does not change the schema fingerprint"
    );
}

#[test]
fn ddl_changes_schema_fingerprint() {
    let Some(database) = TestDatabase::create("fingerprint") else {
        eprintln!("TEST_MYSQL_URL not set; skipping P7 fingerprint integration test");
        return;
    };
    let mut conn = database.conn();
    apply_script(&mut conn, SCHEMA_SQL);
    apply_script(&mut conn, REVERSED_SQL);

    let first = load_schema(&mut conn, &database.name).expect("load schema");
    assert!(first.has_name_reversed_column());
    assert!(first.has_reversed_index());
    first.validate_powerdns().unwrap();

    conn.query_drop("ALTER TABLE records ADD COLUMN p7_cdc_marker INT NULL")
        .unwrap();
    let second = load_schema(&mut conn, &database.name).expect("load changed schema");
    assert_ne!(first.fingerprint(), second.fingerprint());
    assert_ne!(first, second);
    second.validate_powerdns().unwrap();

    conn.query_drop("ALTER TABLE records DROP COLUMN p7_cdc_marker")
        .unwrap();
    let restored = load_schema(&mut conn, &database.name).expect("load restored schema");
    assert_eq!(first.fingerprint(), restored.fingerprint());
}

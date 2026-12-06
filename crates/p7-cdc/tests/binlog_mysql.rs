//! MySQL 8.4 integration test for the P7 binlog transport.
//!
//! This test is skipped unless all of these are set:
//!
//! - `TEST_MYSQL_URL` — a root/privileged URL on a disposable 8.4.13 server
//!   configured with `log_bin=ON`, `binlog_format=ROW`,
//!   `binlog_row_image=FULL`, `gtid_mode=ON`, and
//!   `enforce_gtid_consistency=ON`.
//! - `TEST_MYSQLBINLOG` — path to a matching `mysqlbinlog` client.
//! - `TEST_BINLOG_DIR` — writable directory shared with that client.
//!
//! `tools/test-binlog.sh` provisions a disposable source and helper container
//! and runs this test. The test creates and drops its own database.
#![cfg(feature = "binlog")]

use std::path::PathBuf;

use mysql::prelude::Queryable;
use mysql::{Conn, Opts, OptsBuilder};
use name_index::Generation;

use p7_cdc::binlog::{MysqlbinlogConfig, MysqlbinlogSource};
use p7_cdc::events::CdcEvent;
use p7_cdc::gtid::GtidSet;
use p7_cdc::row::{BuildBounds, StoredRecord};
use p7_cdc::schema::TableName;
use p7_cdc::{BinlogSource, CdcState, SnapshotBuilder};

const SCHEMA_SQL: &str = include_str!("../../../deploy/mysql/init/01-schema.sql");
const REVERSED_SQL: &str = include_str!("../../../deploy/mysql/init/03-p4-name-reversed.sql");

struct TestEnv {
    base_opts: Opts,
    mysqlbinlog: PathBuf,
    binlog_dir: PathBuf,
    database: String,
}

impl TestEnv {
    fn from_env() -> Option<Self> {
        let url = std::env::var("TEST_MYSQL_URL").ok()?;
        let mysqlbinlog = std::env::var("TEST_MYSQLBINLOG").ok()?;
        let binlog_dir = std::env::var("TEST_BINLOG_DIR").ok()?;
        let base_opts = Opts::from_url(&url).expect("TEST_MYSQL_URL is not a valid MySQL URL");
        Some(Self {
            base_opts,
            mysqlbinlog: PathBuf::from(mysqlbinlog),
            binlog_dir: PathBuf::from(binlog_dir),
            database: format!("p7_binlog_{}", std::process::id()),
        })
    }

    fn base_connection(&self) -> Conn {
        let opts: Opts = OptsBuilder::from_opts(self.base_opts.clone())
            .db_name::<String>(None)
            .into();
        Conn::new(opts).expect("connect to TEST_MYSQL_URL")
    }

    fn database_opts(&self) -> Opts {
        OptsBuilder::from_opts(self.base_opts.clone())
            .db_name(Some(self.database.clone()))
            .into()
    }

    fn connection(&self) -> Conn {
        Conn::new(self.database_opts()).expect("connect to test database")
    }

    fn create_database(&self) -> Conn {
        let mut base = self.base_connection();
        base.query_drop(format!("DROP DATABASE IF EXISTS `{}`", self.database))
            .expect("drop old test database");
        base.query_drop(format!(
            "CREATE DATABASE `{}` CHARACTER SET utf8mb4",
            self.database
        ))
        .expect("create test database");
        self.connection()
    }

    fn drop_database(&self) {
        let opts: Opts = OptsBuilder::from_opts(self.base_opts.clone())
            .db_name::<String>(None)
            .into();
        if let Ok(mut base) = Conn::new(opts) {
            let _ = base.query_drop(format!("DROP DATABASE IF EXISTS `{}`", self.database));
        }
    }

    fn binlog_config(&self, start_gtid: GtidSet, source_uuid: &str) -> MysqlbinlogConfig {
        MysqlbinlogConfig::new(
            self.base_opts.get_ip_or_hostname().into_owned(),
            self.base_opts.get_tcp_port(),
            self.base_opts.get_user().unwrap_or("root"),
            self.base_opts.get_pass().unwrap_or(""),
            self.database.clone(),
            start_gtid,
            &self.binlog_dir,
        )
        .with_mysqlbinlog_path(&self.mysqlbinlog)
        .with_expected_server_uuid(source_uuid)
        .with_source_id(format!("p7-binlog-test-{}", std::process::id()))
    }
}

#[test]
fn one_shot_catchup_rows_generated_column_ddl_and_retention() {
    let Some(env) = TestEnv::from_env() else {
        eprintln!(
            "skipping P7 binlog integration test: set TEST_MYSQL_URL, TEST_MYSQLBINLOG, and TEST_BINLOG_DIR"
        );
        return;
    };
    let _cleanup = Cleanup(&env);

    let mut conn = env.create_database();
    apply_script(&mut conn, SCHEMA_SQL);
    apply_script(&mut conn, REVERSED_SQL);
    seed(&mut conn);

    let snapshot = SnapshotBuilder::from_opts(env.database_opts())
        .with_bounds(BuildBounds::default())
        .build(Generation(1))
        .expect("build P7 snapshot");
    let p0 = snapshot.metadata.p0_gtid.clone();
    let source_uuid = snapshot.metadata.source.server_uuid.clone();
    let schema = snapshot.schema.clone();

    // Transaction 1 touches both consumed tables, proving transaction grouping.
    conn.query_drop("START TRANSACTION").unwrap();
    conn.query_drop("INSERT INTO domains (id, name, type) VALUES (2, 'new.example', 'NATIVE')")
        .unwrap();
    conn.query_drop(
        "INSERT INTO records (domain_id, name, `type`, content, ttl, prio, disabled, auth) VALUES \
         (2, 'new.example', 'SOA', 'ns1.new.example. hostmaster.new.example. 1 7200 3600 1209600 300', 3600, 0, 0, 1), \
         (2, 'new.example', 'A', '192.0.2.20', 300, 0, 0, 1)",
    )
    .unwrap();
    conn.query_drop("COMMIT").unwrap();

    // Transaction 2: UPDATE.
    conn.query_drop(
        "UPDATE records SET content='192.0.2.99' \
         WHERE domain_id=1 AND name='www.example.com'",
    )
    .unwrap();

    // Transaction 3: DELETE.
    conn.query_drop("DELETE FROM records WHERE domain_id=1 AND name='delete.example.com'")
        .unwrap();

    // Transaction 4: generated column is present in the row image.
    conn.query_drop(
        "INSERT INTO records (domain_id, name, `type`, content, ttl, prio, disabled, auth) \
         VALUES (1, 'generated.example.com', 'A', '192.0.2.30', 300, 0, 0, 1)",
    )
    .unwrap();
    let generated: Option<String> = conn
        .query_first(
            "SELECT name_reversed FROM records \
             WHERE domain_id=1 AND name='generated.example.com'",
        )
        .unwrap();
    assert_eq!(
        generated.as_deref(),
        Some("moc.elpmaxe.detareneg"),
        "fixture must compute the stored generated column"
    );

    let target_before_ddl = read_gtid(&mut conn, "gtid_executed");

    // DDL is a Query event with its own GTID and no row-transaction Xid.
    conn.query_drop("ALTER TABLE records ADD COLUMN spike_ddl_marker INT NULL")
        .unwrap();
    let executed_after_ddl = read_gtid(&mut conn, "gtid_executed");
    assert!(
        executed_after_ddl.covers(&target_before_ddl),
        "DDL must advance the executed GTID set"
    );

    let config = env.binlog_config(p0.clone(), &source_uuid);
    let mut source = MysqlbinlogSource::new(config, schema).expect("create binlog source");

    let mut events = Vec::new();
    while let Some(event) = source.next_event().expect("read CDC event") {
        events.push(event);
    }
    drop(source);

    let ddl_index = events
        .iter()
        .position(|event| matches!(event, CdcEvent::Ddl(_)))
        .expect("DDL event");
    for event in &events[..ddl_index] {
        assert!(
            matches!(event, CdcEvent::Transaction { .. }),
            "unexpected event before DDL: {event:?}"
        );
    }

    let mut state = snapshot.into_state().expect("seed CDC state from snapshot");
    for event in &events[..ddl_index] {
        state.apply(event.clone()).expect("apply row transaction");
    }
    assert!(state.is_active());

    assert!(
        state.applied_gtid().covers(&target_before_ddl),
        "applied GTID {} must cover target {}",
        state.applied_gtid(),
        target_before_ddl
    );

    // Transaction grouping: the first transaction contains domains + records.
    assert!(
        events.iter().any(|event| {
            matches!(
                event,
                CdcEvent::Transaction { changes, .. }
                    if changes.iter().any(|change| change.table() == TableName::Domains)
                        && changes.iter().any(|change| change.table() == TableName::Records)
            )
        }),
        "expected a transaction touching both domains and records"
    );

    assert!(state.domains().any(|domain| domain.id == 2));
    let www = stored_record(&state, "www.example.com").expect("updated record");
    assert_eq!(www.content.as_deref(), Some("192.0.2.99"));
    assert!(
        stored_record(&state, "delete.example.com").is_none(),
        "DELETE must remove the record"
    );
    assert!(
        stored_record(&state, "generated.example.com").is_some(),
        "generated-column row must decode"
    );

    let zones = state.snapshots().expect("materialize zones before DDL");
    assert!(zones.iter().any(|zone| zone
        .iter_nodes()
        .any(|(name, _)| name.to_string() == "generated.example.com")));

    let ddl = &events[ddl_index];
    let CdcEvent::Ddl(ddl) = ddl else {
        unreachable!()
    };
    assert!(ddl.statement.to_ascii_lowercase().contains("alter table"));
    assert!(ddl.statement.contains("spike_ddl_marker"));
    assert_eq!(ddl.schema.as_deref(), Some(env.database.as_str()));
    state.apply(events[ddl_index].clone()).expect("apply DDL");
    assert!(!state.is_active(), "DDL must invalidate the generation");

    // Retention loss: purge the P0 range and require an explicit Gap, never a
    // resume from a partial set.
    conn.query_drop("FLUSH BINARY LOGS").unwrap();
    let current = current_binlog_file(&mut conn);
    conn.query_drop(format!("PURGE BINARY LOGS TO '{current}'"))
        .unwrap();
    let purged = read_gtid(&mut conn, "gtid_purged");
    assert!(
        !p0.covers(&purged),
        "fixture must purge transactions beyond P0"
    );

    let retention_config = env.binlog_config(p0, &source_uuid);
    let mut retention = MysqlbinlogSource::new(retention_config, state.schema().clone())
        .expect("retention source construction");
    let first = retention
        .next_event()
        .expect("retention event read")
        .expect("retention gap event");
    match first {
        CdcEvent::Gap(gap) => {
            assert!(
                !gap.missing.is_empty(),
                "retention gap must report a missing range"
            );
            assert!(!gap.reason.is_empty());
        }
        other => panic!("expected retention Gap, got {other:?}"),
    }
}

struct Cleanup<'a>(&'a TestEnv);

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        self.0.drop_database();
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

fn seed(conn: &mut Conn) {
    conn.query_drop("INSERT INTO domains (id, name, type) VALUES (1, 'example.com', 'NATIVE')")
        .unwrap();
    conn.query_drop(
        "INSERT INTO records \
         (domain_id, name, `type`, content, ttl, prio, disabled, auth) VALUES \
         (1, 'example.com', 'SOA', 'ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300', 3600, 0, 0, 1), \
         (1, 'example.com', 'NS', 'ns1.example.com.', 3600, 0, 0, 1), \
         (1, 'ns1.example.com', 'A', '192.0.2.53', 3600, 0, 0, 1), \
         (1, 'www.example.com', 'A', '192.0.2.1', 300, 0, 0, 1), \
         (1, 'delete.example.com', 'A', '192.0.2.2', 300, 0, 0, 1)",
    )
    .unwrap();
}

fn read_gtid(conn: &mut Conn, variable: &str) -> GtidSet {
    let value: String = conn
        .query_first(format!("SELECT @@GLOBAL.{variable}"))
        .expect("read GTID variable")
        .unwrap_or_default();
    GtidSet::parse(&value).expect("parse GTID variable")
}

type BinlogStatusRow = (String, u64, Option<String>, Option<String>, String);

fn current_binlog_file(conn: &mut Conn) -> String {
    let row: Option<BinlogStatusRow> = conn
        .query_first("SHOW BINARY LOG STATUS")
        .expect("SHOW BINARY LOG STATUS");
    row.expect("binlog status row").0
}

fn stored_record<'a>(state: &'a CdcState, name: &str) -> Option<&'a StoredRecord> {
    state
        .records()
        .find(|record| record.name.as_deref() == Some(name))
}

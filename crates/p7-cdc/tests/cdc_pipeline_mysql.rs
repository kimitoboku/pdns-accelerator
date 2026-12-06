//! MySQL 8.4 integration test for the continuous P7 CDC runtime.
//!
//! The test is skipped unless `TEST_MYSQL_URL`, `TEST_MYSQLBINLOG`, and
//! `TEST_BINLOG_DIR` are set. `tools/test-binlog.sh` provisions the disposable
//! source and the matching `mysqlbinlog` wrapper.
#![cfg(feature = "binlog")]

use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use auth_storage::{Name, Rtype};
use mysql::prelude::Queryable;
use mysql::{Conn, Opts, OptsBuilder};
use name_index::{
    Generation, IndexLookup, IndexPolicy, NameIndex, NameIndexSnapshot, PublishedNameIndex,
};

use p7_cdc::{shared_health, CdcError, CdcRuntime, CdcRuntimeConfig, SnapshotBuilder};

const SCHEMA_SQL: &str = include_str!("../../../deploy/mysql/init/01-schema.sql");
const REVERSED_SQL: &str = include_str!("../../../deploy/mysql/init/03-p4-name-reversed.sql");
static DATABASE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct TestEnv {
    base_opts: Opts,
    database: String,
    mysqlbinlog: PathBuf,
    binlog_dir: PathBuf,
    url: String,
}

impl TestEnv {
    fn from_env() -> Option<Self> {
        let url = std::env::var("TEST_MYSQL_URL").ok()?;
        let mysqlbinlog = PathBuf::from(std::env::var("TEST_MYSQLBINLOG").ok()?);
        let binlog_dir = PathBuf::from(std::env::var("TEST_BINLOG_DIR").ok()?);
        let base_opts = Opts::from_url(&url).expect("TEST_MYSQL_URL is not a valid MySQL URL");
        let sequence = DATABASE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let database = format!("p7_pipeline_{}_{}", std::process::id(), sequence);
        let url = format!("{}/{}", url.trim_end_matches('/'), database);
        Some(Self {
            base_opts,
            database,
            mysqlbinlog,
            binlog_dir,
            url,
        })
    }

    fn base_connection(&self) -> Conn {
        let opts: Opts = OptsBuilder::from_opts(self.base_opts.clone())
            .db_name::<String>(None)
            .into();
        Conn::new(opts).expect("connect to TEST_MYSQL_URL")
    }

    fn connection(&self) -> Conn {
        let opts: Opts = OptsBuilder::from_opts(self.base_opts.clone())
            .db_name(Some(self.database.clone()))
            .into();
        Conn::new(opts).expect("connect to test database")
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
        let mut base = self.base_connection();
        let _ = base.query_drop(format!("DROP DATABASE IF EXISTS `{}`", self.database));
    }

    fn runtime_config(&self) -> CdcRuntimeConfig {
        let mut config = CdcRuntimeConfig::new(self.url.clone(), self.binlog_dir.clone());
        config.mysqlbinlog_path = self.mysqlbinlog.clone();
        config.poll_interval = Duration::from_millis(50);
        config.publish_interval = Duration::ZERO;
        config.retry_interval = Duration::from_millis(100);
        config.max_lag_transactions = 10;
        config.require_quiescence = false;
        config.initial_generation = Generation(1);
        config.status_file = Some(
            self.binlog_dir
                .join(format!("p7-status-{}.txt", std::process::id())),
        );
        config
    }
}

struct Cleanup<'a>(&'a TestEnv);

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        self.0.drop_database();
        if let Some(path) = self.0.runtime_config().status_file {
            let _ = std::fs::remove_file(path);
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

fn seed(conn: &mut Conn) {
    conn.query_drop("INSERT INTO domains (id, name, type) VALUES (1, 'example.com', 'NATIVE')")
        .unwrap();
    conn.query_drop(
        "INSERT INTO records \
         (domain_id, name, `type`, content, ttl, prio, disabled, auth) VALUES \
         (1, 'example.com', 'SOA', 'ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300', 3600, 0, 0, 1), \
         (1, 'example.com', 'NS', 'ns1.example.com.', 3600, 0, 0, 1), \
         (1, 'ns1.example.com', 'A', '192.0.2.53', 3600, 0, 0, 1), \
         (1, 'www.example.com', 'A', '192.0.2.1', 300, 0, 0, 1)",
    )
    .unwrap();
}

fn lookup_a(index: &PublishedNameIndex, name: &str) -> Option<String> {
    let name = Name::from_str(name).unwrap();
    match index.lookup(&name, Rtype::A) {
        IndexLookup::Hit(hit) => hit
            .facts
            .rrsets
            .iter()
            .find(|rrset| rrset.rtype() == Rtype::A)
            .and_then(|rrset| rrset.data.first())
            .map(ToString::to_string),
        other => panic!("expected hit for {name}, got {other:?}"),
    }
}

#[test]
fn continuous_tail_publishes_and_recovers_after_ddl() {
    let Some(env) = TestEnv::from_env() else {
        eprintln!(
            "skipping P7 CDC pipeline test: set TEST_MYSQL_URL, TEST_MYSQLBINLOG, and TEST_BINLOG_DIR"
        );
        return;
    };
    let _cleanup = Cleanup(&env);

    let mut conn = env.create_database();
    apply_script(&mut conn, SCHEMA_SQL);
    apply_script(&mut conn, REVERSED_SQL);
    seed(&mut conn);

    let policy = IndexPolicy::FallbackOnMiss;
    let index =
        PublishedNameIndex::new(NameIndexSnapshot::build(Generation(0), Vec::new()), policy);
    let health = shared_health(policy);
    let mut runtime = CdcRuntime::new(env.runtime_config(), index.clone(), health.clone());

    runtime.rebuild().expect("bootstrap CDC runtime");
    assert!(health.read().unwrap().fast_path_enabled());
    assert_eq!(health.read().unwrap().generation, 1);
    assert_eq!(
        lookup_a(&index, "www.example.com.").as_deref(),
        Some("192.0.2.1")
    );

    // Continual tail: a committed update advances the generation without a
    // rebuild.
    conn.query_drop(
        "UPDATE records SET content='192.0.2.99' \
         WHERE domain_id=1 AND name='www.example.com'",
    )
    .unwrap();
    let tick = runtime.tick().expect("update tick");
    assert_eq!(tick.published, Some(Generation(2)));
    assert!(health.read().unwrap().fast_path_enabled());
    assert_eq!(
        lookup_a(&index, "www.example.com.").as_deref(),
        Some("192.0.2.99")
    );

    // Transaction grouping across both consumed tables.
    conn.query_drop("START TRANSACTION").unwrap();
    conn.query_drop("INSERT INTO domains (id, name, type) VALUES (2, 'new.example', 'NATIVE')")
        .unwrap();
    conn.query_drop(
        "INSERT INTO records \
         (domain_id, name, `type`, content, ttl, prio, disabled, auth) VALUES \
         (2, 'new.example', 'SOA', 'ns1.new.example. hostmaster.new.example. 1 7200 3600 1209600 300', 3600, 0, 0, 1), \
         (2, 'new.example', 'A', '192.0.2.20', 300, 0, 0, 1)",
    )
    .unwrap();
    conn.query_drop("COMMIT").unwrap();
    let tick = runtime.tick().expect("insert tick");
    assert_eq!(tick.published, Some(Generation(3)));
    assert_eq!(
        lookup_a(&index, "new.example.").as_deref(),
        Some("192.0.2.20")
    );

    // A second tick with no writes must not publish or duplicate a generation.
    let quiet = runtime.tick().expect("quiet tick");
    assert_eq!(quiet.published, None);
    assert_eq!(health.read().unwrap().generation, 3);

    // DDL invalidates the generation and disables the fast path.
    conn.query_drop("ALTER TABLE records ADD COLUMN pipeline_marker INT NULL")
        .unwrap();
    let error = runtime.tick().expect_err("DDL must invalidate");
    assert!(
        matches!(
            error,
            CdcError::Invalidated(_) | CdcError::Gap(_) | CdcError::Schema(_)
        ),
        "unexpected error: {error:?}"
    );
    assert!(!health.read().unwrap().fast_path_enabled());
    assert_eq!(
        health.read().unwrap().state,
        p7_cdc::CdcHealthState::Invalidated
    );

    // Recovery is a full rebuild with the new schema and a newer generation.
    runtime.rebuild().expect("rebuild after DDL");
    assert!(health.read().unwrap().fast_path_enabled());
    assert!(health.read().unwrap().generation > 3);
    assert_eq!(
        lookup_a(&index, "www.example.com.").as_deref(),
        Some("192.0.2.99")
    );

    let status_path = env.runtime_config().status_file.unwrap();
    health
        .read()
        .unwrap()
        .write_status_file(&status_path)
        .expect("write status");
    let status = std::fs::read_to_string(status_path).unwrap();
    assert!(status.contains("state=active"));
    assert!(status.contains("fast_path_enabled=true"));
    assert!(status.contains("generation="));
    assert!(!status.to_ascii_lowercase().contains("password"));

    // The snapshot builder remains usable against the mutated schema.
    let snapshot = SnapshotBuilder::new(&env.url)
        .expect("snapshot builder")
        .build(Generation(99))
        .expect("post-DDL snapshot");
    assert!(snapshot
        .schema
        .table(p7_cdc::schema::TableName::Records)
        .is_some());
}

#[test]
fn retention_gap_invalidates_and_rebuild_resyncs() {
    let Some(env) = TestEnv::from_env() else {
        eprintln!(
            "skipping P7 CDC retention test: set TEST_MYSQL_URL, TEST_MYSQLBINLOG, and TEST_BINLOG_DIR"
        );
        return;
    };
    let _cleanup = Cleanup(&env);

    let mut conn = env.create_database();
    apply_script(&mut conn, SCHEMA_SQL);
    apply_script(&mut conn, REVERSED_SQL);
    seed(&mut conn);

    let policy = IndexPolicy::FallbackOnMiss;
    let index =
        PublishedNameIndex::new(NameIndexSnapshot::build(Generation(0), Vec::new()), policy);
    let health = shared_health(policy);
    let mut runtime = CdcRuntime::new(env.runtime_config(), index.clone(), health.clone());
    runtime.rebuild().expect("bootstrap CDC runtime");
    assert!(health.read().unwrap().fast_path_enabled());

    // Write a transaction after P0, then rotate and purge the file that
    // contains it. A tail that starts at P0 can no longer bridge the range and
    // must fail closed.
    conn.query_drop(
        "UPDATE records SET content='192.0.2.98' \
         WHERE domain_id=1 AND name='www.example.com'",
    )
    .unwrap();
    conn.query_drop("FLUSH BINARY LOGS").unwrap();
    let files: Vec<(String, u64, Option<String>)> = conn.query("SHOW BINARY LOGS").unwrap();
    let newest = files.last().expect("binlog file").0.clone();
    conn.query_drop(format!("PURGE BINARY LOGS TO '{newest}'"))
        .unwrap();

    let error = runtime.tick().expect_err("retention gap must invalidate");
    assert!(
        matches!(
            error,
            CdcError::Gap(_) | CdcError::Invalidated(_) | CdcError::Schema(_)
        ),
        "unexpected error: {error:?}"
    );
    assert!(!health.read().unwrap().fast_path_enabled());
    assert_eq!(
        health.read().unwrap().state,
        p7_cdc::CdcHealthState::Invalidated
    );

    // Resync is a fresh full build with a new P0 after the purge.
    runtime.rebuild().expect("resync after retention gap");
    assert!(health.read().unwrap().fast_path_enabled());
    assert_eq!(
        lookup_a(&index, "www.example.com.").as_deref(),
        Some("192.0.2.98")
    );
}

//! Continuous P7 CDC control plane.
//!
//! The runtime performs the ADR 0011 handoff in one process:
//!
//! 1. build a bounded full snapshot and capture `P0`;
//! 2. seed mutable [`CdcState`] from that snapshot;
//! 3. tail the binlog from `P0` and apply transactions in order;
//! 4. publish a generation only when `applied_gtid` covers the captured
//!    `target_gtid`, the schema/source/P0 still match, and the generation is
//!    strictly newer;
//! 5. disable the fast path on lag/gap/DDL/unknown data and keep the
//!    authoritative fallback serving.
//!
//! The runtime is synchronous because the MySQL client and the external
//! `mysqlbinlog` fetcher are synchronous. `auth-server` runs it in a blocking
//! task and serves fallback until the health record says `active`.

#![forbid(unsafe_code)]

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use mysql::Opts;
use name_index::{Generation, IndexPolicy, NameIndex, PublishedNameIndex};

use crate::apply::CdcState;
use crate::binlog::MysqlbinlogConfig;
use crate::error::{CdcError, CdcResult};
use crate::gtid::GtidSet;
use crate::health::{CdcHealthState, SharedCdcHealth};
use crate::metadata::SnapshotMetadata;
use crate::publish::{PublicationCandidate, Publisher};
use crate::row::BuildBounds;
use crate::schema::SchemaFingerprint;
use crate::snapshot::{BuiltSnapshot, SnapshotBuilder};
use crate::tail::{MysqlSourceFactory, MysqlbinlogTail};

/// Runtime configuration for the full-build + CDC handoff.
#[derive(Clone)]
pub struct CdcRuntimeConfig {
    /// MySQL URL used by the control plane (snapshot + GTID reads).
    pub mysql_url: String,
    /// Directory for temporary raw binlog files.
    pub binlog_dir: PathBuf,
    /// External `mysqlbinlog` binary or wrapper.
    pub mysqlbinlog_path: PathBuf,
    /// Poll interval for the tail/control loop.
    pub poll_interval: Duration,
    /// Minimum interval between published generations.
    pub publish_interval: Duration,
    /// Retry interval after a failed build or invalidation.
    pub retry_interval: Duration,
    /// Maximum observed transaction lag while the fast path remains enabled.
    pub max_lag_transactions: u64,
    /// Require a quiescence window before publishing.
    pub require_quiescence: bool,
    /// Quiescence observation window when `require_quiescence` is set.
    pub quiescence_window: Duration,
    /// Optional readiness/status file (atomic key=value record).
    pub status_file: Option<PathBuf>,
    /// Index policy; the serving wrapper uses `FallbackOnMiss` by default.
    pub index_policy: IndexPolicy,
    /// First generation used by this process.
    pub initial_generation: Generation,
    /// Bounds used by the snapshot and CDC row state.
    pub bounds: BuildBounds,
    /// Keep fetched binlog files for inspection.
    pub keep_binlogs: bool,
}

impl CdcRuntimeConfig {
    pub fn new(mysql_url: impl Into<String>, binlog_dir: impl Into<PathBuf>) -> Self {
        Self {
            mysql_url: mysql_url.into(),
            binlog_dir: binlog_dir.into(),
            mysqlbinlog_path: PathBuf::from("mysqlbinlog"),
            poll_interval: Duration::from_secs(1),
            publish_interval: Duration::from_secs(5),
            retry_interval: Duration::from_secs(5),
            max_lag_transactions: 1_000,
            require_quiescence: false,
            quiescence_window: Duration::from_millis(100),
            status_file: None,
            index_policy: IndexPolicy::FallbackOnMiss,
            initial_generation: Generation(1),
            bounds: BuildBounds::default(),
            keep_binlogs: false,
        }
    }
}

impl fmt::Debug for CdcRuntimeConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CdcRuntimeConfig")
            .field("mysql_url", &"<redacted>")
            .field("binlog_dir", &self.binlog_dir)
            .field("mysqlbinlog_path", &self.mysqlbinlog_path)
            .field("poll_interval", &self.poll_interval)
            .field("publish_interval", &self.publish_interval)
            .field("retry_interval", &self.retry_interval)
            .field("max_lag_transactions", &self.max_lag_transactions)
            .field("require_quiescence", &self.require_quiescence)
            .field("status_file", &self.status_file)
            .field("index_policy", &self.index_policy)
            .field("initial_generation", &self.initial_generation)
            .field("keep_binlogs", &self.keep_binlogs)
            .finish()
    }
}

/// One control-loop observation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CdcTick {
    pub events: u64,
    pub published: Option<Generation>,
    pub lag: u64,
    pub active: bool,
}

impl CdcTick {
    fn idle() -> Self {
        Self {
            events: 0,
            published: None,
            lag: 0,
            active: false,
        }
    }
}

struct ActiveGeneration {
    builder: SnapshotBuilder,
    state: CdcState,
    tail: MysqlbinlogTail<MysqlSourceFactory>,
    base_metadata: SnapshotMetadata,
    fingerprint: SchemaFingerprint,
    last_published_target: Option<GtidSet>,
    last_publish_at: Option<Instant>,
}

/// Control-plane runtime. `run` owns the loop; `rebuild`/`tick` are public so
/// integration tests can drive the handoff deterministically.
pub struct CdcRuntime {
    config: CdcRuntimeConfig,
    publisher: Publisher,
    health: SharedCdcHealth,
    next_generation: u64,
    runtime_id: u64,
    active: Option<ActiveGeneration>,
    last_build_attempt: Option<Instant>,
}

impl CdcRuntime {
    pub fn new(
        config: CdcRuntimeConfig,
        index: PublishedNameIndex,
        health: SharedCdcHealth,
    ) -> Self {
        let next_generation = config.initial_generation.0;
        static RUNTIME_SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let runtime_id = RUNTIME_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let runtime = Self {
            config,
            publisher: Publisher::with_index(index),
            health,
            next_generation,
            runtime_id,
            active: None,
            last_build_attempt: None,
        };
        runtime.set_state(CdcHealthState::Starting);
        runtime
    }

    pub fn health(&self) -> &SharedCdcHealth {
        &self.health
    }

    pub fn publisher(&self) -> &PublishedNameIndex {
        self.publisher.index()
    }

    /// Runs the control loop forever. Intended for `spawn_blocking`.
    pub fn run(mut self) {
        loop {
            let now = Instant::now();
            if self.active.is_none() {
                let due = self
                    .last_build_attempt
                    .is_none_or(|last| now.duration_since(last) >= self.config.retry_interval);
                if due {
                    self.last_build_attempt = Some(now);
                    let _ = self.rebuild();
                }
            } else {
                let _ = self.tick();
            }
            self.write_status();
            std::thread::sleep(self.config.poll_interval);
        }
    }

    /// Builds a new full snapshot, seeds CDC state, and immediately attempts a
    /// catch-up/publish tick.
    pub fn rebuild(&mut self) -> CdcResult<()> {
        self.rebuild_inner().inspect_err(|error| {
            self.record_error(error);
        })
    }

    fn rebuild_inner(&mut self) -> CdcResult<()> {
        self.set_state(CdcHealthState::Building);
        let builder =
            SnapshotBuilder::new(&self.config.mysql_url)?.with_bounds(self.config.bounds.clone());
        let started = Instant::now();
        let built = builder.build(Generation(self.next_generation))?;
        let build_ms = started.elapsed().as_millis();
        let p0 = built.metadata.p0_gtid.clone();
        let schema = built.schema.clone();
        let fingerprint = schema.fingerprint().clone();
        let state = built.clone().into_state()?;
        let tail_config = self.binlog_config(&built)?;
        let tail = MysqlbinlogTail::new(MysqlSourceFactory::new(tail_config, schema), p0.clone());

        self.active = Some(ActiveGeneration {
            builder,
            state,
            tail,
            base_metadata: built.metadata,
            fingerprint,
            last_published_target: None,
            last_publish_at: None,
        });
        {
            let mut health = self
                .health
                .write()
                .map_err(|_| CdcError::Publication("health lock poisoned".to_string()))?;
            health.snapshot_build_ms = build_ms;
            health.rebuilds = health.rebuilds.saturating_add(1);
            health.last_error = None;
            health.state = CdcHealthState::CatchingUp;
            health.last_update = SystemTime::now();
        }
        self.tick().map(|_| ())
    }

    /// One tail/apply/publish observation. Returns `Ok` for lagging/not-yet-
    /// publishable states; errors are reserved for invalidated or failed CDC.
    pub fn tick(&mut self) -> CdcResult<CdcTick> {
        let Some(mut active) = self.active.take() else {
            return Ok(CdcTick::idle());
        };
        let result = self.tick_active(&mut active);
        let keep = active.state.is_active();
        match result {
            Ok(tick) => {
                if keep {
                    self.active = Some(active);
                }
                Ok(tick)
            }
            Err(error) => {
                if keep {
                    self.active = Some(active);
                }
                self.record_error(&error);
                Err(error)
            }
        }
    }

    fn tick_active(&mut self, active: &mut ActiveGeneration) -> CdcResult<CdcTick> {
        let target = active.builder.capture_gtid()?;
        let mut events = 0u64;
        if !active.state.applied_gtid().covers(&target) {
            events = Self::catch_up(active, &target)?;
        }
        if !active.state.is_active() {
            return Err(CdcError::Invalidated(
                "CDC state is not active after catch-up".to_string(),
            ));
        }

        let latest = active.builder.capture_gtid()?;
        let lag = gtid_lag(&latest, active.state.applied_gtid());
        self.update_health(active, &latest, lag);

        if lag > self.config.max_lag_transactions {
            self.set_state(CdcHealthState::Lagging);
            return Ok(CdcTick {
                events,
                published: None,
                lag,
                active: false,
            });
        }

        let mut target = target;
        if self.config.require_quiescence {
            std::thread::sleep(self.config.quiescence_window);
            let after = active.builder.capture_gtid()?;
            if !quiescent(&target, &after, active.state.applied_gtid()) {
                let lag = gtid_lag(&after, active.state.applied_gtid());
                self.update_health(active, &after, lag);
                self.set_state(CdcHealthState::Lagging);
                return Ok(CdcTick {
                    events,
                    published: None,
                    lag,
                    active: false,
                });
            }
            target = after;
        }

        let due = active
            .last_publish_at
            .is_none_or(|last| last.elapsed() >= self.config.publish_interval);
        let published = if due
            && active.state.applied_gtid().covers(&target)
            && active.last_published_target.as_ref() != Some(&target)
        {
            Some(self.publish(active, target)?)
        } else {
            None
        };

        let latest = active.builder.capture_gtid()?;
        let lag = gtid_lag(&latest, active.state.applied_gtid());
        self.update_health(active, &latest, lag);
        if lag > self.config.max_lag_transactions {
            self.set_state(CdcHealthState::Lagging);
            return Ok(CdcTick {
                events,
                published,
                lag,
                active: false,
            });
        }
        self.set_state(CdcHealthState::Active);
        Ok(CdcTick {
            events,
            published,
            lag,
            active: true,
        })
    }

    fn catch_up(active: &mut ActiveGeneration, target: &GtidSet) -> CdcResult<u64> {
        let mut total = 0u64;
        let mut rounds = 0u64;
        while !active.state.applied_gtid().covers(target) {
            if !active.state.is_active() {
                return Err(CdcError::Invalidated(
                    "CDC state invalidated before target coverage".to_string(),
                ));
            }
            let (tail, state) = (&mut active.tail, &mut active.state);
            let outcome = tail.catch_up(|event| state.apply(event).map(|_| ()))?;
            total = total.saturating_add(outcome.events);
            if !state.is_active() {
                return Err(CdcError::Invalidated(format!(
                    "tail stopped ({:?}) and the generation is invalid",
                    outcome.stop
                )));
            }
            if outcome.events == 0 {
                return Err(CdcError::Gap(
                    "CDC tail made no progress toward the target".to_string(),
                ));
            }
            rounds = rounds.saturating_add(1);
            if rounds > 100_000 {
                return Err(CdcError::Gap(
                    "CDC catch-up exceeded the progress bound".to_string(),
                ));
            }
        }
        Ok(total)
    }

    fn publish(&mut self, active: &mut ActiveGeneration, target: GtidSet) -> CdcResult<Generation> {
        let generation = Generation(self.next_generation);
        let mut metadata = active.base_metadata.clone();
        metadata.generation = generation;
        metadata.target_gtid = Some(target.clone());
        metadata.built_at = SystemTime::now();
        metadata.validate()?;
        let candidate = PublicationCandidate::new(metadata.clone(), active.state.snapshots()?);
        self.publisher
            .publish_from_state(&active.state, candidate, &active.fingerprint)?;
        self.next_generation = self.next_generation.saturating_add(1);
        active.last_published_target = Some(target);
        active.last_publish_at = Some(Instant::now());
        if let Ok(mut health) = self.health.write() {
            health.generation = generation.0;
            health.publications = health.publications.saturating_add(1);
            health.last_error = None;
        }
        Ok(generation)
    }

    fn binlog_config(&self, built: &BuiltSnapshot) -> CdcResult<MysqlbinlogConfig> {
        let opts = Opts::from_url(&self.config.mysql_url)
            .map_err(|_| CdcError::Configuration("invalid MySQL URL".to_string()))?;
        let database = opts
            .get_db_name()
            .filter(|name| !name.is_empty())
            .ok_or_else(|| CdcError::Configuration("MySQL URL has no database".to_string()))?;
        Ok(MysqlbinlogConfig::new(
            opts.get_ip_or_hostname().into_owned(),
            opts.get_tcp_port(),
            opts.get_user().unwrap_or("root"),
            opts.get_pass().unwrap_or(""),
            database,
            built.metadata.p0_gtid.clone(),
            self.config.binlog_dir.clone(),
        )
        .with_mysqlbinlog_path(&self.config.mysqlbinlog_path)
        .with_expected_server_uuid(built.metadata.source.server_uuid.clone())
        .with_source_id(format!(
            "auth-server-cdc-{}-{}-{}",
            std::process::id(),
            self.runtime_id,
            self.next_generation
        ))
        .with_keep_binlogs(self.config.keep_binlogs))
    }

    fn update_health(&self, active: &ActiveGeneration, target: &GtidSet, lag: u64) {
        if let Ok(mut health) = self.health.write() {
            health.generation = self.publisher.index().generation().0;
            health.applied_gtid = active.state.applied_gtid().to_string();
            health.target_gtid = target.to_string();
            health.lag_transactions = lag;
            health.schema_fingerprint = active.fingerprint.to_string();
            health.events_applied = active.state.events_applied();
            health.last_update = SystemTime::now();
        }
    }

    fn set_state(&self, state: CdcHealthState) {
        if let Ok(mut health) = self.health.write() {
            health.state = state;
            if state == CdcHealthState::Active {
                health.last_error = None;
            }
            health.last_update = SystemTime::now();
        }
    }

    fn record_error(&mut self, error: &CdcError) {
        let reason = error.public_reason();
        let invalid = matches!(
            error,
            CdcError::Invalidated(_) | CdcError::Gap(_) | CdcError::Schema(_)
        );
        if invalid {
            self.active = None;
            self.set_state(CdcHealthState::Invalidated);
        } else {
            self.set_state(CdcHealthState::Failed);
        }
        if let Ok(mut health) = self.health.write() {
            health.last_error = Some(reason.to_string());
            health.last_update = SystemTime::now();
        }
        tracing::warn!(
            error = reason,
            active = self.active.is_some(),
            "P7 CDC control-plane tick failed"
        );
    }

    fn write_status(&self) {
        let Some(path) = &self.config.status_file else {
            return;
        };
        let health = match self.health.read() {
            Ok(health) => health.clone(),
            Err(_) => return,
        };
        if let Err(error) = health.write_status_file(path) {
            tracing::warn!(
                error = %error,
                "could not write P7 CDC status file"
            );
        }
    }
}

fn quiescent(before: &GtidSet, after: &GtidSet, applied: &GtidSet) -> bool {
    before == after && applied.covers(after)
}

fn gtid_lag(target: &GtidSet, applied: &GtidSet) -> u64 {
    target
        .transaction_count()
        .saturating_sub(applied.transaction_count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lag_is_saturating_and_counts_transactions() {
        let uuid = "5a3b6b75-f12d-11f1-a174-a66001aa3c8a";
        let target = GtidSet::parse(&format!("{uuid}:1-10")).unwrap();
        let applied = GtidSet::parse(&format!("{uuid}:1-7")).unwrap();
        assert_eq!(gtid_lag(&target, &applied), 3);
        assert_eq!(gtid_lag(&applied, &target), 0);
    }

    #[test]
    fn quiescence_requires_an_unchanged_and_covered_position() {
        let uuid = "5a3b6b75-f12d-11f1-a174-a66001aa3c8a";
        let first = GtidSet::parse(&format!("{uuid}:1-5")).unwrap();
        let same = GtidSet::parse(&format!("{uuid}:1-5")).unwrap();
        let later = GtidSet::parse(&format!("{uuid}:1-6")).unwrap();
        let covered = GtidSet::parse(&format!("{uuid}:1-7")).unwrap();
        let behind = GtidSet::parse(&format!("{uuid}:1-4")).unwrap();
        assert!(quiescent(&first, &same, &covered));
        assert!(!quiescent(&first, &later, &covered));
        assert!(!quiescent(&first, &same, &behind));
    }

    #[test]
    fn debug_redacts_the_mysql_url() {
        let config = CdcRuntimeConfig::new("mysql://root:secret@db/pdns", "/tmp/cdc");
        let debug = format!("{config:?}");
        assert!(!debug.contains("secret"));
        assert!(debug.contains("<redacted>"));
    }
}

//! Generation health and readiness reporting for the P7 CDC fast path.
//!
//! The status record deliberately contains only aggregate generation/GTID,
//! lag, schema, and state fields. It never contains QNAME, RDATA, source
//! addresses, SQL text, or credentials.

#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use name_index::IndexPolicy;

/// Coarse serving state of the CDC fast path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CdcHealthState {
    /// No snapshot has been built yet.
    Starting,
    /// A full snapshot is being built.
    Building,
    /// The snapshot exists but CDC has not caught up to the target.
    CatchingUp,
    /// The fast path is serving a caught-up generation.
    Active,
    /// The fast path is disabled because CDC lag exceeds the configured bound.
    Lagging,
    /// A gap, DDL, unknown event, or schema change invalidated the generation.
    Invalidated,
    /// A rebuild is in progress after invalidation.
    Rebuilding,
    /// The control plane could not build or tail; the server serves fallback.
    Failed,
}

impl CdcHealthState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Building => "building",
            Self::CatchingUp => "catching_up",
            Self::Active => "active",
            Self::Lagging => "lagging",
            Self::Invalidated => "invalidated",
            Self::Rebuilding => "rebuilding",
            Self::Failed => "failed",
        }
    }

    pub fn fast_path_enabled(self) -> bool {
        matches!(self, Self::Active)
    }
}

impl fmt::Display for CdcHealthState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Aggregate readiness record shared by the control plane and the serving
/// wrapper.
#[derive(Clone, Debug)]
pub struct CdcHealth {
    pub state: CdcHealthState,
    pub generation: u64,
    pub applied_gtid: String,
    pub target_gtid: String,
    pub lag_transactions: u64,
    pub schema_fingerprint: String,
    pub index_policy: String,
    pub snapshot_build_ms: u128,
    pub publications: u64,
    pub rebuilds: u64,
    pub events_applied: u64,
    pub last_update: SystemTime,
    pub last_error: Option<String>,
}

impl CdcHealth {
    pub fn initial() -> Self {
        Self {
            state: CdcHealthState::Starting,
            generation: 0,
            applied_gtid: String::new(),
            target_gtid: String::new(),
            lag_transactions: 0,
            schema_fingerprint: String::new(),
            index_policy: "fallback_on_miss".to_string(),
            snapshot_build_ms: 0,
            publications: 0,
            rebuilds: 0,
            events_applied: 0,
            last_update: SystemTime::now(),
            last_error: None,
        }
    }

    pub fn with_policy(mut self, policy: IndexPolicy) -> Self {
        self.index_policy = match policy {
            IndexPolicy::FallbackOnMiss => "fallback_on_miss",
            IndexPolicy::Authoritative => "authoritative",
        }
        .to_string();
        self
    }

    pub fn fast_path_enabled(&self) -> bool {
        self.state.fast_path_enabled()
    }

    /// Stable key=value status lines. Fields are aggregate-only.
    pub fn to_status_text(&self) -> String {
        let error = self
            .last_error
            .as_deref()
            .map(sanitize_error)
            .unwrap_or_else(|| "-".to_string());
        format!(
            "state={}\ngeneration={}\napplied_gtid={}\ntarget_gtid={}\n\
             lag_transactions={}\nschema_fingerprint={}\nindex_policy={}\n\
             fast_path_enabled={}\nsnapshot_build_ms={}\npublications={}\n\
             rebuilds={}\nevents_applied={}\nlast_update_ms={}\nlast_error={}\n",
            self.state,
            self.generation,
            value_or_dash(&self.applied_gtid),
            value_or_dash(&self.target_gtid),
            self.lag_transactions,
            value_or_dash(&self.schema_fingerprint),
            self.index_policy,
            self.fast_path_enabled(),
            self.snapshot_build_ms,
            self.publications,
            self.rebuilds,
            self.events_applied,
            unix_millis(self.last_update),
            error,
        )
    }

    /// Atomically writes the status record. A missing parent directory is
    /// created; the temporary file is in the same directory.
    pub fn write_status_file(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let temp = path.with_extension("tmp");
        fs::write(&temp, self.to_status_text())?;
        fs::rename(temp, path)
    }
}

/// Shared health handle.
pub type SharedCdcHealth = Arc<RwLock<CdcHealth>>;

pub fn shared_health(policy: IndexPolicy) -> SharedCdcHealth {
    Arc::new(RwLock::new(CdcHealth::initial().with_policy(policy)))
}

pub fn read_fast_path_enabled(health: &SharedCdcHealth) -> bool {
    health
        .read()
        .map(|health| health.fast_path_enabled())
        .unwrap_or(false)
}

fn value_or_dash(value: &str) -> &str {
    if value.is_empty() {
        "-"
    } else {
        value
    }
}

fn sanitize_error(value: &str) -> String {
    let collapsed: String = value
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .take(512)
        .collect();
    if collapsed.trim().is_empty() {
        "-".to_string()
    } else {
        collapsed
    }
}

fn unix_millis(time: SystemTime) -> u128 {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_contains_readiness_fields_and_no_secret_placeholder() {
        let health = CdcHealth {
            state: CdcHealthState::Active,
            generation: 7,
            applied_gtid: "uuid:1-9".to_string(),
            target_gtid: "uuid:1-10".to_string(),
            lag_transactions: 1,
            schema_fingerprint: "0123456789abcdef0123456789abcdef".to_string(),
            index_policy: "fallback_on_miss".to_string(),
            snapshot_build_ms: 12,
            publications: 3,
            rebuilds: 1,
            events_applied: 9,
            last_update: UNIX_EPOCH + std::time::Duration::from_millis(1000),
            last_error: Some("line\nbreak".to_string()),
        };
        let text = health.to_status_text();
        for expected in [
            "state=active",
            "generation=7",
            "applied_gtid=uuid:1-9",
            "target_gtid=uuid:1-10",
            "lag_transactions=1",
            "index_policy=fallback_on_miss",
            "fast_path_enabled=true",
            "publications=3",
            "rebuilds=1",
            "events_applied=9",
            "last_error=line break",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in {text}");
        }
        let error_line = text
            .lines()
            .find(|line| line.starts_with("last_error="))
            .expect("last_error line");
        assert_eq!(error_line, "last_error=line break");
    }

    #[test]
    fn only_active_enables_fast_path() {
        for state in [
            CdcHealthState::Starting,
            CdcHealthState::Building,
            CdcHealthState::CatchingUp,
            CdcHealthState::Lagging,
            CdcHealthState::Invalidated,
            CdcHealthState::Rebuilding,
            CdcHealthState::Failed,
        ] {
            assert!(!state.fast_path_enabled(), "{state:?}");
        }
        assert!(CdcHealthState::Active.fast_path_enabled());
    }
}

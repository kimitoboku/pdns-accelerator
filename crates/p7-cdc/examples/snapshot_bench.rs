//! Full-build snapshot memory/rebuild measurement.
//!
//! Run against a disposable or dedicated database:
//!
//! ```sh
//! TEST_MYSQL_URL=mysql://root:test@127.0.0.1:3306/pdns_snap \
//!   SNAPSHOT_ITERATIONS=2 \
//!   cargo run -p p7-cdc --features sql --example snapshot_bench
//! ```
//!
//! The example builds full snapshots repeatedly without dropping earlier ones,
//! so the final RSS includes the double-buffer peak a publisher needs while the
//! previous generation is still being served. It prints aggregate counts only.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use name_index::Generation;
use p7_cdc::row::BuildBounds;
use p7_cdc::SnapshotBuilder;

fn rss_kb() -> u64 {
    read_vm("VmRSS:")
}

fn hwm_kb() -> u64 {
    read_vm("VmHWM:")
}

fn read_vm(key: &str) -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 0;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest
                .split_whitespace()
                .next()
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn unix_millis(time: SystemTime) -> u128 {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0)
}

fn main() {
    let url = std::env::var("TEST_MYSQL_URL").expect("set TEST_MYSQL_URL to a dedicated database");
    let iterations: u64 = std::env::var("SNAPSHOT_ITERATIONS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(2)
        .max(1);
    let bounds = BuildBounds {
        max_records: env_u64("SNAPSHOT_MAX_RECORDS", 20_000_000),
        max_names: env_u64("SNAPSHOT_MAX_NAMES", 20_000_000),
        max_content_bytes: env_u64("SNAPSHOT_MAX_CONTENT_BYTES", 4 << 30),
        ..BuildBounds::default()
    };
    let builder = SnapshotBuilder::new(&url)
        .expect("snapshot builder")
        .with_bounds(bounds);
    let baseline = rss_kb();
    let mut held = Vec::new();

    println!(
        "baseline_rss_kb={baseline} iterations={iterations} started_at_ms={}",
        unix_millis(SystemTime::now())
    );

    for index in 0..iterations {
        let started = Instant::now();
        let built = builder
            .build(Generation(index + 1))
            .expect("build snapshot");
        let elapsed = started.elapsed();
        let zones = built.zones.len();
        let domains = built.rows.domains.len();
        let records = built.rows.records.len();
        held.push(built);
        println!(
            "iteration={} generation={} zones={} domains={} records={} build_ms={} rss_kb={} hwm_kb={}",
            index + 1,
            index + 1,
            zones,
            domains,
            records,
            elapsed.as_millis(),
            rss_kb(),
            hwm_kb(),
        );
    }

    println!(
        "peak_rss_kb={} peak_hwm_kb={} held_snapshots={} finished_at_ms={}",
        rss_kb(),
        hwm_kb(),
        held.len(),
        unix_millis(SystemTime::now())
    );
}

//! Generation metadata and restart/resync validation helpers.

#![forbid(unsafe_code)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use name_index::Generation;

use crate::error::{CdcError, CdcResult};
use crate::gtid::GtidSet;
use crate::schema::SchemaFingerprint;

/// Identity of the MySQL source a snapshot was read from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceIdentity {
    /// `@@GLOBAL.server_uuid`; not a credential.
    pub server_uuid: String,
    /// Schema name (`DATABASE()`) used for `information_schema` lookups.
    pub database: String,
}

impl SourceIdentity {
    pub fn new(server_uuid: impl Into<String>, database: impl Into<String>) -> Self {
        Self {
            server_uuid: server_uuid.into(),
            database: database.into(),
        }
    }

    fn validate(&self) -> Result<(), String> {
        if self.server_uuid.trim().is_empty() {
            return Err("source server_uuid is empty".to_string());
        }
        if self.database.trim().is_empty() {
            return Err("source database is empty".to_string());
        }
        Ok(())
    }
}

/// Publication and restart metadata carried by one immutable generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotMetadata {
    pub generation: Generation,
    pub source: SourceIdentity,
    /// `@@GLOBAL.gtid_executed` captured before the snapshot read view.
    pub p0_gtid: GtidSet,
    /// Executed set captured when the completed snapshot is offered.
    pub target_gtid: Option<GtidSet>,
    pub build_started_at: SystemTime,
    pub built_at: SystemTime,
    pub schema_fingerprint: SchemaFingerprint,
}

impl SnapshotMetadata {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        generation: Generation,
        source: SourceIdentity,
        p0_gtid: GtidSet,
        build_started_at: SystemTime,
        built_at: SystemTime,
        schema_fingerprint: SchemaFingerprint,
    ) -> CdcResult<Self> {
        let metadata = Self {
            generation,
            source,
            p0_gtid,
            target_gtid: None,
            build_started_at,
            built_at,
            schema_fingerprint,
        };
        metadata.validate()?;
        Ok(metadata)
    }

    pub fn with_target(mut self, target_gtid: GtidSet) -> CdcResult<Self> {
        self.target_gtid = Some(target_gtid);
        self.validate()?;
        Ok(self)
    }

    pub fn offer(&mut self, target_gtid: GtidSet) -> CdcResult<()> {
        self.target_gtid = Some(target_gtid);
        self.validate()
    }

    pub fn validate(&self) -> CdcResult<()> {
        self.source.validate().map_err(CdcError::Metadata)?;
        if self.built_at < self.build_started_at {
            return Err(CdcError::Metadata(
                "snapshot completion time precedes its start time".to_string(),
            ));
        }
        Ok(())
    }

    /// Rejects a snapshot that cannot be reused after a restart or source change.
    pub fn validate_restart(
        &self,
        source: &SourceIdentity,
        fingerprint: &SchemaFingerprint,
    ) -> CdcResult<()> {
        self.validate()?;
        source.validate().map_err(CdcError::Metadata)?;
        if &self.source != source {
            return Err(CdcError::Metadata(format!(
                "snapshot source {}:{} does not match current source {}:{}",
                self.source.server_uuid, self.source.database, source.server_uuid, source.database
            )));
        }
        if &self.schema_fingerprint != fingerprint {
            return Err(CdcError::Metadata(format!(
                "snapshot schema {} does not match current schema {}",
                self.schema_fingerprint, fingerprint
            )));
        }
        Ok(())
    }

    /// Canonical in-memory serialization used by restart/resync checks.
    pub fn to_record(&self) -> String {
        let target = self
            .target_gtid
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_else(|| "-".to_string());
        format!(
            "generation={}\nserver_uuid={}\ndatabase={}\np0_gtid={}\ntarget_gtid={}\nbuild_started_ms={}\nbuilt_at_ms={}\nschema_fingerprint={}\n",
            self.generation.0,
            self.source.server_uuid,
            self.source.database,
            self.p0_gtid,
            target,
            unix_millis(self.build_started_at),
            unix_millis(self.built_at),
            self.schema_fingerprint,
        )
    }

    pub fn from_record(text: &str) -> CdcResult<Self> {
        let mut generation = None;
        let mut server_uuid = None;
        let mut database = None;
        let mut p0_gtid = None;
        let mut target_gtid = None;
        let mut build_started_ms = None;
        let mut built_at_ms = None;
        let mut schema_fingerprint = None;

        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| CdcError::Metadata(format!("malformed metadata line {line:?}")))?;
            match key {
                "generation" => {
                    set_once(
                        &mut generation,
                        value.parse::<u64>().map_err(|_| {
                            CdcError::Metadata(format!("invalid generation {value:?}"))
                        })?,
                        key,
                    )?;
                }
                "server_uuid" => set_once(&mut server_uuid, value.to_string(), key)?,
                "database" => set_once(&mut database, value.to_string(), key)?,
                "p0_gtid" => set_once(&mut p0_gtid, GtidSet::parse(value)?, key)?,
                "target_gtid" => {
                    let parsed = if value.trim().is_empty() || value.trim() == "-" {
                        None
                    } else {
                        Some(GtidSet::parse(value)?)
                    };
                    set_once(&mut target_gtid, parsed, key)?;
                }
                "build_started_ms" => {
                    let millis = value.parse::<u64>().map_err(|_| {
                        CdcError::Metadata(format!("invalid build_started_ms {value:?}"))
                    })?;
                    set_once(
                        &mut build_started_ms,
                        UNIX_EPOCH + Duration::from_millis(millis),
                        key,
                    )?;
                }
                "built_at_ms" => {
                    let millis = value.parse::<u64>().map_err(|_| {
                        CdcError::Metadata(format!("invalid built_at_ms {value:?}"))
                    })?;
                    set_once(
                        &mut built_at_ms,
                        UNIX_EPOCH + Duration::from_millis(millis),
                        key,
                    )?;
                }
                "schema_fingerprint" => set_once(
                    &mut schema_fingerprint,
                    SchemaFingerprint::parse(value).map_err(CdcError::Metadata)?,
                    key,
                )?,
                other => {
                    return Err(CdcError::Metadata(format!(
                        "unknown metadata field {other:?}"
                    )))
                }
            }
        }

        let metadata = Self {
            generation: Generation(require(generation, "generation")?),
            source: SourceIdentity::new(
                require(server_uuid, "server_uuid")?,
                require(database, "database")?,
            ),
            p0_gtid: require(p0_gtid, "p0_gtid")?,
            target_gtid: require(target_gtid, "target_gtid")?,
            build_started_at: require(build_started_ms, "build_started_ms")?,
            built_at: require(built_at_ms, "built_at_ms")?,
            schema_fingerprint: require(schema_fingerprint, "schema_fingerprint")?,
        };
        metadata.validate()?;
        Ok(metadata)
    }
}

fn set_once<T>(slot: &mut Option<T>, value: T, key: &str) -> CdcResult<()> {
    if slot.replace(value).is_some() {
        return Err(CdcError::Metadata(format!(
            "duplicate metadata field {key:?}"
        )));
    }
    Ok(())
}

fn require<T>(value: Option<T>, key: &str) -> CdcResult<T> {
    value.ok_or_else(|| CdcError::Metadata(format!("missing metadata field {key:?}")))
}

fn unix_millis(time: SystemTime) -> u128 {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fingerprint() -> SchemaFingerprint {
        SchemaFingerprint::parse("0123456789abcdef0123456789abcdef").unwrap()
    }

    fn metadata() -> SnapshotMetadata {
        SnapshotMetadata::new(
            Generation(7),
            SourceIdentity::new("5a3b6b75-f12d-11f1-a174-a66001aa3c8a", "pdns"),
            GtidSet::parse("5a3b6b75-f12d-11f1-a174-a66001aa3c8a:1-5").unwrap(),
            UNIX_EPOCH + Duration::from_secs(10),
            UNIX_EPOCH + Duration::from_secs(11),
            fingerprint(),
        )
        .unwrap()
    }

    #[test]
    fn record_roundtrip_with_and_without_target() {
        let base = metadata();
        let decoded = SnapshotMetadata::from_record(&base.to_record()).unwrap();
        assert_eq!(base, decoded);

        let with_target = base
            .clone()
            .with_target(GtidSet::parse("5a3b6b75-f12d-11f1-a174-a66001aa3c8a:1-8").unwrap())
            .unwrap();
        let decoded = SnapshotMetadata::from_record(&with_target.to_record()).unwrap();
        assert_eq!(with_target, decoded);
        assert!(decoded.target_gtid.is_some());
    }

    #[test]
    fn restart_validation_rejects_source_or_schema_change() {
        let metadata = metadata();
        metadata
            .validate_restart(
                &SourceIdentity::new("5a3b6b75-f12d-11f1-a174-a66001aa3c8a", "pdns"),
                &fingerprint(),
            )
            .unwrap();

        let wrong_source = SourceIdentity::new("8d1f2c34-0000-11f1-8c22-0242ac120002", "pdns");
        assert!(metadata
            .validate_restart(&wrong_source, &fingerprint())
            .is_err());

        let wrong_schema = SchemaFingerprint::parse("ffffffffffffffffffffffffffffffff").unwrap();
        assert!(metadata
            .validate_restart(&metadata.source, &wrong_schema)
            .is_err());
    }

    #[test]
    fn rejects_malformed_record() {
        let text = metadata().to_record();
        assert!(SnapshotMetadata::from_record(&text.replace("generation=7\n", "")).is_err());
        assert!(
            SnapshotMetadata::from_record(&text.replace("generation=7", "generation=x")).is_err()
        );
        assert!(SnapshotMetadata::from_record(&format!("{text}extra=1\n")).is_err());
        assert!(SnapshotMetadata::from_record(&format!("{text}generation=8\n")).is_err());
    }

    #[test]
    fn rejects_completion_before_start() {
        let mut metadata = metadata();
        metadata.built_at = metadata.build_started_at - Duration::from_secs(1);
        assert!(metadata.validate().is_err());
    }
}

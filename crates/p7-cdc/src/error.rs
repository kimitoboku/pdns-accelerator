//! Errors shared by the control-plane pieces.

use auth_storage::StorageError;

/// Error returned by the P7 CDC control plane.
#[derive(Debug, thiserror::Error)]
pub enum CdcError {
    #[error("invalid GTID set: {0}")]
    Gtid(#[from] crate::gtid::GtidError),
    #[error("invalid schema metadata: {0}")]
    Schema(String),
    #[error("invalid snapshot metadata: {0}")]
    Metadata(String),
    #[error("PowerDNS row conversion failed: {0}")]
    Storage(#[from] StorageError),
    #[error("MySQL backend failure: {0}")]
    Backend(String),
    #[error("CDC source configuration is invalid: {0}")]
    Configuration(String),
    #[error("snapshot build exceeded the {resource} bound of {limit}")]
    BoundExceeded { resource: &'static str, limit: u64 },
    #[error("CDC generation is invalidated: {0}")]
    Invalidated(String),
    #[error("invalid CDC event: {0}")]
    InvalidEvent(String),
    #[error("CDC gap cannot be applied: {0}")]
    Gap(String),
    #[error("publication rejected: {0}")]
    Publication(String),
}

/// Convenience alias used throughout the crate.
pub type CdcResult<T> = Result<T, CdcError>;

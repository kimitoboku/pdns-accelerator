//! DNSSEC serving support (P5).
//!
//! Presigned proof selection lives in `auth-storage`; this crate owns the
//! serving-mode readiness policy shared by the data plane. Online signing core
//! types (key loading, signing context, signer, denial-proof material, cache,
//! and rollover policy) live in [`keys`], [`signing`], [`cache`], and
//! [`rollover`]. [`service`] wires them into the memory serving path behind an
//! explicit key bundle; handler/SQL online signing and NSEC3 denial remain out
//! of scope and stay fail-closed.

#![forbid(unsafe_code)]

use auth_storage::{DnssecMode, MAX_NSEC3_ITERATIONS};

pub mod cache;
pub mod keys;
pub mod rollover;
pub mod service;
pub mod signing;

pub use cache::{
    canonical_rrset_digest, CacheError, SignatureCache, SignatureCacheKey, SignatureCacheStats,
};
pub use keys::{KeyBundle, KeyError, KeyInfo, ZoneKeySet};
pub use rollover::{
    effective_role, plan_rollover, select_dnskey_signer, select_ordinary_signer, should_rebuild,
    validate_key_set, KeyDefect, KeyRef, KeySetChange, KeyState, RolloverError, RolloverPlan,
    RolloverPolicy, SignerSelection, SigningRole,
};
pub use service::{
    default_signature_validity, OnlineSigningStorage, SignedResponse, SigningService,
    DEFAULT_ONLINE_SIGNING_GENERATION, DEFAULT_SIGNATURE_CACHE_BYTES,
    DEFAULT_SIGNATURE_CACHE_ENTRIES, DEFAULT_SIGNATURE_INCEPTION_SKEW_SECS,
    DEFAULT_SIGNATURE_TIME_BUCKET_SECS, DEFAULT_SIGNATURE_VALIDITY_SECS,
};
pub use signing::{
    Nsec3Cover, Nsec3Match, Nsec3Params, Nsec3Proof, NsecProof, SignatureValidity, Signer,
    SigningContext, SigningError,
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DnssecError {
    #[error("DNSSEC mode {0:?} is not implemented yet (P5)")]
    UnsupportedMode(DnssecMode),
    #[error("NSEC3 iteration count {0} exceeds policy limit {1}")]
    ExcessiveNsec3Iterations(u16, u16),
    #[error("signature error: {0}")]
    Signature(String),
}

pub use auth_storage::MAX_NSEC3_ITERATIONS as MAX_NSEC3_ITERATIONS_POLICY;

/// Returns `Ok` only for modes the data plane can currently serve correctly.
pub fn check_readiness(mode: DnssecMode) -> Result<(), DnssecError> {
    match mode {
        DnssecMode::Unsigned | DnssecMode::PreSigned => Ok(()),
        DnssecMode::OnlineSigning => Err(DnssecError::UnsupportedMode(mode)),
    }
}

pub fn check_nsec3_iterations(iterations: u16) -> Result<(), DnssecError> {
    if iterations > MAX_NSEC3_ITERATIONS {
        Err(DnssecError::ExcessiveNsec3Iterations(
            iterations,
            MAX_NSEC3_ITERATIONS,
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_is_ready() {
        assert!(check_readiness(DnssecMode::Unsigned).is_ok());
    }

    #[test]
    fn presigned_is_ready_but_online_is_refused() {
        assert!(check_readiness(DnssecMode::PreSigned).is_ok());
        assert!(check_readiness(DnssecMode::OnlineSigning).is_err());
    }

    #[test]
    fn nsec3_iteration_bound() {
        assert!(check_nsec3_iterations(MAX_NSEC3_ITERATIONS).is_ok());
        assert!(check_nsec3_iterations(MAX_NSEC3_ITERATIONS + 1).is_err());
    }
}

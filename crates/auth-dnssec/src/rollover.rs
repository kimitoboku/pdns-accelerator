//! Pure rollover policy for online signing (ADR 0010, section 7).
//!
//! This module classifies and selects keys from public [`KeyInfo`] metadata
//! only. It performs no I/O, holds no key material, and is not wired into
//! serving yet. [`ZoneKeySet`](crate::keys::ZoneKeySet) remains the authority
//! for loading keys and for producing `SigningKey` values; the selection
//! rules here mirror `ZoneKeySet::signing_key_for` and never fall back to
//! unsigned serving.
//!
//! # States and retirement
//!
//! PowerDNS `cryptokeys` records carry `active` and `published` but no
//! timestamp, intent, or state field. Consequently `published && !active` is
//! the exact same observation both before a new key is activated
//! (pre-publication) and after an old key stops signing (retirement). This
//! module therefore exposes one [`KeyState::PublishedInactive`] state instead
//! of inventing distinct `PrePublished`/`Retiring` states from data that does
//! not contain the distinction.
//!
//! The operator expresses both phases by toggling `active`; only the direction
//! of an observed transition reveals which one happened. [`plan_rollover`]
//! reports `PrePublished` when a key becomes published and inactive, and
//! `Retired` when an active key stops signing while staying published. If a
//! future key export adds a timestamp or explicit intent, a distinct state can
//! be added then, with an ADR update.
//!
//! # Roles
//!
//! The zone-key flag is mandatory. A key with the SEP flag is a KSK candidate;
//! a key without it is a ZSK candidate. Flags alone cannot tell a KSK from a
//! CSK: both set SEP, and whether a CSK is intended to sign ordinary RRsets is
//! not recorded. The policy resolves this with the same rule as
//! `ZoneKeySet::signing_key_for`: when no active non-SEP (ZSK) key exists, the
//! active SEP key must also sign ordinary RRsets and is reported as
//! [`SigningRole::Csk`]. With an active ZSK present, a SEP key is reported as
//! [`SigningRole::Ksk`] and the ZSK signs ordinary RRsets. This means a
//! single-key zone using a SEP key is ready (the CSK convention), while a
//! ZSK-only zone is not ready for the DNSKEY RRset.
//!
//! # Fail-closed selection
//!
//! Selection returns a typed [`RolloverError`] when no key can fill a role. It
//! never returns an unsigned fallback. Duplicate key IDs or tags and invalid
//! metadata (`active && !published`, missing zone-key flag) reject the whole
//! key set rather than being silently skipped.
//!
//! # Rebuilds
//!
//! A `SigningContext` (not implemented yet) is immutable for a
//! key-set generation. [`should_rebuild`] reports whether the generation
//! changed, and [`plan_rollover`] explains the individual transitions so a
//! caller can rebuild on pre-publication, activation, retirement, revocation,
//! or removal. Pre-publication and retirement both require a rebuild because
//! the previous context may still have selected the key for signing.

use std::collections::{BTreeMap, BTreeSet};

use thiserror::Error;

use crate::keys::KeyInfo;

/// RFC 4034 section 2.1.1 zone-key flag.
pub const DNSKEY_ZONE_KEY_FLAG: u16 = 0x0100;

/// RFC 4034 section 2.1.1 / RFC 3757 secure-entry-point flag.
pub const DNSKEY_SEP_FLAG: u16 = 0x0001;

/// RFC 5011 section 3 revoke flag.
pub const DNSKEY_REVOKE_FLAG: u16 = 0x0080;

/// State of one key as far as the public metadata can determine it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyState {
    /// Active and published. The only state that may sign.
    Active,
    /// Published but not active. This is both pre-publication and retirement;
    /// the public metadata cannot distinguish them. Never signs.
    PublishedInactive,
    /// Neither active nor published. Inert metadata; it is absent from the
    /// DNSKEY RRset and never signs.
    Unpublished,
    /// The REVOKE flag is set. Takes precedence over every other state and
    /// never signs, even if the remaining metadata looks usable.
    Revoked,
    /// Metadata that can never describe a usable signing key.
    Invalid(KeyDefect),
}

impl KeyState {
    /// Classify `info`, failing closed on contradictory metadata.
    pub fn classify(info: &KeyInfo) -> Self {
        if info.flags & DNSKEY_REVOKE_FLAG != 0 {
            Self::Revoked
        } else if info.flags & DNSKEY_ZONE_KEY_FLAG == 0 {
            Self::Invalid(KeyDefect::MissingZoneKeyFlag)
        } else if info.active && info.published {
            Self::Active
        } else if info.active {
            Self::Invalid(KeyDefect::ActiveButUnpublished)
        } else if info.published {
            Self::PublishedInactive
        } else {
            Self::Unpublished
        }
    }

    /// Whether a key in this state may sign any RRset.
    pub fn signs(self) -> bool {
        matches!(self, Self::Active)
    }
}

/// A contradiction in key metadata that makes a key unusable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyDefect {
    /// The DNSKEY zone-key flag is clear; such a key may not sign zone data.
    MissingZoneKeyFlag,
    /// `active=true` with `published=false`; an active key must be published.
    ActiveButUnpublished,
}

impl std::fmt::Display for KeyDefect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingZoneKeyFlag => f.write_str("zone-key flag is not set"),
            Self::ActiveButUnpublished => f.write_str("active key is not published"),
        }
    }
}

/// Signing role of a key.
///
/// [`SigningRole::from_flags`] cannot observe intent, so it reports a SEP key
/// as `Ksk`. [`effective_role`] promotes that key to `Csk` when it is the only
/// active signing-key class and therefore must sign ordinary RRsets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SigningRole {
    /// Signs the DNSKEY RRset only (SEP, with an active ZSK available).
    Ksk,
    /// Signs ordinary RRsets only (no SEP).
    Zsk,
    /// Signs both the DNSKEY RRset and ordinary RRsets (SEP, with no active
    /// ZSK available).
    Csk,
}

impl SigningRole {
    /// Derive a role from DNSKEY flags.
    ///
    /// Returns `None` for revoked keys and keys without the zone-key flag.
    /// This is the flag-only role; use [`effective_role`] for set-dependent
    /// CSK detection.
    pub fn from_flags(flags: u16) -> Option<Self> {
        if flags & DNSKEY_ZONE_KEY_FLAG == 0 || flags & DNSKEY_REVOKE_FLAG != 0 {
            return None;
        }
        if flags & DNSKEY_SEP_FLAG != 0 {
            Some(Self::Ksk)
        } else {
            Some(Self::Zsk)
        }
    }

    /// Whether a key in this role signs the DNSKEY RRset.
    pub fn signs_dnskey(self) -> bool {
        matches!(self, Self::Ksk | Self::Csk)
    }

    /// Whether a key in this role signs ordinary RRsets.
    pub fn signs_ordinary(self) -> bool {
        matches!(self, Self::Zsk | Self::Csk)
    }
}

/// Stable public identity of a key, suitable for cache keys and reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyRef {
    /// PowerDNS `cryptokeys.id`.
    pub key_id: u64,
    /// DNSKEY key tag.
    pub key_tag: u16,
}

impl From<&KeyInfo> for KeyRef {
    fn from(info: &KeyInfo) -> Self {
        Self {
            key_id: info.key_id,
            key_tag: info.key_tag,
        }
    }
}

/// The effective role of `key` in a concrete key set.
///
/// Returns `None` when the key is not active, is revoked, or lacks the
/// zone-key flag. A SEP key becomes `Csk` when no active ZSK exists, because
/// otherwise no key could sign ordinary RRsets and the zone would have to stay
/// `SERVFAIL`.
pub fn effective_role(key: &KeyInfo, keys: &[KeyInfo]) -> Option<SigningRole> {
    if KeyState::classify(key) != KeyState::Active {
        return None;
    }
    let role = SigningRole::from_flags(key.flags)?;
    if role != SigningRole::Ksk {
        return Some(role);
    }
    let has_active_zsk = keys.iter().any(|other| {
        KeyState::classify(other) == KeyState::Active
            && other.flags & DNSKEY_SEP_FLAG == 0
            && other.flags & DNSKEY_ZONE_KEY_FLAG != 0
    });
    Some(if has_active_zsk {
        SigningRole::Ksk
    } else {
        SigningRole::Csk
    })
}

/// Errors produced by key selection. Every variant means the zone is not ready
/// for online signing; none of them permit an unsigned response.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RolloverError {
    /// No active SEP/CSK key can sign the DNSKEY RRset.
    #[error("key set is not ready: no active KSK/CSK for the DNSKEY RRset")]
    NoDnskeySigner,
    /// No active ZSK/CSK key can sign ordinary RRsets.
    #[error("key set is not ready: no active ZSK/CSK for ordinary RRsets")]
    NoOrdinarySigner,
    /// Two keys share a PowerDNS key ID.
    #[error("duplicate key ID {0} in key set")]
    DuplicateKeyId(u64),
    /// Two keys share a DNSKEY key tag, so signatures are ambiguous.
    #[error("duplicate key tag {0} in key set")]
    DuplicateKeyTag(u16),
    /// A key has metadata that can never be used for signing.
    #[error("invalid key {key_id} ({defect})")]
    InvalidKey {
        /// PowerDNS key ID of the offending key.
        key_id: u64,
        /// The contradiction that makes the key unusable.
        defect: KeyDefect,
    },
}

/// Validate the invariants shared by every selection function.
///
/// This mirrors the checks in the bundle loader so a directly constructed
/// [`KeyInfo`] cannot bypass them. A revoked key is valid metadata (it may
/// still be published for RFC 5011 revocation); it is simply never selected.
pub fn validate_key_set(keys: &[KeyInfo]) -> Result<(), RolloverError> {
    let mut key_ids = BTreeSet::new();
    let mut key_tags = BTreeSet::new();
    for key in keys {
        if !key_ids.insert(key.key_id) {
            return Err(RolloverError::DuplicateKeyId(key.key_id));
        }
        if !key_tags.insert(key.key_tag) {
            return Err(RolloverError::DuplicateKeyTag(key.key_tag));
        }
        if let KeyState::Invalid(defect) = KeyState::classify(key) {
            return Err(RolloverError::InvalidKey {
                key_id: key.key_id,
                defect,
            });
        }
    }
    Ok(())
}

/// Choose the key that signs the DNSKEY RRset.
///
/// The active SEP key with the lowest key ID wins, matching the key-ID order
/// used by [`ZoneKeySet::signing_key_for`](crate::keys::ZoneKeySet::signing_key_for).
/// A single active SEP key is a CSK and is returned here as well.
pub fn select_dnskey_signer(keys: &[KeyInfo]) -> Result<&KeyInfo, RolloverError> {
    validate_key_set(keys)?;
    keys.iter()
        .filter(|key| KeyState::classify(key) == KeyState::Active)
        .filter(|key| key.flags & DNSKEY_SEP_FLAG != 0)
        .min_by_key(|key| key.key_id)
        .ok_or(RolloverError::NoDnskeySigner)
}

/// Choose the key that signs ordinary RRsets.
///
/// An active non-SEP (ZSK) key with the lowest key ID wins. When no active ZSK
/// exists, the lowest-ID active SEP key is used as a CSK, matching
/// [`ZoneKeySet::signing_key_for`](crate::keys::ZoneKeySet::signing_key_for).
pub fn select_ordinary_signer(keys: &[KeyInfo]) -> Result<&KeyInfo, RolloverError> {
    validate_key_set(keys)?;
    let zsk = keys
        .iter()
        .filter(|key| KeyState::classify(key) == KeyState::Active)
        .filter(|key| key.flags & DNSKEY_SEP_FLAG == 0)
        .min_by_key(|key| key.key_id);
    zsk.or_else(|| {
        keys.iter()
            .filter(|key| KeyState::classify(key) == KeyState::Active)
            .min_by_key(|key| key.key_id)
    })
    .ok_or(RolloverError::NoOrdinarySigner)
}

/// The two signers a signing context needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignerSelection {
    /// Key selected for the DNSKEY RRset.
    pub dnskey: KeyRef,
    /// Key selected for ordinary RRsets.
    pub ordinary: KeyRef,
}

/// Selection policy for online signing.
///
/// The type carries no configuration in v1; it exists so callers can hold an
/// explicit policy value and so the selection rules have one documented entry
/// point.
#[derive(Clone, Copy, Debug, Default)]
pub struct RolloverPolicy;

impl RolloverPolicy {
    /// Build the default policy.
    pub const fn new() -> Self {
        Self
    }

    /// Select both signers or report why the key set is not ready.
    pub fn select(&self, keys: &[KeyInfo]) -> Result<SignerSelection, RolloverError> {
        Ok(SignerSelection {
            dnskey: KeyRef::from(select_dnskey_signer(keys)?),
            ordinary: KeyRef::from(select_ordinary_signer(keys)?),
        })
    }

    /// Whether the key set can sign both the DNSKEY RRset and ordinary RRsets.
    pub fn is_ready(&self, keys: &[KeyInfo]) -> bool {
        self.select(keys).is_ok()
    }
}

/// Whether a key-set generation change requires a new signing context.
///
/// Generations are opaque hashes produced by
/// [`ZoneKeySet::key_set_generation`](crate::keys::ZoneKeySet::key_set_generation).
/// Any difference must rebuild the context and isolate the signature cache;
/// equality means the loader observed the same key set.
pub fn should_rebuild(old_generation: u64, new_generation: u64) -> bool {
    old_generation != new_generation
}

/// One observed key-set transition that makes a signing context stale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySetChange {
    /// A key was newly added and is already active.
    Added(KeyRef),
    /// A key became published but is not active yet (pre-publication).
    PrePublished(KeyRef),
    /// A published, inactive key became active.
    Activated(KeyRef),
    /// An active key stopped signing but remains published (retirement).
    Retired(KeyRef),
    /// A key was removed from the bundle or withdrawn from publication.
    Removed(KeyRef),
    /// The REVOKE flag was set.
    Revoked(KeyRef),
    /// Same key ID but different public metadata, such as replaced key
    /// material or a changed algorithm.
    Modified(KeyRef),
}

impl KeySetChange {
    /// Identity of the key involved in this transition.
    pub fn key_ref(self) -> KeyRef {
        match self {
            Self::Added(key)
            | Self::PrePublished(key)
            | Self::Activated(key)
            | Self::Retired(key)
            | Self::Removed(key)
            | Self::Revoked(key)
            | Self::Modified(key) => key,
        }
    }
}

/// Result of comparing two key sets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RolloverPlan {
    /// Whether a `SigningContext` must be rebuilt before signing again.
    pub rebuild: bool,
    /// Individual transitions in key-ID order, with new keys appended in
    /// key-ID order. A rebuild can be required with no listed change when the
    /// generation changed for input this comparison does not model (for
    /// example a DNSKEY TTL change).
    pub changes: Vec<KeySetChange>,
}

impl RolloverPlan {
    /// Whether a rebuild is required.
    pub fn rebuild_required(&self) -> bool {
        self.rebuild
    }

    /// Whether the plan found no key-level transitions.
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }
}

/// Compare two key sets and decide whether the signing context must be rebuilt.
///
/// `old_keys` and `new_keys` are expected to have unique key IDs, as guaranteed
/// by the bundle loader. The plan is fail-closed: any generation change forces
/// a rebuild, and so does any observed transition even if the caller passes
/// equal generations.
pub fn plan_rollover(
    old_generation: u64,
    new_generation: u64,
    old_keys: &[KeyInfo],
    new_keys: &[KeyInfo],
) -> RolloverPlan {
    let old_by_id: BTreeMap<u64, &KeyInfo> = old_keys.iter().map(|key| (key.key_id, key)).collect();
    let new_by_id: BTreeMap<u64, &KeyInfo> = new_keys.iter().map(|key| (key.key_id, key)).collect();

    let mut changes = Vec::new();
    for (key_id, old) in &old_by_id {
        match new_by_id.get(key_id) {
            None => changes.push(KeySetChange::Removed(KeyRef::from(*old))),
            Some(new) => {
                if let Some(change) = classify_transition(old, new) {
                    changes.push(change);
                }
            }
        }
    }
    for (key_id, new) in &new_by_id {
        if old_by_id.contains_key(key_id) {
            continue;
        }
        let change = match KeyState::classify(new) {
            KeyState::Active => KeySetChange::Added(KeyRef::from(*new)),
            KeyState::PublishedInactive => KeySetChange::PrePublished(KeyRef::from(*new)),
            KeyState::Revoked => KeySetChange::Revoked(KeyRef::from(*new)),
            KeyState::Unpublished | KeyState::Invalid(_) => KeySetChange::Added(KeyRef::from(*new)),
        };
        changes.push(change);
    }

    RolloverPlan {
        rebuild: should_rebuild(old_generation, new_generation) || !changes.is_empty(),
        changes,
    }
}

fn classify_transition(old: &KeyInfo, new: &KeyInfo) -> Option<KeySetChange> {
    let old_state = KeyState::classify(old);
    let new_state = KeyState::classify(new);
    let key = KeyRef::from(new);

    if new_state == KeyState::Revoked && old_state != KeyState::Revoked {
        return Some(KeySetChange::Revoked(key));
    }
    match (old_state, new_state) {
        (KeyState::Active, KeyState::PublishedInactive) => {
            return Some(KeySetChange::Retired(key));
        }
        (KeyState::PublishedInactive, KeyState::Active) => {
            return Some(KeySetChange::Activated(key));
        }
        (KeyState::Unpublished, KeyState::PublishedInactive) => {
            return Some(KeySetChange::PrePublished(key));
        }
        (KeyState::PublishedInactive | KeyState::Active, KeyState::Unpublished) => {
            return Some(KeySetChange::Removed(key));
        }
        _ => {}
    }
    if old_state != new_state
        || old.flags != new.flags
        || old.key_tag != new.key_tag
        || old.algorithm != new.algorithm
    {
        return Some(KeySetChange::Modified(key));
    }
    None
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::str::FromStr;

    use auth_storage::{Name, Rtype, Ttl};
    use domain::base::iana::{Class, SecurityAlgorithm};
    use domain::base::Record;
    use domain::crypto::sign::{generate, GenerateParams};

    use super::*;
    use crate::keys::KeyBundle;

    const KSK: u16 = DNSKEY_ZONE_KEY_FLAG | DNSKEY_SEP_FLAG;
    const ZSK: u16 = DNSKEY_ZONE_KEY_FLAG;

    fn key(key_id: u64, key_tag: u16, flags: u16, active: bool, published: bool) -> KeyInfo {
        KeyInfo {
            key_id,
            flags,
            key_tag,
            algorithm: SecurityAlgorithm::ED25519,
            active,
            published,
        }
    }

    fn active(key_id: u64, key_tag: u16, flags: u16) -> KeyInfo {
        key(key_id, key_tag, flags, true, true)
    }

    #[test]
    fn ksk_and_zsk_select_distinct_signers() {
        let keys = [active(1, 100, KSK), active(2, 200, ZSK)];
        let selection = RolloverPolicy::new().select(&keys).unwrap();

        assert_eq!(selection.dnskey.key_id, 1);
        assert_eq!(selection.ordinary.key_id, 2);
        assert_eq!(effective_role(&keys[0], &keys), Some(SigningRole::Ksk));
        assert_eq!(effective_role(&keys[1], &keys), Some(SigningRole::Zsk));
        assert!(SigningRole::Ksk.signs_dnskey());
        assert!(!SigningRole::Ksk.signs_ordinary());
        assert!(SigningRole::Zsk.signs_ordinary());
    }

    #[test]
    fn lone_sep_key_is_treated_as_csk_and_zone_is_ready() {
        // Rule: a SEP key with no active non-SEP sibling must sign ordinary
        // RRsets too, otherwise a single-key zone could never be ready. This
        // matches `ZoneKeySet::signing_key_for`'s CSK fallback.
        let keys = [active(1, 100, KSK)];
        assert_eq!(SigningRole::from_flags(KSK), Some(SigningRole::Ksk));
        assert_eq!(effective_role(&keys[0], &keys), Some(SigningRole::Csk));

        let selection = RolloverPolicy::new().select(&keys).unwrap();
        assert_eq!(selection.dnskey, selection.ordinary);
        assert_eq!(selection.dnskey.key_id, 1);
    }

    #[test]
    fn csk_fallback_occurs_when_the_only_zsk_is_not_active() {
        let keys = [active(1, 100, KSK), key(2, 200, ZSK, false, true)];
        let selection = RolloverPolicy::new().select(&keys).unwrap();

        assert_eq!(selection.dnskey.key_id, 1);
        assert_eq!(selection.ordinary.key_id, 1);
        assert_eq!(effective_role(&keys[0], &keys), Some(SigningRole::Csk));
        assert_eq!(effective_role(&keys[1], &keys), None);
    }

    #[test]
    fn zsk_only_is_not_ready_for_the_dnskey_rrset() {
        let keys = [active(1, 100, ZSK)];
        assert_eq!(
            select_dnskey_signer(&keys).unwrap_err(),
            RolloverError::NoDnskeySigner
        );
        assert_eq!(select_ordinary_signer(&keys).unwrap().key_id, 1);
        assert!(!RolloverPolicy::new().is_ready(&keys));
    }

    #[test]
    fn prepublished_key_is_published_but_does_not_sign() {
        let keys = [
            active(1, 100, KSK),
            active(2, 200, ZSK),
            key(3, 300, KSK, false, true),
        ];

        assert_eq!(KeyState::classify(&keys[2]), KeyState::PublishedInactive);
        // Published means it belongs in the DNSKEY RRset even though it does
        // not sign yet.
        assert!(keys[2].published);
        assert_eq!(effective_role(&keys[2], &keys), None);

        let selection = RolloverPolicy::new().select(&keys).unwrap();
        assert_eq!(selection.dnskey.key_id, 1);
        assert_eq!(selection.ordinary.key_id, 2);
    }

    #[test]
    fn active_but_unpublished_key_invalidates_the_set() {
        let keys = [key(1, 100, KSK, true, false)];
        assert_eq!(
            KeyState::classify(&keys[0]),
            KeyState::Invalid(KeyDefect::ActiveButUnpublished)
        );
        assert_eq!(
            validate_key_set(&keys).unwrap_err(),
            RolloverError::InvalidKey {
                key_id: 1,
                defect: KeyDefect::ActiveButUnpublished,
            }
        );
        assert!(RolloverPolicy::new().select(&keys).is_err());
    }

    #[test]
    fn missing_zone_key_flag_invalidates_the_set() {
        let keys = [active(1, 100, DNSKEY_SEP_FLAG)];
        assert_eq!(
            KeyState::classify(&keys[0]),
            KeyState::Invalid(KeyDefect::MissingZoneKeyFlag)
        );
        assert!(SigningRole::from_flags(DNSKEY_SEP_FLAG).is_none());
        assert!(RolloverPolicy::new().select(&keys).is_err());
    }

    #[test]
    fn revoked_key_never_signs() {
        let revoked = active(2, 200, KSK | DNSKEY_REVOKE_FLAG);
        assert_eq!(KeyState::classify(&revoked), KeyState::Revoked);
        assert!(!KeyState::Revoked.signs());
        assert_eq!(SigningRole::from_flags(revoked.flags), None);
        assert_eq!(
            effective_role(&revoked, std::slice::from_ref(&revoked)),
            None
        );
        assert_eq!(
            select_dnskey_signer(std::slice::from_ref(&revoked)).unwrap_err(),
            RolloverError::NoDnskeySigner
        );

        let keys = [active(1, 100, KSK), revoked];
        let selection = RolloverPolicy::new().select(&keys).unwrap();
        assert_eq!(selection.dnskey.key_id, 1);
    }

    #[test]
    fn duplicate_key_id_and_tag_fail_closed() {
        let duplicate_id = [active(1, 100, KSK), active(1, 200, ZSK)];
        assert_eq!(
            validate_key_set(&duplicate_id).unwrap_err(),
            RolloverError::DuplicateKeyId(1)
        );

        let duplicate_tag = [active(1, 100, KSK), active(2, 100, ZSK)];
        assert_eq!(
            validate_key_set(&duplicate_tag).unwrap_err(),
            RolloverError::DuplicateKeyTag(100)
        );
        assert!(RolloverPolicy::new().select(&duplicate_tag).is_err());
    }

    #[test]
    fn generation_change_triggers_rebuild() {
        assert!(should_rebuild(7, 8));
        assert!(!should_rebuild(7, 7));
    }

    #[test]
    fn plan_reports_prepublish_activation_retirement_and_removal() {
        let old = [
            active(1, 100, KSK),
            active(2, 200, ZSK),
            active(3, 300, ZSK),
        ];
        let new = [
            active(1, 100, KSK),
            key(2, 200, ZSK, false, true),
            active(4, 400, ZSK),
            key(5, 500, KSK, false, true),
        ];

        let plan = plan_rollover(10, 11, &old, &new);
        assert!(plan.rebuild_required());
        assert!(plan.changes.contains(&KeySetChange::Retired(KeyRef {
            key_id: 2,
            key_tag: 200,
        })));
        assert!(plan.changes.contains(&KeySetChange::Removed(KeyRef {
            key_id: 3,
            key_tag: 300,
        })));
        assert!(plan.changes.contains(&KeySetChange::Added(KeyRef {
            key_id: 4,
            key_tag: 400,
        })));
        assert!(plan.changes.contains(&KeySetChange::PrePublished(KeyRef {
            key_id: 5,
            key_tag: 500,
        })));
    }

    #[test]
    fn plan_reports_activation_and_revocation() {
        let old = [key(1, 100, KSK, false, true), active(2, 200, KSK)];
        let new = [
            active(1, 100, KSK),
            active(2, 200, KSK | DNSKEY_REVOKE_FLAG),
        ];

        let plan = plan_rollover(20, 21, &old, &new);
        assert!(plan.changes.contains(&KeySetChange::Activated(KeyRef {
            key_id: 1,
            key_tag: 100,
        })));
        assert!(plan.changes.contains(&KeySetChange::Revoked(KeyRef {
            key_id: 2,
            key_tag: 200,
        })));
    }

    #[test]
    fn same_generation_and_keys_do_not_rebuild() {
        let keys = [active(1, 100, KSK), active(2, 200, ZSK)];
        let plan = plan_rollover(42, 42, &keys, &keys);
        assert!(!plan.rebuild_required());
        assert!(plan.is_empty());
    }

    #[test]
    fn rebuild_is_required_for_unmodelled_generation_changes() {
        let keys = [active(1, 100, KSK)];
        let plan = plan_rollover(42, 43, &keys, &keys);
        assert!(plan.rebuild_required());
        assert!(plan.is_empty());
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "pdns-rollover-{tag}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn write_file(path: &Path, text: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(not(unix))]
    fn write_file(path: &Path, text: &str, _mode: u32) {
        fs::write(path, text).unwrap();
    }

    fn write_generated_key(dir: &Path, id: u64, zone: &Name, flags: u16, meta: &str) {
        let (secret, dnskey) = generate(&GenerateParams::Ed25519, flags).unwrap();
        let mut private = String::new();
        secret.format_as_bind(&mut private).unwrap();
        let record = Record::new(zone.clone(), Class::IN, Ttl::from_secs(3600), dnskey);
        let public = domain::dnssec::common::display_as_bind(&record).to_string();
        write_file(&dir.join(format!("{id}.key")), &public, 0o644);
        write_file(&dir.join(format!("{id}.private")), &private, 0o600);
        write_file(&dir.join(format!("{id}.meta")), meta, 0o644);
    }

    #[test]
    fn policy_matches_zone_key_set_selection() {
        let dir = TempDir::new("consistency");
        let zone = Name::from_str("example.com.").unwrap();
        write_generated_key(dir.path(), 1, &zone, KSK, "active=true\npublished=true\n");
        write_generated_key(dir.path(), 2, &zone, ZSK, "active=true\npublished=true\n");
        write_generated_key(dir.path(), 3, &zone, KSK, "active=false\npublished=true\n");

        let bundle = KeyBundle::load(dir.path()).unwrap();
        let set = bundle.zone(&zone).unwrap();
        let keys: Vec<KeyInfo> = set.keys().cloned().collect();
        let policy = RolloverPolicy::new();
        let selection = policy.select(&keys).unwrap();

        assert_eq!(set.is_ready(), policy.is_ready(&keys));
        assert_eq!(
            selection.dnskey.key_tag,
            set.signing_key_for(Rtype::DNSKEY)
                .unwrap()
                .dnskey()
                .key_tag()
        );
        assert_eq!(
            selection.ordinary.key_tag,
            set.signing_key_for(Rtype::A).unwrap().dnskey().key_tag()
        );
    }
}

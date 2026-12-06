//! Online-signing key bundle parsing (ADR 0010).
//!
//! A bundle is an operator-exported directory outside the repository. Each key
//! has three files sharing a numeric stem:
//!
//! - `<id>.key` — one BIND-format DNSKEY record line;
//! - `<id>.private` — the exact PowerDNS `cryptokeys.content` text;
//! - `<id>.meta` — `key=value` metadata (`active`, `published`, optional
//!   `domain_id`, `ttl`, `zone`).
//!
//! The loader validates the key pair, algorithm, flags, owner, key tag, and
//! file permissions. It never logs key material. Serving is not wired here;
//! `OnlineSigning` stays `SERVFAIL` until the signing context and signer exist.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::str::FromStr;

use auth_storage::{Name, Rdata, Rrset, Rtype, Ttl};
use domain::base::iana::SecurityAlgorithm;
use domain::crypto::sign::{KeyPair, SecretKeyBytes, SignRaw};
use domain::dnssec::common::parse_from_bind;
use domain::dnssec::sign::keys::SigningKey;
use domain::rdata::Dnskey;

/// Maximum size of a single key bundle file.
pub const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

/// Maximum number of keys accepted in one bundle directory.
pub const MAX_KEYS_PER_BUNDLE: usize = 64;

/// Default DNSKEY TTL when the `.key` file omits one.
pub const DEFAULT_DNSKEY_TTL: u32 = 3600;

const ZONE_KEY_FLAG: u16 = 0x0100;
const SEP_FLAG: u16 = 0x0001;
const REVOKE_FLAG: u16 = 0x0080;

/// Errors produced while loading an online-signing key bundle.
///
/// Messages identify the key file or key ID, never the key bytes.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("key bundle I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid key bundle: {0}")]
    Invalid(String),
    #[error("unsupported DNSSEC algorithm {0}; v1 accepts 13 (ECDSAP256SHA256) and 15 (ED25519)")]
    UnsupportedAlgorithm(u8),
    #[error("key {key_id}: {message}")]
    Key { key_id: u64, message: String },
    #[error("key {key_id}: private and public key do not match")]
    KeyMismatch { key_id: u64 },
}

/// Public metadata for one key. Contains no private material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    pub key_id: u64,
    pub flags: u16,
    pub key_tag: u16,
    pub algorithm: SecurityAlgorithm,
    pub active: bool,
    pub published: bool,
}

struct KeyEntry {
    info: KeyInfo,
    signing: Option<SigningKey<Vec<u8>, KeyPair>>,
}

/// Validated keys for one zone apex.
pub struct ZoneKeySet {
    apex: Name,
    dnskey: Rrset,
    key_set_generation: u64,
    entries: Vec<KeyEntry>,
}

impl std::fmt::Debug for ZoneKeySet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZoneKeySet")
            .field("apex", &self.apex)
            .field("key_set_generation", &self.key_set_generation)
            .field("keys", &self.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl ZoneKeySet {
    /// Zone apex shared by every key in this set.
    pub fn apex(&self) -> &Name {
        &self.apex
    }

    /// DNSKEY RRset containing every `published` key.
    pub fn dnskey_rrset(&self) -> &Rrset {
        &self.dnskey
    }

    /// Stable identifier of this key set, used for cache invalidation.
    pub fn key_set_generation(&self) -> u64 {
        self.key_set_generation
    }

    /// Public key metadata, in key-ID order.
    pub fn keys(&self) -> impl Iterator<Item = &KeyInfo> {
        self.entries.iter().map(|entry| &entry.info)
    }

    /// Number of keys that appear in the DNSKEY RRset.
    pub fn published_key_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| entry.info.published)
            .count()
    }

    /// Whether the set can sign both the DNSKEY RRset and ordinary RRsets.
    ///
    /// A zone with no active key, or with only a non-SEP key, is not ready and
    /// must remain `SERVFAIL`.
    pub fn is_ready(&self) -> bool {
        !self.dnskey.data.is_empty()
            && self.signing_key_for(Rtype::DNSKEY).is_some()
            && self.signing_key_for(Rtype::A).is_some()
    }

    /// Select the active signing key for an RRset type.
    ///
    /// DNSKEY uses an active SEP/KSK. Other types prefer an active non-SEP/ZSK
    /// and fall back to a SEP key so a combined-signing key (CSK) works.
    pub fn signing_key_for(&self, rtype: Rtype) -> Option<&SigningKey<Vec<u8>, KeyPair>> {
        let wants_sep = rtype == Rtype::DNSKEY;
        let primary = self.entries.iter().find(|entry| {
            entry.info.active
                && if wants_sep {
                    entry.info.flags & SEP_FLAG != 0
                } else {
                    entry.info.flags & SEP_FLAG == 0
                }
        });
        let chosen = if wants_sep {
            primary
        } else {
            primary.or_else(|| self.entries.iter().find(|entry| entry.info.active))
        };
        chosen.and_then(|entry| entry.signing.as_ref())
    }
}

/// Keys loaded from one bundle directory, grouped by zone apex.
pub struct KeyBundle {
    zones: BTreeMap<Name, ZoneKeySet>,
}

impl std::fmt::Debug for KeyBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyBundle")
            .field("zones", &self.zones.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl KeyBundle {
    /// Load and validate every `<id>.key` file in `dir`.
    pub fn load(dir: impl AsRef<Path>) -> Result<Self, KeyError> {
        let dir = dir.as_ref();
        let mut key_paths = Vec::new();
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().and_then(|ext| ext.to_str()) == Some("key") {
                key_paths.push(path);
            }
        }
        if key_paths.is_empty() {
            return Err(KeyError::Invalid(format!(
                "{}: no .key files",
                dir.display()
            )));
        }
        if key_paths.len() > MAX_KEYS_PER_BUNDLE {
            return Err(KeyError::Invalid(format!(
                "{}: more than {MAX_KEYS_PER_BUNDLE} keys",
                dir.display()
            )));
        }
        key_paths.sort();

        let mut by_zone: BTreeMap<Name, Vec<ParsedKey>> = BTreeMap::new();
        for key_path in key_paths {
            let key = load_key(&key_path)?;
            by_zone.entry(key.owner.clone()).or_default().push(key);
        }

        let mut zones = BTreeMap::new();
        for (apex, keys) in by_zone {
            zones.insert(apex.clone(), build_zone(apex, keys)?);
        }
        Ok(Self { zones })
    }

    /// All zone key sets in the bundle.
    pub fn zones(&self) -> impl Iterator<Item = &ZoneKeySet> {
        self.zones.values()
    }

    /// Key set for one apex, if present.
    pub fn zone(&self, apex: &Name) -> Option<&ZoneKeySet> {
        self.zones.get(apex)
    }

    /// Take ownership of one zone's key set, if present.
    ///
    /// This is the ownership-transfer counterpart to [`KeyBundle::zone`] for
    /// callers that build a [`crate::signing::SigningContext`].
    pub fn into_zone(mut self, apex: &Name) -> Option<ZoneKeySet> {
        self.zones.remove(apex)
    }

    pub fn is_empty(&self) -> bool {
        self.zones.is_empty()
    }
}

struct ParsedKey {
    owner: Name,
    info: KeyInfo,
    ttl: Ttl,
    dnskey: Dnskey<Vec<u8>>,
    signing: Option<SigningKey<Vec<u8>, KeyPair>>,
}

struct Metadata {
    domain_id: Option<i64>,
    active: bool,
    published: bool,
    ttl: Option<u32>,
    zone: Option<Name>,
}

fn load_key(key_path: &Path) -> Result<ParsedKey, KeyError> {
    let key_id = key_path
        .file_stem()
        .and_then(|stem| stem.to_str())
        .and_then(|stem| stem.parse::<u64>().ok())
        .ok_or_else(|| {
            KeyError::Invalid(format!(
                "{}: key file name must be a numeric ID",
                key_path.display()
            ))
        })?;
    let private_path = key_path.with_extension("private");
    let meta_path = key_path.with_extension("meta");

    let key_text = read_text(key_path, key_id)?;
    let record = parse_from_bind::<Vec<u8>>(&key_text).map_err(|_| KeyError::Key {
        key_id,
        message: "invalid DNSKEY file".into(),
    })?;
    let mut owner = record.owner().clone();
    owner.make_canonical();
    let ttl = if record.ttl().as_secs() == 0 {
        Ttl::from_secs(DEFAULT_DNSKEY_TTL)
    } else {
        record.ttl()
    };
    let dnskey = record.data().clone();

    let metadata = parse_metadata(&read_text(&meta_path, key_id)?, key_id)?;
    if metadata.domain_id.is_some_and(|id| id <= 0) {
        return Err(KeyError::Key {
            key_id,
            message: "domain_id must be positive".into(),
        });
    }
    if let Some(zone) = &metadata.zone {
        if zone != &owner {
            return Err(KeyError::Key {
                key_id,
                message: "zone metadata does not match the DNSKEY owner".into(),
            });
        }
    }

    let flags = dnskey.flags();
    let algorithm = dnskey.algorithm();
    let algorithm_number = algorithm.to_int();
    if !matches!(algorithm_number, 13 | 15) {
        return Err(KeyError::UnsupportedAlgorithm(algorithm_number));
    }
    if dnskey.protocol() != 3 {
        return Err(KeyError::Key {
            key_id,
            message: "DNSKEY protocol must be 3".into(),
        });
    }
    if flags & ZONE_KEY_FLAG == 0 {
        return Err(KeyError::Key {
            key_id,
            message: "DNSKEY zone-key flag is not set".into(),
        });
    }
    if flags & REVOKE_FLAG != 0 {
        return Err(KeyError::Key {
            key_id,
            message: "revoked keys cannot be used for signing".into(),
        });
    }
    if metadata.active && !metadata.published {
        return Err(KeyError::Key {
            key_id,
            message: "an active key must also be published".into(),
        });
    }

    let private_metadata = fs::symlink_metadata(&private_path)?;
    ensure_private_file(&private_path, &private_metadata)?;
    let private_text = read_text(&private_path, key_id)?;
    let secret = SecretKeyBytes::parse_from_bind(&private_text).map_err(|_| KeyError::Key {
        key_id,
        message: "invalid private-key text".into(),
    })?;
    if secret.algorithm() != algorithm {
        return Err(KeyError::Key {
            key_id,
            message: "private key algorithm does not match the DNSKEY".into(),
        });
    }
    let key_pair =
        KeyPair::from_bytes(&secret, &dnskey).map_err(|_| KeyError::KeyMismatch { key_id })?;
    let derived = key_pair.dnskey();
    if derived.key_tag() != dnskey.key_tag()
        || derived.public_key().as_slice() != dnskey.public_key().as_slice()
    {
        return Err(KeyError::KeyMismatch { key_id });
    }

    let signing = if metadata.active {
        Some(SigningKey::new(owner.clone(), flags, key_pair))
    } else {
        None
    };

    Ok(ParsedKey {
        owner,
        info: KeyInfo {
            key_id,
            flags,
            key_tag: dnskey.key_tag(),
            algorithm,
            active: metadata.active,
            published: metadata.published,
        },
        ttl: metadata.ttl.map(Ttl::from_secs).unwrap_or(ttl),
        dnskey,
        signing,
    })
}

fn build_zone(apex: Name, mut keys: Vec<ParsedKey>) -> Result<ZoneKeySet, KeyError> {
    keys.sort_by_key(|key| key.info.key_id);

    let mut key_ids = HashSet::new();
    let mut key_tags = HashSet::new();
    for key in &keys {
        if !key_ids.insert(key.info.key_id) {
            return Err(KeyError::Invalid(format!(
                "duplicate key ID {} for {apex}",
                key.info.key_id
            )));
        }
        if !key_tags.insert(key.info.key_tag) {
            return Err(KeyError::Key {
                key_id: key.info.key_id,
                message: "duplicate key tag in the zone".into(),
            });
        }
    }

    let published: Vec<&ParsedKey> = keys.iter().filter(|key| key.info.published).collect();
    if published.is_empty() {
        return Err(KeyError::Invalid(format!("{apex}: no published DNSKEY")));
    }
    let ttl = published[0].ttl;
    if published.iter().any(|key| key.ttl != ttl) {
        return Err(KeyError::Invalid(format!(
            "{apex}: published DNSKEYs must share one TTL"
        )));
    }

    let data = published
        .iter()
        .map(|key| Rdata::Dnskey(key.dnskey.clone()))
        .collect();
    let dnskey = Rrset::new(apex.clone(), ttl, data)
        .map_err(|err| KeyError::Invalid(format!("{apex}: invalid DNSKEY RRset: {err}")))?;

    let key_set_generation = key_set_generation(&keys);
    let entries = keys
        .into_iter()
        .map(|key| KeyEntry {
            info: key.info,
            signing: key.signing,
        })
        .collect();

    Ok(ZoneKeySet {
        apex,
        dnskey,
        key_set_generation,
        entries,
    })
}

fn key_set_generation(keys: &[ParsedKey]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for key in keys {
        for byte in key.info.key_id.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        for byte in key.info.key_tag.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        for byte in key.info.flags.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        for byte in key.ttl.as_secs().to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= u64::from(key.info.algorithm.to_int());
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        hash ^= u64::from(key.info.active);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        hash ^= u64::from(key.info.published);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        for byte in key.dnskey.public_key().as_slice() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    hash
}

fn parse_metadata(text: &str, key_id: u64) -> Result<Metadata, KeyError> {
    let mut values = BTreeMap::new();
    for (line_number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line.split_once('=').ok_or_else(|| KeyError::Key {
            key_id,
            message: format!("metadata line {} is not key=value", line_number + 1),
        })?;
        let name = name.trim();
        if !matches!(name, "domain_id" | "active" | "published" | "ttl" | "zone") {
            return Err(KeyError::Key {
                key_id,
                message: format!("unknown metadata field {name:?}"),
            });
        }
        if values.insert(name, value.trim()).is_some() {
            return Err(KeyError::Key {
                key_id,
                message: format!("duplicate metadata field {name:?}"),
            });
        }
    }

    let required = |name: &str| -> Result<&str, KeyError> {
        values.get(name).copied().ok_or_else(|| KeyError::Key {
            key_id,
            message: format!("missing metadata field {name:?}"),
        })
    };

    Ok(Metadata {
        domain_id: values
            .get("domain_id")
            .map(|value| {
                value.parse::<i64>().map_err(|_| KeyError::Key {
                    key_id,
                    message: "domain_id is not an integer".into(),
                })
            })
            .transpose()?,
        active: parse_bool(required("active")?, key_id, "active")?,
        published: parse_bool(required("published")?, key_id, "published")?,
        ttl: values
            .get("ttl")
            .map(|value| {
                value.parse::<u32>().map_err(|_| KeyError::Key {
                    key_id,
                    message: "ttl is not an integer".into(),
                })
            })
            .transpose()?,
        zone: values
            .get("zone")
            .map(|value| {
                Name::from_str(value).map_err(|_| KeyError::Key {
                    key_id,
                    message: "zone is not a valid domain name".into(),
                })
            })
            .transpose()?,
    })
}

fn parse_bool(value: &str, key_id: u64, field: &str) -> Result<bool, KeyError> {
    match value {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(KeyError::Key {
            key_id,
            message: format!("{field} must be true/false or 1/0"),
        }),
    }
}

fn read_text(path: &Path, key_id: u64) -> Result<String, KeyError> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(KeyError::Key {
            key_id,
            message: format!("{}: symlinks are not allowed", path.display()),
        });
    }
    if !metadata.is_file() {
        return Err(KeyError::Key {
            key_id,
            message: format!("{}: not a regular file", path.display()),
        });
    }
    if metadata.len() > MAX_KEY_FILE_BYTES {
        return Err(KeyError::Key {
            key_id,
            message: format!("{}: file is too large", path.display()),
        });
    }
    Ok(fs::read_to_string(path)?)
}

#[cfg(unix)]
fn ensure_private_file(path: &Path, metadata: &fs::Metadata) -> Result<(), KeyError> {
    use std::os::unix::fs::PermissionsExt;

    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(KeyError::Invalid(format!(
            "{}: private key file must be 0600",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_file(_path: &Path, _metadata: &fs::Metadata) -> Result<(), KeyError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use domain::base::iana::Class;
    use domain::base::Record;
    use domain::crypto::sign::{generate, GenerateParams};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("pdns-keys-{tag}-{}-{nanos}", std::process::id()));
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

    fn generated_key(
        apex: &Name,
        params: GenerateParams,
        flags: u16,
    ) -> (SecretKeyBytes, Dnskey<Vec<u8>>, String, String) {
        let (secret, dnskey) = generate(&params, flags).unwrap();
        let mut private = String::new();
        secret.format_as_bind(&mut private).unwrap();
        let record = Record::new(
            apex.clone(),
            Class::IN,
            Ttl::from_secs(3600),
            dnskey.clone(),
        );
        let public = domain::dnssec::common::display_as_bind(&record).to_string();
        (secret, dnskey, private, public)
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

    fn write_key(dir: &Path, id: u64, public: &str, private: &str, meta: &str) {
        write_file(&dir.join(format!("{id}.key")), public, 0o644);
        write_file(&dir.join(format!("{id}.private")), private, 0o600);
        write_file(&dir.join(format!("{id}.meta")), meta, 0o644);
    }

    fn apex(name: &str) -> Name {
        Name::from_str(name).unwrap()
    }

    #[test]
    fn loads_ed25519_key_set() {
        let dir = TempDir::new("ed25519");
        let zone = apex("example.com.");
        let (_, _, private, public) = generated_key(&zone, GenerateParams::Ed25519, 257);
        write_key(
            dir.path(),
            1,
            &public,
            &private,
            "domain_id=1\nactive=true\npublished=true\nttl=3600\n",
        );

        let bundle = KeyBundle::load(dir.path()).unwrap();
        let keys = bundle.zone(&zone).unwrap();
        assert!(keys.is_ready());
        assert_eq!(keys.published_key_count(), 1);
        assert_eq!(keys.dnskey_rrset().data.len(), 1);
        assert_eq!(
            keys.keys().next().unwrap().algorithm,
            SecurityAlgorithm::ED25519
        );
        assert!(keys.signing_key_for(Rtype::DNSKEY).is_some());
        assert!(keys.signing_key_for(Rtype::A).is_some());
        assert_ne!(keys.key_set_generation(), 0);
    }

    #[test]
    fn rejects_unsupported_algorithm() {
        let dir = TempDir::new("p384");
        let zone = apex("example.com.");
        let (_, _, private, public) = generated_key(&zone, GenerateParams::EcdsaP384Sha384, 257);
        write_key(
            dir.path(),
            1,
            &public,
            &private,
            "active=true\npublished=true\n",
        );

        match KeyBundle::load(dir.path()) {
            Err(KeyError::UnsupportedAlgorithm(14)) => {}
            other => panic!("expected unsupported algorithm, got {other:?}"),
        }
    }

    #[test]
    fn rejects_active_key_that_is_not_published() {
        let dir = TempDir::new("active-unpublished");
        let zone = apex("example.com.");
        let (_, _, private, public) = generated_key(&zone, GenerateParams::Ed25519, 257);
        write_key(
            dir.path(),
            1,
            &public,
            &private,
            "active=true\npublished=false\n",
        );

        assert!(KeyBundle::load(dir.path()).is_err());
    }

    #[test]
    fn rejects_private_public_mismatch() {
        let dir = TempDir::new("mismatch");
        let zone = apex("example.com.");
        let (_, _, private, _) = generated_key(&zone, GenerateParams::Ed25519, 257);
        let (_, _, _, other_public) = generated_key(&zone, GenerateParams::Ed25519, 257);
        write_key(
            dir.path(),
            1,
            &other_public,
            &private,
            "active=true\npublished=true\n",
        );

        match KeyBundle::load(dir.path()) {
            Err(KeyError::KeyMismatch { key_id: 1 }) => {}
            other => panic!("expected key mismatch, got {other:?}"),
        }
    }

    #[test]
    fn inactive_published_key_builds_dnskey_but_is_not_ready() {
        let dir = TempDir::new("prepublished");
        let zone = apex("example.com.");
        let (_, _, private, public) = generated_key(&zone, GenerateParams::Ed25519, 257);
        write_key(
            dir.path(),
            1,
            &public,
            &private,
            "active=false\npublished=true\n",
        );

        let bundle = KeyBundle::load(dir.path()).unwrap();
        let keys = bundle.zone(&zone).unwrap();
        assert!(!keys.is_ready());
        assert_eq!(keys.dnskey_rrset().data.len(), 1);
    }

    #[test]
    fn loads_two_zones() {
        let dir = TempDir::new("two-zones");
        for (id, name, flags) in [(1, "a.example.", 257), (2, "b.example.", 257)] {
            let zone = apex(name);
            let (_, _, private, public) = generated_key(&zone, GenerateParams::Ed25519, flags);
            write_key(
                dir.path(),
                id,
                &public,
                &private,
                "active=true\npublished=true\n",
            );
        }

        let bundle = KeyBundle::load(dir.path()).unwrap();
        assert_eq!(bundle.zones().count(), 2);
        assert!(bundle.zone(&apex("a.example.")).unwrap().is_ready());
        assert!(bundle.zone(&apex("b.example.")).unwrap().is_ready());
    }

    #[test]
    fn rejects_unknown_metadata_field() {
        let dir = TempDir::new("bad-meta");
        let zone = apex("example.com.");
        let (_, _, private, public) = generated_key(&zone, GenerateParams::Ed25519, 257);
        write_key(
            dir.path(),
            1,
            &public,
            &private,
            "active=true\npublished=true\nsecret=oops\n",
        );

        assert!(KeyBundle::load(dir.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_group_readable_private_key() {
        let dir = TempDir::new("permissions");
        let zone = apex("example.com.");
        let (_, _, private, public) = generated_key(&zone, GenerateParams::Ed25519, 257);
        write_file(&dir.path().join("1.key"), &public, 0o644);
        write_file(&dir.path().join("1.private"), &private, 0o644);
        write_file(
            &dir.path().join("1.meta"),
            "active=true\npublished=true\n",
            0o644,
        );

        match KeyBundle::load(dir.path()) {
            Err(KeyError::Invalid(message)) => assert!(message.contains("0600")),
            other => panic!("expected permission error, got {other:?}"),
        }
    }
}

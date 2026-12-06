#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use auth_dnssec::{
    default_signature_validity, KeyBundle, OnlineSigningStorage, SigningService,
    DEFAULT_ONLINE_SIGNING_GENERATION,
};
#[cfg(feature = "sql")]
use auth_storage::sql::SqlStorage;
use auth_storage::{
    AuthoritativeStorage, DnssecMode, MemoryStorage, MemoryZoneBuilder, Name, QueryContext,
    ResolutionContext, Rtype, StorageError, ZoneSnapshot,
};
use auth_transport::{serve_tcp, serve_udp, TransportPolicy};
use clap::Parser;
use handler_client::{HandlerConfig, HandlerStorage};
use name_index::{Generation, IndexPolicy, IndexedStorage, NameIndexSnapshot, PublishedNameIndex};
#[cfg(feature = "cdc")]
use p7_cdc::{CdcIndex, CdcRuntime, CdcRuntimeConfig};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[cfg(feature = "cdc")]
enum CdcFallback {
    Sql(SqlStorage),
    Handler(HandlerStorage),
}

#[cfg(feature = "cdc")]
impl AuthoritativeStorage for CdcFallback {
    async fn resolve_context(
        &self,
        query: &QueryContext,
    ) -> Result<ResolutionContext, StorageError> {
        match self {
            Self::Sql(storage) => storage.resolve_context(query).await,
            Self::Handler(storage) => storage.resolve_context(query).await,
        }
    }
}

enum Backend {
    Memory(MemoryStorage),
    Online(OnlineSigningStorage<MemoryStorage>),
    Indexed(IndexedStorage<MemoryStorage>),
    Handler(HandlerStorage),
    #[cfg(feature = "sql")]
    Sql(SqlStorage),
    #[cfg(feature = "cdc")]
    Cdc(CdcIndex<CdcFallback>),
}

impl AuthoritativeStorage for Backend {
    async fn resolve_context(
        &self,
        query: &QueryContext,
    ) -> Result<ResolutionContext, StorageError> {
        match self {
            Backend::Memory(storage) => storage.resolve_context(query).await,
            Backend::Online(storage) => storage.resolve_context(query).await,
            Backend::Indexed(storage) => storage.resolve_context(query).await,
            Backend::Handler(storage) => storage.resolve_context(query).await,
            #[cfg(feature = "sql")]
            Backend::Sql(storage) => storage.resolve_context(query).await,
            #[cfg(feature = "cdc")]
            Backend::Cdc(storage) => storage.resolve_context(query).await,
        }
    }
}

const DEMO_ZONE: &str = r#"
example.com.        3600 IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300
example.com.        3600 IN NS  ns1.example.com.
ns1.example.com.    3600 IN A   192.0.2.53
example.com.         300 IN A   192.0.2.1
www.example.com.     300 IN A   192.0.2.10
alias.example.com.   300 IN CNAME www.example.com.
*.wild.example.com.  120 IN A   192.0.2.99
"#;

#[derive(Debug, Parser)]
#[command(
    name = "auth-server",
    about = "Authoritative DNS data plane over memory, SQL reference, or handler RPC"
)]
struct Args {
    /// UDP and TCP listen address.
    #[arg(long, default_value = "127.0.0.1:5353", env = "AUTH_LISTEN")]
    listen: SocketAddr,

    /// Optional zonefile. The demo zone is served when omitted.
    #[arg(long, env = "AUTH_ZONE_FILE")]
    zone_file: Option<PathBuf>,

    /// Directory of `*.zone` files, one zone per file. The file stem is the
    /// zone apex (for example `example.com.zone` serves `example.com.`).
    #[arg(long, env = "AUTH_ZONE_DIR")]
    zone_dir: Option<PathBuf>,

    /// Zone apex used for the loaded zonefile.
    #[arg(long, default_value = "example.com.", env = "AUTH_ZONE_ORIGIN")]
    origin: String,

    /// Zone identifier exposed to the engine.
    #[arg(long, default_value_t = 1, env = "AUTH_ZONE_ID")]
    zone_id: i64,

    /// Disable the TCP listener.
    #[arg(long, env = "AUTH_DISABLE_TCP", default_value_t = false)]
    disable_tcp: bool,

    /// Use a MySQL handler adapter over this Unix socket instead of memory.
    #[arg(long, env = "AUTH_HANDLER_SOCKET")]
    handler_socket: Option<PathBuf>,

    /// Number of pooled handler RPC connections.
    #[arg(long, default_value_t = 1, env = "AUTH_HANDLER_CONNECTIONS")]
    handler_connections: usize,

    /// Use the SQL reference adapter against this MySQL URL (test/benchmark only).
    #[cfg(feature = "sql")]
    #[arg(long, env = "AUTH_MYSQL_URL")]
    mysql_url: Option<String>,

    /// Build and continuously update a P7 name index from this MySQL URL.
    #[cfg(feature = "cdc")]
    #[arg(long, env = "AUTH_CDC_URL")]
    cdc_url: Option<String>,

    /// Directory for temporary raw binlog files read by the CDC control plane.
    #[cfg(feature = "cdc")]
    #[arg(long, env = "AUTH_CDC_BINLOG_DIR")]
    cdc_binlog_dir: Option<PathBuf>,

    /// External mysqlbinlog binary or wrapper used by the CDC transport.
    #[cfg(feature = "cdc")]
    #[arg(long, env = "AUTH_CDC_MYSQLBINLOG", default_value = "mysqlbinlog")]
    cdc_mysqlbinlog: PathBuf,

    /// CDC tail poll interval in milliseconds.
    #[cfg(feature = "cdc")]
    #[arg(long, env = "AUTH_CDC_POLL_MS", default_value_t = 1000)]
    cdc_poll_ms: u64,

    /// Minimum interval between published CDC generations in milliseconds.
    #[cfg(feature = "cdc")]
    #[arg(long, env = "AUTH_CDC_PUBLISH_MS", default_value_t = 5000)]
    cdc_publish_ms: u64,

    /// Retry interval after a failed build or invalidation, in milliseconds.
    #[cfg(feature = "cdc")]
    #[arg(long, env = "AUTH_CDC_RETRY_MS", default_value_t = 5000)]
    cdc_retry_ms: u64,

    /// Maximum transaction lag while the fast path remains enabled.
    #[cfg(feature = "cdc")]
    #[arg(long, env = "AUTH_CDC_MAX_LAG", default_value_t = 1000)]
    cdc_max_lag: u64,

    /// Require a quiet GTID window before publishing a generation.
    #[cfg(feature = "cdc")]
    #[arg(long, env = "AUTH_CDC_REQUIRE_QUIESCENCE", default_value_t = false)]
    cdc_require_quiescence: bool,

    /// Quiescence observation window in milliseconds.
    #[cfg(feature = "cdc")]
    #[arg(long, env = "AUTH_CDC_QUIESCENCE_MS", default_value_t = 100)]
    cdc_quiescence_ms: u64,

    /// Optional atomic CDC readiness/status file.
    #[cfg(feature = "cdc")]
    #[arg(long, env = "AUTH_CDC_STATUS_FILE")]
    cdc_status_file: Option<PathBuf>,

    /// Keep fetched binlog files for debugging.
    #[cfg(feature = "cdc")]
    #[arg(long, env = "AUTH_CDC_KEEP_BINLOGS", default_value_t = false)]
    cdc_keep_binlogs: bool,

    /// Build a P7 immutable name index over the memory zone.
    #[arg(long, env = "AUTH_NAME_INDEX", default_value_t = false)]
    name_index: bool,

    /// Online-signing key bundle directory (memory backend only).
    #[arg(long, env = "AUTH_DNSSEC_KEY_BUNDLE")]
    dnssec_key_bundle: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let mut origin = Name::from_str(&args.origin)?;
    origin.make_canonical();

    if args.handler_connections == 0 {
        return Err("--handler-connections must be at least 1".into());
    }
    #[cfg(feature = "cdc")]
    if args.cdc_url.is_some() {
        if args.zone_file.is_some()
            || args.zone_dir.is_some()
            || args.name_index
            || args.dnssec_key_bundle.is_some()
            || args.mysql_url.is_some()
        {
            return Err(
                "--cdc-url cannot be combined with memory, --mysql-url, --name-index, or \
                 --dnssec-key-bundle modes"
                    .into(),
            );
        }
        if args.cdc_poll_ms == 0 || args.cdc_publish_ms == 0 || args.cdc_retry_ms == 0 {
            return Err("CDC intervals must be greater than zero".into());
        }
    }
    if args.zone_file.is_some() && args.zone_dir.is_some() {
        return Err("--zone-file and --zone-dir are mutually exclusive".into());
    }
    if args.zone_dir.is_some() && args.handler_socket.is_some() {
        return Err("--zone-dir requires the memory backend".into());
    }
    #[cfg(feature = "sql")]
    if args.zone_dir.is_some() && args.mysql_url.is_some() {
        return Err("--zone-dir requires the memory backend".into());
    }
    if args.zone_dir.is_some() && args.dnssec_key_bundle.is_some() {
        return Err("--dnssec-key-bundle requires a single --zone-file".into());
    }
    if args.name_index && args.handler_socket.is_some() {
        return Err("--name-index currently requires the memory backend".into());
    }
    #[cfg(feature = "sql")]
    if args.name_index && args.mysql_url.is_some() {
        return Err("--name-index currently requires the memory backend".into());
    }
    if args.dnssec_key_bundle.is_some() && args.handler_socket.is_some() {
        return Err("--dnssec-key-bundle requires the memory backend".into());
    }
    #[cfg(feature = "sql")]
    if args.dnssec_key_bundle.is_some() && args.mysql_url.is_some() {
        return Err("--dnssec-key-bundle requires the memory backend".into());
    }
    if args.dnssec_key_bundle.is_some() && args.name_index {
        return Err("--dnssec-key-bundle is not supported with --name-index yet".into());
    }

    #[cfg(feature = "cdc")]
    let cdc_requested = args.cdc_url.is_some();
    #[cfg(not(feature = "cdc"))]
    let cdc_requested = false;

    let (backend, source) = if cdc_requested {
        #[cfg(feature = "cdc")]
        {
            build_cdc_backend(&args).await?
        }
        #[cfg(not(feature = "cdc"))]
        {
            return Err("--cdc-url requires the `cdc` feature".into());
        }
    } else if let Some(socket) = &args.handler_socket {
        let config = HandlerConfig::new(socket).with_connections(args.handler_connections);
        let adapter = HandlerStorage::connect(config).await?;
        (
            Backend::Handler(adapter),
            format!("handler adapter at {}", socket.display()),
        )
    } else {
        select_plain_backend(&args, &origin)?
    };
    let storage = Arc::new(backend);
    let policy = TransportPolicy::default();

    tracing::info!(
        listen = %args.listen,
        origin = %origin,
        source = %source,
        "starting authoritative data plane"
    );

    let udp = tokio::spawn(serve_udp(Arc::clone(&storage), args.listen, policy.clone()));

    let tcp = if args.disable_tcp {
        // Keep the select arm pending; an immediately-ready task would shut
        // down the UDP listener as soon as the runtime polls it.
        tokio::spawn(async {
            std::future::pending::<()>().await;
            Ok::<(), std::io::Error>(())
        })
    } else {
        let listener = TcpListener::bind(args.listen).await?;
        tokio::spawn(serve_tcp(Arc::clone(&storage), listener, policy.clone()))
    };

    tokio::select! {
        result = udp => {
            tracing::error!(?result, "udp listener exited");
        }
        result = tcp => {
            tracing::error!(?result, "tcp listener exited");
        }
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("shutdown requested");
        }
    }

    Ok(())
}

#[cfg(feature = "cdc")]
async fn build_cdc_backend(args: &Args) -> Result<(Backend, String), Box<dyn std::error::Error>> {
    let url = args
        .cdc_url
        .as_ref()
        .ok_or("--cdc-url is required for CDC mode")?;
    let fallback = if let Some(socket) = &args.handler_socket {
        let config = HandlerConfig::new(socket).with_connections(args.handler_connections);
        CdcFallback::Handler(HandlerStorage::connect(config).await?)
    } else {
        CdcFallback::Sql(SqlStorage::new(url)?)
    };

    let policy = IndexPolicy::FallbackOnMiss;
    let index =
        PublishedNameIndex::new(NameIndexSnapshot::build(Generation(0), Vec::new()), policy);
    let health = p7_cdc::shared_health(policy);
    let binlog_dir = args
        .cdc_binlog_dir
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join("pdns-cdc-binlog"));
    let mut config = CdcRuntimeConfig::new(url.clone(), binlog_dir);
    config.mysqlbinlog_path = args.cdc_mysqlbinlog.clone();
    config.poll_interval = std::time::Duration::from_millis(args.cdc_poll_ms);
    config.publish_interval = std::time::Duration::from_millis(args.cdc_publish_ms);
    config.retry_interval = std::time::Duration::from_millis(args.cdc_retry_ms);
    config.max_lag_transactions = args.cdc_max_lag;
    config.require_quiescence = args.cdc_require_quiescence;
    config.quiescence_window = std::time::Duration::from_millis(args.cdc_quiescence_ms);
    config.status_file = args.cdc_status_file.clone();
    config.index_policy = policy;
    config.initial_generation = Generation(1);
    config.bounds = p7_cdc::row::BuildBounds::default();
    config.keep_binlogs = args.cdc_keep_binlogs;

    let runtime = CdcRuntime::new(config, index.clone(), health.clone());
    tokio::task::spawn_blocking(move || runtime.run());
    let storage = CdcIndex::new(index, fallback, health);
    let fallback_name = if args.handler_socket.is_some() {
        "handler"
    } else {
        "SQL reference"
    };
    Ok((
        Backend::Cdc(storage),
        format!("MySQL CDC name index + {fallback_name} fallback"),
    ))
}

fn select_plain_backend(
    args: &Args,
    origin: &Name,
) -> Result<(Backend, String), Box<dyn std::error::Error>> {
    #[cfg(feature = "sql")]
    if let Some(url) = &args.mysql_url {
        let storage = SqlStorage::new(url)?;
        return Ok((
            Backend::Sql(storage),
            "mysql SQL reference adapter".to_string(),
        ));
    }
    load_memory_backend(args, origin)
}

fn load_zone_dir(
    dir: &std::path::Path,
    first_zone_id: i64,
) -> Result<Vec<auth_storage::MemoryZone>, Box<dyn std::error::Error>> {
    let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)?
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "zone"))
        .collect();
    paths.sort();

    let mut zones = Vec::with_capacity(paths.len());
    for (index, path) in paths.iter().enumerate() {
        let stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or_else(|| format!("zone file {} has no UTF-8 stem", path.display()))?;
        let mut apex = Name::from_str(stem)?;
        apex.make_canonical();
        let text = std::fs::read_to_string(path)?;
        let zone_id = first_zone_id
            .checked_add(index as i64)
            .ok_or("zone id overflow")?;
        let mut builder = MemoryZoneBuilder::new(zone_id, apex)?;
        builder.insert_zonefile(&text)?;
        zones.push(builder.build()?);
    }
    if zones.is_empty() {
        return Err(format!("no *.zone files found in {}", dir.display()).into());
    }
    Ok(zones)
}

fn load_memory_backend(
    args: &Args,
    origin: &Name,
) -> Result<(Backend, String), Box<dyn std::error::Error>> {
    if let Some(dir) = &args.zone_dir {
        let zones = load_zone_dir(dir, args.zone_id)?;
        let count = zones.len();
        let source = format!("{count} zones from {}", dir.display());
        let storage = MemoryStorage::new(zones);
        if args.name_index {
            let snapshot = NameIndexSnapshot::from_memory_storage(Generation(1), &storage);
            let index = PublishedNameIndex::new(snapshot, IndexPolicy::Authoritative);
            return Ok((
                Backend::Indexed(IndexedStorage::new(index, storage)),
                format!("{source} + P7 name index generation 1"),
            ));
        }
        return Ok((Backend::Memory(storage), source));
    }

    let (zone_text, source) = match &args.zone_file {
        Some(path) => (std::fs::read_to_string(path)?, path.display().to_string()),
        None => (DEMO_ZONE.to_string(), "built-in demo zone".to_string()),
    };

    let mut builder = MemoryZoneBuilder::new(args.zone_id, origin.clone())?;
    builder.insert_zonefile(&zone_text)?;
    if args.dnssec_key_bundle.is_some() {
        builder = builder.with_dnssec_mode(DnssecMode::OnlineSigning);
    }
    let zone = builder.build()?;

    if let Some(dir) = &args.dnssec_key_bundle {
        let snapshot = zone.snapshot();
        if has_dnssec_material(&snapshot) {
            return Err(
                "online signing requires an unsigned zonefile (no DNSKEY/RRSIG/NSEC/NSEC3)".into(),
            );
        }
        let bundle = KeyBundle::load(dir)?;
        let keys = bundle.into_zone(origin).ok_or_else(|| {
            format!(
                "no online-signing key set for zone {origin} in {}",
                dir.display()
            )
        })?;
        let signing = SigningService::from_zone(
            zone.context(),
            &snapshot,
            keys,
            DEFAULT_ONLINE_SIGNING_GENERATION,
            default_signature_validity(),
        )?;
        let storage = OnlineSigningStorage::new(MemoryStorage::new(vec![zone]), signing);
        return Ok((
            Backend::Online(storage),
            format!("{source} + online signing (NSEC)"),
        ));
    }

    let storage = MemoryStorage::new(vec![zone]);
    if args.name_index {
        let snapshot = NameIndexSnapshot::from_memory_storage(Generation(1), &storage);
        let index = PublishedNameIndex::new(snapshot, IndexPolicy::Authoritative);
        return Ok((
            Backend::Indexed(IndexedStorage::new(index, storage)),
            format!("{source} + P7 name index generation 1"),
        ));
    }
    Ok((Backend::Memory(storage), source))
}

fn has_dnssec_material(snapshot: &ZoneSnapshot) -> bool {
    snapshot.iter_nodes().any(|(_, rrsets)| {
        rrsets.iter().any(|rrset| {
            matches!(
                rrset.rtype(),
                Rtype::DNSKEY | Rtype::RRSIG | Rtype::NSEC | Rtype::NSEC3 | Rtype::NSEC3PARAM
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth_storage::Ttl;
    use auth_transport::handle_packet;
    use domain::base::iana::{Class, Rcode};
    use domain::base::{Message, MessageBuilder, Record};
    use domain::crypto::sign::{generate, GenerateParams};
    use domain::dnssec::common::display_as_bind;
    use std::fs;
    use std::path::{Path, PathBuf};

    const ZONE: &str = r#"
example.com.        3600 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300
example.com.        3600 IN NS  ns1.example.com.
ns1.example.com.    3600 IN A   192.0.2.53
www.example.com.     300 IN A   192.0.2.10
"#;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir()
                .join(format!("pdns-server-{tag}-{}-{nanos}", std::process::id()));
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

    fn write_key(dir: &Path) {
        let zone = Name::from_str("example.com.").unwrap();
        let (secret, dnskey) = generate(&GenerateParams::Ed25519, 257).unwrap();
        let mut private = String::new();
        secret.format_as_bind(&mut private).unwrap();
        let record = Record::new(zone, Class::IN, Ttl::from_secs(3600), dnskey);
        let public = display_as_bind(&record).to_string();
        write_file(&dir.join("1.key"), &public, 0o644);
        write_file(&dir.join("1.private"), &private, 0o600);
        write_file(
            &dir.join("1.meta"),
            "active=true\npublished=true\nttl=3600\n",
            0o644,
        );
    }

    fn args(zone_file: PathBuf, key_dir: PathBuf) -> Args {
        Args {
            listen: "127.0.0.1:0".parse().unwrap(),
            zone_file: Some(zone_file),
            zone_dir: None,
            origin: "example.com.".to_string(),
            zone_id: 1,
            disable_tcp: true,
            handler_socket: None,
            handler_connections: 1,
            #[cfg(feature = "sql")]
            mysql_url: None,
            #[cfg(feature = "cdc")]
            cdc_url: None,
            #[cfg(feature = "cdc")]
            cdc_binlog_dir: None,
            #[cfg(feature = "cdc")]
            cdc_mysqlbinlog: PathBuf::from("mysqlbinlog"),
            #[cfg(feature = "cdc")]
            cdc_poll_ms: 1000,
            #[cfg(feature = "cdc")]
            cdc_publish_ms: 5000,
            #[cfg(feature = "cdc")]
            cdc_retry_ms: 5000,
            #[cfg(feature = "cdc")]
            cdc_max_lag: 1000,
            #[cfg(feature = "cdc")]
            cdc_require_quiescence: false,
            #[cfg(feature = "cdc")]
            cdc_quiescence_ms: 100,
            #[cfg(feature = "cdc")]
            cdc_status_file: None,
            #[cfg(feature = "cdc")]
            cdc_keep_binlogs: false,
            name_index: false,
            dnssec_key_bundle: Some(key_dir),
        }
    }

    fn query(name: &str, rtype: Rtype, dnssec_ok: bool) -> Vec<u8> {
        let mut builder = MessageBuilder::new_vec();
        builder.header_mut().set_id(11);
        builder.header_mut().set_rd(true);
        let mut question = builder.question();
        question
            .push((&Name::from_str(name).unwrap(), rtype))
            .unwrap();
        let mut additional = question.additional();
        additional
            .opt(|opt| {
                opt.set_udp_payload_size(1232);
                opt.set_version(0);
                opt.set_dnssec_ok(dnssec_ok);
                Ok(())
            })
            .unwrap();
        additional.finish()
    }

    async fn resolve(
        backend: &Backend,
        name: &str,
        rtype: Rtype,
        dnssec_ok: bool,
    ) -> Message<Vec<u8>> {
        let response = handle_packet(
            backend,
            &query(name, rtype, dnssec_ok),
            false,
            &TransportPolicy::default(),
        )
        .await
        .expect("response");
        Message::from_octets(response).unwrap()
    }

    fn answer_has(message: &Message<Vec<u8>>, rtype: Rtype) -> bool {
        message
            .answer()
            .unwrap()
            .filter_map(Result::ok)
            .any(|record| record.rtype() == rtype)
    }

    #[tokio::test]
    async fn memory_online_signing_server_smoke() {
        let dir = TempDir::new("online");
        let zone_path = dir.path().join("zone.txt");
        fs::write(&zone_path, ZONE).unwrap();
        let key_dir = dir.path().join("keys");
        fs::create_dir_all(&key_dir).unwrap();
        write_key(&key_dir);

        let origin = Name::from_str("example.com.").unwrap();
        let (backend, source) = load_memory_backend(&args(zone_path, key_dir), &origin).unwrap();
        assert!(source.contains("online signing"));

        let signed = resolve(&backend, "www.example.com.", Rtype::A, true).await;
        assert_eq!(signed.header().rcode(), Rcode::NOERROR);
        assert!(answer_has(&signed, Rtype::A));
        assert!(answer_has(&signed, Rtype::RRSIG));

        let unsigned = resolve(&backend, "www.example.com.", Rtype::A, false).await;
        assert!(answer_has(&unsigned, Rtype::A));
        assert!(!answer_has(&unsigned, Rtype::RRSIG));

        let dnskey = resolve(&backend, "example.com.", Rtype::DNSKEY, true).await;
        assert!(answer_has(&dnskey, Rtype::DNSKEY));
        assert!(answer_has(&dnskey, Rtype::RRSIG));

        let nxdomain = resolve(&backend, "missing.example.com.", Rtype::A, true).await;
        assert_eq!(nxdomain.header().rcode(), Rcode::NXDOMAIN);
        assert!(nxdomain
            .authority()
            .unwrap()
            .filter_map(Result::ok)
            .any(|record| record.rtype() == Rtype::NSEC));
    }

    #[tokio::test]
    async fn zone_dir_serves_multiple_zones() {
        let dir = TempDir::new("zone-dir");
        fs::write(dir.path().join("example.com.zone"), ZONE).unwrap();
        fs::write(
            dir.path().join("example.net.zone"),
            r#"
example.net.        3600 IN SOA ns1.example.net. hostmaster.example.net. 1 7200 3600 1209600 300
example.net.        3600 IN NS  ns1.example.net.
ns1.example.net.    3600 IN A   192.0.2.54
www.example.net.     300 IN A   192.0.2.20
"#,
        )
        .unwrap();

        let origin = Name::from_str("example.com.").unwrap();
        let zone_dir = Args {
            listen: "127.0.0.1:0".parse().unwrap(),
            zone_file: None,
            zone_dir: Some(dir.path().to_path_buf()),
            origin: origin.to_string(),
            zone_id: 10,
            disable_tcp: true,
            handler_socket: None,
            handler_connections: 1,
            #[cfg(feature = "sql")]
            mysql_url: None,
            #[cfg(feature = "cdc")]
            cdc_url: None,
            #[cfg(feature = "cdc")]
            cdc_binlog_dir: None,
            #[cfg(feature = "cdc")]
            cdc_mysqlbinlog: PathBuf::from("mysqlbinlog"),
            #[cfg(feature = "cdc")]
            cdc_poll_ms: 1000,
            #[cfg(feature = "cdc")]
            cdc_publish_ms: 5000,
            #[cfg(feature = "cdc")]
            cdc_retry_ms: 5000,
            #[cfg(feature = "cdc")]
            cdc_max_lag: 1000,
            #[cfg(feature = "cdc")]
            cdc_require_quiescence: false,
            #[cfg(feature = "cdc")]
            cdc_quiescence_ms: 100,
            #[cfg(feature = "cdc")]
            cdc_status_file: None,
            #[cfg(feature = "cdc")]
            cdc_keep_binlogs: false,
            name_index: false,
            dnssec_key_bundle: None,
        };
        let (backend, source) = load_memory_backend(&zone_dir, &origin).unwrap();
        assert!(source.contains("2 zones"));

        for name in ["www.example.com.", "www.example.net."] {
            let response = resolve(&backend, name, Rtype::A, false).await;
            assert_eq!(response.header().rcode(), Rcode::NOERROR);
            assert!(answer_has(&response, Rtype::A));
        }
        let missing = resolve(&backend, "missing.example.net.", Rtype::A, false).await;
        assert_eq!(missing.header().rcode(), Rcode::NXDOMAIN);
    }

    #[test]
    fn server_refuses_missing_online_signing_keys() {
        let dir = TempDir::new("missing-keys");
        let zone_path = dir.path().join("zone.txt");
        fs::write(&zone_path, ZONE).unwrap();
        let key_dir = dir.path().join("keys");
        fs::create_dir_all(&key_dir).unwrap();

        let origin = Name::from_str("example.com.").unwrap();
        assert!(load_memory_backend(&args(zone_path, key_dir), &origin).is_err());
    }
}

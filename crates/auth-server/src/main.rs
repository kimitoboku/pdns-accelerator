#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

#[cfg(feature = "sql")]
use auth_storage::sql::SqlStorage;
use auth_storage::{
    AuthoritativeStorage, MemoryStorage, MemoryZone, Name, QueryContext, ResolutionContext,
    StorageError,
};
use auth_transport::{serve_tcp, serve_udp, TransportPolicy};
use clap::Parser;
use handler_client::{HandlerConfig, HandlerStorage};
use name_index::{Generation, IndexPolicy, IndexedStorage, NameIndexSnapshot, PublishedNameIndex};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

enum Backend {
    Memory(MemoryStorage),
    Indexed(IndexedStorage<MemoryStorage>),
    Handler(HandlerStorage),
    #[cfg(feature = "sql")]
    Sql(SqlStorage),
}

impl AuthoritativeStorage for Backend {
    async fn resolve_context(
        &self,
        query: &QueryContext,
    ) -> Result<ResolutionContext, StorageError> {
        match self {
            Backend::Memory(storage) => storage.resolve_context(query).await,
            Backend::Indexed(storage) => storage.resolve_context(query).await,
            Backend::Handler(storage) => storage.resolve_context(query).await,
            #[cfg(feature = "sql")]
            Backend::Sql(storage) => storage.resolve_context(query).await,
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

    /// Use the SQL reference adapter against this MySQL URL (test/benchmark only).
    #[cfg(feature = "sql")]
    #[arg(long, env = "AUTH_MYSQL_URL")]
    mysql_url: Option<String>,

    /// Build a P7 immutable name index over the memory zone.
    #[arg(long, env = "AUTH_NAME_INDEX", default_value_t = false)]
    name_index: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let args = Args::parse();
    let origin = Name::from_str(&args.origin)?;

    if args.name_index && args.handler_socket.is_some() {
        return Err("--name-index currently requires the memory backend".into());
    }
    #[cfg(feature = "sql")]
    if args.name_index && args.mysql_url.is_some() {
        return Err("--name-index currently requires the memory backend".into());
    }

    let (backend, source) = if let Some(socket) = &args.handler_socket {
        let adapter = HandlerStorage::connect(HandlerConfig::new(socket)).await?;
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
        tokio::spawn(async { Ok::<(), std::io::Error>(()) })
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

fn load_memory_backend(
    args: &Args,
    origin: &Name,
) -> Result<(Backend, String), Box<dyn std::error::Error>> {
    let (zone_text, source) = match &args.zone_file {
        Some(path) => (std::fs::read_to_string(path)?, path.display().to_string()),
        None => (DEMO_ZONE.to_string(), "built-in demo zone".to_string()),
    };
    let zone = MemoryZone::from_zonefile(args.zone_id, origin.clone(), &zone_text)?;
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

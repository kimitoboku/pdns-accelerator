//! Persistent UDS client for the MySQL handler adapter RPC.
//!
//! One connection handles one in-flight request. Multiple slots provide
//! parallelism. Any timeout, protocol violation, or partial frame discards the
//! connection; the next request reconnects and performs a fresh HELLO.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use auth_storage::{AuthoritativeStorage, QueryContext, ResolutionContext, StorageError};
use handler_protocol::resolve::{ResolveRequest, ResolveResponse};
use handler_protocol::{
    decode_frame, decode_hello_response, encode_frame, encode_hello, Header, HelloResponse, Opcode,
    ProtocolError, Status, HEADER_LEN, MAX_REQUEST, MAX_RESPONSE, VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use tokio::time::timeout;

#[derive(Clone, Debug)]
pub struct HandlerConfig {
    pub socket_path: PathBuf,
    pub connections: usize,
    pub deadline: Duration,
}

impl HandlerConfig {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            connections: 1,
            deadline: Duration::from_millis(50),
        }
    }

    pub fn with_connections(mut self, connections: usize) -> Self {
        self.connections = connections.max(1);
        self
    }

    pub fn with_deadline(mut self, deadline: Duration) -> Self {
        self.deadline = deadline;
        self
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HandlerError {
    #[error("handler I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("handler protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("handler status {0:?}")]
    Status(Status),
    #[error("deadline exceeded")]
    Timeout,
    #[error("connection closed")]
    Closed,
    #[error("HELLO rejected: {0}")]
    Hello(String),
}

/// Pooled handler client. Slots are locked for the duration of one request.
pub struct HandlerStorage {
    path: PathBuf,
    slots: Vec<Mutex<Option<Connection>>>,
    next_slot: AtomicUsize,
    next_id: AtomicU64,
    deadline: Duration,
}

impl HandlerStorage {
    pub async fn connect(config: HandlerConfig) -> Result<Self, HandlerError> {
        let count = config.connections.max(1);
        let next_id = AtomicU64::new(1);
        let mut slots = Vec::with_capacity(count);
        for _ in 0..count {
            let id = next_id.fetch_add(1, Ordering::Relaxed);
            let (connection, hello) = Connection::connect(&config.socket_path, id).await?;
            validate_hello(&hello)?;
            slots.push(Mutex::new(Some(connection)));
        }
        Ok(Self {
            path: config.socket_path,
            slots,
            next_slot: AtomicUsize::new(0),
            next_id,
            deadline: config.deadline,
        })
    }

    fn request_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    async fn resolve_inner(&self, query: &QueryContext) -> Result<ResolutionContext, HandlerError> {
        let deadline = query
            .deadline
            .unwrap_or_else(|| Instant::now() + self.deadline);
        if deadline.saturating_duration_since(Instant::now()).is_zero() {
            return Err(HandlerError::Timeout);
        }

        let slot = self.next_slot.fetch_add(1, Ordering::Relaxed) % self.slots.len();
        let mut guard = self.slots[slot].lock().await;

        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(HandlerError::Timeout);
        }
        let deadline_ms = u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX);
        let payload = ResolveRequest {
            qname: query.qname.clone(),
            qtype: query.qtype,
            qclass: query.qclass,
            dnssec_ok: query.dnssec_ok,
            deadline_ms,
        }
        .encode()?;

        // Reconnect and HELLO are inside the same deadline as the request, so a
        // hung adapter cannot block a slot past the query deadline.
        let result = match timeout(remaining, async {
            if guard.is_none() {
                let id = self.request_id();
                let (connection, hello) = Connection::connect(&self.path, id).await?;
                validate_hello(&hello)?;
                *guard = Some(connection);
            }
            let id = self.request_id();
            guard
                .as_mut()
                .expect("connection present")
                .resolve(id, &payload)
                .await
        })
        .await
        {
            Ok(Ok(response)) => response,
            Ok(Err(err)) => {
                *guard = None;
                return Err(err);
            }
            Err(_) => {
                *guard = None;
                return Err(HandlerError::Timeout);
            }
        };

        match result.status {
            Status::Ok => result.context.ok_or_else(|| {
                HandlerError::Protocol(ProtocolError::InvalidPayload(
                    "OK response without context".into(),
                ))
            }),
            Status::NotAuthoritative => Ok(ResolutionContext::NotAuthoritative),
            Status::Deadline => Err(HandlerError::Timeout),
            other => Err(HandlerError::Status(other)),
        }
    }
}

fn validate_hello(hello: &HelloResponse) -> Result<(), HandlerError> {
    if hello.version != VERSION {
        return Err(HandlerError::Hello(format!(
            "adapter version {} does not match {}",
            hello.version, VERSION
        )));
    }
    if usize::try_from(hello.max_request).unwrap_or(usize::MAX) < MAX_REQUEST {
        return Err(HandlerError::Hello(format!(
            "adapter max_request {} is below {}",
            hello.max_request, MAX_REQUEST
        )));
    }
    if usize::try_from(hello.max_response).unwrap_or(usize::MAX) < MAX_RESPONSE {
        return Err(HandlerError::Hello(format!(
            "adapter max_response {} is below {}",
            hello.max_response, MAX_RESPONSE
        )));
    }
    Ok(())
}

impl AuthoritativeStorage for HandlerStorage {
    async fn resolve_context(
        &self,
        query: &QueryContext,
    ) -> Result<ResolutionContext, StorageError> {
        self.resolve_inner(query).await.map_err(map_storage_error)
    }
}

fn map_storage_error(err: HandlerError) -> StorageError {
    match err {
        HandlerError::Timeout | HandlerError::Status(Status::Deadline) => StorageError::Timeout,
        HandlerError::Status(Status::SchemaMismatch) => {
            StorageError::SchemaMismatch("adapter reported schema mismatch".into())
        }
        HandlerError::Status(Status::Invalid) => {
            StorageError::InvalidData("adapter rejected the request".into())
        }
        other => StorageError::Backend(other.to_string()),
    }
}

struct Connection {
    stream: UnixStream,
}

impl Connection {
    async fn connect(path: &Path, request_id: u64) -> Result<(Self, HelloResponse), HandlerError> {
        let stream = UnixStream::connect(path).await?;
        let mut connection = Self { stream };
        let hello = connection.hello(request_id).await?;
        Ok((connection, hello))
    }

    async fn hello(&mut self, request_id: u64) -> Result<HelloResponse, HandlerError> {
        let frame = encode_hello(request_id)?;
        self.stream.write_all(&frame).await?;
        let (opcode, id, payload) = self.read_frame().await?;
        if opcode != Opcode::Hello || id != request_id {
            return Err(HandlerError::Hello("unexpected HELLO response".into()));
        }
        Ok(decode_hello_response(&payload)?)
    }

    async fn resolve(
        &mut self,
        request_id: u64,
        payload: &[u8],
    ) -> Result<ResolveResponse, HandlerError> {
        let frame = encode_frame(Opcode::ResolveContext, request_id, payload)?;
        self.stream.write_all(&frame).await?;
        let (opcode, id, payload) = self.read_frame().await?;
        if opcode != Opcode::ResolveContext || id != request_id {
            return Err(HandlerError::Protocol(ProtocolError::InvalidPayload(
                "unexpected RESOLVE_CONTEXT response".into(),
            )));
        }
        Ok(ResolveResponse::decode(&payload)?)
    }

    async fn read_frame(&mut self) -> Result<(Opcode, u64, Vec<u8>), HandlerError> {
        let mut header = [0u8; HEADER_LEN];
        match self.stream.read_exact(&mut header).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err(HandlerError::Closed)
            }
            Err(err) => return Err(HandlerError::Io(err)),
        }
        let header = Header::decode(&header)?;
        let len = header.payload_len as usize;
        if len > MAX_RESPONSE {
            return Err(HandlerError::Protocol(ProtocolError::PayloadTooLarge(
                len,
                MAX_RESPONSE,
            )));
        }
        let mut payload = vec![0u8; len];
        self.stream.read_exact(&mut payload).await?;
        let mut frame = Vec::with_capacity(HEADER_LEN + len);
        frame.extend_from_slice(&header.encode());
        frame.extend_from_slice(&payload);
        let decoded = decode_frame(&frame, MAX_RESPONSE)?;
        Ok((decoded.opcode, decoded.request_id, decoded.payload))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth_storage::{MemoryStorage, MemoryZone, Name, Rtype};
    use domain::base::iana::Class;
    use handler_protocol::resolve::ResolveRequest;
    use handler_protocol::{
        decode_frame, encode_hello_response, encode_ping, HelloResponse, HEADER_LEN, MAX_REQUEST,
        MAX_RESPONSE, VERSION,
    };
    use std::collections::VecDeque;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use tokio::net::{UnixListener, UnixStream};
    use tokio::task::JoinHandle;

    const ZONE: &str = r#"
example.com.  3600 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300
example.com.  3600 IN NS  ns1.example.com.
ns1.example.com. 3600 IN A 192.0.2.53
www.example.com. 300 IN A 192.0.2.10
"#;

    fn storage() -> MemoryStorage {
        let zone =
            MemoryZone::from_zonefile(1, Name::from_str("example.com.").unwrap(), ZONE).unwrap();
        MemoryStorage::new(vec![zone])
    }

    fn query(name: &str, rtype: Rtype) -> QueryContext {
        QueryContext::new(
            Name::from_str(name).unwrap(),
            rtype,
            Class::IN,
            false,
            Some(Instant::now() + Duration::from_millis(200)),
        )
    }

    #[derive(Clone, Copy, Debug)]
    enum ResolveFault {
        Valid,
        Delay(Duration),
        Partial,
        BadMagic,
        WrongRequestId,
        Close,
    }

    #[derive(Clone, Debug)]
    struct MockConfig {
        hello_versions: VecDeque<u16>,
        hello_max_request: u32,
        hello_max_response: u32,
        resolves: VecDeque<ResolveFault>,
    }

    impl Default for MockConfig {
        fn default() -> Self {
            Self {
                hello_versions: VecDeque::new(),
                hello_max_request: MAX_REQUEST as u32,
                hello_max_response: MAX_RESPONSE as u32,
                resolves: VecDeque::new(),
            }
        }
    }

    struct TestServer {
        path: PathBuf,
        handle: Option<JoinHandle<()>>,
        cleanup: bool,
    }

    impl TestServer {
        async fn shutdown(mut self) -> PathBuf {
            if let Some(handle) = self.handle.take() {
                handle.abort();
                let _ = handle.await;
            }
            let _ = std::fs::remove_file(&self.path);
            self.cleanup = false;
            self.path.clone()
        }
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            if let Some(handle) = self.handle.take() {
                handle.abort();
            }
            if self.cleanup {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    fn unique_socket_path() -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        std::env::temp_dir().join(format!(
            "pdns-handler-{}-{}.sock",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    async fn start_mock() -> TestServer {
        start_mock_with(MockConfig::default()).await
    }

    async fn start_mock_with(config: MockConfig) -> TestServer {
        start_mock_at(unique_socket_path(), config).await
    }

    async fn start_mock_at(path: PathBuf, config: MockConfig) -> TestServer {
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let storage = Arc::new(storage());
        let config = Arc::new(Mutex::new(config));
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let storage = Arc::clone(&storage);
                let config = Arc::clone(&config);
                tokio::spawn(serve_connection(stream, storage, config));
            }
        });
        TestServer {
            path,
            handle: Some(handle),
            cleanup: true,
        }
    }

    async fn serve_connection(
        mut stream: UnixStream,
        storage: Arc<MemoryStorage>,
        config: Arc<Mutex<MockConfig>>,
    ) {
        let Ok(Some((opcode, id, _payload))) = read_test_frame(&mut stream).await else {
            return;
        };
        if opcode != Opcode::Hello {
            return;
        }
        let (version, max_request, max_response) = {
            let mut config = config.lock().await;
            (
                config.hello_versions.pop_front().unwrap_or(VERSION),
                config.hello_max_request,
                config.hello_max_response,
            )
        };
        let response = encode_hello_response(
            id,
            HelloResponse {
                version,
                max_request,
                max_response,
            },
        )
        .unwrap();
        if stream.write_all(&response).await.is_err() {
            return;
        }

        while let Ok(Some((opcode, id, payload))) = read_test_frame(&mut stream).await {
            match opcode {
                Opcode::Hello => return,
                Opcode::Ping => {
                    let response = encode_ping(id, &payload).unwrap();
                    if stream.write_all(&response).await.is_err() {
                        return;
                    }
                }
                Opcode::ResolveContext => {
                    let fault = {
                        let mut config = config.lock().await;
                        config.resolves.pop_front().unwrap_or(ResolveFault::Valid)
                    };
                    if !serve_resolve(&mut stream, &storage, id, &payload, fault).await {
                        return;
                    }
                }
            }
        }
    }

    async fn serve_resolve(
        stream: &mut UnixStream,
        storage: &MemoryStorage,
        id: u64,
        payload: &[u8],
        fault: ResolveFault,
    ) -> bool {
        if let ResolveFault::Close = fault {
            return false;
        }
        if let ResolveFault::Delay(delay) = fault {
            tokio::time::sleep(delay).await;
        }
        match fault {
            ResolveFault::Close => false,
            ResolveFault::Partial => {
                let header = Header {
                    version: VERSION,
                    opcode: Opcode::ResolveContext,
                    request_id: id,
                    payload_len: 64,
                };
                let mut bytes = header.encode().to_vec();
                bytes.extend_from_slice(&[0, 1, 2, 3]);
                let _ = stream.write_all(&bytes).await;
                false
            }
            ResolveFault::BadMagic => {
                let mut frame = encode_frame(Opcode::ResolveContext, id, &[0, 0]).unwrap();
                frame[0] ^= 0xff;
                let _ = stream.write_all(&frame).await;
                false
            }
            ResolveFault::WrongRequestId => {
                let response = ResolveResponse::not_authoritative().encode().unwrap();
                let frame =
                    encode_frame(Opcode::ResolveContext, id.wrapping_add(1), &response).unwrap();
                let _ = stream.write_all(&frame).await;
                false
            }
            ResolveFault::Valid | ResolveFault::Delay(_) => {
                let request = ResolveRequest::decode(payload).unwrap();
                let query = QueryContext::new(
                    request.qname,
                    request.qtype,
                    request.qclass,
                    request.dnssec_ok,
                    None,
                );
                let context = storage.resolve_context(&query).await.unwrap();
                let response = match context {
                    ResolutionContext::NotAuthoritative => ResolveResponse::not_authoritative(),
                    context => ResolveResponse::ok(context),
                };
                let frame =
                    encode_frame(Opcode::ResolveContext, id, &response.encode().unwrap()).unwrap();
                stream.write_all(&frame).await.is_ok()
            }
        }
    }

    async fn read_test_frame(
        stream: &mut UnixStream,
    ) -> std::io::Result<Option<(Opcode, u64, Vec<u8>)>> {
        let mut header = [0u8; HEADER_LEN];
        match stream.read_exact(&mut header).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(err),
        }
        let header = Header::decode(&header)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        let mut payload = vec![0u8; header.payload_len as usize];
        stream.read_exact(&mut payload).await?;
        let mut frame = header.encode().to_vec();
        frame.extend_from_slice(&payload);
        let frame = decode_frame(&frame, MAX_RESPONSE)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
        Ok(Some((frame.opcode, frame.request_id, frame.payload)))
    }

    #[tokio::test]
    async fn resolves_positive_over_uds() {
        let server = start_mock().await;
        let client = HandlerStorage::connect(HandlerConfig::new(&server.path).with_connections(2))
            .await
            .unwrap();

        let context = client
            .resolve_context(&query("www.example.com.", Rtype::A))
            .await
            .unwrap();
        match context {
            ResolutionContext::Authoritative(zone, facts) => {
                assert_eq!(zone.id, 1);
                assert_eq!(facts.rrsets.len(), 1);
                assert_eq!(facts.rrsets[0].rtype(), Rtype::A);
            }
            _ => panic!("expected authoritative context"),
        }
    }

    #[tokio::test]
    async fn not_authoritative_over_uds() {
        let server = start_mock().await;
        let client = HandlerStorage::connect(HandlerConfig::new(&server.path))
            .await
            .unwrap();
        let context = client
            .resolve_context(&query("example.net.", Rtype::A))
            .await
            .unwrap();
        assert!(matches!(context, ResolutionContext::NotAuthoritative));
    }

    #[tokio::test]
    async fn fault_disconnect_discards_and_reconnects() {
        let config = MockConfig {
            resolves: VecDeque::from([ResolveFault::Close, ResolveFault::Valid]),
            ..MockConfig::default()
        };
        let server = start_mock_with(config).await;
        let client = HandlerStorage::connect(HandlerConfig::new(&server.path))
            .await
            .unwrap();

        assert!(client
            .resolve_context(&query("www.example.com.", Rtype::A))
            .await
            .is_err());

        let second = client
            .resolve_context(&query("www.example.com.", Rtype::A))
            .await
            .unwrap();
        assert!(matches!(second, ResolutionContext::Authoritative(_, _)));
    }

    #[tokio::test]
    async fn fault_partial_frame_discards_and_reconnects() {
        let config = MockConfig {
            resolves: VecDeque::from([ResolveFault::Partial, ResolveFault::Valid]),
            ..MockConfig::default()
        };
        let server = start_mock_with(config).await;
        let client = HandlerStorage::connect(HandlerConfig::new(&server.path))
            .await
            .unwrap();

        assert!(client
            .resolve_context(&query("www.example.com.", Rtype::A))
            .await
            .is_err());

        let second = client
            .resolve_context(&query("www.example.com.", Rtype::A))
            .await
            .unwrap();
        assert!(matches!(second, ResolutionContext::Authoritative(_, _)));
    }

    #[tokio::test]
    async fn fault_protocol_violation_discards_and_reconnects() {
        for fault in [ResolveFault::BadMagic, ResolveFault::WrongRequestId] {
            let config = MockConfig {
                resolves: VecDeque::from([fault, ResolveFault::Valid]),
                ..MockConfig::default()
            };
            let server = start_mock_with(config).await;
            let client = HandlerStorage::connect(HandlerConfig::new(&server.path))
                .await
                .unwrap();

            assert!(client
                .resolve_context(&query("www.example.com.", Rtype::A))
                .await
                .is_err());

            let second = client
                .resolve_context(&query("www.example.com.", Rtype::A))
                .await
                .unwrap();
            assert!(matches!(second, ResolutionContext::Authoritative(_, _)));
        }
    }

    #[tokio::test]
    async fn fault_timeout_discards_and_reconnects() {
        let config = MockConfig {
            resolves: VecDeque::from([
                ResolveFault::Delay(Duration::from_millis(200)),
                ResolveFault::Valid,
            ]),
            ..MockConfig::default()
        };
        let server = start_mock_with(config).await;
        let client = HandlerStorage::connect(HandlerConfig::new(&server.path))
            .await
            .unwrap();

        let short = QueryContext::new(
            Name::from_str("www.example.com.").unwrap(),
            Rtype::A,
            Class::IN,
            false,
            Some(Instant::now() + Duration::from_millis(20)),
        );
        assert!(matches!(
            client.resolve_context(&short).await,
            Err(StorageError::Timeout)
        ));

        let second = client
            .resolve_context(&query("www.example.com.", Rtype::A))
            .await
            .unwrap();
        assert!(matches!(second, ResolutionContext::Authoritative(_, _)));
    }

    #[tokio::test]
    async fn fault_hello_on_reconnect_is_validated() {
        let config = MockConfig {
            hello_versions: VecDeque::from([VERSION, VERSION + 1]),
            resolves: VecDeque::from([
                ResolveFault::Close,
                ResolveFault::Valid,
                ResolveFault::Valid,
            ]),
            ..MockConfig::default()
        };
        let server = start_mock_with(config).await;
        let client = HandlerStorage::connect(HandlerConfig::new(&server.path))
            .await
            .unwrap();

        assert!(client
            .resolve_context(&query("www.example.com.", Rtype::A))
            .await
            .is_err());

        match client
            .resolve_context(&query("www.example.com.", Rtype::A))
            .await
        {
            Err(StorageError::Backend(message)) => assert!(message.contains("version")),
            other => panic!("expected HELLO validation error, got {other:?}"),
        }

        let third = client
            .resolve_context(&query("www.example.com.", Rtype::A))
            .await
            .unwrap();
        assert!(matches!(third, ResolutionContext::Authoritative(_, _)));
    }

    #[tokio::test]
    async fn fault_shutdown_then_restart_recovers() {
        let config = MockConfig {
            resolves: VecDeque::from([ResolveFault::Close]),
            ..MockConfig::default()
        };
        let server = start_mock_with(config).await;
        let client = HandlerStorage::connect(HandlerConfig::new(&server.path))
            .await
            .unwrap();

        assert!(client
            .resolve_context(&query("www.example.com.", Rtype::A))
            .await
            .is_err());

        let path = server.shutdown().await;
        assert!(client
            .resolve_context(&query("www.example.com.", Rtype::A))
            .await
            .is_err());

        let _server = start_mock_at(path, MockConfig::default()).await;
        let recovered = client
            .resolve_context(&query("www.example.com.", Rtype::A))
            .await
            .unwrap();
        assert!(matches!(recovered, ResolutionContext::Authoritative(_, _)));
    }
}

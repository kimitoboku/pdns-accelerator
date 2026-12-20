//! DNS transport facade.
//!
//! `domain` owns wire parsing and composition. This crate only handles socket
//! lifecycle, request validation, EDNS policy, and bounded truncation.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use auth_engine::{resolve, ResponsePlan};
use auth_storage::{AuthoritativeStorage, Name, QueryContext};
use domain::base::iana::{Class, Opcode, OptRcode, Rcode};
use domain::base::{Message, MessageBuilder, Rtype, ToName};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

/// Transport resource limits. Values are provisional (design section 9/12).
#[derive(Clone, Debug)]
pub struct TransportPolicy {
    pub max_udp_payload: u16,
    pub edns_udp_payload: u16,
    pub max_tcp_response: usize,
    pub deadline: Duration,
    pub tcp_idle_timeout: Duration,
}

impl Default for TransportPolicy {
    fn default() -> Self {
        Self {
            max_udp_payload: 1232,
            edns_udp_payload: 1232,
            max_tcp_response: u16::MAX as usize,
            deadline: Duration::from_millis(50),
            tcp_idle_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Debug)]
struct EdnsInfo {
    udp_payload: u16,
    version: u8,
    dnssec_ok: bool,
}

#[derive(Clone, Debug)]
struct QuestionEcho {
    name: Name,
    qtype: Rtype,
    qclass: Class,
}

#[derive(Clone, Debug)]
struct RequestMeta {
    id: u16,
    rd: bool,
    cd: bool,
    opcode: Opcode,
    question: Option<QuestionEcho>,
}

impl RequestMeta {
    fn blank(id: u16, rd: bool, cd: bool, opcode: Opcode) -> Self {
        Self {
            id,
            rd,
            cd,
            opcode,
            question: None,
        }
    }
}

/// Handles one DNS message. Returns `None` when the message must be dropped
/// (for example a response packet or a truncated header).
pub async fn handle_packet<S: AuthoritativeStorage>(
    storage: &S,
    bytes: &[u8],
    tcp: bool,
    policy: &TransportPolicy,
) -> Option<Vec<u8>> {
    let message = Message::from_octets(bytes.to_vec()).ok()?;
    let header = message.header();
    if header.qr() {
        return None;
    }

    let id = header.id();
    let rd = header.rd();
    let cd = header.cd();
    let opcode = header.opcode();
    let edns = message.opt().map(|opt| EdnsInfo {
        udp_payload: opt.udp_payload_size(),
        version: opt.version(),
        dnssec_ok: opt.dnssec_ok(),
    });
    let limit = response_limit(tcp, edns.as_ref(), policy);

    if opcode != Opcode::QUERY {
        let meta = RequestMeta::blank(id, rd, cd, opcode);
        return Some(encode_error(
            &meta,
            edns.as_ref(),
            Rcode::NOTIMP,
            None,
            limit,
            policy,
        ));
    }

    if message.header_counts().qdcount() != 1 {
        let meta = RequestMeta::blank(id, rd, cd, opcode);
        return Some(encode_error(
            &meta,
            edns.as_ref(),
            Rcode::FORMERR,
            None,
            limit,
            policy,
        ));
    }

    let Some(Ok(question)) = message.question().next() else {
        let meta = RequestMeta::blank(id, rd, cd, opcode);
        return Some(encode_error(
            &meta,
            edns.as_ref(),
            Rcode::FORMERR,
            None,
            limit,
            policy,
        ));
    };

    let original_name: Name = question.qname().to_vec();
    let qtype = question.qtype();
    let qclass = question.qclass();
    let meta = RequestMeta {
        id,
        rd,
        cd,
        opcode,
        question: Some(QuestionEcho {
            name: original_name.clone(),
            qtype,
            qclass,
        }),
    };

    if let Some(edns_info) = &edns {
        if edns_info.version != 0 {
            return Some(encode_error(
                &meta,
                edns.as_ref(),
                Rcode::NOERROR,
                Some(OptRcode::BADVERS),
                limit,
                policy,
            ));
        }
    }

    if qclass != Class::IN {
        return Some(encode_error(
            &meta,
            edns.as_ref(),
            Rcode::REFUSED,
            None,
            limit,
            policy,
        ));
    }

    if matches!(qtype, Rtype::AXFR | Rtype::IXFR) {
        return Some(encode_error(
            &meta,
            edns.as_ref(),
            Rcode::REFUSED,
            None,
            limit,
            policy,
        ));
    }

    let mut canonical = original_name;
    canonical.make_canonical();
    let deadline = Instant::now() + policy.deadline;
    let query = QueryContext::new(
        canonical,
        qtype,
        qclass,
        edns.as_ref().is_some_and(|edns| edns.dnssec_ok),
        Some(deadline),
    );

    let plan = resolve(storage, &query).await;
    Some(encode_plan(
        &meta,
        &plan,
        edns.as_ref(),
        None,
        limit,
        policy,
    ))
}

fn response_limit(tcp: bool, edns: Option<&EdnsInfo>, policy: &TransportPolicy) -> usize {
    if tcp {
        policy.max_tcp_response.min(u16::MAX as usize)
    } else {
        let advertised = edns.map_or(512, |edns| usize::from(edns.udp_payload).max(512));
        advertised.min(usize::from(policy.max_udp_payload))
    }
}

fn encode_error(
    meta: &RequestMeta,
    edns: Option<&EdnsInfo>,
    rcode: Rcode,
    opt_rcode: Option<OptRcode>,
    limit: usize,
    policy: &TransportPolicy,
) -> Vec<u8> {
    let plan = ResponsePlan::new(rcode, false);
    encode_plan(meta, &plan, edns, opt_rcode, limit, policy)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Section {
    Question,
    Answer,
    Authority,
    Additional,
}

fn encode_plan(
    meta: &RequestMeta,
    plan: &ResponsePlan,
    edns: Option<&EdnsInfo>,
    opt_rcode: Option<OptRcode>,
    limit: usize,
    policy: &TransportPolicy,
) -> Vec<u8> {
    let mut answer = plan.answer.clone();
    let mut authority = plan.authority.clone();
    let mut additional = plan.additional.clone();
    let mut include_edns = edns.is_some() || opt_rcode.is_some();
    let mut truncated = plan.truncated;
    let referral =
        !plan.authoritative && plan.rcode == Rcode::NOERROR && !plan.authority.is_empty();

    loop {
        let attempt = ResponsePlan {
            rcode: plan.rcode,
            authoritative: plan.authoritative,
            truncated,
            answer: answer.clone(),
            authority: authority.clone(),
            additional: additional.clone(),
        };
        match try_encode(
            meta,
            &attempt,
            include_edns,
            opt_rcode,
            edns.is_some_and(|edns| edns.dnssec_ok),
            limit,
            policy,
        ) {
            Ok(bytes) => return bytes,
            Err(Section::Question) => {
                return header_only(meta, plan.rcode, true);
            }
            Err(Section::Answer) => {
                answer.clear();
                authority.clear();
                additional.clear();
                include_edns = edns.is_some() || opt_rcode.is_some();
                truncated = true;
            }
            Err(Section::Authority) => {
                if authority.pop().is_none() {
                    additional.clear();
                    truncated = true;
                } else {
                    truncated = true;
                }
            }
            Err(Section::Additional) => {
                if additional.pop().is_some() {
                    if referral {
                        truncated = true;
                    }
                } else if include_edns {
                    include_edns = false;
                } else {
                    truncated = true;
                    authority.clear();
                }
            }
        }
    }
}

fn try_encode(
    meta: &RequestMeta,
    plan: &ResponsePlan,
    include_edns: bool,
    opt_rcode: Option<OptRcode>,
    dnssec_ok: bool,
    limit: usize,
    policy: &TransportPolicy,
) -> Result<Vec<u8>, Section> {
    let mut builder = MessageBuilder::new_vec();
    builder.set_push_limit(limit);
    {
        let header = builder.header_mut();
        header.set_id(meta.id);
        header.set_qr(true);
        header.set_opcode(meta.opcode);
        header.set_rd(meta.rd);
        header.set_cd(meta.cd);
        header.set_aa(plan.authoritative);
        header.set_ra(false);
        header.set_rcode(plan.rcode);
        header.set_tc(plan.truncated);
    }

    let mut question = builder.question();
    if let Some(echo) = &meta.question {
        question
            .push((&echo.name, echo.qtype, echo.qclass))
            .map_err(|_| Section::Question)?;
    }

    let mut answer = question.answer();
    for rrset in &plan.answer {
        for record in rrset.records() {
            answer.push(record).map_err(|_| Section::Answer)?;
        }
    }

    let mut authority = answer.authority();
    for rrset in &plan.authority {
        for record in rrset.records() {
            authority.push(record).map_err(|_| Section::Authority)?;
        }
    }

    let mut additional = authority.additional();
    for rrset in &plan.additional {
        for record in rrset.records() {
            additional.push(record).map_err(|_| Section::Additional)?;
        }
    }

    if include_edns {
        additional
            .opt(|opt| {
                opt.set_udp_payload_size(policy.edns_udp_payload);
                opt.set_version(0);
                opt.set_dnssec_ok(dnssec_ok);
                if let Some(rcode) = opt_rcode {
                    opt.set_rcode(rcode);
                }
                Ok(())
            })
            .map_err(|_| Section::Additional)?;
    }

    Ok(additional.finish())
}

fn header_only(meta: &RequestMeta, rcode: Rcode, truncated: bool) -> Vec<u8> {
    let mut builder = MessageBuilder::new_vec();
    let header = builder.header_mut();
    header.set_id(meta.id);
    header.set_qr(true);
    header.set_opcode(meta.opcode);
    header.set_rd(meta.rd);
    header.set_cd(meta.cd);
    header.set_rcode(rcode);
    header.set_tc(truncated);
    builder.finish()
}

/// Binds and serves UDP queries. The per-packet task is intentionally
/// unbounded in P1; admission control is a P6 concern.
pub async fn serve_udp<S: AuthoritativeStorage + 'static>(
    storage: Arc<S>,
    addr: SocketAddr,
    policy: TransportPolicy,
) -> std::io::Result<()> {
    let socket = Arc::new(UdpSocket::bind(addr).await?);
    let mut buf = vec![0u8; 4096];
    loop {
        let (len, peer) = socket.recv_from(&mut buf).await?;
        let packet = buf[..len].to_vec();
        let socket = Arc::clone(&socket);
        let storage = Arc::clone(&storage);
        let policy = policy.clone();
        tokio::spawn(async move {
            if let Some(response) = handle_packet(&*storage, &packet, false, &policy).await {
                let _ = socket.send_to(&response, peer).await;
            }
        });
    }
}

/// Accepts TCP connections and serves length-prefixed DNS messages.
pub async fn serve_tcp<S: AuthoritativeStorage + 'static>(
    storage: Arc<S>,
    listener: TcpListener,
    policy: TransportPolicy,
) -> std::io::Result<()> {
    loop {
        let (stream, _peer) = listener.accept().await?;
        // DNS TCP is a request/response protocol; avoid Nagle delaying small
        // framed writes behind the two-byte length prefix.
        let _ = stream.set_nodelay(true);
        let storage = Arc::clone(&storage);
        let policy = policy.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_tcp_connection(storage, stream, policy).await {
                tracing::debug!(error = %err, "tcp connection closed");
            }
        });
    }
}

async fn handle_tcp_connection<S: AuthoritativeStorage>(
    storage: Arc<S>,
    mut stream: TcpStream,
    policy: TransportPolicy,
) -> std::io::Result<()> {
    let mut length = [0u8; 2];
    loop {
        match timeout(policy.tcp_idle_timeout, stream.read_exact(&mut length)).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(err)) => return Err(err),
            Err(_) => return Ok(()),
        }
        let len = usize::from(u16::from_be_bytes(length));
        if len == 0 {
            return Ok(());
        }

        let mut packet = vec![0u8; len];
        timeout(policy.tcp_idle_timeout, stream.read_exact(&mut packet))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "tcp read timeout"))??;

        let Some(response) = handle_packet(&*storage, &packet, true, &policy).await else {
            return Ok(());
        };
        let len = u16::try_from(response.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "tcp response too large")
        })?;
        let mut frame = Vec::with_capacity(2 + response.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(&response);
        stream.write_all(&frame).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth_storage::{MemoryStorage, MemoryZone};
    use domain::base::iana::Class;
    use domain::base::{MessageBuilder, Rtype};
    use std::str::FromStr;

    const ZONE: &str = r#"
example.com.  3600 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300
example.com.  3600 IN NS  ns1.example.com.
ns1.example.com. 3600 IN A 192.0.2.53
www.example.com. 300 IN A 192.0.2.10
big.example.com. 300 IN TXT "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
big.example.com. 300 IN TXT "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
big.example.com. 300 IN TXT "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
big.example.com. 300 IN TXT "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
big.example.com. 300 IN TXT "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
big.example.com. 300 IN TXT "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
big.example.com. 300 IN TXT "gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg"
big.example.com. 300 IN TXT "hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh"
"#;

    fn storage() -> MemoryStorage {
        let zone =
            MemoryZone::from_zonefile(1, Name::from_str("example.com.").unwrap(), ZONE).unwrap();
        MemoryStorage::new(vec![zone])
    }

    fn query(name: &str, qtype: Rtype, id: u16, edns: Option<(u16, u8, bool)>) -> Vec<u8> {
        let mut builder = MessageBuilder::new_vec();
        builder.header_mut().set_id(id);
        builder.header_mut().set_rd(true);
        let mut question = builder.question();
        let qname = Name::from_str(name).unwrap();
        question.push((&qname, qtype)).unwrap();
        let mut additional = question.additional();
        if let Some((payload, version, dnssec_ok)) = edns {
            additional
                .opt(|opt| {
                    opt.set_udp_payload_size(payload);
                    opt.set_version(version);
                    opt.set_dnssec_ok(dnssec_ok);
                    Ok(())
                })
                .unwrap();
        }
        additional.finish()
    }

    async fn run(packet: &[u8]) -> Message<Vec<u8>> {
        let response = handle_packet(&storage(), packet, false, &TransportPolicy::default())
            .await
            .expect("response");
        Message::from_octets(response).unwrap()
    }

    #[tokio::test]
    async fn positive_response_echoes_question() {
        let response = run(&query("www.example.com.", Rtype::A, 42, None)).await;
        assert_eq!(response.header().id(), 42);
        assert!(response.header().qr());
        assert!(response.header().aa());
        assert_eq!(response.header().rcode(), Rcode::NOERROR);
        assert_eq!(response.header_counts().ancount(), 1);
        assert_eq!(response.header_counts().qdcount(), 1);
    }

    #[tokio::test]
    async fn rd_echoed_ra_clear() {
        let response = run(&query("www.example.com.", Rtype::A, 7, None)).await;
        assert!(response.header().rd());
        assert!(!response.header().ra());
    }

    #[tokio::test]
    async fn nxdomain_rcode() {
        let response = run(&query("missing.example.com.", Rtype::A, 1, None)).await;
        assert_eq!(response.header().rcode(), Rcode::NXDOMAIN);
        assert_eq!(response.header_counts().nscount(), 1);
    }

    #[tokio::test]
    async fn qdcount_zero_is_formerr() {
        let mut builder = MessageBuilder::new_vec();
        builder.header_mut().set_id(9);
        let packet = builder.finish();
        let response = run(&packet).await;
        assert_eq!(response.header().rcode(), Rcode::FORMERR);
    }

    #[tokio::test]
    async fn badvers_uses_edns_rcode() {
        let response = run(&query(
            "www.example.com.",
            Rtype::A,
            11,
            Some((1232, 1, false)),
        ))
        .await;
        let opt = response.opt().expect("opt");
        assert_eq!(opt.rcode(response.header()), OptRcode::BADVERS);
    }

    #[tokio::test]
    async fn edns_size_reported() {
        let response = run(&query(
            "www.example.com.",
            Rtype::A,
            12,
            Some((1400, 0, true)),
        ))
        .await;
        let opt = response.opt().expect("opt");
        assert_eq!(opt.udp_payload_size(), 1232);
        assert!(opt.dnssec_ok());
    }

    #[tokio::test]
    async fn udp_truncation_sets_tc() {
        let response = run(&query("big.example.com.", Rtype::TXT, 13, None)).await;
        assert!(response.header().tc());
        assert_eq!(response.header_counts().ancount(), 0);
    }

    #[tokio::test]
    async fn tcp_allows_larger_response() {
        let packet = query("big.example.com.", Rtype::TXT, 14, None);
        let response = handle_packet(&storage(), &packet, true, &TransportPolicy::default())
            .await
            .unwrap();
        let response = Message::from_octets(response).unwrap();
        assert!(!response.header().tc());
        assert_eq!(response.header_counts().ancount(), 8);
    }

    #[tokio::test]
    async fn tcp_connection_answers_multiple_queries() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(serve_tcp(
            Arc::new(storage()),
            listener,
            TransportPolicy::default(),
        ));
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        for (name, expected) in [
            ("www.example.com.", Rcode::NOERROR),
            ("missing.example.com.", Rcode::NXDOMAIN),
        ] {
            let packet = query(name, Rtype::A, 77, None);
            let mut frame = Vec::with_capacity(2 + packet.len());
            frame.extend_from_slice(&u16::try_from(packet.len()).unwrap().to_be_bytes());
            frame.extend_from_slice(&packet);
            stream.write_all(&frame).await.unwrap();
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).await.unwrap();
            let mut response = vec![0u8; usize::from(u16::from_be_bytes(len))];
            stream.read_exact(&mut response).await.unwrap();
            let response = Message::from_octets(response).unwrap();
            assert_eq!(response.header().rcode(), expected);
        }
        task.abort();
    }

    #[tokio::test]
    async fn unsupported_qclass_refused() {
        let mut builder = MessageBuilder::new_vec();
        builder.header_mut().set_id(3);
        let mut question = builder.question();
        let qname = Name::from_str("www.example.com.").unwrap();
        question.push((&qname, Rtype::A, Class::CH)).unwrap();
        let packet = question.finish();
        let response = run(&packet).await;
        assert_eq!(response.header().rcode(), Rcode::REFUSED);
    }

    #[tokio::test]
    async fn response_packet_dropped() {
        let mut builder = MessageBuilder::new_vec();
        builder.header_mut().set_id(3);
        builder.header_mut().set_qr(true);
        let response = handle_packet(
            &storage(),
            &builder.finish(),
            false,
            &TransportPolicy::default(),
        )
        .await;
        assert!(response.is_none());
    }
}

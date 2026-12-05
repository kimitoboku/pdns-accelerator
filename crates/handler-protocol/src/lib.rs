//! Bounded wire codec for the Rust data plane <-> MySQL handler adapter RPC.
//!
//! Frame format (network byte order):
//!
//! ```text
//! magic u32 | version u16 | opcode u16 | request_id u64 | payload_len u32 | payload
//! ```
//!
//! The HELLO/PING payloads are final. `RESOLVE_CONTEXT` framing is final, but
//! the facts payload schema is intentionally deferred to P3; until the C++
//! adapter exists this crate carries it as bounded opaque bytes and refuses to
//! invent field layouts.

#![forbid(unsafe_code)]

pub mod resolve;

pub use resolve::{ResolveRequest, ResolveResponse};

pub const MAGIC: u32 = 0x5044_4e53; // "PDNS"
pub const VERSION: u16 = 1;
pub const HEADER_LEN: usize = 20;
pub const MAX_REQUEST: usize = 4 * 1024;
pub const MAX_RESPONSE: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Opcode {
    Hello = 1,
    Ping = 2,
    ResolveContext = 3,
}

impl TryFrom<u16> for Opcode {
    type Error = ProtocolError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Opcode::Hello),
            2 => Ok(Opcode::Ping),
            3 => Ok(Opcode::ResolveContext),
            other => Err(ProtocolError::UnknownOpcode(other)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Status {
    Ok = 0,
    NotAuthoritative = 1,
    Invalid = 2,
    Overloaded = 3,
    Deadline = 4,
    Internal = 5,
    SchemaMismatch = 6,
}

impl TryFrom<u16> for Status {
    type Error = ProtocolError;

    fn try_from(value: u16) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Status::Ok),
            1 => Ok(Status::NotAuthoritative),
            2 => Ok(Status::Invalid),
            3 => Ok(Status::Overloaded),
            4 => Ok(Status::Deadline),
            5 => Ok(Status::Internal),
            6 => Ok(Status::SchemaMismatch),
            other => Err(ProtocolError::UnknownStatus(other)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub opcode: Opcode,
    pub request_id: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u16,
    pub opcode: Opcode,
    pub request_id: u64,
    pub payload_len: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelloResponse {
    pub version: u16,
    pub max_request: u32,
    pub max_response: u32,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("truncated frame header")]
    TruncatedHeader,
    #[error("bad magic 0x{0:08x}")]
    BadMagic(u32),
    #[error("unsupported protocol version {0}")]
    VersionMismatch(u16),
    #[error("unknown opcode {0}")]
    UnknownOpcode(u16),
    #[error("unknown status {0}")]
    UnknownStatus(u16),
    #[error("declared payload length {declared} does not match actual {actual}")]
    LengthMismatch { declared: usize, actual: usize },
    #[error("payload length {0} exceeds bound {1}")]
    PayloadTooLarge(usize, usize),
    #[error("invalid payload: {0}")]
    InvalidPayload(String),
}

impl Header {
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < HEADER_LEN {
            return Err(ProtocolError::TruncatedHeader);
        }
        let magic = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
        if magic != MAGIC {
            return Err(ProtocolError::BadMagic(magic));
        }
        let version = u16::from_be_bytes(bytes[4..6].try_into().unwrap());
        if version != VERSION {
            return Err(ProtocolError::VersionMismatch(version));
        }
        let opcode = Opcode::try_from(u16::from_be_bytes(bytes[6..8].try_into().unwrap()))?;
        let request_id = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        let payload_len = u32::from_be_bytes(bytes[16..20].try_into().unwrap());
        Ok(Self {
            version,
            opcode,
            request_id,
            payload_len,
        })
    }

    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&MAGIC.to_be_bytes());
        out[4..6].copy_from_slice(&self.version.to_be_bytes());
        out[6..8].copy_from_slice(&(self.opcode as u16).to_be_bytes());
        out[8..16].copy_from_slice(&self.request_id.to_be_bytes());
        out[16..20].copy_from_slice(&self.payload_len.to_be_bytes());
        out
    }
}

pub fn encode_frame(
    opcode: Opcode,
    request_id: u64,
    payload: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    if payload.len() > MAX_REQUEST {
        return Err(ProtocolError::PayloadTooLarge(payload.len(), MAX_REQUEST));
    }
    let header = Header {
        version: VERSION,
        opcode,
        request_id,
        payload_len: payload.len() as u32,
    };
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes exactly one frame. Trailing or missing bytes are rejected so a
/// partial frame always tears down the connection.
pub fn decode_frame(bytes: &[u8], max_payload: usize) -> Result<Frame, ProtocolError> {
    let header = Header::decode(bytes)?;
    let declared = header.payload_len as usize;
    if declared > max_payload {
        return Err(ProtocolError::PayloadTooLarge(declared, max_payload));
    }
    let actual = bytes.len() - HEADER_LEN;
    if declared != actual {
        return Err(ProtocolError::LengthMismatch { declared, actual });
    }
    Ok(Frame {
        opcode: header.opcode,
        request_id: header.request_id,
        payload: bytes[HEADER_LEN..].to_vec(),
    })
}

pub fn encode_hello(request_id: u64) -> Result<Vec<u8>, ProtocolError> {
    encode_frame(Opcode::Hello, request_id, &[])
}

pub fn decode_hello_response(payload: &[u8]) -> Result<HelloResponse, ProtocolError> {
    if payload.len() != 10 {
        return Err(ProtocolError::InvalidPayload(format!(
            "HELLO response must be 10 bytes, got {}",
            payload.len()
        )));
    }
    Ok(HelloResponse {
        version: u16::from_be_bytes(payload[0..2].try_into().unwrap()),
        max_request: u32::from_be_bytes(payload[2..6].try_into().unwrap()),
        max_response: u32::from_be_bytes(payload[6..10].try_into().unwrap()),
    })
}

pub fn encode_hello_response(
    request_id: u64,
    response: HelloResponse,
) -> Result<Vec<u8>, ProtocolError> {
    let mut payload = Vec::with_capacity(10);
    payload.extend_from_slice(&response.version.to_be_bytes());
    payload.extend_from_slice(&response.max_request.to_be_bytes());
    payload.extend_from_slice(&response.max_response.to_be_bytes());
    encode_frame(Opcode::Hello, request_id, &payload)
}

pub fn encode_ping(request_id: u64, payload: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    encode_frame(Opcode::Ping, request_id, payload)
}

pub fn decode_ping_response(payload: &[u8]) -> &[u8] {
    payload
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_ping_frame() {
        let frame = encode_ping(0x0102030405060708, b"abc").unwrap();
        assert_eq!(
            frame,
            vec![
                0x50, 0x44, 0x4e, 0x53, // magic
                0x00, 0x01, // version
                0x00, 0x02, // opcode PING
                0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, // request id
                0x00, 0x00, 0x00, 0x03, // payload length
                b'a', b'b', b'c',
            ]
        );
    }

    #[test]
    fn roundtrip_ping() {
        let encoded = encode_ping(99, b"ping-body").unwrap();
        let frame = decode_frame(&encoded, MAX_REQUEST).unwrap();
        assert_eq!(frame.opcode, Opcode::Ping);
        assert_eq!(frame.request_id, 99);
        assert_eq!(frame.payload, b"ping-body");
    }

    #[test]
    fn hello_roundtrip_and_fixed_size() {
        let request = encode_hello(5).unwrap();
        assert_eq!(request.len(), HEADER_LEN);
        let frame = decode_frame(&request, MAX_REQUEST).unwrap();
        assert_eq!(frame.opcode, Opcode::Hello);

        let response = HelloResponse {
            version: VERSION,
            max_request: MAX_REQUEST as u32,
            max_response: MAX_RESPONSE as u32,
        };
        let encoded = encode_hello_response(5, response).unwrap();
        let decoded = decode_frame(&encoded, MAX_RESPONSE).unwrap();
        assert_eq!(decode_hello_response(&decoded.payload).unwrap(), response);
    }

    #[test]
    fn bad_magic_rejected() {
        let mut frame = encode_ping(1, b"").unwrap();
        frame[0] = 0;
        assert!(matches!(
            decode_frame(&frame, MAX_REQUEST),
            Err(ProtocolError::BadMagic(_))
        ));
    }

    #[test]
    fn version_mismatch_rejected() {
        let mut frame = encode_ping(1, b"").unwrap();
        frame[4] = 0;
        frame[5] = 2;
        assert_eq!(
            decode_frame(&frame, MAX_REQUEST),
            Err(ProtocolError::VersionMismatch(2))
        );
    }

    #[test]
    fn unknown_opcode_rejected() {
        let mut frame = encode_ping(1, b"").unwrap();
        frame[7] = 0x7f;
        assert_eq!(
            decode_frame(&frame, MAX_REQUEST),
            Err(ProtocolError::UnknownOpcode(0x7f))
        );
    }

    #[test]
    fn partial_frame_rejected() {
        let frame = encode_ping(1, b"abcd").unwrap();
        assert!(matches!(
            decode_frame(&frame[..frame.len() - 1], MAX_REQUEST),
            Err(ProtocolError::LengthMismatch { .. })
        ));
    }

    #[test]
    fn oversized_payload_rejected() {
        let payload = vec![0u8; MAX_REQUEST + 1];
        assert!(matches!(
            encode_ping(1, &payload),
            Err(ProtocolError::PayloadTooLarge(_, _))
        ));
    }

    #[test]
    fn declared_length_is_bounded_before_allocation() {
        let mut bytes = encode_ping(1, b"").unwrap();
        bytes[16..20].copy_from_slice(&(MAX_RESPONSE as u32 + 1).to_be_bytes());
        assert!(matches!(
            decode_frame(&bytes, MAX_REQUEST),
            Err(ProtocolError::PayloadTooLarge(_, _))
        ));
    }
}

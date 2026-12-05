//! `RESOLVE_CONTEXT` payload schema.
//!
//! The payload is explicit and bounded. Names are uncompressed wire-format
//! domain names prefixed by a `u16` length. RDATA is `rtype u16`, `rdlen u16`,
//! and canonical uncompressed RDATA bytes, so the C++ adapter can validate the
//! same invariants without exposing MySQL internals.
//!
//! Response payload starts with a [`Status`]. `OK` carries one
//! [`ResolutionContext`]; `NOT_AUTHORITATIVE` carries no context; every other
//! status carries no context.

use auth_storage::{
    DelegationContext, DnssecMode, Name, NameContext, NameFacts, NameState, Rdata,
    ResolutionContext, Rrset, ZoneContext,
};
use domain::base::iana::Class;
use domain::base::name::FlattenInto;
use domain::base::rdata::{ComposeRecordData, ParseRecordData};
use domain::base::{ParsedName, RecordData, Rtype, Ttl};
use domain::rdata::ZoneRecordData;
use octseq::parse::Parser;

use crate::{ProtocolError, Status, MAX_REQUEST, MAX_RESPONSE};

pub const MAX_RRSET_RECORDS: usize = 1024;
pub const MAX_RRSETS: usize = 1024;
pub const MAX_TYPES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolveRequest {
    pub qname: Name,
    pub qtype: Rtype,
    pub qclass: Class,
    pub dnssec_ok: bool,
    pub deadline_ms: u32,
}

impl ResolveRequest {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut writer = Writer::new(MAX_REQUEST);
        writer.name(&self.qname)?;
        writer.u16(self.qtype.to_int())?;
        writer.u16(self.qclass.to_int())?;
        writer.u8(u8::from(self.dnssec_ok))?;
        writer.u32(self.deadline_ms)?;
        Ok(writer.finish())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        let mut reader = Reader::new(payload);
        let qname = reader.name()?;
        let qtype = Rtype::from_int(reader.u16()?);
        let qclass = Class::from_int(reader.u16()?);
        let flags = reader.u8()?;
        let deadline_ms = reader.u32()?;
        reader.finish()?;
        Ok(Self {
            qname,
            qtype,
            qclass,
            dnssec_ok: flags & 0x01 != 0,
            deadline_ms,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ResolveResponse {
    pub status: Status,
    pub context: Option<ResolutionContext>,
}

impl ResolveResponse {
    pub fn ok(context: ResolutionContext) -> Self {
        Self {
            status: Status::Ok,
            context: Some(context),
        }
    }

    pub fn not_authoritative() -> Self {
        Self {
            status: Status::NotAuthoritative,
            context: None,
        }
    }

    pub fn failure(status: Status) -> Self {
        Self {
            status,
            context: None,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut writer = Writer::new(MAX_RESPONSE);
        writer.u16(self.status as u16)?;
        match (self.status, &self.context) {
            (Status::Ok, Some(context)) => write_context(&mut writer, context)?,
            (Status::Ok, None) => {
                return Err(ProtocolError::InvalidPayload(
                    "OK response without a context".into(),
                ))
            }
            (_, Some(_)) => {
                return Err(ProtocolError::InvalidPayload(
                    "non-OK response with a context".into(),
                ))
            }
            (_, None) => {}
        }
        Ok(writer.finish())
    }

    pub fn decode(payload: &[u8]) -> Result<Self, ProtocolError> {
        let mut reader = Reader::new(payload);
        let status = Status::try_from(reader.u16()?)?;
        let context = match status {
            Status::Ok => Some(read_context(&mut reader)?),
            _ => None,
        };
        reader.finish()?;
        Ok(Self { status, context })
    }
}

fn write_context(writer: &mut Writer, context: &ResolutionContext) -> Result<(), ProtocolError> {
    match context {
        ResolutionContext::NotAuthoritative => writer.u8(0),
        ResolutionContext::Authoritative(zone, facts) => {
            writer.u8(1)?;
            write_zone(writer, zone)?;
            write_facts(writer, facts)
        }
    }
}

fn read_context(reader: &mut Reader) -> Result<ResolutionContext, ProtocolError> {
    match reader.u8()? {
        0 => Ok(ResolutionContext::NotAuthoritative),
        1 => Ok(ResolutionContext::Authoritative(
            read_zone(reader)?,
            read_facts(reader)?,
        )),
        other => Err(ProtocolError::InvalidPayload(format!(
            "unknown resolution context kind {other}"
        ))),
    }
}

fn write_zone(writer: &mut Writer, zone: &ZoneContext) -> Result<(), ProtocolError> {
    writer.i64(zone.id)?;
    writer.name(&zone.apex)?;
    write_rrset(writer, &zone.soa)?;
    writer.u8(match zone.dnssec_mode {
        DnssecMode::Unsigned => 0,
        DnssecMode::PreSigned => 1,
        DnssecMode::OnlineSigning => 2,
    })
}

fn read_zone(reader: &mut Reader) -> Result<ZoneContext, ProtocolError> {
    let id = reader.i64()?;
    let apex = reader.name()?;
    let soa = read_rrset(reader)?;
    let dnssec_mode = match reader.u8()? {
        0 => DnssecMode::Unsigned,
        1 => DnssecMode::PreSigned,
        2 => DnssecMode::OnlineSigning,
        other => {
            return Err(ProtocolError::InvalidPayload(format!(
                "unknown DNSSEC mode {other}"
            )))
        }
    };
    Ok(ZoneContext {
        id,
        apex,
        soa,
        dnssec_mode,
    })
}

fn write_facts(writer: &mut Writer, facts: &NameFacts) -> Result<(), ProtocolError> {
    writer.u8(match facts.exact {
        NameState::Absent => 0,
        NameState::Ent => 1,
        NameState::Present => 2,
    })?;
    write_types(writer, &facts.exact_types)?;
    write_optional_name_context(writer, facts.closest_encloser.as_ref())?;
    write_optional_name_context(writer, facts.wildcard.as_ref())?;
    write_optional_delegation(writer, facts.delegation.as_ref())?;
    write_optional_rrset(writer, facts.dname.as_ref())?;
    write_rrsets(writer, &facts.rrsets)?;
    write_rrsets(writer, &facts.denial_candidates)
}

fn read_facts(reader: &mut Reader) -> Result<NameFacts, ProtocolError> {
    let exact = match reader.u8()? {
        0 => NameState::Absent,
        1 => NameState::Ent,
        2 => NameState::Present,
        other => {
            return Err(ProtocolError::InvalidPayload(format!(
                "unknown name state {other}"
            )))
        }
    };
    Ok(NameFacts {
        exact,
        exact_types: read_types(reader)?,
        closest_encloser: read_optional_name_context(reader)?,
        wildcard: read_optional_name_context(reader)?,
        delegation: read_optional_delegation(reader)?,
        dname: read_optional_rrset(reader)?,
        rrsets: read_rrsets(reader)?,
        denial_candidates: read_rrsets(reader)?,
    })
}

fn write_optional_name_context(
    writer: &mut Writer,
    context: Option<&NameContext>,
) -> Result<(), ProtocolError> {
    match context {
        Some(context) => {
            writer.u8(1)?;
            writer.name(&context.owner)?;
            write_types(writer, &context.types)?;
            write_rrsets(writer, &context.rrsets)
        }
        None => writer.u8(0),
    }
}

fn read_optional_name_context(reader: &mut Reader) -> Result<Option<NameContext>, ProtocolError> {
    match reader.u8()? {
        0 => Ok(None),
        1 => Ok(Some(NameContext {
            owner: reader.name()?,
            types: read_types(reader)?,
            rrsets: read_rrsets(reader)?,
        })),
        other => Err(ProtocolError::InvalidPayload(format!(
            "unknown optional name-context tag {other}"
        ))),
    }
}

fn write_optional_delegation(
    writer: &mut Writer,
    delegation: Option<&DelegationContext>,
) -> Result<(), ProtocolError> {
    match delegation {
        Some(delegation) => {
            writer.u8(1)?;
            writer.name(&delegation.owner)?;
            write_rrset(writer, &delegation.ns)?;
            write_rrsets(writer, &delegation.glue)
        }
        None => writer.u8(0),
    }
}

fn read_optional_delegation(
    reader: &mut Reader,
) -> Result<Option<DelegationContext>, ProtocolError> {
    match reader.u8()? {
        0 => Ok(None),
        1 => Ok(Some(DelegationContext {
            owner: reader.name()?,
            ns: read_rrset(reader)?,
            glue: read_rrsets(reader)?,
        })),
        other => Err(ProtocolError::InvalidPayload(format!(
            "unknown optional delegation tag {other}"
        ))),
    }
}

fn write_optional_rrset(writer: &mut Writer, rrset: Option<&Rrset>) -> Result<(), ProtocolError> {
    match rrset {
        Some(rrset) => {
            writer.u8(1)?;
            write_rrset(writer, rrset)
        }
        None => writer.u8(0),
    }
}

fn read_optional_rrset(reader: &mut Reader) -> Result<Option<Rrset>, ProtocolError> {
    match reader.u8()? {
        0 => Ok(None),
        1 => Ok(Some(read_rrset(reader)?)),
        other => Err(ProtocolError::InvalidPayload(format!(
            "unknown optional RRset tag {other}"
        ))),
    }
}

fn write_types(writer: &mut Writer, types: &[Rtype]) -> Result<(), ProtocolError> {
    if types.len() > MAX_TYPES {
        return Err(ProtocolError::PayloadTooLarge(types.len(), MAX_TYPES));
    }
    writer.u16(types.len() as u16)?;
    for rtype in types {
        writer.u16(rtype.to_int())?;
    }
    Ok(())
}

fn read_types(reader: &mut Reader) -> Result<Vec<Rtype>, ProtocolError> {
    let count = reader.count(MAX_TYPES)?;
    let mut types = Vec::with_capacity(count);
    for _ in 0..count {
        types.push(Rtype::from_int(reader.u16()?));
    }
    Ok(types)
}

fn write_rrsets(writer: &mut Writer, rrsets: &[Rrset]) -> Result<(), ProtocolError> {
    if rrsets.len() > MAX_RRSETS {
        return Err(ProtocolError::PayloadTooLarge(rrsets.len(), MAX_RRSETS));
    }
    writer.u16(rrsets.len() as u16)?;
    for rrset in rrsets {
        write_rrset(writer, rrset)?;
    }
    Ok(())
}

fn read_rrsets(reader: &mut Reader) -> Result<Vec<Rrset>, ProtocolError> {
    let count = reader.count(MAX_RRSETS)?;
    let mut rrsets = Vec::with_capacity(count);
    for _ in 0..count {
        rrsets.push(read_rrset(reader)?);
    }
    Ok(rrsets)
}

fn write_rrset(writer: &mut Writer, rrset: &Rrset) -> Result<(), ProtocolError> {
    if rrset.data.len() > MAX_RRSET_RECORDS {
        return Err(ProtocolError::PayloadTooLarge(
            rrset.data.len(),
            MAX_RRSET_RECORDS,
        ));
    }
    writer.name(&rrset.owner)?;
    writer.u32(rrset.ttl.as_secs())?;
    writer.u16(rrset.data.len() as u16)?;
    for data in &rrset.data {
        write_rdata(writer, data)?;
    }
    Ok(())
}

fn read_rrset(reader: &mut Reader) -> Result<Rrset, ProtocolError> {
    let owner = reader.name()?;
    let ttl = Ttl::from_secs(reader.u32()?);
    let count = reader.count(MAX_RRSET_RECORDS)?;
    let mut data = Vec::with_capacity(count);
    for _ in 0..count {
        data.push(read_rdata(reader)?);
    }
    Rrset::new(owner, ttl, data).map_err(|err| ProtocolError::InvalidPayload(err.to_string()))
}

fn write_rdata(writer: &mut Writer, data: &Rdata) -> Result<(), ProtocolError> {
    let mut bytes = Vec::new();
    data.compose_canonical_rdata(&mut bytes)
        .map_err(|_| ProtocolError::InvalidPayload("RDATA compose failed".into()))?;
    let len = u16::try_from(bytes.len())
        .map_err(|_| ProtocolError::InvalidPayload("RDATA exceeds 65535 octets".into()))?;
    writer.u16(data.rtype().to_int())?;
    writer.u16(len)?;
    writer.raw(&bytes)
}

fn read_rdata(reader: &mut Reader) -> Result<Rdata, ProtocolError> {
    let rtype = Rtype::from_int(reader.u16()?);
    let len = usize::from(reader.u16()?);
    let bytes = reader.take(len)?;
    let mut parser = Parser::from_ref(bytes);
    type Parsed<'a> = ZoneRecordData<&'a [u8], ParsedName<&'a [u8]>>;
    let parsed = <Parsed<'_> as ParseRecordData<'_, [u8]>>::parse_rdata(rtype, &mut parser)
        .map_err(|err| ProtocolError::InvalidPayload(format!("RDATA parse failed: {err}")))?
        .ok_or_else(|| ProtocolError::InvalidPayload(format!("unsupported RDATA type {rtype}")))?;
    if parser.remaining() != 0 {
        return Err(ProtocolError::InvalidPayload(format!(
            "{} trailing RDATA octets",
            parser.remaining()
        )));
    }
    parsed
        .try_flatten_into()
        .map_err(|_| ProtocolError::InvalidPayload("RDATA name too long".into()))
}

// ---------------------------------------------------------------------------
// Bounds-enforcing primitives
// ---------------------------------------------------------------------------

struct Writer {
    buf: Vec<u8>,
    limit: usize,
}

impl Writer {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
        }
    }

    fn finish(self) -> Vec<u8> {
        self.buf
    }

    fn ensure(&self, len: usize) -> Result<(), ProtocolError> {
        let total = self.buf.len().saturating_add(len);
        if total > self.limit {
            Err(ProtocolError::PayloadTooLarge(total, self.limit))
        } else {
            Ok(())
        }
    }

    fn raw(&mut self, bytes: &[u8]) -> Result<(), ProtocolError> {
        self.ensure(bytes.len())?;
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    fn u8(&mut self, value: u8) -> Result<(), ProtocolError> {
        self.raw(&[value])
    }

    fn u16(&mut self, value: u16) -> Result<(), ProtocolError> {
        self.raw(&value.to_be_bytes())
    }

    fn u32(&mut self, value: u32) -> Result<(), ProtocolError> {
        self.raw(&value.to_be_bytes())
    }

    fn i64(&mut self, value: i64) -> Result<(), ProtocolError> {
        self.raw(&value.to_be_bytes())
    }

    fn name(&mut self, name: &Name) -> Result<(), ProtocolError> {
        let bytes = name.as_slice();
        let len = u16::try_from(bytes.len())
            .map_err(|_| ProtocolError::InvalidPayload("name too long".into()))?;
        self.u16(len)?;
        self.raw(bytes)
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn finish(&self) -> Result<(), ProtocolError> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(ProtocolError::InvalidPayload(format!(
                "{} trailing payload octets",
                self.buf.len() - self.pos
            )))
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ProtocolError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| ProtocolError::InvalidPayload("payload offset overflow".into()))?;
        if end > self.buf.len() {
            return Err(ProtocolError::InvalidPayload("truncated payload".into()));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, ProtocolError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, ProtocolError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn i64(&mut self) -> Result<i64, ProtocolError> {
        Ok(i64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn count(&mut self, max: usize) -> Result<usize, ProtocolError> {
        let count = usize::from(self.u16()?);
        if count > max {
            Err(ProtocolError::PayloadTooLarge(count, max))
        } else {
            Ok(count)
        }
    }

    fn name(&mut self) -> Result<Name, ProtocolError> {
        let len = usize::from(self.u16()?);
        let bytes = self.take(len)?;
        Name::from_octets(bytes.to_vec())
            .map_err(|err| ProtocolError::InvalidPayload(format!("invalid name: {err}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth_storage::AuthoritativeStorage;
    use auth_storage::QueryContext;
    use auth_storage::{MemoryStorage, MemoryZone};

    fn request() -> ResolveRequest {
        ResolveRequest {
            qname: Name::from_octets(b"\x03www\x07example\x03com\x00".to_vec()).unwrap(),
            qtype: Rtype::A,
            qclass: Class::IN,
            dnssec_ok: false,
            deadline_ms: 50,
        }
    }

    #[test]
    fn golden_resolve_request() {
        let encoded = request().encode().unwrap();
        assert_eq!(
            encoded,
            vec![
                0x00, 0x11, // name length
                0x03, b'w', b'w', b'w', 0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c',
                b'o', b'm', 0x00, 0x00, 0x01, // qtype A
                0x00, 0x01, // qclass IN
                0x00, // flags
                0x00, 0x00, 0x00, 0x32, // deadline ms
            ]
        );
    }

    #[test]
    fn resolve_request_roundtrip() {
        let encoded = request().encode().unwrap();
        assert_eq!(ResolveRequest::decode(&encoded).unwrap(), request());
    }

    #[test]
    fn resolve_response_roundtrip() {
        let zone = MemoryZone::from_zonefile(
            7,
            Name::from_octets(b"\x07example\x03com\x00".to_vec()).unwrap(),
            "example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300\nexample.com. 3600 IN NS ns1.example.com.\nns1.example.com. 3600 IN A 192.0.2.53\nwww.example.com. 300 IN A 192.0.2.10\n",
        )
        .unwrap();
        let storage = MemoryStorage::new(vec![zone]);
        let query = QueryContext::new(
            Name::from_octets(b"\x03www\x07example\x03com\x00".to_vec()).unwrap(),
            Rtype::A,
            Class::IN,
            false,
            None,
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let context = runtime.block_on(storage.resolve_context(&query)).unwrap();
        let response = ResolveResponse::ok(context);
        let encoded = response.encode().unwrap();
        let decoded = ResolveResponse::decode(&encoded).unwrap();
        assert_eq!(decoded.status, Status::Ok);
        match decoded.context.expect("context") {
            ResolutionContext::Authoritative(zone, facts) => {
                assert_eq!(zone.id, 7);
                assert_eq!(facts.exact, NameState::Present);
                assert_eq!(facts.rrsets.len(), 1);
                assert_eq!(facts.rrsets[0].rtype(), Rtype::A);
            }
            _ => panic!("expected authoritative context"),
        }
    }

    #[test]
    fn not_authoritative_has_no_context() {
        let encoded = ResolveResponse::not_authoritative().encode().unwrap();
        let decoded = ResolveResponse::decode(&encoded).unwrap();
        assert_eq!(decoded.status, Status::NotAuthoritative);
        assert!(decoded.context.is_none());
    }
}

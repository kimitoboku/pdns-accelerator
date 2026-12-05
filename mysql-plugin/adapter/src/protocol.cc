#include "protocol.h"

#include <cstring>

#include "wire.h"

namespace pdns_handler {
namespace {

class Writer {
 public:
  explicit Writer(size_t limit) : limit_(limit) {}

  bool u8(uint8_t value) { return raw(&value, 1); }
  bool u16(uint16_t value) {
    uint8_t bytes[2] = {static_cast<uint8_t>(value >> 8),
                        static_cast<uint8_t>(value)};
    return raw(bytes, sizeof(bytes));
  }
  bool u32(uint32_t value) {
    uint8_t bytes[4] = {static_cast<uint8_t>(value >> 24),
                        static_cast<uint8_t>(value >> 16),
                        static_cast<uint8_t>(value >> 8),
                        static_cast<uint8_t>(value)};
    return raw(bytes, sizeof(bytes));
  }
  bool i64(int64_t value) {
    uint64_t bits = static_cast<uint64_t>(value);
    uint8_t bytes[8];
    for (int i = 7; i >= 0; --i) {
      bytes[i] = static_cast<uint8_t>(bits);
      bits >>= 8;
    }
    return raw(bytes, sizeof(bytes));
  }
  bool raw(const uint8_t *bytes, size_t len) {
    if (!ok_) return false;
    if (len == 0) return true;
    if (buf_.size() + len > limit_) {
      ok_ = false;
      error_ = "response exceeds bound";
      return false;
    }
    buf_.insert(buf_.end(), bytes, bytes + len);
    return true;
  }
  bool name(const Name &name) {
    if (name.wire.size() > 65535) {
      ok_ = false;
      error_ = "name exceeds u16 length";
      return false;
    }
    return u16(static_cast<uint16_t>(name.wire.size())) &&
           raw(name.wire.data(), name.wire.size());
  }

  bool ok() const { return ok_; }
  const std::string &error() const { return error_; }
  std::vector<uint8_t> finish() { return std::move(buf_); }

 private:
  std::vector<uint8_t> buf_;
  size_t limit_;
  bool ok_{true};
  std::string error_;
};

class Reader {
 public:
  Reader(const uint8_t *data, size_t len) : data_(data), len_(len) {}

  bool u8(uint8_t &value) {
    const uint8_t *bytes = nullptr;
    if (!take(1, bytes)) return false;
    value = bytes[0];
    return true;
  }
  bool u16(uint16_t &value) {
    const uint8_t *bytes = nullptr;
    if (!take(2, bytes)) return false;
    value = static_cast<uint16_t>((bytes[0] << 8) | bytes[1]);
    return true;
  }
  bool u32(uint32_t &value) {
    const uint8_t *bytes = nullptr;
    if (!take(4, bytes)) return false;
    value = (static_cast<uint32_t>(bytes[0]) << 24) |
            (static_cast<uint32_t>(bytes[1]) << 16) |
            (static_cast<uint32_t>(bytes[2]) << 8) |
            static_cast<uint32_t>(bytes[3]);
    return true;
  }
  bool i64(int64_t &value) {
    const uint8_t *bytes = nullptr;
    if (!take(8, bytes)) return false;
    uint64_t bits = 0;
    for (int i = 0; i < 8; ++i) bits = (bits << 8) | bytes[i];
    value = static_cast<int64_t>(bits);
    return true;
  }
  bool take(size_t len, const uint8_t *&out) {
    if (!ok_) return false;
    if (pos_ + len > len_) {
      ok_ = false;
      error_ = "truncated payload";
      return false;
    }
    out = data_ + pos_;
    pos_ += len;
    return true;
  }
  bool name(Name &out) {
    uint16_t len = 0;
    if (!u16(len)) return false;
    const uint8_t *bytes = nullptr;
    if (!take(len, bytes)) return false;
    if (!parse_wire_name(bytes, len, out, error_)) {
      ok_ = false;
      return false;
    }
    return true;
  }
  bool count(size_t max, size_t &out) {
    uint16_t value = 0;
    if (!u16(value)) return false;
    out = value;
    if (out > max) {
      ok_ = false;
      error_ = "count exceeds bound";
      return false;
    }
    return true;
  }
  bool finish() {
    if (!ok_) return false;
    if (pos_ != len_) {
      ok_ = false;
      error_ = "trailing payload octets";
      return false;
    }
    return true;
  }

  bool fail(const std::string &message) {
    if (ok_) {
      ok_ = false;
      error_ = message;
    }
    return false;
  }

  bool ok() const { return ok_; }
  const std::string &error() const { return error_; }

 private:
  const uint8_t *data_;
  size_t len_;
  size_t pos_{0};
  bool ok_{true};
  std::string error_;
};

bool write_rdata(Writer &writer, const Rdata &rdata) {
  if (rdata.data.size() > 65535) return false;
  return writer.u16(rdata.rtype) &&
         writer.u16(static_cast<uint16_t>(rdata.data.size())) &&
         writer.raw(rdata.data.data(), rdata.data.size());
}

bool write_rrset(Writer &writer, const Rrset &rrset) {
  if (rrset.data.size() > kMaxRrsetRecords) return false;
  if (!writer.name(rrset.owner) || !writer.u32(rrset.ttl) ||
      !writer.u16(static_cast<uint16_t>(rrset.data.size()))) {
    return false;
  }
  for (const auto &rdata : rrset.data) {
    if (!write_rdata(writer, rdata)) return false;
  }
  return true;
}

bool write_types(Writer &writer, const std::vector<uint16_t> &types) {
  if (types.size() > kMaxTypes) return false;
  if (!writer.u16(static_cast<uint16_t>(types.size()))) return false;
  for (uint16_t rtype : types) {
    if (!writer.u16(rtype)) return false;
  }
  return true;
}

bool write_rrsets(Writer &writer, const std::vector<Rrset> &rrsets) {
  if (rrsets.size() > kMaxRrsets) return false;
  if (!writer.u16(static_cast<uint16_t>(rrsets.size()))) return false;
  for (const auto &rrset : rrsets) {
    if (!write_rrset(writer, rrset)) return false;
  }
  return true;
}

bool write_optional_name_context(Writer &writer,
                                 const std::optional<NameContext> &context) {
  if (!context.has_value()) return writer.u8(0);
  return writer.u8(1) && writer.name(context->owner) &&
         write_types(writer, context->types) &&
         write_rrsets(writer, context->rrsets);
}

bool write_optional_delegation(
    Writer &writer, const std::optional<DelegationContext> &delegation) {
  if (!delegation.has_value()) return writer.u8(0);
  return writer.u8(1) && writer.name(delegation->owner) &&
         write_rrset(writer, delegation->ns) &&
         write_rrsets(writer, delegation->glue);
}

bool write_optional_rrset(Writer &writer, const std::optional<Rrset> &rrset) {
  if (!rrset.has_value()) return writer.u8(0);
  return writer.u8(1) && write_rrset(writer, *rrset);
}

bool write_facts(Writer &writer, const NameFacts &facts) {
  if (!writer.u8(static_cast<uint8_t>(facts.exact)) ||
      !write_types(writer, facts.exact_types) ||
      !write_optional_name_context(writer, facts.closest_encloser) ||
      !write_optional_name_context(writer, facts.wildcard) ||
      !write_optional_delegation(writer, facts.delegation) ||
      !write_optional_rrset(writer, facts.dname) ||
      !write_rrsets(writer, facts.rrsets) ||
      !write_rrsets(writer, facts.denial_candidates)) {
    return false;
  }
  return true;
}

bool write_zone(Writer &writer, const ZoneContext &zone) {
  return writer.i64(zone.id) && writer.name(zone.apex) &&
         write_rrset(writer, zone.soa) && writer.u8(zone.dnssec_mode);
}

bool write_context(Writer &writer, const ResolutionContext &context) {
  if (!context.authoritative) return writer.u8(0);
  return writer.u8(1) && write_zone(writer, context.zone) &&
         write_facts(writer, context.facts);
}

bool read_rdata(Reader &reader, Rdata &out) {
  if (!reader.u16(out.rtype)) return false;
  uint16_t len = 0;
  if (!reader.u16(len)) return false;
  const uint8_t *bytes = nullptr;
  if (!reader.take(len, bytes)) return false;
  out.data.assign(bytes, bytes + len);
  return true;
}

bool read_rrset(Reader &reader, Rrset &out) {
  if (!reader.name(out.owner)) return false;
  if (!reader.u32(out.ttl)) return false;
  size_t count = 0;
  if (!reader.count(kMaxRrsetRecords, count)) return false;
  out.data.clear();
  out.data.reserve(count);
  for (size_t i = 0; i < count; ++i) {
    Rdata rdata;
    if (!read_rdata(reader, rdata)) return false;
    out.data.push_back(std::move(rdata));
  }
  return true;
}

bool read_types(Reader &reader, std::vector<uint16_t> &types) {
  size_t count = 0;
  if (!reader.count(kMaxTypes, count)) return false;
  types.clear();
  types.reserve(count);
  for (size_t i = 0; i < count; ++i) {
    uint16_t rtype = 0;
    if (!reader.u16(rtype)) return false;
    types.push_back(rtype);
  }
  return true;
}

bool read_rrsets(Reader &reader, std::vector<Rrset> &rrsets) {
  size_t count = 0;
  if (!reader.count(kMaxRrsets, count)) return false;
  rrsets.clear();
  rrsets.reserve(count);
  for (size_t i = 0; i < count; ++i) {
    Rrset rrset;
    if (!read_rrset(reader, rrset)) return false;
    rrsets.push_back(std::move(rrset));
  }
  return true;
}

bool read_optional_name_context(Reader &reader,
                                std::optional<NameContext> &context) {
  uint8_t tag = 0;
  if (!reader.u8(tag)) return false;
  if (tag == 0) {
    context.reset();
    return true;
  }
  if (tag != 1) return reader.fail("invalid optional name-context tag");
  NameContext value;
  if (!reader.name(value.owner) || !read_types(reader, value.types) ||
      !read_rrsets(reader, value.rrsets)) {
    return false;
  }
  context = std::move(value);
  return true;
}

bool read_optional_delegation(Reader &reader,
                              std::optional<DelegationContext> &delegation) {
  uint8_t tag = 0;
  if (!reader.u8(tag)) return false;
  if (tag == 0) {
    delegation.reset();
    return true;
  }
  if (tag != 1) return reader.fail("invalid optional delegation tag");
  DelegationContext value;
  if (!reader.name(value.owner) || !read_rrset(reader, value.ns) ||
      !read_rrsets(reader, value.glue)) {
    return false;
  }
  delegation = std::move(value);
  return true;
}

bool read_optional_rrset(Reader &reader, std::optional<Rrset> &rrset) {
  uint8_t tag = 0;
  if (!reader.u8(tag)) return false;
  if (tag == 0) {
    rrset.reset();
    return true;
  }
  if (tag != 1) return reader.fail("invalid optional RRset tag");
  Rrset value;
  if (!read_rrset(reader, value)) return false;
  rrset = std::move(value);
  return true;
}

bool read_facts(Reader &reader, NameFacts &facts) {
  uint8_t exact = 0;
  if (!reader.u8(exact)) return false;
  if (exact > 2) return reader.fail("invalid name state");
  facts.exact = static_cast<NameState>(exact);
  return read_types(reader, facts.exact_types) &&
         read_optional_name_context(reader, facts.closest_encloser) &&
         read_optional_name_context(reader, facts.wildcard) &&
         read_optional_delegation(reader, facts.delegation) &&
         read_optional_rrset(reader, facts.dname) &&
         read_rrsets(reader, facts.rrsets) &&
         read_rrsets(reader, facts.denial_candidates);
}

bool read_zone(Reader &reader, ZoneContext &zone) {
  if (!reader.i64(zone.id) || !reader.name(zone.apex) ||
      !read_rrset(reader, zone.soa)) {
    return false;
  }
  uint8_t mode = 0;
  if (!reader.u8(mode) || mode > 2) return reader.fail("invalid DNSSEC mode");
  zone.dnssec_mode = mode;
  return true;
}

bool read_context(Reader &reader, ResolutionContext &context) {
  uint8_t kind = 0;
  if (!reader.u8(kind)) return false;
  if (kind == 0) {
    context.authoritative = false;
    return true;
  }
  if (kind != 1) return reader.fail("invalid context kind");
  context.authoritative = true;
  return read_zone(reader, context.zone) && read_facts(reader, context.facts);
}

}  // namespace

bool encode_frame(Opcode opcode, uint64_t request_id,
                  const std::vector<uint8_t> &payload, size_t limit,
                  std::vector<uint8_t> &out, std::string &error) {
  if (payload.size() > limit) {
    error = "payload exceeds bound";
    return false;
  }
  out.clear();
  out.reserve(kHeaderLen + payload.size());
  out.push_back(static_cast<uint8_t>(kMagic >> 24));
  out.push_back(static_cast<uint8_t>(kMagic >> 16));
  out.push_back(static_cast<uint8_t>(kMagic >> 8));
  out.push_back(static_cast<uint8_t>(kMagic));
  out.push_back(static_cast<uint8_t>(kVersion >> 8));
  out.push_back(static_cast<uint8_t>(kVersion));
  out.push_back(static_cast<uint8_t>(static_cast<uint16_t>(opcode) >> 8));
  out.push_back(static_cast<uint8_t>(static_cast<uint16_t>(opcode)));
  for (int i = 7; i >= 0; --i) {
    out.push_back(static_cast<uint8_t>(request_id >> (i * 8)));
  }
  out.push_back(static_cast<uint8_t>(payload.size() >> 24));
  out.push_back(static_cast<uint8_t>(payload.size() >> 16));
  out.push_back(static_cast<uint8_t>(payload.size() >> 8));
  out.push_back(static_cast<uint8_t>(payload.size()));
  out.insert(out.end(), payload.begin(), payload.end());
  return true;
}

bool decode_frame(const uint8_t *data, size_t len, size_t max_payload,
                  Frame &out, std::string &error) {
  if (len < kHeaderLen) {
    error = "truncated frame header";
    return false;
  }
  uint32_t magic = (static_cast<uint32_t>(data[0]) << 24) |
                   (static_cast<uint32_t>(data[1]) << 16) |
                   (static_cast<uint32_t>(data[2]) << 8) |
                   static_cast<uint32_t>(data[3]);
  if (magic != kMagic) {
    error = "bad frame magic";
    return false;
  }
  uint16_t version = static_cast<uint16_t>((data[4] << 8) | data[5]);
  if (version != kVersion) {
    error = "unsupported protocol version";
    return false;
  }
  uint16_t opcode = static_cast<uint16_t>((data[6] << 8) | data[7]);
  if (opcode < 1 || opcode > 3) {
    error = "unknown opcode";
    return false;
  }
  uint64_t request_id = 0;
  for (int i = 8; i < 16; ++i) request_id = (request_id << 8) | data[i];
  uint32_t payload_len = (static_cast<uint32_t>(data[16]) << 24) |
                         (static_cast<uint32_t>(data[17]) << 16) |
                         (static_cast<uint32_t>(data[18]) << 8) |
                         static_cast<uint32_t>(data[19]);
  if (payload_len > max_payload) {
    error = "declared payload exceeds bound";
    return false;
  }
  if (len != kHeaderLen + payload_len) {
    error = "frame length mismatch";
    return false;
  }
  out.opcode = static_cast<Opcode>(opcode);
  out.request_id = request_id;
  out.payload.assign(data + kHeaderLen, data + len);
  return true;
}

bool decode_resolve_request(const uint8_t *data, size_t len,
                            ResolveRequest &out, std::string &error) {
  Reader reader(data, len);
  if (!reader.name(out.qname) || !reader.u16(out.qtype) ||
      !reader.u16(out.qclass)) {
    error = reader.error();
    return false;
  }
  uint8_t flags = 0;
  if (!reader.u8(flags) || !reader.u32(out.deadline_ms) || !reader.finish()) {
    error = reader.error();
    return false;
  }
  out.dnssec_ok = (flags & 0x01) != 0;
  return true;
}

bool encode_resolve_request(const ResolveRequest &request,
                            std::vector<uint8_t> &out, std::string &error) {
  Writer writer(kMaxRequest);
  if (!writer.name(request.qname) || !writer.u16(request.qtype) ||
      !writer.u16(request.qclass) ||
      !writer.u8(request.dnssec_ok ? 1 : 0) ||
      !writer.u32(request.deadline_ms)) {
    error = writer.error();
    return false;
  }
  out = writer.finish();
  return true;
}

bool encode_resolve_response(Status status,
                             const ResolutionContext *context,
                             std::vector<uint8_t> &out, std::string &error) {
  Writer writer(kMaxResponse);
  if (!writer.u16(static_cast<uint16_t>(status))) {
    error = writer.error();
    return false;
  }
  if (status == Status::kOk) {
    if (context == nullptr) {
      error = "OK response without context";
      return false;
    }
    if (!write_context(writer, *context)) {
      error = writer.error();
      return false;
    }
  } else if (context != nullptr) {
    error = "non-OK response with context";
    return false;
  }
  out = writer.finish();
  return true;
}

bool decode_resolve_response(const uint8_t *data, size_t len, Status &status,
                             std::optional<ResolutionContext> &context,
                             std::string &error) {
  Reader reader(data, len);
  uint16_t raw_status = 0;
  if (!reader.u16(raw_status) || raw_status > 6) {
    error = "invalid status";
    return false;
  }
  status = static_cast<Status>(raw_status);
  if (status == Status::kOk) {
    ResolutionContext value;
    if (!read_context(reader, value)) {
      error = reader.error();
      return false;
    }
    context = std::move(value);
  } else {
    context.reset();
  }
  if (!reader.finish()) {
    error = reader.error();
    return false;
  }
  return true;
}

std::vector<uint8_t> encode_hello_payload() {
  Writer writer(10);
  writer.u16(kVersion);
  writer.u32(static_cast<uint32_t>(kMaxRequest));
  writer.u32(static_cast<uint32_t>(kMaxResponse));
  return writer.finish();
}

std::vector<uint8_t> encode_ping_payload(const std::vector<uint8_t> &payload) {
  return payload;
}

}  // namespace pdns_handler

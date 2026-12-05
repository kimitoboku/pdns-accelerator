#ifndef PDNS_HANDLER_MODEL_H
#define PDNS_HANDLER_MODEL_H

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace pdns_handler {

constexpr uint32_t kMagic = 0x50444e53;  // "PDNS"
constexpr uint16_t kVersion = 1;
constexpr size_t kHeaderLen = 20;
constexpr size_t kMaxRequest = 4 * 1024;
constexpr size_t kMaxResponse = 4 * 1024 * 1024;
constexpr size_t kMaxRrsetRecords = 1024;
constexpr size_t kMaxRrsets = 1024;
constexpr size_t kMaxTypes = 256;
constexpr size_t kMaxZoneRows = 1000000;
constexpr size_t kMaxZoneBytes = 64 * 1024 * 1024;

enum class Opcode : uint16_t {
  kHello = 1,
  kPing = 2,
  kResolveContext = 3,
};

enum class Status : uint16_t {
  kOk = 0,
  kNotAuthoritative = 1,
  kInvalid = 2,
  kOverloaded = 3,
  kDeadline = 4,
  kInternal = 5,
  kSchemaMismatch = 6,
};

struct Name {
  std::vector<uint8_t> wire;

  bool operator==(const Name &other) const { return wire == other.wire; }
  bool operator!=(const Name &other) const { return !(*this == other); }
  bool operator<(const Name &other) const { return wire < other.wire; }
  bool empty() const { return wire.empty(); }
};

struct Rdata {
  uint16_t rtype{0};
  std::vector<uint8_t> data;

  bool operator==(const Rdata &other) const {
    return rtype == other.rtype && data == other.data;
  }
  bool operator<(const Rdata &other) const {
    if (rtype != other.rtype) return rtype < other.rtype;
    return data < other.data;
  }
};

struct Rrset {
  Name owner;
  uint32_t ttl{0};
  std::vector<Rdata> data;

  uint16_t rtype() const { return data.empty() ? 0 : data.front().rtype; }
};

struct NameContext {
  Name owner;
  std::vector<uint16_t> types;
  std::vector<Rrset> rrsets;
};

struct DelegationContext {
  Name owner;
  Rrset ns;
  std::vector<Rrset> glue;
};

enum class NameState : uint8_t {
  kAbsent = 0,
  kEnt = 1,
  kPresent = 2,
};

struct NameFacts {
  NameState exact{NameState::kAbsent};
  std::vector<uint16_t> exact_types;
  std::optional<NameContext> closest_encloser;
  std::optional<NameContext> wildcard;
  std::optional<DelegationContext> delegation;
  std::optional<Rrset> dname;
  std::vector<Rrset> rrsets;
  std::vector<Rrset> denial_candidates;
};

struct ZoneContext {
  int64_t id{0};
  Name apex;
  Rrset soa;
  uint8_t dnssec_mode{0};
};

struct ResolutionContext {
  bool authoritative{false};
  ZoneContext zone;
  NameFacts facts;
};

struct ResolveRequest {
  Name qname;
  uint16_t qtype{0};
  uint16_t qclass{0};
  bool dnssec_ok{false};
  uint32_t deadline_ms{0};
};

struct ZoneRow {
  int64_t id{0};
  std::string name;
};

struct RecordRow {
  std::string name;
  bool type_null{false};
  std::string type;
  std::string content;
  int64_t ttl{0};
  int64_t prio{0};
  bool disabled{false};
  bool auth{true};
};

struct RawRecord {
  Name owner;
  uint16_t rtype{0};
  std::string content;
  uint32_t ttl{0};
  int64_t prio{0};
  bool auth{true};
};

}  // namespace pdns_handler

#endif  // PDNS_HANDLER_MODEL_H

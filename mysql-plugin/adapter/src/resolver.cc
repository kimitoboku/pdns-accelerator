#include "resolver.h"

#include <openssl/evp.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <utility>

#include "wire.h"

namespace pdns_handler {
namespace {

struct Node {
  std::map<uint16_t, std::vector<RawRecord>> by_type;

  bool has(uint16_t rtype) const { return by_type.find(rtype) != by_type.end(); }
};

bool build_rrset(const Node &node, uint16_t rtype, const Name &origin,
                 std::optional<Rrset> &out, Status &status,
                 std::string &error) {
  auto it = node.by_type.find(rtype);
  if (it == node.by_type.end()) {
    out.reset();
    return true;
  }
  if (it->second.size() > kMaxRrsetRecords) {
    status = Status::kOverloaded;
    error = "RRset exceeds record bound";
    return false;
  }
  Rrset rrset;
  rrset.owner = it->second.front().owner;
  rrset.ttl = it->second.front().ttl;
  for (const auto &row : it->second) {
    if (row.ttl != rrset.ttl) {
      status = Status::kSchemaMismatch;
      error = "inconsistent TTL within RRset";
      return false;
    }
    Rdata rdata;
    if (!parse_rdata(rtype, row.content, origin, rdata, error)) {
      status = Status::kSchemaMismatch;
      return false;
    }
    rrset.data.push_back(std::move(rdata));
  }
  std::sort(rrset.data.begin(), rrset.data.end());
  out = std::move(rrset);
  return true;
}

bool node_context(const Node &node, const Name &owner, const Name &origin,
                  NameContext &out, Status &status, std::string &error) {
  out.owner = owner;
  out.types.clear();
  out.rrsets.clear();
  if (node.by_type.size() > kMaxTypes || node.by_type.size() > kMaxRrsets) {
    status = Status::kOverloaded;
    error = "name context exceeds bound";
    return false;
  }
  for (const auto &entry : node.by_type) out.types.push_back(entry.first);
  std::sort(out.types.begin(), out.types.end());
  for (uint16_t rtype : out.types) {
    std::optional<Rrset> rrset;
    if (!build_rrset(node, rtype, origin, rrset, status, error)) return false;
    if (rrset.has_value()) out.rrsets.push_back(std::move(*rrset));
  }
  return true;
}

bool delegation_context(const Node &node, const Name &owner,
                        const std::map<Name, Node> &nodes, const Name &origin,
                        DelegationContext &out, Status &status,
                        std::string &error) {
  auto ns_it = node.by_type.find(kTypeNs);
  if (ns_it == node.by_type.end() || ns_it->second.empty()) {
    status = Status::kSchemaMismatch;
    error = "delegation without NS";
    return false;
  }
  std::optional<Rrset> ns;
  if (!build_rrset(node, kTypeNs, origin, ns, status, error)) return false;
  if (!ns.has_value()) {
    status = Status::kSchemaMismatch;
    error = "delegation without NS";
    return false;
  }
  out.owner = owner;
  out.ns = std::move(*ns);
  out.glue.clear();
  std::set<std::pair<Name, uint16_t>> seen;
  for (const auto &data : out.ns.data) {
    auto target = rdata_name(data);
    if (!target.has_value() || !name_ends_with(*target, owner)) continue;
    auto node_it = nodes.find(*target);
    if (node_it == nodes.end()) continue;
    for (uint16_t rtype : {kTypeA, kTypeAaaa}) {
      if (!seen.insert({*target, rtype}).second) continue;
      std::optional<Rrset> rrset;
      if (!build_rrset(node_it->second, rtype, origin, rrset, status, error)) {
        return false;
      }
      if (rrset.has_value()) out.glue.push_back(std::move(*rrset));
    }
  }
  std::sort(out.glue.begin(), out.glue.end(),
            [](const Rrset &left, const Rrset &right) {
              if (left.owner != right.owner) return left.owner < right.owner;
              return left.rtype() < right.rtype();
            });
  return true;
}

bool add_ancestor_ents(const Name &apex, const std::map<Name, Node> &nodes,
                       std::set<Name> &ents) {
  std::vector<Name> seeds;
  for (const auto &entry : nodes) seeds.push_back(entry.first);
  for (const auto &name : ents) seeds.push_back(name);
  for (const auto &seed : seeds) {
    auto current = name_parent(seed);
    while (current.has_value() && *current != apex &&
           name_ends_with(*current, apex)) {
      if (nodes.find(*current) == nodes.end()) ents.insert(*current);
      current = name_parent(*current);
    }
  }
  return true;
}

constexpr uint16_t kMaxNsec3Iterations = 150;

std::vector<std::vector<uint8_t>> name_labels(const Name &name) {
  std::vector<std::vector<uint8_t>> labels;
  size_t pos = 0;
  while (pos < name.wire.size()) {
    uint8_t len = name.wire[pos++];
    if (len == 0) break;
    if (pos + len > name.wire.size()) break;
    labels.emplace_back(name.wire.begin() + pos,
                        name.wire.begin() + pos + len);
    pos += len;
  }
  return labels;
}

uint8_t lower_ascii_byte(uint8_t c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c - 'A' + 'a') : c;
}

int canonical_name_compare(const Name &left, const Name &right) {
  auto left_labels = name_labels(left);
  auto right_labels = name_labels(right);
  size_t li = left_labels.size();
  size_t ri = right_labels.size();
  while (li > 0 && ri > 0) {
    --li;
    --ri;
    const auto &a = left_labels[li];
    const auto &b = right_labels[ri];
    size_t n = std::min(a.size(), b.size());
    for (size_t i = 0; i < n; ++i) {
      uint8_t ca = lower_ascii_byte(a[i]);
      uint8_t cb = lower_ascii_byte(b[i]);
      if (ca < cb) return -1;
      if (ca > cb) return 1;
    }
    if (a.size() < b.size()) return -1;
    if (a.size() > b.size()) return 1;
  }
  if (left_labels.size() < right_labels.size()) return -1;
  if (left_labels.size() > right_labels.size()) return 1;
  return 0;
}

bool rrset_equal(const Rrset &left, const Rrset &right) {
  return left.owner == right.owner && left.ttl == right.ttl &&
         left.data == right.data;
}

void push_unique(std::vector<Rrset> &out, const Rrset &rrset) {
  for (const auto &existing : out) {
    if (rrset_equal(existing, rrset)) return;
  }
  out.push_back(rrset);
}

struct Nsec3Param {
  uint8_t algorithm{0};
  uint8_t flags{0};
  uint16_t iterations{0};
  std::vector<uint8_t> salt;
};

bool parse_nsec3param(const Rdata &rdata, Nsec3Param &out,
                      std::string &error) {
  if (rdata.data.size() < 5) {
    error = "truncated NSEC3PARAM";
    return false;
  }
  out.algorithm = rdata.data[0];
  out.flags = rdata.data[1];
  out.iterations = static_cast<uint16_t>(
      (static_cast<uint16_t>(rdata.data[2]) << 8) | rdata.data[3]);
  size_t salt_len = rdata.data[4];
  if (rdata.data.size() != 5 + salt_len) {
    error = "invalid NSEC3PARAM length";
    return false;
  }
  out.salt.assign(rdata.data.begin() + 5, rdata.data.end());
  return true;
}

std::optional<std::string> nsec3_owner_label(const Name &owner) {
  if (owner.wire.empty()) return std::nullopt;
  uint8_t len = owner.wire[0];
  if (len == 0 || 1 + static_cast<size_t>(len) > owner.wire.size()) {
    return std::nullopt;
  }
  std::string label(reinterpret_cast<const char *>(owner.wire.data() + 1),
                    len);
  for (char &c : label) {
    c = static_cast<char>(lower_ascii_byte(static_cast<uint8_t>(c)));
  }
  return label;
}

bool rrsig_covers(const Rdata &rdata, uint16_t covered) {
  if (rdata.data.size() < 2) return false;
  uint16_t value = static_cast<uint16_t>(
      (static_cast<uint16_t>(rdata.data[0]) << 8) | rdata.data[1]);
  return value == covered;
}

struct DnssecData {
  bool signed_zone{false};
  std::vector<Rrset> nsec;
  std::map<std::string, Rrset> nsec3;
  std::optional<Nsec3Param> nsec3param;
  std::map<Name, Rrset> rrsigs;
  std::map<Name, Rrset> ds;

  bool select(const Name &apex, const ResolveRequest &request,
              const NameFacts &facts, std::vector<Rrset> &out,
              Status &status, std::string &error) const {
    if (!signed_zone) return true;
    if (nsec3param.has_value()) {
      if (nsec3param->iterations > kMaxNsec3Iterations) {
        status = Status::kSchemaMismatch;
        error = "NSEC3 iteration count exceeds policy limit";
        return false;
      }
      if (nsec3param->algorithm != 1) {
        status = Status::kSchemaMismatch;
        error = "unsupported NSEC3 hash algorithm";
        return false;
      }
    }

    push_rrsig(out, apex, kTypeSoa);

    if (facts.delegation.has_value()) {
      const Name &owner = facts.delegation->owner;
      auto ds_it = ds.find(owner);
      if (ds_it != ds.end()) {
        push_unique(out, ds_it->second);
        push_rrsig(out, owner, kTypeDs);
      } else if (!add_proof(out, owner, status, error)) {
        return false;
      }
      return true;
    }
    if (facts.dname.has_value()) {
      push_rrsig(out, facts.dname->owner, kTypeDname);
      return true;
    }

    switch (facts.exact) {
      case NameState::kPresent: {
        bool matching = false;
        bool cname = false;
        for (const auto &rrset : facts.rrsets) {
          if (rrset.rtype() == request.qtype) matching = true;
          if (rrset.rtype() == kTypeCname) cname = true;
        }
        if (request.qtype == kTypeAny ||
            (matching && request.qtype != kTypeRrsig) || cname) {
          return true;
        }
        return add_proof(out, request.qname, status, error);
      }
      case NameState::kEnt:
        return add_proof(out, request.qname, status, error);
      case NameState::kAbsent:
        if (facts.wildcard.has_value()) {
          if (nsec3param.has_value()) {
            if (!facts.closest_encloser.has_value()) {
              status = Status::kSchemaMismatch;
              error = "signed wildcard answer without closest encloser";
              return false;
            }
            const Name &closest = facts.closest_encloser->owner;
            if (!add_nsec3(out, closest, status, error)) return false;
            auto next = next_closer(request.qname, closest);
            if (next.has_value() && !add_nsec3(out, *next, status, error)) {
              return false;
            }
          } else if (!add_proof(out, request.qname, status, error)) {
            return false;
          }
          return add_wildcard_type_proof(out, *facts.wildcard, request.qtype,
                                         status, error);
        }
        return add_nxdomain_proof(out, request.qname, facts, status, error);
    }
    return true;
  }

 private:
  bool add_nxdomain_proof(std::vector<Rrset> &out, const Name &qname,
                          const NameFacts &facts, Status &status,
                          std::string &error) const {
    if (!facts.closest_encloser.has_value()) {
      status = Status::kSchemaMismatch;
      error = "signed NXDOMAIN without closest encloser";
      return false;
    }
    const Name &closest = facts.closest_encloser->owner;
    if (nsec3param.has_value()) {
      if (!add_nsec3(out, closest, status, error)) return false;
      auto next = next_closer(qname, closest);
      if (next.has_value() && !add_nsec3(out, *next, status, error)) {
        return false;
      }
      auto wildcard = name_wildcard(closest);
      if (wildcard.has_value() && !add_nsec3(out, *wildcard, status, error)) {
        return false;
      }
      return true;
    }
    if (!add_nsec(out, qname, status, error)) return false;
    auto wildcard = name_wildcard(closest);
    if (wildcard.has_value() && !add_nsec(out, *wildcard, status, error)) {
      return false;
    }
    return true;
  }

  bool add_wildcard_type_proof(std::vector<Rrset> &out,
                               const NameContext &wildcard, uint16_t qtype,
                               Status &status, std::string &error) const {
    if (qtype == kTypeAny) return true;
    bool has_type = false;
    bool has_cname = false;
    for (const auto &rrset : wildcard.rrsets) {
      if (rrset.rtype() == qtype) has_type = true;
      if (rrset.rtype() == kTypeCname) has_cname = true;
    }
    if (has_type || (qtype != kTypeCname && has_cname)) return true;
    return add_proof(out, wildcard.owner, status, error);
  }

  bool add_proof(std::vector<Rrset> &out, const Name &name, Status &status,
                 std::string &error) const {
    if (nsec3param.has_value()) return add_nsec3(out, name, status, error);
    return add_nsec(out, name, status, error);
  }

  bool add_nsec(std::vector<Rrset> &out, const Name &name, Status &status,
                std::string &error) const {
    const Rrset *proof = nsec_exact(name);
    if (proof == nullptr) proof = nsec_cover(name);
    if (proof == nullptr) {
      status = Status::kSchemaMismatch;
      error = "signed zone has no NSEC proof";
      return false;
    }
    push_unique(out, *proof);
    push_rrsig(out, proof->owner, kTypeNsec);
    return true;
  }

  bool add_nsec3(std::vector<Rrset> &out, const Name &name, Status &status,
                 std::string &error) const {
    const Rrset *proof = nullptr;
    if (!nsec3_exact(name, proof, status, error)) return false;
    if (proof == nullptr && !nsec3_cover(name, proof, status, error)) {
      return false;
    }
    if (proof == nullptr) {
      status = Status::kSchemaMismatch;
      error = "signed zone has no NSEC3 proof";
      return false;
    }
    push_unique(out, *proof);
    push_rrsig(out, proof->owner, kTypeNsec3);
    return true;
  }

  const Rrset *nsec_exact(const Name &name) const {
    for (const auto &rrset : nsec) {
      if (rrset.owner == name) return &rrset;
    }
    return nullptr;
  }

  const Rrset *nsec_cover(const Name &name) const {
    if (nsec.empty()) return nullptr;
    const Rrset *best = nullptr;
    for (const auto &rrset : nsec) {
      int cmp = canonical_name_compare(rrset.owner, name);
      if (cmp > 0) break;
      best = &rrset;
    }
    return best != nullptr ? best : &nsec.back();
  }

  bool nsec3_exact(const Name &name, const Rrset *&out, Status &status,
                   std::string &error) const {
    out = nullptr;
    if (!nsec3param.has_value()) return true;
    std::string label;
    if (!nsec3_name_label(name, *nsec3param, label, status, error)) {
      return false;
    }
    auto it = nsec3.find(label);
    if (it != nsec3.end()) out = &it->second;
    return true;
  }

  bool nsec3_cover(const Name &name, const Rrset *&out, Status &status,
                   std::string &error) const {
    out = nullptr;
    if (!nsec3param.has_value() || nsec3.empty()) return true;
    std::string label;
    if (!nsec3_name_label(name, *nsec3param, label, status, error)) {
      return false;
    }
    const Rrset *best = nullptr;
    for (const auto &entry : nsec3) {
      if (entry.first > label) break;
      best = &entry.second;
    }
    out = best != nullptr ? best : &nsec3.rbegin()->second;
    return true;
  }

  static bool hash_with_salt(const std::vector<uint8_t> &input,
                             const std::vector<uint8_t> &salt,
                             std::vector<uint8_t> &out) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) return false;
    unsigned int length = 0;
    bool ok = EVP_DigestInit_ex(ctx, EVP_sha1(), nullptr) == 1 &&
              EVP_DigestUpdate(ctx, input.data(), input.size()) == 1 &&
              (salt.empty() ||
               EVP_DigestUpdate(ctx, salt.data(), salt.size()) == 1) &&
              EVP_DigestFinal_ex(ctx, out.data(), &length) == 1;
    EVP_MD_CTX_free(ctx);
    if (!ok) return false;
    out.resize(length);
    return true;
  }

  static bool nsec3_name_label(const Name &name, const Nsec3Param &param,
                               std::string &label, Status &status,
                               std::string &error) {
    std::vector<uint8_t> current(EVP_MAX_MD_SIZE);
    if (!hash_with_salt(name.wire, param.salt, current)) {
      status = Status::kInternal;
      error = "NSEC3 hash failed";
      return false;
    }
    for (uint16_t i = 0; i < param.iterations; ++i) {
      std::vector<uint8_t> next(EVP_MAX_MD_SIZE);
      if (!hash_with_salt(current, param.salt, next)) {
        status = Status::kInternal;
        error = "NSEC3 hash failed";
        return false;
      }
      current = std::move(next);
    }
    label = base32hex_encode(current, true);
    return true;
  }

  void push_rrsig(std::vector<Rrset> &out, const Name &owner,
                  uint16_t covered) const {
    auto it = rrsigs.find(owner);
    if (it == rrsigs.end()) return;
    Rrset signature;
    signature.owner = owner;
    signature.ttl = it->second.ttl;
    for (const auto &rdata : it->second.data) {
      if (rrsig_covers(rdata, covered)) signature.data.push_back(rdata);
    }
    if (signature.data.empty()) return;
    std::sort(signature.data.begin(), signature.data.end());
    push_unique(out, signature);
  }

  static std::optional<Name> next_closer(const Name &qname,
                                         const Name &closest) {
    size_t target = name_label_count(closest) + 1;
    for (const auto &suffix : name_suffixes(qname)) {
      if (name_label_count(suffix) == target &&
          name_ends_with(suffix, closest)) {
        return suffix;
      }
    }
    return std::nullopt;
  }
};

bool build_dnssec_data(const std::vector<RecordRow> &rows, const Name &apex,
                       DnssecData &out, Status &status, std::string &error) {
  std::map<Name, Node> nodes;
  size_t total_bytes = 0;
  size_t row_count = 0;
  for (const auto &row : rows) {
    if (row.disabled) continue;
    if (++row_count > kMaxZoneRows) {
      status = Status::kOverloaded;
      error = "DNSSEC rows exceed bound";
      return false;
    }
    total_bytes += row.content.size() + row.name.size();
    if (total_bytes > kMaxZoneBytes) {
      status = Status::kOverloaded;
      error = "DNSSEC data exceeds byte bound";
      return false;
    }
    Name owner;
    if (!parse_db_name(row.name, owner, error)) {
      status = Status::kSchemaMismatch;
      return false;
    }
    if (!name_ends_with(owner, apex)) {
      status = Status::kSchemaMismatch;
      error = "DNSSEC owner is outside zone";
      return false;
    }
    if (row.type_null) continue;
    if (row.type.empty()) {
      status = Status::kSchemaMismatch;
      error = "empty record type";
      return false;
    }
    auto rtype = parse_rtype(row.type);
    if (!rtype.has_value()) {
      status = Status::kSchemaMismatch;
      error = "unknown DNSSEC record type " + row.type;
      return false;
    }
    if (row.ttl < 0 ||
        static_cast<uint64_t>(row.ttl) >
            std::numeric_limits<uint32_t>::max()) {
      status = Status::kSchemaMismatch;
      error = "invalid TTL";
      return false;
    }
    if (row.content.empty()) {
      status = Status::kSchemaMismatch;
      error = "empty record content";
      return false;
    }
    RawRecord raw;
    raw.owner = owner;
    raw.rtype = *rtype;
    raw.ttl = static_cast<uint32_t>(row.ttl);
    raw.prio = row.prio;
    raw.auth = row.auth;
    raw.content = row.content;
    nodes[std::move(owner)].by_type[*rtype].push_back(std::move(raw));
  }

  for (const auto &entry : nodes) {
    const Name &owner = entry.first;
    const Node &node = entry.second;
    auto build = [&](uint16_t rtype, Rrset &out) -> bool {
      std::optional<Rrset> rrset;
      if (!build_rrset(node, rtype, apex, rrset, status, error)) return false;
      if (!rrset.has_value()) {
        status = Status::kSchemaMismatch;
        error = "missing DNSSEC rrset";
        return false;
      }
      out = std::move(*rrset);
      return true;
    };
    if (node.has(kTypeRrsig)) {
      Rrset rrset;
      if (!build(kTypeRrsig, rrset)) return false;
      out.signed_zone = true;
      out.rrsigs[owner] = std::move(rrset);
    }
    if (node.has(kTypeNsec)) {
      Rrset rrset;
      if (!build(kTypeNsec, rrset)) return false;
      out.signed_zone = true;
      out.nsec.push_back(std::move(rrset));
    }
    if (node.has(kTypeNsec3)) {
      Rrset rrset;
      if (!build(kTypeNsec3, rrset)) return false;
      auto label = nsec3_owner_label(owner);
      if (!label.has_value()) {
        status = Status::kSchemaMismatch;
        error = "NSEC3 owner has no label";
        return false;
      }
      out.signed_zone = true;
      out.nsec3[*label] = std::move(rrset);
    }
    if (node.has(kTypeNsec3param)) {
      Rrset rrset;
      if (!build(kTypeNsec3param, rrset)) return false;
      out.signed_zone = true;
      if (!rrset.data.empty()) {
        Nsec3Param param;
        if (!parse_nsec3param(rrset.data.front(), param, error)) {
          status = Status::kSchemaMismatch;
          return false;
        }
        out.nsec3param = std::move(param);
      }
    }
    if (node.has(kTypeDnskey)) {
      out.signed_zone = true;
    }
    if (node.has(kTypeDs)) {
      Rrset rrset;
      if (!build(kTypeDs, rrset)) return false;
      out.ds[owner] = std::move(rrset);
    }
  }

  std::sort(out.nsec.begin(), out.nsec.end(),
            [](const Rrset &left, const Rrset &right) {
              return canonical_name_compare(left.owner, right.owner) < 0;
            });
  return true;
}

}  // namespace

std::vector<Name> candidate_names(const Name &apex, const Name &qname) {
  std::set<Name> names;
  if (!name_ends_with(qname, apex)) return {};
  for (const auto &suffix : name_suffixes(qname)) {
    if (!name_ends_with(suffix, apex)) break;
    names.insert(suffix);
    auto wildcard = name_wildcard(suffix);
    if (wildcard.has_value()) names.insert(std::move(*wildcard));
  }
  names.insert(apex);
  return std::vector<Name>(names.begin(), names.end());
}

bool select_zone(const std::vector<ZoneRow> &zones, const ResolveRequest &request,
                 ZoneRow &out, bool &found, std::string &error) {
  found = false;
  Name qname;
  if (!parse_wire_name(request.qname.wire.data(), request.qname.wire.size(),
                       qname, error)) {
    return false;
  }

  struct ParsedZone {
    const ZoneRow *row;
    Name apex;
  };
  std::vector<ParsedZone> parsed;
  parsed.reserve(zones.size());
  for (const auto &zone : zones) {
    Name apex;
    if (!parse_db_name(zone.name, apex, error)) return false;
    parsed.push_back(ParsedZone{&zone, std::move(apex)});
  }

  const ParsedZone *best = nullptr;
  for (const auto &zone : parsed) {
    if (!name_ends_with(qname, zone.apex)) continue;
    if (best == nullptr ||
        name_label_count(zone.apex) > name_label_count(best->apex)) {
      best = &zone;
    }
  }

  if (request.qtype == kTypeDs) {
    const ParsedZone *parent = nullptr;
    for (const auto &zone : parsed) {
      if (!name_ends_with(qname, zone.apex)) continue;
      if (zone.apex == qname) continue;
      if (parent == nullptr ||
          name_label_count(zone.apex) > name_label_count(parent->apex)) {
        parent = &zone;
      }
    }
    if (parent != nullptr) best = parent;
  }

  if (best == nullptr) return true;
  out = *best->row;
  found = true;
  return true;
}

bool resolve_records(const ZoneRow &zone_row,
                     const std::vector<RecordRow> &records,
                     const std::vector<RecordRow> &dnssec_records,
                     const ResolveRequest &request, ResolutionContext &out,
                     Status &status, std::string &error) {
  status = Status::kOk;
  Name apex;
  if (!parse_db_name(zone_row.name, apex, error)) {
    status = Status::kSchemaMismatch;
    return false;
  }
  Name qname;
  if (!parse_wire_name(request.qname.wire.data(), request.qname.wire.size(),
                       qname, error)) {
    status = Status::kInvalid;
    return false;
  }
  if (!name_ends_with(qname, apex)) {
    status = Status::kNotAuthoritative;
    return true;
  }

  std::map<Name, Node> nodes;
  std::set<Name> ent_names;
  size_t total_bytes = 0;
  size_t row_count = 0;
  bool dnssec_records_present = false;
  for (const auto &row : records) {
    if (row.disabled) continue;
    if (++row_count > kMaxZoneRows) {
      status = Status::kOverloaded;
      error = "zone exceeds row bound";
      return false;
    }
    Name owner;
    if (!parse_db_name(row.name, owner, error)) {
      status = Status::kSchemaMismatch;
      return false;
    }
    if (!name_ends_with(owner, apex)) {
      status = Status::kSchemaMismatch;
      error = "record owner is outside zone";
      return false;
    }
    if (row.type_null) {
      ent_names.insert(std::move(owner));
      continue;
    }
    if (row.type.empty()) {
      status = Status::kSchemaMismatch;
      error = "empty record type";
      return false;
    }
    auto rtype = parse_rtype(row.type);
    if (!rtype.has_value()) {
      status = Status::kSchemaMismatch;
      error = "unknown record type " + row.type;
      return false;
    }
    if (row.ttl < 0 ||
        static_cast<uint64_t>(row.ttl) >
            std::numeric_limits<uint32_t>::max()) {
      status = Status::kSchemaMismatch;
      error = "invalid TTL";
      return false;
    }
    if (row.content.empty()) {
      status = Status::kSchemaMismatch;
      error = "empty record content";
      return false;
    }
    total_bytes += row.content.size() + row.name.size();
    if (total_bytes > kMaxZoneBytes) {
      status = Status::kOverloaded;
      error = "zone exceeds byte bound";
      return false;
    }
    if (*rtype == kTypeRrsig || *rtype == kTypeNsec ||
        *rtype == kTypeNsec3 || *rtype == kTypeNsec3param ||
        *rtype == kTypeDnskey) {
      dnssec_records_present = true;
    }
    RawRecord raw;
    raw.owner = owner;
    raw.rtype = *rtype;
    raw.ttl = static_cast<uint32_t>(row.ttl);
    raw.prio = row.prio;
    raw.auth = row.auth;
    raw.content = row.content;
    if (*rtype == kTypeMx || *rtype == kTypeSrv) {
      if (row.prio < 0) {
        status = Status::kSchemaMismatch;
        error = "negative priority";
        return false;
      }
      raw.content = std::to_string(row.prio) + " " + row.content;
    }
    nodes[std::move(owner)].by_type[*rtype].push_back(std::move(raw));
  }

  add_ancestor_ents(apex, nodes, ent_names);

  DnssecData dnssec;
  if (!build_dnssec_data(dnssec_records, apex, dnssec, status, error)) {
    return false;
  }

  std::vector<Name> path;
  for (const auto &suffix : name_suffixes(qname)) {
    if (name_ends_with(suffix, apex)) path.push_back(suffix);
  }
  std::reverse(path.begin(), path.end());

  std::optional<Rrset> dname;
  Node *delegation_node = nullptr;
  Name delegation_owner;
  Name dname_owner;
  for (const auto &name : path) {
    if (name == apex) continue;
    auto node_it = nodes.find(name);
    if (node_it == nodes.end()) continue;
    if (node_it->second.has(kTypeNs)) {
      if (name == qname && request.qtype == kTypeDs) break;
      delegation_node = &node_it->second;
      delegation_owner = name;
      break;
    }
    if (node_it->second.has(kTypeDname)) {
      if (name != qname) {
        dname_owner = name;
        break;
      }
    }
  }

  out.authoritative = true;
  out.zone.id = zone_row.id;
  out.zone.apex = apex;
  out.zone.dnssec_mode =
      (dnssec_records_present || dnssec.signed_zone) ? 1 : 0;
  out.facts = NameFacts{};

  auto finalize = [&]() -> bool {
    if (out.zone.dnssec_mode != 1 || !dnssec.signed_zone) return true;
    std::vector<Rrset> selected;
    if (!dnssec.select(apex, request, out.facts, selected, status, error)) {
      return false;
    }
    out.facts.denial_candidates = std::move(selected);
    return true;
  };

  auto apex_it = nodes.find(apex);
  if (apex_it == nodes.end()) {
    status = Status::kSchemaMismatch;
    error = "missing zone apex";
    return false;
  }
  std::optional<Rrset> soa;
  if (!build_rrset(apex_it->second, kTypeSoa, apex, soa, status, error)) {
    return false;
  }
  if (!soa.has_value()) {
    status = Status::kSchemaMismatch;
    error = "missing SOA at apex";
    return false;
  }
  out.zone.soa = std::move(*soa);

  if (delegation_node != nullptr) {
    DelegationContext value;
    if (!delegation_context(*delegation_node, delegation_owner, nodes, apex,
                            value, status, error)) {
      return false;
    }
    out.facts.delegation = std::move(value);
    return finalize();
  }
  if (!dname_owner.empty()) {
    auto node_it = nodes.find(dname_owner);
    if (node_it != nodes.end()) {
      std::optional<Rrset> rrset;
      if (!build_rrset(node_it->second, kTypeDname, apex, rrset, status,
                       error)) {
        return false;
      }
      out.facts.dname = std::move(rrset);
      return finalize();
    }
  }

  auto exact_it = nodes.find(qname);
  if (exact_it != nodes.end()) {
    out.facts.exact = NameState::kPresent;
    NameContext context;
    if (!node_context(exact_it->second, qname, apex, context, status, error)) {
      return false;
    }
    out.facts.exact_types = context.types;
    out.facts.rrsets = context.rrsets;
    out.facts.closest_encloser = std::move(context);
    return finalize();
  }
  if (ent_names.find(qname) != ent_names.end()) {
    out.facts.exact = NameState::kEnt;
    NameContext context;
    context.owner = qname;
    out.facts.closest_encloser = std::move(context);
    return finalize();
  }

  std::optional<NameContext> closest_encloser;
  for (const auto &suffix : name_suffixes(qname)) {
    if (suffix == qname) continue;
    if (!name_ends_with(suffix, apex)) continue;
    auto node_it = nodes.find(suffix);
    if (node_it != nodes.end()) {
      NameContext context;
      if (!node_context(node_it->second, suffix, apex, context, status,
                        error)) {
        return false;
      }
      closest_encloser = std::move(context);
      break;
    }
    if (ent_names.find(suffix) != ent_names.end()) {
      NameContext context;
      context.owner = suffix;
      closest_encloser = std::move(context);
      break;
    }
  }
  out.facts.closest_encloser = closest_encloser;

  if (closest_encloser.has_value()) {
    auto wildcard = name_wildcard(closest_encloser->owner);
    if (wildcard.has_value()) {
      auto node_it = nodes.find(*wildcard);
      if (node_it != nodes.end() && !node_it->second.by_type.empty()) {
        NameContext context;
        if (!node_context(node_it->second, *wildcard, apex, context, status,
                          error)) {
          return false;
        }
        out.facts.wildcard = std::move(context);
      }
    }
  }
  return finalize();
}

}  // namespace pdns_handler

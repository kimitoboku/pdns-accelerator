#ifndef PDNS_HANDLER_WIRE_H
#define PDNS_HANDLER_WIRE_H

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "model.h"

namespace pdns_handler {

constexpr uint16_t kTypeA = 1;
constexpr uint16_t kTypeNs = 2;
constexpr uint16_t kTypeCname = 5;
constexpr uint16_t kTypeSoa = 6;
constexpr uint16_t kTypePtr = 12;
constexpr uint16_t kTypeMx = 15;
constexpr uint16_t kTypeTxt = 16;
constexpr uint16_t kTypeAaaa = 28;
constexpr uint16_t kTypeSrv = 33;
constexpr uint16_t kTypeDname = 39;
constexpr uint16_t kTypeOpt = 41;
constexpr uint16_t kTypeDs = 43;
constexpr uint16_t kTypeSshfp = 44;
constexpr uint16_t kTypeRrsig = 46;
constexpr uint16_t kTypeNsec = 47;
constexpr uint16_t kTypeDnskey = 48;
constexpr uint16_t kTypeNsec3 = 50;
constexpr uint16_t kTypeNsec3param = 51;
constexpr uint16_t kTypeTlsa = 52;
constexpr uint16_t kTypeCaa = 257;
constexpr uint16_t kTypeAny = 255;
constexpr uint16_t kTypeSpf = 99;
constexpr uint16_t kTypeNaptr = 35;
constexpr uint16_t kTypeHinfo = 13;
constexpr uint16_t kTypeRp = 17;
constexpr uint16_t kTypeAfsdb = 18;

bool parse_db_name(const std::string &text, Name &out, std::string &error);
bool parse_text_name(const std::string &text, const Name &origin, Name &out,
                     std::string &error);
bool parse_wire_name(const uint8_t *data, size_t len, Name &out,
                     std::string &error);
std::string name_to_db(const Name &name);
std::string name_to_text(const Name &name);
std::string reverse_text(std::string text);
bool name_ends_with(const Name &name, const Name &suffix);
size_t name_label_count(const Name &name);
std::optional<Name> name_parent(const Name &name);
std::vector<Name> name_suffixes(const Name &name);
std::optional<Name> name_wildcard(const Name &name);

std::optional<uint16_t> parse_rtype(const std::string &text);
bool parse_rdata(uint16_t rtype, const std::string &content,
                 const Name &origin, Rdata &out, std::string &error);
std::optional<Name> rdata_name(const Rdata &rdata);

bool base32hex_decode(const std::string &text, std::vector<uint8_t> &out);
std::string base32hex_encode(const std::vector<uint8_t> &data,
                             bool lowercase = false);

}  // namespace pdns_handler

#endif  // PDNS_HANDLER_WIRE_H

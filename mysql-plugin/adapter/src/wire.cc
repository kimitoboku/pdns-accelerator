#include "wire.h"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstring>
#include <ctime>
#include <limits>
#include <sstream>
#include <vector>

namespace pdns_handler {
namespace {

uint8_t lower_ascii(uint8_t c) {
  return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c - 'A' + 'a') : c;
}

std::string trim(const std::string &text) {
  size_t begin = 0;
  while (begin < text.size() &&
         std::isspace(static_cast<unsigned char>(text[begin]))) {
    ++begin;
  }
  size_t end = text.size();
  while (end > begin &&
         std::isspace(static_cast<unsigned char>(text[end - 1]))) {
    --end;
  }
  return text.substr(begin, end - begin);
}

void append_u16(std::vector<uint8_t> &out, uint16_t value) {
  out.push_back(static_cast<uint8_t>(value >> 8));
  out.push_back(static_cast<uint8_t>(value));
}

void append_u32(std::vector<uint8_t> &out, uint32_t value) {
  out.push_back(static_cast<uint8_t>(value >> 24));
  out.push_back(static_cast<uint8_t>(value >> 16));
  out.push_back(static_cast<uint8_t>(value >> 8));
  out.push_back(static_cast<uint8_t>(value));
}

bool parse_u64(const std::string &text, uint64_t max, uint64_t &out) {
  if (text.empty()) return false;
  uint64_t value = 0;
  auto result = std::from_chars(text.data(), text.data() + text.size(), value);
  if (result.ec != std::errc() || result.ptr != text.data() + text.size()) {
    return false;
  }
  if (value > max) return false;
  out = value;
  return true;
}

bool parse_u32_value(const std::string &text, uint32_t &out) {
  uint64_t value = 0;
  if (!parse_u64(text, std::numeric_limits<uint32_t>::max(), value)) {
    return false;
  }
  out = static_cast<uint32_t>(value);
  return true;
}

bool parse_u16_value(const std::string &text, uint16_t &out) {
  uint64_t value = 0;
  if (!parse_u64(text, std::numeric_limits<uint16_t>::max(), value)) {
    return false;
  }
  out = static_cast<uint16_t>(value);
  return true;
}

bool parse_u8_value(const std::string &text, uint8_t &out) {
  uint64_t value = 0;
  if (!parse_u64(text, std::numeric_limits<uint8_t>::max(), value)) {
    return false;
  }
  out = static_cast<uint8_t>(value);
  return true;
}

bool parse_rrsig_timestamp(const std::string &text, uint32_t &out) {
  if (text.size() != 14 ||
      !std::all_of(text.begin(), text.end(), [](char c) {
        return c >= '0' && c <= '9';
      })) {
    return parse_u32_value(text, out);
  }
  std::tm tm{};
  int year = 0;
  int month = 0;
  int day = 0;
  int hour = 0;
  int minute = 0;
  int second = 0;
  if (std::sscanf(text.c_str(), "%4d%2d%2d%2d%2d%2d", &year, &month, &day,
                  &hour, &minute, &second) != 6) {
    return false;
  }
  tm.tm_year = year - 1900;
  tm.tm_mon = month - 1;
  tm.tm_mday = day;
  tm.tm_hour = hour;
  tm.tm_min = minute;
  tm.tm_sec = second;
  tm.tm_isdst = 0;
  std::time_t value = timegm(&tm);
  if (value < 0 ||
      static_cast<uint64_t>(value) > std::numeric_limits<uint32_t>::max()) {
    return false;
  }
  out = static_cast<uint32_t>(value);
  return true;
}

std::vector<std::string> split_ws(const std::string &text) {
  std::vector<std::string> tokens;
  std::istringstream stream(text);
  std::string token;
  while (stream >> token) tokens.push_back(token);
  return tokens;
}

bool is_escaped(const std::string &text, size_t pos) {
  size_t backslashes = 0;
  while (pos > backslashes && text[pos - backslashes - 1] == '\\') {
    ++backslashes;
  }
  return (backslashes % 2) == 1;
}

void append_origin_labels(std::vector<std::vector<uint8_t>> &labels,
                          const Name &origin) {
  size_t pos = 0;
  while (pos < origin.wire.size()) {
    uint8_t len = origin.wire[pos++];
    if (len == 0) break;
    labels.emplace_back(origin.wire.begin() + pos,
                        origin.wire.begin() + pos + len);
    pos += len;
  }
}

bool parse_text_labels(const std::string &raw, const Name &origin,
                       bool append_origin, Name &out, std::string &error) {
  std::string text = trim(raw);
  if (text.empty()) {
    error = "empty name";
    return false;
  }
  if (text == ".") {
    out.wire = {0};
    return true;
  }

  bool absolute = text.back() == '.' && !is_escaped(text, text.size() - 1);
  std::vector<std::vector<uint8_t>> labels;
  std::vector<uint8_t> current;
  for (size_t i = 0; i < text.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(text[i]);
    if (c == '\\') {
      if (i + 1 >= text.size()) {
        error = "trailing escape in name";
        return false;
      }
      if (i + 3 < text.size() && std::isdigit(static_cast<unsigned char>(text[i + 1])) &&
          std::isdigit(static_cast<unsigned char>(text[i + 2])) &&
          std::isdigit(static_cast<unsigned char>(text[i + 3]))) {
        unsigned int value = (text[i + 1] - '0') * 100 + (text[i + 2] - '0') * 10 +
                             (text[i + 3] - '0');
        if (value > 255) {
          error = "name escape exceeds 255";
          return false;
        }
        current.push_back(static_cast<uint8_t>(value));
        i += 3;
      } else {
        current.push_back(lower_ascii(static_cast<uint8_t>(text[i + 1])));
        ++i;
      }
      continue;
    }
    if (c == '.') {
      if (current.empty()) {
        if (absolute && i + 1 == text.size()) {
          break;
        }
        error = "empty label in name";
        return false;
      }
      labels.push_back(current);
      current.clear();
      continue;
    }
    current.push_back(lower_ascii(c));
  }
  if (!current.empty()) {
    labels.push_back(current);
  } else if (!absolute) {
    error = "empty label in name";
    return false;
  }

  if (append_origin && !absolute) append_origin_labels(labels, origin);
  std::vector<uint8_t> wire;
  for (const auto &label : labels) {
    if (label.empty() || label.size() > 63) {
      error = "invalid label length";
      return false;
    }
    wire.push_back(static_cast<uint8_t>(label.size()));
    wire.insert(wire.end(), label.begin(), label.end());
  }
  wire.push_back(0);
  if (wire.size() > 255) {
    error = "name exceeds 255 octets";
    return false;
  }
  out.wire = std::move(wire);
  return true;
}

bool decode_hex(const std::string &text, std::vector<uint8_t> &out) {
  if (text.size() % 2 != 0) return false;
  out.clear();
  out.reserve(text.size() / 2);
  for (size_t i = 0; i < text.size(); i += 2) {
    auto nibble = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    int hi = nibble(text[i]);
    int lo = nibble(text[i + 1]);
    if (hi < 0 || lo < 0) return false;
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return true;
}

bool decode_base64(const std::string &text, std::vector<uint8_t> &out) {
  static const int8_t table[256] = {
      -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
      -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
      -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, 62, -1, -1, -1, 63,
      52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1, -1, -2, -1, -1,
      -1, 0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14,
      15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1,
      -1, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
      41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, -1, -1, -1, -1, -1,
  };
  out.clear();
  int val = 0;
  int bits = -8;
  for (char c : text) {
    if (c == '=') break;
    if (c == '\n' || c == '\r' || c == ' ' || c == '\t') continue;
    int8_t decoded = table[static_cast<unsigned char>(c)];
    if (decoded < 0) return false;
    val = (val << 6) | decoded;
    bits += 6;
    if (bits >= 0) {
      out.push_back(static_cast<uint8_t>((val >> bits) & 0xff));
      bits -= 8;
    }
  }
  return true;
}

bool parse_char_string(const std::string &text, std::vector<uint8_t> &out,
                       std::string &error) {
  out.clear();
  for (size_t i = 0; i < text.size(); ++i) {
    unsigned char c = static_cast<unsigned char>(text[i]);
    if (c == '\\') {
      if (i + 1 >= text.size()) {
        error = "trailing escape in character-string";
        return false;
      }
      if (i + 3 < text.size() && std::isdigit(static_cast<unsigned char>(text[i + 1])) &&
          std::isdigit(static_cast<unsigned char>(text[i + 2])) &&
          std::isdigit(static_cast<unsigned char>(text[i + 3]))) {
        unsigned int value = (text[i + 1] - '0') * 100 + (text[i + 2] - '0') * 10 +
                             (text[i + 3] - '0');
        if (value > 255) {
          error = "character-string escape exceeds 255";
          return false;
        }
        out.push_back(static_cast<uint8_t>(value));
        i += 3;
      } else {
        out.push_back(static_cast<uint8_t>(text[i + 1]));
        ++i;
      }
    } else {
      out.push_back(c);
    }
  }
  if (out.size() > 255) {
    error = "character-string exceeds 255 octets";
    return false;
  }
  return true;
}

bool parse_char_strings(const std::string &raw,
                        std::vector<std::vector<uint8_t>> &strings,
                        std::string &error) {
  std::string text = trim(raw);
  strings.clear();
  if (text.empty() || text.find('"') == std::string::npos) {
    std::vector<uint8_t> value;
    if (!parse_char_string(text, value, error)) return false;
    strings.push_back(std::move(value));
    return true;
  }
  size_t pos = 0;
  while (pos < text.size()) {
    while (pos < text.size() &&
           std::isspace(static_cast<unsigned char>(text[pos]))) {
      ++pos;
    }
    if (pos >= text.size()) break;
    if (text[pos] != '"') {
      error = "expected quoted character-string";
      return false;
    }
    ++pos;
    std::string body;
    bool closed = false;
    while (pos < text.size()) {
      char c = text[pos++];
      if (c == '\\' && pos < text.size()) {
        body.push_back(c);
        body.push_back(text[pos++]);
        continue;
      }
      if (c == '"') {
        closed = true;
        break;
      }
      body.push_back(c);
    }
    if (!closed) {
      error = "unterminated character-string";
      return false;
    }
    std::vector<uint8_t> value;
    if (!parse_char_string(body, value, error)) return false;
    strings.push_back(std::move(value));
  }
  return true;
}

bool parse_next_token(const std::string &text, size_t &pos, std::string &token,
                      bool &quoted) {
  while (pos < text.size() &&
         std::isspace(static_cast<unsigned char>(text[pos]))) {
    ++pos;
  }
  if (pos >= text.size()) return false;
  quoted = false;
  token.clear();
  if (text[pos] == '"') {
    quoted = true;
    ++pos;
    while (pos < text.size()) {
      char c = text[pos++];
      if (c == '\\' && pos < text.size()) {
        token.push_back(c);
        token.push_back(text[pos++]);
        continue;
      }
      if (c == '"') return true;
      token.push_back(c);
    }
    return false;
  }
  while (pos < text.size() &&
         !std::isspace(static_cast<unsigned char>(text[pos]))) {
    token.push_back(text[pos++]);
  }
  return true;
}

void append_name(std::vector<uint8_t> &out, const Name &name) {
  out.insert(out.end(), name.wire.begin(), name.wire.end());
}

bool append_text_name(std::vector<uint8_t> &out, const std::string &text,
                      const Name &origin, std::string &error) {
  Name name;
  if (!parse_text_name(text, origin, name, error)) return false;
  append_name(out, name);
  return true;
}

void append_type_bitmap(std::vector<uint8_t> &out,
                        const std::vector<uint16_t> &types) {
  std::vector<uint16_t> sorted = types;
  std::sort(sorted.begin(), sorted.end());
  sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());
  uint16_t current_window = 0;
  std::vector<uint8_t> bits(32, 0);
  size_t max_octet = 0;
  bool started = false;
  auto flush = [&]() {
    if (!started) return;
    out.push_back(static_cast<uint8_t>(current_window));
    out.push_back(static_cast<uint8_t>(max_octet + 1));
    out.insert(out.end(), bits.begin(), bits.begin() + max_octet + 1);
    bits.assign(32, 0);
    max_octet = 0;
    started = false;
  };
  for (uint16_t type : sorted) {
    uint16_t window = type >> 8;
    uint8_t bit = static_cast<uint8_t>(type & 0xff);
    if (!started) {
      current_window = window;
      started = true;
    } else if (window != current_window) {
      flush();
      current_window = window;
      started = true;
    }
    bits[bit / 8] |= static_cast<uint8_t>(1u << (7 - (bit % 8)));
    max_octet = std::max<size_t>(max_octet, bit / 8);
  }
  flush();
}

bool parse_type_list(const std::string &raw, std::vector<uint16_t> &types,
                     std::string &error) {
  types.clear();
  for (const auto &token : split_ws(raw)) {
    auto type = parse_rtype(token);
    if (!type.has_value()) {
      error = "unknown type in bitmap: " + token;
      return false;
    }
    types.push_back(*type);
  }
  return true;
}

bool parse_rfc3597(const std::string &content, Rdata &out, std::string &error) {
  auto tokens = split_ws(content);
  if (tokens.size() < 3) {
    error = "truncated RFC3597 RDATA";
    return false;
  }
  std::string marker = tokens[0];
  if (marker != "\\#" && marker != "#") {
    error = "not RFC3597 RDATA";
    return false;
  }
  uint32_t declared = 0;
  if (!parse_u32_value(tokens[1], declared)) {
    error = "invalid RFC3597 length";
    return false;
  }
  std::string hex;
  for (size_t i = 2; i < tokens.size(); ++i) hex += tokens[i];
  std::vector<uint8_t> bytes;
  if (!decode_hex(hex, bytes)) {
    error = "invalid RFC3597 hex";
    return false;
  }
  if (bytes.size() != declared) {
    error = "RFC3597 length mismatch";
    return false;
  }
  out.data = std::move(bytes);
  return true;
}

}  // namespace

bool base32hex_decode(const std::string &text, std::vector<uint8_t> &out) {
  out.clear();
  uint32_t buffer = 0;
  int bits = 0;
  bool padded = false;
  for (char raw : text) {
    unsigned char c = static_cast<unsigned char>(raw);
    if (c == '=') {
      padded = true;
      continue;
    }
    if (padded) return false;
    int value = -1;
    if (c >= '0' && c <= '9') {
      value = c - '0';
    } else if (c >= 'A' && c <= 'V') {
      value = c - 'A' + 10;
    } else if (c >= 'a' && c <= 'v') {
      value = c - 'a' + 10;
    }
    if (value < 0) return false;
    buffer = (buffer << 5) | static_cast<uint32_t>(value);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<uint8_t>((buffer >> bits) & 0xff));
      if (out.size() > 255) return false;
      buffer &= bits == 0 ? 0u : ((1u << bits) - 1u);
    }
  }
  if (bits > 0 && (buffer & ((1u << bits) - 1u)) != 0) return false;
  return true;
}

std::string base32hex_encode(const std::vector<uint8_t> &data,
                             bool lowercase) {
  static const char *alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";
  std::string out;
  out.reserve((data.size() * 8 + 4) / 5);
  uint32_t buffer = 0;
  int bits = 0;
  auto emit = [&](uint32_t value) {
    char c = alphabet[value & 0x1f];
    if (lowercase && c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
    out.push_back(c);
  };
  for (uint8_t byte : data) {
    buffer = (buffer << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      emit((buffer >> bits) & 0x1f);
      buffer &= bits == 0 ? 0u : ((1u << bits) - 1u);
    }
  }
  if (bits > 0) emit((buffer << (5 - bits)) & 0x1f);
  return out;
}

bool parse_db_name(const std::string &text, Name &out, std::string &error) {
  Name root;
  root.wire = {0};
  return parse_text_labels(text, root, false, out, error);
}

bool parse_text_name(const std::string &text, const Name &origin, Name &out,
                     std::string &error) {
  return parse_text_labels(text, origin, true, out, error);
}

bool parse_wire_name(const uint8_t *data, size_t len, Name &out,
                     std::string &error) {
  if (len == 0) {
    error = "empty wire name";
    return false;
  }
  if (len > 255) {
    error = "wire name exceeds 255 octets";
    return false;
  }
  std::vector<uint8_t> wire(data, data + len);
  size_t pos = 0;
  bool terminated = false;
  while (pos < wire.size()) {
    uint8_t label_len = wire[pos++];
    if (label_len == 0) {
      terminated = pos == wire.size();
      break;
    }
    if ((label_len & 0xc0) != 0) {
      error = "compressed wire name is not allowed";
      return false;
    }
    if (pos + label_len > wire.size()) {
      error = "truncated wire name";
      return false;
    }
    for (size_t i = 0; i < label_len; ++i) {
      wire[pos + i] = lower_ascii(wire[pos + i]);
    }
    pos += label_len;
  }
  if (!terminated) {
    error = "unterminated wire name";
    return false;
  }
  out.wire = std::move(wire);
  return true;
}

std::string name_to_db(const Name &name) {
  std::string text;
  size_t pos = 0;
  while (pos < name.wire.size()) {
    uint8_t len = name.wire[pos++];
    if (len == 0) break;
    if (!text.empty()) text.push_back('.');
    text.append(reinterpret_cast<const char *>(name.wire.data() + pos), len);
    pos += len;
  }
  return text;
}

std::string name_to_text(const Name &name) {
  std::string text = name_to_db(name);
  if (text.empty()) return ".";
  text.push_back('.');
  return text;
}

std::string reverse_text(std::string text) {
  std::reverse(text.begin(), text.end());
  return text;
}

bool name_ends_with(const Name &name, const Name &suffix) {
  if (suffix.wire.size() > name.wire.size()) return false;
  return std::equal(suffix.wire.rbegin(), suffix.wire.rend(), name.wire.rbegin());
}

size_t name_label_count(const Name &name) {
  size_t count = 0;
  size_t pos = 0;
  while (pos < name.wire.size() && name.wire[pos] != 0) {
    uint8_t len = name.wire[pos++];
    pos += len;
    ++count;
  }
  return count;
}

std::optional<Name> name_parent(const Name &name) {
  if (name.wire.empty() || name.wire[0] == 0) return std::nullopt;
  size_t pos = 0;
  uint8_t len = name.wire[pos++];
  pos += len;
  if (pos >= name.wire.size()) return std::nullopt;
  Name parent;
  parent.wire.assign(name.wire.begin() + pos, name.wire.end());
  return parent;
}

std::vector<Name> name_suffixes(const Name &name) {
  std::vector<Name> suffixes;
  Name current = name;
  while (true) {
    suffixes.push_back(current);
    if (current.wire.size() == 1 && current.wire[0] == 0) break;
    auto parent = name_parent(current);
    if (!parent.has_value()) break;
    current = std::move(*parent);
  }
  return suffixes;
}

std::optional<Name> name_wildcard(const Name &name) {
  Name wildcard;
  wildcard.wire.reserve(name.wire.size() + 2);
  wildcard.wire.push_back(1);
  wildcard.wire.push_back('*');
  wildcard.wire.insert(wildcard.wire.end(), name.wire.begin(), name.wire.end());
  if (wildcard.wire.size() > 255) return std::nullopt;
  return wildcard;
}

std::optional<uint16_t> parse_rtype(const std::string &raw) {
  std::string text;
  text.reserve(raw.size());
  for (char c : trim(raw)) {
    text.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
  }
  if (text.rfind("TYPE", 0) == 0 && text.size() > 4) {
    uint16_t value = 0;
    if (!parse_u16_value(text.substr(4), value)) return std::nullopt;
    return value;
  }
  static const std::map<std::string, uint16_t> types = {
      {"A", kTypeA},
      {"AAAA", kTypeAaaa},
      {"AFSDB", kTypeAfsdb},
      {"ANY", kTypeAny},
      {"CAA", kTypeCaa},
      {"CNAME", kTypeCname},
      {"DNAME", kTypeDname},
      {"DNSKEY", kTypeDnskey},
      {"DS", kTypeDs},
      {"HINFO", kTypeHinfo},
      {"MX", kTypeMx},
      {"NAPTR", kTypeNaptr},
      {"NS", kTypeNs},
      {"NSEC", kTypeNsec},
      {"NSEC3", kTypeNsec3},
      {"NSEC3PARAM", kTypeNsec3param},
      {"PTR", kTypePtr},
      {"RP", kTypeRp},
      {"RRSIG", kTypeRrsig},
      {"SOA", kTypeSoa},
      {"SPF", kTypeSpf},
      {"SRV", kTypeSrv},
      {"SSHFP", kTypeSshfp},
      {"TLSA", kTypeTlsa},
      {"TXT", kTypeTxt},
  };
  auto it = types.find(text);
  if (it == types.end()) return std::nullopt;
  return it->second;
}

bool parse_rdata(uint16_t rtype, const std::string &raw, const Name &origin,
                 Rdata &out, std::string &error) {
  std::string content = trim(raw);
  out.rtype = rtype;
  out.data.clear();
  if (content.empty()) {
    error = "empty RDATA";
    return false;
  }
  if (content.rfind("\\#", 0) == 0 || content.rfind("#", 0) == 0) {
    return parse_rfc3597(content, out, error);
  }

  switch (rtype) {
    case kTypeA: {
      struct in_addr addr {};
      if (inet_pton(AF_INET, content.c_str(), &addr) != 1) {
        error = "invalid IPv4 address";
        return false;
      }
      const auto *bytes = reinterpret_cast<const uint8_t *>(&addr);
      out.data.assign(bytes, bytes + 4);
      return true;
    }
    case kTypeAaaa: {
      struct in6_addr addr {};
      if (inet_pton(AF_INET6, content.c_str(), &addr) != 1) {
        error = "invalid IPv6 address";
        return false;
      }
      const auto *bytes = reinterpret_cast<const uint8_t *>(&addr);
      out.data.assign(bytes, bytes + 16);
      return true;
    }
    case kTypeNs:
    case kTypeCname:
    case kTypePtr:
    case kTypeDname:
      return append_text_name(out.data, content, origin, error);
    case kTypeSoa: {
      auto tokens = split_ws(content);
      if (tokens.size() != 7) {
        error = "SOA requires 7 fields";
        return false;
      }
      if (!append_text_name(out.data, tokens[0], origin, error) ||
          !append_text_name(out.data, tokens[1], origin, error)) {
        return false;
      }
      for (size_t i = 2; i < 7; ++i) {
        uint32_t value = 0;
        if (!parse_u32_value(tokens[i], value)) {
          error = "invalid SOA integer";
          return false;
        }
        append_u32(out.data, value);
      }
      return true;
    }
    case kTypeMx: {
      auto tokens = split_ws(content);
      if (tokens.size() != 2) {
        error = "MX requires 2 fields";
        return false;
      }
      uint16_t preference = 0;
      if (!parse_u16_value(tokens[0], preference)) {
        error = "invalid MX preference";
        return false;
      }
      append_u16(out.data, preference);
      return append_text_name(out.data, tokens[1], origin, error);
    }
    case kTypeSrv: {
      auto tokens = split_ws(content);
      if (tokens.size() != 4) {
        error = "SRV requires 4 fields";
        return false;
      }
      uint16_t priority = 0;
      uint16_t weight = 0;
      uint16_t port = 0;
      if (!parse_u16_value(tokens[0], priority) ||
          !parse_u16_value(tokens[1], weight) ||
          !parse_u16_value(tokens[2], port)) {
        error = "invalid SRV integer";
        return false;
      }
      append_u16(out.data, priority);
      append_u16(out.data, weight);
      append_u16(out.data, port);
      return append_text_name(out.data, tokens[3], origin, error);
    }
    case kTypeTxt:
    case kTypeSpf: {
      std::vector<std::vector<uint8_t>> strings;
      if (!parse_char_strings(content, strings, error)) return false;
      for (const auto &value : strings) {
        out.data.push_back(static_cast<uint8_t>(value.size()));
        out.data.insert(out.data.end(), value.begin(), value.end());
      }
      return true;
    }
    case kTypeDs: {
      auto tokens = split_ws(content);
      if (tokens.size() != 4) {
        error = "DS requires 4 fields";
        return false;
      }
      uint16_t key_tag = 0;
      uint8_t algorithm = 0;
      uint8_t digest_type = 0;
      if (!parse_u16_value(tokens[0], key_tag) ||
          !parse_u8_value(tokens[1], algorithm) ||
          !parse_u8_value(tokens[2], digest_type)) {
        error = "invalid DS field";
        return false;
      }
      std::vector<uint8_t> digest;
      if (!decode_hex(tokens[3], digest)) {
        error = "invalid DS digest";
        return false;
      }
      append_u16(out.data, key_tag);
      out.data.push_back(algorithm);
      out.data.push_back(digest_type);
      out.data.insert(out.data.end(), digest.begin(), digest.end());
      return true;
    }
    case kTypeDnskey: {
      auto tokens = split_ws(content);
      if (tokens.size() != 4) {
        error = "DNSKEY requires 4 fields";
        return false;
      }
      uint16_t flags = 0;
      uint8_t protocol = 0;
      uint8_t algorithm = 0;
      if (!parse_u16_value(tokens[0], flags) ||
          !parse_u8_value(tokens[1], protocol) ||
          !parse_u8_value(tokens[2], algorithm)) {
        error = "invalid DNSKEY field";
        return false;
      }
      std::vector<uint8_t> key;
      if (!decode_base64(tokens[3], key)) {
        error = "invalid DNSKEY public key";
        return false;
      }
      append_u16(out.data, flags);
      out.data.push_back(protocol);
      out.data.push_back(algorithm);
      out.data.insert(out.data.end(), key.begin(), key.end());
      return true;
    }
    case kTypeSshfp: {
      auto tokens = split_ws(content);
      if (tokens.size() != 3) {
        error = "SSHFP requires 3 fields";
        return false;
      }
      uint8_t algorithm = 0;
      uint8_t fp_type = 0;
      if (!parse_u8_value(tokens[0], algorithm) ||
          !parse_u8_value(tokens[1], fp_type)) {
        error = "invalid SSHFP field";
        return false;
      }
      std::vector<uint8_t> fingerprint;
      if (!decode_hex(tokens[2], fingerprint)) {
        error = "invalid SSHFP fingerprint";
        return false;
      }
      out.data.push_back(algorithm);
      out.data.push_back(fp_type);
      out.data.insert(out.data.end(), fingerprint.begin(), fingerprint.end());
      return true;
    }
    case kTypeTlsa: {
      auto tokens = split_ws(content);
      if (tokens.size() != 4) {
        error = "TLSA requires 4 fields";
        return false;
      }
      uint8_t usage = 0;
      uint8_t selector = 0;
      uint8_t matching = 0;
      if (!parse_u8_value(tokens[0], usage) ||
          !parse_u8_value(tokens[1], selector) ||
          !parse_u8_value(tokens[2], matching)) {
        error = "invalid TLSA field";
        return false;
      }
      std::vector<uint8_t> data;
      if (!decode_hex(tokens[3], data)) {
        error = "invalid TLSA data";
        return false;
      }
      out.data.push_back(usage);
      out.data.push_back(selector);
      out.data.push_back(matching);
      out.data.insert(out.data.end(), data.begin(), data.end());
      return true;
    }
    case kTypeCaa: {
      auto tokens = split_ws(content);
      if (tokens.size() < 3) {
        error = "CAA requires 3 fields";
        return false;
      }
      uint8_t flags = 0;
      if (!parse_u8_value(tokens[0], flags)) {
        error = "invalid CAA flags";
        return false;
      }
      std::string tag = tokens[1];
      std::string value = content.substr(content.find(tag) + tag.size());
      value = trim(value);
      if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
        value = value.substr(1, value.size() - 2);
      }
      std::vector<uint8_t> value_bytes;
      if (!parse_char_string(value, value_bytes, error)) return false;
      if (tag.size() > 255) {
        error = "CAA tag too long";
        return false;
      }
      out.data.push_back(flags);
      out.data.push_back(static_cast<uint8_t>(tag.size()));
      out.data.insert(out.data.end(), tag.begin(), tag.end());
      out.data.insert(out.data.end(), value_bytes.begin(), value_bytes.end());
      return true;
    }
    case kTypeNaptr: {
      size_t pos = 0;
      std::string order_text;
      std::string preference_text;
      bool quoted = false;
      if (!parse_next_token(content, pos, order_text, quoted)) {
        error = "NAPTR requires 6 fields";
        return false;
      }
      if (!parse_next_token(content, pos, preference_text, quoted)) {
        error = "NAPTR requires 6 fields";
        return false;
      }
      uint16_t order = 0;
      uint16_t preference = 0;
      if (!parse_u16_value(order_text, order) ||
          !parse_u16_value(preference_text, preference)) {
        error = "invalid NAPTR integer";
        return false;
      }
      append_u16(out.data, order);
      append_u16(out.data, preference);
      for (int i = 0; i < 3; ++i) {
        std::string token;
        if (!parse_next_token(content, pos, token, quoted)) {
          error = "NAPTR requires 6 fields";
          return false;
        }
        std::vector<uint8_t> value;
        if (!parse_char_string(token, value, error)) return false;
        out.data.push_back(static_cast<uint8_t>(value.size()));
        out.data.insert(out.data.end(), value.begin(), value.end());
      }
      std::string replacement;
      if (!parse_next_token(content, pos, replacement, quoted)) {
        error = "NAPTR requires 6 fields";
        return false;
      }
      return append_text_name(out.data, replacement, origin, error);
    }
    case kTypeHinfo: {
      size_t pos = 0;
      bool quoted = false;
      for (int i = 0; i < 2; ++i) {
        std::string token;
        if (!parse_next_token(content, pos, token, quoted)) {
          error = "HINFO requires 2 fields";
          return false;
        }
        std::vector<uint8_t> value;
        if (!parse_char_string(token, value, error)) return false;
        out.data.push_back(static_cast<uint8_t>(value.size()));
        out.data.insert(out.data.end(), value.begin(), value.end());
      }
      return true;
    }
    case kTypeRp: {
      auto tokens = split_ws(content);
      if (tokens.size() != 2) {
        error = "RP requires 2 fields";
        return false;
      }
      return append_text_name(out.data, tokens[0], origin, error) &&
             append_text_name(out.data, tokens[1], origin, error);
    }
    case kTypeAfsdb: {
      auto tokens = split_ws(content);
      if (tokens.size() != 2) {
        error = "AFSDB requires 2 fields";
        return false;
      }
      uint16_t subtype = 0;
      if (!parse_u16_value(tokens[0], subtype)) {
        error = "invalid AFSDB subtype";
        return false;
      }
      append_u16(out.data, subtype);
      return append_text_name(out.data, tokens[1], origin, error);
    }
    case kTypeRrsig: {
      auto tokens = split_ws(content);
      if (tokens.size() < 9) {
        error = "RRSIG requires at least 9 fields";
        return false;
      }
      auto covered = parse_rtype(tokens[0]);
      uint8_t algorithm = 0;
      uint8_t labels = 0;
      uint32_t original_ttl = 0;
      uint32_t expiration = 0;
      uint32_t inception = 0;
      uint16_t key_tag = 0;
      if (!covered.has_value() || !parse_u8_value(tokens[1], algorithm) ||
          !parse_u8_value(tokens[2], labels) ||
          !parse_u32_value(tokens[3], original_ttl) ||
          !parse_rrsig_timestamp(tokens[4], expiration) ||
          !parse_rrsig_timestamp(tokens[5], inception) ||
          !parse_u16_value(tokens[6], key_tag)) {
        error = "invalid RRSIG field";
        return false;
      }
      append_u16(out.data, *covered);
      out.data.push_back(algorithm);
      out.data.push_back(labels);
      append_u32(out.data, original_ttl);
      append_u32(out.data, expiration);
      append_u32(out.data, inception);
      append_u16(out.data, key_tag);
      if (!append_text_name(out.data, tokens[7], origin, error)) return false;
      std::vector<uint8_t> signature;
      for (size_t i = 8; i < tokens.size(); ++i) {
        std::vector<uint8_t> part;
        if (!decode_base64(tokens[i], part)) {
          error = "invalid RRSIG signature";
          return false;
        }
        signature.insert(signature.end(), part.begin(), part.end());
      }
      out.data.insert(out.data.end(), signature.begin(), signature.end());
      return true;
    }
    case kTypeNsec: {
      size_t pos = 0;
      bool quoted = false;
      std::string next;
      if (!parse_next_token(content, pos, next, quoted)) {
        error = "NSEC requires a next name";
        return false;
      }
      if (!append_text_name(out.data, next, origin, error)) return false;
      std::vector<uint16_t> types;
      if (!parse_type_list(content.substr(pos), types, error)) return false;
      append_type_bitmap(out.data, types);
      return true;
    }
    case kTypeNsec3: {
      auto tokens = split_ws(content);
      if (tokens.size() < 5) {
        error = "NSEC3 requires at least 5 fields";
        return false;
      }
      uint8_t algorithm = 0;
      uint8_t flags = 0;
      uint16_t iterations = 0;
      if (!parse_u8_value(tokens[0], algorithm) ||
          !parse_u8_value(tokens[1], flags) ||
          !parse_u16_value(tokens[2], iterations)) {
        error = "invalid NSEC3 field";
        return false;
      }
      std::vector<uint8_t> salt;
      if (tokens[3] != "-" && !decode_hex(tokens[3], salt)) {
        error = "invalid NSEC3 salt";
        return false;
      }
      if (salt.size() > 255) {
        error = "NSEC3 salt too long";
        return false;
      }
      std::vector<uint8_t> next;
      if (!base32hex_decode(tokens[4], next) || next.empty()) {
        error = "invalid NSEC3 next owner";
        return false;
      }
      std::vector<uint16_t> types;
      for (size_t i = 5; i < tokens.size(); ++i) {
        auto type = parse_rtype(tokens[i]);
        if (!type.has_value()) {
          error = "unknown type in NSEC3 bitmap: " + tokens[i];
          return false;
        }
        types.push_back(*type);
      }
      out.data.push_back(algorithm);
      out.data.push_back(flags);
      append_u16(out.data, iterations);
      out.data.push_back(static_cast<uint8_t>(salt.size()));
      out.data.insert(out.data.end(), salt.begin(), salt.end());
      out.data.push_back(static_cast<uint8_t>(next.size()));
      out.data.insert(out.data.end(), next.begin(), next.end());
      append_type_bitmap(out.data, types);
      return true;
    }
    case kTypeNsec3param: {
      auto tokens = split_ws(content);
      if (tokens.size() != 4) {
        error = "NSEC3PARAM requires 4 fields";
        return false;
      }
      uint8_t algorithm = 0;
      uint8_t flags = 0;
      uint16_t iterations = 0;
      if (!parse_u8_value(tokens[0], algorithm) ||
          !parse_u8_value(tokens[1], flags) ||
          !parse_u16_value(tokens[2], iterations)) {
        error = "invalid NSEC3PARAM field";
        return false;
      }
      std::vector<uint8_t> salt;
      if (tokens[3] != "-" && !decode_hex(tokens[3], salt)) {
        error = "invalid NSEC3PARAM salt";
        return false;
      }
      if (salt.size() > 255) {
        error = "NSEC3PARAM salt too long";
        return false;
      }
      out.data.push_back(algorithm);
      out.data.push_back(flags);
      append_u16(out.data, iterations);
      out.data.push_back(static_cast<uint8_t>(salt.size()));
      out.data.insert(out.data.end(), salt.begin(), salt.end());
      return true;
    }
    default:
      error = "unsupported RDATA type " + std::to_string(rtype);
      return false;
  }
}

std::optional<Name> rdata_name(const Rdata &rdata) {
  if (rdata.rtype != kTypeNs) return std::nullopt;
  Name name;
  std::string error;
  if (!parse_wire_name(rdata.data.data(), rdata.data.size(), name, error)) {
    return std::nullopt;
  }
  return name;
}

}  // namespace pdns_handler

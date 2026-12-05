#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "protocol.h"
#include "resolver.h"
#include "wire.h"

namespace {

using pdns_handler::Name;
using pdns_handler::RecordRow;
using pdns_handler::ResolveRequest;
using pdns_handler::ResolutionContext;
using pdns_handler::Status;
using pdns_handler::ZoneRow;

[[noreturn]] void fail(const std::string &message) {
  std::cerr << "golden test failed: " << message << "\n";
  std::exit(1);
}

void expect(bool condition, const std::string &message) {
  if (!condition) fail(message);
}

std::vector<uint8_t> hex(const std::string &text) {
  std::vector<uint8_t> out;
  int hi = -1;
  for (char c : text) {
    int value = -1;
    if (c >= '0' && c <= '9') value = c - '0';
    if (c >= 'a' && c <= 'f') value = c - 'a' + 10;
    if (c >= 'A' && c <= 'F') value = c - 'A' + 10;
    if (value < 0) continue;
    if (hi < 0) {
      hi = value;
    } else {
      out.push_back(static_cast<uint8_t>((hi << 4) | value));
      hi = -1;
    }
  }
  if (hi >= 0) fail("odd hex input");
  return out;
}

void expect_bytes(const std::vector<uint8_t> &actual,
                  const std::vector<uint8_t> &expected,
                  const std::string &message) {
  if (actual == expected) return;
  std::cerr << message << "\nactual:   ";
  for (uint8_t byte : actual) std::cerr << std::hex << static_cast<int>(byte) << " ";
  std::cerr << "\nexpected: ";
  for (uint8_t byte : expected) std::cerr << std::hex << static_cast<int>(byte) << " ";
  std::cerr << "\n";
  fail(message);
}

Name name(const std::string &text) {
  Name out;
  std::string error;
  if (!pdns_handler::parse_text_name(text, Name{{0}}, out, error)) {
    fail("bad test name: " + error);
  }
  return out;
}

ResolveRequest request(const std::string &qname, uint16_t qtype) {
  ResolveRequest out;
  out.qname = name(qname);
  out.qtype = qtype;
  out.qclass = 1;
  out.dnssec_ok = false;
  out.deadline_ms = 50;
  return out;
}

RecordRow row(const std::string &owner, const std::string &type,
              const std::string &content, int64_t ttl = 300) {
  RecordRow out;
  out.name = owner;
  out.type = type;
  out.content = content;
  out.ttl = ttl;
  out.prio = 0;
  out.disabled = false;
  out.auth = true;
  return out;
}


ZoneRow zone() {
  ZoneRow out;
  out.id = 7;
  out.name = "example.com";
  return out;
}

std::vector<RecordRow> fixture() {
  return {
      row("example.com", "SOA",
          "ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300",
          3600),
      row("example.com", "NS", "ns1.example.com.", 3600),
      row("ns1.example.com", "A", "192.0.2.53", 3600),
      row("www.example.com", "A", "192.0.2.10", 300),
  };
}

ResolutionContext resolve(const ResolveRequest &query,
                          const std::vector<RecordRow> &records,
                          const std::vector<RecordRow> &dnssec = {}) {
  ZoneRow selected;
  bool found = false;
  std::string error;
  expect(pdns_handler::select_zone({zone()}, query, selected, found, error),
         "zone selection failed: " + error);
  expect(found, "zone not selected");
  ResolutionContext context;
  Status status = Status::kOk;
  expect(pdns_handler::resolve_records(selected, records, dnssec, query,
                                       context, status, error),
         "resolution failed: " + error);
  expect(status == Status::kOk, "resolution status");
  return context;
}

void test_protocol_golden() {
  const auto expected_request = hex(
      "00 11 03 77 77 77 07 65 78 61 6d 70 6c 65 03 63 6f 6d 00 "
      "00 01 00 01 00 00 00 00 32");
  ResolveRequest decoded;
  std::string error;
  expect(pdns_handler::decode_resolve_request(
             expected_request.data(), expected_request.size(), decoded, error),
         "request decode: " + error);
  std::vector<uint8_t> encoded_request;
  expect(pdns_handler::encode_resolve_request(decoded, encoded_request, error),
         "request encode: " + error);
  expect_bytes(encoded_request, expected_request, "request vector");

  const auto expected_hello = hex(
      "50 44 4e 53 00 01 00 01 01 02 03 04 05 06 07 08 00 00 00 00");
  std::vector<uint8_t> hello_frame;
  expect(pdns_handler::encode_frame(
             pdns_handler::Opcode::kHello, 0x0102030405060708, {}, 4096,
             hello_frame, error),
         "hello frame: " + error);
  expect_bytes(hello_frame, expected_hello, "HELLO vector");
}


void test_protocol_errors() {
  std::string error;
  pdns_handler::Frame frame;
  const auto hello = hex(
      "50 44 4e 53 00 01 00 01 01 02 03 04 05 06 07 08 00 00 00 00");
  expect(pdns_handler::decode_frame(hello.data(), hello.size(), 4096, frame,
                                    error),
         "valid frame decode");
  expect(frame.opcode == pdns_handler::Opcode::kHello, "frame opcode");
  expect(!pdns_handler::decode_frame(hello.data(), 10, 4096, frame, error),
         "truncated frame accepted");
  auto bad_magic = hello;
  bad_magic[0] = 0;
  expect(!pdns_handler::decode_frame(bad_magic.data(), bad_magic.size(), 4096,
                                     frame, error),
         "bad magic accepted");
  auto bad_version = hello;
  bad_version[5] = 9;
  expect(!pdns_handler::decode_frame(bad_version.data(), bad_version.size(),
                                     4096, frame, error),
         "bad version accepted");
  auto bad_length = hello;
  bad_length[19] = 1;
  expect(!pdns_handler::decode_frame(bad_length.data(), bad_length.size(),
                                     4096, frame, error),
         "bad length accepted");

  const auto request = hex(
      "00 11 03 77 77 77 07 65 78 61 6d 70 6c 65 03 63 6f 6d 00 "
      "00 01 00 01 00 00 00 00 32 00");
  pdns_handler::ResolveRequest decoded;
  expect(!pdns_handler::decode_resolve_request(request.data(), request.size(),
                                               decoded, error),
         "trailing request accepted");

  std::vector<uint8_t> not_auth;
  expect(pdns_handler::encode_resolve_response(
             Status::kNotAuthoritative, nullptr, not_auth, error),
         "not authoritative encode");
  expect_bytes(not_auth, hex("00 01"), "NOT_AUTHORITATIVE vector");
  Status status = Status::kInternal;
  std::optional<ResolutionContext> context;
  expect(pdns_handler::decode_resolve_response(
             not_auth.data(), not_auth.size(), status, context, error),
         "not authoritative decode");
  expect(status == Status::kNotAuthoritative && !context.has_value(),
         "not authoritative status");

  const auto ping = hex(
      "50 44 4e 53 00 01 00 02 00 00 00 00 00 00 00 09 00 00 00 03 61 62 63");
  expect(pdns_handler::decode_frame(ping.data(), ping.size(), 4096, frame,
                                    error),
         "ping frame decode");
  expect(frame.opcode == pdns_handler::Opcode::kPing &&
             frame.request_id == 9 && frame.payload == std::vector<uint8_t>{'a', 'b', 'c'},
         "ping frame fields");
}

void test_response_golden() {
  const auto expected_payload = hex(
      "00 00 01 00 00 00 00 00 00 00 07 00 0d 07 65 78 61 6d 70 6c 65 03 63 6f 6d "
      "00 00 0d 07 65 78 61 6d 70 6c 65 03 63 6f 6d 00 00 00 0e 10 00 01 00 06 00 "
      "3d 03 6e 73 31 07 65 78 61 6d 70 6c 65 03 63 6f 6d 00 0a 68 6f 73 74 6d 61 "
      "73 74 65 72 07 65 78 61 6d 70 6c 65 03 63 6f 6d 00 00 00 00 01 00 00 1c 20 "
      "00 00 0e 10 00 12 75 00 00 00 01 2c 00 02 00 01 00 01 01 00 11 03 77 77 77 "
      "07 65 78 61 6d 70 6c 65 03 63 6f 6d 00 00 01 00 01 00 01 00 11 03 77 77 77 "
      "07 65 78 61 6d 70 6c 65 03 63 6f 6d 00 00 00 01 2c 00 01 00 01 00 04 c0 00 "
      "02 0a 00 00 00 00 01 00 11 03 77 77 77 07 65 78 61 6d 70 6c 65 03 63 6f 6d "
      "00 00 00 01 2c 00 01 00 01 00 04 c0 00 02 0a 00 00");

  ResolutionContext context =
      resolve(request("www.example.com.", pdns_handler::kTypeA), fixture());
  std::vector<uint8_t> payload;
  std::string error;
  expect(pdns_handler::encode_resolve_response(Status::kOk, &context, payload,
                                               error),
         "response encode: " + error);
  expect_bytes(payload, expected_payload, "RESOLVE_CONTEXT payload vector");

  Status status = Status::kInternal;
  std::optional<ResolutionContext> decoded;
  expect(pdns_handler::decode_resolve_response(payload.data(), payload.size(),
                                               status, decoded, error),
         "response decode: " + error);
  expect(status == Status::kOk && decoded.has_value(), "response status");
}

void test_candidate_names() {
  auto candidates = pdns_handler::candidate_names(
      name("example.com."), name("www.example.com."));
  std::set<std::string> got;
  for (const auto &candidate : candidates) {
    got.insert(pdns_handler::name_to_text(candidate));
  }
  expect(got.size() == 4, "candidate count");
  expect(got.count("www.example.com.") == 1, "candidate exact");
  expect(got.count("*.www.example.com.") == 1, "candidate exact wildcard");
  expect(got.count("example.com.") == 1, "candidate apex");
  expect(got.count("*.example.com.") == 1, "candidate apex wildcard");

  auto apex = pdns_handler::candidate_names(name("example.com."),
                                            name("example.com."));
  expect(apex.size() == 2, "apex candidate count");

  auto outside = pdns_handler::candidate_names(name("example.com."),
                                               name("www.example.net."));
  expect(outside.empty(), "outside candidate set must be empty");

  expect(pdns_handler::reverse_text("example.com") == "moc.elpmaxe",
         "reverse-name index text");
  expect(pdns_handler::reverse_text("") == "", "reverse-name empty text");
}

void test_resolver_paths() {
  auto records = fixture();
  records.push_back(row("alias.example.com", "CNAME", "www.example.com."));
  records.push_back(row("*.wild.example.com", "A", "192.0.2.99", 120));
  records.push_back(row("deep.ent.example.com", "A", "192.0.2.77", 60));
  records.push_back(row("child.example.com", "NS", "ns.child.example.com.", 3600));
  records.push_back(row("ns.child.example.com", "A", "192.0.2.54", 3600));
  records.push_back(row("child.example.com", "DS", "12345 13 2 AABB", 3600));
  records.push_back(row("dname.example.com", "DNAME", "target.example.net."));

  auto wildcard =
      resolve(request("foo.wild.example.com.", pdns_handler::kTypeA), records);
  expect(wildcard.authoritative, "wildcard authoritative");
  expect(wildcard.facts.wildcard.has_value(), "wildcard facts");
  expect(wildcard.facts.wildcard->owner == name("*.wild.example.com."),
         "wildcard owner");

  auto ent = resolve(request("ent.example.com.", pdns_handler::kTypeA),
                     {row("example.com", "SOA",
                          "ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 300",
                          3600),
                      row("deep.ent.example.com", "A", "192.0.2.77")});
  expect(ent.facts.exact == pdns_handler::NameState::kEnt, "ENT state");

  auto delegation =
      resolve(request("www.child.example.com.", pdns_handler::kTypeA), records);
  expect(delegation.facts.delegation.has_value(), "delegation facts");
  expect(delegation.facts.delegation->owner == name("child.example.com."),
         "delegation owner");
  expect(!delegation.facts.delegation->glue.empty(), "delegation glue");

  auto ds = resolve(request("child.example.com.", pdns_handler::kTypeDs), records);
  expect(ds.facts.exact == pdns_handler::NameState::kPresent, "DS exact");
  expect(!ds.facts.delegation.has_value(), "DS is not referral");

  auto dname = resolve(request("host.dname.example.com.", pdns_handler::kTypeA),
                       records);
  expect(dname.facts.dname.has_value(), "DNAME facts");
  expect(dname.facts.dname->owner == name("dname.example.com."), "DNAME owner");

  auto signed_records = fixture();
  signed_records.push_back(
      row("www.example.com", "RRSIG",
          "A 13 3 300 1893456000 1704067200 12345 example.com. AwEAAQ=="));
  auto signed_zone = resolve(request("www.example.com.", pdns_handler::kTypeA),
                             signed_records);
  expect(signed_zone.zone.dnssec_mode == 1, "signed zone gate");
}

void test_dnssec_denial() {
  auto records = fixture();
  records.push_back(row("example.com", "DNSKEY", "257 3 13 AwEAAQ==", 3600));
  records.push_back(
      row("example.com", "RRSIG",
          "SOA 13 2 3600 1893456000 1704067200 12345 example.com. AwEAAQ==",
          3600));
  records.push_back(
      row("example.com", "NSEC",
          "www.example.com. SOA NS DNSKEY RRSIG NSEC", 3600));
  records.push_back(
      row("example.com", "RRSIG",
          "NSEC 13 2 3600 1893456000 1704067200 12345 example.com. AwEAAQ==",
          3600));
  records.push_back(
      row("www.example.com", "NSEC", "example.com. A RRSIG NSEC", 300));
  records.push_back(
      row("www.example.com", "RRSIG",
          "NSEC 13 2 300 1893456000 1704067200 12345 example.com. AwEAAQ==",
          300));

  auto nxdomain = resolve(request("nope.example.com.", pdns_handler::kTypeA),
                          records, records);
  expect(nxdomain.zone.dnssec_mode == 1, "signed NSEC zone mode");
  bool has_nsec = false;
  bool has_rrsig = false;
  for (const auto &rrset : nxdomain.facts.denial_candidates) {
    if (rrset.rtype() == pdns_handler::kTypeNsec) has_nsec = true;
    if (rrset.rtype() == pdns_handler::kTypeRrsig) has_rrsig = true;
  }
  expect(has_nsec, "NXDOMAIN NSEC proof");
  expect(has_rrsig, "NXDOMAIN NSEC signature");

  auto nodata = resolve(request("www.example.com.", pdns_handler::kTypeAaaa),
                        records, records);
  has_nsec = false;
  has_rrsig = false;
  for (const auto &rrset : nodata.facts.denial_candidates) {
    if (rrset.rtype() == pdns_handler::kTypeNsec) has_nsec = true;
    if (rrset.rtype() == pdns_handler::kTypeRrsig) has_rrsig = true;
  }
  expect(has_nsec, "NODATA NSEC proof");
  expect(has_rrsig, "NODATA NSEC signature");
}

void test_dnssec_nsec3() {
  auto records = fixture();
  std::vector<RecordRow> dnssec = {
      row("example.com", "DNSKEY", "257 3 13 AwEAAQ==", 3600),
      row("example.com", "RRSIG",
          "SOA 13 2 3600 1893456000 1704067200 12345 example.com. AwEAAQ==",
          3600),
      row("example.com", "NSEC3PARAM", "1 0 0 -", 3600),
      row("onib9mgub9h0rml3cdf5bgrj59dkjhvk.example.com", "NSEC3",
          "1 0 0 - MIFDNDT3NFF3OD53O7TLA1HRFF95JKUK SOA NS DNSKEY RRSIG "
          "NSEC3PARAM",
          3600),
      row("onib9mgub9h0rml3cdf5bgrj59dkjhvk.example.com", "RRSIG",
          "NSEC3 13 3 3600 1893456000 1704067200 12345 example.com. AwEAAQ==",
          3600),
      row("mifdndt3nff3od53o7tla1hrff95jkuk.example.com", "NSEC3",
          "1 0 0 - ONIB9MGUB9H0RML3CDF5BGRJ59DKJHVK A RRSIG", 300),
      row("mifdndt3nff3od53o7tla1hrff95jkuk.example.com", "RRSIG",
          "NSEC3 13 3 300 1893456000 1704067200 12345 example.com. AwEAAQ==",
          300),
  };

  auto nodata = resolve(request("www.example.com.", pdns_handler::kTypeAaaa),
                        records, dnssec);
  expect(nodata.zone.dnssec_mode == 1, "signed NSEC3 zone mode");
  bool www_exact = false;
  for (const auto &rrset : nodata.facts.denial_candidates) {
    if (rrset.rtype() == pdns_handler::kTypeNsec3 &&
        rrset.owner ==
            name("mifdndt3nff3od53o7tla1hrff95jkuk.example.com.")) {
      www_exact = true;
    }
  }
  expect(www_exact, "NSEC3 SHA1 exact proof hash");

  auto nxdomain = resolve(request("missing.example.com.", pdns_handler::kTypeA),
                          records, dnssec);
  bool apex_exact = false;
  for (const auto &rrset : nxdomain.facts.denial_candidates) {
    if (rrset.rtype() == pdns_handler::kTypeNsec3 &&
        rrset.owner ==
            name("onib9mgub9h0rml3cdf5bgrj59dkjhvk.example.com.")) {
      apex_exact = true;
    }
  }
  expect(apex_exact, "NSEC3 NXDOMAIN closest encloser proof");
}

void test_base32hex() {
  std::vector<uint8_t> original = {0x00, 0x01, 0x02, 0x03, 0x04, 0xff};
  std::string encoded = pdns_handler::base32hex_encode(original, true);
  std::vector<uint8_t> decoded;
  expect(pdns_handler::base32hex_decode(encoded, decoded),
         "base32hex decode");
  expect(decoded == original, "base32hex roundtrip");
  expect(pdns_handler::base32hex_encode(original, false) != encoded,
         "base32hex case");
  expect(!pdns_handler::base32hex_decode("018", decoded),
         "invalid base32hex padding accepted");
  expect(!pdns_handler::base32hex_decode("0W", decoded),
         "invalid base32hex character accepted");
}

void test_rdata() {
  Name origin = name("example.com.");
  std::string error;
  for (const auto &item :
       std::vector<std::pair<uint16_t, std::string>>{
           {pdns_handler::kTypeA, "192.0.2.1"},
           {pdns_handler::kTypeAaaa, "2001:db8::1"},
           {pdns_handler::kTypeTxt, "\"hello\" \"world\""},
           {pdns_handler::kTypeMx, "10 mail.example.com."},
           {pdns_handler::kTypeSrv, "1 2 443 target.example.com."},
           {pdns_handler::kTypeCaa, "0 issue \"letsencrypt.org\""},
           {pdns_handler::kTypeDs, "12345 13 2 AABBCCDD"},
           {pdns_handler::kTypeDnskey, "257 3 13 AwEAAQ=="},
           {pdns_handler::kTypeSshfp, "1 1 AABBCCDD"},
           {pdns_handler::kTypeTlsa, "3 1 1 AABBCCDD"},
           {pdns_handler::kTypeNaptr,
            "100 10 \"S\" \"SIP+D2U\" \"\" _sip._udp.example.com."},
           {pdns_handler::kTypeNsec,
            "next.example.com. A AAAA RRSIG NSEC"},
           {pdns_handler::kTypeNsec3,
            "1 0 10 AABBCCDD 00000000000000000000000000000000 SOA NS RRSIG"},
           {pdns_handler::kTypeNsec3param, "1 0 10 AABBCCDD"},
           {pdns_handler::kTypeRrsig,
            "A 13 3 300 1893456000 1704067200 12345 example.com. AwEAAQ=="},
           {pdns_handler::kTypeRrsig,
            "A 13 3 300 20300101000000 20200101000000 12345 example.com. AwEAAQ=="},
           {65280, "\\# 4 01020304"},
       }) {
    pdns_handler::Rdata rdata;
    expect(pdns_handler::parse_rdata(item.first, item.second, origin, rdata,
                                     error),
           "RDATA parse failed: " + error);
    expect(rdata.rtype == item.first && !rdata.data.empty(), "RDATA output");
  }

  pdns_handler::Rdata nsec;
  expect(pdns_handler::parse_rdata(pdns_handler::kTypeNsec,
                                   "next.example.com. A RRSIG NSEC", origin,
                                   nsec, error),
         "NSEC bitmap parse");
  const std::vector<uint8_t> expected_tail = {0x00, 0x06, 0x40, 0x00,
                                              0x00, 0x00, 0x00, 0x03};
  expect(nsec.data.size() >= expected_tail.size(), "NSEC bitmap tail length");
  expect(std::equal(expected_tail.rbegin(), expected_tail.rend(),
                    nsec.data.rbegin()),
         "NSEC bitmap uses one-byte window");
}

}  // namespace

int main() {
  test_protocol_golden();
  test_protocol_errors();
  test_response_golden();
  test_candidate_names();
  test_resolver_paths();
  test_dnssec_denial();
  test_dnssec_nsec3();
  test_base32hex();
  test_rdata();
  std::cout << "pdns handler golden tests passed\n";
  return 0;
}

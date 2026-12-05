#ifndef PDNS_HANDLER_PROTOCOL_H
#define PDNS_HANDLER_PROTOCOL_H

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "model.h"

namespace pdns_handler {

struct Frame {
  Opcode opcode{Opcode::kHello};
  uint64_t request_id{0};
  std::vector<uint8_t> payload;
};

bool decode_resolve_request(const uint8_t *data, size_t len,
                            ResolveRequest &out, std::string &error);
bool encode_resolve_request(const ResolveRequest &request,
                            std::vector<uint8_t> &out, std::string &error);

bool encode_frame(Opcode opcode, uint64_t request_id,
                  const std::vector<uint8_t> &payload, size_t limit,
                  std::vector<uint8_t> &out, std::string &error);
bool decode_frame(const uint8_t *data, size_t len, size_t max_payload,
                  Frame &out, std::string &error);

bool encode_resolve_response(Status status,
                             const ResolutionContext *context,
                             std::vector<uint8_t> &out, std::string &error);
bool decode_resolve_response(const uint8_t *data, size_t len,
                             Status &status,
                             std::optional<ResolutionContext> &context,
                             std::string &error);

std::vector<uint8_t> encode_hello_payload();
std::vector<uint8_t> encode_ping_payload(const std::vector<uint8_t> &payload);

}  // namespace pdns_handler

#endif  // PDNS_HANDLER_PROTOCOL_H

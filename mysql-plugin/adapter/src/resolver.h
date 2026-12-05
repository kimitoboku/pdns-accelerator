#ifndef PDNS_HANDLER_RESOLVER_H
#define PDNS_HANDLER_RESOLVER_H

#include <string>
#include <vector>

#include "model.h"

namespace pdns_handler {

std::vector<Name> candidate_names(const Name &apex, const Name &qname);

bool select_zone(const std::vector<ZoneRow> &zones, const ResolveRequest &request,
                 ZoneRow &out, bool &found, std::string &error);

bool resolve_records(const ZoneRow &zone, const std::vector<RecordRow> &records,
                     const std::vector<RecordRow> &dnssec_records,
                     const ResolveRequest &request, ResolutionContext &out,
                     Status &status, std::string &error);

}  // namespace pdns_handler

#endif  // PDNS_HANDLER_RESOLVER_H

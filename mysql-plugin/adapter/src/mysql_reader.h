#ifndef PDNS_HANDLER_MYSQL_READER_H
#define PDNS_HANDLER_MYSQL_READER_H

#include <chrono>
#include <memory>
#include <string>

#include "model.h"

namespace pdns_handler {

struct QueryStats {
  uint32_t zone_index_seeks{0};
  uint32_t record_index_seeks{0};
  uint32_t rows_scanned{0};
  uint32_t descendant_checks{0};
  uint32_t suffix_index_seeks{0};
  bool zone_fallback_scan{false};
  bool record_fallback_scan{false};
  bool descendant_fallback_scan{false};
};

class MysqlWorker {
 public:
  explicit MysqlWorker(std::string database);
  ~MysqlWorker();

  MysqlWorker(const MysqlWorker &) = delete;
  MysqlWorker &operator=(const MysqlWorker &) = delete;

  bool init(std::string &error);
  bool resolve(const ResolveRequest &request,
               std::chrono::steady_clock::time_point deadline,
               ResolutionContext &out, Status &status, QueryStats &stats,
               std::string &error);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace pdns_handler

#endif  // PDNS_HANDLER_MYSQL_READER_H

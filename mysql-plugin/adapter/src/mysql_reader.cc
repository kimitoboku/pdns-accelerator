#include "mysql_reader.h"

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <set>
#include <thread>
#include <utility>
#include <vector>

#include "my_inttypes.h"
#include "sql/field.h"
#include "sql/handler.h"
#include "sql/key.h"
#include "sql/query_options.h"
#include "sql/sql_base.h"
#include "sql/sql_class.h"
#include "sql/sql_lex.h"
#include "sql/sql_thd_internal_api.h"
#include "sql/table.h"
#include "sql/transaction.h"

#include "resolver.h"
#include "wire.h"

namespace pdns_handler {
namespace {

bool deadline_expired(std::chrono::steady_clock::time_point deadline) {
  return std::chrono::steady_clock::now() >= deadline;
}

Field *find_field(TABLE *table, const char *name) {
  for (uint i = 0; i < table->s->fields; ++i) {
    if (std::strcmp(table->field[i]->field_name, name) == 0) {
      return table->field[i];
    }
  }
  return nullptr;
}

bool field_string(Field *field, std::string &out, std::string &error) {
  if (field->is_null()) {
    error = "unexpected NULL field";
    return false;
  }
  String buffer;
  String *value = field->val_str(&buffer);
  if (value == nullptr) {
    error = "field conversion failed";
    return false;
  }
  out.assign(value->ptr(), value->length());
  return true;
}

bool read_domains(TABLE *table, std::vector<ZoneRow> &out, std::string &error) {
  Field *id_field = find_field(table, "id");
  Field *name_field = find_field(table, "name");
  if (id_field == nullptr || name_field == nullptr) {
    error = "domains schema mismatch";
    return false;
  }
  table->use_all_columns();
  int err = table->file->ha_rnd_init(true);
  if (err != 0) {
    error = "domains scan failed to start";
    return false;
  }
  while ((err = table->file->ha_rnd_next(table->record[0])) == 0) {
    ZoneRow row;
    row.id = id_field->val_int();
    if (!field_string(name_field, row.name, error)) {
      table->file->ha_rnd_end();
      return false;
    }
    out.push_back(std::move(row));
  }
  int end_err = table->file->ha_rnd_end();
  if (err != HA_ERR_END_OF_FILE || end_err != 0) {
    error = "domains scan failed";
    return false;
  }
  return true;
}

int find_index(TABLE *table, const char *name) {
  for (uint i = 0; i < table->s->keys; ++i) {
    if (std::strcmp(table->key_info[i].name, name) == 0) return static_cast<int>(i);
  }
  return -1;
}

bool store_name_field(Field *field, const std::string &text, std::string &error) {
  field->set_notnull();
  if (field->store(text.data(), text.size(), field->charset()) != TYPE_OK) {
    error = "failed to encode name key";
    return false;
  }
  return true;
}

bool read_record_row(const Field *name_field, const Field *type_field,
                     const Field *content_field, const Field *ttl_field,
                     const Field *prio_field, const Field *disabled_field,
                     const Field *auth_field, RecordRow &row,
                     std::string &error) {
  if (!field_string(const_cast<Field *>(name_field), row.name, error)) {
    return false;
  }
  row.type_null = type_field->is_null();
  if (!row.type_null &&
      !field_string(const_cast<Field *>(type_field), row.type, error)) {
    return false;
  }
  if (content_field->is_null()) {
    if (!row.type_null) {
      error = "NULL content for typed record";
      return false;
    }
  } else if (!field_string(const_cast<Field *>(content_field), row.content,
                           error)) {
    return false;
  }
  if (ttl_field->is_null()) {
    error = "NULL TTL";
    return false;
  }
  row.ttl = ttl_field->val_int();
  row.prio = prio_field->is_null() ? 0 : prio_field->val_int();
  row.disabled = !disabled_field->is_null() && disabled_field->val_int() != 0;
  row.auth = auth_field->is_null() || auth_field->val_int() != 0;
  return true;
}

bool read_zone_records(TABLE *table, int64_t domain_id,
                       std::vector<RecordRow> &out, QueryStats &stats,
                       std::string &error) {
  Field *domain_field = find_field(table, "domain_id");
  Field *name_field = find_field(table, "name");
  Field *type_field = find_field(table, "type");
  Field *content_field = find_field(table, "content");
  Field *ttl_field = find_field(table, "ttl");
  Field *prio_field = find_field(table, "prio");
  Field *disabled_field = find_field(table, "disabled");
  Field *auth_field = find_field(table, "auth");
  if (domain_field == nullptr || name_field == nullptr ||
      type_field == nullptr || content_field == nullptr ||
      ttl_field == nullptr || prio_field == nullptr ||
      disabled_field == nullptr || auth_field == nullptr) {
    error = "records schema mismatch";
    return false;
  }

  int index = find_index(table, "domain_id");
  if (index < 0) {
    error = "records.domain_id index missing";
    return false;
  }
  KEY *key_info = table->key_info + index;
  if (key_info->user_defined_key_parts < 1) {
    error = "invalid domain_id index";
    return false;
  }

  table->use_all_columns();
  domain_field->set_notnull();
  if (domain_field->store(domain_id, false) != TYPE_OK) {
    error = "failed to encode domain_id key";
    return false;
  }
  std::vector<uint8_t> key(key_info->key_length);
  uint prefix_len = key_info->key_part[0].store_length;
  key_copy(key.data(), table->record[0], key_info, prefix_len);

  int err = table->file->ha_index_init(index, false);
  if (err != 0) {
    error = "records index init failed";
    return false;
  }
  err = table->file->ha_index_read_map(table->record[0], key.data(), 1,
                                       HA_READ_KEY_EXACT);
  while (err == 0) {
    ++stats.rows_scanned;
    RecordRow row;
    if (!read_record_row(name_field, type_field, content_field, ttl_field,
                         prio_field, disabled_field, auth_field, row, error)) {
      table->file->ha_index_end();
      return false;
    }
    out.push_back(std::move(row));
    err = table->file->ha_index_next_same(table->record[0], key.data(),
                                          prefix_len);
  }
  int end_err = table->file->ha_index_end();
  if ((err != HA_ERR_END_OF_FILE && err != HA_ERR_KEY_NOT_FOUND) ||
      end_err != 0) {
    error = "records index scan failed";
    return false;
  }
  return true;
}

bool is_dnssec_type(uint16_t rtype) {
  return rtype == kTypeRrsig || rtype == kTypeNsec || rtype == kTypeNsec3 ||
         rtype == kTypeNsec3param || rtype == kTypeDnskey || rtype == kTypeDs;
}

bool is_signed_apex_type(uint16_t rtype) {
  return rtype == kTypeRrsig || rtype == kTypeNsec || rtype == kTypeNsec3 ||
         rtype == kTypeNsec3param || rtype == kTypeDnskey;
}

bool read_dnssec_records(TABLE *table, int64_t domain_id,
                         std::vector<RecordRow> &out, QueryStats &stats,
                         std::string &error) {
  Field *domain_field = find_field(table, "domain_id");
  Field *name_field = find_field(table, "name");
  Field *type_field = find_field(table, "type");
  Field *content_field = find_field(table, "content");
  Field *ttl_field = find_field(table, "ttl");
  Field *prio_field = find_field(table, "prio");
  Field *disabled_field = find_field(table, "disabled");
  Field *auth_field = find_field(table, "auth");
  if (domain_field == nullptr || name_field == nullptr ||
      type_field == nullptr || content_field == nullptr ||
      ttl_field == nullptr || prio_field == nullptr ||
      disabled_field == nullptr || auth_field == nullptr) {
    error = "records schema mismatch";
    return false;
  }

  int index = find_index(table, "domain_id");
  if (index < 0) {
    error = "records.domain_id index missing";
    return false;
  }
  KEY *key_info = table->key_info + index;
  if (key_info->user_defined_key_parts < 1) {
    error = "invalid domain_id index";
    return false;
  }

  table->use_all_columns();
  domain_field->set_notnull();
  if (domain_field->store(domain_id, false) != TYPE_OK) {
    error = "failed to encode domain_id key";
    return false;
  }
  std::vector<uint8_t> key(key_info->key_length);
  uint prefix_len = key_info->key_part[0].store_length;
  key_copy(key.data(), table->record[0], key_info, prefix_len);

  int err = table->file->ha_index_init(index, false);
  if (err != 0) {
    error = "DNSSEC index init failed";
    return false;
  }
  size_t kept = 0;
  err = table->file->ha_index_read_map(table->record[0], key.data(), 1,
                                       HA_READ_KEY_EXACT);
  while (err == 0) {
    ++stats.rows_scanned;
    bool keep = false;
    if (!type_field->is_null()) {
      std::string type;
      if (!field_string(type_field, type, error)) {
        table->file->ha_index_end();
        return false;
      }
      auto rtype = parse_rtype(type);
      keep = rtype.has_value() && is_dnssec_type(*rtype);
      keep = keep &&
             (disabled_field->is_null() || disabled_field->val_int() == 0);
    }
    if (keep) {
      if (++kept > kMaxZoneRows) {
        table->file->ha_index_end();
        error = "DNSSEC rows exceed bound";
        return false;
      }
      if (domain_field->val_int() != domain_id) {
        err = table->file->ha_index_next_same(table->record[0], key.data(),
                                              prefix_len);
        continue;
      }
      RecordRow row;
      if (!read_record_row(name_field, type_field, content_field, ttl_field,
                           prio_field, disabled_field, auth_field, row,
                           error)) {
        table->file->ha_index_end();
        return false;
      }
      out.push_back(std::move(row));
    }
    err = table->file->ha_index_next_same(table->record[0], key.data(),
                                          prefix_len);
  }
  int end_err = table->file->ha_index_end();
  if ((err != HA_ERR_END_OF_FILE && err != HA_ERR_KEY_NOT_FOUND) ||
      end_err != 0) {
    error = "DNSSEC index scan failed";
    return false;
  }
  return true;
}

bool read_zone_candidates(TABLE *table, const Name &qname,
                          std::vector<ZoneRow> &out, QueryStats &stats,
                          std::string &error) {
  Field *id_field = find_field(table, "id");
  Field *name_field = find_field(table, "name");
  int index = find_index(table, "name_index");
  if (id_field == nullptr || name_field == nullptr) {
    error = "domains schema mismatch";
    return false;
  }
  if (index < 0) {
    stats.zone_fallback_scan = true;
    if (!read_domains(table, out, error)) return false;
    stats.rows_scanned += static_cast<uint32_t>(out.size());
    return true;
  }
  KEY *key_info = table->key_info + index;
  if (key_info->user_defined_key_parts < 1) {
    error = "invalid domains.name index";
    return false;
  }

  table->use_all_columns();
  std::vector<uint8_t> key(key_info->key_length);
  uint prefix_len = key_info->key_part[0].store_length;
  int err = table->file->ha_index_init(index, false);
  if (err != 0) {
    error = "domains index init failed";
    return false;
  }
  for (const auto &suffix : name_suffixes(qname)) {
    if (!store_name_field(name_field, name_to_db(suffix), error)) {
      table->file->ha_index_end();
      return false;
    }
    key_copy(key.data(), table->record[0], key_info, prefix_len);
    ++stats.zone_index_seeks;
    err = table->file->ha_index_read_map(table->record[0], key.data(), 1,
                                         HA_READ_KEY_EXACT);
    while (err == 0) {
      ++stats.rows_scanned;
      ZoneRow row;
      row.id = id_field->val_int();
      if (!field_string(name_field, row.name, error)) {
        table->file->ha_index_end();
        return false;
      }
      out.push_back(std::move(row));
      err = table->file->ha_index_next_same(table->record[0], key.data(),
                                            prefix_len);
    }
    if (err != HA_ERR_END_OF_FILE && err != HA_ERR_KEY_NOT_FOUND) {
      error = "domains index seek failed";
      table->file->ha_index_end();
      return false;
    }
  }
  int end_err = table->file->ha_index_end();
  if (end_err != 0) {
    error = "domains index close failed";
    return false;
  }
  return true;
}

bool read_named_records(TABLE *table, int64_t domain_id,
                        const std::vector<Name> &names,
                        std::vector<RecordRow> &out, std::set<Name> &present,
                        QueryStats &stats, std::string &error) {
  Field *domain_field = find_field(table, "domain_id");
  Field *name_field = find_field(table, "name");
  Field *type_field = find_field(table, "type");
  Field *content_field = find_field(table, "content");
  Field *ttl_field = find_field(table, "ttl");
  Field *prio_field = find_field(table, "prio");
  Field *disabled_field = find_field(table, "disabled");
  Field *auth_field = find_field(table, "auth");
  int index = find_index(table, "nametype_index");
  if (domain_field == nullptr || name_field == nullptr ||
      type_field == nullptr || content_field == nullptr ||
      ttl_field == nullptr || prio_field == nullptr ||
      disabled_field == nullptr || auth_field == nullptr) {
    error = "records schema mismatch";
    return false;
  }
  if (index < 0) {
    error = "records.nametype_index missing";
    return false;
  }
  KEY *key_info = table->key_info + index;
  if (key_info->user_defined_key_parts < 1) {
    error = "invalid nametype index";
    return false;
  }

  table->use_all_columns();
  std::vector<uint8_t> key(key_info->key_length);
  uint prefix_len = key_info->key_part[0].store_length;
  int err = table->file->ha_index_init(index, false);
  if (err != 0) {
    error = "records name index init failed";
    return false;
  }
  for (const auto &name : names) {
    if (!store_name_field(name_field, name_to_db(name), error)) {
      table->file->ha_index_end();
      return false;
    }
    key_copy(key.data(), table->record[0], key_info, prefix_len);
    ++stats.record_index_seeks;
    err = table->file->ha_index_read_map(table->record[0], key.data(), 1,
                                         HA_READ_KEY_EXACT);
    while (err == 0) {
      ++stats.rows_scanned;
      if (domain_field->val_int() == domain_id) {
        RecordRow row;
        if (!read_record_row(name_field, type_field, content_field, ttl_field,
                             prio_field, disabled_field, auth_field, row,
                             error)) {
          table->file->ha_index_end();
          return false;
        }
        if (!row.disabled) present.insert(name);
        out.push_back(std::move(row));
      }
      err = table->file->ha_index_next_same(table->record[0], key.data(),
                                            prefix_len);
    }
    if (err != HA_ERR_END_OF_FILE && err != HA_ERR_KEY_NOT_FOUND) {
      error = "records name index seek failed";
      table->file->ha_index_end();
      return false;
    }
  }
  int end_err = table->file->ha_index_end();
  if (end_err != 0) {
    error = "records name index close failed";
    return false;
  }
  return true;
}

bool has_descendant_indexed(TABLE *table, int64_t domain_id,
                            const std::string &db_name, QueryStats &stats,
                            bool &found, std::string &error) {
  Field *domain_field = find_field(table, "domain_id");
  Field *reversed_field = find_field(table, "name_reversed");
  Field *disabled_field = find_field(table, "disabled");
  int index = find_index(table, "domain_id_name_reversed");
  if (domain_field == nullptr || reversed_field == nullptr ||
      disabled_field == nullptr || index < 0) {
    return false;
  }
  KEY *key_info = table->key_info + index;
  if (key_info->user_defined_key_parts < 2 ||
      key_info->key_part[0].field != domain_field ||
      key_info->key_part[1].field != reversed_field) {
    return false;
  }

  std::string prefix = reverse_text(db_name);
  if (!prefix.empty()) prefix.push_back('.');

  table->use_all_columns();
  domain_field->set_notnull();
  if (domain_field->store(domain_id, false) != TYPE_OK) {
    error = "failed to encode domain_id key";
    return false;
  }
  if (!store_name_field(reversed_field, prefix, error)) return false;

  std::vector<uint8_t> key(key_info->key_length);
  key_copy(key.data(), table->record[0], key_info, key_info->key_length);

  int err = table->file->ha_index_init(index, false);
  if (err != 0) {
    error = "records reverse-name index init failed";
    return false;
  }
  ++stats.suffix_index_seeks;
  err = table->file->ha_index_read_map(table->record[0], key.data(), 2,
                                       HA_READ_KEY_OR_NEXT);
  while (err == 0) {
    ++stats.rows_scanned;
    if (domain_field->val_int() != domain_id) break;
    if (!reversed_field->is_null()) {
      std::string reversed;
      if (!field_string(reversed_field, reversed, error)) {
        table->file->ha_index_end();
        return false;
      }
      if (reversed.compare(0, prefix.size(), prefix) != 0) break;
      if (disabled_field->is_null() || disabled_field->val_int() == 0) {
        found = true;
        break;
      }
    }
    err = table->file->ha_index_next(table->record[0]);
  }
  int end_err = table->file->ha_index_end();
  if (err != 0 && err != HA_ERR_END_OF_FILE && err != HA_ERR_KEY_NOT_FOUND) {
    error = "descendant reverse-name index scan failed";
    return false;
  }
  if (end_err != 0) {
    error = "descendant reverse-name index close failed";
    return false;
  }
  return true;
}

bool has_descendant(TABLE *table, int64_t domain_id, const Name &name,
                    QueryStats &stats, bool &found, std::string &error) {
  Field *domain_field = find_field(table, "domain_id");
  Field *name_field = find_field(table, "name");
  Field *disabled_field = find_field(table, "disabled");
  int index = find_index(table, "domain_id");
  found = false;
  if (domain_field == nullptr || name_field == nullptr ||
      disabled_field == nullptr) {
    error = "records schema mismatch";
    return false;
  }
  std::string db_name = name_to_db(name);
  if (!db_name.empty() &&
      has_descendant_indexed(table, domain_id, db_name, stats, found, error)) {
    return true;
  }
  if (!error.empty()) return false;
  stats.descendant_fallback_scan = true;
  if (index < 0) {
    error = "records.domain_id index missing";
    return false;
  }
  KEY *key_info = table->key_info + index;
  if (key_info->user_defined_key_parts < 1) {
    error = "invalid domain_id index";
    return false;
  }

  table->use_all_columns();
  domain_field->set_notnull();
  if (domain_field->store(domain_id, false) != TYPE_OK) {
    error = "failed to encode domain_id key";
    return false;
  }
  std::vector<uint8_t> key(key_info->key_length);
  uint prefix_len = key_info->key_part[0].store_length;
  key_copy(key.data(), table->record[0], key_info, prefix_len);

  int err = table->file->ha_index_init(index, false);
  if (err != 0) {
    error = "records index init failed";
    return false;
  }
  err = table->file->ha_index_read_map(table->record[0], key.data(), 1,
                                       HA_READ_KEY_EXACT);
  while (err == 0) {
    ++stats.rows_scanned;
    if (!disabled_field->is_null() && disabled_field->val_int() != 0) {
      err = table->file->ha_index_next_same(table->record[0], key.data(),
                                            prefix_len);
      continue;
    }
    std::string owner_text;
    if (!field_string(name_field, owner_text, error)) {
      table->file->ha_index_end();
      return false;
    }
    Name owner;
    if (!parse_db_name(owner_text, owner, error)) {
      table->file->ha_index_end();
      return false;
    }
    if (owner != name && name_ends_with(owner, name)) {
      found = true;
      break;
    }
    err = table->file->ha_index_next_same(table->record[0], key.data(),
                                          prefix_len);
  }
  int end_err = table->file->ha_index_end();
  if (!found && err != HA_ERR_END_OF_FILE && err != HA_ERR_KEY_NOT_FOUND) {
    error = "descendant check failed";
    return false;
  }
  if (end_err != 0) {
    error = "descendant check close failed";
    return false;
  }
  return true;
}

bool read_candidate_records(TABLE *table, int64_t domain_id, const Name &apex,
                            const Name &qname, std::vector<RecordRow> &out,
                            QueryStats &stats, std::string &error) {
  if (find_index(table, "nametype_index") < 0) {
    stats.record_fallback_scan = true;
    return read_zone_records(table, domain_id, out, stats, error);
  }

  std::set<Name> present;
  if (!read_named_records(table, domain_id, candidate_names(apex, qname), out,
                          present, stats, error)) {
    return false;
  }

  // PowerDNS rectification normally writes explicit type=NULL ENT rows. Check
  // the nearest absent ancestor only when it is missing, so an unrectified zone
  // cannot produce a false NXDOMAIN. This is a bounded safe fallback.
  for (const auto &suffix : name_suffixes(qname)) {
    if (!name_ends_with(suffix, apex)) break;
    if (present.find(suffix) != present.end()) break;
    ++stats.descendant_checks;
    bool found = false;
    if (!has_descendant(table, domain_id, suffix, stats, found, error)) {
      return false;
    }
    if (found) {
      RecordRow ent;
      ent.name = name_to_db(suffix);
      ent.type_null = true;
      ent.ttl = 0;
      ent.disabled = false;
      ent.auth = false;
      out.push_back(std::move(ent));
      present.insert(suffix);
      break;
    }
  }

  std::set<Name> glue_names;
  for (const auto &row : out) {
    if (row.disabled || row.type_null) continue;
    auto rtype = parse_rtype(row.type);
    if (!rtype.has_value() || *rtype != kTypeNs) continue;
    Name owner;
    if (!parse_db_name(row.name, owner, error)) return false;
    if (owner == apex) continue;
    Rdata ns;
    if (!parse_rdata(kTypeNs, row.content, apex, ns, error)) return false;
    auto target = rdata_name(ns);
    if (!target.has_value() || !name_ends_with(*target, owner) ||
        !name_ends_with(*target, apex)) {
      continue;
    }
    if (present.find(*target) == present.end()) glue_names.insert(*target);
  }
  if (!glue_names.empty()) {
    std::vector<Name> names(glue_names.begin(), glue_names.end());
    if (!read_named_records(table, domain_id, names, out, present, stats,
                            error)) {
      return false;
    }
  }
  return true;
}

class QueryGuard {
 public:
  explicit QueryGuard(THD *thd) : thd_(thd) {}
  ~QueryGuard() { finish(false); }

  QueryGuard(const QueryGuard &) = delete;
  QueryGuard &operator=(const QueryGuard &) = delete;

  bool begin(std::string &error) {
    thd_->variables.option_bits &= ~OPTION_BIN_LOG;
    thd_->set_skip_readonly_check();
    thd_->variables.transaction_isolation = ISO_REPEATABLE_READ;
    thd_->tx_isolation = ISO_REPEATABLE_READ;
    if (trans_begin(thd_, MYSQL_START_TRANS_OPT_READ_ONLY |
                               MYSQL_START_TRANS_OPT_WITH_CONS_SNAPSHOT)) {
      error = "failed to start consistent snapshot";
      return false;
    }
    active_ = true;
    return true;
  }

  bool commit(std::string &error) {
    if (!active_) return true;
    bool failed = trans_commit_stmt(thd_, true);
    if (trans_commit(thd_, true)) failed = true;
    active_ = false;
    finish(true);
    if (failed) {
      error = "failed to commit read transaction";
      return false;
    }
    return true;
  }

 private:
  void finish(bool success) {
    if (active_) {
      if (success) {
        trans_commit_stmt(thd_, true);
        trans_commit(thd_, true);
      } else {
        trans_rollback_stmt(thd_);
        trans_rollback(thd_);
      }
      active_ = false;
    }
    if (!closed_) {
      close_thread_tables(thd_);
      closed_ = true;
    }
    thd_->mdl_context.release_transactional_locks();
  }

  THD *thd_;
  bool active_{false};
  bool closed_{false};
};

}  // namespace

struct MysqlWorker::Impl {
  explicit Impl(std::string database) : db(std::move(database)) {}

  std::string db;
  THD *thd{nullptr};
  int snapshot_test_delay_ms{0};
};

MysqlWorker::MysqlWorker(std::string database)
    : impl_(std::make_unique<Impl>(std::move(database))) {}

MysqlWorker::~MysqlWorker() {
  if (impl_ != nullptr && impl_->thd != nullptr) {
    destroy_internal_thd(impl_->thd);
    impl_->thd = nullptr;
  }
}

bool MysqlWorker::init(std::string &error) {
  impl_->thd = create_internal_thd();
  if (impl_->thd == nullptr) {
    error = "failed to create worker THD";
    return false;
  }
  impl_->thd->variables.transaction_isolation = ISO_REPEATABLE_READ;
  impl_->thd->tx_isolation = ISO_REPEATABLE_READ;
  if (const char *delay = std::getenv("PDNS_HANDLER_TEST_DELAY_AFTER_DOMAINS_MS");
      delay != nullptr) {
    char *end = nullptr;
    long value = std::strtol(delay, &end, 10);
    if (end != delay && value > 0 && value < 60000) {
      impl_->snapshot_test_delay_ms = static_cast<int>(value);
    }
  }
  return true;
}

bool MysqlWorker::resolve(const ResolveRequest &request,
                          std::chrono::steady_clock::time_point deadline,
                          ResolutionContext &out, Status &status,
                          QueryStats &stats, std::string &error) {
  status = Status::kOk;
  out = ResolutionContext{};
  stats = QueryStats{};
  if (impl_->thd == nullptr) {
    status = Status::kInternal;
    error = "worker THD is not initialized";
    return false;
  }
  if (deadline_expired(deadline)) {
    status = Status::kDeadline;
    error = "deadline exceeded before query";
    return true;
  }

  Name qname;
  if (!parse_wire_name(request.qname.wire.data(), request.qname.wire.size(),
                       qname, error)) {
    status = Status::kInvalid;
    error = "invalid qname";
    return false;
  }

  QueryGuard guard(impl_->thd);
  if (!guard.begin(error)) {
    status = Status::kInternal;
    return false;
  }
  // InnoDB chooses a locking read for non-SELECT sql_command values. The
  // handler path must be a non-locking consistent read.
  impl_->thd->lex->sql_command = SQLCOM_SELECT;

  const std::string &db = impl_->db;
  Table_ref tables[2];
  tables[0] = Table_ref(db.c_str(), db.size(), "domains", std::strlen("domains"),
                        "domains", TL_READ);
  tables[1] = Table_ref(db.c_str(), db.size(), "records", std::strlen("records"),
                        "records", TL_READ);
  tables[0].next_local = &tables[1];
  tables[0].next_global = &tables[1];
  tables[1].next_local = nullptr;
  tables[1].next_global = nullptr;

  uint flags = MYSQL_OPEN_IGNORE_GLOBAL_READ_LOCK |
               MYSQL_LOCK_IGNORE_GLOBAL_READ_ONLY | MYSQL_OPEN_IGNORE_FLUSH |
               MYSQL_LOCK_IGNORE_TIMEOUT;
  if (open_and_lock_tables(impl_->thd, tables, flags)) {
    status = Status::kSchemaMismatch;
    error = "failed to open PowerDNS tables";
    return false;
  }
  if (tables[0].table == nullptr || tables[1].table == nullptr) {
    status = Status::kSchemaMismatch;
    error = "PowerDNS table missing";
    return false;
  }

  std::vector<ZoneRow> zones;
  if (!read_zone_candidates(tables[0].table, qname, zones, stats, error)) {
    status = Status::kSchemaMismatch;
    return false;
  }
  if (deadline_expired(deadline)) {
    status = Status::kDeadline;
    error = "deadline exceeded after domains";
    return true;
  }

  ZoneRow zone;
  bool found = false;
  if (!select_zone(zones, request, zone, found, error)) {
    status = Status::kSchemaMismatch;
    return false;
  }
  if (!found) {
    out.authoritative = false;
    status = Status::kNotAuthoritative;
    if (!guard.commit(error)) {
      status = Status::kInternal;
      return false;
    }
    return true;
  }

  Name apex;
  if (!parse_db_name(zone.name, apex, error)) {
    status = Status::kSchemaMismatch;
    return false;
  }

  if (impl_->snapshot_test_delay_ms > 0) {
    std::this_thread::sleep_for(
        std::chrono::milliseconds(impl_->snapshot_test_delay_ms));
  }

  std::vector<RecordRow> rows;
  if (!read_candidate_records(tables[1].table, zone.id, apex, qname, rows,
                              stats, error)) {
    status = Status::kSchemaMismatch;
    return false;
  }
  if (deadline_expired(deadline)) {
    status = Status::kDeadline;
    error = "deadline exceeded after records";
    return true;
  }

  bool signed_apex = false;
  for (const auto &row : rows) {
    if (row.disabled || row.type_null) continue;
    auto rtype = parse_rtype(row.type);
    if (!rtype.has_value() || !is_signed_apex_type(*rtype)) continue;
    Name owner;
    if (!parse_db_name(row.name, owner, error)) {
      status = Status::kSchemaMismatch;
      return false;
    }
    if (owner == apex) {
      signed_apex = true;
      break;
    }
  }

  std::vector<RecordRow> dnssec_rows;
  if (signed_apex) {
    if (!read_dnssec_records(tables[1].table, zone.id, dnssec_rows, stats,
                             error)) {
      status = Status::kSchemaMismatch;
      return false;
    }
    if (deadline_expired(deadline)) {
      status = Status::kDeadline;
      error = "deadline exceeded after DNSSEC records";
      return true;
    }
  }

  status = Status::kOk;
  if (!resolve_records(zone, rows, dnssec_rows, request, out, status, error)) {
    if (status == Status::kOk) status = Status::kInternal;
    return false;
  }
  if (status == Status::kNotAuthoritative) {
    out.authoritative = false;
    if (!guard.commit(error)) {
      status = Status::kInternal;
      return false;
    }
    return true;
  }
  if (status != Status::kOk) return false;
  if (!guard.commit(error)) {
    status = Status::kInternal;
    return false;
  }
  return true;
}

}  // namespace pdns_handler

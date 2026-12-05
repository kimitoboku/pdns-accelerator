#include <mysql/plugin.h>
#include <mysql_version.h>

#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "mysql_reader.h"
#include "protocol.h"

namespace {

void log_msg(const char *format, ...) __attribute__((format(printf, 1, 2)));

void log_msg(const char *format, ...) {
  std::fprintf(stderr, "pdns-handler: ");
  va_list args;
  va_start(args, format);
  std::vfprintf(stderr, format, args);
  va_end(args);
  std::fprintf(stderr, "\n");
}

int env_int(const char *name, int fallback, int minimum, int maximum) {
  const char *value = std::getenv(name);
  if (value == nullptr || *value == '\0') return fallback;
  char *end = nullptr;
  long parsed = std::strtol(value, &end, 10);
  if (end == value || *end != '\0') return fallback;
  if (parsed < minimum) return minimum;
  if (parsed > maximum) return maximum;
  return static_cast<int>(parsed);
}

std::string env_string(const char *name, const char *fallback) {
  const char *value = std::getenv(name);
  return value == nullptr || *value == '\0' ? std::string(fallback)
                                            : std::string(value);
}

struct Config {
  std::string socket_path;
  std::string database;
  int workers{8};
  int connections{32};
  int resolve_queue{256};
  int accept_queue{128};
  int stats_interval{0};
};

Config load_config() {
  Config config;
  config.socket_path =
      env_string("PDNS_HANDLER_SOCKET", "/run/pdns/handler.sock");
  config.database = env_string("PDNS_HANDLER_DB", "pdns");
  config.workers = env_int("PDNS_HANDLER_WORKERS", 8, 1, 64);
  config.connections = env_int("PDNS_HANDLER_CONNECTIONS", 32, 1, 256);
  config.resolve_queue = env_int("PDNS_HANDLER_QUEUE", 256, 1, 4096);
  config.accept_queue = env_int("PDNS_HANDLER_ACCEPT_QUEUE", 128, 1, 1024);
  config.stats_interval =
      env_int("PDNS_HANDLER_STATS_INTERVAL", 0, 0, 1000000000);
  return config;
}

bool set_timeouts(int fd) {
  struct timeval timeout {};
  timeout.tv_sec = 5;
  timeout.tv_usec = 0;
  return setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0;
}

bool read_exact(int fd, uint8_t *data, size_t len) {
  size_t offset = 0;
  while (offset < len) {
    ssize_t count = recv(fd, data + offset, len - offset, 0);
    if (count == 0) return false;
    if (count < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    offset += static_cast<size_t>(count);
  }
  return true;
}

bool write_all(int fd, const std::vector<uint8_t> &data) {
  size_t offset = 0;
  while (offset < data.size()) {
    ssize_t count = send(fd, data.data() + offset, data.size() - offset,
                         MSG_NOSIGNAL);
    if (count < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    offset += static_cast<size_t>(count);
  }
  return true;
}

bool read_frame(int fd, pdns_handler::Opcode &opcode, uint64_t &request_id,
                std::vector<uint8_t> &payload) {
  uint8_t header[pdns_handler::kHeaderLen];
  if (!read_exact(fd, header, sizeof(header))) return false;
  uint32_t magic = (static_cast<uint32_t>(header[0]) << 24) |
                   (static_cast<uint32_t>(header[1]) << 16) |
                   (static_cast<uint32_t>(header[2]) << 8) |
                   static_cast<uint32_t>(header[3]);
  uint16_t version = static_cast<uint16_t>((header[4] << 8) | header[5]);
  uint16_t raw_opcode = static_cast<uint16_t>((header[6] << 8) | header[7]);
  uint64_t id = 0;
  for (int i = 8; i < 16; ++i) id = (id << 8) | header[i];
  uint32_t payload_len = (static_cast<uint32_t>(header[16]) << 24) |
                         (static_cast<uint32_t>(header[17]) << 16) |
                         (static_cast<uint32_t>(header[18]) << 8) |
                         static_cast<uint32_t>(header[19]);
  if (magic != pdns_handler::kMagic || version != pdns_handler::kVersion) {
    return false;
  }
  if (raw_opcode < 1 || raw_opcode > 3) return false;
  if (payload_len > pdns_handler::kMaxRequest) return false;
  std::vector<uint8_t> frame;
  frame.reserve(pdns_handler::kHeaderLen + payload_len);
  frame.insert(frame.end(), header, header + sizeof(header));
  payload.resize(payload_len);
  if (payload_len > 0 && !read_exact(fd, payload.data(), payload_len)) {
    return false;
  }
  frame.insert(frame.end(), payload.begin(), payload.end());
  pdns_handler::Frame decoded;
  std::string error;
  if (!pdns_handler::decode_frame(frame.data(), frame.size(),
                                  pdns_handler::kMaxRequest, decoded, error)) {
    return false;
  }
  opcode = decoded.opcode;
  request_id = decoded.request_id;
  payload = std::move(decoded.payload);
  return true;
}

struct Request {
  uint64_t request_id{0};
  std::vector<uint8_t> payload;
  std::chrono::steady_clock::time_point received;
  std::mutex mutex;
  std::condition_variable condition;
  bool done{false};
  std::vector<uint8_t> response;
};

class Server {
 public:
  explicit Server(Config config) : config_(std::move(config)) {}
  ~Server() { stop(); }

  bool start(std::string &error) {
    if (!bind_socket(error)) return false;

    worker_threads_.reserve(config_.workers);
    for (int i = 0; i < config_.workers; ++i) {
      worker_threads_.emplace_back([this] { worker_loop(); });
    }
    bool failed = false;
    std::string failure;
    {
      std::unique_lock<std::mutex> lock(worker_mutex_);
      worker_condition_.wait(lock, [this] {
        return worker_fail_ || worker_ready_ == config_.workers;
      });
      failed = worker_fail_;
      failure = worker_error_;
    }
    if (failed) {
      error = failure;
      stop();
      return false;
    }

    connection_threads_.reserve(config_.connections);
    for (int i = 0; i < config_.connections; ++i) {
      connection_threads_.emplace_back([this] { connection_loop(); });
    }
    accept_thread_ = std::thread([this] { accept_loop(); });
    log_msg("listening on %s (workers=%d connections=%d queue=%d stats=%d)",
            config_.socket_path.c_str(), config_.workers, config_.connections,
            config_.resolve_queue, config_.stats_interval);
    return true;
  }

  void stop() {
    bool expected = false;
    if (!stop_.compare_exchange_strong(expected, true)) return;

    if (listen_fd_ >= 0) {
      shutdown(listen_fd_, SHUT_RDWR);
      close(listen_fd_);
      listen_fd_ = -1;
    }
    {
      std::lock_guard<std::mutex> lock(clients_mutex_);
      for (int fd : clients_) shutdown(fd, SHUT_RDWR);
    }
    {
      std::lock_guard<std::mutex> lock(connection_mutex_);
      connection_condition_.notify_all();
    }
    {
      std::lock_guard<std::mutex> lock(request_mutex_);
      request_condition_.notify_all();
    }
    {
      std::lock_guard<std::mutex> lock(worker_mutex_);
      worker_condition_.notify_all();
    }

    if (accept_thread_.joinable()) accept_thread_.join();
    for (auto &thread : connection_threads_) {
      if (thread.joinable()) thread.join();
    }
    for (auto &thread : worker_threads_) {
      if (thread.joinable()) thread.join();
    }
    connection_threads_.clear();
    worker_threads_.clear();
    if (config_.stats_interval > 0) log_stats();
    {
      std::lock_guard<std::mutex> lock(connection_mutex_);
      while (!connection_queue_.empty()) {
        close(connection_queue_.front());
        connection_queue_.pop_front();
      }
    }
    unlink(config_.socket_path.c_str());
  }

 private:
  bool bind_socket(std::string &error) {
    listen_fd_ = socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd_ < 0) {
      error = "failed to create handler socket";
      return false;
    }
    sockaddr_un address {};
    address.sun_family = AF_UNIX;
    if (config_.socket_path.size() >= sizeof(address.sun_path)) {
      error = "handler socket path is too long";
      return false;
    }
    std::memcpy(address.sun_path, config_.socket_path.c_str(),
                config_.socket_path.size() + 1);
    unlink(config_.socket_path.c_str());
    if (bind(listen_fd_, reinterpret_cast<sockaddr *>(&address),
             sizeof(address)) != 0) {
      error = "failed to bind handler socket";
      return false;
    }
    chmod(config_.socket_path.c_str(), 0660);
    if (listen(listen_fd_, config_.accept_queue) != 0) {
      error = "failed to listen on handler socket";
      return false;
    }
    return true;
  }

  void accept_loop() {
    while (!stop_.load()) {
      int fd = accept(listen_fd_, nullptr, nullptr);
      if (fd < 0) {
        if (stop_.load()) break;
        if (errno == EINTR) continue;
        continue;
      }
      if (!set_timeouts(fd)) {
        close(fd);
        continue;
      }
      std::unique_lock<std::mutex> lock(connection_mutex_);
      if (connection_queue_.size() >= static_cast<size_t>(config_.accept_queue)) {
        lock.unlock();
        close(fd);
        continue;
      }
      connection_queue_.push_back(fd);
      connection_condition_.notify_one();
    }
  }

  void connection_loop() {
    while (true) {
      int fd = -1;
      {
        std::unique_lock<std::mutex> lock(connection_mutex_);
        connection_condition_.wait(lock, [this] {
          return stop_.load() || !connection_queue_.empty();
        });
        if (connection_queue_.empty()) {
          if (stop_.load()) return;
          continue;
        }
        fd = connection_queue_.front();
        connection_queue_.pop_front();
      }
      {
        std::lock_guard<std::mutex> lock(clients_mutex_);
        clients_.insert(fd);
      }
      serve_connection(fd);
      {
        std::lock_guard<std::mutex> lock(clients_mutex_);
        clients_.erase(fd);
      }
      close(fd);
    }
  }

  void serve_connection(int fd) {
    while (!stop_.load()) {
      pdns_handler::Opcode opcode;
      uint64_t request_id = 0;
      std::vector<uint8_t> payload;
      if (!read_frame(fd, opcode, request_id, payload)) return;

      if (opcode == pdns_handler::Opcode::kHello) {
        if (!payload.empty()) return;
        auto response = pdns_handler::encode_hello_payload();
        std::vector<uint8_t> frame;
        std::string error;
        if (!pdns_handler::encode_frame(pdns_handler::Opcode::kHello,
                                        request_id, response,
                                        pdns_handler::kMaxResponse, frame,
                                        error)) {
          return;
        }
        if (!write_all(fd, frame)) return;
        continue;
      }
      if (opcode == pdns_handler::Opcode::kPing) {
        std::vector<uint8_t> frame;
        std::string error;
        auto response = pdns_handler::encode_ping_payload(payload);
        if (!pdns_handler::encode_frame(pdns_handler::Opcode::kPing,
                                        request_id, response,
                                        pdns_handler::kMaxResponse, frame,
                                        error)) {
          return;
        }
        if (!write_all(fd, frame)) return;
        continue;
      }

      auto request = std::make_shared<Request>();
      request->request_id = request_id;
      request->payload = std::move(payload);
      request->received = std::chrono::steady_clock::now();
      bool overloaded = false;
      {
        std::lock_guard<std::mutex> lock(request_mutex_);
        if (request_queue_.size() >=
            static_cast<size_t>(config_.resolve_queue)) {
          overloaded = true;
        } else {
          request_queue_.push_back(request);
          request_condition_.notify_one();
        }
      }
      if (overloaded) {
        send_status(fd, request_id, pdns_handler::Status::kOverloaded);
        return;
      }

      std::unique_lock<std::mutex> lock(request->mutex);
      while (!request->done && !stop_.load()) {
        request->condition.wait_for(lock, std::chrono::milliseconds(100));
      }
      if (!request->done) return;
      lock.unlock();
      if (!write_all(fd, request->response)) return;
    }
  }

  void send_status(int fd, uint64_t request_id, pdns_handler::Status status) {
    std::vector<uint8_t> payload;
    std::string error;
    if (!pdns_handler::encode_resolve_response(status, nullptr, payload, error)) {
      return;
    }
    std::vector<uint8_t> frame;
    if (!pdns_handler::encode_frame(pdns_handler::Opcode::kResolveContext,
                                    request_id, payload,
                                    pdns_handler::kMaxResponse, frame, error)) {
      return;
    }
    write_all(fd, frame);
  }

  void worker_loop() {
    pdns_handler::MysqlWorker worker(config_.database);
    std::string error;
    if (!worker.init(error)) {
      std::lock_guard<std::mutex> lock(worker_mutex_);
      worker_fail_ = true;
      worker_error_ = error;
      worker_condition_.notify_all();
      return;
    }
    {
      std::lock_guard<std::mutex> lock(worker_mutex_);
      ++worker_ready_;
      worker_condition_.notify_all();
    }

    while (true) {
      std::shared_ptr<Request> request;
      {
        std::unique_lock<std::mutex> lock(request_mutex_);
        request_condition_.wait(lock, [this] {
          return stop_.load() || !request_queue_.empty();
        });
        if (request_queue_.empty()) {
          if (stop_.load()) return;
          continue;
        }
        request = request_queue_.front();
        request_queue_.pop_front();
      }
      process(request, worker);
    }
  }

  void record_stats(const pdns_handler::QueryStats &stats) {
    stat_zone_seeks_.fetch_add(stats.zone_index_seeks,
                               std::memory_order_relaxed);
    stat_record_seeks_.fetch_add(stats.record_index_seeks,
                                 std::memory_order_relaxed);
    stat_rows_scanned_.fetch_add(stats.rows_scanned,
                                 std::memory_order_relaxed);
    stat_descendant_checks_.fetch_add(stats.descendant_checks,
                                      std::memory_order_relaxed);
    stat_suffix_seeks_.fetch_add(stats.suffix_index_seeks,
                                 std::memory_order_relaxed);
    if (stats.zone_fallback_scan) {
      stat_zone_fallbacks_.fetch_add(1, std::memory_order_relaxed);
    }
    if (stats.record_fallback_scan) {
      stat_record_fallbacks_.fetch_add(1, std::memory_order_relaxed);
    }
    if (stats.descendant_fallback_scan) {
      stat_descendant_fallbacks_.fetch_add(1, std::memory_order_relaxed);
    }
    uint64_t requests =
        stat_requests_.fetch_add(1, std::memory_order_relaxed) + 1;
    if (config_.stats_interval > 0 &&
        requests % static_cast<uint64_t>(config_.stats_interval) == 0) {
      log_stats();
    }
  }

  void log_stats() const {
    uint64_t requests = stat_requests_.load(std::memory_order_relaxed);
    uint64_t zone_seeks = stat_zone_seeks_.load(std::memory_order_relaxed);
    uint64_t record_seeks =
        stat_record_seeks_.load(std::memory_order_relaxed);
    uint64_t rows = stat_rows_scanned_.load(std::memory_order_relaxed);
    uint64_t descendants =
        stat_descendant_checks_.load(std::memory_order_relaxed);
    uint64_t suffix_seeks =
        stat_suffix_seeks_.load(std::memory_order_relaxed);
    uint64_t zone_fallbacks =
        stat_zone_fallbacks_.load(std::memory_order_relaxed);
    uint64_t record_fallbacks =
        stat_record_fallbacks_.load(std::memory_order_relaxed);
    uint64_t descendant_fallbacks =
        stat_descendant_fallbacks_.load(std::memory_order_relaxed);
    double divisor = requests == 0 ? 1.0 : static_cast<double>(requests);
    log_msg(
        "stats requests=%llu zone_index_seeks=%llu record_index_seeks=%llu "
        "rows_scanned=%llu descendant_checks=%llu suffix_index_seeks=%llu "
        "zone_fallback_scans=%llu record_fallback_scans=%llu "
        "descendant_fallback_scans=%llu avg_zone_seeks=%.3f "
        "avg_record_seeks=%.3f avg_rows=%.1f",
        static_cast<unsigned long long>(requests),
        static_cast<unsigned long long>(zone_seeks),
        static_cast<unsigned long long>(record_seeks),
        static_cast<unsigned long long>(rows),
        static_cast<unsigned long long>(descendants),
        static_cast<unsigned long long>(suffix_seeks),
        static_cast<unsigned long long>(zone_fallbacks),
        static_cast<unsigned long long>(record_fallbacks),
        static_cast<unsigned long long>(descendant_fallbacks),
        static_cast<double>(zone_seeks) / divisor,
        static_cast<double>(record_seeks) / divisor,
        static_cast<double>(rows) / divisor);
  }

  void process(const std::shared_ptr<Request> &request,
               pdns_handler::MysqlWorker &worker) {
    std::vector<uint8_t> response;
    std::string error;
    pdns_handler::Status status = pdns_handler::Status::kInternal;
    pdns_handler::ResolveRequest decoded;
    if (!pdns_handler::decode_resolve_request(
            request->payload.data(), request->payload.size(), decoded, error)) {
      status = pdns_handler::Status::kInvalid;
    } else if (decoded.qclass != 1) {
      status = pdns_handler::Status::kInvalid;
    } else {
      auto deadline = request->received +
                      std::chrono::milliseconds(decoded.deadline_ms);
      pdns_handler::ResolutionContext context;
      pdns_handler::QueryStats stats;
      if (!worker.resolve(decoded, deadline, context, status, stats, error)) {
        if (status == pdns_handler::Status::kOk) {
          status = pdns_handler::Status::kInternal;
        }
        log_msg("resolve failed: status=%u error=%s",
                static_cast<unsigned>(status), error.c_str());
      }
      record_stats(stats);
      if (status == pdns_handler::Status::kOk) {
        if (!pdns_handler::encode_resolve_response(status, &context, response,
                                                   error)) {
          status = pdns_handler::Status::kInternal;
          response.clear();
        }
      }
    }
    if (status != pdns_handler::Status::kOk) {
      if (!pdns_handler::encode_resolve_response(status, nullptr, response,
                                                 error)) {
        response.clear();
      }
    }
    std::vector<uint8_t> frame;
    if (!pdns_handler::encode_frame(pdns_handler::Opcode::kResolveContext,
                                    request->request_id, response,
                                    pdns_handler::kMaxResponse, frame, error)) {
      response.clear();
      pdns_handler::encode_resolve_response(
          pdns_handler::Status::kInternal, nullptr, response, error);
      pdns_handler::encode_frame(pdns_handler::Opcode::kResolveContext,
                                 request->request_id, response,
                                 pdns_handler::kMaxResponse, frame, error);
    }
    {
      std::lock_guard<std::mutex> lock(request->mutex);
      request->response = std::move(frame);
      request->done = true;
    }
    request->condition.notify_all();
  }

  Config config_;
  int listen_fd_{-1};
  std::atomic<bool> stop_{false};
  std::atomic<uint64_t> stat_requests_{0};
  std::atomic<uint64_t> stat_zone_seeks_{0};
  std::atomic<uint64_t> stat_record_seeks_{0};
  std::atomic<uint64_t> stat_rows_scanned_{0};
  std::atomic<uint64_t> stat_descendant_checks_{0};
  std::atomic<uint64_t> stat_suffix_seeks_{0};
  std::atomic<uint64_t> stat_zone_fallbacks_{0};
  std::atomic<uint64_t> stat_record_fallbacks_{0};
  std::atomic<uint64_t> stat_descendant_fallbacks_{0};

  std::thread accept_thread_;
  std::vector<std::thread> connection_threads_;
  std::vector<std::thread> worker_threads_;

  std::mutex connection_mutex_;
  std::condition_variable connection_condition_;
  std::deque<int> connection_queue_;

  std::mutex request_mutex_;
  std::condition_variable request_condition_;
  std::deque<std::shared_ptr<Request>> request_queue_;

  std::mutex clients_mutex_;
  std::set<int> clients_;

  std::mutex worker_mutex_;
  std::condition_variable worker_condition_;
  int worker_ready_{0};
  bool worker_fail_{false};
  std::string worker_error_;
};

std::unique_ptr<Server> g_server;

int handler_init(void *) {
  std::string error;
  auto server = std::make_unique<Server>(load_config());
  if (!server->start(error)) {
    log_msg("startup failed: %s", error.c_str());
    return 1;
  }
  g_server = std::move(server);
  return 0;
}

int handler_deinit(void *) {
  if (g_server != nullptr) {
    g_server->stop();
    g_server.reset();
  }
  return 0;
}

struct st_mysql_daemon handler_descriptor = {MYSQL_DAEMON_INTERFACE_VERSION};

}  // namespace

mysql_declare_plugin(pdns_handler){
    MYSQL_DAEMON_PLUGIN,
    &handler_descriptor,
    "pdns_handler",
    "pdns-accelerator",
    "PowerDNS MySQL handler adapter",
    PLUGIN_LICENSE_GPL,
    handler_init,
    nullptr,
    handler_deinit,
    0x0001,
    nullptr,
    nullptr,
    nullptr,
    0,
} mysql_declare_plugin_end;

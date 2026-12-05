#!/usr/bin/env bash
set -euo pipefail

# Reproducible SQL statement-count baseline for the compose MySQL fixture.
#
# This counts statements seen by MySQL (performance_schema digest + global
# status). It is not a PowerDNS call graph and not an eBPF/perf profile.
#
# Usage:
#   tools/mysql_baseline.sh reset
#   tools/mysql_baseline.sh snapshot
#   tools/mysql_baseline.sh report
#
# Environment:
#   CONTAINER       MySQL container name (default: pdns-mysql)
#   MYSQL_USER      MySQL user (default: root)
#   MYSQL_PASSWORD  MySQL password (default: test)
#   DATABASE        Schema to filter digests by (default: pdns)
#   TOP             Number of digest rows for report (default: 20)

CONTAINER="${CONTAINER:-pdns-mysql}"
MYSQL_USER="${MYSQL_USER:-root}"
MYSQL_PASSWORD="${MYSQL_PASSWORD:-test}"
DATABASE="${DATABASE:-pdns}"
TOP="${TOP:-20}"

usage() {
  cat <<'EOF'
Usage: tools/mysql_baseline.sh <reset|snapshot|report>

  reset     Truncate performance_schema.events_statements_summary_by_digest.
  snapshot  Print global status counters and performance_schema totals.
  report    Print top statement digests and global status counters.

Environment: CONTAINER (pdns-mysql), MYSQL_USER (root), MYSQL_PASSWORD (test),
DATABASE (pdns), TOP (20).
EOF
}

die() {
  printf 'mysql_baseline: %s\n' "$*" >&2
  exit 1
}

require_container() {
  command -v docker >/dev/null 2>&1 || die "docker is not installed or not on PATH"
  local running
  running="$(docker inspect --format '{{.State.Running}}' "$CONTAINER" 2>/dev/null || true)"
  if [[ "$running" != "true" ]]; then
    die "container '$CONTAINER' is not running (start it with: make stack-up)"
  fi
}

mysql_exec() {
  docker exec -e MYSQL_PWD="$MYSQL_PASSWORD" "$CONTAINER" \
    mysql -N -B -u"$MYSQL_USER" "$@"
}

validate_database() {
  if [[ ! "$DATABASE" =~ ^[A-Za-z0-9_]+$ ]]; then
    die "DATABASE must be a simple identifier, got '$DATABASE'"
  fi
}

validate_top() {
  if [[ ! "$TOP" =~ ^[0-9]+$ ]] || (( TOP < 1 )); then
    die "TOP must be a positive integer, got '$TOP'"
  fi
}

print_global_status() {
  mysql_exec -e "SHOW GLOBAL STATUS WHERE Variable_name IN \
    ('Questions','Com_select','Com_insert','Com_update','Com_delete', \
     'Com_stmt_prepare','Com_stmt_execute','Com_stmt_close');"
}

performance_counts() {
  mysql_exec -e "SELECT 'pdns_digest_rows', COUNT(*), COALESCE(SUM(COUNT_STAR), 0) \
    FROM performance_schema.events_statements_summary_by_digest \
    WHERE SCHEMA_NAME = '$DATABASE';"
}

statement_event_counts() {
  mysql_exec -e "SELECT EVENT_NAME, COUNT_STAR \
    FROM performance_schema.events_statements_summary_global_by_event_name \
    WHERE EVENT_NAME LIKE 'statement/%' AND COUNT_STAR > 0 \
    ORDER BY COUNT_STAR DESC \
    LIMIT $TOP;"
}

cmd_reset() {
  local output
  if output="$(mysql_exec -e \
    "TRUNCATE performance_schema.events_statements_summary_by_digest;" 2>&1)"; then
    printf 'reset: truncated performance_schema.events_statements_summary_by_digest\n'
  else
    printf 'reset: failed to truncate performance_schema digest table\n' >&2
    printf 'mysql: %s\n' "$output" >&2
    printf 'TRUNCATE on performance_schema requires DROP on performance_schema ' >&2
    printf '(or equivalent) for user %s. Ask an admin to grant it, or use a ' "$MYSQL_USER" >&2
    printf 'user that can truncate performance_schema tables.\n' >&2
    exit 1
  fi
}

cmd_snapshot() {
  printf '== global status (cumulative) ==\n'
  print_global_status
  printf '\n== performance_schema digest totals ==\n'
  performance_counts
  printf '\n== performance_schema statement events (cumulative, top %s) ==\n' "$TOP"
  statement_event_counts
}

cmd_report() {
  printf '== global status (cumulative) ==\n'
  print_global_status
  printf '\n== top statement digests (schema=%s, ordered by COUNT_STAR) ==\n' "$DATABASE"
  printf 'count\trows_examined\trows_sent\ttotal_latency_s\tdigest\n'
  mysql_exec -e "SELECT COUNT_STAR, SUM_ROWS_EXAMINED, SUM_ROWS_SENT, \
    ROUND(SUM_TIMER_WAIT / 1000000000000, 6), \
    LEFT(REPLACE(REPLACE(DIGEST_TEXT, '\\n', ' '), '\\r', ' '), 200) \
    FROM performance_schema.events_statements_summary_by_digest \
    WHERE SCHEMA_NAME = '$DATABASE' \
    ORDER BY COUNT_STAR DESC \
    LIMIT $TOP;"
  printf '\n== performance_schema digest total (schema=%s) ==\n' "$DATABASE"
  performance_counts
  printf '\n== performance_schema statement events (cumulative, top %s) ==\n' "$TOP"
  statement_event_counts
}

main() {
  if (( $# != 1 )); then
    usage >&2
    exit 2
  fi

  case "$1" in
    reset | snapshot | report) ;;
    -h | --help | help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      exit 2
      ;;
  esac

  validate_database
  validate_top
  require_container

  case "$1" in
    reset) cmd_reset ;;
    snapshot) cmd_snapshot ;;
    report) cmd_report ;;
  esac
}

main "$@"

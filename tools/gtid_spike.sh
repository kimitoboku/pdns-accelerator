#!/usr/bin/env bash
set -euo pipefail

# Disposable MySQL 8.4.13 GTID/binlog verification spike for ADR 0011.
#
# This script starts a throwaway MySQL 8.4.13 source and replica, applies the
# PowerDNS gmysql fixture schema plus the ADR 0007 generated column, and
# exercises the facts ADR 0011 depends on: GTID/binlog configuration, 8.4
# command naming, the privilege split for a CDC reader, ROW/FULL events,
# generated-column row images, DDL query events, retention loss, and GTID
# auto-position failure after a purge.
#
# It is a spike, not a production baseline. It does not implement CDC.
#
# Usage:
#   tools/gtid_spike.sh
#   GTID_SPIKE_OUT_DIR=/tmp/gtid-spike tools/gtid_spike.sh
#
# Environment:
#   GTID_SPIKE_IMAGE              MySQL image (default: mysql:8.4.13)
#   GTID_SPIKE_NET                docker network (default: pdns-gtid-spike-net)
#   GTID_SPIKE_SRC                source container (default: pdns-gtid-spike-src)
#   GTID_SPIKE_RPL                replica container (default: pdns-gtid-spike-rpl)
#   GTID_SPIKE_TOOLS              mysqlbinlog helper (default: pdns-gtid-spike-tools)
#   GTID_SPIKE_PORT               host port for source (default: 13306)
#   GTID_SPIKE_DB                 test database (default: pdns_spike)
#   GTID_SPIKE_ROOT_PASSWORD      disposable root password
#   GTID_SPIKE_CDC_PASSWORD       disposable CDC password
#   GTID_SPIKE_APP_PASSWORD       disposable SELECT-only password
#   GTID_SPIKE_CLIENT_PASSWORD    disposable REPLICATION CLIENT-only password
#   GTID_SPIKE_OUT_DIR            optional directory for raw decode artifacts
#   GTID_SPIKE_KEEP=1             keep containers/network for debugging
#
# The official mysql:8.4 image does not ship mysqlbinlog. The helper container
# installs the matching 8.4.13 client RPM from repo.mysql.com. If that install
# fails, row-image decoding is marked UNVERIFIED instead of guessed.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

IMAGE="${GTID_SPIKE_IMAGE:-mysql:8.4.13}"
NET="${GTID_SPIKE_NET:-pdns-gtid-spike-net}"
SRC="${GTID_SPIKE_SRC:-pdns-gtid-spike-src}"
RPL="${GTID_SPIKE_RPL:-pdns-gtid-spike-rpl}"
TOOLS="${GTID_SPIKE_TOOLS:-pdns-gtid-spike-tools}"
PORT="${GTID_SPIKE_PORT:-13306}"
DB="${GTID_SPIKE_DB:-pdns_spike}"
ROOT_PW="${GTID_SPIKE_ROOT_PASSWORD:-spike-root-password}"
CDC_PW="${GTID_SPIKE_CDC_PASSWORD:-spike-cdc-password}"
APP_PW="${GTID_SPIKE_APP_PASSWORD:-spike-app-password}"
CLIENT_PW="${GTID_SPIKE_CLIENT_PASSWORD:-spike-clientonly-password}"
OUT_DIR="${GTID_SPIKE_OUT_DIR:-}"
KEEP="${GTID_SPIKE_KEEP:-0}"

[[ "$PORT" =~ ^[0-9]+$ ]] || { printf 'gtid_spike: GTID_SPIKE_PORT must be numeric\n' >&2; exit 1; }

BLOCKERS=()
HAVE_MYSQLBINLOG=1
WORK_DIR="$(mktemp -d)"
LAST_OUTPUT=""

die() {
  printf '\ngtid_spike: %s\n' "$*" >&2
  exit 1
}

note() {
  printf -- '--- %s\n' "$*"
}

section() {
  printf '\n===== %s =====\n' "$*"
}

cleanup() {
  if [[ "$KEEP" == "1" ]]; then
    printf '\ngtid_spike: keeping containers %s %s %s and network %s\n' \
      "$SRC" "$RPL" "$TOOLS" "$NET" >&2
  else
    docker rm -f "$SRC" "$RPL" "$TOOLS" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

redact_text() {
  local text="$1"
  text="${text//$ROOT_PW/<redacted>}"
  text="${text//$CDC_PW/<redacted>}"
  text="${text//$APP_PW/<redacted>}"
  text="${text//$CLIENT_PW/<redacted>}"
  printf '%s' "$text"
}

run_redacted() {
  local label="$1"
  shift
  note "$label"
  local out
  if ! out="$("$@" 2>&1)"; then
    printf '%s\n' "$(redact_text "$out")"
    die "command failed: $label"
  fi
  if [[ -n "$out" ]]; then
    printf '%s\n' "$(redact_text "$out")"
  fi
}

assert_eq() {
  local got="$1" want="$2" what="$3"
  if [[ "$got" != "$want" ]]; then
    die "assertion failed: $what expected '$want', got '$got'"
  fi
  printf 'OK: %s = %s\n' "$what" "$got"
}

assert_contains() {
  local hay="$1" needle="$2" what="$3"
  if [[ "$hay" != *"$needle"* ]]; then
    die "assertion failed: $what does not contain '$needle'"
  fi
  printf 'OK: %s contains %s\n' "$what" "$needle"
}

mysql_src() {
  docker exec -e MYSQL_PWD="$ROOT_PW" "$SRC" mysql -uroot -D "$DB" "$@"
}

mysql_rpl() {
  docker exec -e MYSQL_PWD="$ROOT_PW" "$RPL" mysql -uroot -D "$DB" "$@"
}

mysql_as() {
  local user="$1" pass="$2"
  shift 2
  docker exec -e MYSQL_PWD="$pass" "$SRC" mysql -u"$user" "$@"
}

src_value() {
  mysql_src -N -B -e "$1"
}

rpl_value() {
  mysql_rpl -N -B -e "$1"
}

show_sql_src() {
  local sql="$1"
  note "source> $sql"
  if ! LAST_OUTPUT="$(mysql_src --table -e "$sql" 2>&1)"; then
    printf '%s\n' "$LAST_OUTPUT"
    die "source SQL failed: $sql"
  fi
  printf '%s\n' "$LAST_OUTPUT"
}

show_sql_src_vertical() {
  local sql="$1"
  note "source> $sql"
  if ! LAST_OUTPUT="$(mysql_src -e "$sql" 2>&1)"; then
    printf '%s\n' "$LAST_OUTPUT"
    die "source SQL failed: $sql"
  fi
  printf '%s\n' "$LAST_OUTPUT"
}

show_sql_rpl() {
  local sql="$1"
  note "replica> $sql"
  if ! LAST_OUTPUT="$(mysql_rpl --table -e "$sql" 2>&1)"; then
    printf '%s\n' "$LAST_OUTPUT"
    die "replica SQL failed: $sql"
  fi
  printf '%s\n' "$LAST_OUTPUT"
}

show_sql_rpl_vertical() {
  local sql="$1"
  note "replica> $sql"
  if ! LAST_OUTPUT="$(mysql_rpl -e "$sql" 2>&1)"; then
    printf '%s\n' "$LAST_OUTPUT"
    die "replica SQL failed: $sql"
  fi
  printf '%s\n' "$LAST_OUTPUT"
}

expect_fail() {
  local label="$1" pattern="$2"
  shift 2
  note "$label (expected to fail)"
  local out status
  set +e
  out="$("$@" 2>&1)"
  status=$?
  set -e
  printf '%s\n' "$out"
  if (( status == 0 )); then
    die "expected failure but command succeeded: $label"
  fi
  if [[ -n "$pattern" && "$out" != *"$pattern"* ]]; then
    die "expected '$pattern' in failure output: $label"
  fi
  printf 'OK: %s failed as expected (status %d)\n' "$label" "$status"
}

current_binlog_file() {
  src_value "SHOW BINARY LOG STATUS" | awk 'NR==1 {print $1}'
}

wait_mysql() {
  local c="$1" i
  for i in $(seq 1 90); do
    if docker exec -e MYSQL_PWD="$ROOT_PW" "$c" mysql -uroot -N -B -e 'SELECT 1' >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  docker logs --tail 40 "$c" >&2 2>&1 || true
  return 1
}

replica_field() {
  local key="$1"
  mysql_rpl -e "SHOW REPLICA STATUS\G" 2>/dev/null \
    | sed -n "s/^[[:space:]]*${key}: //p" \
    | head -1
}

wait_replica_caught_up() {
  local want="$1" i io sql ex
  for i in $(seq 1 60); do
    io="$(replica_field Replica_IO_Running)"
    sql="$(replica_field Replica_SQL_Running)"
    ex="$(replica_field Executed_Gtid_Set)"
    if [[ "$io" == "Yes" && "$sql" == "Yes" && "$ex" == "$want" ]]; then
      printf 'OK: replica caught up to %s\n' "$want"
      return 0
    fi
    sleep 1
  done
  note "replica status at timeout"
  mysql_rpl -e "SHOW REPLICA STATUS\G" || true
  die "replica did not catch up to $want (io='$io' sql='$sql' executed='$ex')"
}

binlog_dump_as() {
  local user="$1" pass="$2" file="$3"
  shift 3
  docker exec -e MYSQL_PWD="$pass" "$TOOLS" mysqlbinlog \
    --read-from-remote-server \
    --host="$SRC" \
    --port=3306 \
    --user="$user" \
    --base64-output=DECODE-ROWS \
    -vv \
    "$@" \
    "$file"
}

decode_to_file() {
  local name="$1" user="$2" pass="$3" file="$4"
  shift 4
  note "mysqlbinlog --read-from-remote-server --host=$SRC --port=3306 --user=$user --base64-output=DECODE-ROWS -vv $* $file"
  if ! binlog_dump_as "$user" "$pass" "$file" "$@" >"$WORK_DIR/$name" 2>&1; then
    cat "$WORK_DIR/$name"
    die "mysqlbinlog failed: $name"
  fi
  if [[ -n "$OUT_DIR" ]]; then
    cp "$WORK_DIR/$name" "$OUT_DIR/$name"
  fi
  LAST_OUTPUT="$(cat "$WORK_DIR/$name")"
  printf '%s\n' "$LAST_OUTPUT"
}

install_mysqlbinlog() {
  docker exec -i "$TOOLS" tee /etc/yum.repos.d/mysql-84-community.repo >/dev/null <<'EOF'
[mysql-84-community]
name=MySQL 8.4 Community
baseurl=https://repo.mysql.com/yum/mysql-8.4-community/el/9/$basearch/
enabled=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-mysql
module_hotfixes=true
EOF
  docker exec "$TOOLS" bash -c '
    set -e
    mkdir -p /tmp/rpms
    cd /tmp/rpms
    microdnf download mysql-community-client mysql-community-client-plugins \
      mysql-community-common mysql-community-libs >/tmp/dl.log 2>&1
    rpm -i --force --nodeps --noscripts /tmp/rpms/*.rpm >/tmp/rpm.log 2>&1
    command -v mysqlbinlog
    mysqlbinlog --version
  '
}

if [[ -n "$OUT_DIR" ]]; then
  mkdir -p "$OUT_DIR"
fi

section "Environment"
date -u '+UTC: %Y-%m-%dT%H:%M:%SZ'
uname -a
command -v docker >/dev/null 2>&1 || die "docker is not installed or not on PATH"
docker version --format 'docker server {{.Server.Version}}' || die "docker daemon is unavailable"
printf 'image: %s\n' "$IMAGE"
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  note "image $IMAGE is not present; pulling"
  docker pull "$IMAGE" >/dev/null || die "could not pull image $IMAGE"
fi
docker image inspect --format 'image id: {{.Id}}' "$IMAGE" 2>/dev/null \
  || die "image $IMAGE is not present (docker pull $IMAGE)"
docker image inspect --format 'repo digests: {{json .RepoDigests}}' "$IMAGE" || true
printf 'repo root: %s\n' "$REPO_ROOT"

section "Start disposable source, replica, and mysqlbinlog helper"
for c in "$SRC" "$RPL" "$TOOLS"; do
  docker rm -f "$c" >/dev/null 2>&1 || true
done
docker network rm "$NET" >/dev/null 2>&1 || true
if command -v ss >/dev/null 2>&1; then
  if ss -ltn "sport = :$PORT" | grep -q LISTEN; then
    die "host port $PORT is already in use"
  fi
fi
docker network create "$NET" >/dev/null

note "docker run -d --name $SRC --network $NET -p 127.0.0.1:$PORT:3306 -e MYSQL_ROOT_PASSWORD=<redacted> -e MYSQL_DATABASE=$DB $IMAGE <gtid/binlog flags>"
docker run -d --name "$SRC" --network "$NET" -p "127.0.0.1:$PORT:3306" \
  -e MYSQL_ROOT_PASSWORD="$ROOT_PW" \
  -e MYSQL_DATABASE="$DB" \
  "$IMAGE" \
  --server-id=4130 \
  --log-bin=/var/lib/mysql/binlog \
  --binlog-format=ROW \
  --binlog-row-image=FULL \
  --gtid-mode=ON \
  --enforce-gtid-consistency=ON \
  --binlog-expire-logs-seconds=86400 \
  --character-set-server=utf8mb4 \
  --collation-server=utf8mb4_0900_ai_ci >/dev/null

note "docker run -d --name $RPL --network $NET -e MYSQL_ROOT_PASSWORD=<redacted> -e MYSQL_DATABASE=$DB $IMAGE <gtid/binlog replica flags>"
docker run -d --name "$RPL" --network "$NET" \
  -e MYSQL_ROOT_PASSWORD="$ROOT_PW" \
  -e MYSQL_DATABASE="$DB" \
  "$IMAGE" \
  --server-id=4131 \
  --log-bin=/var/lib/mysql/binlog \
  --binlog-format=ROW \
  --binlog-row-image=FULL \
  --gtid-mode=ON \
  --enforce-gtid-consistency=ON \
  --read-only=ON \
  --skip-replica-start=ON \
  --relay-log=relay-bin \
  --character-set-server=utf8mb4 \
  --collation-server=utf8mb4_0900_ai_ci >/dev/null

note "docker run -d --name $TOOLS --network $NET $IMAGE (idle helper for mysqlbinlog)"
docker run -d --name "$TOOLS" --network "$NET" --entrypoint sleep "$IMAGE" infinity >/dev/null

note "waiting for source to accept authenticated connections"
wait_mysql "$SRC" || die "source did not become ready"

note "install mysqlbinlog 8.4.13 client into the helper (official server image omits it)"
if install_mysqlbinlog >"$WORK_DIR/mysqlbinlog-install.log" 2>&1; then
  cat "$WORK_DIR/mysqlbinlog-install.log"
else
  cat "$WORK_DIR/mysqlbinlog-install.log"
  BLOCKERS+=("mysqlbinlog could not be installed in $IMAGE; row-event decoding is UNVERIFIED")
  HAVE_MYSQLBINLOG=0
fi

note "waiting for replica to accept authenticated connections"
wait_mysql "$RPL" || die "replica did not become ready"

section "Server version and binlog/GTID configuration"
show_sql_src "SELECT VERSION() AS version, @@version_comment AS comment, @@server_id AS server_id;"
assert_contains "$LAST_OUTPUT" "8.4.13" "server version"
assert_eq "$(src_value 'SELECT @@log_bin')" "1" "log_bin"
assert_eq "$(src_value 'SELECT @@binlog_format')" "ROW" "binlog_format"
assert_eq "$(src_value 'SELECT @@binlog_row_image')" "FULL" "binlog_row_image"
assert_eq "$(src_value 'SELECT @@gtid_mode')" "ON" "gtid_mode"
assert_eq "$(src_value 'SELECT @@enforce_gtid_consistency')" "ON" "enforce_gtid_consistency"
assert_eq "$(src_value 'SELECT @@binlog_expire_logs_seconds')" "86400" "binlog_expire_logs_seconds"
assert_eq "$(src_value 'SELECT @@binlog_row_metadata')" "MINIMAL" "binlog_row_metadata default"
show_sql_src "SELECT @@log_bin, @@binlog_format, @@binlog_row_image, @@gtid_mode, @@enforce_gtid_consistency, @@binlog_expire_logs_seconds, @@binlog_row_metadata, @@server_id;"
show_sql_src "SELECT @@GLOBAL.gtid_executed AS gtid_executed, @@GLOBAL.gtid_purged AS gtid_purged;"

note "source startup log: binlog_format deprecation warning"
STARTUP_WARNING="$(docker logs "$SRC" 2>&1 | grep -F "'binlog_format' is deprecated" || true)"
if [[ -z "$STARTUP_WARNING" ]]; then
  die "expected a binlog_format deprecation warning in the 8.4.13 startup log"
fi
printf '%s\n' "$STARTUP_WARNING"
assert_contains "$STARTUP_WARNING" "deprecated" "startup binlog_format warning"

note "SET GLOBAL binlog_format to prove 8.4.13 still accepts it (and restore ROW)"
show_sql_src "SET GLOBAL binlog_format='STATEMENT'; SHOW WARNINGS; SELECT @@GLOBAL.binlog_format;"
assert_eq "$(src_value 'SELECT @@GLOBAL.binlog_format')" "STATEMENT" "temporary binlog_format"
show_sql_src "SET GLOBAL binlog_format='ROW'; SELECT @@GLOBAL.binlog_format;"
assert_eq "$(src_value 'SELECT @@GLOBAL.binlog_format')" "ROW" "restored binlog_format"

section "8.4 command naming: current vs removed legacy names"
show_sql_src "SHOW BINARY LOG STATUS;"
assert_contains "$LAST_OUTPUT" "Executed_Gtid_Set" "SHOW BINARY LOG STATUS columns"
show_sql_src "SHOW BINARY LOGS;"
assert_contains "$LAST_OUTPUT" "binlog." "SHOW BINARY LOGS"
show_sql_src "SHOW REPLICA STATUS;"
expect_fail "SHOW MASTER STATUS" "ERROR 1064" mysql_src -e "SHOW MASTER STATUS;"
expect_fail "SHOW MASTER LOGS" "ERROR 1064" mysql_src -e "SHOW MASTER LOGS;"
expect_fail "SHOW SLAVE STATUS" "ERROR 1064" mysql_src -e "SHOW SLAVE STATUS;"
expect_fail "CHANGE MASTER TO" "ERROR 1064" mysql_src -e "CHANGE MASTER TO MASTER_HOST='invalid.example';"
expect_fail "START SLAVE" "ERROR 1064" mysql_src -e "START SLAVE;"
expect_fail "START REPLICA with no source" "ERROR 1200" mysql_src -e "START REPLICA;"

section "Apply PowerDNS gmysql fixture schema and ADR 0007 generated column"
note "source: deploy/mysql/init/01-schema.sql"
docker exec -i -e MYSQL_PWD="$ROOT_PW" "$SRC" mysql -uroot "$DB" \
  <"$REPO_ROOT/deploy/mysql/init/01-schema.sql"
note "source: deploy/mysql/init/02-seed.sql"
docker exec -i -e MYSQL_PWD="$ROOT_PW" "$SRC" mysql -uroot "$DB" \
  <"$REPO_ROOT/deploy/mysql/init/02-seed.sql"
note "source: deploy/mysql/init/03-p4-name-reversed.sql"
docker exec -i -e MYSQL_PWD="$ROOT_PW" "$SRC" mysql -uroot "$DB" \
  <"$REPO_ROOT/deploy/mysql/init/03-p4-name-reversed.sql"
show_sql_src "SHOW TABLES;"
show_sql_src_vertical "SHOW CREATE TABLE $DB.records\G"
show_sql_src "SHOW COLUMNS FROM $DB.records LIKE 'name_reversed';"
assert_contains "$LAST_OUTPUT" "STORED GENERATED" "records.name_reversed generated column"
show_sql_src "SELECT COLUMN_NAME, EXTRA, GENERATION_EXPRESSION FROM information_schema.columns WHERE table_schema='$DB' AND table_name='records' AND column_name='name_reversed';"
assert_contains "$LAST_OUTPUT" "STORED GENERATED" "information_schema generated column metadata"

section "CDC users and the privilege split"
run_redacted "create disposable users (passwords redacted)" mysql_src -e "
CREATE USER IF NOT EXISTS 'cdc'@'%' IDENTIFIED BY '$CDC_PW';
CREATE USER IF NOT EXISTS 'app'@'%' IDENTIFIED BY '$APP_PW';
CREATE USER IF NOT EXISTS 'clientonly'@'%' IDENTIFIED BY '$CLIENT_PW';
GRANT SELECT ON \`$DB\`.* TO 'cdc'@'%';
GRANT REPLICATION SLAVE, REPLICATION CLIENT ON *.* TO 'cdc'@'%';
GRANT SELECT ON \`$DB\`.* TO 'app'@'%';
GRANT REPLICATION CLIENT ON *.* TO 'clientonly'@'%';
"
show_sql_src "SHOW GRANTS FOR 'cdc'@'%';"
show_sql_src "SHOW GRANTS FOR 'app'@'%';"
show_sql_src "SHOW GRANTS FOR 'clientonly'@'%';"
assert_contains "$LAST_OUTPUT" "REPLICATION CLIENT" "clientonly grant"

note "SHOW PRIVILEGES replication entries"
if ! PRIV_OUT="$(mysql_src -N -B -e 'SHOW PRIVILEGES;' | grep -i replication)"; then
  die "SHOW PRIVILEGES did not report replication privileges"
fi
printf '%s\n' "$PRIV_OUT"
assert_contains "$PRIV_OUT" "Replication slave" "SHOW PRIVILEGES replication slave"
assert_contains "$PRIV_OUT" "Replication client" "SHOW PRIVILEGES replication client"

expect_fail "GRANT REPLICATION REPLICA (not valid syntax in 8.4.13)" "ERROR 1064" \
  mysql_src -e "GRANT REPLICATION REPLICA ON *.* TO 'clientonly'@'%';"

BINLOG_FILE="$(current_binlog_file)"
printf 'current binlog file: %s\n' "$BINLOG_FILE"

note "app (SELECT only) can read gtid_executed"
if ! APP_GTID="$(mysql_as app "$APP_PW" -N -B -e 'SELECT @@GLOBAL.gtid_executed;' 2>&1)"; then
  printf '%s\n' "$APP_GTID"
  die "SELECT-only user could not read @@GLOBAL.gtid_executed"
fi
printf '%s\n' "$APP_GTID"

expect_fail "app (SELECT only) SHOW BINARY LOG STATUS" "REPLICATION CLIENT" \
  mysql_as app "$APP_PW" -e "SHOW BINARY LOG STATUS;"
expect_fail "app (SELECT only) SHOW BINARY LOGS" "REPLICATION CLIENT" \
  mysql_as app "$APP_PW" -e "SHOW BINARY LOGS;"
expect_fail "app (SELECT only) performance_schema.binary_log_status" "SELECT command denied" \
  mysql_as app "$APP_PW" -N -B -e "SELECT COUNT(*) FROM performance_schema.binary_log_status;"

if [[ "$HAVE_MYSQLBINLOG" == "1" ]]; then
  expect_fail "app (SELECT only) mysqlbinlog remote dump" "REPLICATION SLAVE privilege" \
    binlog_dump_as app "$APP_PW" "$BINLOG_FILE"
else
  note "UNVERIFIED: mysqlbinlog unavailable, dump privilege check skipped"
fi

note "clientonly (REPLICATION CLIENT only) can list logs"
if ! CLIENT_STATUS="$(mysql_as clientonly "$CLIENT_PW" -N -B -e 'SHOW BINARY LOG STATUS;' 2>&1)"; then
  printf '%s\n' "$CLIENT_STATUS"
  die "REPLICATION CLIENT user could not run SHOW BINARY LOG STATUS"
fi
printf '%s\n' "$CLIENT_STATUS"

if [[ "$HAVE_MYSQLBINLOG" == "1" ]]; then
  expect_fail "clientonly (REPLICATION CLIENT only) mysqlbinlog remote dump" "REPLICATION SLAVE privilege" \
    binlog_dump_as clientonly "$CLIENT_PW" "$BINLOG_FILE"
fi

note "cdc (SELECT + REPLICATION SLAVE + REPLICATION CLIENT) can list and dump"
if ! CDC_STATUS="$(mysql_as cdc "$CDC_PW" -N -B -e 'SHOW BINARY LOG STATUS;' 2>&1)"; then
  printf '%s\n' "$CDC_STATUS"
  die "CDC user could not run SHOW BINARY LOG STATUS"
fi
printf '%s\n' "$CDC_STATUS"
if [[ "$HAVE_MYSQLBINLOG" == "1" ]]; then
  if ! CDC_DUMP="$(binlog_dump_as cdc "$CDC_PW" "$BINLOG_FILE" 2>&1)"; then
    printf '%s\n' "$CDC_DUMP"
    die "CDC user could not dump the binlog"
  fi
  assert_contains "$CDC_DUMP" "Start: binlog" "CDC mysqlbinlog remote dump"
fi

section "ROW/FULL events for domains and records"
show_sql_src "FLUSH BINARY LOGS;"
ROW_FILE="$(current_binlog_file)"
printf 'row-event binlog: %s\n' "$ROW_FILE"
show_sql_src "
START TRANSACTION;
INSERT INTO $DB.domains (id, name, type) VALUES (99, 'spike.example', 'NATIVE');
INSERT INTO $DB.records (domain_id, name, type, content, ttl, prio, disabled, auth)
  VALUES (99, 'gen.example', 'A', '192.0.2.200', 300, 0, 0, 1);
UPDATE $DB.records SET name='gen2.example', content='192.0.2.201'
  WHERE domain_id=99 AND name='gen.example';
DELETE FROM $DB.records WHERE domain_id=99 AND name='gen2.example';
COMMIT;
UPDATE $DB.domains SET notified_serial=1234 WHERE id=99;
DELETE FROM $DB.domains WHERE id=99;
"
show_sql_src "FLUSH BINARY LOGS;"
show_sql_src "SHOW BINLOG EVENTS IN '$ROW_FILE';"
assert_contains "$LAST_OUTPUT" "Write_rows" "row event Write_rows"
assert_contains "$LAST_OUTPUT" "Update_rows" "row event Update_rows"
assert_contains "$LAST_OUTPUT" "Delete_rows" "row event Delete_rows"
assert_contains "$LAST_OUTPUT" "Xid" "row event transaction commit"

if [[ "$HAVE_MYSQLBINLOG" == "1" ]]; then
  decode_to_file "row-events-decoded.txt" cdc "$CDC_PW" "$ROW_FILE" --print-table-metadata
  assert_contains "$LAST_OUTPUT" '### INSERT INTO `'"$DB"'`.`domains`' "decoded domains INSERT"
  assert_contains "$LAST_OUTPUT" '### INSERT INTO `'"$DB"'`.`records`' "decoded records INSERT"
  assert_contains "$LAST_OUTPUT" '### UPDATE `'"$DB"'`.`records`' "decoded records UPDATE"
  assert_contains "$LAST_OUTPUT" '### DELETE FROM `'"$DB"'`.`records`' "decoded records DELETE"
  assert_contains "$LAST_OUTPUT" "@11='elpmaxe.neg'" "generated column in INSERT row image"
  assert_contains "$LAST_OUTPUT" "@11='elpmaxe.2neg'" "generated column in UPDATE row image"
else
  note "UNVERIFIED: mysqlbinlog unavailable, row images were not decoded"
fi

section "Generated column: MINIMAL vs FULL row metadata"
show_sql_src "SELECT COLUMN_NAME, EXTRA, GENERATION_EXPRESSION FROM information_schema.columns WHERE table_schema='$DB' AND table_name='records';"
show_sql_src "SET GLOBAL binlog_row_metadata='FULL'; SELECT @@GLOBAL.binlog_row_metadata;"
show_sql_src "FLUSH BINARY LOGS;"
META_FILE="$(current_binlog_file)"
printf 'full-metadata binlog: %s\n' "$META_FILE"
show_sql_src "INSERT INTO $DB.domains (id, name, type) VALUES (100, 'meta.example', 'NATIVE');"
show_sql_src "INSERT INTO $DB.records (domain_id, name, type, content, ttl, prio, disabled, auth) VALUES (100, 'meta.example', 'A', '192.0.2.202', 300, 0, 0, 1);"
show_sql_src "FLUSH BINARY LOGS;"
show_sql_src "SHOW BINLOG EVENTS IN '$META_FILE';"
if [[ "$HAVE_MYSQLBINLOG" == "1" ]]; then
  decode_to_file "generated-column-full-metadata.txt" cdc "$CDC_PW" "$META_FILE" --print-table-metadata
  assert_contains "$LAST_OUTPUT" '`name_reversed` VARCHAR(255)' "FULL metadata lists generated column"
  assert_contains "$LAST_OUTPUT" "@11='elpmaxe.atem'" "FULL metadata row image includes generated value"
else
  note "UNVERIFIED: mysqlbinlog unavailable, FULL metadata was not decoded"
fi
show_sql_src "SET GLOBAL binlog_row_metadata='MINIMAL'; SELECT @@GLOBAL.binlog_row_metadata;"
show_sql_src "DELETE FROM $DB.records WHERE domain_id=100; DELETE FROM $DB.domains WHERE id=100;"

section "DDL on records is a Query event"
show_sql_src "FLUSH BINARY LOGS;"
DDL_FILE="$(current_binlog_file)"
printf 'ddl binlog: %s\n' "$DDL_FILE"
show_sql_src "ALTER TABLE $DB.records ADD COLUMN spike_ddl_marker INT NULL;"
show_sql_src "FLUSH BINARY LOGS;"
show_sql_src "SHOW BINLOG EVENTS IN '$DDL_FILE';"
assert_contains "$LAST_OUTPUT" "Query" "DDL Query event"
assert_contains "$LAST_OUTPUT" "ALTER TABLE $DB.records ADD COLUMN spike_ddl_marker" "DDL SQL text"
if [[ "$HAVE_MYSQLBINLOG" == "1" ]]; then
  decode_to_file "ddl-decoded.txt" cdc "$CDC_PW" "$DDL_FILE"
  assert_contains "$LAST_OUTPUT" "rbr_only=no" "DDL GTID event is not row-based"
  assert_contains "$LAST_OUTPUT" "ALTER TABLE $DB.records ADD COLUMN spike_ddl_marker" "decoded DDL SQL"
else
  note "UNVERIFIED: mysqlbinlog unavailable, DDL event was not decoded"
fi
show_sql_src "ALTER TABLE $DB.records DROP COLUMN spike_ddl_marker;"
show_sql_src "SELECT @@GLOBAL.gtid_executed;"

section "Retention: missing and purged binary log files"
show_sql_src "FLUSH BINARY LOGS;"
KEEP_FILE="$(current_binlog_file)"
printf 'retained file: %s\n' "$KEEP_FILE"
show_sql_src "SHOW BINARY LOGS;"
OLD_FILE="$(src_value 'SHOW BINARY LOGS' | awk 'NR==1 {print $1}')"
printf 'oldest file before purge: %s\n' "$OLD_FILE"
show_sql_src "SELECT @@GLOBAL.gtid_executed, @@GLOBAL.gtid_purged;"
show_sql_src "PURGE BINARY LOGS TO '$KEEP_FILE';"
show_sql_src "SHOW BINARY LOGS;"
show_sql_src "SELECT @@GLOBAL.gtid_executed, @@GLOBAL.gtid_purged;"
expect_fail "SHOW BINLOG EVENTS IN purged $OLD_FILE" "Could not find target log" \
  mysql_src -e "SHOW BINLOG EVENTS IN '$OLD_FILE';"
if [[ "$HAVE_MYSQLBINLOG" == "1" ]]; then
  expect_fail "mysqlbinlog purged $OLD_FILE" "Could not find first log file name" \
    binlog_dump_as cdc "$CDC_PW" "$OLD_FILE"
  expect_fail "mysqlbinlog missing binlog.999999" "Could not find first log file name" \
    binlog_dump_as cdc "$CDC_PW" "binlog.999999"
else
  note "UNVERIFIED: mysqlbinlog unavailable, purged/missing file reads skipped"
fi

section "GTID auto-position past retention loss"
show_sql_rpl "SELECT @@server_id, @@gtid_mode, @@log_bin, @@read_only;"
show_sql_rpl "RESET REPLICA ALL;"
show_sql_rpl "SET GLOBAL read_only=OFF;"
note "replica: deploy/mysql/init/01-schema.sql"
docker exec -i -e MYSQL_PWD="$ROOT_PW" "$RPL" mysql -uroot "$DB" \
  <"$REPO_ROOT/deploy/mysql/init/01-schema.sql"
note "replica: deploy/mysql/init/03-p4-name-reversed.sql"
docker exec -i -e MYSQL_PWD="$ROOT_PW" "$RPL" mysql -uroot "$DB" \
  <"$REPO_ROOT/deploy/mysql/init/03-p4-name-reversed.sql"
show_sql_rpl "SET GLOBAL read_only=ON;"
show_sql_rpl_vertical "SHOW CREATE TABLE $DB.records\G"
assert_contains "$LAST_OUTPUT" "name_reversed" "replica generated column"

G="$(src_value 'SELECT @@GLOBAL.gtid_executed;')"
printf 'source position for replica provisioning: %s\n' "$G"
show_sql_rpl "RESET BINARY LOGS AND GTIDS;"
show_sql_rpl "SET GLOBAL gtid_purged='$G';"
run_redacted "CHANGE REPLICATION SOURCE TO SOURCE_HOST='$SRC', SOURCE_PORT=3306, SOURCE_USER='cdc', SOURCE_PASSWORD='<redacted>', SOURCE_AUTO_POSITION=1, GET_SOURCE_PUBLIC_KEY=1" \
  mysql_rpl -e "CHANGE REPLICATION SOURCE TO SOURCE_HOST='$SRC', SOURCE_PORT=3306, SOURCE_USER='cdc', SOURCE_PASSWORD='$CDC_PW', SOURCE_AUTO_POSITION=1, GET_SOURCE_PUBLIC_KEY=1;"
show_sql_rpl "START REPLICA;"
wait_replica_caught_up "$G"

show_sql_src "INSERT INTO $DB.domains (id, name, type) VALUES (300, 'catchup.example', 'NATIVE');"
show_sql_src "INSERT INTO $DB.records (domain_id, name, type, content, ttl, prio, disabled, auth) VALUES (300, 'catchup.example', 'A', '192.0.2.220', 300, 0, 0, 1);"
G2="$(src_value 'SELECT @@GLOBAL.gtid_executed;')"
printf 'source position after catch-up write: %s\n' "$G2"
wait_replica_caught_up "$G2"
show_sql_rpl "SELECT name, name_reversed FROM $DB.records WHERE domain_id=300;"
assert_contains "$LAST_OUTPUT" "catchup.example" "replicated record name"
assert_contains "$LAST_OUTPUT" "elpmaxe.puhctac" "replicated generated column value"

show_sql_rpl "STOP REPLICA;"
G_STOP="$(replica_field Executed_Gtid_Set)"
printf 'replica stopped at: %s\n' "$G_STOP"

show_sql_src "INSERT INTO $DB.domains (id, name, type) VALUES (301, 'lost1.example', 'NATIVE'), (302, 'lost2.example', 'NATIVE');"
show_sql_src "INSERT INTO $DB.records (domain_id, name, type, content, ttl, prio, disabled, auth) VALUES (301, 'lost1.example', 'A', '192.0.2.221', 300, 0, 0, 1), (302, 'lost2.example', 'A', '192.0.2.222', 300, 0, 0, 1);"
show_sql_src "FLUSH BINARY LOGS;"
GAP_FILE="$(current_binlog_file)"
printf 'gap binlog: %s\n' "$GAP_FILE"
show_sql_src "SHOW BINARY LOGS;"
show_sql_src "PURGE BINARY LOGS TO '$GAP_FILE';"
show_sql_src "SELECT @@GLOBAL.gtid_executed, @@GLOBAL.gtid_purged;"

show_sql_rpl "START REPLICA;"
for _ in $(seq 1 30); do
  # shellcheck disable=SC2034
  ERR="$(replica_field Last_IO_Error)"
  [[ -n "$ERR" ]] && break
  sleep 1
done
note "replica status after retention loss"
mysql_rpl -e "SHOW REPLICA STATUS\G" >"$WORK_DIR/replica-status-after-purge.txt" 2>&1 || true
if [[ -n "$OUT_DIR" ]]; then
  cp "$WORK_DIR/replica-status-after-purge.txt" "$OUT_DIR/replica-status-after-purge.txt"
fi
LAST_OUTPUT="$(cat "$WORK_DIR/replica-status-after-purge.txt")"
printf '%s\n' "$LAST_OUTPUT"
assert_contains "$LAST_OUTPUT" "Replica_IO_Running: No" "replica IO stopped after retention loss"
assert_contains "$LAST_OUTPUT" "purged required binary logs" "replica retention error text"
assert_contains "$LAST_OUTPUT" "1236" "replica retention error code"

note "source error log for the failed replica connection"
if ! SRC_RETENTION_LOG="$(docker logs "$SRC" 2>&1 | grep -F 'purged required binary logs' | tail -3)"; then
  die "source did not log the purged-binlog replica failure"
fi
printf '%s\n' "$SRC_RETENTION_LOG"
assert_contains "$SRC_RETENTION_LOG" "purged required binary logs" "source retention log"

section "Summary"
cat <<'EOF'
Observed on this run:
- MySQL 8.4.13 with log_bin=ON, binlog_format=ROW, binlog_row_image=FULL,
  gtid_mode=ON, enforce_gtid_consistency=ON.
- SHOW BINARY LOG STATUS / SHOW BINARY LOGS / SHOW REPLICA STATUS work.
- SHOW MASTER STATUS, SHOW MASTER LOGS, SHOW SLAVE STATUS, CHANGE MASTER TO,
  and START SLAVE are syntax errors in 8.4.13.
- REPLICATION SLAVE and REPLICATION CLIENT are still the grantable privilege
  names; REPLICATION REPLICA is not valid grant syntax.
- @@GLOBAL.gtid_executed needs no special privilege; SHOW BINARY LOG STATUS
  needs REPLICATION CLIENT (or SUPER); binlog dumping needs REPLICATION SLAVE.
- ROW/FULL INSERT/UPDATE/DELETE events are emitted per transaction; the ADR
  0007 generated column appears as an ordinary column with its stored value.
- DDL on records is a Query event with the literal SQL, in its own GTID.
- Missing/purged files fail; GTID auto-position past retention fails with
  error 1236 and the missing GTID range in Last_IO_Error.
EOF

if (( ${#BLOCKERS[@]} > 0 )); then
  printf '\nBLOCKERS:\n'
  printf ' - %s\n' "${BLOCKERS[@]}"
  printf '\nThe run completed with unverified sections; see above.\n'
  exit 2
fi

printf '\nAll checks completed.\n'

#!/usr/bin/env bash
set -euo pipefail

# Disposable MySQL 8.4.13 integration for the P7 binlog transport.
#
# The server image does not ship mysqlbinlog. This script starts a source
# container and a helper container (host networking) that installs the matching
# 8.4.13 client RPM, then runs the Rust integration test against both.
#
# Usage:
#   tools/test-binlog.sh
#   P7_BINLOG_TEST_PORT=13308 tools/test-binlog.sh
#
# Environment:
#   P7_BINLOG_TEST_IMAGE     MySQL image (default: mysql:8.4.13)
#   P7_BINLOG_TEST_PORT      host port for the source (default: 13308)
#   P7_BINLOG_TEST_DIR       host/container-shared work directory
#   P7_BINLOG_TEST_KEEP=1    keep containers and files for debugging
#
# The script removes its containers and work directory on exit unless
# P7_BINLOG_TEST_KEEP=1 is set.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${P7_BINLOG_TEST_IMAGE:-mysql:8.4.13}"
PORT="${P7_BINLOG_TEST_PORT:-13308}"
WORK_DIR="${P7_BINLOG_TEST_DIR:-/tmp/opencode/p7-cdc-binlog-it}"
KEEP="${P7_BINLOG_TEST_KEEP:-0}"
ROOT_PW="${P7_BINLOG_TEST_ROOT_PASSWORD:-p7-binlog-root}"

SRC="pdns-binlog-it-src-$$"
HELPER="pdns-binlog-it-tools-$$"

cleanup() {
  if [[ "$KEEP" == "1" ]]; then
    printf '\ntest-binlog: keeping containers %s %s and %s\n' "$SRC" "$HELPER" "$WORK_DIR" >&2
  else
    docker rm -f "$SRC" "$HELPER" >/dev/null 2>&1 || true
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM

die() {
  printf '\ntest-binlog: %s\n' "$*" >&2
  exit 1
}

note() {
  printf -- '--- %s\n' "$*"
}

[[ "$PORT" =~ ^[0-9]+$ ]] || die "P7_BINLOG_TEST_PORT must be numeric"
[[ "$WORK_DIR" == /* ]] || die "P7_BINLOG_TEST_DIR must be an absolute path"
command -v docker >/dev/null 2>&1 || die "docker is not installed"
docker version >/dev/null 2>&1 || die "docker daemon is unavailable"
if ! command -v cargo >/dev/null 2>&1 && [[ -f "$HOME/.cargo/env" ]]; then
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
fi
command -v cargo >/dev/null 2>&1 || die "cargo is not on PATH"

if command -v ss >/dev/null 2>&1 && ss -ltn "sport = :$PORT" | grep -q LISTEN; then
  die "host port $PORT is already in use"
fi
if docker inspect "$SRC" >/dev/null 2>&1 || docker inspect "$HELPER" >/dev/null 2>&1; then
  die "temporary container name collision ($SRC/$HELPER)"
fi

docker rm -f "$SRC" "$HELPER" >/dev/null 2>&1 || true
mkdir -p "$WORK_DIR"

note "pull $IMAGE if needed"
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker pull "$IMAGE" >/dev/null

note "start disposable MySQL 8.4.13 source on 127.0.0.1:$PORT"
docker run -d --name "$SRC" -p "127.0.0.1:$PORT:3306" \
  -e MYSQL_ROOT_PASSWORD="$ROOT_PW" \
  "$IMAGE" \
  --server-id=4230 \
  --log-bin=/var/lib/mysql/binlog \
  --binlog-format=ROW \
  --binlog-row-image=FULL \
  --binlog-checksum=CRC32 \
  --gtid-mode=ON \
  --enforce-gtid-consistency=ON \
  --binlog-expire-logs-seconds=86400 \
  --character-set-server=utf8mb4 \
  --collation-server=utf8mb4_0900_ai_ci >/dev/null

note "start mysqlbinlog helper (host network, shared $WORK_DIR)"
docker run -d --name "$HELPER" --network host \
  -v "$WORK_DIR:$WORK_DIR" \
  --entrypoint sleep "$IMAGE" infinity >/dev/null

for _ in $(seq 1 90); do
  if docker exec -e MYSQL_PWD="$ROOT_PW" "$SRC" mysql -uroot -N -B -e 'SELECT 1' >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
docker exec -e MYSQL_PWD="$ROOT_PW" "$SRC" mysql -uroot -N -B -e 'SELECT 1' >/dev/null \
  || die "source did not become ready"

note "install matching 8.4.13 mysqlbinlog client into helper"
docker exec -i "$HELPER" tee /etc/yum.repos.d/mysql-84-community.repo >/dev/null <<'EOF'
[mysql-84-community]
name=MySQL 8.4 Community
baseurl=https://repo.mysql.com/yum/mysql-8.4-community/el/9/$basearch/
enabled=1
gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-mysql
module_hotfixes=true
EOF
if ! docker exec "$HELPER" bash -c '
  set -e
  mkdir -p /tmp/rpms
  cd /tmp/rpms
  microdnf download mysql-community-client mysql-community-client-plugins \
    mysql-community-common mysql-community-libs >/tmp/dl.log 2>&1
  rpm -i --force --nodeps --noscripts /tmp/rpms/*.rpm >/tmp/rpm.log 2>&1
  mysqlbinlog --version
'; then
  die "could not install mysqlbinlog in $IMAGE; row decoding is not verified"
fi

# mysqlbinlog runs as the invoking uid/gid so fetched files remain readable by
# the host test process. The helper container is only used as a client runtime.
cat >"$WORK_DIR/mysqlbinlog" <<EOF
#!/bin/sh
exec docker exec -i -u $(id -u):$(id -g) -e MYSQL_PWD="\$MYSQL_PWD" "$HELPER" mysqlbinlog "\$@"
EOF
chmod 0755 "$WORK_DIR/mysqlbinlog"

note "server configuration"
docker exec -e MYSQL_PWD="$ROOT_PW" "$SRC" mysql -uroot -N -B -e \
  "SELECT VERSION(), @@log_bin, @@binlog_format, @@binlog_row_image, @@gtid_mode, @@enforce_gtid_consistency, @@binlog_row_metadata" \
  | tee "$WORK_DIR/server-config.txt"

note "run p7-cdc binlog integration test"
(
  cd "$REPO_ROOT"
  TEST_MYSQL_URL="mysql://root:${ROOT_PW}@127.0.0.1:${PORT}" \
  TEST_MYSQLBINLOG="$WORK_DIR/mysqlbinlog" \
  TEST_BINLOG_DIR="$WORK_DIR" \
    cargo test -p p7-cdc --features binlog --test binlog_mysql -- --nocapture
)

note "P7 binlog integration passed"

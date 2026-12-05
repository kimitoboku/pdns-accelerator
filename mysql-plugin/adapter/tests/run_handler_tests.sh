#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
compose=(docker compose -f "${repo_root}/deploy/docker-compose.yml" --profile handler)
socket_volume=pdns-handler-socket
test_dir="${repo_root}/mysql-plugin/adapter/tests"

wait_ready() {
    for _ in $(seq 1 60); do
        if docker exec pdns-mysql-handler mysqladmin ping -uroot -ptest --silent >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    echo "MySQL handler did not become ready" >&2
    docker logs pdns-mysql-handler >&2 || true
    return 1
}

restart_handler() {
    (
        cd "${repo_root}"
        env PDNS_HANDLER_WORKERS="${1:-8}" \
            PDNS_HANDLER_QUEUE="${2:-256}" \
            PDNS_HANDLER_TEST_DELAY_AFTER_DOMAINS_MS="${3:-0}" \
            PDNS_HANDLER_STATS_INTERVAL="${4:-0}" \
            "${compose[@]}" up -d --force-recreate mysql-handler
    ) >/dev/null
    wait_ready
}

probe() {
    docker run --rm \
        -v "${test_dir}:/tests:ro" \
        -v "${socket_volume}:/run/pdns" \
        python:3.12-slim \
        python /tests/probe.py --socket /run/pdns/handler.sock "$@"
}

mysql_exec() {
    docker exec -e MYSQL_PWD=test pdns-mysql-handler \
        mysql -uroot -N -B pdns -e "$1"
}

cd "${repo_root}"
if [[ "${P3_KEEP_HANDLER_DATA:-0}" != "1" ]]; then
    "${compose[@]}" rm -sf mysql-handler pdns-accelerator-handler >/dev/null 2>&1 || true
    docker volume rm -f pdns-accelerator_pdns-handler-mysql-data pdns-handler-socket         >/dev/null 2>&1 || true
fi
"${compose[@]}" up -d --build --wait mysql-handler pdns-accelerator-handler

docker exec -i -e MYSQL_PWD=test pdns-mysql-handler \
    mysql -uroot pdns < "${test_dir}/signed_seed.sql"

docker run --rm \
    -v "${repo_root}:/src:ro" \
    -v "${socket_volume}:/run/pdns" \
    -e TEST_HANDLER_SOCKET=/run/pdns/handler.sock \
    -e TEST_HANDLER_SIGNED=1 \
    -e CARGO_TARGET_DIR=/tmp/target \
    -e CARGO_HOME=/tmp/cargo \
    -w /src \
    rust:1.95-bookworm \
    cargo test -p handler-client --test live_adapter -- --nocapture

restart_handler 8 256 0
probe hello
probe ping
probe resolve --qname www.example.com. --expect-status 0 --contains c000020a
probe fault

restart_handler 8 256 1200
probe resolve --qname www.example.com. --deadline-ms 10 \
    --expect-status 4 >/tmp/pdns-handler-timeout.log
cat /tmp/pdns-handler-timeout.log

snapshot_log=/tmp/pdns-handler-snapshot.log
probe resolve --qname www.example.com. --deadline-ms 5000 \
    --expect-status 0 --contains c000020a --not-contains c000020b \
    --announce-sent >"${snapshot_log}" 2>&1 &
snapshot_pid=$!
for _ in $(seq 1 100); do
    if grep -q '^SENT$' "${snapshot_log}" 2>/dev/null; then
        break
    fi
    sleep 0.05
done
sleep 0.2
mysql_exec "UPDATE records SET content='192.0.2.11' \
    WHERE domain_id=1 AND name='www.example.com' AND type='A'"
if ! wait "${snapshot_pid}"; then
    cat "${snapshot_log}" >&2 || true
    mysql_exec "UPDATE records SET content='192.0.2.10' \
        WHERE domain_id=1 AND name='www.example.com' AND type='A'"
    exit 1
fi
cat "${snapshot_log}"
mysql_exec "UPDATE records SET content='192.0.2.10' \
    WHERE domain_id=1 AND name='www.example.com' AND type='A'"

ddl_index="idx_p3_concurrent_$$"
ddl_log=/tmp/pdns-handler-ddl.log
probe resolve --qname www.example.com. --deadline-ms 5000 \
    --expect-status 0 --contains c000020a --announce-sent \
    >"${ddl_log}" 2>&1 &
ddl_query_pid=$!
for _ in $(seq 1 100); do
    if grep -q '^SENT$' "${ddl_log}" 2>/dev/null; then
        break
    fi
    sleep 0.05
done
mysql_exec "ALTER TABLE records ADD INDEX ${ddl_index} (ttl)" &
ddl_pid=$!
if ! wait "${ddl_query_pid}"; then
    cat "${ddl_log}" >&2 || true
    wait "${ddl_pid}" || true
    mysql_exec "ALTER TABLE records DROP INDEX ${ddl_index}" || true
    exit 1
fi
cat "${ddl_log}"
wait "${ddl_pid}"
mysql_exec "ALTER TABLE records DROP INDEX ${ddl_index}"

restart_handler 1 1 800
probe concurrent --count 8 --deadline-ms 5000 --expect-overloaded

restart_handler 8 256 0
index_name="idx_p3_ttl_$$"
mysql_exec "ALTER TABLE records ADD INDEX ${index_name} (ttl)"
mysql_exec "ALTER TABLE records DROP INDEX ${index_name}"
probe resolve --qname www.example.com. --expect-status 0 --contains c000020a

docker restart pdns-mysql-handler >/dev/null
wait_ready
probe hello
probe resolve --qname www.example.com. --expect-status 0 --contains c000020a

restart_handler 8 256 0 1
probe resolve --qname www.example.com. --expect-status 0 --contains c000020a
probe resolve --qname missing.example.com. --expect-status 0
if ! docker logs pdns-mysql-handler 2>&1 | grep -q 'stats requests='; then
    docker logs pdns-mysql-handler >&2 || true
    echo "P4 handler metrics not emitted" >&2
    exit 1
fi
stats_line="$(docker logs pdns-mysql-handler 2>&1 | grep 'stats requests=' | tail -1)"
if ! grep -Eq 'zone_index_seeks=[1-9]|record_index_seeks=[1-9]' <<<"${stats_line}"; then
    docker logs pdns-mysql-handler >&2 || true
    echo "P4 handler index-seek metrics missing" >&2
    exit 1
fi
if ! grep -q 'suffix_index_seeks=[1-9]' <<<"${stats_line}" ||
   ! grep -q 'descendant_fallback_scans=0' <<<"${stats_line}"; then
    docker logs pdns-mysql-handler >&2 || true
    echo "P4 descendant suffix-index metrics missing" >&2
    exit 1
fi
restart_handler 8 256 0 0

echo "P3/P4/P5 handler fault suite passed"

#!/usr/bin/env bash
# ADR 0007 fallback verification for the C++ handler.
#
# DESTRUCTIVE to the disposable handler database: drops
# `records.domain_id_name_reversed` and `records.name_reversed`, probes ENT and
# unique-NXDOMAIN resolution, checks the aggregate metrics, then restores the
# migration from deploy/mysql/init/03-p4-name-reversed.sql.
#
# This only touches the `pdns-mysql-handler` container / `pdns-handler-socket`
# volume. Set PDNS_FALLBACK_TEST_CONFIRM=1 and make sure the handler DB is
# disposable before running.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
compose=(docker compose -f "${repo_root}/deploy/docker-compose.yml" --profile handler)
socket_volume=pdns-handler-socket
test_dir="${repo_root}/mysql-plugin/adapter/tests"
migration="${repo_root}/deploy/mysql/init/03-p4-name-reversed.sql"
container=pdns-mysql-handler
modified=0

log() {
    printf '%s\n' "$*" >&2
}

die() {
    log "fallback_test: $*"
    exit 1
}

wait_ready() {
    for _ in $(seq 1 60); do
        if docker exec "${container}" mysqladmin ping -uroot -ptest --silent >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    log "MySQL handler did not become ready"
    docker logs "${container}" >&2 || true
    return 1
}

wait_socket() {
    for _ in $(seq 1 60); do
        if docker exec "${container}" test -S /run/pdns/handler.sock >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    log "handler socket did not appear"
    docker logs "${container}" >&2 || true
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
    docker exec -e MYSQL_PWD=test "${container}" \
        mysql -uroot -N -B pdns -e "$1"
}

column_exists() {
    local count
    count="$(mysql_exec \
        "SELECT COUNT(*) FROM information_schema.columns \
         WHERE table_schema='pdns' AND table_name='records' \
         AND column_name='name_reversed'")"
    [[ "${count}" != "0" ]]
}

index_exists() {
    local count
    count="$(mysql_exec \
        "SELECT COUNT(*) FROM information_schema.statistics \
         WHERE table_schema='pdns' AND table_name='records' \
         AND index_name='domain_id_name_reversed'")"
    [[ "${count}" != "0" ]]
}

apply_migration() {
    docker exec -e MYSQL_PWD=test -i "${container}" \
        mysql -uroot pdns <"${migration}"
}

drop_reverse_schema() {
    if index_exists; then
        mysql_exec "ALTER TABLE records DROP INDEX domain_id_name_reversed"
    fi
    if column_exists; then
        mysql_exec "ALTER TABLE records DROP COLUMN name_reversed"
    fi
}

restore_reverse_schema() {
    if column_exists && index_exists; then
        return 0
    fi
    # Normalise to a clean state so the canonical migration can be replayed.
    if index_exists; then
        mysql_exec "ALTER TABLE records DROP INDEX domain_id_name_reversed" || return 1
    fi
    if column_exists; then
        mysql_exec "ALTER TABLE records DROP COLUMN name_reversed" || return 1
    fi
    apply_migration
}

cleanup() {
    local status=$?
    trap - EXIT INT TERM
    if [[ "${modified}" == "1" ]]; then
        log "fallback_test: restoring ADR 0007 reverse-name schema"
        if ! restore_reverse_schema; then
            log "fallback_test: FAILED to restore schema; replay ${migration} manually"
        fi
        log "fallback_test: restarting handler normally"
        if ! restart_handler 8 256 0 0; then
            log "fallback_test: WARNING: failed to restart handler normally"
        fi
    fi
    exit "${status}"
}
trap cleanup EXIT INT TERM

if [[ "${PDNS_FALLBACK_TEST_CONFIRM:-0}" != "1" ]]; then
    log "fallback_test: this drops name_reversed / domain_id_name_reversed from the"
    log "pdns-mysql-handler database, which MUST be disposable."
    log "Re-run with PDNS_FALLBACK_TEST_CONFIRM=1 to proceed."
    exit 2
fi

command -v docker >/dev/null 2>&1 || die "docker not found"
[[ "$(docker inspect -f '{{.State.Running}}' "${container}" 2>/dev/null || true)" == "true" ]] ||
    die "${container} is not running; run 'make handler-up' or 'make test-handler' first"
docker volume inspect "${socket_volume}" >/dev/null 2>&1 ||
    die "volume ${socket_volume} not found; run 'make handler-up' first"
[[ -f "${migration}" ]] || die "migration ${migration} not found"

wait_ready
if ! column_exists || ! index_exists; then
    die "expected ADR 0007 schema in handler DB; reset with 'make test-handler' first"
fi

log "fallback_test: dropping name_reversed / domain_id_name_reversed from disposable handler DB"
modified=1
drop_reverse_schema
if column_exists || index_exists; then
    die "failed to drop reverse-name schema"
fi

log "fallback_test: restarting handler with PDNS_HANDLER_STATS_INTERVAL=1"
restart_handler 8 256 0 1
wait_socket

probe hello || die "hello probe failed"
probe resolve --qname ent.example.com. --expect-status 0 ||
    die "ENT probe failed on legacy schema"
probe resolve --qname missing.example.com. --expect-status 0 ||
    die "unique-NXDOMAIN probe failed on legacy schema"

sleep 0.2
logs="$(docker logs "${container}" 2>&1 || true)"
stats_line="$(grep 'stats requests=' <<<"${logs}" | tail -1 || true)"
if [[ -z "${stats_line}" ]]; then
    printf '%s\n' "${logs}" >&2
    die "no 'stats requests=' line emitted (PDNS_HANDLER_STATS_INTERVAL=1)"
fi
printf 'fallback_test: %s\n' "${stats_line}" >&2
if ! grep -Eq 'descendant_fallback_scans=[1-9]' <<<"${stats_line}"; then
    printf '%s\n' "${logs}" >&2
    die "expected descendant_fallback_scans>0 on legacy schema"
fi
if ! grep -Eq 'suffix_index_seeks=0([^0-9]|$)' <<<"${stats_line}"; then
    printf '%s\n' "${logs}" >&2
    die "expected suffix_index_seeks=0 on legacy schema"
fi

log "fallback_test: ADR 0007 fallback verified (descendant scan, no suffix index)"

#!/usr/bin/env bash
set -euo pipefail

# Capture the local toolchain and compose-stack environment for a profiling run.
#
# Usage:
#   tools/capture_environment.sh [OUTPUT_PATH]
#
# With OUTPUT_PATH the report is written there (parent directories are created);
# without it the report is printed to stdout. This is a read-only, local capture:
# it installs nothing and never prints .env contents. Passwords in the compose
# config are redacted before they reach the report.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE_FILE="${ROOT_DIR}/deploy/docker-compose.yml"

if (( $# > 1 )); then
  printf 'usage: %s [OUTPUT_PATH]\n' "$0" >&2
  exit 2
fi

if (( $# == 1 )); then
  output="$1"
  mkdir -p "$(dirname "$output")"
  exec >"$output" 2>&1
fi

section() {
  printf '\n== %s ==\n' "$1"
}

redact() {
  # Redact obvious password/API-key values and URL credentials without touching
  # unrelated text. This is best-effort: it does not read .env directly.
  sed -E \
    -e 's#(://)[^@/[:space:]]*@#\1REDACTED@#g' \
    -e 's/((PASSWORD|PASS|PWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*[[:space:]]*[:=][[:space:]]*)[^[:space:]]+/\1REDACTED/Ig'
}

section "captured_at_utc"
date -u '+%Y-%m-%dT%H:%M:%SZ'

section "uname"
uname -a || true

section "cargo"
if command -v cargo >/dev/null 2>&1; then
  cargo --version
else
  printf 'cargo: not found\n'
fi

section "rustc"
if command -v rustc >/dev/null 2>&1; then
  rustc --version
else
  printf 'rustc: not found\n'
fi

section "docker_version"
if command -v docker >/dev/null 2>&1; then
  docker version || true
else
  printf 'docker: not found\n'
fi

section "docker_compose_version"
if command -v docker >/dev/null 2>&1; then
  docker compose version || true
else
  printf 'docker compose: not found\n'
fi

section "compose_images"
if command -v docker >/dev/null 2>&1 && [[ -f "$COMPOSE_FILE" ]]; then
  images="$(docker compose -f "$COMPOSE_FILE" --profile handler config --images 2>/dev/null || true)"
  if [[ -n "$images" ]]; then
    while IFS= read -r image; do
      [[ -z "$image" ]] && continue
      docker image inspect --format \
        '{{index .RepoTags 0}} id={{.Id}} created={{.Created}}' "$image" 2>/dev/null \
        || printf '%s: not present locally\n' "$image"
    done <<<"$images"
  else
    docker images --format '{{.Repository}}:{{.Tag}} id={{.ID}} created={{.Created}}' \
      | grep -E 'mysql|powerdns|poweradmin|pdns-|accelerator' || true
  fi
else
  printf 'compose images: docker or compose file unavailable\n'
fi

section "compose_ps"
if command -v docker >/dev/null 2>&1 && [[ -f "$COMPOSE_FILE" ]]; then
  docker compose -f "$COMPOSE_FILE" --profile handler ps || true
  printf '\n-- docker ps (all) --\n'
  docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}' || true
else
  printf 'docker ps: docker unavailable\n'
fi

section "mysql_versions"
for container in pdns-mysql pdns-mysql-handler; do
  if docker inspect --format '{{.State.Running}}' "$container" >/dev/null 2>&1; then
    printf '%s: ' "$container"
    docker exec "$container" mysql --version 2>/dev/null || printf 'mysql client unavailable\n'
  else
    printf '%s: not running\n' "$container"
  fi
done

section "compose_config (redacted)"
if command -v docker >/dev/null 2>&1 && [[ -f "$COMPOSE_FILE" ]]; then
  docker compose -f "$COMPOSE_FILE" --profile handler config 2>/dev/null | redact || true
else
  printf 'compose config: docker or compose file unavailable\n'
fi

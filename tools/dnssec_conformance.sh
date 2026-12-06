#!/usr/bin/env bash
# Independent-validator DNSSEC conformance harness for presigned and online
# signing.
#
# It generates real NSEC and NSEC3 zones with standard tooling, serves them from
# auth-server in disposable containers, and validates responses with BIND delv,
# Unbound unbound-host, and ldns drill. A deliberately unsigned record in an
# otherwise signed zone is the fail-closed negative control.
#
# A fourth server loads an unsigned zone plus a BIND-generated key bundle
# through `auth-server --dnssec-key-bundle` and exercises the memory online-
# signing path (NSEC denial only). Missing, unready, and world-readable key
# bundles must fail startup; referrals remain an explicit SERVFAIL.
#
# This harness does not cover NSEC3 online proofs, NSEC3 Opt-Out, key rollover,
# or a production resolver. See docs/profiling/p5-dnssec-conformance.md and
# docs/profiling/p5-online-conformance.md.
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd -- "$SCRIPT_DIR/.." && pwd)

ZONE="dnssec.example."
PORT=${DNSSEC_PORT:-15353}
TOOL_TIMEOUT=${DNSSEC_TOOL_TIMEOUT:-30}
TOOLS_IMAGE=${DNSSEC_TOOLS_IMAGE:-pdns-dnssec-conformance-tools:24.04}
GIT_REV=$(git -C "$REPO_ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo "nogit")
AUTH_IMAGE=${DNSSEC_AUTH_IMAGE:-pdns-accelerator-auth:dnssec-conformance-$GIT_REV}
KEEP_WORKDIR=${DNSSEC_KEEP_WORKDIR:-0}

usage() {
    cat <<'EOF'
Usage: tools/dnssec_conformance.sh [--evidence-dir DIR]

Runs presigned NSEC/NSEC3 cases and memory online-signing (NSEC) cases.

Environment:
  DNSSEC_EVIDENCE_DIR   evidence directory (default: docs/profiling/results/<UTC>/dnssec-conformance)
  DNSSEC_PORT           internal container DNS port (default: 15353)
  DNSSEC_TOOL_TIMEOUT   per-tool timeout in seconds (default: 30)
  DNSSEC_TOOLS_IMAGE    signing/validator image tag
  DNSSEC_AUTH_IMAGE     auth-server image tag
  DNSSEC_KEEP_WORKDIR   set to 1 to keep the temporary signing directory
EOF
}

EVIDENCE_DIR=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --evidence-dir)
            [[ $# -ge 2 ]] || { usage >&2; exit 2; }
            EVIDENCE_DIR=$2
            shift 2
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ -z $EVIDENCE_DIR ]]; then
    if [[ -n ${DNSSEC_EVIDENCE_DIR:-} ]]; then
        EVIDENCE_DIR=$DNSSEC_EVIDENCE_DIR
    else
        timestamp=$(date -u +%Y%m%dT%H%M%SZ)
        EVIDENCE_DIR="$REPO_ROOT/docs/profiling/results/$timestamp/dnssec-conformance"
    fi
fi

if [[ -e $EVIDENCE_DIR ]]; then
    echo "refusing to overwrite existing evidence directory: $EVIDENCE_DIR" >&2
    exit 2
fi
mkdir -p "$EVIDENCE_DIR/logs" "$EVIDENCE_DIR/zones"

WORK_PARENT=${TMPDIR:-/tmp}
if [[ -d /tmp/opencode ]]; then
    WORK_PARENT=/tmp/opencode
fi
WORK_DIR=$(mktemp -d "$WORK_PARENT/pdns-dnssec-conformance.XXXXXX")

RUN_ID=$$
NETWORK=pdns-dnssec-conformance-net-$RUN_ID
SERVER_NSEC=pdns-dnssec-conformance-nsec-$RUN_ID
SERVER_NSEC3=pdns-dnssec-conformance-nsec3-$RUN_ID
SERVER_BROKEN=pdns-dnssec-conformance-broken-$RUN_ID
SERVER_ONLINE=pdns-dnssec-conformance-online-$RUN_ID

PASS_COUNT=0
FAIL_COUNT=0
RESULTS_FILE="$EVIDENCE_DIR/results.txt"
: > "$RESULTS_FILE"

TOOLS_IMAGE_ID=""
AUTH_IMAGE_ID=""

cleanup() {
    set +e
    docker rm -f "$SERVER_NSEC" "$SERVER_NSEC3" "$SERVER_BROKEN" "$SERVER_ONLINE" \
        >/dev/null 2>&1
    docker network rm "$NETWORK" >/dev/null 2>&1
    if [[ $KEEP_WORKDIR != 1 && -n ${WORK_DIR:-} ]]; then
        rm -rf "$WORK_DIR"
    fi
}

finalize() {
    local rc=$?
    trap - EXIT
    set +e
    if [[ -n ${EVIDENCE_DIR:-} && -d ${EVIDENCE_DIR:-} ]]; then
        local presigned_pass presigned_fail online_pass online_fail
        presigned_pass=$(awk -F'\t' '
            $1 == "PASS" && ($2 ~ /^nsec-/ || $2 ~ /^nsec3-/ || $2 ~ /^broken-/) { n++ }
            END { print n + 0 }
        ' "$RESULTS_FILE")
        presigned_fail=$(awk -F'\t' '
            $1 == "FAIL" && ($2 ~ /^nsec-/ || $2 ~ /^nsec3-/ || $2 ~ /^broken-/) { n++ }
            END { print n + 0 }
        ' "$RESULTS_FILE")
        online_pass=$(awk -F'\t' '$1 == "PASS" && $2 ~ /^online-/ { n++ } END { print n + 0 }' "$RESULTS_FILE")
        online_fail=$(awk -F'\t' '$1 == "FAIL" && $2 ~ /^online-/ { n++ } END { print n + 0 }' "$RESULTS_FILE")
        {
            echo "dnssec-conformance"
            echo "timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
            echo "git_rev=$GIT_REV"
            echo "evidence_dir=$EVIDENCE_DIR"
            echo "zone=$ZONE"
            echo "internal_port=$PORT"
            echo "tools_image=$TOOLS_IMAGE"
            echo "tools_image_id=$TOOLS_IMAGE_ID"
            echo "auth_image=$AUTH_IMAGE"
            echo "auth_image_id=$AUTH_IMAGE_ID"
            echo "presigned_pass=$presigned_pass"
            echo "presigned_fail=$presigned_fail"
            echo "online_pass=$online_pass"
            echo "online_fail=$online_fail"
            echo "pass=$PASS_COUNT"
            echo "fail=$FAIL_COUNT"
            if [[ $FAIL_COUNT -eq 0 && $rc -eq 0 ]]; then
                echo "result=PASS"
            else
                echo "result=FAIL"
            fi
        } >"$EVIDENCE_DIR/summary.txt"
        echo
        echo "PASS=$PASS_COUNT FAIL=$FAIL_COUNT"
        echo "evidence: $EVIDENCE_DIR"
    fi
    cleanup
    if [[ $FAIL_COUNT -gt 0 && $rc -eq 0 ]]; then
        rc=1
    fi
    exit "$rc"
}
trap finalize EXIT

# ---------------------------------------------------------------------------
# Case bookkeeping and assertions
# ---------------------------------------------------------------------------

CASE_LABEL=""
CASE_OK=1
CASE_WHY=""
LAST_OUT=""
LAST_LOG=""
LAST_RC=0

begin_case() {
    CASE_LABEL=$1
    CASE_OK=1
    CASE_WHY=""
    LAST_OUT=""
    LAST_LOG=""
    LAST_RC=0
}

bad() {
    CASE_OK=0
    CASE_WHY+="$1; "
}

pass_case() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf 'PASS  %s\n' "$CASE_LABEL"
    printf 'PASS\t%s\n' "$CASE_LABEL" >>"$RESULTS_FILE"
}

fail_case() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf 'FAIL  %s: %s\n' "$CASE_LABEL" "$CASE_WHY"
    printf 'FAIL\t%s\t%s\n' "$CASE_LABEL" "$CASE_WHY" >>"$RESULTS_FILE"
    if [[ -n $LAST_LOG && -f $LAST_LOG ]]; then
        printf '      log: %s\n' "$LAST_LOG"
        sed -n '1,10p' "$LAST_LOG" | sed 's/^/      /'
    fi
}

end_case() {
    if [[ $CASE_OK -eq 1 ]]; then
        pass_case
    else
        fail_case
    fi
}

check_rc() {
    if [[ $LAST_RC -ne $1 ]]; then
        bad "exit status $LAST_RC (expected $1)"
    fi
}

check_contains() {
    if ! grep -Fq -- "$1" <<<"$LAST_OUT"; then
        bad "missing text '$1'"
    fi
}

check_not_contains() {
    if grep -Fq -- "$1" <<<"$LAST_OUT"; then
        bad "unexpected text '$1'"
    fi
}

check_regex() {
    if ! grep -Eq -- "$1" <<<"$LAST_OUT"; then
        bad "missing pattern '$1'"
    fi
}

check_not_regex() {
    if grep -Eq -- "$1" <<<"$LAST_OUT"; then
        bad "unexpected pattern '$1'"
    fi
}

# dig/kdig answer lines: owner ttl class type rdata.
check_rr() {
    local owner=$1 type=$2 rdata=${3:-}
    if ! awk -v o="$owner" -v t="$type" -v r="$rdata" '
        $1 == o && $4 == t && (r == "" || index($0, r) > 0) { found = 1 }
        END { exit !found }
    ' <<<"$LAST_OUT"; then
        bad "missing RR '$owner $type ${rdata}'"
    fi
}

check_rrsig() {
    local owner=$1 covered=$2
    if ! awk -v o="$owner" -v c="$covered" '
        $1 == o && $4 == "RRSIG" && $5 == c { found = 1 }
        END { exit !found }
    ' <<<"$LAST_OUT"; then
        bad "missing RRSIG covering '$covered' at '$owner'"
    fi
}

check_no_rrsig() {
    if grep -Eq '^[^;].*[[:space:]]RRSIG[[:space:]]' <<<"$LAST_OUT"; then
        bad "unexpected RRSIG in response"
    fi
}

check_no_dnssec_types() {
    if grep -Eq '^[^;].*[[:space:]](RRSIG|NSEC|NSEC3|NSEC3PARAM)[[:space:]]' <<<"$LAST_OUT"; then
        bad "unexpected DNSSEC record in response"
    fi
}

check_do_flag() {
    # dig prints "; EDNS: version: 0, flags: do;" while kdig prints
    # ";; Version: 0; flags: do;". Both are EDNS pseudosection lines.
    if ! grep -Eq '^;;? .*flags:.*\bdo\b' <<<"$LAST_OUT"; then
        bad "response did not echo the DO bit"
    fi
}

check_no_do_flag() {
    if grep -Eq '^;;? .*flags:.*\bdo\b' <<<"$LAST_OUT"; then
        bad "response unexpectedly echoed the DO bit"
    fi
}

# ---------------------------------------------------------------------------
# Container helpers
# ---------------------------------------------------------------------------

run_tool() {
    local label=$1
    shift
    LAST_LOG="$EVIDENCE_DIR/logs/${label}.log"
    LAST_RC=0
    timeout "$TOOL_TIMEOUT" docker run --rm --network "$NETWORK" \
        -v "$WORK_DIR:/work:ro" -w /work "$TOOLS_IMAGE" "$@" \
        >"$LAST_LOG" 2>&1 || LAST_RC=$?
    LAST_OUT=$(cat "$LAST_LOG")
    return 0
}

run_dig() {
    local label=$1 server=$2
    shift 2
    run_tool "$label" dig @"$server" -p "$PORT" +time=2 +tries=1 \
        +noall +answer +authority +additional +comments "$@"
}

run_delv() {
    local label=$1 server=$2 zone=$3 transport=$4
    shift 4
    local -a tcp=()
    if [[ $transport == tcp ]]; then
        tcp=(+tcp)
    fi
    run_tool "$label" delv @"$server" -p "$PORT" \
        -a "/work/$zone/anchor.delv.conf" +root="$ZONE" "${tcp[@]}" "$@"
}

run_unbound() {
    local label=$1 zone=$2 qname=$3 qtype=$4
    run_tool "$label" unbound-host -C "/work/$zone/unbound.conf" -v -t "$qtype" "$qname"
}

run_drill() {
    local label=$1 server=$2 zone=$3 qname=$4 qtype=$5
    run_tool "$label" drill -S -k "/work/$zone/anchor.dnskey" \
        @"$server" -p "$PORT" "$qname" "$qtype"
}

delv_case() {
    local label=$1 zone=$2 server=$3 qname=$4 qtype=$5 expected=$6
    local transport=${7:-udp} rdata=${8:-}
    begin_case "$label"
    run_delv "$label" "$server" "$zone" "$transport" "$qname" "$qtype"
    check_rc 0
    if [[ $expected == negative ]]; then
        check_contains "; negative response, fully validated"
    else
        check_contains "; fully validated"
    fi
    check_not_regex 'broken trust chain|no valid RRSIG|no valid signature|DNS format error|resolution failed: failure'
    if [[ -n $rdata ]]; then
        check_contains "$rdata"
    fi
    end_case
}

unbound_case() {
    local label=$1 zone=$2 qname=$3 qtype=$4 expected=${5:-}
    begin_case "$label"
    run_unbound "$label" "$zone" "$qname" "$qtype"
    check_rc 0
    check_contains "(secure)"
    check_not_contains "(bogus)"
    check_not_contains "(insecure)"
    if [[ -n $expected ]]; then
        check_contains "$expected"
    fi
    end_case
}

drill_case() {
    local label=$1 server=$2 zone=$3 qname=$4 qtype=$5
    begin_case "$label"
    run_drill "$label" "$server" "$zone" "$qname" "$qtype"
    check_rc 0
    check_contains "Chase successful"
    check_not_contains "Chase failed"
    check_not_regex 'No trusted keys|no valid RRSIG|No DNSSEC public key'
    end_case
}

# ---------------------------------------------------------------------------
# Build and sign fixtures
# ---------------------------------------------------------------------------

echo "building tools image $TOOLS_IMAGE"
{
    echo "# docker build $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    docker build -t "$TOOLS_IMAGE" \
        -f "$REPO_ROOT/tools/dnssec-conformance/Dockerfile" \
        "$REPO_ROOT/tools/dnssec-conformance"
} >"$EVIDENCE_DIR/build-tools.log" 2>&1
TOOLS_IMAGE_ID=$(docker image inspect -f '{{.Id}}' "$TOOLS_IMAGE")

echo "building auth-server image $AUTH_IMAGE"
{
    echo "# docker build $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    docker build -f "$REPO_ROOT/deploy/Dockerfile.auth" -t "$AUTH_IMAGE" "$REPO_ROOT"
} >"$EVIDENCE_DIR/build-auth.log" 2>&1
AUTH_IMAGE_ID=$(docker image inspect -f '{{.Id}}' "$AUTH_IMAGE")

generate_nsec() {
    local dir="$WORK_DIR/gen-nsec"
    mkdir -p "$dir"
    cp "$REPO_ROOT/tools/dnssec-conformance/zones/zone-nsec.in" "$dir/zone.zone"
    if ! docker run --rm --user "$(id -u):$(id -g)" -v "$dir:/work" -w /work \
        "$TOOLS_IMAGE" bash -lc '
            set -euo pipefail
            export TZ=UTC
            ksk=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -n ZONE dnssec.example.)
            zsk=$(dnssec-keygen -q -a ECDSAP256SHA256 -n ZONE dnssec.example.)
            child=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -n ZONE child.dnssec.example.)
            dnssec-dsfromkey -T 300 "$child" >> zone.zone
            dnssec-signzone -q -K . -S -o dnssec.example. \
                -s now-3600 -e now+2592000 -f zone.signed zone.zone
            test -s zone.signed
        ' >"$EVIDENCE_DIR/logs/sign-nsec.log" 2>&1; then
        echo "NSEC fixture signing failed; see $EVIDENCE_DIR/logs/sign-nsec.log" >&2
        return 1
    fi
    cp "$dir/zone.zone" "$EVIDENCE_DIR/zones/nsec.zone"
    cp "$dir/zone.signed" "$EVIDENCE_DIR/zones/nsec.zone.signed"
    write_anchor "$dir" "$EVIDENCE_DIR/zones/nsec"
}

generate_nsec3() {
    local dir="$WORK_DIR/gen-nsec3"
    mkdir -p "$dir"
    cp "$REPO_ROOT/tools/dnssec-conformance/zones/zone-nsec3.in" "$dir/zone.zone"
    if ! docker run --rm --user "$(id -u):$(id -g)" -v "$dir:/work" -w /work \
        "$TOOLS_IMAGE" bash -lc '
            set -euo pipefail
            export TZ=UTC
            ksk=$(ldns-keygen -a ECDSAP256SHA256 -k dnssec.example)
            zsk=$(ldns-keygen -a ECDSAP256SHA256 dnssec.example)
            child=$(ldns-keygen -a ECDSAP256SHA256 -k child.dnssec.example)
            cat "$child.ds" >> zone.zone
            ldns-signzone -n -t 0 -s AABBCCDD -o dnssec.example \
                -f zone.signed zone.zone "$ksk" "$zsk"
            test -s zone.signed
        ' >"$EVIDENCE_DIR/logs/sign-nsec3.log" 2>&1; then
        echo "NSEC3 fixture signing failed; see $EVIDENCE_DIR/logs/sign-nsec3.log" >&2
        return 1
    fi
    cp "$dir/zone.zone" "$EVIDENCE_DIR/zones/nsec3.zone"
    cp "$dir/zone.signed" "$EVIDENCE_DIR/zones/nsec3.zone.signed"
    write_anchor "$dir" "$EVIDENCE_DIR/zones/nsec3"
    NSEC3_OWNER=$(awk '$4 == "NSEC3" { print $1; exit }' "$dir/zone.signed")
    if [[ -z $NSEC3_OWNER ]]; then
        echo "could not find an NSEC3 owner in the signed NSEC3 zone" >&2
        return 1
    fi
}

write_anchor() {
    local dir=$1 evidence_prefix=$2
    awk -v zone="$ZONE" '
        $3 == "DNSKEY" && $4 == 257 && $1 == zone {
            key = ""
            for (i = 7; i <= NF; i++) {
                if ($i ~ /^;/) break
                key = key $i
            }
            print $1, $2, $3, $4, $5, $6, key
            exit
        }
    ' "$dir"/K*.key >"$dir/anchor.dnskey"
    if [[ ! -s $dir/anchor.dnskey ]]; then
        echo "could not extract a zone KSK from $dir" >&2
        return 1
    fi
    awk '{
        printf "trust-anchors {\n  %s static-key %s %s %s \"%s\";\n};\n",
            $1, $4, $5, $6, $7
    }' "$dir/anchor.dnskey" >"$dir/anchor.delv.conf"
    cp "$dir/anchor.dnskey" "$evidence_prefix.anchor.dnskey"
    cp "$dir/anchor.delv.conf" "$evidence_prefix.anchor.delv.conf"
}

generate_broken() {
    local dir="$WORK_DIR/gen-broken"
    mkdir -p "$dir"
    cp "$WORK_DIR/gen-nsec/zone.signed" "$dir/zone.signed"
    printf 'unsigned.dnssec.example. 300 IN A 192.0.2.200\n' >>"$dir/zone.signed"
    cp "$dir/zone.signed" "$EVIDENCE_DIR/zones/broken.zone.signed"
}

# Generates an unsigned zone and a BIND-format key bundle for the memory
# online-signing path. The bundle keeps BIND's cryptokeys-compatible private
# text verbatim; only the numeric stem and the metadata sidecar are added.
generate_online() {
    local dir="$WORK_DIR/gen-online"
    mkdir -p "$dir/keys-bundle"
    cp "$REPO_ROOT/tools/dnssec-conformance/zones/zone-nsec.in" "$dir/zone.unsigned"
    if ! docker run --rm --user "$(id -u):$(id -g)" -v "$dir:/work" -w /work \
        "$TOOLS_IMAGE" bash -lc '
            set -euo pipefail
            export TZ=UTC
            ksk=$(dnssec-keygen -q -a ECDSAP256SHA256 -f KSK -n ZONE dnssec.example.)
            zsk=$(dnssec-keygen -q -a ECDSAP256SHA256 -n ZONE dnssec.example.)
            # Keep the original K*.key files at the work-dir root so the same
            # trust-anchor extraction as the presigned fixture can read the KSK.
            mkdir -p keys-bundle
            cp "$ksk.key" keys-bundle/1.key
            cp "$ksk.private" keys-bundle/1.private
            cp "$zsk.key" keys-bundle/2.key
            cp "$zsk.private" keys-bundle/2.private
            printf "active=true\npublished=true\nttl=300\ndomain_id=1\nzone=dnssec.example.\n" > keys-bundle/1.meta
            printf "active=true\npublished=true\nttl=300\ndomain_id=1\nzone=dnssec.example.\n" > keys-bundle/2.meta
            chmod 0644 keys-bundle/1.key keys-bundle/1.meta keys-bundle/2.key keys-bundle/2.meta
            chmod 0600 keys-bundle/1.private keys-bundle/2.private
            test -s keys-bundle/1.key
            test -s keys-bundle/1.private
            test -s keys-bundle/2.key
            test -s keys-bundle/2.private
        ' >"$EVIDENCE_DIR/logs/gen-online.log" 2>&1; then
        echo "online-signing key generation failed; see $EVIDENCE_DIR/logs/gen-online.log" >&2
        return 1
    fi
    write_anchor "$dir" "$EVIDENCE_DIR/zones/online"
    cp "$dir/zone.unsigned" "$EVIDENCE_DIR/zones/online.zone"
    mkdir -p "$EVIDENCE_DIR/zones/online.keys"
    cp "$dir"/keys-bundle/*.key "$dir"/keys-bundle/*.meta \
        "$EVIDENCE_DIR/zones/online.keys/"
}

# Builds two deliberately unusable bundles for startup fail-closed controls:
# one has no active key, one has a group/world-readable private file.
generate_online_negative_bundles() {
    local source="$WORK_DIR/gen-online/keys-bundle"
    local dir

    dir="$WORK_DIR/gen-online-unready"
    mkdir -p "$dir/keys-bundle"
    cp "$WORK_DIR/gen-online/zone.unsigned" "$dir/zone.unsigned"
    cp "$source/1.key" "$source/1.private" "$dir/keys-bundle/"
    printf 'active=false\npublished=true\nttl=300\n' >"$dir/keys-bundle/1.meta"
    chmod 0644 "$dir/keys-bundle/1.key" "$dir/keys-bundle/1.meta"
    chmod 0600 "$dir/keys-bundle/1.private"

    dir="$WORK_DIR/gen-online-badperm"
    mkdir -p "$dir/keys-bundle"
    cp "$WORK_DIR/gen-online/zone.unsigned" "$dir/zone.unsigned"
    cp "$source/1.key" "$source/1.private" "$dir/keys-bundle/"
    printf 'active=true\npublished=true\nttl=300\n' >"$dir/keys-bundle/1.meta"
    chmod 0644 "$dir/keys-bundle/1.key" "$dir/keys-bundle/1.meta"
    chmod 0644 "$dir/keys-bundle/1.private"
}

create_network() {
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
    docker network create "$NETWORK" >/dev/null
}

start_server() {
    local name=$1 dir=$2
    docker rm -f "$name" >/dev/null 2>&1 || true
    if ! docker run -d --network "$NETWORK" --name "$name" \
        -v "$dir:/zones:ro" "$AUTH_IMAGE" \
        --listen "0.0.0.0:$PORT" --zone-file /zones/zone.signed --origin "$ZONE" \
        >/dev/null; then
        echo "failed to start container $name" >&2
        return 1
    fi
}

start_online_server() {
    local name=$1 dir=$2
    docker rm -f "$name" >/dev/null 2>&1 || true
    if ! docker run -d --network "$NETWORK" --name "$name" \
        -v "$dir:/zones:ro" "$AUTH_IMAGE" \
        --listen "0.0.0.0:$PORT" --zone-file /zones/zone.unsigned --origin "$ZONE" \
        --dnssec-key-bundle /zones/keys-bundle >/dev/null; then
        echo "failed to start container $name" >&2
        return 1
    fi
}

wait_server() {
    local name=$1
    local i
    for i in $(seq 1 60); do
        if ! docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null | grep -q true; then
            docker logs "$name" >"$EVIDENCE_DIR/logs/$name.container.log" 2>&1 || true
            echo "container $name exited during startup" >&2
            return 1
        fi
        if docker run --rm --network "$NETWORK" "$TOOLS_IMAGE" \
            dig +time=1 +tries=1 +short @"$name" -p "$PORT" "$ZONE" SOA 2>/dev/null \
            | grep -q .; then
            return 0
        fi
        sleep 0.2
    done
    docker logs "$name" >"$EVIDENCE_DIR/logs/$name.container.log" 2>&1 || true
    echo "container $name did not become ready" >&2
    return 1
}

# Runs auth-server with an unusable bundle and asserts that it exits non-zero
# before logging the "starting authoritative data plane" message. The container
# gets no network and no published port, so a regression cannot answer queries.
expect_startup_failure() {
    local label=$1 dir=$2
    shift 2
    local name="pdns-dnssec-conformance-startup-${label}-${RUN_ID}"
    local wait_rc=0
    local wait_out=""
    local running="false"

    begin_case "$label"
    LAST_LOG="$EVIDENCE_DIR/logs/${label}.log"
    docker rm -f "$name" >/dev/null 2>&1 || true
    if ! docker run -d --network none --name "$name" -v "$dir:/zones:ro" \
        "$AUTH_IMAGE" --listen 127.0.0.1:0 --zone-file /zones/zone.unsigned \
        --origin "$ZONE" "$@" >/dev/null; then
        bad "failed to launch the auth-server container"
        end_case
        return
    fi
    wait_out=$(timeout "$TOOL_TIMEOUT" docker wait "$name" 2>/dev/null) || wait_rc=$?
    running=$(docker inspect -f '{{.State.Running}}' "$name" 2>/dev/null || echo false)
    docker logs "$name" >"$LAST_LOG" 2>&1 || true
    LAST_OUT=$(cat "$LAST_LOG")
    docker rm -f "$name" >/dev/null 2>&1 || true

    if [[ $wait_rc -eq 124 || $running == true ]]; then
        bad "server kept running instead of failing startup"
    elif [[ $wait_rc -ne 0 ]]; then
        bad "docker wait failed (status $wait_rc)"
    elif [[ $wait_out == 0 ]]; then
        bad "server exited successfully instead of failing closed"
    fi
    check_not_contains "starting authoritative data plane"
    end_case
}

write_unbound_config() {
    local dir=$1 name=$2 ip=$3
    cat >"$dir/unbound.conf" <<EOF
server:
  do-not-query-localhost: no
  trust-anchor-file: "/work/$name/anchor.dnskey"
  verbosity: 1
forward-zone:
  name: "."
  forward-addr: $ip@$PORT
EOF
}

{
    echo "generated_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "host=$(uname -a)"
    echo "git_rev=$GIT_REV"
    echo "docker=$(docker version --format '{{.Client.Version}} client / {{.Server.Version}} server' 2>&1)"
    echo "compose=$(docker compose version 2>&1 | head -1)"
    echo "ubuntu_image=$(docker image inspect -f '{{.Id}}' ubuntu:24.04 2>&1)"
    echo
    echo "--- tool versions ---"
    docker run --rm "$TOOLS_IMAGE" bash -lc '
        dnssec-keygen -V
        dnssec-signzone -V
        ldns-signzone -v
        delv -v
        dig -v
        drill -v 2>&1 | head -1
        kdig -V 2>&1 | head -1
        unbound-host -h 2>&1 | grep -E "Version|unbound" | tail -2
    ' 2>&1 || true
} >"$EVIDENCE_DIR/environment.txt"

if ! generate_nsec; then
    exit 1
fi
if ! generate_nsec3; then
    exit 1
fi
generate_broken
if ! generate_online; then
    exit 1
fi
generate_online_negative_bundles

create_network
echo "starting servers on internal port $PORT"
start_server "$SERVER_NSEC" "$WORK_DIR/gen-nsec"
start_server "$SERVER_NSEC3" "$WORK_DIR/gen-nsec3"
start_server "$SERVER_BROKEN" "$WORK_DIR/gen-broken"
start_online_server "$SERVER_ONLINE" "$WORK_DIR/gen-online"
if ! wait_server "$SERVER_NSEC"; then exit 1; fi
if ! wait_server "$SERVER_NSEC3"; then exit 1; fi
if ! wait_server "$SERVER_BROKEN"; then exit 1; fi
if ! wait_server "$SERVER_ONLINE"; then exit 1; fi

NSEC_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$SERVER_NSEC")
NSEC3_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$SERVER_NSEC3")
ONLINE_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$SERVER_ONLINE")
write_unbound_config "$WORK_DIR/gen-nsec" gen-nsec "$NSEC_IP"
write_unbound_config "$WORK_DIR/gen-nsec3" gen-nsec3 "$NSEC3_IP"
write_unbound_config "$WORK_DIR/gen-online" gen-online "$ONLINE_IP"

# ---------------------------------------------------------------------------
# Cases: NSEC zone (BIND signer)
# ---------------------------------------------------------------------------

delv_case nsec-positive-a-udp gen-nsec "$SERVER_NSEC" www.dnssec.example. A positive udp 192.0.2.10
delv_case nsec-positive-a-tcp gen-nsec "$SERVER_NSEC" www.dnssec.example. A positive tcp 192.0.2.10
delv_case nsec-positive-mx gen-nsec "$SERVER_NSEC" dnssec.example. MX positive udp "10 mail.dnssec.example."
delv_case nsec-positive-txt gen-nsec "$SERVER_NSEC" dnssec.example. TXT positive udp "conformance"
delv_case nsec-nodata-www-txt gen-nsec "$SERVER_NSEC" www.dnssec.example. TXT negative udp
delv_case nsec-nodata-txtonly-a gen-nsec "$SERVER_NSEC" txtonly.dnssec.example. A negative udp
delv_case nsec-nodata-ent gen-nsec "$SERVER_NSEC" ent.dnssec.example. A negative udp
delv_case nsec-nxdomain gen-nsec "$SERVER_NSEC" missing.dnssec.example. A negative udp
delv_case nsec-nxdomain-tcp gen-nsec "$SERVER_NSEC" missing.dnssec.example. A negative tcp
delv_case nsec-wildcard-a gen-nsec "$SERVER_NSEC" foo.wild.dnssec.example. A positive udp 192.0.2.99
delv_case nsec-wildcard-nodata gen-nsec "$SERVER_NSEC" foo.wild.dnssec.example. AAAA negative udp
delv_case nsec-ds gen-nsec "$SERVER_NSEC" child.dnssec.example. DS positive udp
delv_case nsec-insecure-ds gen-nsec "$SERVER_NSEC" insecure.dnssec.example. DS negative udp
delv_case nsec-dname gen-nsec "$SERVER_NSEC" bot.dname.dnssec.example. A positive udp 192.0.2.77
delv_case nsec-alias-cname gen-nsec "$SERVER_NSEC" alias.dnssec.example. A positive udp 192.0.2.10
delv_case nsec-dnskey gen-nsec "$SERVER_NSEC" dnssec.example. DNSKEY positive udp

case_nsec_do0_a() {
    begin_case nsec-do0-a
    run_dig nsec-do0-a "$SERVER_NSEC" www.dnssec.example. A
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. A 192.0.2.10
    check_no_rrsig
    check_no_do_flag
    end_case
}

case_nsec_do1_a() {
    begin_case nsec-do1-a
    run_dig nsec-do1-a "$SERVER_NSEC" +dnssec www.dnssec.example. A
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. A 192.0.2.10
    check_rrsig www.dnssec.example. A
    check_do_flag
    end_case
}

case_nsec_do0_nxdomain() {
    begin_case nsec-do0-nxdomain
    run_dig nsec-do0-nxdomain "$SERVER_NSEC" missing.dnssec.example. A
    check_contains "status: NXDOMAIN"
    check_rr dnssec.example. SOA
    check_no_rrsig
    check_no_dnssec_types
    check_no_do_flag
    end_case
}

case_nsec_do1_nxdomain() {
    begin_case nsec-do1-nxdomain-proof
    run_dig nsec-do1-nxdomain-proof "$SERVER_NSEC" +dnssec missing.dnssec.example. A
    check_contains "status: NXDOMAIN"
    check_rr dnssec.example. SOA
    check_regex '^[^;].*[[:space:]]NSEC[[:space:]]'
    check_regex '^[^;].*[[:space:]]RRSIG[[:space:]]+NSEC[[:space:]]'
    check_do_flag
    end_case
}

case_nsec_dnskey_do0() {
    begin_case nsec-dnskey-do0
    run_dig nsec-dnskey-do0 "$SERVER_NSEC" dnssec.example. DNSKEY
    check_contains "status: NOERROR"
    check_rr dnssec.example. DNSKEY
    check_no_rrsig
    check_no_do_flag
    end_case
}

case_nsec_dnskey_do1() {
    begin_case nsec-dnskey-do1
    run_dig nsec-dnskey-do1 "$SERVER_NSEC" +dnssec dnssec.example. DNSKEY
    check_contains "status: NOERROR"
    check_rr dnssec.example. DNSKEY
    check_rrsig dnssec.example. DNSKEY
    check_do_flag
    end_case
}

case_nsec_rrsig_explicit() {
    begin_case nsec-rrsig-explicit-do0
    run_dig nsec-rrsig-explicit-do0 "$SERVER_NSEC" www.dnssec.example. RRSIG
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. RRSIG
    check_not_regex '^[^;].*[[:space:]]A[[:space:]]+192\.0\.2\.10'
    check_no_do_flag
    end_case
}

case_nsec_nsec_explicit() {
    begin_case nsec-nsec-explicit
    run_dig nsec-nsec-explicit "$SERVER_NSEC" +dnssec www.dnssec.example. NSEC
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. NSEC
    check_rrsig www.dnssec.example. NSEC
    check_do_flag
    end_case
}

case_nsec_referral_secure() {
    begin_case nsec-referral-secure
    run_dig nsec-referral-secure "$SERVER_NSEC" +dnssec +norecurse host.child.dnssec.example. A
    check_contains "status: NOERROR"
    check_not_regex 'flags: [^;]*\baa\b'
    check_rr child.dnssec.example. NS
    check_rr child.dnssec.example. DS
    check_rrsig child.dnssec.example. DS
    check_rr ns.child.dnssec.example. A 192.0.2.60
    check_do_flag
    end_case
}

case_nsec_referral_insecure() {
    begin_case nsec-referral-insecure
    run_dig nsec-referral-insecure "$SERVER_NSEC" +dnssec +norecurse host.insecure.dnssec.example. A
    check_contains "status: NOERROR"
    check_not_regex 'flags: [^;]*\baa\b'
    check_rr insecure.dnssec.example. NS
    check_rr insecure.dnssec.example. NSEC
    check_rrsig insecure.dnssec.example. NSEC
    check_rr ns.insecure.dnssec.example. A 192.0.2.61
    check_do_flag
    end_case
}

case_nsec_dname_wire() {
    begin_case nsec-dname-wire
    run_dig nsec-dname-wire "$SERVER_NSEC" +dnssec bot.dname.dnssec.example. A
    check_contains "status: NOERROR"
    check_rr dname.dnssec.example. DNAME target.dnssec.example.
    check_rrsig dname.dnssec.example. DNAME
    check_rr bot.dname.dnssec.example. CNAME bot.target.dnssec.example.
    check_not_regex '^[^;].*[[:space:]]RRSIG[[:space:]]+CNAME[[:space:]]'
    check_do_flag
    end_case
}

case_nsec_kdig_tcp() {
    begin_case nsec-kdig-tcp
    run_tool nsec-kdig-tcp kdig +tcp +dnssec @"$SERVER_NSEC" -p "$PORT" www.dnssec.example. A
    check_rc 0
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. A 192.0.2.10
    check_rrsig www.dnssec.example. A
    check_do_flag
    end_case
}

case_nsec_do0_a
case_nsec_do1_a
case_nsec_do0_nxdomain
case_nsec_do1_nxdomain
case_nsec_dnskey_do0
case_nsec_dnskey_do1
case_nsec_rrsig_explicit
case_nsec_nsec_explicit
case_nsec_referral_secure
case_nsec_referral_insecure
case_nsec_dname_wire
case_nsec_kdig_tcp

unbound_case nsec-unbound-positive gen-nsec www.dnssec.example. A 192.0.2.10
unbound_case nsec-unbound-nxdomain gen-nsec missing.dnssec.example. A NXDOMAIN
unbound_case nsec-unbound-wildcard gen-nsec foo.wild.dnssec.example. A 192.0.2.99
unbound_case nsec-unbound-ds gen-nsec child.dnssec.example. DS "DS record"
unbound_case nsec-unbound-insecure-ds gen-nsec insecure.dnssec.example. DS "no DS record"
unbound_case nsec-unbound-dname gen-nsec bot.dname.dnssec.example. A 192.0.2.77

drill_case nsec-drill-positive "$SERVER_NSEC" gen-nsec www.dnssec.example. A
drill_case nsec-drill-nxdomain "$SERVER_NSEC" gen-nsec missing.dnssec.example. A
drill_case nsec-drill-wildcard "$SERVER_NSEC" gen-nsec foo.wild.dnssec.example. A
drill_case nsec-drill-ds "$SERVER_NSEC" gen-nsec child.dnssec.example. DS
drill_case nsec-drill-insecure-ds "$SERVER_NSEC" gen-nsec insecure.dnssec.example. DS

# ---------------------------------------------------------------------------
# Cases: NSEC3 zone (ldns signer)
# ---------------------------------------------------------------------------

delv_case nsec3-positive-a-udp gen-nsec3 "$SERVER_NSEC3" www.dnssec.example. A positive udp 192.0.2.10
delv_case nsec3-positive-a-tcp gen-nsec3 "$SERVER_NSEC3" www.dnssec.example. A positive tcp 192.0.2.10
delv_case nsec3-nodata-www-txt gen-nsec3 "$SERVER_NSEC3" www.dnssec.example. TXT negative udp
delv_case nsec3-nodata-ent gen-nsec3 "$SERVER_NSEC3" ent.dnssec.example. A negative udp
delv_case nsec3-nxdomain gen-nsec3 "$SERVER_NSEC3" missing.dnssec.example. A negative udp
delv_case nsec3-nxdomain-tcp gen-nsec3 "$SERVER_NSEC3" missing.dnssec.example. A negative tcp
delv_case nsec3-wildcard-a gen-nsec3 "$SERVER_NSEC3" foo.wild.dnssec.example. A positive udp 192.0.2.99
delv_case nsec3-wildcard-nodata gen-nsec3 "$SERVER_NSEC3" foo.wild.dnssec.example. AAAA negative udp
delv_case nsec3-ds gen-nsec3 "$SERVER_NSEC3" child.dnssec.example. DS positive udp
delv_case nsec3-insecure-ds gen-nsec3 "$SERVER_NSEC3" insecure.dnssec.example. DS negative udp
delv_case nsec3-dname gen-nsec3 "$SERVER_NSEC3" bot.dname.dnssec.example. A positive udp 192.0.2.77
delv_case nsec3-dnskey gen-nsec3 "$SERVER_NSEC3" dnssec.example. DNSKEY positive udp

case_nsec3_do0_a() {
    begin_case nsec3-do0-a
    run_dig nsec3-do0-a "$SERVER_NSEC3" www.dnssec.example. A
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. A 192.0.2.10
    check_no_rrsig
    check_no_do_flag
    end_case
}

case_nsec3_do1_a() {
    begin_case nsec3-do1-a
    run_dig nsec3-do1-a "$SERVER_NSEC3" +dnssec www.dnssec.example. A
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. A 192.0.2.10
    check_rrsig www.dnssec.example. A
    check_do_flag
    end_case
}

case_nsec3_do0_nxdomain() {
    begin_case nsec3-do0-nxdomain
    run_dig nsec3-do0-nxdomain "$SERVER_NSEC3" missing.dnssec.example. A
    check_contains "status: NXDOMAIN"
    check_rr dnssec.example. SOA
    check_no_rrsig
    check_no_dnssec_types
    check_no_do_flag
    end_case
}

case_nsec3_do1_nxdomain() {
    begin_case nsec3-do1-nxdomain-proof
    run_dig nsec3-do1-nxdomain-proof "$SERVER_NSEC3" +dnssec missing.dnssec.example. A
    check_contains "status: NXDOMAIN"
    check_rr dnssec.example. SOA
    check_regex '^[^;].*[[:space:]]NSEC3[[:space:]]'
    check_regex '^[^;].*[[:space:]]RRSIG[[:space:]]+NSEC3[[:space:]]'
    check_do_flag
    end_case
}

case_nsec3_dnskey_do0() {
    begin_case nsec3-dnskey-do0
    run_dig nsec3-dnskey-do0 "$SERVER_NSEC3" dnssec.example. DNSKEY
    check_contains "status: NOERROR"
    check_rr dnssec.example. DNSKEY
    check_no_rrsig
    check_no_do_flag
    end_case
}

case_nsec3_dnskey_do1() {
    begin_case nsec3-dnskey-do1
    run_dig nsec3-dnskey-do1 "$SERVER_NSEC3" +dnssec dnssec.example. DNSKEY
    check_contains "status: NOERROR"
    check_rr dnssec.example. DNSKEY
    check_rrsig dnssec.example. DNSKEY
    check_do_flag
    end_case
}

case_nsec3_rrsig_explicit() {
    begin_case nsec3-rrsig-explicit-do0
    run_dig nsec3-rrsig-explicit-do0 "$SERVER_NSEC3" www.dnssec.example. RRSIG
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. RRSIG
    check_not_regex '^[^;].*[[:space:]]A[[:space:]]+192\.0\.2\.10'
    check_no_do_flag
    end_case
}

case_nsec3_nsec3_explicit() {
    begin_case nsec3-nsec3-explicit
    run_dig nsec3-nsec3-explicit "$SERVER_NSEC3" +dnssec "$NSEC3_OWNER" NSEC3
    check_contains "status: NOERROR"
    check_rr "$NSEC3_OWNER" NSEC3
    check_rrsig "$NSEC3_OWNER" NSEC3
    check_do_flag
    end_case
}

case_nsec3_nsec3param_explicit() {
    begin_case nsec3-nsec3param-explicit
    run_dig nsec3-nsec3param-explicit "$SERVER_NSEC3" +dnssec dnssec.example. NSEC3PARAM
    check_contains "status: NOERROR"
    check_rr dnssec.example. NSEC3PARAM "1 0 0 AABBCCDD"
    check_rrsig dnssec.example. NSEC3PARAM
    check_do_flag
    end_case
}

case_nsec3_referral_secure() {
    begin_case nsec3-referral-secure
    run_dig nsec3-referral-secure "$SERVER_NSEC3" +dnssec +norecurse host.child.dnssec.example. A
    check_contains "status: NOERROR"
    check_not_regex 'flags: [^;]*\baa\b'
    check_rr child.dnssec.example. NS
    check_rr child.dnssec.example. DS
    check_rrsig child.dnssec.example. DS
    check_rr ns.child.dnssec.example. A 192.0.2.60
    check_do_flag
    end_case
}

case_nsec3_referral_insecure() {
    begin_case nsec3-referral-insecure
    run_dig nsec3-referral-insecure "$SERVER_NSEC3" +dnssec +norecurse host.insecure.dnssec.example. A
    check_contains "status: NOERROR"
    check_not_regex 'flags: [^;]*\baa\b'
    check_rr insecure.dnssec.example. NS
    # NSEC3 proof owners are hashed names, not the delegation owner.
    check_regex '^[^;].*[[:space:]]NSEC3[[:space:]]'
    check_regex '^[^;].*[[:space:]]RRSIG[[:space:]]+NSEC3[[:space:]]'
    check_rr ns.insecure.dnssec.example. A 192.0.2.61
    check_do_flag
    end_case
}

case_nsec3_dname_wire() {
    begin_case nsec3-dname-wire
    run_dig nsec3-dname-wire "$SERVER_NSEC3" +dnssec bot.dname.dnssec.example. A
    check_contains "status: NOERROR"
    check_rr dname.dnssec.example. DNAME target.dnssec.example.
    check_rrsig dname.dnssec.example. DNAME
    check_rr bot.dname.dnssec.example. CNAME bot.target.dnssec.example.
    check_not_regex '^[^;].*[[:space:]]RRSIG[[:space:]]+CNAME[[:space:]]'
    check_do_flag
    end_case
}

case_nsec3_kdig_tcp() {
    begin_case nsec3-kdig-tcp
    run_tool nsec3-kdig-tcp kdig +tcp +dnssec @"$SERVER_NSEC3" -p "$PORT" www.dnssec.example. A
    check_rc 0
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. A 192.0.2.10
    check_rrsig www.dnssec.example. A
    check_do_flag
    end_case
}

case_nsec3_do0_a
case_nsec3_do1_a
case_nsec3_do0_nxdomain
case_nsec3_do1_nxdomain
case_nsec3_dnskey_do0
case_nsec3_dnskey_do1
case_nsec3_rrsig_explicit
case_nsec3_nsec3_explicit
case_nsec3_nsec3param_explicit
case_nsec3_referral_secure
case_nsec3_referral_insecure
case_nsec3_dname_wire
case_nsec3_kdig_tcp

unbound_case nsec3-unbound-positive gen-nsec3 www.dnssec.example. A 192.0.2.10
unbound_case nsec3-unbound-nxdomain gen-nsec3 missing.dnssec.example. A NXDOMAIN
unbound_case nsec3-unbound-wildcard gen-nsec3 foo.wild.dnssec.example. A 192.0.2.99
unbound_case nsec3-unbound-ds gen-nsec3 child.dnssec.example. DS "DS record"
unbound_case nsec3-unbound-insecure-ds gen-nsec3 insecure.dnssec.example. DS "no DS record"
unbound_case nsec3-unbound-dname gen-nsec3 bot.dname.dnssec.example. A 192.0.2.77

drill_case nsec3-drill-positive "$SERVER_NSEC3" gen-nsec3 www.dnssec.example. A
drill_case nsec3-drill-nxdomain "$SERVER_NSEC3" gen-nsec3 missing.dnssec.example. A
drill_case nsec3-drill-wildcard "$SERVER_NSEC3" gen-nsec3 foo.wild.dnssec.example. A
drill_case nsec3-drill-ds "$SERVER_NSEC3" gen-nsec3 child.dnssec.example. DS
drill_case nsec3-drill-insecure-ds "$SERVER_NSEC3" gen-nsec3 insecure.dnssec.example. DS

# ---------------------------------------------------------------------------
# Negative controls: signed zone with one unsigned record
# ---------------------------------------------------------------------------

case_broken_missing_signature_dig() {
    begin_case broken-missing-signature-dig
    run_dig broken-missing-signature-dig "$SERVER_BROKEN" +dnssec unsigned.dnssec.example. A
    check_contains "status: SERVFAIL"
    check_contains "ANSWER: 0"
    check_not_contains "192.0.2.200"
    end_case
}

case_broken_missing_signature_delv() {
    begin_case broken-missing-signature-delv
    run_delv broken-missing-signature-delv "$SERVER_BROKEN" gen-nsec udp unsigned.dnssec.example. A
    check_contains "resolution failed"
    check_not_contains "192.0.2.200"
    check_not_contains "fully validated"
    end_case
}

case_broken_signed_control() {
    begin_case broken-signed-control
    run_delv broken-signed-control "$SERVER_BROKEN" gen-nsec udp www.dnssec.example. A
    check_rc 0
    check_contains "; fully validated"
    check_contains "192.0.2.10"
    end_case
}

case_broken_missing_signature_dig
case_broken_missing_signature_delv
case_broken_signed_control

# ---------------------------------------------------------------------------
# Cases: memory online signing (unsigned zone + BIND key bundle, NSEC denial)
# ---------------------------------------------------------------------------

# Independent validators: positive, NODATA, NXDOMAIN, wildcard, DNAME.
delv_case online-positive-a-udp gen-online "$SERVER_ONLINE" www.dnssec.example. A positive udp 192.0.2.10
delv_case online-positive-a-tcp gen-online "$SERVER_ONLINE" www.dnssec.example. A positive tcp 192.0.2.10
delv_case online-positive-aaaa gen-online "$SERVER_ONLINE" www.dnssec.example. AAAA positive udp "2001:db8::10"
delv_case online-positive-mx gen-online "$SERVER_ONLINE" dnssec.example. MX positive udp "10 mail.dnssec.example."
delv_case online-positive-txt gen-online "$SERVER_ONLINE" dnssec.example. TXT positive udp "conformance"
delv_case online-nodata-exact gen-online "$SERVER_ONLINE" txtonly.dnssec.example. A negative udp
delv_case online-nodata-ent gen-online "$SERVER_ONLINE" ent.dnssec.example. A negative udp
delv_case online-nxdomain gen-online "$SERVER_ONLINE" missing.dnssec.example. A negative udp
delv_case online-nxdomain-tcp gen-online "$SERVER_ONLINE" missing.dnssec.example. A negative tcp
delv_case online-wildcard-a gen-online "$SERVER_ONLINE" foo.wild.dnssec.example. A positive udp 192.0.2.99
delv_case online-wildcard-nodata gen-online "$SERVER_ONLINE" foo.wild.dnssec.example. AAAA negative udp
delv_case online-dname gen-online "$SERVER_ONLINE" bot.dname.dnssec.example. A positive udp 192.0.2.77
delv_case online-dnskey gen-online "$SERVER_ONLINE" dnssec.example. DNSKEY positive udp

case_online_do0_a() {
    begin_case online-do0-a
    run_dig online-do0-a "$SERVER_ONLINE" www.dnssec.example. A
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. A 192.0.2.10
    check_no_rrsig
    check_no_do_flag
    end_case
}

case_online_do1_a() {
    begin_case online-do1-a
    run_dig online-do1-a "$SERVER_ONLINE" +dnssec www.dnssec.example. A
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. A 192.0.2.10
    check_rrsig www.dnssec.example. A
    check_do_flag
    end_case
}

case_online_do0_nodata() {
    begin_case online-do0-nodata
    run_dig online-do0-nodata "$SERVER_ONLINE" txtonly.dnssec.example. A
    check_contains "status: NOERROR"
    check_rr dnssec.example. SOA
    check_no_rrsig
    check_no_dnssec_types
    check_no_do_flag
    end_case
}

case_online_do1_nodata_proof() {
    begin_case online-do1-nodata-proof
    run_dig online-do1-nodata-proof "$SERVER_ONLINE" +dnssec txtonly.dnssec.example. A
    check_contains "status: NOERROR"
    check_rr dnssec.example. SOA
    check_rr txtonly.dnssec.example. NSEC
    check_rrsig txtonly.dnssec.example. NSEC
    check_rrsig dnssec.example. SOA
    check_do_flag
    end_case
}

case_online_do0_nxdomain() {
    begin_case online-do0-nxdomain
    run_dig online-do0-nxdomain "$SERVER_ONLINE" missing.dnssec.example. A
    check_contains "status: NXDOMAIN"
    check_rr dnssec.example. SOA
    check_no_rrsig
    check_no_dnssec_types
    check_no_do_flag
    end_case
}

case_online_do1_nxdomain_proof() {
    begin_case online-do1-nxdomain-proof
    run_dig online-do1-nxdomain-proof "$SERVER_ONLINE" +dnssec missing.dnssec.example. A
    check_contains "status: NXDOMAIN"
    check_rr dnssec.example. SOA
    check_regex '^[^;].*[[:space:]]NSEC[[:space:]]'
    check_regex '^[^;].*[[:space:]]RRSIG[[:space:]]+NSEC[[:space:]]'
    check_rrsig dnssec.example. SOA
    check_do_flag
    end_case
}

case_online_dnskey_do0() {
    begin_case online-dnskey-do0
    run_dig online-dnskey-do0 "$SERVER_ONLINE" dnssec.example. DNSKEY
    check_contains "status: NOERROR"
    check_rr dnssec.example. DNSKEY
    check_no_rrsig
    check_no_do_flag
    end_case
}

case_online_dnskey_do1() {
    begin_case online-dnskey-do1
    run_dig online-dnskey-do1 "$SERVER_ONLINE" +dnssec dnssec.example. DNSKEY
    check_contains "status: NOERROR"
    check_rr dnssec.example. DNSKEY
    check_rrsig dnssec.example. DNSKEY
    check_do_flag
    end_case
}

case_online_rrsig_explicit() {
    begin_case online-rrsig-explicit-do0
    run_dig online-rrsig-explicit-do0 "$SERVER_ONLINE" www.dnssec.example. RRSIG
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. RRSIG
    check_not_regex '^[^;].*[[:space:]]A[[:space:]]+192\.0\.2\.10'
    check_no_do_flag
    end_case
}

case_online_nsec_explicit() {
    begin_case online-nsec-explicit-do1
    run_dig online-nsec-explicit-do1 "$SERVER_ONLINE" +dnssec www.dnssec.example. NSEC
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. NSEC
    check_rrsig www.dnssec.example. NSEC
    check_do_flag
    end_case
}

case_online_wildcard_proof() {
    begin_case online-wildcard-do1-proof
    run_dig online-wildcard-do1-proof "$SERVER_ONLINE" +dnssec foo.wild.dnssec.example. A
    check_contains "status: NOERROR"
    check_rr foo.wild.dnssec.example. A 192.0.2.99
    check_rrsig foo.wild.dnssec.example. A
    check_regex '^[^;].*[[:space:]]NSEC[[:space:]]'
    check_do_flag
    end_case
}

case_online_wildcard_do0() {
    begin_case online-wildcard-do0-strip
    run_dig online-wildcard-do0-strip "$SERVER_ONLINE" foo.wild.dnssec.example. A
    check_contains "status: NOERROR"
    check_rr foo.wild.dnssec.example. A 192.0.2.99
    check_no_rrsig
    check_no_dnssec_types
    check_no_do_flag
    end_case
}

case_online_kdig_tcp() {
    begin_case online-kdig-tcp
    run_tool online-kdig-tcp kdig +tcp +dnssec @"$SERVER_ONLINE" -p "$PORT" www.dnssec.example. A
    check_rc 0
    check_contains "status: NOERROR"
    check_rr www.dnssec.example. A 192.0.2.10
    check_rrsig www.dnssec.example. A
    check_do_flag
    end_case
}

case_online_do0_a
case_online_do1_a
case_online_do0_nodata
case_online_do1_nodata_proof
case_online_do0_nxdomain
case_online_do1_nxdomain_proof
case_online_dnskey_do0
case_online_dnskey_do1
case_online_rrsig_explicit
case_online_nsec_explicit
case_online_wildcard_proof
case_online_wildcard_do0
case_online_kdig_tcp

unbound_case online-unbound-positive gen-online www.dnssec.example. A 192.0.2.10
unbound_case online-unbound-nxdomain gen-online missing.dnssec.example. A NXDOMAIN
unbound_case online-unbound-wildcard gen-online foo.wild.dnssec.example. A 192.0.2.99
unbound_case online-unbound-dname gen-online bot.dname.dnssec.example. A 192.0.2.77

drill_case online-drill-positive "$SERVER_ONLINE" gen-online www.dnssec.example. A
drill_case online-drill-nxdomain "$SERVER_ONLINE" gen-online missing.dnssec.example. A
drill_case online-drill-wildcard "$SERVER_ONLINE" gen-online foo.wild.dnssec.example. A

# Documented limitation: online signing does not implement referral proofs.
case_online_referral_servfail() {
    begin_case online-referral-servfail
    run_dig online-referral-servfail "$SERVER_ONLINE" +dnssec www.child.dnssec.example. A
    check_contains "status: SERVFAIL"
    check_contains "ANSWER: 0"
    check_not_contains "192.0.2"
    end_case
}

case_online_referral_delv_servfail() {
    begin_case online-referral-delv-servfail
    run_delv online-referral-delv-servfail "$SERVER_ONLINE" gen-online udp www.child.dnssec.example. A
    check_contains "resolution failed"
    check_not_contains "fully validated"
    end_case
}

case_online_referral_servfail
case_online_referral_delv_servfail

# Fail-closed startup controls. None of these bundles may produce a running,
# unsigned server.
expect_startup_failure online-startup-missing-bundle "$WORK_DIR/gen-online" \
    --dnssec-key-bundle /zones/missing-keys
expect_startup_failure online-startup-unready-bundle "$WORK_DIR/gen-online-unready" \
    --dnssec-key-bundle /zones/keys-bundle
expect_startup_failure online-startup-insecure-private "$WORK_DIR/gen-online-badperm" \
    --dnssec-key-bundle /zones/keys-bundle

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

if [[ $FAIL_COUNT -eq 0 ]]; then
    echo "all $PASS_COUNT DNSSEC conformance cases passed"
    exit 0
fi
echo "$FAIL_COUNT of $((PASS_COUNT + FAIL_COUNT)) DNSSEC conformance cases failed" >&2
exit 1

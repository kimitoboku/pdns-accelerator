#!/usr/bin/env python3
"""Reproducible evidence runner for the local DNS acceleration stack.

This collects fixture-local smoke/large-zone evidence into a timestamped
directory: an environment capture, repeated 100%-NXDOMAIN large-zone runs, a
quick benchmark matrix, and a MySQL statement-count baseline around a
PowerDNS-only run. The output is load-generator-limited fixture data; it is not
a production baseline, a 10M-record result, or a 72h soak.

Network errors or a SERVFAIL ratio above 0.001 make the runner exit non-zero.
Raw per-run JSON is kept so results can be archived and re-inspected.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Any

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(TOOLS_DIR)
sys.path.insert(0, TOOLS_DIR)

import dns_bench  # noqa: E402


TARGET_PORTS = {
    "powerdns": 5354,
    "sql-reference": 5355,
    "handler": 5356,
}
ALL_TARGETS = tuple(TARGET_PORTS)
MAX_SERVFAIL_RATIO = 0.001
DEFAULT_OUTPUT_DIR = "docs/profiling/results"


class EvidenceError(RuntimeError):
    """A hard failure that should abort the current evidence section."""


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_dirname() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def parse_targets(raw: str) -> list[str]:
    targets: list[str] = []
    for part in raw.split(","):
        name = part.strip().lower()
        if not name:
            continue
        if name not in TARGET_PORTS:
            raise ValueError(
                f"unknown target {name!r}; choose from {', '.join(ALL_TARGETS)}"
            )
        if name not in targets:
            targets.append(name)
    if not targets:
        raise ValueError("at least one target is required")
    return targets


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        default=None,
        help=f"output directory (default: {DEFAULT_OUTPUT_DIR}/<UTC timestamp>)",
    )
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--duration", type=float, default=5.0)
    parser.add_argument("--rate", type=float, default=200.0)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--zone", default="large.example.com.")
    parser.add_argument(
        "--targets",
        default="powerdns,sql-reference,handler",
        help="comma-separated targets: powerdns, sql-reference, handler",
    )
    parser.add_argument(
        "--skip-large", action="store_true", help="skip the large-zone NXDOMAIN suite"
    )
    parser.add_argument(
        "--skip-matrix", action="store_true", help="skip the quick benchmark matrix"
    )
    parser.add_argument(
        "--skip-baseline",
        action="store_true",
        help="skip the MySQL baseline around a PowerDNS-only run",
    )
    args = parser.parse_args()

    try:
        args.zone = dns_bench.normalize_zone(args.zone)
    except ValueError as error:
        parser.error(f"--zone: {error}")
    try:
        args.targets = parse_targets(args.targets)
    except ValueError as error:
        parser.error(f"--targets: {error}")
    if args.repetitions < 1:
        parser.error("--repetitions must be at least 1")
    if not math.isfinite(args.duration) or args.duration <= 0:
        parser.error("--duration must be positive and finite")
    if not math.isfinite(args.rate) or args.rate <= 0:
        parser.error("--rate must be positive and finite")
    if args.concurrency < 1:
        parser.error("--concurrency must be at least 1")

    if args.output_dir is None:
        args.output_dir = os.path.join(
            ROOT_DIR, DEFAULT_OUTPUT_DIR, utc_dirname()
        )
    else:
        args.output_dir = os.path.abspath(args.output_dir)
    return args


def write_jsonl(path: str, record: dict[str, Any]) -> None:
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
        handle.flush()


def empty_tally() -> dict[str, Any]:
    return {
        "runs": 0,
        "sent": 0,
        "completed": 0,
        "errors": 0,
        "servfail": 0,
        "rcodes": {},
    }


def add_result(tally: dict[str, Any], result: dns_bench.Result) -> None:
    tally["runs"] += 1
    tally["sent"] += result.sent
    tally["completed"] += len(result.latencies_ms)
    tally["errors"] += result.errors
    servfail = result.rcodes.get(2, 0)
    tally["servfail"] += servfail
    for rcode, count in result.rcodes.items():
        key = str(rcode)
        tally["rcodes"][key] = tally["rcodes"].get(key, 0) + count


def tally_ratio(tally: dict[str, Any]) -> float:
    completed = tally["completed"]
    return round(tally["servfail"] / completed, 6) if completed else 0.0


def make_bench_args(
    args: argparse.Namespace,
    target: str,
    *,
    label_suffix: str,
    seed: int,
) -> argparse.Namespace:
    port = TARGET_PORTS[target]
    return argparse.Namespace(
        server="127.0.0.1",
        port=port,
        label=f"{target}:{port} {label_suffix}",
        mode="nxdomain",
        zone=args.zone,
        nxdomain_ratio=1.0,
        label_depth=1,
        qname_kind="unique",
        qname_pool=1000,
        dnssec_ok=False,
        qtype="A",
        duration=args.duration,
        concurrency=args.concurrency,
        rate=args.rate,
        timeout=1.0,
        seed=seed,
        tcp=False,
    )


def mysql_container_check(container: str, zone: str) -> None:
    zone_name = zone.rstrip(".")
    user = os.environ.get("MYSQL_ROOT_USER", "root")
    password = os.environ.get("MYSQL_ROOT_PASSWORD", "test")
    query = (
        "SELECT COUNT(*) FROM pdns.domains WHERE name="
        f"'{zone_name}';"
    )
    command = [
        "docker",
        "exec",
        "-e",
        f"MYSQL_PWD={password}",
        container,
        "mysql",
        "-N",
        "-B",
        f"-u{user}",
        "-e",
        query,
    ]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=60
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise EvidenceError(
            f"failed to query {container} for zone {zone_name!r}: {error}"
        ) from error
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout).strip()
        raise EvidenceError(
            f"could not verify zone {zone_name!r} in {container}: {detail}"
        )
    value = completed.stdout.strip().splitlines()
    count = int(value[-1]) if value and value[-1].strip().isdigit() else 0
    if count < 1:
        raise EvidenceError(
            f"zone {zone_name!r} is not loaded in {container}; run "
            "`make large-zone` before collecting large-zone evidence"
        )


def verify_large_zone(zone: str) -> None:
    for container in ("pdns-mysql", "pdns-mysql-handler"):
        mysql_container_check(container, zone)


def run_large_zone(
    args: argparse.Namespace,
    path: str,
    tally: dict[str, Any],
    errors: list[str],
) -> dict[str, Any]:
    section: dict[str, Any] = {
        "skipped": False,
        "path": path,
        "targets": list(args.targets),
        "repetitions": args.repetitions,
        "runs": 0,
        "failed": False,
    }
    for repetition in range(args.repetitions):
        for target in args.targets:
            bench_args = make_bench_args(
                args,
                target,
                label_suffix=(
                    f"large-zone mode=nxdomain rep={repetition} "
                    f"zone={args.zone}"
                ),
                seed=repetition + 1,
            )
            result = dns_bench.run(bench_args)
            payload = dns_bench.report(bench_args, result)
            record = dict(payload)
            record["type"] = "large-zone-run"
            record["target"] = target
            record["port"] = TARGET_PORTS[target]
            record["repetition_index"] = repetition
            record["timestamp"] = utc_timestamp()
            record["zone"] = args.zone
            record["mode"] = "nxdomain"
            record["nxdomain_ratio"] = 1.0
            write_jsonl(path, record)
            add_result(tally, result)
            section["runs"] += 1
            if result.errors > 0:
                errors.append(
                    f"large-zone target={target} rep={repetition}: "
                    f"{result.errors} network errors"
                )
    section["errors"] = sum(1 for error in errors if error.startswith("large-zone"))
    return section


def read_matrix_summary(path: str) -> dict[str, Any] | None:
    summary = None
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if record.get("type") == "summary":
                    summary = record
    except OSError:
        return None
    return summary


def run_matrix(args: argparse.Namespace) -> dict[str, Any]:
    jsonl_path = os.path.join(args.output_dir, "matrix-quick.jsonl")
    log_path = os.path.join(args.output_dir, "matrix-quick.log")
    section: dict[str, Any] = {
        "skipped": False,
        "path": jsonl_path,
        "log_path": log_path,
        "return_code": None,
        "summary": None,
        "failed": False,
    }
    command = [
        sys.executable,
        os.path.join(TOOLS_DIR, "bench_matrix.py"),
        "--profile",
        "quick",
        "--zone",
        args.zone,
        "--duration",
        str(args.duration),
        "--rate",
        str(args.rate),
        "--targets",
        ",".join(args.targets),
        "--jsonl",
        jsonl_path,
    ]
    completed = subprocess.run(
        command, cwd=ROOT_DIR, capture_output=True, text=True
    )
    with open(log_path, "w", encoding="utf-8") as handle:
        handle.write("$ " + " ".join(command) + "\n")
        handle.write(completed.stdout)
        handle.write(completed.stderr)
    section["return_code"] = completed.returncode
    section["summary"] = read_matrix_summary(jsonl_path)
    if completed.returncode != 0:
        section["failed"] = True
        detail = (completed.stderr or completed.stdout).strip()
        raise EvidenceError(
            f"bench_matrix exited with {completed.returncode}: {detail[-500:]}"
        )
    if section["summary"] is None:
        section["failed"] = True
        raise EvidenceError(
            f"bench_matrix produced no summary line in {jsonl_path}"
        )
    return section


def is_privilege_failure(output: str) -> bool:
    lowered = output.lower()
    needles = (
        "access denied",
        "privilege",
        "requires drop",
        "cannot be truncated",
        "error 1227",
        "error 1142",
    )
    return any(needle in lowered for needle in needles)


def run_baseline_script(
    action: str, path: str
) -> subprocess.CompletedProcess[str]:
    script = os.path.join(TOOLS_DIR, "mysql_baseline.sh")
    completed = subprocess.run(
        [script, action], cwd=ROOT_DIR, capture_output=True, text=True
    )
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(completed.stdout)
        if completed.stderr:
            if completed.stdout and not completed.stdout.endswith("\n"):
                handle.write("\n")
            handle.write("== stderr ==\n")
            handle.write(completed.stderr)
    return completed


def run_baseline(
    args: argparse.Namespace,
    tally: dict[str, Any],
    errors: list[str],
) -> dict[str, Any]:
    section: dict[str, Any] = {
        "skipped": False,
        "failed": False,
        "reset_ok": None,
        "reset_privilege_issue": False,
        "paths": {
            "reset": os.path.join(args.output_dir, "mysql-baseline-reset.txt"),
            "before": os.path.join(args.output_dir, "mysql-baseline-before.txt"),
            "after": os.path.join(args.output_dir, "mysql-baseline-after.txt"),
            "report": os.path.join(args.output_dir, "mysql-baseline-report.txt"),
            "powerdns_run": os.path.join(
                args.output_dir, "mysql-baseline-powerdns.json"
            ),
        },
        "powerdns": None,
    }

    reset = run_baseline_script("reset", section["paths"]["reset"])
    combined_reset = reset.stdout + reset.stderr
    if reset.returncode == 0:
        section["reset_ok"] = True
    elif is_privilege_failure(combined_reset):
        section["reset_ok"] = False
        section["reset_privilege_issue"] = True
        errors.append(
            "mysql baseline reset lacked truncate privilege; counters are "
            "cumulative since the last successful reset"
        )
    else:
        section["reset_ok"] = False
        section["failed"] = True
        raise EvidenceError(
            "mysql baseline reset failed: "
            + combined_reset.strip()[-500:]
        )

    before = run_baseline_script("snapshot", section["paths"]["before"])
    if before.returncode != 0:
        section["failed"] = True
        raise EvidenceError(
            "mysql baseline snapshot (before) failed: "
            + (before.stderr or before.stdout).strip()[-500:]
        )

    bench_args = make_bench_args(
        args,
        "powerdns",
        label_suffix=f"mysql-baseline mode=nxdomain zone={args.zone}",
        seed=1,
    )
    result = dns_bench.run(bench_args)
    payload = dns_bench.report(bench_args, result)
    record = dict(payload)
    record["type"] = "mysql-baseline-powerdns"
    record["target"] = "powerdns"
    record["port"] = TARGET_PORTS["powerdns"]
    record["timestamp"] = utc_timestamp()
    record["zone"] = args.zone
    with open(section["paths"]["powerdns_run"], "w", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
    add_result(tally, result)
    section["powerdns"] = record
    if result.errors > 0:
        errors.append(
            f"mysql baseline powerdns run: {result.errors} network errors"
        )

    after = run_baseline_script("snapshot", section["paths"]["after"])
    if after.returncode != 0:
        section["failed"] = True
        raise EvidenceError(
            "mysql baseline snapshot (after) failed: "
            + (after.stderr or after.stdout).strip()[-500:]
        )

    report = run_baseline_script("report", section["paths"]["report"])
    if report.returncode != 0:
        section["failed"] = True
        raise EvidenceError(
            "mysql baseline report failed: "
            + (report.stderr or report.stdout).strip()[-500:]
        )
    return section


def capture_environment(args: argparse.Namespace) -> dict[str, Any]:
    path = os.path.join(args.output_dir, "environment.txt")
    script = os.path.join(TOOLS_DIR, "capture_environment.sh")
    section: dict[str, Any] = {"path": path, "ok": False}
    try:
        completed = subprocess.run(
            ["bash", script, path], cwd=ROOT_DIR, capture_output=True, text=True
        )
    except OSError as error:
        section["error"] = str(error)
        return section
    section["ok"] = completed.returncode == 0
    if completed.returncode != 0:
        section["error"] = (completed.stderr or completed.stdout).strip()[-500:]
    return section


def public_tally(tally: dict[str, Any]) -> dict[str, Any]:
    result = dict(tally)
    result["servfail_ratio"] = tally_ratio(tally)
    return result


def write_summary(path: str, summary: dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2, sort_keys=True)
        handle.write("\n")


def main() -> int:
    args = parse_args()
    os.makedirs(args.output_dir, exist_ok=True)

    overall = empty_tally()
    errors: list[str] = []
    notes = [
        "fixture-local smoke/large-zone evidence; not production, 10M-record, "
        "or 72h results",
    ]

    summary: dict[str, Any] = {
        "generated_at": utc_timestamp(),
        "output_dir": args.output_dir,
        "arguments": {
            "repetitions": args.repetitions,
            "duration": args.duration,
            "rate": args.rate,
            "concurrency": args.concurrency,
            "zone": args.zone,
            "targets": args.targets,
        },
        "max_servfail_ratio": MAX_SERVFAIL_RATIO,
        "sections": {},
        "environment": None,
        "totals": None,
        "errors": errors,
        "notes": notes,
        "failed": False,
    }

    summary["environment"] = capture_environment(args)
    if not summary["environment"]["ok"]:
        notes.append(
            "environment capture failed; see environment.txt and section error"
        )

    if not args.skip_large:
        try:
            verify_large_zone(args.zone)
        except EvidenceError as error:
            errors.append(str(error))
            summary["sections"]["large_zone"] = {
                "skipped": False,
                "failed": True,
                "error": str(error),
            }
            summary["failed"] = True
            summary["totals"] = public_tally(overall)
            write_summary(os.path.join(args.output_dir, "summary.json"), summary)
            print(f"evidence: {args.output_dir}")
            print(f"evidence: FAILED: {error}", file=sys.stderr)
            return 1
        try:
            summary["sections"]["large_zone"] = run_large_zone(
                args,
                os.path.join(args.output_dir, "large-zone.jsonl"),
                overall,
                errors,
            )
        except Exception as error:  # noqa: BLE001 - record and continue
            summary["sections"]["large_zone"] = {
                "skipped": False,
                "failed": True,
                "error": str(error),
            }
            errors.append(f"large-zone: {error}")
            summary["failed"] = True
    else:
        summary["sections"]["large_zone"] = {"skipped": True, "failed": False}

    if not args.skip_matrix:
        try:
            summary["sections"]["matrix"] = run_matrix(args)
        except Exception as error:  # noqa: BLE001 - record and continue
            summary["sections"]["matrix"] = {
                "skipped": False,
                "failed": True,
                "error": str(error),
            }
            errors.append(f"matrix: {error}")
            summary["failed"] = True
    else:
        summary["sections"]["matrix"] = {"skipped": True, "failed": False}

    if not args.skip_baseline:
        try:
            summary["sections"]["baseline"] = run_baseline(
                args, overall, errors
            )
        except Exception as error:  # noqa: BLE001 - record and continue
            summary["sections"]["baseline"] = {
                "skipped": False,
                "failed": True,
                "error": str(error),
            }
            errors.append(f"baseline: {error}")
            summary["failed"] = True
    else:
        summary["sections"]["baseline"] = {"skipped": True, "failed": False}

    # Fold the matrix totals into the overall tally for the run-wide result.
    matrix_summary = (summary["sections"].get("matrix") or {}).get("summary")
    if matrix_summary:
        overall["runs"] += int(matrix_summary.get("runs", 0) or 0)
        overall["sent"] += int(matrix_summary.get("sent", 0) or 0)
        overall["completed"] += int(matrix_summary.get("completed", 0) or 0)
        overall["errors"] += int(matrix_summary.get("errors", 0) or 0)
        overall["servfail"] += int(matrix_summary.get("servfail", 0) or 0)
        for rcode, count in (matrix_summary.get("rcodes") or {}).items():
            key = str(rcode)
            overall["rcodes"][key] = overall["rcodes"].get(key, 0) + int(count)

    overall["servfail_ratio"] = tally_ratio(overall)
    summary["totals"] = overall
    if overall["errors"] > 0:
        summary["failed"] = True
    if overall["servfail_ratio"] > MAX_SERVFAIL_RATIO:
        summary["failed"] = True

    write_summary(os.path.join(args.output_dir, "summary.json"), summary)

    print(f"evidence: {args.output_dir}")
    print(
        "evidence: runs={runs} completed={completed} errors={errors} "
        "servfail={servfail} ratio={ratio}".format(
            runs=overall["runs"],
            completed=overall["completed"],
            errors=overall["errors"],
            servfail=overall["servfail"],
            ratio=overall["servfail_ratio"],
        )
    )
    for name in ("large_zone", "matrix", "baseline"):
        section = summary["sections"].get(name) or {}
        status = "skipped" if section.get("skipped") else (
            "failed" if section.get("failed") else "ok"
        )
        print(f"evidence: {name}={status}")
    if errors:
        for error in errors:
            print(f"evidence: note: {error}", file=sys.stderr)
    if summary["failed"]:
        print(
            "evidence: FAILED (network errors or SERVFAIL ratio above budget)",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

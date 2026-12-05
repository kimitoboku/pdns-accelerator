#!/usr/bin/env python3
"""Run a small DNS benchmark matrix against the local compose stack.

This is a harness definition built on ``tools/dns_bench.py``. It covers label
depth, DNSSEC DO, qname distributions, NXDOMAIN ratios, concurrency, and
offered-rate sweeps. Qname kinds are cycled across runs instead of multiplying
the matrix by three. The quick profile is a local smoke matrix; the full
profile is intentionally larger and is not run by default. Results are
load-generator-limited smoke data, not production or 10M-record/72h proof.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import subprocess
import sys
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import dns_bench


TARGET_PORTS = {
    "powerdns": 5354,
    "sql-reference": 5355,
    "handler": 5356,
}
QNAME_KINDS = ("unique", "repeated", "zipf")
MAX_SERVFAIL_RATIO = 0.001


@dataclass(frozen=True)
class MatrixRun:
    mode: str
    nxdomain_ratio: float
    label_depth: int
    qname_kind: str
    qname_pool: int
    dnssec_ok: bool
    concurrency: int
    rate: float


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", choices=("quick", "full"), default="quick")
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--targets", default="powerdns,sql-reference,handler",
                        help="comma-separated targets: powerdns, sql-reference, handler")
    parser.add_argument("--zone", default="example.com.")
    parser.add_argument("--jsonl", default=None,
                        help="append per-run JSON objects to this path")
    parser.add_argument("--duration", type=float, default=2.0)
    parser.add_argument("--warmup-seconds", type=float, default=0.0)
    parser.add_argument("--rate", type=float, default=200.0,
                        help="base offered QPS for the quick profile; the full "
                             "profile uses its 100/500/1000 sweep")
    parser.add_argument("--repetitions", type=int, default=1,
                        help="measurement repetitions per matrix condition")
    parser.add_argument("--cache-mode", choices=("off", "warm", "cold"), default="off",
                        help="off keeps current behavior, warm runs a warmup phase, "
                             "cold runs --cache-reset-command before each repetition")
    parser.add_argument("--cache-reset-command", default=None,
                        help="operator-provided shell command for --cache-mode cold")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if not args.server.strip():
        parser.error("--server must not be empty")
    for name, port in TARGET_PORTS.items():
        if not 1 <= port <= 65535:
            parser.error(f"target {name} has invalid port {port}")
    try:
        args.zone = dns_bench.normalize_zone(args.zone)
    except ValueError as error:
        parser.error(f"--zone: {error}")
    try:
        args.targets = parse_targets(args.targets)
    except ValueError as error:
        parser.error(f"--targets: {error}")
    if not math.isfinite(args.duration) or args.duration <= 0:
        parser.error("--duration must be positive and finite")
    if not math.isfinite(args.warmup_seconds) or args.warmup_seconds < 0:
        parser.error("--warmup-seconds must be non-negative and finite")
    if not math.isfinite(args.rate) or args.rate <= 0:
        parser.error("--rate must be positive and finite")
    if args.repetitions < 1:
        parser.error("--repetitions must be at least 1")
    if args.cache_mode == "cold":
        command = (args.cache_reset_command or "").strip()
        if not command:
            parser.error(
                "--cache-reset-command is required when --cache-mode cold"
            )
    return args


def effective_warmup_seconds(args: argparse.Namespace) -> float:
    if args.cache_mode == "cold":
        return 0.0
    if args.cache_mode == "warm" and args.warmup_seconds == 0.0:
        return 2.0
    return args.warmup_seconds


def reset_cache(command: str) -> bool:
    print(
        "bench_matrix: running cache reset command (output not logged)",
        file=sys.stderr,
    )
    completed = subprocess.run(command, shell=True, check=False)
    if completed.returncode != 0:
        print(
            f"bench_matrix: cache reset command failed with exit code "
            f"{completed.returncode}; aborting",
            file=sys.stderr,
        )
        return False
    return True


def parse_targets(raw: str) -> list[str]:
    targets: list[str] = []
    for part in raw.split(","):
        name = part.strip().lower()
        if not name:
            continue
        if name not in TARGET_PORTS:
            raise ValueError(
                f"unknown target {name!r}; choose from {', '.join(TARGET_PORTS)}"
            )
        if name not in targets:
            targets.append(name)
    if not targets:
        raise ValueError("at least one target is required")
    return targets


def quick_runs(rate: float) -> list[MatrixRun]:
    runs: list[MatrixRun] = []
    for mode, ratio in (("mixed", 0.9), ("nxdomain", 1.0)):
        for label_depth in (1, 8):
            for dnssec_ok in (False, True):
                qname_kind = QNAME_KINDS[len(runs) % len(QNAME_KINDS)]
                runs.append(
                    MatrixRun(
                        mode=mode,
                        nxdomain_ratio=ratio,
                        label_depth=label_depth,
                        qname_kind=qname_kind,
                        qname_pool=1000,
                        dnssec_ok=dnssec_ok,
                        concurrency=8,
                        rate=rate,
                    )
                )
    return runs


def full_runs() -> list[MatrixRun]:
    runs: list[MatrixRun] = []
    for nxdomain_ratio in (0.0, 0.1, 0.5, 0.9, 1.0):
        mode = "nxdomain" if nxdomain_ratio >= 1.0 else "mixed"
        for label_depth in (1, 4, 8, 16, 32):
            for dnssec_ok in (False, True):
                for concurrency in (1, 8, 32, 128):
                    for rate in (100.0, 500.0, 1000.0):
                        qname_kind = QNAME_KINDS[len(runs) % len(QNAME_KINDS)]
                        runs.append(
                            MatrixRun(
                                mode=mode,
                                nxdomain_ratio=nxdomain_ratio,
                                label_depth=label_depth,
                                qname_kind=qname_kind,
                                qname_pool=1000,
                                dnssec_ok=dnssec_ok,
                                concurrency=concurrency,
                                rate=rate,
                            )
                        )
    return runs


def expand_runs(
    args: argparse.Namespace,
) -> tuple[list[tuple[str, MatrixRun]], list[tuple[str, MatrixRun, str]]]:
    runs = quick_runs(args.rate) if args.profile == "quick" else full_runs()
    expanded: list[tuple[str, MatrixRun]] = []
    skipped: list[tuple[str, MatrixRun, str]] = []
    for target in args.targets:
        for run in runs:
            try:
                dns_bench.check_name_shape(
                    run.label_depth, run.qname_kind, args.zone, run.qname_pool
                )
            except ValueError as error:
                skipped.append((target, run, str(error)))
                continue
            expanded.append((target, run))
    return expanded, skipped


def make_bench_args(
    args: argparse.Namespace,
    target: str,
    run: MatrixRun,
    run_index: int,
    duration: float,
    warmup: bool,
    repetition_index: int = 0,
) -> argparse.Namespace:
    port = TARGET_PORTS[target]
    phase = "warmup" if warmup else "run"
    label = (
        f"{target}:{port} {args.profile} {phase} rep={repetition_index} "
        f"mode={run.mode} ratio={run.nxdomain_ratio:g} depth={run.label_depth} "
        f"kind={run.qname_kind} do={int(run.dnssec_ok)} "
        f"conc={run.concurrency} rate={run.rate:g}"
    )
    return argparse.Namespace(
        server=args.server,
        port=port,
        label=label,
        mode=run.mode,
        zone=args.zone,
        nxdomain_ratio=run.nxdomain_ratio,
        label_depth=run.label_depth,
        qname_kind=run.qname_kind,
        qname_pool=run.qname_pool,
        dnssec_ok=run.dnssec_ok,
        qtype="A",
        duration=duration,
        concurrency=run.concurrency,
        rate=run.rate,
        timeout=1.0,
        seed=run_index + 1,
        tcp=False,
    )


def emit(record: dict[str, object], jsonl_file, force_stdout: bool = False) -> None:
    line = json.dumps(record, sort_keys=True)
    if jsonl_file is not None:
        jsonl_file.write(line + "\n")
        jsonl_file.flush()
    if jsonl_file is None or force_stdout:
        print(line, flush=True)


def run_record(
    args: argparse.Namespace,
    target: str,
    run: MatrixRun,
    run_index: int,
    repetition_index: int,
    warmup_seconds: float,
    payload: dict[str, object],
) -> dict[str, object]:
    record = dict(payload)
    record["type"] = "run"
    record["target"] = target
    record["port"] = TARGET_PORTS[target]
    record["profile"] = args.profile
    record["run_index"] = run_index
    record["repetition_index"] = repetition_index
    record["repetitions"] = args.repetitions
    record["zone"] = args.zone
    record["nxdomain_ratio"] = run.nxdomain_ratio
    record["qname_pool"] = run.qname_pool
    record["cache_mode"] = args.cache_mode
    record["warmup_seconds"] = warmup_seconds
    record["cache_reset_configured"] = bool(args.cache_reset_command)
    return record


def summarize(
    args: argparse.Namespace,
    base_planned: int,
    skipped: int,
    runs: int,
    total_sent: int,
    total_errors: int,
    total_completed: int,
    total_servfail: int,
    total_rcodes: dict[int, int],
    failed: bool,
    warmup_seconds: float,
) -> dict[str, object]:
    return {
        "type": "summary",
        "profile": args.profile,
        "server": args.server,
        "zone": args.zone,
        "targets": args.targets,
        "base_planned_runs": base_planned,
        "planned_runs": base_planned * args.repetitions,
        "skipped_runs": skipped,
        "runs": runs,
        "executed_runs": runs,
        "repetitions": args.repetitions,
        "sent": total_sent,
        "errors": total_errors,
        "completed": total_completed,
        "rcodes": {str(rcode): count for rcode, count in sorted(total_rcodes.items())},
        "servfail": total_servfail,
        "servfail_ratio": round(total_servfail / total_completed, 6)
        if total_completed
        else 0.0,
        "max_servfail_ratio": MAX_SERVFAIL_RATIO,
        "duration_s": args.duration,
        "warmup_seconds": warmup_seconds,
        "cache_mode": args.cache_mode,
        "cache_reset_configured": bool(args.cache_reset_command),
        "dry_run": args.dry_run,
        "failed": failed,
    }


def main() -> int:
    args = parse_args()
    expanded, skipped = expand_runs(args)
    base_planned = len(expanded)
    total_planned = base_planned * args.repetitions
    warmup_seconds = effective_warmup_seconds(args)

    if args.profile == "full" or skipped:
        print(
            f"bench_matrix: profile={args.profile} base_conditions={base_planned} "
            f"skipped_runs={len(skipped)} repetitions={args.repetitions} "
            f"planned_runs={total_planned}",
            file=sys.stderr,
        )
    if args.dry_run:
        print(
            f"bench_matrix: dry-run profile={args.profile} "
            f"base_conditions={base_planned} skipped={len(skipped)} "
            f"repetitions={args.repetitions} planned_runs={total_planned} "
            f"targets={','.join(args.targets)} duration={args.duration:g}s "
            f"warmup={warmup_seconds:g}s cache_mode={args.cache_mode} "
            f"cache_reset_configured={bool(args.cache_reset_command)}",
            file=sys.stderr,
        )
        summary = summarize(
            args, base_planned, len(skipped), 0, 0, 0, 0, 0, {}, False,
            warmup_seconds,
        )
        print(json.dumps(summary, sort_keys=True))
        return 0

    jsonl_file = open(args.jsonl, "a", encoding="utf-8") if args.jsonl else None
    total_sent = 0
    total_errors = 0
    total_completed = 0
    total_servfail = 0
    total_rcodes: dict[int, int] = {}
    executed = 0
    failed = False
    stop = False

    try:
        for run_index, (target, run) in enumerate(expanded):
            if stop:
                break
            for repetition_index in range(args.repetitions):
                if args.cache_mode == "cold":
                    if not reset_cache(args.cache_reset_command):
                        failed = True
                        stop = True
                        break
                elif warmup_seconds > 0:
                    warmup_args = make_bench_args(
                        args, target, run, run_index, warmup_seconds,
                        warmup=True, repetition_index=repetition_index,
                    )
                    dns_bench.run(warmup_args)

                bench_args = make_bench_args(
                    args, target, run, run_index, args.duration,
                    warmup=False, repetition_index=repetition_index,
                )
                result = dns_bench.run(bench_args)
                payload = dns_bench.report(bench_args, result)
                emit(
                    run_record(
                        args, target, run, run_index, repetition_index,
                        warmup_seconds, payload,
                    ),
                    jsonl_file,
                )

                executed += 1
                completed = len(result.latencies_ms)
                servfail = result.rcodes.get(2, 0)
                total_sent += result.sent
                total_errors += result.errors
                total_completed += completed
                total_servfail += servfail
                for rcode, count in result.rcodes.items():
                    total_rcodes[rcode] = total_rcodes.get(rcode, 0) + count
                run_servfail_ratio = servfail / completed if completed else 0.0
                if result.errors > 0 or run_servfail_ratio > MAX_SERVFAIL_RATIO:
                    failed = True
    finally:
        summary = summarize(
            args,
            base_planned,
            len(skipped),
            executed,
            total_sent,
            total_errors,
            total_completed,
            total_servfail,
            total_rcodes,
            failed,
            warmup_seconds,
        )
        emit(summary, jsonl_file, force_stdout=True)
        if jsonl_file is not None:
            jsonl_file.close()

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

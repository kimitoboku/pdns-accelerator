#!/usr/bin/env python3
"""Chunked soak runner built on tools/dns_bench.py.

Runs repeated local DNS load chunks for a long duration, aggregates the
results, and stops early when the configured error or SERVFAIL budgets are
exceeded. This is a smoke/soak helper, not a production benchmark.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import dns_bench


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5356)
    parser.add_argument("--zone", default="example.com.")
    parser.add_argument("--mode", choices=("mixed", "nxdomain", "positive"), default="mixed")
    parser.add_argument("--nxdomain-ratio", type=float, default=0.9)
    parser.add_argument("--duration-hours", type=float, default=72.0)
    parser.add_argument("--chunk-seconds", type=float, default=300.0)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--rate", type=float, default=0.0,
                        help="offered QPS; 0 uses closed-loop workers")
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("--jsonl", default=None,
                        help="append chunk/summary JSON objects to this path")
    parser.add_argument("--max-errors", type=int, default=0,
                        help="stop when cumulative network errors exceed this")
    parser.add_argument("--max-servfail-ratio", type=float, default=0.001,
                        help="stop when SERVFAIL/completed exceeds this")
    args = parser.parse_args()

    if not 1 <= args.port <= 65535:
        parser.error("--port must be in [1, 65535]")
    if not 0.0 <= args.nxdomain_ratio <= 1.0:
        parser.error("--nxdomain-ratio must be in [0, 1]")
    if args.duration_hours <= 0:
        parser.error("--duration-hours must be positive")
    if args.chunk_seconds <= 0:
        parser.error("--chunk-seconds must be positive")
    if args.concurrency < 1:
        parser.error("--concurrency must be at least 1")
    if args.rate < 0:
        parser.error("--rate must be non-negative")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.max_errors < 0:
        parser.error("--max-errors must be non-negative")
    if not 0.0 <= args.max_servfail_ratio <= 1.0:
        parser.error("--max-servfail-ratio must be in [0, 1]")
    return args


def make_bench_args(args: argparse.Namespace, duration: float, chunk_index: int) -> argparse.Namespace:
    return argparse.Namespace(
        server=args.server,
        port=args.port,
        label=f"{args.zone} soak {args.server}:{args.port} chunk={chunk_index}",
        mode=args.mode,
        zone=args.zone,
        nxdomain_ratio=args.nxdomain_ratio,
        qtype="A",
        duration=duration,
        concurrency=args.concurrency,
        rate=args.rate,
        timeout=args.timeout,
        seed=chunk_index,
        tcp=False,
    )


def emit(record: dict, jsonl_file, force_stdout: bool = False) -> None:
    line = json.dumps(record, sort_keys=True)
    if jsonl_file is not None:
        jsonl_file.write(line + "\n")
        jsonl_file.flush()
    if jsonl_file is None or force_stdout:
        print(line, flush=True)


def main() -> int:
    args = parse_args()
    total_seconds = args.duration_hours * 3600.0

    total_sent = 0
    total_completed = 0
    total_errors = 0
    total_late = 0
    total_rcodes: dict[int, int] = {}
    chunks = 0
    interrupted = False
    stop_reason = None
    exit_code = 0

    jsonl_file = open(args.jsonl, "a", encoding="utf-8") if args.jsonl else None
    started_at = time.monotonic()
    deadline = started_at + total_seconds
    min_interval = 1.0 / args.rate if args.rate > 0 else 0.0

    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if chunks > 0 and min_interval and remaining < min_interval:
                break
            chunk_duration = min(args.chunk_seconds, remaining)
            if chunk_duration <= 0:
                break

            bench_args = make_bench_args(args, chunk_duration, chunks)
            result = dns_bench.run(bench_args)
            payload = dns_bench.report(bench_args, result)
            payload["type"] = "chunk"
            payload["chunk_index"] = chunks
            payload["zone"] = args.zone
            emit(payload, jsonl_file)

            total_sent += result.sent
            total_completed += len(result.latencies_ms)
            total_errors += result.errors
            total_late += result.late
            for rcode, count in result.rcodes.items():
                total_rcodes[rcode] = total_rcodes.get(rcode, 0) + count

            chunks += 1

            if total_errors > args.max_errors:
                stop_reason = "max-errors"
                exit_code = 1
                break
            servfail_ratio = total_rcodes.get(2, 0) / total_completed if total_completed else 0.0
            if servfail_ratio > args.max_servfail_ratio:
                stop_reason = "servfail-ratio"
                exit_code = 1
                break
    except KeyboardInterrupt:
        interrupted = True
        stop_reason = "keyboard-interrupt"
        exit_code = 130
    finally:
        elapsed = time.monotonic() - started_at
        servfail = total_rcodes.get(2, 0)
        summary = {
            "type": "summary",
            "zone": args.zone,
            "server": args.server,
            "port": args.port,
            "mode": args.mode,
            "concurrency": args.concurrency,
            "requested_rate": args.rate,
            "planned_duration_s": round(total_seconds, 3),
            "elapsed_s": round(elapsed, 3),
            "chunks": chunks,
            "sent": total_sent,
            "completed": total_completed,
            "errors": total_errors,
            "late": total_late,
            "rcodes": dict(sorted(total_rcodes.items())),
            "servfail": servfail,
            "servfail_ratio": round(servfail / total_completed, 6) if total_completed else 0.0,
            "max_errors": args.max_errors,
            "max_servfail_ratio": args.max_servfail_ratio,
            "interrupted": interrupted,
            "stop_reason": stop_reason,
        }
        emit(summary, jsonl_file, force_stdout=True)
        if jsonl_file is not None:
            jsonl_file.close()

    if interrupted:
        # dns_bench workers are non-daemon; do not wait out the current chunk.
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(exit_code)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Run one dnsperf measurement and emit a JSON record.

The measurement runs ``dnsperf`` in a container with host networking so the
server and the load generator use the same loopback path. The loader container
is pinned to a configurable CPU set; callers should pin the server to a disjoint
set. Raw dnsperf output is kept next to the JSON record when ``--raw-output`` is
given, so results can be re-parsed without rerunning.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
from datetime import datetime, timezone


RCODE_NAMES = {
    "NOERROR": 0,
    "FORMERR": 1,
    "SERVFAIL": 2,
    "NXDOMAIN": 3,
    "NOTIMP": 4,
    "REFUSED": 5,
}
HISTOGRAM_RE = re.compile(r"^\s*([0-9.]+)\s+-\s+([0-9.]+):\s+(\d+)\s*$")


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_histogram(lines: list[str]) -> list[tuple[float, int]]:
    buckets: list[tuple[float, int]] = []
    collecting = False
    for line in lines:
        stripped = line.strip()
        if "Latency bucket (s):" in stripped:
            if "answer count" in stripped:
                collecting = True
                continue
            if collecting:
                break
        if not collecting:
            continue
        if not stripped:
            break
        match = HISTOGRAM_RE.match(line)
        if not match:
            break
        low = float(match.group(1))
        high = float(match.group(2))
        buckets.append(((low + high) / 2.0, int(match.group(3))))
    return buckets


def histogram_percentile(buckets: list[tuple[float, int]], fraction: float) -> float | None:
    total = sum(count for _, count in buckets)
    if total <= 0:
        return None
    target = fraction * total
    seen = 0
    for value, count in buckets:
        seen += count
        if seen >= target:
            return round(value * 1000.0, 3)
    return round(buckets[-1][0] * 1000.0, 3)


def parse_output(output: str, record: dict[str, object]) -> None:
    def find(pattern: str) -> re.Match[str] | None:
        return re.search(pattern, output)

    patterns = {
        "sent": r"Queries sent:\s+(\d+)",
        "completed": r"Queries completed:\s+(\d+)",
        "lost": r"Queries lost:\s+(\d+)",
        "run_time_s": r"Run time \(s\):\s+([0-9.]+)",
        "qps": r"Queries per second:\s+([0-9.]+)",
        "avg_latency_ms": r"Average Latency \(s\):\s+([0-9.]+)",
        "min_latency_ms": r"Average Latency \(s\):\s+[0-9.]+ \(min ([0-9.]+),",
        "max_latency_ms": r"Average Latency \(s\):\s+[0-9.]+ \(min [0-9.]+, max ([0-9.]+)\)",
        "stddev_ms": r"Latency StdDev \(s\):\s+([0-9.]+)",
    }
    for key, pattern in patterns.items():
        match = find(pattern)
        if match is None:
            continue
        value = match.group(1)
        if key in ("sent", "completed", "lost"):
            record[key] = int(value)
        elif key in ("avg_latency_ms", "min_latency_ms", "max_latency_ms", "stddev_ms"):
            record[key] = round(float(value) * 1000.0, 3)
        else:
            record[key] = float(value)

    match = find(r"Response codes:\s+(.+)")
    rcodes: dict[str, int] = {}
    if match:
        for part in match.group(1).split(","):
            part = part.strip()
            code_match = re.match(r"([A-Z0-9]+)\s+(\d+)", part)
            if code_match:
                rcodes[code_match.group(1)] = int(code_match.group(2))
    record["rcodes"] = rcodes

    match = find(r"Average packet size:\s+request (\d+), response (\d+)")
    if match:
        record["request_bytes"] = int(match.group(1))
        record["response_bytes"] = int(match.group(2))

    buckets = parse_histogram(output.splitlines())
    record["histogram_buckets"] = len(buckets)
    for fraction, key in ((0.5, "p50_ms"), (0.95, "p95_ms"),
                          (0.99, "p99_ms"), (0.999, "p999_ms")):
        record[key] = histogram_percentile(buckets, fraction)

    completed = record.get("completed")
    sent = record.get("sent")
    if isinstance(completed, int) and isinstance(sent, int) and sent > 0:
        record["lost_ratio"] = round((sent - completed) / sent, 6)
    else:
        record["lost_ratio"] = None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--data", required=True, help="dnsperf query file on the host")
    parser.add_argument("--label", default=None)
    parser.add_argument("--image", default="pdns-bench-dnsperf:24.04")
    parser.add_argument("--loader-cores", default="8-19")
    parser.add_argument("--clients", type=int, default=16)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument("--max-outstanding", type=int, default=512)
    parser.add_argument("--duration", type=float, default=10.0)
    parser.add_argument("--rate", type=float, default=0.0)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--transport", choices=("udp", "tcp"), default="udp")
    parser.add_argument("--raw-output", default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    data = os.path.abspath(args.data)
    mount_root = os.path.dirname(data)
    container_data = "/data/" + os.path.basename(data)
    command = [
        "docker", "run", "--rm", "--network", "host",
        "--cpuset-cpus", args.loader_cores,
        "-v", f"{mount_root}:/data:ro",
        args.image,
        "-s", args.server,
        "-p", str(args.port),
        "-d", container_data,
        "-c", str(args.clients),
        "-T", str(args.threads),
        "-q", str(args.max_outstanding),
        "-t", str(args.timeout),
        "-l", str(args.duration),
        "-O", "latency-histogram",
    ]
    if args.transport == "tcp":
        command.extend(["-m", "tcp"])
    if args.rate > 0:
        command.extend(["-Q", str(args.rate)])

    started = datetime.now(timezone.utc)
    completed = subprocess.run(command, capture_output=True, text=True)
    output = completed.stdout + completed.stderr
    if args.raw_output:
        with open(args.raw_output, "w", encoding="utf-8") as handle:
            handle.write("$ " + " ".join(command) + "\n")
            handle.write(output)

    record: dict[str, object] = {
        "type": "dnsperf-run",
        "label": args.label,
        "server": args.server,
        "port": args.port,
        "transport": args.transport,
        "data": data,
        "clients": args.clients,
        "threads": args.threads,
        "max_outstanding": args.max_outstanding,
        "duration_s_requested": args.duration,
        "rate": args.rate,
        "loader_cores": args.loader_cores,
        "started_at": started.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "command": command,
        "returncode": completed.returncode,
    }
    parse_output(output, record)
    if record.get("qps") is None or record.get("completed") is None:
        record["error"] = "dnsperf did not report statistics"
        record["output_tail"] = output[-2000:]
    elif "error" not in record:
        record.pop("error", None)

    if args.json:
        print(json.dumps(record, sort_keys=True))
    else:
        print(
            f"{record.get('label') or args.port} qps={record.get('qps')} "
            f"completed={record.get('completed')} lost={record.get('lost')} "
            f"p50={record.get('p50_ms')}ms p99={record.get('p99_ms')}ms "
            f"rcodes={record.get('rcodes')}"
        )

    if completed.returncode != 0:
        return completed.returncode
    return 0 if record.get("qps") is not None else 1


if __name__ == "__main__":
    sys.exit(main())

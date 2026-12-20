#!/usr/bin/env python3
"""Run the blog workload benchmark against PowerDNS, handler, and memory.

The harness compares three targets under identical fixtures:

* ``powerdns`` -- PowerDNS 5.0.10 gmysql with packet/query/negative caches off
* ``handler``  -- auth-server ``--handler-socket`` over the C++ MySQL plugin
* ``memory``   -- auth-server ``--zone-dir`` backed by MemoryStorage

Four workload groups are measured:

* a positive/NXDOMAIN ratio sweep
* Kaminsky-style unique random-subdomain queries at label depths 1, 4, and 8
* REFUSED-only and mixed positive/NXDOMAIN/REFUSED query streams
* large TXT responses over TCP (256, 1024, 4096, and 16384 bytes)

All runs use dnsperf in a host-network container pinned to a disjoint CPU set
from the server and MySQL side. Raw dnsperf output and one JSON record per run
are retained in the output directory. This is a fixture-local measurement on
one host, not a production capacity claim.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
ROOT_DIR = TOOLS_DIR.parent
sys.path.insert(0, str(TOOLS_DIR))

import dns_bench
import run_backend_bench as rb


MAX_LOST_RATIO = 0.001
MAX_SERVFAIL_RATIO = 0.001
RCODE_TOLERANCE = 0.01
DEFAULT_DATASET = "blog-1m"
DEFAULT_TARGETS = "powerdns,handler,memory"


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Condition:
    pattern: str
    pattern_title: str
    condition: str
    label: str
    query_file: str
    transport: str
    qtype: str
    expected_rcodes: dict[str, float]
    extra: dict[str, object] = field(default_factory=dict)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True)
    parser.add_argument("--dataset-root", default="/tmp/opencode/blog-bench/datasets")
    parser.add_argument("--dataset", default=DEFAULT_DATASET)
    parser.add_argument("--targets", default=DEFAULT_TARGETS,
                        help="comma-separated: powerdns,handler,memory")
    parser.add_argument("--duration", type=float, default=5.0)
    parser.add_argument("--warmup", type=float, default=2.0)
    parser.add_argument("--repetitions", type=int, default=5)
    parser.add_argument("--server-cores", default="5-9")
    parser.add_argument("--loader-cores", default="0-4,10-19")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--clients", type=int, default=8)
    parser.add_argument("--outstanding", type=int, default=128)
    parser.add_argument("--powerdns-threads", type=int, default=8)
    parser.add_argument("--powerdns-clients", type=int, default=16)
    parser.add_argument("--powerdns-outstanding", type=int, default=512)
    parser.add_argument("--handler-connections", type=int, default=32)
    parser.add_argument("--pdns-image", default="powerdns/pdns-auth-50:5.0.10")
    parser.add_argument("--rust-image", default="pdns-accelerator-handler:latest")
    parser.add_argument("--skip-load", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    args.targets = [item.strip() for item in args.targets.split(",") if item.strip()]
    for target in args.targets:
        if target not in ("powerdns", "handler", "memory"):
            parser.error(f"unknown target {target!r}")
    if args.repetitions < 1:
        parser.error("--repetitions must be at least 1")
    if args.duration <= 0 or args.warmup < 0:
        parser.error("--duration must be positive and --warmup non-negative")
    return args


def build_conditions(metadata: dict) -> list[Condition]:
    conditions: list[Condition] = []
    profiles = metadata["profiles"]
    nx = profiles["nx_ratio"]
    for ratio in (0.0, 0.25, 0.5, 0.75, 1.0):
        info = nx[str(ratio)]
        lines = int(info["lines"])
        conditions.append(
            Condition(
                pattern="nx_ratio",
                pattern_title="NXDOMAIN ratio sweep",
                condition=f"nx-{round(ratio * 100):03d}",
                label=f"{ratio:.0%} NXDOMAIN",
                query_file=info["path"],
                transport="udp",
                qtype="A",
                expected_rcodes={
                    "NOERROR": int(info["actual_positive"]) / lines,
                    "NXDOMAIN": int(info["actual_negative"]) / lines,
                },
                extra={"ratio": ratio},
            )
        )
    for depth in (1, 4, 8):
        info = profiles["kaminsky"][str(depth)]
        conditions.append(
            Condition(
                pattern="kaminsky",
                pattern_title="Kaminsky-style random subdomains",
                condition=f"kaminsky-depth-{depth}",
                label=f"label depth {depth}",
                query_file=info["path"],
                transport="udp",
                qtype="A",
                expected_rcodes={"NXDOMAIN": 1.0},
                extra={"label_depth": depth},
            )
        )
    refused_labels = {
        "refused-only": "100% REFUSED",
        "nx50-refused50": "50% NXDOMAIN / 50% REFUSED",
        "mixed-pos25-nx25-refused50": "25% NOERROR / 25% NXDOMAIN / 50% REFUSED",
    }
    for key in (
        "refused-only",
        "nx50-refused50",
        "mixed-pos25-nx25-refused50",
    ):
        info = profiles["refused"][key]
        if "expected_rcodes" in info:
            lines = int(info["lines"])
            expected = {
                name: int(count) / lines
                for name, count in info["expected_rcodes"].items()
            }
        else:
            expected = {str(info["expected_rcode"]): 1.0}
        conditions.append(
            Condition(
                pattern="refused",
                pattern_title="REFUSED and mixed RCODE workloads",
                condition=key,
                label=refused_labels[key],
                query_file=info["path"],
                transport="udp",
                qtype="A",
                expected_rcodes=expected,
            )
        )
    for size in metadata["txt"]["sizes"]:
        info = profiles["large_txt"][str(size)]
        conditions.append(
            Condition(
                pattern="large_txt",
                pattern_title="Large TXT responses (TCP)",
                condition=f"txt-{size}",
                label=f"{size} B TXT",
                query_file=info["path"],
                transport="tcp",
                qtype="TXT",
                expected_rcodes={"NOERROR": 1.0},
                extra={"txt_size": size},
            )
        )
    return conditions


def docker(*args: str, **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], check=True, **kwargs)


def load_mysql(dataset: Path) -> None:
    sql_path = dataset / "pdns.sql"
    for container in (rb.MYSQL_MAIN, rb.MYSQL_HANDLER):
        docker(
            "exec", "-e", "MYSQL_PWD=test", container,
            "mysql", "-uroot", "pdns", "-e",
            "TRUNCATE records; TRUNCATE domains;",
        )
        with sql_path.open("rb") as handle:
            docker(
                "exec", "-i", "-e", "MYSQL_PWD=test", container,
                "mysql", "-uroot", "pdns",
                stdin=handle,
            )


def mysql_counts(container: str) -> tuple[int, int]:
    completed = docker(
        "exec", "-e", "MYSQL_PWD=test", container,
        "mysql", "-uroot", "-N", "-B", "pdns", "-e",
        "SELECT COUNT(*) FROM domains; SELECT COUNT(*) FROM records;",
        capture_output=True, text=True,
    )
    lines = [line for line in completed.stdout.splitlines() if line.strip()]
    return int(lines[0]), int(lines[1])


def start_target(target: str, dataset: Path, args: argparse.Namespace,
                 pdns_conf: Path) -> None:
    name = rb.CONTAINERS[target]
    docker("rm", "-f", name, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    common = [
        "run", "-d", "--name", name, "--network", "host",
        "--cpuset-cpus", args.server_cores,
    ]
    if target == "powerdns":
        command = [
            *common,
            "-v", f"{pdns_conf}:/etc/powerdns/pdns.conf:ro",
            args.pdns_image,
        ]
    elif target == "memory":
        command = [
            *common,
            "-v", f"{dataset}:/data:ro",
            args.rust_image,
            "--listen", f"127.0.0.1:{rb.PORTS[target]}",
            "--zone-dir", "/data/zones",
        ]
    elif target == "handler":
        command = [
            *common,
            "-v", f"{rb.HANDLER_VOLUME}:/run/pdns:ro",
            args.rust_image,
            "--listen", f"127.0.0.1:{rb.PORTS[target]}",
            "--handler-socket", "/run/pdns/handler.sock",
            "--handler-connections", str(args.handler_connections),
        ]
    else:
        raise ValueError(target)
    docker(*command, stdout=subprocess.DEVNULL)


def stop_target(target: str) -> None:
    docker(
        "rm", "-f", rb.CONTAINERS[target],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def query_once(port: int, qname: str, qtype: int, tcp: bool,
               timeout: float = 5.0) -> tuple[int, int, int]:
    import socket
    import struct

    query = dns_bench.encode_query(qname, qtype, 0x4242)
    if tcp:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(struct.pack("!H", len(query)) + query)
            size = struct.unpack("!H", dns_bench.read_exact(sock, 2))[0]
            response = dns_bench.read_exact(sock, size)
    else:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(query, ("127.0.0.1", port))
            response = sock.recv(65535)
        finally:
            sock.close()
    if len(response) < 12:
        raise RuntimeError("short DNS response")
    rcode = response[3] & 0x0F
    ancount = struct.unpack("!H", response[6:8])[0]
    return rcode, ancount, len(response)


def verify_samples(target: str, metadata: dict) -> None:
    port = rb.PORTS[target]
    samples = metadata["samples"]
    cases = [
        ("positive", samples["positive"][0], 1, False, 0),
        ("negative", samples["negative"][0], 1, False, 3),
        ("refused", samples["refused"][0], 1, False, 5),
    ]
    for txt_size in metadata["txt"]["sizes"]:
        cases.append(
            (
                f"txt-{txt_size}",
                samples["txt"][str(txt_size)][0],
                16,
                True,
                0,
            )
        )
    for label, qname, qtype, tcp, expected_rcode in cases:
        rcode, ancount, length = query_once(port, qname, qtype, tcp)
        if rcode != expected_rcode:
            raise RuntimeError(
                f"{target} sample {label} {qname}: rcode={rcode}, "
                f"expected {expected_rcode}"
            )
        if expected_rcode == 0 and ancount < 1:
            raise RuntimeError(
                f"{target} sample {label} {qname}: ancount={ancount}"
            )
        if label.startswith("txt-"):
            size = int(label.split("-", 1)[1])
            if length < size:
                raise RuntimeError(
                    f"{target} sample {label}: response {length} bytes < {size}"
                )


def loader_settings(target: str, args: argparse.Namespace) -> tuple[int, int, int]:
    if target == "powerdns":
        return (
            args.powerdns_threads,
            args.powerdns_clients,
            args.powerdns_outstanding,
        )
    return args.threads, args.clients, args.outstanding


def run_dnsperf(target: str, condition: Condition, repetition: int,
                 args: argparse.Namespace, raw_dir: Path) -> dict:
    name = f"{condition.condition}-{target}-{repetition}"
    raw_path = raw_dir / f"{name}.txt"
    threads, clients, outstanding = loader_settings(target, args)
    command = [
        sys.executable, str(TOOLS_DIR / "dnsperf_bench.py"),
        "--port", str(rb.PORTS[target]),
        "--data", condition.query_file,
        "--label", name,
        "--transport", condition.transport,
        "--loader-cores", args.loader_cores,
        "--threads", str(threads),
        "--clients", str(clients),
        "--max-outstanding", str(outstanding),
        "--duration", str(args.duration),
        "--raw-output", str(raw_path),
        "--json",
    ]
    completed = subprocess.run(command, check=True, capture_output=True, text=True)
    record = json.loads(completed.stdout)
    record.update(
        {
            "target": target,
            "pattern": condition.pattern,
            "condition": condition.condition,
            "condition_label": condition.label,
            "query_file": condition.query_file,
            "qtype": condition.qtype,
            "transport": condition.transport,
            "repetition": repetition,
            "timestamp": utc_timestamp(),
            **condition.extra,
        }
    )
    return record


def warmup_target(target: str, conditions: list[Condition],
                  args: argparse.Namespace) -> None:
    if args.warmup <= 0:
        return
    chosen: list[Condition] = []
    nx = next((c for c in conditions if c.condition == "nx-050"), None)
    if nx is not None:
        chosen.append(nx)
    txt = max(
        (c for c in conditions if c.pattern == "large_txt"),
        key=lambda c: int(c.extra["txt_size"]),
        default=None,
    )
    if txt is not None:
        chosen.append(txt)
    threads, clients, outstanding = loader_settings(target, args)
    for condition in chosen:
        command = [
            sys.executable, str(TOOLS_DIR / "dnsperf_bench.py"),
            "--port", str(rb.PORTS[target]),
            "--data", condition.query_file,
            "--label", f"warmup-{condition.condition}-{target}",
            "--transport", condition.transport,
            "--loader-cores", args.loader_cores,
            "--threads", str(threads),
            "--clients", str(clients),
            "--max-outstanding", str(outstanding),
            "--duration", str(args.warmup),
        ]
        subprocess.run(command, check=True, capture_output=True, text=True)


def validate_record(condition: Condition, record: dict) -> list[str]:
    failures: list[str] = []
    name = f"{condition.condition}/{record.get('target')}"
    lost_ratio = record.get("lost_ratio")
    if lost_ratio is None or lost_ratio > MAX_LOST_RATIO:
        failures.append(f"{name}: lost ratio {lost_ratio}")
    completed = int(record.get("completed") or 0)
    rcodes = record.get("rcodes") or {}
    servfail = int(rcodes.get("SERVFAIL", 0))
    servfail_ratio = servfail / completed if completed else 0.0
    if servfail_ratio > MAX_SERVFAIL_RATIO:
        failures.append(f"{name}: SERVFAIL ratio {servfail_ratio:.4f}")
    for rcode, expected in condition.expected_rcodes.items():
        actual = int(rcodes.get(rcode, 0)) / completed if completed else 0.0
        if abs(actual - expected) > RCODE_TOLERANCE:
            failures.append(
                f"{name}: {rcode} ratio {actual:.4f}, expected {expected:.4f}"
            )
    allowed = set(condition.expected_rcodes) | {"SERVFAIL"}
    unexpected = {
        rcode: count
        for rcode, count in rcodes.items()
        if rcode not in allowed and count
    }
    if unexpected:
        failures.append(f"{name}: unexpected rcodes {unexpected}")
    if condition.pattern == "large_txt":
        expected_size = int(condition.extra["txt_size"])
        response_bytes = record.get("response_bytes")
        if not isinstance(response_bytes, int) or response_bytes < expected_size:
            failures.append(
                f"{name}: response bytes {response_bytes} < {expected_size}"
            )
    return failures


def capture_host_info(output: Path, args: argparse.Namespace) -> dict[str, str]:
    def run_text(command: list[str]) -> str:
        completed = subprocess.run(command, capture_output=True, text=True)
        return (completed.stdout + completed.stderr).strip()

    os_release_path = Path("/etc/os-release")
    os_release = (
        os_release_path.read_text(encoding="utf-8").strip()
        if os_release_path.exists()
        else "unavailable"
    )
    cgroup_path = Path("/sys/fs/cgroup/cpuset.cpus.effective")
    cgroup_cpuset = (
        cgroup_path.read_text(encoding="utf-8").strip()
        if cgroup_path.exists()
        else "unavailable"
    )
    sections = {
        "captured_at_utc": utc_timestamp(),
        "hostname": run_text(["hostname"]),
        "os_release": os_release,
        "uname": run_text(["uname", "-a"]),
        "lscpu": run_text(["lscpu"]),
        "memory": run_text(["free", "-h"]),
        "nproc": run_text(["nproc"]),
        "server_cpuset": args.server_cores,
        "loader_cpuset": args.loader_cores,
        "cgroup_cpuset_effective": cgroup_cpuset,
        "storage": run_text(["df", "-h", str(ROOT_DIR)]),
        "docker_version": run_text(["docker", "version"]),
    }
    text = "\n\n".join(
        f"== {name} ==\n{value.strip()}" for name, value in sections.items()
    )
    (output / "host-info.txt").write_text(text + "\n", encoding="utf-8")
    return sections


def capture_metadata(output: Path, dataset: Path, args: argparse.Namespace,
                     conditions: list[Condition]) -> dict:
    environment = rb.capture_environment(output)
    host = capture_host_info(output, args)
    (output / "dataset-metadata.json").write_text(
        (dataset / "metadata.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    def run_text(command: list[str]) -> str:
        completed = subprocess.run(command, capture_output=True, text=True)
        return (completed.stdout + completed.stderr).strip()

    image_lines = []
    for image in (
        args.pdns_image,
        args.rust_image,
        "mysql:8.4.13",
        "pdns-mysql-handler:8.4.13",
        "pdns-bench-dnsperf:24.04",
    ):
        info = run_text(
            ["docker", "image", "inspect", "--format",
             "{{index .RepoTags 0}} id={{.Id}} created={{.Created}}", image]
        )
        image_lines.append(f"{image}: {info}")
    image_lines.append(
        "git-head: " + run_text(["git", "-C", str(ROOT_DIR), "rev-parse", "HEAD"])
    )
    image_lines.append(
        "git-status: "
        + (run_text(["git", "-C", str(ROOT_DIR), "status", "--porcelain"]) or "clean")
    )
    (output / "images.txt").write_text("\n".join(image_lines) + "\n", encoding="utf-8")

    mysql_lines = []
    for container in (rb.MYSQL_MAIN, rb.MYSQL_HANDLER):
        cpuset = run_text(
            ["docker", "inspect", "--format", "{{.HostConfig.CpusetCpus}}", container]
        )
        version = run_text(
            ["docker", "exec", container, "mysql", "--version"]
        )
        variables = run_text(
            [
                "docker", "exec", "-e", "MYSQL_PWD=test", container,
                "mysql", "-uroot", "-N", "-B", "-e",
                "SELECT @@version, @@innodb_buffer_pool_size, @@max_connections, "
                "@@performance_schema, @@log_bin, @@skip_name_resolve, "
                "@@table_open_cache;",
            ]
        )
        mysql_lines.append(
            f"== {container} ==\ncpuset={cpuset}\n{version}\n{variables}"
        )
    mysql_lines.append(
        "== versions.lock ==\n"
        + (ROOT_DIR / "versions.lock").read_text(encoding="utf-8").strip()
    )
    (output / "mysql-and-pins.txt").write_text(
        "\n\n".join(mysql_lines) + "\n", encoding="utf-8"
    )

    capture_script = TOOLS_DIR / "capture_environment.sh"
    if capture_script.exists():
        run_text(["bash", str(capture_script), str(output / "capture-environment.txt")])

    return {
        "environment": environment,
        "host": {
            "hostname": host["hostname"],
            "os_release": host["os_release"],
            "uname": host["uname"],
            "lscpu": host["lscpu"],
            "memory": host["memory"],
        },
        "conditions": [
            {
                "pattern": c.pattern,
                "pattern_title": c.pattern_title,
                "condition": c.condition,
                "label": c.label,
                "query_file": c.query_file,
                "transport": c.transport,
                "qtype": c.qtype,
                "expected_rcodes": c.expected_rcodes,
                "extra": c.extra,
            }
            for c in conditions
        ],
    }


def aggregate(records: list[dict]) -> list[dict]:
    groups: dict[tuple[str, str, str], list[dict]] = {}
    for record in records:
        key = (record["pattern"], record["condition"], record["target"])
        groups.setdefault(key, []).append(record)

    summary: list[dict] = []
    for (pattern, condition, target), rows in sorted(groups.items()):
        def median_num(key: str) -> float | None:
            values = [
                row[key]
                for row in rows
                if isinstance(row.get(key), (int, float))
            ]
            return round(statistics.median(values), 3) if values else None

        def min_num(key: str) -> float | None:
            values = [
                row[key]
                for row in rows
                if isinstance(row.get(key), (int, float))
            ]
            return round(min(values), 3) if values else None

        def max_num(key: str) -> float | None:
            values = [
                row[key]
                for row in rows
                if isinstance(row.get(key), (int, float))
            ]
            return round(max(values), 3) if values else None

        completed = sum(int(row.get("completed", 0)) for row in rows)
        sent = sum(int(row.get("sent", 0)) for row in rows)
        lost = sum(int(row.get("lost", 0)) for row in rows)
        rcodes: dict[str, int] = {}
        for row in rows:
            for rcode, count in (row.get("rcodes") or {}).items():
                rcodes[rcode] = rcodes.get(rcode, 0) + int(count)
        qps = median_num("qps")
        response_bytes = median_num("response_bytes")
        response_mib_s = (
            round(qps * response_bytes / (1024 * 1024), 3)
            if qps is not None and response_bytes is not None
            else None
        )
        summary.append(
            {
                "pattern": pattern,
                "condition": condition,
                "condition_label": rows[0].get("condition_label"),
                "target": target,
                "repetitions": len(rows),
                "qps_median": qps,
                "qps_min": min_num("qps"),
                "qps_max": max_num("qps"),
                "avg_latency_ms_median": median_num("avg_latency_ms"),
                "p50_ms_median": median_num("p50_ms"),
                "p95_ms_median": median_num("p95_ms"),
                "p99_ms_median": median_num("p99_ms"),
                "p999_ms_median": median_num("p999_ms"),
                "response_bytes_median": response_bytes,
                "response_mib_s_median": response_mib_s,
                "completed": completed,
                "sent": sent,
                "lost": lost,
                "lost_ratio": round(lost / sent, 6) if sent else 0.0,
                "rcodes": dict(sorted(rcodes.items())),
                "rcode_ratios": {
                    rcode: round(count / completed, 6) if completed else 0.0
                    for rcode, count in sorted(rcodes.items())
                },
            }
        )
    return summary


def render_markdown(summary: list[dict], meta: dict,
                    conditions: list[Condition], args: argparse.Namespace,
                    failures: list[str]) -> str:
    by_key = {
        (row["pattern"], row["condition"], row["target"]): row for row in summary
    }
    target_order = [t for t in ("powerdns", "handler", "memory") if t in args.targets]
    lines = [
        "# Blog workload benchmark",
        "",
        f"Generated: {utc_timestamp()}",
        "",
        "Local one-host comparison of PowerDNS 5.0.10 gmysql, the C++ MySQL",
        "handler over UDS, and the in-memory auth-server backend. PowerDNS",
        "packet/query/negative caches are off; DNSSEC is off; each target is",
        f"closed-loop dnsperf for {args.duration:g}s, median of {args.repetitions}",
        f"repetitions on one zone. Server side (including MySQL) is pinned to",
        f"CPUs {args.server_cores}; the loader uses CPUs {args.loader_cores}.",
        "",
        "These are fixture-local measurements, not a production capacity claim.",
        "",
        "## Target configuration",
        "",
        "| Target | Loader (threads/clients/outstanding) | Notes |",
        "|---|---|---|",
        f"| powerdns | {args.powerdns_threads}/{args.powerdns_clients}/{args.powerdns_outstanding} | gmysql, caches off, {args.powerdns_threads}x receiver/distributor |",
        f"| handler | {args.threads}/{args.clients}/{args.outstanding} | C++ plugin, {args.handler_connections} RPC connections |",
        f"| memory | {args.threads}/{args.clients}/{args.outstanding} | `--zone-dir`, MemoryStorage |",
        "",
        "## Results",
    ]

    def condition_rows(pattern: str) -> list[Condition]:
        return [c for c in conditions if c.pattern == pattern]

    nx_rows = condition_rows("nx_ratio")
    lines += [
        "",
        "### 1. NXDOMAIN ratio",
        "",
        "QPS (median):",
        "",
        "| Condition | " + " | ".join(target_order) + " |",
        "|---|" + "---:|" * len(target_order),
    ]
    for c in nx_rows:
        cells = []
        for target in target_order:
            row = by_key.get((c.pattern, c.condition, target))
            cells.append("n/a" if not row else f"{row['qps_median']:,.0f}")
        lines.append(f"| {c.label} | " + " | ".join(cells) + " |")
    lines += [
        "",
        "p99 latency (median ms):",
        "",
        "| Condition | " + " | ".join(target_order) + " |",
        "|---|" + "---:|" * len(target_order),
    ]
    for c in nx_rows:
        cells = []
        for target in target_order:
            row = by_key.get((c.pattern, c.condition, target))
            cells.append("n/a" if not row else f"{row['p99_ms_median']:.1f}")
        lines.append(f"| {c.label} | " + " | ".join(cells) + " |")

    lines += [
        "",
        "### 2. Kaminsky-style random subdomains",
        "",
        "100% unique NXDOMAIN queries with 8-character random labels at each",
        "label depth. QPS (median) and p99 in milliseconds:",
        "",
        "| Condition | " + " | ".join(target_order) + " |",
        "|---|" + "---:|" * len(target_order),
    ]
    for c in condition_rows("kaminsky"):
        cells = []
        for target in target_order:
            row = by_key.get((c.pattern, c.condition, target))
            cells.append(
                "n/a"
                if not row
                else f"{row['qps_median']:,.0f} ({row['p99_ms_median']:.1f} ms)"
            )
        lines.append(f"| {c.label} | " + " | ".join(cells) + " |")

    lines += [
        "",
        "### 3. REFUSED and mixed RCODE workloads",
        "",
        "QPS (median), with the observed RCODE distribution collected across",
        "repetitions:",
        "",
        "| Condition | Target | QPS | p99 ms | Observed RCODE ratios |",
        "|---|---|---:|---:|---|",
    ]
    for c in condition_rows("refused"):
        for target in target_order:
            row = by_key.get((c.pattern, c.condition, target))
            if not row:
                continue
            rcode_text = ", ".join(
                f"{name} {ratio:.2%}"
                for name, ratio in row["rcode_ratios"].items()
            )
            lines.append(
                f"| {c.label} | {target} | {row['qps_median']:,.0f} | "
                f"{row['p99_ms_median']:.2f} | {rcode_text} |"
            )

    lines += [
        "",
        "### 4. Large TXT responses over TCP",
        "",
        "| Size | Target | QPS | p50 ms | p99 ms | Avg response bytes | Response MiB/s |",
        "|---:|---|---:|---:|---:|---:|---:|",
    ]
    for c in condition_rows("large_txt"):
        for target in target_order:
            row = by_key.get((c.pattern, c.condition, target))
            if not row:
                continue
            response_bytes = row["response_bytes_median"]
            lines.append(
                f"| {c.label} | {target} | {row['qps_median']:,.0f} | "
                f"{row['p50_ms_median']:.2f} | {row['p99_ms_median']:.2f} | "
                f"{response_bytes:,.0f} | {row['response_mib_s_median']:,.1f} |"
            )

    total_runs = sum(row["repetitions"] for row in summary)
    total_completed = sum(row["completed"] for row in summary)
    total_lost = sum(row["lost"] for row in summary)
    total_servfail = sum(
        sum(
            count
            for name, count in row["rcodes"].items()
            if name == "SERVFAIL"
        )
        for row in summary
    )
    lines += [
        "",
        "## Validity",
        "",
        f"- {total_runs} measured runs, {total_completed:,} completed queries, "
        f"{total_lost} lost, {total_servfail} SERVFAIL.",
        f"- Accepted thresholds per run: lost ratio <= {MAX_LOST_RATIO:.1%}, "
        f"SERVFAIL ratio <= {MAX_SERVFAIL_RATIO:.1%}, expected RCODE ratios "
        f"within {RCODE_TOLERANCE:.0%}.",
        f"- Validation failures: {len(failures)}.",
        "- Raw per-run JSON is in `raw.jsonl`; full dnsperf output is in `raw/`.",
        "- Host CPU/memory specs, OS, cpusets, and storage are in `host-info.txt`.",
        "- The large TXT workload uses TCP so responses are not UDP-truncated.",
        "- The Kaminsky-style workload emulates unique random-subdomain",
        "  NXDOMAIN queries; it does not spoof transaction IDs or source ports.",
        "",
        "## Environment",
        "",
        "```",
        meta["environment"].get("cpu", "").strip(),
        meta["environment"].get("memory", "").strip(),
        meta["environment"].get("kernel", "").strip(),
        meta["environment"].get("docker", "").strip(),
        meta["environment"].get("git", "").strip(),
        "```",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    args = parse_args()
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    raw_dir = output / "raw"
    raw_dir.mkdir(exist_ok=True)
    pdns_conf = output / "pdns.conf"
    rb.write_pdns_conf(pdns_conf)
    dataset = (Path(args.dataset_root) / args.dataset).resolve()
    metadata = json.loads((dataset / "metadata.json").read_text(encoding="utf-8"))
    conditions = build_conditions(metadata)

    if args.dry_run:
        for condition in conditions:
            print(
                f"{condition.pattern}/{condition.condition}: "
                f"{condition.transport} {condition.qtype} {condition.query_file}"
            )
        return 0

    for target in args.targets:
        stop_target(target)

    meta = capture_metadata(output, dataset, args, conditions)
    if not args.skip_load:
        print(f"== loading {dataset}", flush=True)
        load_mysql(dataset)
        expected = (1, metadata["total_records"] + 3)
        counts = {
            container: mysql_counts(container)
            for container in (rb.MYSQL_MAIN, rb.MYSQL_HANDLER)
        }
        for container, value in counts.items():
            if value != expected:
                raise RuntimeError(
                    f"{container}: row counts {value}, expected {expected}"
                )
        print(f"== loaded {dataset}: {counts}", flush=True)

    all_records: list[dict] = []
    failures: list[str] = []
    jsonl_path = output / "raw.jsonl"

    for target in args.targets:
        print(f"== target {target}", flush=True)
        try:
            start_target(target, dataset, args, pdns_conf)
            rb.wait_for_port(
                rb.PORTS[target], metadata["samples"]["positive"][0]
            )
            verify_samples(target, metadata)
            warmup_target(target, conditions, args)
            for condition in conditions:
                for repetition in range(args.repetitions):
                    record = run_dnsperf(
                        target, condition, repetition, args, raw_dir
                    )
                    all_records.append(record)
                    with jsonl_path.open("a", encoding="utf-8") as handle:
                        handle.write(json.dumps(record, sort_keys=True) + "\n")
                    condition_failures = validate_record(condition, record)
                    failures.extend(condition_failures)
                    print(
                        f"   {condition.condition:32s} rep={repetition} "
                        f"qps={record.get('qps'):>10} "
                        f"p99={record.get('p99_ms')}ms "
                        f"lost={record.get('lost')} "
                        f"rcodes={record.get('rcodes')}",
                        flush=True,
                    )
        except Exception as error:  # noqa: BLE001 - keep collecting other targets
            failures.append(f"{target}: {error}")
            print(f"!! {target}: {error}", file=sys.stderr, flush=True)
        finally:
            stop_target(target)

    summary = aggregate(all_records)
    arguments = {
        key: str(value) if isinstance(value, Path) else value
        for key, value in vars(args).items()
    }
    (output / "summary.json").write_text(
        json.dumps(
            {
                "generated_at": utc_timestamp(),
                "arguments": arguments,
                "summary": summary,
                "conditions": meta["conditions"],
                "failures": failures,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    (output / "summary.md").write_text(
        render_markdown(summary, meta, conditions, args, failures),
        encoding="utf-8",
    )
    fieldnames = [
        "pattern",
        "condition",
        "condition_label",
        "target",
        "repetitions",
        "qps_median",
        "qps_min",
        "qps_max",
        "avg_latency_ms_median",
        "p50_ms_median",
        "p95_ms_median",
        "p99_ms_median",
        "p999_ms_median",
        "response_bytes_median",
        "response_mib_s_median",
        "completed",
        "sent",
        "lost",
        "lost_ratio",
        "rcodes",
    ]
    with (output / "summary.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in summary:
            rendered = {key: row.get(key) for key in fieldnames}
            rendered["rcodes"] = json.dumps(row.get("rcodes", {}), sort_keys=True)
            writer.writerow(rendered)

    for failure in failures:
        print(f"failure: {failure}", file=sys.stderr)
    print(f"results: {output}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

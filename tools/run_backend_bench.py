#!/usr/bin/env python3
"""Run the storage-backend DNS benchmark on the local Docker stack.

Targets
-------
* ``powerdns``       -- PowerDNS 5.0.10 gmysql, packet/query caches disabled
* ``memory``         -- auth-server ``--zone-dir`` (MemoryStorage)
* ``name-index``     -- auth-server ``--zone-dir --name-index`` (P7 snapshot)
* ``sql-reference``  -- auth-server ``--mysql-url`` (reference adapter)
* ``handler``        -- auth-server ``--handler-socket`` (C++ MySQL plugin)

The runner is intentionally a measurement harness, not a benchmark claim. It
pins the server side and the load generator to disjoint CPU sets, disables
PowerDNS caches to measure the storage path, loads the same unsigned data into
the PowerDNS, reference, and handler MySQL schemas, and keeps the raw dnsperf
output. DNSSEC is off.

The SQL reference adapter uses a separate ``pdns_ref`` database with an extra
``records(domain_id, type)`` index. The stock adapter performs a full
domain-scoped DNSSEC-type scan for every unsigned query; at 1M rows that scan
exceeds the 50 ms query deadline. The index isolates the reference adapter's
resolution path from that unrelated schema gap; PowerDNS and the handler keep
the stock PowerDNS schema plus ADR 0007's reverse-name index.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
ROOT_DIR = TOOLS_DIR.parent

TARGETS = ("powerdns", "memory", "name-index", "sql-reference", "handler")
PORTS = {
    "powerdns": 5354,
    "sql-reference": 15355,
    "handler": 15356,
    "memory": 15357,
    "name-index": 15358,
}
CONTAINERS = {
    "powerdns": "bench-powerdns",
    "memory": "bench-memory",
    "name-index": "bench-name-index",
    "sql-reference": "bench-sql-reference",
    "handler": "bench-handler",
}
MYSQL_MAIN = "pdns-mysql"
MYSQL_HANDLER = "pdns-mysql-handler"
MYSQL_REF_DB = "pdns_ref"
HANDLER_VOLUME = "pdns-handler-socket"
DEFAULT_DATASETS = (
    "z1-r1k,z10-r1k,z100-r1k,z1000-r1k,"
    "z1-r10k,z1-r100k,z1-r1m,z10-r100k,z100-r10k"
)
DEFAULT_SWEEP_DATASETS = "z1-r1m,z1000-r1k"
MAX_SERVFAIL_RATIO = 0.001
MAX_LOST_RATIO = 0.001


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run(args: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=True, **kwargs)


def docker(*args: str, **kwargs) -> subprocess.CompletedProcess:
    return run(["docker", *args], **kwargs)


def dns_query(port: int, qname: str, timeout: float = 2.0) -> tuple[int, int]:
    import socket
    import struct

    sys.path.insert(0, str(TOOLS_DIR))
    import dns_bench

    query = dns_bench.encode_query(qname, 1, 0x4242)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(query, ("127.0.0.1", port))
        response = sock.recv(4096)
    finally:
        sock.close()
    if len(response) < 12:
        raise RuntimeError("short DNS response")
    return response[3] & 0x0F, struct.unpack("!H", response[6:8])[0]


def wait_for_port(port: int, qname: str, timeout: float = 20.0) -> None:
    import time

    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            dns_query(port, qname, timeout=0.5)
            return
        except Exception as error:  # noqa: BLE001 - retry until the deadline
            last_error = error
            time.sleep(0.2)
    raise RuntimeError(f"port {port} did not answer within {timeout}s: {last_error}")


def write_pdns_conf(path: Path) -> None:
    path.write_text(
        "\n".join(
            [
                "launch=gmysql",
                "gmysql-host=127.0.0.1",
                "gmysql-port=3306",
                "gmysql-dbname=pdns",
                "gmysql-user=pdns",
                "gmysql-password=pdns-password",
                "gmysql-dnssec=no",
                "",
                "local-address=127.0.0.1",
                "local-port=5354",
                "loglevel=3",
                "disable-syslog=yes",
                "api=no",
                "webserver=no",
                "",
                "# Measure the storage path, not the PowerDNS packet cache.",
                "cache-ttl=0",
                "query-cache-ttl=0",
                "negquery-cache-ttl=0",
                "",
                "receiver-threads=8",
                "distributor-threads=8",
                "reuseport=yes",
                "",
            ]
        ),
        encoding="utf-8",
    )


def load_mysql(dataset: Path) -> None:
    sql_path = dataset / "pdns.sql"
    targets = [
        (MYSQL_MAIN, "pdns"),
        (MYSQL_MAIN, MYSQL_REF_DB),
        (MYSQL_HANDLER, "pdns"),
    ]
    for container, database in targets:
        env = {"MYSQL_PWD": "test"}
        docker(
            "exec", "-e", "MYSQL_PWD=test", container,
            "mysql", "-uroot", database, "-e",
            "TRUNCATE records; TRUNCATE domains;",
            env={**os.environ, **env},
        )
        with sql_path.open("rb") as handle:
            docker(
                "exec", "-i", "-e", "MYSQL_PWD=test", container,
                "mysql", "-uroot", database,
                stdin=handle,
                env={**os.environ, **env},
            )


def mysql_counts(container: str, database: str) -> tuple[int, int]:
    completed = docker(
        "exec", "-e", "MYSQL_PWD=test", container,
        "mysql", "-uroot", "-N", "-B", database, "-e",
        "SELECT COUNT(*) FROM domains; SELECT COUNT(*) FROM records;",
        capture_output=True, text=True,
    )
    values = [int(line) for line in completed.stdout.split() if line.strip()]
    return values[0], values[1]


def ensure_sql_reference_database() -> None:
    docker(
        "exec", "-e", "MYSQL_PWD=test", MYSQL_MAIN, "mysql", "-uroot", "-e",
        "CREATE DATABASE IF NOT EXISTS pdns_ref "
        "CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;"
        "DROP TABLE IF EXISTS pdns_ref.records;"
        "DROP TABLE IF EXISTS pdns_ref.domains;"
        "CREATE TABLE pdns_ref.domains LIKE pdns.domains;"
        "CREATE TABLE pdns_ref.records LIKE pdns.records;"
        "ALTER TABLE pdns_ref.records ADD INDEX domain_id_type (domain_id, type);"
        "GRANT SELECT ON pdns_ref.* TO 'accelerator'@'%';"
        "FLUSH PRIVILEGES;",
    )


def start_target(target: str, dataset: Path, args: argparse.Namespace,
                 pdns_conf: Path) -> None:
    name = CONTAINERS[target]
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
    elif target in ("memory", "name-index"):
        command = [
            *common,
            "-v", f"{dataset}:/data:ro",
            args.rust_image,
            "--listen", f"127.0.0.1:{PORTS[target]}",
            "--zone-dir", "/data/zones",
            "--disable-tcp",
        ]
        if target == "name-index":
            command.append("--name-index")
    elif target == "sql-reference":
        command = [
            *common,
            args.rust_image,
            "--listen", f"127.0.0.1:{PORTS[target]}",
            "--mysql-url",
            f"mysql://accelerator:accelerator-password@127.0.0.1:3306/{MYSQL_REF_DB}",
            "--disable-tcp",
        ]
    elif target == "handler":
        command = [
            *common,
            "-v", f"{HANDLER_VOLUME}:/run/pdns:ro",
            args.rust_image,
            "--listen", f"127.0.0.1:{PORTS[target]}",
            "--handler-socket", "/run/pdns/handler.sock",
            "--handler-connections", str(args.handler_connections),
            "--disable-tcp",
        ]
    else:
        raise ValueError(target)
    docker(*command, stdout=subprocess.DEVNULL)


def stop_target(target: str) -> None:
    docker(
        "rm", "-f", CONTAINERS[target],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def cleanup_targets() -> None:
    for target in TARGETS:
        stop_target(target)


def verify_samples(target: str, metadata: dict, dataset_name: str) -> None:
    port = PORTS[target]
    samples = metadata["samples"]
    positive = samples["positive"][0]
    negative = samples["negative"][0]
    rcode, ancount = dns_query(port, positive, timeout=5.0)
    if rcode != 0 or ancount < 1:
        raise RuntimeError(
            f"{dataset_name}/{target}: positive {positive} -> rcode={rcode} "
            f"ancount={ancount}"
        )
    rcode, _ = dns_query(port, negative, timeout=5.0)
    if rcode != 3:
        raise RuntimeError(
            f"{dataset_name}/{target}: negative {negative} -> rcode={rcode}"
        )


def loader_settings(target: str, args: argparse.Namespace) -> tuple[int, int, int]:
    if target == "powerdns":
        return (
            args.powerdns_threads,
            args.powerdns_clients,
            args.powerdns_outstanding,
        )
    if target == "sql-reference":
        return args.sql_threads, args.sql_clients, args.sql_outstanding
    return args.threads, args.clients, args.outstanding


def ratio_key(ratio: float) -> str:
    # The generator writes keys with Python's float repr: "0.0", "0.25",
    # "0.5", "1.0".
    return str(float(ratio))


def run_dnsperf(target: str, dataset: Path, ratio: float, repetition: int,
                 args: argparse.Namespace, raw_dir: Path) -> dict:
    metadata = json.loads((dataset / "metadata.json").read_text(encoding="utf-8"))
    key = ratio_key(ratio)
    query = metadata["queries"].get(key)
    if query is None:
        raise RuntimeError(f"{dataset.name}: no query file for ratio {ratio}")
    name = f"{dataset.name}-{target}-{key}-{repetition}"
    raw_path = raw_dir / f"{name}.txt"
    threads, clients, outstanding = loader_settings(target, args)
    command = [
        sys.executable, str(TOOLS_DIR / "dnsperf_bench.py"),
        "--port", str(PORTS[target]),
        "--data", query["path"],
        "--label", name,
        "--loader-cores", args.loader_cores,
        "--threads", str(threads),
        "--clients", str(clients),
        "--max-outstanding", str(outstanding),
        "--duration", str(args.duration),
        "--raw-output", str(raw_path),
        "--json",
    ]
    if args.rate > 0:
        command.extend(["--rate", str(args.rate)])
    completed = run(command, capture_output=True, text=True)
    record = json.loads(completed.stdout)
    record.update(
        {
            "dataset": dataset.name,
            "target": target,
            "ratio": ratio,
            "repetition": repetition,
            "timestamp": utc_timestamp(),
        }
    )
    return record


def warmup(target: str, dataset: Path, args: argparse.Namespace) -> None:
    if args.warmup <= 0:
        return
    metadata = json.loads((dataset / "metadata.json").read_text(encoding="utf-8"))
    query = metadata["queries"].get(ratio_key(args.scaling_ratio))
    if query is None:
        query = next(iter(metadata["queries"].values()))
    threads, clients, outstanding = loader_settings(target, args)
    command = [
        sys.executable, str(TOOLS_DIR / "dnsperf_bench.py"),
        "--port", str(PORTS[target]),
        "--data", query["path"],
        "--label", f"warmup-{dataset.name}-{target}",
        "--loader-cores", args.loader_cores,
        "--threads", str(threads),
        "--clients", str(clients),
        "--max-outstanding", str(outstanding),
        "--duration", str(args.warmup),
    ]
    run(command, capture_output=True, text=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-root", default="/tmp/opencode/bench/datasets")
    parser.add_argument("--output", required=True)
    parser.add_argument("--datasets", default=DEFAULT_DATASETS)
    parser.add_argument("--sweep-datasets", default=DEFAULT_SWEEP_DATASETS)
    parser.add_argument("--ratios", default="0,0.25,0.5,0.75,1")
    parser.add_argument("--scaling-ratio", type=float, default=0.5)
    parser.add_argument("--targets", default=",".join(TARGETS))
    parser.add_argument("--duration", type=float, default=10.0)
    parser.add_argument("--warmup", type=float, default=3.0)
    parser.add_argument("--repetitions", type=int, default=3)
    parser.add_argument("--rate", type=float, default=0.0,
                        help="offered QPS; 0 uses closed-loop saturation")
    parser.add_argument("--server-cores", default="0-7")
    parser.add_argument("--loader-cores", default="8-19")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--clients", type=int, default=8)
    parser.add_argument("--outstanding", type=int, default=128)
    parser.add_argument("--powerdns-threads", type=int, default=8)
    parser.add_argument("--powerdns-clients", type=int, default=16)
    parser.add_argument("--powerdns-outstanding", type=int, default=512)
    parser.add_argument("--sql-threads", type=int, default=1)
    parser.add_argument("--sql-clients", type=int, default=2)
    parser.add_argument("--sql-outstanding", type=int, default=8)
    parser.add_argument("--handler-connections", type=int, default=32)
    parser.add_argument("--pdns-image", default="powerdns/pdns-auth-50:5.0.10")
    parser.add_argument("--rust-image", default="pdns-accelerator-handler:latest")
    parser.add_argument("--skip-load", action="store_true")
    parser.add_argument("--skip-sql-reference", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    args.datasets = [item.strip() for item in args.datasets.split(",") if item.strip()]
    args.sweep_datasets = {
        item.strip() for item in args.sweep_datasets.split(",") if item.strip()
    }
    args.ratios = [float(item) for item in args.ratios.split(",") if item.strip()]
    args.targets = [item.strip() for item in args.targets.split(",") if item.strip()]
    for target in args.targets:
        if target not in TARGETS:
            parser.error(f"unknown target {target!r}")
    return args


def aggregate(records: list[dict]) -> list[dict]:
    groups: dict[tuple[str, str, float], list[dict]] = {}
    for record in records:
        key = (record["dataset"], record["target"], float(record["ratio"]))
        groups.setdefault(key, []).append(record)

    summary = []
    for (dataset, target, ratio), rows in sorted(groups.items()):
        def median(key: str) -> float | None:
            values = [row[key] for row in rows if isinstance(row.get(key), (int, float))]
            return round(statistics.median(values), 3) if values else None

        completed = sum(row.get("completed", 0) for row in rows)
        servfail = sum(row.get("rcodes", {}).get("SERVFAIL", 0) for row in rows)
        lost = sum(row.get("lost", 0) for row in rows)
        sent = sum(row.get("sent", 0) for row in rows)
        summary.append(
            {
                "dataset": dataset,
                "target": target,
                "ratio": ratio,
                "repetitions": len(rows),
                "qps_median": median("qps"),
                "qps_min": min((row["qps"] for row in rows), default=None),
                "qps_max": max((row["qps"] for row in rows), default=None),
                "p50_ms_median": median("p50_ms"),
                "p95_ms_median": median("p95_ms"),
                "p99_ms_median": median("p99_ms"),
                "p999_ms_median": median("p999_ms"),
                "completed": completed,
                "sent": sent,
                "lost": lost,
                "lost_ratio": round(lost / sent, 6) if sent else 0.0,
                "servfail": servfail,
                "servfail_ratio": round(servfail / completed, 6) if completed else 0.0,
            }
        )
    return summary


def render_markdown(summary: list[dict], args: argparse.Namespace,
                    environment: dict) -> str:
    by_key = {
        (row["dataset"], row["target"], row["ratio"]): row for row in summary
    }
    lines = [
        "# Storage-backend DNS benchmark",
        "",
        f"Generated: {utc_timestamp()}",
        "",
        "All values are dnsperf closed-loop measurements on one host. DNSSEC is",
        "off, PowerDNS packet/query caches are off, and the server side is pinned",
        f"to CPUs {args.server_cores}; the loader uses CPUs {args.loader_cores}.",
        "These are local fixture measurements, not a production capacity claim.",
        "",
        "## Target configuration",
        "",
        "| Target | Loader (threads/clients/outstanding) | Notes |",
        "|---|---|---|",
        f"| powerdns | {args.powerdns_threads}/{args.powerdns_clients}/{args.powerdns_outstanding} | gmysql, caches off, {args.powerdns_threads}x receiver/distributor threads |",
        f"| memory | {args.threads}/{args.clients}/{args.outstanding} | `--zone-dir` |",
        f"| name-index | {args.threads}/{args.clients}/{args.outstanding} | P7 full-build snapshot |",
        f"| sql-reference | {args.sql_threads}/{args.sql_clients}/{args.sql_outstanding} | reference adapter, `pdns_ref` schema |",
        f"| handler | {args.threads}/{args.clients}/{args.outstanding} | C++ plugin, {args.handler_connections} RPC connections |",
        "",
        "## Scaling at 50% NXDOMAIN",
        "",
        "| Dataset | Zones | Records/zone | Total records | "
        + " | ".join(args.targets) + " |",
        "|---|---:|---:|---:|" + "---:|" * len(args.targets),
    ]
    dataset_order = [name for name in args.datasets if name not in args.sweep_datasets]
    dataset_order += [name for name in args.datasets if name in args.sweep_datasets]
    for dataset in dataset_order:
        path = Path(args.dataset_root) / dataset / "metadata.json"
        metadata = json.loads(path.read_text(encoding="utf-8"))
        cells = []
        for target in args.targets:
            row = by_key.get((dataset, target, args.scaling_ratio))
            if row is None or row["qps_median"] is None:
                cells.append("n/a")
            else:
                cells.append(
                    f"{row['qps_median']:,.0f} "
                    f"(p99 {row['p99_ms_median']:.1f} ms)"
                )
        lines.append(
            f"| {dataset} | {metadata['zones']} | {metadata['records_per_zone']} | "
            f"{metadata['total_records']:,} | " + " | ".join(cells) + " |"
        )

    for dataset in sorted(args.sweep_datasets):
        lines += [
            "",
            f"## NXDOMAIN sweep: {dataset}",
            "",
            "| NXDOMAIN | " + " | ".join(args.targets) + " |",
            "|---:|" + "---:|" * len(args.targets),
        ]
        for ratio in args.ratios:
            cells = []
            for target in args.targets:
                row = by_key.get((dataset, target, ratio))
                if row is None or row["qps_median"] is None:
                    cells.append("n/a")
                else:
                    cells.append(f"{row['qps_median']:,.0f}")
            lines.append(f"| {ratio:.0%} | " + " | ".join(cells) + " |")

    lines += [
        "",
        "## Validity",
        "",
        f"- Maximum accepted lost ratio: {MAX_LOST_RATIO:.1%} per run.",
        f"- Maximum accepted SERVFAIL ratio: {MAX_SERVFAIL_RATIO:.1%} per run.",
        "- Median of the configured repetitions; raw dnsperf output is in `raw/`.",
        "- The SQL reference adapter is a comparison/test adapter, not a",
        "  production fallback. Its 50 ms deadline turns overload into SERVFAIL.",
        "",
        "## Environment",
        "",
        "```",
        environment.get("cpu", "").strip(),
        environment.get("memory", "").strip(),
        environment.get("kernel", "").strip(),
        environment.get("docker", "").strip(),
        environment.get("git", "").strip(),
        "```",
        "",
    ]
    return "\n".join(lines)


def capture_environment(output: Path) -> dict:
    def run_text(command: list[str]) -> str:
        completed = subprocess.run(command, capture_output=True, text=True)
        return (completed.stdout + completed.stderr).strip()

    environment = {
        "cpu": run_text(["lscpu"]),
        "memory": run_text(["free", "-h"]),
        "kernel": run_text(["uname", "-a"]),
        "docker": run_text(["docker", "version"]),
        "git": run_text(["git", "-C", str(ROOT_DIR), "log", "-1", "--oneline"]),
    }
    text = "\n\n".join(f"== {key} ==\n{value}" for key, value in environment.items())
    (output / "environment.txt").write_text(text + "\n", encoding="utf-8")
    return environment


def main() -> int:
    args = parse_args()
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    raw_dir = output / "raw"
    raw_dir.mkdir(exist_ok=True)
    pdns_conf = output / "pdns.conf"
    write_pdns_conf(pdns_conf)

    if args.dry_run:
        for dataset in args.datasets:
            ratios = args.ratios if dataset in args.sweep_datasets else [args.scaling_ratio]
            print(
                f"{dataset}: {len(ratios)} ratios x {len(args.targets)} targets "
                f"x {args.repetitions} repetitions"
            )
        return 0

    cleanup_targets()

    if "sql-reference" in args.targets and not args.skip_sql_reference:
        ensure_sql_reference_database()

    environment = capture_environment(output)
    all_records: list[dict] = []
    failures: list[str] = []
    jsonl_path = output / "raw.jsonl"

    for dataset_name in args.datasets:
        dataset = Path(args.dataset_root) / dataset_name
        metadata = json.loads((dataset / "metadata.json").read_text(encoding="utf-8"))
        if not args.skip_load:
            print(f"== loading {dataset_name}", flush=True)
            load_mysql(dataset)
            counts = {
                "pdns": mysql_counts(MYSQL_MAIN, "pdns"),
                "pdns_ref": mysql_counts(MYSQL_MAIN, MYSQL_REF_DB),
                "handler": mysql_counts(MYSQL_HANDLER, "pdns"),
            }
            expected = (
                metadata["zones"],
                metadata["total_records"] + 3 * metadata["zones"],
            )
            for name, value in counts.items():
                if value != expected:
                    failures.append(
                        f"{dataset_name}: {name} row counts {value}, "
                        f"expected {expected}"
                    )
            print(f"== loaded {dataset_name}: {counts}", flush=True)

        for target in args.targets:
            if target == "sql-reference" and args.skip_sql_reference:
                continue
            try:
                print(f"== {dataset_name} / {target}", flush=True)
                start_target(target, dataset, args, pdns_conf)
                wait_for_port(PORTS[target], metadata["samples"]["positive"][0])
                verify_samples(target, metadata, dataset_name)
                warmup(target, dataset, args)
                ratios = (
                    args.ratios
                    if dataset_name in args.sweep_datasets
                    else [args.scaling_ratio]
                )
                for ratio in ratios:
                    for repetition in range(args.repetitions):
                        record = run_dnsperf(
                            target, dataset, ratio, repetition, args, raw_dir
                        )
                        all_records.append(record)
                        with jsonl_path.open("a", encoding="utf-8") as handle:
                            handle.write(json.dumps(record, sort_keys=True) + "\n")
                        if (
                            record.get("lost_ratio") is None
                            or record["lost_ratio"] > MAX_LOST_RATIO
                        ):
                            failures.append(
                                f"{dataset_name}/{target}/{ratio:g}: lost ratio "
                                f"{record.get('lost_ratio')}"
                            )
                        servfail_ratio = record.get("servfail_ratio")
                        if servfail_ratio is None:
                            completed = record.get("completed") or 0
                            servfail = record.get("rcodes", {}).get("SERVFAIL", 0)
                            servfail_ratio = servfail / completed if completed else 0.0
                        if servfail_ratio > MAX_SERVFAIL_RATIO:
                            failures.append(
                                f"{dataset_name}/{target}/{ratio:g}: SERVFAIL ratio "
                                f"{servfail_ratio:.4f}"
                            )
                        print(
                            f"   ratio={ratio:g} rep={repetition} "
                            f"qps={record.get('qps')} "
                            f"p99={record.get('p99_ms')}ms "
                            f"lost={record.get('lost')} "
                            f"servfail={record.get('rcodes', {}).get('SERVFAIL', 0)}",
                            flush=True,
                        )
            except Exception as error:  # noqa: BLE001 - keep the remaining matrix
                failures.append(f"{dataset_name}/{target}: {error}")
                print(f"!! {dataset_name}/{target}: {error}", file=sys.stderr, flush=True)
            finally:
                stop_target(target)

    summary = aggregate(all_records)
    arguments = {
        key: sorted(value) if isinstance(value, set) else value
        for key, value in vars(args).items()
    }
    (output / "summary.json").write_text(
        json.dumps(
            {
                "generated_at": utc_timestamp(),
                "arguments": arguments,
                "summary": summary,
                "failures": failures,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    (output / "summary.md").write_text(
        render_markdown(summary, args, environment), encoding="utf-8"
    )
    for failure in failures:
        print(f"failure: {failure}", file=sys.stderr)
    print(f"results: {output}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

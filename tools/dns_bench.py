#!/usr/bin/env python3
"""Small dependency-free DNS load generator for local P4/P6 smoke measurements.

This is not a replacement for dnsperf/resperf. It measures end-to-end DNS
latency and QPS for the compose fixtures, including unique-NXDOMAIN mixed
workloads under a configurable zone. Raw results are printed as text or JSON so
they can be stored with a profiling record.

Generated names can use a unique random label, a bounded repeated pool, or a
stdlib Zipf-like pool distribution. ``--label-depth`` controls how many labels
are placed before the zone, and ``--do`` adds an EDNS(0) OPT record with the
DNSSEC OK bit set. Metrics are local smoke data, not a production baseline.
"""

from __future__ import annotations

import argparse
import bisect
import json
import math
import random
import socket
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Callable


QTYPES = {
    "A": 1,
    "AAAA": 28,
    "MX": 15,
    "SOA": 6,
    "TXT": 16,
    "ANY": 255,
}

POSITIVE_NAMES = (
    "www.example.com.",
    "example.com.",
    "alias.example.com.",
    "foo.wild.example.com.",
    "deep.ent.example.com.",
)

ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
GENERATED_LABEL_LEN = 16
QNAME_KINDS = ("unique", "repeated", "zipf")
PAD_LABEL = "l"


def normalize_zone(zone: str) -> str:
    name = zone.strip()
    if name.endswith("."):
        name = name[:-1]
    if not name:
        raise ValueError("zone must not be empty")
    if len(name) > 253:
        raise ValueError("zone is longer than 253 characters")
    for label in name.split("."):
        if not label:
            raise ValueError("zone contains an empty label")
        if len(label) > 63:
            raise ValueError("zone contains a label longer than 63 characters")
        try:
            label.encode("ascii")
        except UnicodeEncodeError as error:
            raise ValueError("zone must be ASCII") from error
    return name + "."


def check_name_shape(label_depth: int, qname_kind: str, zone: str, qname_pool: int) -> None:
    """Reject generated-name shapes that cannot fit in a 255-octet DNS name."""
    if not 1 <= label_depth <= 32:
        raise ValueError(f"label depth must be in [1, 32], got {label_depth}")
    if qname_kind not in QNAME_KINDS:
        raise ValueError(f"qname kind must be one of {', '.join(QNAME_KINDS)}")
    if qname_kind != "unique" and qname_pool < 1:
        raise ValueError("qname pool must be at least 1")

    if qname_kind == "unique":
        generated_lengths = [GENERATED_LABEL_LEN] * label_depth
    else:
        primary_length = len(f"m{qname_pool - 1}")
        generated_lengths = [primary_length] + [len(PAD_LABEL)] * (label_depth - 1)

    zone_labels = [label for label in zone.rstrip(".").split(".") if label]
    wire_octets = 1
    wire_octets += sum(1 + length for length in generated_lengths)
    wire_octets += sum(1 + len(label) for label in zone_labels)
    if wire_octets > 255:
        raise ValueError(
            f"label depth {label_depth} with zone {zone!r} and qname kind "
            f"{qname_kind} needs {wire_octets} wire octets (DNS maximum is 255); "
            "reduce --label-depth, use --qname-kind repeated/zipf, or use a "
            "shorter zone"
        )


def build_zipf_cumulative(pool: int) -> tuple[list[float], float]:
    cumulative: list[float] = []
    total = 0.0
    for rank in range(max(1, pool)):
        total += 1.0 / (rank + 1)
        cumulative.append(total)
    return cumulative, total


def zipf_pool_index(rng: random.Random, cumulative: list[float], total: float) -> int:
    if not cumulative or total <= 0.0:
        return 0
    index = bisect.bisect_right(cumulative, rng.random() * total)
    return min(index, len(cumulative) - 1)


def generated_qname(
    index: int,
    rng: random.Random,
    args: argparse.Namespace,
    zipf: tuple[list[float], float] | None,
) -> str:
    label_depth = getattr(args, "label_depth", 1)
    qname_kind = getattr(args, "qname_kind", "unique")
    qname_pool = max(1, getattr(args, "qname_pool", 1000))

    if qname_kind == "unique":
        labels = [
            "".join(rng.choices(ALPHABET, k=GENERATED_LABEL_LEN))
            for _ in range(label_depth)
        ]
    else:
        if qname_kind == "repeated":
            pool_index = index % qname_pool
        else:
            assert zipf is not None
            pool_index = zipf_pool_index(rng, zipf[0], zipf[1])
        labels = [f"m{pool_index}"]
        labels.extend([PAD_LABEL] * (label_depth - 1))

    return ".".join(labels) + "." + args.zone


def encode_query(qname: str, qtype: int, qid: int, dnssec_ok: bool = False) -> bytes:
    labels = []
    for label in qname.rstrip(".").split("."):
        if not label:
            continue
        raw = label.encode("ascii")
        if len(raw) > 63:
            raise ValueError("label too long")
        labels.append(bytes([len(raw)]) + raw)
    wire_name = b"".join(labels) + b"\x00"
    if len(wire_name) > 255:
        raise ValueError("DNS name exceeds 255 octets")
    arcount = 1 if dnssec_ok else 0
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, arcount)
    query = header + wire_name + struct.pack("!HH", qtype, 1)
    if dnssec_ok:
        # Root OPT RR: TYPE=41, UDP payload=1232, TTL carries the DO bit, no RDATA.
        query += b"\x00" + struct.pack("!HHIH", 41, 1232, 0x00008000, 0)
    return query


def read_exact(stream: socket.socket, length: int) -> bytes:
    data = b""
    while len(data) < length:
        chunk = stream.recv(length - len(data))
        if not chunk:
            raise OSError("connection closed")
        data += chunk
    return data


def exchange_udp(sock: socket.socket, query: bytes, qid: int, timeout: float) -> int:
    sock.settimeout(timeout)
    sock.send(query)
    response = sock.recv(4096)
    if len(response) < 12:
        raise OSError("short DNS response")
    got_id = struct.unpack("!H", response[:2])[0]
    if got_id != qid:
        raise OSError("DNS response ID mismatch")
    return response[3] & 0x0F


def exchange_tcp(server: str, port: int, query: bytes, qid: int, timeout: float) -> int:
    with socket.create_connection((server, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(struct.pack("!H", len(query)) + query)
        size = struct.unpack("!H", read_exact(sock, 2))[0]
        response = read_exact(sock, size)
    if len(response) < 12:
        raise OSError("short DNS response")
    got_id = struct.unpack("!H", response[:2])[0]
    if got_id != qid:
        raise OSError("DNS response ID mismatch")
    return response[3] & 0x0F


@dataclass
class Result:
    latencies_ms: list[float] = field(default_factory=list)
    rcodes: dict[int, int] = field(default_factory=dict)
    errors: int = 0
    sent: int = 0
    late: int = 0
    elapsed: float = 0.0


def percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, math.ceil(fraction * len(ordered)) - 1)
    return ordered[min(index, len(ordered) - 1)]


def run(args: argparse.Namespace) -> Result:
    qtype = QTYPES.get(args.qtype.upper())
    if qtype is None:
        qtype = int(args.qtype)
    result = Result()
    result_lock = threading.Lock()
    start_at = time.perf_counter()
    deadline = start_at + args.duration
    next_index = 0
    index_lock = threading.Lock()
    qname_kind = getattr(args, "qname_kind", "unique")
    qname_pool = max(1, getattr(args, "qname_pool", 1000))
    zipf = build_zipf_cumulative(qname_pool) if qname_kind == "zipf" else None
    dnssec_ok = bool(getattr(args, "dnssec_ok", getattr(args, "do", False)))

    def next_query(index: int, worker: int, rng: random.Random) -> tuple[str, int]:
        qid = (index + worker * 1000003) & 0xFFFF
        if args.mode == "positive":
            qname = POSITIVE_NAMES[index % len(POSITIVE_NAMES)]
        elif args.mode == "nxdomain":
            qname = generated_qname(index, rng, args, zipf)
        elif rng.random() < args.nxdomain_ratio:
            qname = generated_qname(index, rng, args, zipf)
        else:
            qname = POSITIVE_NAMES[index % len(POSITIVE_NAMES)]
        return qname, qid

    def worker(worker_id: int) -> None:
        nonlocal next_index
        rng = random.Random(args.seed + worker_id)
        local = Result()
        if args.tcp:
            sock = None
        else:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect((args.server, args.port))
        local_index = 0
        try:
            while True:
                if args.rate > 0:
                    with index_lock:
                        index = next_index
                        next_index += 1
                    scheduled = start_at + index / args.rate
                    if scheduled >= deadline:
                        break
                    now = time.perf_counter()
                    if now < scheduled:
                        time.sleep(scheduled - now)
                    started = scheduled
                else:
                    if time.perf_counter() >= deadline:
                        break
                    index = local_index
                    local_index += 1
                    started = time.perf_counter()

                qname, qid = next_query(index, worker_id, rng)
                query = encode_query(qname, qtype, qid, dnssec_ok=dnssec_ok)
                local.sent += 1
                try:
                    if args.tcp:
                        rcode = exchange_tcp(args.server, args.port, query, qid, args.timeout)
                    else:
                        assert sock is not None
                        rcode = exchange_udp(sock, query, qid, args.timeout)
                    elapsed_ms = (time.perf_counter() - started) * 1000.0
                    local.latencies_ms.append(elapsed_ms)
                    local.rcodes[rcode] = local.rcodes.get(rcode, 0) + 1
                    if args.rate > 0 and elapsed_ms > 1000.0 / args.rate:
                        local.late += 1
                except OSError:
                    local.errors += 1
        finally:
            if sock is not None:
                sock.close()
            with result_lock:
                result.sent += local.sent
                result.errors += local.errors
                result.late += local.late
                for rcode, count in local.rcodes.items():
                    result.rcodes[rcode] = result.rcodes.get(rcode, 0) + count
                result.latencies_ms.extend(local.latencies_ms)


    threads = [threading.Thread(target=worker, args=(i,)) for i in range(args.concurrency)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    result.elapsed = time.perf_counter() - start_at
    return result


def report(args: argparse.Namespace, result: Result) -> dict[str, object]:
    completed = len(result.latencies_ms)
    elapsed = getattr(result, "elapsed", args.duration)
    payload: dict[str, object] = {
        "label": args.label,
        "server": args.server,
        "port": args.port,
        "transport": "tcp" if args.tcp else "udp",
        "mode": args.mode,
        "qtype": args.qtype,
        "label_depth": getattr(args, "label_depth", 1),
        "qname_kind": getattr(args, "qname_kind", "unique"),
        "dnssec_ok": bool(getattr(args, "dnssec_ok", getattr(args, "do", False))),
        "concurrency": args.concurrency,
        "requested_rate": args.rate,
        "duration_s": round(elapsed, 3),
        "sent": result.sent,
        "completed": completed,
        "errors": result.errors,
        "late": result.late,
        "achieved_qps": round(completed / elapsed, 2) if elapsed > 0 else None,
        "p50_ms": percentile(result.latencies_ms, 0.50),
        "p95_ms": percentile(result.latencies_ms, 0.95),
        "p99_ms": percentile(result.latencies_ms, 0.99),
        "p999_ms": percentile(result.latencies_ms, 0.999),
        "rcodes": dict(sorted(result.rcodes.items())),
    }
    for key in ("p50_ms", "p95_ms", "p99_ms", "p999_ms"):
        value = payload[key]
        if isinstance(value, float):
            payload[key] = round(value, 3)
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--server", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5354)
    parser.add_argument("--label", default=None)
    parser.add_argument("--mode", choices=("mixed", "positive", "nxdomain"), default="mixed")
    parser.add_argument("--zone", default="example.com.",
                        help="zone suffix for NXDOMAIN and mixed queries; a trailing dot is optional")
    parser.add_argument("--nxdomain-ratio", type=float, default=0.9)
    parser.add_argument("--label-depth", type=int, default=1,
                        help="number of generated labels before the zone (1..32; "
                             "positive mode is unchanged)")
    parser.add_argument("--qname-kind", choices=QNAME_KINDS, default="unique",
                        help="generated qname distribution: unique random labels, "
                             "a bounded repeated pool, or a stdlib Zipf-like pool")
    parser.add_argument("--qname-pool", type=int, default=1000,
                        help="pool size for repeated/zipf qnames")
    parser.add_argument("--qtype", default="A")
    parser.add_argument("--duration", type=float, default=5.0)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--rate", type=float, default=0.0,
                        help="offered QPS; 0 uses closed-loop workers")
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--tcp", action="store_true")
    parser.add_argument("--do", dest="dnssec_ok", action="store_true",
                        help="add an EDNS(0) OPT RR with the DNSSEC OK (DO) bit set")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    try:
        args.zone = normalize_zone(args.zone)
    except ValueError as error:
        parser.error(f"--zone: {error}")
    if args.label is None:
        args.label = f"{args.server}:{args.port}"
    if not 0.0 <= args.nxdomain_ratio <= 1.0:
        parser.error("--nxdomain-ratio must be in [0, 1]")
    if args.duration <= 0 or args.concurrency < 1:
        parser.error("--duration must be positive and --concurrency at least 1")
    if not 1 <= args.label_depth <= 32:
        parser.error("--label-depth must be in [1, 32]")
    if args.qname_pool < 1:
        parser.error("--qname-pool must be at least 1")
    if args.mode != "positive":
        try:
            check_name_shape(args.label_depth, args.qname_kind, args.zone, args.qname_pool)
        except ValueError as error:
            parser.error(str(error))

    result = run(args)
    payload = report(args, result)
    if args.json:
        print(json.dumps(payload, sort_keys=True))
    else:
        print(
            f"{payload['label']} transport={payload['transport']} mode={payload['mode']} "
            f"qtype={payload['qtype']} concurrency={payload['concurrency']} "
            f"rate={payload['requested_rate']} duration={payload['duration_s']}s "
            f"sent={payload['sent']} completed={payload['completed']} "
            f"errors={payload['errors']} late={payload['late']} "
            f"qps={payload['achieved_qps']} "
            f"p50={payload['p50_ms']}ms p95={payload['p95_ms']}ms "
            f"p99={payload['p99_ms']}ms p999={payload['p999_ms']}ms "
            f"rcodes={payload['rcodes']}"
        )


if __name__ == "__main__":
    main()

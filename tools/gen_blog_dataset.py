#!/usr/bin/env python3
"""Generate the fixture used by the blog workload benchmark.

The fixture is one unsigned zone with a large A-record population plus a small
set of large TXT RRsets, and deterministic dnsperf query files for four
workload groups:

* NXDOMAIN ratio sweep (positive A records mixed with unique in-zone negatives)
* Kaminsky-style random-subdomain queries at label depths 1, 4, and 8
* REFUSED-only and mixed positive/NXDOMAIN/REFUSED query streams
* Large TXT queries (default 256, 1024, 4096, and 16384 bytes, measured over
  TCP by the runner)

The output directory matches ``tools/gen_bench_dataset.py`` so existing
loaders can import the SQL/zonefile layout. Metadata records every query file
and the expected RCODE mix; nothing here is a production data loader.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import gen_bench_dataset as base


ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
TXT_CHUNK = 255
DEFAULT_SIZES = (256, 1024, 4096, 16384)
UNHOSTED_ZONE = "not-hosted.example"


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def parse_sizes(value: str) -> tuple[int, ...]:
    sizes: list[int] = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        size = int(part)
        if not 1 <= size <= 60000:
            raise argparse.ArgumentTypeError("TXT size must be in [1, 60000]")
        sizes.append(size)
    if not sizes:
        raise argparse.ArgumentTypeError("at least one TXT size is required")
    return tuple(sizes)


def txt_label(size: int, index: int) -> str:
    # Relative to $ORIGIN in zonefiles.
    return f"t{size}-{index:04d}"


def txt_db_name(zone: str, size: int, index: int) -> str:
    # PowerDNS stores owner names without the trailing dot.
    return f"{txt_label(size, index)}.{zone}"


def txt_fqdn(zone: str, size: int, index: int) -> str:
    return f"{txt_db_name(zone, size, index)}."


def txt_rdata(size: int, index: int) -> str:
    prefix = f"s{size}-n{index:04d}-"
    fill = "".join(
        chr(ord("a") + ((index + offset) % 26)) for offset in range(max(0, size))
    )
    payload = (prefix + fill)[:size]
    return " ".join(
        f'"{payload[offset:offset + TXT_CHUNK]}"'
        for offset in range(0, len(payload), TXT_CHUNK)
    )


def random_token(rng: random.Random, length: int) -> str:
    return "".join(rng.choices(ALPHABET, k=length))


def write_kaminsky_file(
    path: Path,
    depth: int,
    query_lines: int,
    zone: str,
    seed: int,
) -> dict[str, object]:
    rng = random.Random(seed)
    with path.open("w", encoding="utf-8", newline="\n") as out:
        for _ in range(query_lines):
            labels = [random_token(rng, 8) for _ in range(depth)]
            qname = ".".join([*labels, zone]) + "."
            out.write(f"{qname} A\n")
    return {
        "path": str(path),
        "lines": query_lines,
        "label_depth": depth,
        "label_length": 8,
        "requested_ratio": 1.0,
        "expected_rcode": "NXDOMAIN",
    }


def write_refused_only(path: Path, query_lines: int, seed: int) -> dict[str, object]:
    rng = random.Random(seed)
    with path.open("w", encoding="utf-8", newline="\n") as out:
        for _ in range(query_lines):
            qname = f"x{random_token(rng, 20)}.{UNHOSTED_ZONE}."
            out.write(f"{qname} A\n")
    return {
        "path": str(path),
        "lines": query_lines,
        "expected_rcode": "REFUSED",
    }


def write_nx_refused_mix(
    path: Path,
    query_lines: int,
    zone: str,
    seed: int,
) -> dict[str, object]:
    rng = random.Random(seed)
    counts = {"NOERROR": 0, "NXDOMAIN": 0, "REFUSED": 0}
    with path.open("w", encoding="utf-8", newline="\n") as out:
        for index in range(query_lines):
            if index % 2 == 0:
                qname = f"x{random_token(rng, 20)}.{zone}."
                counts["NXDOMAIN"] += 1
            else:
                qname = f"x{random_token(rng, 20)}.{UNHOSTED_ZONE}."
                counts["REFUSED"] += 1
            out.write(f"{qname} A\n")
    return {
        "path": str(path),
        "lines": query_lines,
        "expected_rcodes": counts,
    }


def write_mixed_positive_nx_refused(
    path: Path,
    query_lines: int,
    zone: str,
    records: int,
    record_width: int,
    seed: int,
) -> dict[str, object]:
    rng = random.Random(seed)
    counts = {"NOERROR": 0, "NXDOMAIN": 0, "REFUSED": 0}
    positive_index = 0
    with path.open("w", encoding="utf-8", newline="\n") as out:
        for index in range(query_lines):
            slot = index % 4
            if slot in (0, 1):
                qname = f"x{random_token(rng, 20)}.{UNHOSTED_ZONE}."
                counts["REFUSED"] += 1
            elif slot == 2:
                qname = f"x{random_token(rng, 20)}.{zone}."
                counts["NXDOMAIN"] += 1
            else:
                name = base.positive_name(zone, positive_index % records, record_width)
                positive_index += 1
                qname = f"{name}."
                counts["NOERROR"] += 1
            out.write(f"{qname} A\n")
    return {
        "path": str(path),
        "lines": query_lines,
        "expected_rcodes": counts,
    }


def write_txt_queries(
    path: Path,
    size: int,
    zone: str,
    names_per_size: int,
    query_lines: int,
) -> dict[str, object]:
    with path.open("w", encoding="utf-8", newline="\n") as out:
        for index in range(query_lines):
            qname = txt_fqdn(zone, size, index % names_per_size)
            out.write(f"{qname} TXT\n")
    return {
        "path": str(path),
        "lines": query_lines,
        "size": size,
        "names_per_size": names_per_size,
        "qtype": "TXT",
        "expected_rcode": "NOERROR",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="dataset directory")
    parser.add_argument("--records", type=positive_int, default=1_000_000)
    parser.add_argument("--query-lines", type=positive_int, default=1_000_000)
    parser.add_argument("--txt-names", type=positive_int, default=1024,
                        help="distinct TXT owner names per size")
    parser.add_argument("--txt-sizes", type=parse_sizes,
                        default=DEFAULT_SIZES)
    parser.add_argument("--ttl", type=positive_int, default=base.DEFAULT_TTL)
    parser.add_argument("--domain-id", type=positive_int,
                        default=base.DEFAULT_DOMAIN_ID)
    parser.add_argument("--batch", type=positive_int, default=1000)
    parser.add_argument("--seed", type=int, default=20261220)
    parser.add_argument("--skip-zonefiles", action="store_true")
    parser.add_argument("--skip-sql", action="store_true")
    parser.add_argument("--skip-queries", action="store_true")
    args = parser.parse_args()

    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    zone = base.zone_name(0, 4)
    record_width = max(5, len(str(args.records - 1)))
    zonefile = output / "zones" / f"{zone}.zone"
    sql_path = output / "pdns.sql"

    if not args.skip_zonefiles:
        (output / "zones").mkdir(exist_ok=True)
        base.write_zonefile(
            zonefile, zone, args.records, record_width, args.ttl
        )
        with zonefile.open("a", encoding="utf-8", newline="\n") as out:
            out.write("\n; Large TXT fixture\n")
            for size in args.txt_sizes:
                for index in range(args.txt_names):
                    name = txt_label(size, index)
                    out.write(
                        f"{name} IN TXT {txt_rdata(size, index)}\n"
                    )

    if not args.skip_sql:
        base.write_sql(
            sql_path,
            [zone],
            args.records,
            record_width,
            args.ttl,
            args.domain_id,
            args.batch,
        )
        with sql_path.open("a", encoding="utf-8", newline="\n") as out:
            out.write("\n-- Large TXT fixture\n")
            rows = []
            for size in args.txt_sizes:
                for index in range(args.txt_names):
                    name = txt_db_name(zone, size, index)
                    rows.append(
                        (
                            args.domain_id,
                            name,
                            "TXT",
                            txt_rdata(size, index),
                            args.ttl,
                            0,
                            0,
                            1,
                        )
                    )
                    if len(rows) >= args.batch:
                        base.write_insert(out, rows)
                        rows.clear()
            if rows:
                base.write_insert(out, rows)

    query_dir = output / "queries"
    nx_queries: dict[str, dict[str, object]] = {}
    kaminsky_queries: dict[str, dict[str, object]] = {}
    refused_queries: dict[str, dict[str, object]] = {}
    txt_queries: dict[str, dict[str, object]] = {}

    if not args.skip_queries:
        query_dir.mkdir(exist_ok=True)
        for ratio in (0.0, 0.25, 0.5, 0.75, 1.0):
            rng = random.Random(args.seed + int(ratio * 100))
            path = query_dir / f"ratio-{ratio:.2f}.txt"
            info = base.write_queries(
                path,
                ratio,
                args.query_lines,
                [zone],
                args.records,
                record_width,
                rng,
            )
            info["expected_rcodes"] = {
                "NOERROR": int(info["actual_positive"]),
                "NXDOMAIN": int(info["actual_negative"]),
            }
            nx_queries[str(ratio)] = info

        for depth in (1, 4, 8):
            path = query_dir / f"kaminsky-depth-{depth}.txt"
            kaminsky_queries[str(depth)] = write_kaminsky_file(
                path, depth, args.query_lines, zone, args.seed + 1000 + depth
            )

        refused_queries["refused-only"] = write_refused_only(
            query_dir / "refused-only.txt",
            args.query_lines,
            args.seed + 2000,
        )
        refused_queries["nx50-refused50"] = write_nx_refused_mix(
            query_dir / "nx50-refused50.txt",
            args.query_lines,
            zone,
            args.seed + 2001,
        )
        refused_queries["mixed-pos25-nx25-refused50"] = (
            write_mixed_positive_nx_refused(
                query_dir / "mixed-pos25-nx25-refused50.txt",
                args.query_lines,
                zone,
                args.records,
                record_width,
                args.seed + 2002,
            )
        )

        txt_query_lines = min(args.query_lines, 100_000)
        for size in args.txt_sizes:
            path = query_dir / f"txt-{size}.txt"
            txt_queries[str(size)] = write_txt_queries(
                path,
                size,
                zone,
                args.txt_names,
                txt_query_lines,
            )

    rng = random.Random(args.seed + 3000)
    txt_records = args.txt_names * len(args.txt_sizes)
    samples = {
        "positive": [
            f"{base.positive_name(zone, 0, record_width)}.",
            f"{base.positive_name(zone, args.records - 1, record_width)}.",
        ],
        "negative": [
            f"{base.negative_name(rng, zone)}.",
        ],
        "refused": [
            f"x{random_token(rng, 20)}.{UNHOSTED_ZONE}.",
        ],
        "txt": {
            str(size): [txt_fqdn(zone, size, 0)] for size in args.txt_sizes
        },
    }
    metadata = {
        "schema": "blog-workload-v1",
        "zone": zone,
        "zones": 1,
        "base_records": args.records,
        "records_per_zone": args.records,
        "txt_records": txt_records,
        "total_records": args.records + txt_records,
        "record_width": record_width,
        "ttl": args.ttl,
        "domain_id_base": args.domain_id,
        "txt": {
            "sizes": list(args.txt_sizes),
            "names_per_size": args.txt_names,
        },
        "queries": nx_queries,
        "profiles": {
            "nx_ratio": nx_queries,
            "kaminsky": kaminsky_queries,
            "refused": refused_queries,
            "large_txt": txt_queries,
        },
        "samples": samples,
        "seed": args.seed,
    }
    (output / "metadata.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(
        f"dataset={output} zone={zone} records={args.records} "
        f"txt_records={txt_records} total_records={metadata['total_records']}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

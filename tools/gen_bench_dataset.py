#!/usr/bin/env python3
"""Generate a scalable unsigned DNS benchmark dataset.

The dataset is intentionally layout-independent so the same data can be loaded
into the PowerDNS gmysql schema, the C++ handler MySQL, and the memory/name-index
backends:

* ``zones/<zone>.zone`` -- one memory-backend zonefile per zone
* ``pdns.sql`` -- PowerDNS gmysql ``domains``/``records`` rows
* ``queries/ratio-*.txt`` -- dnsperf query files for NXDOMAIN ratios
* ``metadata.json`` -- names, counts, and sample positive/negative queries

Names are deterministic. Positive names are ``r<idx>.<zone>``; negative names
are ``x<random>.<zone>`` under an existing zone, so they exercise the negative
lookup path rather than zone discovery for an unknown suffix.
"""

from __future__ import annotations

import argparse
import json
import random
import string
import sys
from pathlib import Path


BASE_DOMAIN = "bench.example"
ALPHABET = string.ascii_lowercase + string.digits
SOA_SERIAL = 2024010101
DEFAULT_TTL = 300
DEFAULT_DOMAIN_ID = 1000


def sql_quote(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "''") + "'"


def zone_name(index: int, width: int) -> str:
    return f"z{index:0{width}d}.{BASE_DOMAIN}"


def positive_name(zone: str, record: int, width: int) -> str:
    return f"r{record:0{width}d}.{zone}"


def negative_name(rng: random.Random, zone: str) -> str:
    token = "".join(rng.choices(ALPHABET, k=20))
    return f"x{token}.{zone}"


def write_zonefile(path: Path, zone: str, records: int, width: int, ttl: int) -> None:
    lines = [
        f"$ORIGIN {zone}.",
        f"$TTL {ttl}",
        f"@ IN SOA ns1 hostmaster {SOA_SERIAL} 7200 3600 1209600 {ttl}",
        "@ IN NS ns1",
        "ns1 IN A 192.0.2.53",
    ]
    for record in range(records):
        lines.append(f"r{record:0{width}d} IN A 192.0.2.{record % 254 + 1}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_sql(path: Path, zones: list[str], records_per_zone: int, width: int,
              ttl: int, domain_id_base: int, batch: int) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as out:
        for index, zone in enumerate(zones):
            domain_id = domain_id_base + index
            out.write(
                "INSERT INTO domains (id, name, type) VALUES "
                f"({domain_id}, {sql_quote(zone)}, 'NATIVE');\n"
            )
            rows = [
                (
                    domain_id,
                    zone,
                    "SOA",
                    f"ns1.{zone}. hostmaster.{zone}. {SOA_SERIAL} "
                    f"7200 3600 1209600 {ttl}",
                    ttl,
                    0,
                    0,
                    1,
                ),
                (domain_id, zone, "NS", f"ns1.{zone}.", ttl, 0, 0, 1),
                (domain_id, f"ns1.{zone}", "A", "192.0.2.53", ttl, 0, 0, 1),
            ]
            for record in range(records_per_zone):
                name = positive_name(zone, record, width)
                rows.append(
                    (
                        domain_id,
                        name,
                        "A",
                        f"192.0.2.{record % 254 + 1}",
                        ttl,
                        0,
                        0,
                        1,
                    )
                )
                if len(rows) >= batch:
                    write_insert(out, rows)
                    rows.clear()
            if rows:
                write_insert(out, rows)


def write_insert(out, rows: list[tuple]) -> None:
    out.write(
        "INSERT INTO records "
        "(domain_id, name, type, content, ttl, prio, disabled, auth) VALUES\n"
    )
    rendered = []
    for domain_id, name, rtype, content, ttl, prio, disabled, auth in rows:
        rendered.append(
            f"({domain_id}, {sql_quote(name)}, {sql_quote(rtype)}, "
            f"{sql_quote(content)}, {ttl}, {prio}, {disabled}, {auth})"
        )
    out.write(",\n".join(f"  {row}" for row in rendered))
    out.write(";\n")


def write_queries(
    path: Path,
    ratio: float,
    query_lines: int,
    zones: list[str],
    records_per_zone: int,
    record_width: int,
    rng: random.Random,
) -> dict[str, int | float | str]:
    total_records = len(zones) * records_per_zone
    negative = 0
    positive = 0
    with path.open("w", encoding="utf-8", newline="\n") as out:
        for index in range(query_lines):
            if rng.random() < ratio:
                zone_index = rng.randrange(len(zones))
                name = negative_name(rng, zones[zone_index])
                negative += 1
            else:
                record_index = index % total_records
                zone_index, record = divmod(record_index, records_per_zone)
                name = positive_name(zones[zone_index], record, record_width)
                positive += 1
            out.write(f"{name}. A\n")
    return {
        "path": str(path),
        "lines": query_lines,
        "requested_ratio": ratio,
        "actual_negative": negative,
        "actual_positive": positive,
        "actual_ratio": round(negative / query_lines, 6) if query_lines else 0.0,
    }


def parse_ratios(value: str) -> list[float]:
    ratios = []
    for part in value.split(","):
        ratio = float(part)
        if not 0.0 <= ratio <= 1.0:
            raise argparse.ArgumentTypeError("ratio must be in [0, 1]")
        ratios.append(ratio)
    return ratios


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="dataset directory")
    parser.add_argument("--zones", type=positive_int, default=1)
    parser.add_argument("--records-per-zone", type=positive_int, default=1000)
    parser.add_argument("--queries-per-ratio", type=positive_int, default=1_000_000)
    parser.add_argument("--ratios", type=parse_ratios, default=[0.0, 0.25, 0.5, 0.75, 1.0])
    parser.add_argument("--ttl", type=positive_int, default=DEFAULT_TTL)
    parser.add_argument("--domain-id-base", type=positive_int, default=DEFAULT_DOMAIN_ID)
    parser.add_argument("--batch", type=positive_int, default=1000)
    parser.add_argument("--seed", type=int, default=20261206)
    parser.add_argument("--skip-zonefiles", action="store_true")
    parser.add_argument("--skip-sql", action="store_true")
    parser.add_argument("--skip-queries", action="store_true")
    args = parser.parse_args()

    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    zone_width = max(4, len(str(args.zones - 1)))
    record_width = max(5, len(str(args.records_per_zone - 1)))
    zones = [zone_name(index, zone_width) for index in range(args.zones)]
    total_records = args.zones * args.records_per_zone

    if not args.skip_zonefiles:
        zone_dir = output / "zones"
        zone_dir.mkdir(exist_ok=True)
        for zone in zones:
            write_zonefile(
                zone_dir / f"{zone}.zone",
                zone,
                args.records_per_zone,
                record_width,
                args.ttl,
            )

    if not args.skip_sql:
        write_sql(
            output / "pdns.sql",
            zones,
            args.records_per_zone,
            record_width,
            args.ttl,
            args.domain_id_base,
            args.batch,
        )

    query_records = {}
    if not args.skip_queries:
        query_dir = output / "queries"
        query_dir.mkdir(exist_ok=True)
        for ratio in args.ratios:
            rng = random.Random(args.seed)
            name = f"ratio-{ratio:.2f}.txt"
            query_records[str(ratio)] = write_queries(
                query_dir / name,
                ratio,
                args.queries_per_ratio,
                zones,
                args.records_per_zone,
                record_width,
                rng,
            )

    rng = random.Random(args.seed + 1)
    samples = {
        "positive": [
            f"{positive_name(zones[0], 0, record_width)}.",
            f"{positive_name(zones[-1], args.records_per_zone - 1, record_width)}.",
        ],
        "negative": [
            f"{negative_name(rng, zones[0])}.",
            f"{negative_name(rng, zones[-1])}.",
        ],
    }
    metadata = {
        "zones": args.zones,
        "records_per_zone": args.records_per_zone,
        "total_records": total_records,
        "zone_names": zones,
        "record_width": record_width,
        "ttl": args.ttl,
        "domain_id_base": args.domain_id_base,
        "queries": query_records,
        "samples": samples,
        "seed": args.seed,
    }
    (output / "metadata.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        f"dataset={output} zones={args.zones} records_per_zone="
        f"{args.records_per_zone} total_records={total_records}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

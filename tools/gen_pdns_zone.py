#!/usr/bin/env python3
"""Generate a deterministic PowerDNS gmysql zone fixture for local benchmarks.

The output is plain SQL that can be piped into ``mysql``. It creates one
unsigned NATIVE domain with an apex SOA/NS, an in-zone nameserver A record, and
N unique ``r<index>.<zone>`` A records. It is intended for smoke fixtures, not
as a production data loader.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections.abc import Iterable, Iterator
from typing import TextIO

LABEL_RE = re.compile(r"[A-Za-z0-9_-]+")
DEFAULT_SOA_SERIAL = 2024010101


def normalize_zone(value: str) -> str:
    if any(char.isspace() for char in value):
        raise ValueError("zone must not contain whitespace")
    zone = value.lower()
    if zone.endswith("."):
        zone = zone[:-1]
    if not zone:
        raise ValueError("zone must not be empty")
    if len(zone) > 253:
        raise ValueError("zone is longer than 253 characters")
    labels = zone.split(".")
    for label in labels:
        if not label:
            raise ValueError("zone contains an empty label")
        if len(label) > 63:
            raise ValueError("zone contains a label longer than 63 characters")
        if not LABEL_RE.fullmatch(label):
            raise ValueError("zone contains invalid characters")
        if label.startswith("-") or label.endswith("-"):
            raise ValueError("zone labels must not start or end with '-'")
    return zone


def sql_quote(value: str) -> str:
    return "'" + value.replace("\\", "\\\\").replace("'", "''") + "'"


def record_row(domain_id: int, name: str, rtype: str, content: str, ttl: int) -> str:
    return (
        f"({domain_id}, {sql_quote(name)}, {sql_quote(rtype)}, "
        f"{sql_quote(content)}, {ttl}, 0, 0, 1)"
    )


def iter_rows(zone: str, records: int, domain_id: int, ttl: int) -> Iterator[str]:
    nameserver = f"ns1.{zone}"
    yield record_row(
        domain_id,
        zone,
        "SOA",
        f"{nameserver}. hostmaster.{zone}. {DEFAULT_SOA_SERIAL} 7200 3600 1209600 {ttl}",
        ttl,
    )
    yield record_row(domain_id, zone, "NS", f"{nameserver}.", ttl)
    yield record_row(domain_id, nameserver, "A", "192.0.2.53", ttl)

    width = max(7, len(str(max(records - 1, 0))))
    for index in range(records):
        name = f"r{index:0{width}d}.{zone}"
        content = f"192.0.2.{(index % 254) + 1}"
        yield record_row(domain_id, name, "A", content, ttl)


def write_insert(stream: TextIO, rows: Iterable[str]) -> None:
    stream.write(
        "INSERT INTO records "
        "(domain_id, name, type, content, ttl, prio, disabled, auth) VALUES\n"
    )
    stream.write(",\n".join(f"  {row}" for row in rows))
    stream.write(";\n")


def write_sql(stream: TextIO, zone: str, records: int, domain_id: int, ttl: int, batch: int) -> int:
    stream.write(
        "INSERT INTO domains (id, name, type) VALUES "
        f"({domain_id}, {sql_quote(zone)}, 'NATIVE');\n"
    )

    pending: list[str] = []
    batches = 0
    for row in iter_rows(zone, records, domain_id, ttl):
        pending.append(row)
        if len(pending) == batch:
            write_insert(stream, pending)
            pending.clear()
            batches += 1
    if pending:
        write_insert(stream, pending)
        batches += 1
    return batches


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def nonnegative_int(value: str) -> int:
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("must be at least 0")
    return number


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zone", default="large.example.com",
                        help="zone name; a trailing dot is accepted")
    parser.add_argument("--records", type=nonnegative_int, default=1_000_000,
                        help="number of r<index> A records to emit")
    parser.add_argument("--domain-id", type=positive_int, default=100)
    parser.add_argument("--ttl", type=nonnegative_int, default=300)
    parser.add_argument("--output", default="-",
                        help="output file, or '-' for stdout")
    parser.add_argument("--batch", type=positive_int, default=1000,
                        help="rows per multi-row INSERT")
    args = parser.parse_args()

    try:
        zone = normalize_zone(args.zone)
    except ValueError as error:
        parser.error(f"--zone: {error}")

    try:
        if args.output == "-":
            batches = write_sql(sys.stdout, zone, args.records, args.domain_id,
                                args.ttl, args.batch)
        else:
            with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
                batches = write_sql(handle, zone, args.records, args.domain_id,
                                    args.ttl, args.batch)
    except BrokenPipeError:
        return

    print(
        f"zone={zone} records={args.records} domain_id={args.domain_id} "
        f"output={args.output} insert_batches={batches}",
        file=sys.stderr,
    )


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Generate deterministic cargo-fuzz seed corpus files for handler-protocol.

Stdlib only. Byte layouts mirror crates/handler-protocol:
frame = magic u32 | version u16 | opcode u16 | request_id u64 | payload_len u32 | payload
resolve payload = name_len u16 | wire name | qtype u16 | qclass u16 | flags u8 | deadline_ms u32

Run from anywhere: python3 tools/gen_fuzz_seeds.py
"""

from __future__ import annotations

import os
import struct

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORPUS = os.path.join(ROOT, "fuzz", "corpus")

MAGIC = 0x5044_4E53  # "PDNS"
VERSION = 1
OPCODE_HELLO = 1
OPCODE_PING = 2
OPCODE_RESOLVE = 3

RTYPE_A = 1
RTYPE_NS = 2
RTYPE_AAAA = 28
CLASS_IN = 1

MAX_REQUEST = 4 * 1024
MAX_RESPONSE = 4 * 1024 * 1024

REQUEST_ID = 0x0102_0304_0506_0708


def encode_frame(opcode: int, request_id: int, payload: bytes) -> bytes:
    header = struct.pack(">IHHQI", MAGIC, VERSION, opcode, request_id, len(payload))
    return header + payload


def encode_resolve_request(
    name_wire: bytes,
    qtype: int,
    qclass: int = CLASS_IN,
    dnssec_ok: bool = False,
    deadline_ms: int = 5000,
) -> bytes:
    return (
        struct.pack(">H", len(name_wire))
        + name_wire
        + struct.pack(">HHBI", qtype, qclass, 1 if dnssec_ok else 0, deadline_ms)
    )


def wire_name(*labels: str) -> bytes:
    out = bytearray()
    for label in labels:
        encoded = label.encode("ascii")
        if not 0 < len(encoded) < 64:
            raise ValueError(f"invalid label length: {label!r}")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    return bytes(out)


def write_seed(relative_path: str, data: bytes) -> None:
    path = os.path.join(CORPUS, relative_path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)
    print(f"{relative_path}: {len(data)} bytes")


def main() -> None:
    www_example_com = wire_name("www", "example", "com")
    resolve_a = encode_resolve_request(www_example_com, RTYPE_A, deadline_ms=5000)

    ping_frame = encode_frame(OPCODE_PING, REQUEST_ID, b"ping")
    hello_request = encode_frame(OPCODE_HELLO, 1, b"")
    hello_response_payload = struct.pack(">HII", VERSION, MAX_REQUEST, MAX_RESPONSE)
    hello_response = encode_frame(OPCODE_HELLO, 1, hello_response_payload)
    resolve_request_frame = encode_frame(OPCODE_RESOLVE, REQUEST_ID, resolve_a)
    not_authoritative = encode_frame(OPCODE_RESOLVE, 2, struct.pack(">H", 1))

    protocol_seeds = {
        "ping.bin": ping_frame,
        "hello_request.bin": hello_request,
        "hello_response.bin": hello_response,
        "resolve_request.bin": resolve_request_frame,
        "resolve_response_not_authoritative.bin": not_authoritative,
        "truncated_header.bin": ping_frame[:10],
        "length_mismatch.bin": ping_frame[:-1],
        "bad_magic.bin": b"\x00" + ping_frame[1:],
    }
    for name, data in protocol_seeds.items():
        write_seed(os.path.join("protocol_decode", name), data)

    root_ns = encode_resolve_request(b"\x00", RTYPE_NS, deadline_ms=0)
    request_seeds = {
        "www_example_com_a.bin": resolve_a,
        "root_ns.bin": root_ns,
    }
    for name, data in request_seeds.items():
        write_seed(os.path.join("resolve_request", name), data)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Small handler-protocol probe used by the P3 fault suite."""

import argparse
import socket
import struct
import threading

MAGIC = 0x50444E53
VERSION = 1
HEADER = struct.Struct("!IHHQI")
HELLO = 1
PING = 2
RESOLVE = 3
STATUS = {
    0: "OK",
    1: "NOT_AUTHORITATIVE",
    2: "INVALID",
    3: "OVERLOADED",
    4: "DEADLINE",
    5: "INTERNAL",
    6: "SCHEMA_MISMATCH",
}


def wire_name(text):
    text = text.rstrip(".")
    out = bytearray()
    if not text:
        return b"\x00"
    for label in text.split("."):
        data = label.encode("ascii")
        if not data or len(data) > 63:
            raise ValueError("invalid label")
        out.append(len(data))
        out.extend(data)
    out.append(0)
    if len(out) > 255:
        raise ValueError("name too long")
    return bytes(out)


def read_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise EOFError("connection closed")
        data.extend(chunk)
    return bytes(data)


def read_frame(sock):
    header = read_exact(sock, HEADER.size)
    magic, version, opcode, request_id, length = HEADER.unpack(header)
    if magic != MAGIC or version != VERSION:
        raise ValueError("bad frame header")
    return opcode, request_id, read_exact(sock, length)


def send_frame(sock, opcode, request_id, payload=b""):
    sock.sendall(HEADER.pack(MAGIC, VERSION, opcode, request_id, len(payload)) + payload)


def connect(path, request_id=1):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10)
    sock.connect(path)
    send_frame(sock, HELLO, request_id)
    opcode, rid, payload = read_frame(sock)
    if opcode != HELLO or rid != request_id or len(payload) != 10:
        raise ValueError("bad HELLO response")
    version, max_request, max_response = struct.unpack("!HII", payload)
    if version != VERSION or max_request < 4096 or max_response < 4 * 1024 * 1024:
        raise ValueError("bad HELLO values")
    return sock


def resolve(sock, qname, qtype, deadline_ms, request_id, announce=False):
    payload = (
        struct.pack("!H", len(wire_name(qname)))
        + wire_name(qname)
        + struct.pack("!HHBI", qtype, 1, 0, deadline_ms)
    )
    send_frame(sock, RESOLVE, request_id, payload)
    if announce:
        print("SENT", flush=True)
    opcode, rid, response = read_frame(sock)
    if opcode != RESOLVE or rid != request_id:
        raise ValueError("bad resolve response")
    status = struct.unpack("!H", response[:2])[0]
    return status, response[2:]


def cmd_hello(args):
    sock = connect(args.socket)
    sock.close()
    print("HELLO OK")


def cmd_resolve(args):
    sock = connect(args.socket)
    status, body = resolve(
        sock, args.qname, args.qtype, args.deadline_ms, 2, args.announce_sent
    )
    sock.close()
    print(f"STATUS {status} {STATUS.get(status, 'UNKNOWN')}")
    if args.dump_hex:
        print(f"BODY {body.hex()}")
    if args.expect_status is not None and status != args.expect_status:
        raise SystemExit(f"expected status {args.expect_status}, got {status}")
    if args.contains:
        expected = bytes.fromhex(args.contains)
        print(f"CONTAINS {expected.hex()} {expected in body}")
        if expected not in body:
            raise SystemExit("expected bytes missing")
    if args.not_contains:
        unexpected = bytes.fromhex(args.not_contains)
        print(f"NOT_CONTAINS {unexpected.hex()} {unexpected not in body}")
        if unexpected in body:
            raise SystemExit("unexpected bytes present")


def cmd_ping(args):
    sock = connect(args.socket)
    payload = b"p3-ping"
    send_frame(sock, PING, 99, payload)
    opcode, rid, response = read_frame(sock)
    sock.close()
    if opcode != PING or rid != 99 or response != payload:
        raise SystemExit("bad PING response")
    print("PING OK")


def cmd_fault(args):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(2)
    sock.connect(args.socket)
    sock.sendall(b"\x50\x44")
    sock.close()

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(2)
    sock.connect(args.socket)
    sock.sendall(struct.pack("!IHHQI", 0xDEADBEEF, VERSION, HELLO, 1, 0))
    sock.close()

    sock = connect(args.socket)
    status, _ = resolve(sock, args.qname, args.qtype, 5000, 3)
    sock.close()
    if status != 0:
        raise SystemExit(f"adapter did not recover after faults: {status}")
    print("FAULT OK")


def cmd_concurrent(args):
    statuses = []
    errors = []
    lock = threading.Lock()

    def run(index):
        try:
            sock = connect(args.socket, 100 + index)
            status, _ = resolve(
                sock, args.qname, args.qtype, args.deadline_ms, 200 + index
            )
            sock.close()
            with lock:
                statuses.append(status)
        except Exception as exc:  # noqa: BLE001 - fault probe
            with lock:
                errors.append(str(exc))

    threads = [threading.Thread(target=run, args=(i,)) for i in range(args.count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    print("STATUSES", " ".join(str(status) for status in statuses))
    print("ERRORS", len(errors))
    if errors:
        for error in errors[:3]:
            print("ERROR", error)
    if args.expect_overloaded and 3 not in statuses:
        raise SystemExit("expected an OVERLOADED status")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", required=True)
    sub = parser.add_subparsers(dest="command", required=True)

    hello = sub.add_parser("hello")
    hello.set_defaults(func=cmd_hello)

    query = sub.add_parser("resolve")
    query.add_argument("--qname", required=True)
    query.add_argument("--qtype", type=int, default=1)
    query.add_argument("--deadline-ms", type=int, default=5000)
    query.add_argument("--expect-status", type=int)
    query.add_argument("--contains")
    query.add_argument("--not-contains")
    query.add_argument("--announce-sent", action="store_true")
    query.add_argument("--dump-hex", action="store_true")
    query.set_defaults(func=cmd_resolve)

    ping = sub.add_parser("ping")
    ping.set_defaults(func=cmd_ping)

    fault = sub.add_parser("fault")
    fault.add_argument("--qname", default="www.example.com.")
    fault.add_argument("--qtype", type=int, default=1)
    fault.set_defaults(func=cmd_fault)

    concurrent = sub.add_parser("concurrent")
    concurrent.add_argument("--qname", default="www.example.com.")
    concurrent.add_argument("--qtype", type=int, default=1)
    concurrent.add_argument("--deadline-ms", type=int, default=5000)
    concurrent.add_argument("--count", type=int, default=8)
    concurrent.add_argument("--expect-overloaded", action="store_true")
    concurrent.set_defaults(func=cmd_concurrent)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()

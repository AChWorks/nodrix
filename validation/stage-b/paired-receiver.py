#!/usr/bin/env python3
"""Explicit-role, receiver-verified TCP workload for an isolated installed lab."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import ipaddress
import json
import math
import socket
import socketserver
import threading
import time
import uuid

DIRECTIONS = ("reverse", "forward")  # No dependence on acceptance order.
BLOCK = 64 * 1024


class Channel:
    def __init__(self, sock, timeout):
        self.sock = sock
        self.deadline = time.monotonic() + timeout

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("workload deadline expired")
        return remaining

    def send(self, data):
        self.sock.settimeout(self.remaining())
        self.sock.sendall(data)

    def read(self, size):
        data = bytearray(size)
        view = memoryview(data)
        while view:
            self.sock.settimeout(self.remaining())
            n = self.sock.recv_into(view)
            if not n:
                raise EOFError("peer closed before complete record/payload")
            view = view[n:]
        return data

    def send_record(self, obj):
        self.send(json.dumps(obj, separators=(",", ":")).encode() + b"\n")

    def read_record(self):
        # Only the small fixture protocol envelope is bounded, not the workload.
        line = bytearray()
        while len(line) < 4096:
            char = self.read(1)
            if char == b"\n":
                return json.loads(line)
            line.extend(char)
        raise ValueError("oversized fixture record")

    def expect(self, record):
        if self.read_record() != record:
            raise ValueError("unexpected fixture handshake/acknowledgment")

    def wait_close(self):
        self.sock.settimeout(self.remaining())
        if self.sock.recv(1):
            raise ValueError("unexpected data after acknowledgment")


def profile(byte_count, rate):
    if type(byte_count) is not int or byte_count <= 0 or type(rate) is not int or rate < 0:
        raise ValueError("positive bytes and nonnegative bits/second required")
    return {"bytes": byte_count, "rate_bps": rate}


def header(run, direction, settings):
    return {"version": 1, "run": run, "direction": direction, **settings}


def verify_header(value, settings):
    if not isinstance(value, dict):
        raise ValueError("invalid fixture header")
    run, direction = value.get("run"), value.get("direction")
    if not isinstance(run, str) or uuid.UUID(run).hex != run:
        raise ValueError("invalid run identity")
    if (direction not in DIRECTIONS or value != header(run, direction, settings)
            or any(type(value.get(key)) is not int for key in ("version", "bytes", "rate_bps"))):
        raise ValueError("direction or workload profile mismatch")
    return value


def block_data(spec, offset, size):
    seed = f"{spec['run']}/{spec['direction']}/{offset}".encode()
    return hashlib.shake_256(seed).digest(size)


def transfer(ch, spec, sender):
    count, rate = spec["bytes"], spec["rate_bps"]
    start = time.monotonic_ns()
    digest = hashlib.sha256()
    offset = 0
    # Receiver-local progress covers verified complete blocks, including
    # the interval from acquisition start to the first completed block.
    # No remote clock comparison and no change to the wire receipt.
    previous_progress = start
    max_gap = max_gap_end = completed_blocks = 0
    while offset < count:
        size = min(BLOCK, count - offset)
        expected = block_data(spec, offset, size)
        if sender:
            if rate:
                pause = start / 1e9 + offset * 8 / rate - time.monotonic()
                if pause > 0:
                    time.sleep(min(pause, ch.remaining()))
            ch.send(expected)
            digest.update(expected)
        else:
            data = ch.read(size)
            if data != expected:
                raise ValueError(f"payload mismatch at offset {offset}")
            digest.update(data)
        offset += size
        if not sender:
            completed = time.monotonic_ns()
            gap = completed - previous_progress
            if gap > max_gap:
                max_gap, max_gap_end = gap, completed - start
            previous_progress = completed
            completed_blocks += 1
    end = time.monotonic_ns() if sender else previous_progress
    identity = {"run": spec["run"], "direction": spec["direction"],
                "bytes": offset, "sha256": digest.hexdigest()}
    if sender:
        receipt = ch.read_record()
        if (not isinstance(receipt, dict)
                or receipt != {"type": "receiver", **identity,
                               "elapsed_ns": receipt.get("elapsed_ns")}
                or type(receipt.get("elapsed_ns")) is not int
                or receipt["elapsed_ns"] <= 0):
            raise ValueError("receiver receipt does not match exact payload identity")
        ch.send_record({"type": "ack", **identity})
        # Receiver closes only after observing the ack. Do not half-close the
        # relay or assume local send completion proves remote receipt.
        ch.wait_close()
    else:
        receipt = {"type": "receiver", **identity, "elapsed_ns": end - start}
        ch.send_record(receipt)
        ch.expect({"type": "ack", **identity})
    result = {"run": spec["run"], "direction": spec["direction"],
              "local_role": "sender" if sender else "receiver",
              "local_start_ns": start, "local_end_ns": end,
              "receiver": receipt}
    if not sender:
        result["receiver_progress"] = {
            "version": 1, "block_bytes": BLOCK,
            "completed_blocks": completed_blocks, "max_gap_ns": max_gap,
            "max_gap_end_offset_ns": max_gap_end}
    return result


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        spec = None
        try:
            ch = Channel(self.request, self.server.timeout_seconds)
            spec = verify_header(ch.read_record(), self.server.settings)
            ch.send_record({"type": "ready", "spec": spec})
            ch.expect({"type": "start", "run": spec["run"],
                       "direction": spec["direction"]})
            result = transfer(ch, spec, sender=spec["direction"] == "reverse")
            self.server.emit({"event": "stream_complete", **result})
        except (OSError, EOFError, ValueError) as err:
            self.server.emit({"event": "stream_failed", "spec": spec,
                              "error": str(err)})


class ReceiverServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, settings, timeout, emit):
        self.settings = settings
        self.timeout_seconds = timeout
        self.emit = emit
        super().__init__(address, Handler)


def run_client(address, settings, timeout, directions=DIRECTIONS):
    if sorted(directions) != sorted(DIRECTIONS):
        raise ValueError("one explicitly identified stream per direction required")
    run = uuid.uuid4().hex
    with contextlib.ExitStack() as stack:
        streams = []
        for direction in directions:
            spec = header(run, direction, settings)
            sock = stack.enter_context(socket.create_connection(address, timeout=timeout))
            ch = Channel(sock, timeout)
            ch.send_record(spec)
            ch.expect({"type": "ready", "spec": spec})
            streams.append((ch, spec))

        barrier = threading.Barrier(len(streams))

        def start_stream(ch, spec):
            barrier.wait(timeout=ch.remaining())
            ch.send_record({"type": "start", "run": run, "direction": spec["direction"]})
            return transfer(ch, spec, sender=spec["direction"] == "forward")

        with concurrent.futures.ThreadPoolExecutor(max_workers=len(streams)) as pool:
            futures = [pool.submit(start_stream, ch, spec) for ch, spec in streams]
            results = [future.result() for future in futures]
    overlap = (min(r["local_end_ns"] for r in results)
               - max(r["local_start_ns"] for r in results))
    if overlap <= 0:
        raise ValueError("directional workloads did not overlap")
    return {"event": "pair_complete", "run": run, "profile": settings,
            "endpoint": list(address), "local_overlap_ns": overlap,
            "streams": sorted(results, key=lambda r: r["direction"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("server", "client"))
    parser.add_argument("--address", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--port", required=True, type=int)
    parser.add_argument("--bytes", required=True, type=int)
    parser.add_argument("--rate-bps", required=True, type=int,
                        help="offered bits/second in each direction; 0 for unpaced")
    parser.add_argument("--timeout", type=float, default=30,
                        help="per-stream monotonic deadline, including handshake")
    args = parser.parse_args()
    try:
        settings = profile(args.bytes, args.rate_bps)
        if (args.address.is_unspecified or not 1 <= args.port <= 65535
                or not math.isfinite(args.timeout) or args.timeout <= 0):
            raise ValueError("explicit IPv4 endpoint and finite positive timeout required")
        address = (str(args.address), args.port)
        lock = threading.Lock()

        def emit(obj):
            with lock:
                print(json.dumps(obj, sort_keys=True), flush=True)

        if args.mode == "server":
            with ReceiverServer(address, settings, args.timeout, emit) as server:
                emit({"event": "listening", "endpoint": list(address), "profile": settings})
                server.serve_forever()
        else:
            emit(run_client(address, settings, args.timeout))
    except KeyboardInterrupt:
        return 130
    except (OSError, EOFError, ValueError, threading.BrokenBarrierError) as err:
        print(json.dumps({"event": "pair_failed", "error": str(err)}), flush=True)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

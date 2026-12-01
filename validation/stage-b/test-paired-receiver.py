#!/usr/bin/env python3
import importlib.util
import socket
import threading
import time
import unittest
import uuid
from pathlib import Path

spec = importlib.util.spec_from_file_location("paired_receiver", Path(__file__).with_name("paired-receiver.py"))
pr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pr)


class ReceiverTests(unittest.TestCase):
    def test_explicit_roles_in_both_orders(self):
        settings = pr.profile(512 * 1024 + 7, 8_000_000)
        records = []
        completed = threading.Event()
        def emit(record):
            records.append(record)
            if len(records) == 4:
                completed.set()
        pairs = []
        with pr.ReceiverServer(("127.0.0.1", 0), settings, 5, emit) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                for directions in (("reverse", "forward"), ("forward", "reverse")):
                    result = pr.run_client(server.server_address, settings, 5, directions)
                    pairs.append(result)
                    self.assertGreater(result["local_overlap_ns"], 0)
                    for stream in result["streams"]:
                        self.assertEqual(stream["receiver"]["bytes"], settings["bytes"])
                        self.assertEqual(stream["direction"], stream["receiver"]["direction"])
                    self.assertNotEqual(*(r["receiver"]["sha256"] for r in result["streams"]))
                self.assertTrue(completed.wait(3), "server receipts not completed")
            finally:
                server.shutdown()
                worker.join()
        self.assertEqual(len(records), 4)
        for record in records:
            self.assertEqual(record["event"], "stream_complete")
        for pair in pairs:
            server_streams = {r["direction"]: r for r in records if r["run"] == pair["run"]}
            self.assertEqual(set(server_streams), set(pr.DIRECTIONS))
            self.assertGreater(min(r["local_end_ns"] for r in server_streams.values())
                               - max(r["local_start_ns"] for r in server_streams.values()), 0)
            for stream in pair["streams"]:
                other = server_streams[stream["direction"]]
                self.assertEqual(other["receiver"], stream["receiver"])
                self.assertNotEqual(other["local_role"], stream["local_role"])
                receiver = other if other["local_role"] == "receiver" else stream
                sender = stream if receiver is other else other
                progress = receiver["receiver_progress"]
                self.assertNotIn("receiver_progress", sender)
                self.assertNotIn("receiver_progress", receiver["receiver"])
                self.assertEqual(progress["version"], 1)
                self.assertEqual(progress["block_bytes"], pr.BLOCK)
                self.assertEqual(progress["completed_blocks"], 1 + (settings["bytes"] - 1) // pr.BLOCK)
                elapsed = receiver["receiver"]["elapsed_ns"]
                self.assertEqual(elapsed, receiver["local_end_ns"] - receiver["local_start_ns"])
                self.assertGreaterEqual(progress["max_gap_ns"], (elapsed + progress["completed_blocks"] - 1) // progress["completed_blocks"])
                self.assertLessEqual(progress["max_gap_ns"], progress["max_gap_end_offset_ns"])
                self.assertLessEqual(progress["max_gap_end_offset_ns"], elapsed)

    def test_receiver_progress_observes_delayed_block(self):
        a, b = socket.socketpair()
        with a, b:
            spec = pr.header(uuid.uuid4().hex, "forward", pr.profile(pr.BLOCK + 7, 0))
            peer = pr.Channel(a, 5)
            result = []
            def receive():
                result.append(pr.transfer(pr.Channel(b, 5), spec, sender=False))
            worker = threading.Thread(target=receive)
            worker.start()
            try:
                peer.send(pr.block_data(spec, 0, pr.BLOCK))
                time.sleep(.2)
                peer.send(pr.block_data(spec, pr.BLOCK, 7))
                receipt = peer.read_record()
                peer.send_record({"type": "ack", **{key: receipt[key] for key in ("run", "direction", "bytes", "sha256")}})
            finally:
                worker.join(timeout=6)
            self.assertEqual(len(result), 1)
            self.assertEqual(result[0]["receiver_progress"]["completed_blocks"], 2)
            self.assertGreaterEqual(result[0]["receiver_progress"]["max_gap_ns"], 100_000_000)

    def test_corrupted_payload_is_rejected(self):
        a, b = socket.socketpair()
        with a, b:
            spec = pr.header(uuid.uuid4().hex, "forward", pr.profile(16, 0))
            a.sendall(b"x" * 16)
            with self.assertRaisesRegex(ValueError, "payload mismatch"):
                pr.transfer(pr.Channel(b, 1), spec, sender=False)

    def test_false_receipt_is_rejected(self):
        a, b = socket.socketpair()
        with a, b:
            spec = pr.header(uuid.uuid4().hex, "forward", pr.profile(16, 0))
            peer = pr.Channel(b, 1)
            def false_receiver():
                peer.read(16)
                peer.send_record({"type": "receiver", "run": spec["run"],
                                  "direction": "reverse", "bytes": 16,
                                  "sha256": "0" * 64, "elapsed_ns": 1})
            worker = threading.Thread(target=false_receiver)
            worker.start()
            try:
                with self.assertRaisesRegex(ValueError, "receipt does not match"):
                    pr.transfer(pr.Channel(a, 1), spec, sender=True)
            finally:
                worker.join()

    def test_incomplete_record_has_deadline(self):
        a, b = socket.socketpair()
        with a, b:
            a.sendall(b"{")
            with self.assertRaises(TimeoutError):
                pr.Channel(b, .05).read_record()

    def test_wrong_profile_and_direction_rejected(self):
        settings = pr.profile(16, 0)
        run = uuid.uuid4().hex
        for value in (pr.header(run, "forward", pr.profile(17, 0)),
                      pr.header(run, "unknown", settings)):
            with self.assertRaises(ValueError):
                pr.verify_header(value, settings)


if __name__ == "__main__":
    unittest.main()

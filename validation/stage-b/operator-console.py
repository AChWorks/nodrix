#!/usr/bin/env python3
"""Exercise the selected executable's actual terminal/line-mode entry points.

No services, database, real operation submission, or elevated access.
"""
import errno
import json
import fcntl
import os
import pty
import select
import struct
import subprocess
import sys
import termios
import time

binary = os.path.abspath(sys.argv[1])

def check_pty(args, term, input_steps, expected, *, color=None, clear=None, width=48, no_color=False):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 16, width, 0, 0))
    env = dict(os.environ, TERM=term)
    env.pop("NO_COLOR", None)
    if no_color:
        env["NO_COLOR"] = "1"
    proc = subprocess.Popen([binary, *args], stdin=slave, stdout=slave, stderr=slave, env=env)
    os.close(slave)
    output = bytearray()
    deadline = time.monotonic() + 8

    def read_until(marker, start):
        while output.find(marker, start) < 0:
            if time.monotonic() > deadline:
                raise AssertionError(f"prompt not received: {marker!r}: {output!r}")
            if select.select([master], [], [], .1)[0]:
                output.extend(os.read(master, 65536))

    try:
        start = 0
        for marker, reply in input_steps:
            read_until(marker.encode(), start)
            start = len(output)
            os.write(master, reply.encode())
        while time.monotonic() < deadline:
            if select.select([master], [], [], .1)[0]:
                try:
                    data = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break
                    raise
                if not data:
                    break
                output.extend(data)
            if proc.poll() is not None:
                break
        assert proc.wait(timeout=2) == 0, bytes(output)
        for marker in expected:
            assert marker.encode() in output, (marker, bytes(output))
        if color is not None:
            assert (b"\x1b[1;36m" in output) == color, bytes(output)
        if clear is not None:
            assert (b"\x1b[2J" in output) == clear, bytes(output)
    finally:
        os.close(master)
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

check_pty([], "xterm-256color", [("Select (/back to return): ", "0\n")], ["NODRIX", "Operator console"], color=True, clear=True)
check_pty([], "dumb", [("Select (/back to return): ", "0\n")], ["Operator console"], color=False, clear=False)
check_pty(["tui", "-lang", "fa"], "xterm", [("انتخاب (/back برای بازگشت): ", "۰\n")], ["کنسول مدیریت", "خروج"], color=False, clear=True, no_color=True)
check_pty(["install", "-plain", "-lang", "fa"], "xterm", [("انتخاب (/back): ", "۰\n")], ["نصب و راه‌اندازی", "Worker"], color=False, clear=False)
check_pty(["install", "-role", "controller"], "xterm", [
    ("/next Next", "/next\n"), ("2/", "/prev\n"), ("1/", "21\n"),
    ("Select: ", "0\n"), ("Select (/back): ", "0\n"),
], ["Recover existing Agent", "/prev Previous"])
check_pty(["tui", "-role", "controller"], "xterm", [
    ("Select (/back to return): ", "4\n"), ("Exact installed systemd unit", "/back\n"),
    ("Select (/back to return): ", "0\n"),
], ["Operator console"])
check_pty(["install"], "dumb", [("Select (/back): ", "0\n")], ["21. Recover existing Agent"], clear=False)
check_pty(["tui", "-role", "controller"], "xterm", [
    ("Select (/back to return): ", "/info\n"), ("Enter to return: ", "\n"),
    ("Select (/back to return): ", "6\n"), ("Language: en / fa", "other\n"),
    ("Unknown language.", "fa\n"), ("انتخاب (/back برای بازگشت): ", "۰\n"),
], ["Local socket:", "Build:", "کنسول مدیریت"], clear=True)
check_pty(["install", "-role", "agent", "-no-color"], "xterm", [
    ("Select (/back): ", "21\n"), ("Select: ", "typo\n"),
    ("Unknown selection.", "0\n"), ("Select (/back): ", "0\n"),
], ["Recover existing Agent"], color=False, clear=True)

def cli(*args):
    return subprocess.run([binary, *args], input=b"", capture_output=True, timeout=5)

for args in [[], ["setup"], ["panel"], ["panel", "check"], ["recovery"],
             ["deployment-local"], ["deployment-worker"], ["enrollment"], ["ops"],
             ["install"], ["tui"], ["access"], ["controller"], ["agent"]]:
    result = cli(*args, "-help")
    assert result.returncode == 0 and (result.stdout or result.stderr), args
    if args == ["install"]:
        assert b"Usage of install:" in result.stdout
for group in [("enrollment",), ("recovery", "node", "management-paths"), ("recovery", "node", "telemetry")]:
    for flag in ("-h", "-help", "--help"):
        result = cli(*group, flag)
        assert result.returncode == 0 and (result.stdout or result.stderr).endswith(b"\n"), (group, flag)
assert cli("--version").stdout.startswith(b"NODRIX ")
wrong = cli("unexpected-command")
assert wrong.returncode != 0 and b"nodrix -help" in wrong.stderr
invalid = cli("ops", "-socket", "/missing", "-limit", "invalid-input", "nodes")
assert invalid.returncode != 0 and not invalid.stdout
assert b"invalid-input" not in invalid.stderr
assert json.loads(invalid.stderr)["stage"] == "ops.arguments"
line = subprocess.run([binary, "tui", "-plain"], input=b"0\n", capture_output=True, timeout=5)
assert line.returncode == 0 and b"Operator console" in line.stdout and b"\x1b" not in line.stdout
no_args = subprocess.run([binary], input=b"", capture_output=True, timeout=5)
assert no_args.returncode != 0 and b"Operator console" not in no_args.stdout
print("PASS: actual executable; nine PTY cases, two line-mode cases, CLI help and safe errors (not installed effects or visual bidi qualification)")

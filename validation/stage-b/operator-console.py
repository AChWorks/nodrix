#!/usr/bin/env python3
"""Exercise the selected executable's actual terminal/line-mode entry points.

No services, database, real operation submission, or elevated access.
"""
import errno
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
line = subprocess.run([binary, "tui", "-plain"], input=b"0\n", capture_output=True, timeout=5)
assert line.returncode == 0 and b"Operator console" in line.stdout and b"\x1b" not in line.stdout
no_args = subprocess.run([binary], input=b"", capture_output=True, timeout=5)
assert no_args.returncode != 0 and b"Operator console" not in no_args.stdout
print("PASS: actual executable; seven PTY entry/locale/display cases and two line-mode cases (not installed effects or visual bidi qualification)")

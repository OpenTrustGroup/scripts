#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Self-test for ci_run's board_serial backend and --backend-map.

The backend types into a lab board's nebula shell through a console command
(on the lab, `ssh board-host board console --write`). Here that command is a
fake board that behaves as the MT8668 console does: linenoise asks for the
cursor position before each prompt and only goes wide when answered, Ctrl-U
clears the line, kernel log lines land in the middle of output, some output is
held until the next keypress, and the console refuses a client without the
board lock token. The script exits non-zero on the first failure so it can run
as a host test under `fx ci-run --suite host_smoke`.
"""

import json
import os
import pty
import shutil
import subprocess
import sys
import tempfile
import tty

sys.path.insert(
    0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "lib")))

import ci_run  # noqa: E402  (path is configured above)
import serial_console  # noqa: E402

TOKEN = "f00d" * 8

FAKE_BOARD = r'''
import os, re, sys, time

TOKEN = sys.argv[1]
fd_in, fd_out = sys.stdin.fileno(), sys.stdout.fileno()
DSR, CPR = b"\x1b[6n", b"\x1b[1;250R"
pending = b""

def out(data):
    os.write(fd_out, data)

def read_byte():
    global pending
    while not pending:
        chunk = os.read(fd_in, 4096)
        if not chunk:
            sys.exit(0)
        pending += chunk
    b, pending = pending[:1], pending[1:]
    return b

def wait_cpr():
    got = b""
    while not got.endswith(CPR):
        got += read_byte()

def prompt():
    # linenoise: ask, move to the right margin once answered, ask again, prompt.
    out(b"\r\n" + DSR)
    wait_cpr()
    out(b"\x1b[999C" + DSR)
    wait_cpr()
    out(b"\r$ ")

token = b""
while TOKEN != "-" and not token.endswith(b"\n"):
    token += read_byte()
if TOKEN != "-" and token.strip().decode() != TOKEN:
    sys.stderr.write("refused: not the board lock holder\n")
    sys.exit(2)

line = b""
while True:
    b = read_byte()
    if b == b"\x15":
        line = b""
    elif b == b"\x1b":  # a stray reply: swallow it
        while read_byte() != b"R":
            pass
    elif b in (b"\r", b"\n"):
        if not line:
            prompt()
            continue
        out(b"\r\n")
        m = re.match(rb"(.*); __ci_rc=\$\?; echo (__CI_DONE_\w+__)\$\{__ci_rc\}$", line)
        line = b""
        if not m:
            out(b"sh: syntax error\r\n")
            prompt()
            continue
        cmd, marker = m.group(1).decode(), m.group(2)
        rc = 0
        if cmd == "pass":
            out(b"all good\r\n")
        elif cmd == "fail":
            out(b"test result: FAILED\r\n")
            rc = 1
        elif cmd == "klog":
            out(b"first half (3)[00012.345] 01115.01229> devhost: noise\nsecond half\r\n")
        elif cmd == "held":
            # Output waits for an interrupt: the next byte typed releases it.
            read_byte()
            out(b"released\r\n")
        elif cmd == "exit77":
            rc = 77
        out(marker + str(rc).encode() + b"\r\n")
        prompt()
    else:
        line += b
        out(b)
'''


def check(condition, message):
    if not condition:
        print("FAIL: " + message)
        sys.exit(1)


def make_manifest(fake):
    return {
        "schema_version": 1,
        "defaults": {"parser": "exitcode", "required": True, "timeout_seconds": 20},
        "backends": {
            "host": {"type": "local"},
            "venus-serial": {"type": "venus_serial"},
            "board": {
                "type": "board_serial",
                "command": [sys.executable, "-I", fake, TOKEN],
                "token_env": "TEST_BOARD_TOKEN",
                "boot_timeout_seconds": 20,
                "prompt_timeout_seconds": 10,
                "prompt_quiet_seconds": 0.2,
                "poke_after_seconds": 0.5,
                "type_gap_seconds": 0,
            },
        },
        "suites": {"all": {"members": ["pass", "fail", "klog", "held", "skip", "long"]}},
        "tests": [
            {"id": "pass", "command": "pass", "backend": "venus-serial"},
            {"id": "fail", "command": "fail", "backend": "venus-serial"},
            {"id": "klog", "command": "klog", "backend": "venus-serial"},
            {"id": "held", "command": "held", "backend": "venus-serial"},
            {"id": "skip", "command": "exit77", "backend": "venus-serial",
             "skip_exit_code": 77},
            {"id": "long", "command": "x" * 260, "backend": "venus-serial"},
        ],
    }


def run(manifest, tmp, token):
    os.environ.pop("TEST_BOARD_TOKEN", None)
    if token:
        os.environ["TEST_BOARD_TOKEN"] = token
    tests = ci_run.resolve_selection(manifest, ["all"], [])
    tests = ci_run.apply_backend_map(manifest, tests, ["venus-serial=board"])
    out_dir = tempfile.mkdtemp(dir=tmp)
    return {r["id"]: r for r in ci_run.run_tests(manifest, tests, tmp, out_dir)}, out_dir


def check_paced():
    """Typed bytes that queued up go to the board in pieces its UART holds.

    A command that piled up in the pipe while serial_console was not running
    must not leave as one burst: the board queues 16 bytes.
    """
    typed = b"\x15" + b"x" * 200 + b"\r"
    events = []

    class Port:  # os and time as pump() sees them, with the port recorded
        def __getattr__(self, name):
            return getattr(os, name)

        def write(self, fd, data):
            events.append(bytes(data))
            return len(data)

    class Clock:
        def sleep(self, seconds):
            events.append(seconds)

    typed_r, typed_w = os.pipe()
    port_r, port_w = os.pipe()  # a port that never prints
    os.write(typed_w, typed)
    os.close(typed_w)
    real_os, real_time = serial_console.os, getattr(serial_console, "time", None)
    serial_console.os, serial_console.time = Port(), Clock()
    try:
        serial_console.pump(port_r, typed_r, 1)
    finally:
        serial_console.os, serial_console.time = real_os, real_time
        for fd in (typed_r, port_r, port_w):
            os.close(fd)
    pieces = [e for e in events if isinstance(e, bytes)]
    check(b"".join(pieces) == typed, "typed bytes changed: {}".format(pieces))
    check(max(map(len, pieces)) <= 8, "a burst of {} bytes".format(max(map(len, pieces))))
    check(all(isinstance(e, float) and e >= 0.001 for e in events[1::2])
          and len(events) == 2 * len(pieces), "no gap after a piece: {}".format(events))


def check_serial(real, fake, tmp):
    """--serial: the shell on a serial port of this machine, here a pty."""
    here = os.path.dirname(os.path.abspath(__file__))
    console = os.path.join(here, "..", "lib", "serial_console.py")
    manifest = make_manifest(fake)
    # the real backend, as it ships, but for the fake's timings and the path
    backend = dict(real["backends"]["mt8668-tty"], prompt_quiet_seconds=0.2,
                   poke_after_seconds=0.5, type_gap_seconds=0, boot_timeout_seconds=20)
    backend["command"] = [console if part.endswith("serial_console.py") else part
                          for part in backend["command"]]
    manifest["backends"]["mt8668-tty"] = backend

    def serial_run(device):
        tests = ci_run.resolve_selection(manifest, ["all"], [])
        tests = ci_run.apply_serial(manifest, tests, device)
        out_dir = tempfile.mkdtemp(dir=tmp)
        results = {r["id"]: r for r in ci_run.run_tests(manifest, tests, tmp, out_dir)}
        with open(os.path.join(out_dir, "logs", "mt8668-tty.serial.log")) as f:
            return results, f.read()

    board_end, port = pty.openpty()
    tty.setraw(port)
    board = subprocess.Popen([sys.executable, "-I", fake, "-"], stdin=board_end, stdout=board_end)
    device = os.ttyname(port)
    try:
        # twice: the first run must leave the port and the board usable
        for _ in range(2):
            results, _ = serial_run(device)
            status = {k: v["status"] for k, v in results.items()}
            check(status == {"pass": "passed", "fail": "failed", "klog": "passed",
                             "held": "passed", "skip": "skipped", "long": "failed"},
                  "--serial: {}".format(results))
        # a port another program holds is refused, by name
        holder = subprocess.Popen([sys.executable, console, device], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE)
        try:
            holder.stdin.write(b"\r")
            holder.stdin.flush()
            holder.stdout.read(1)  # it has the port
            results, log = serial_run(device)
            check(results["pass"]["status"] == ci_run.STATUS_FAILED
                  and "in use" in (results["pass"].get("failure_reason") or ""),
                  "a port in use must be refused: {} {!r}".format(results["pass"], log))
        finally:
            holder.stdin.close()
            holder.wait(timeout=10)
    finally:
        board.kill()
        board.wait()
        os.close(board_end)
        os.close(port)
    results, log = serial_run(os.path.join(tmp, "no-such-port"))
    check(results["pass"]["status"] == ci_run.STATUS_FAILED
          and "cannot open" in (results["pass"].get("failure_reason") or ""),
          "a missing port must fail: {} {!r}".format(results["pass"], log))

    # A console that dies halfway through a prompt: its last words are the
    # reason, without the board's escape sequences, which junit.xml cannot hold.
    dying = dict(backend, command=[
        sys.executable, "-c",
        "import os, sys; os.write(1, b'$ \\x1b[6n\\x01'); os.read(0, 1); "
        "sys.stderr.write('port: it went away\\n'); sys.exit(1)"])
    manifest["backends"]["mt8668-tty"] = dying
    results, _ = serial_run("unused")
    reason = results["pass"].get("failure_reason") or ""
    check("it went away" in reason and reason.isprintable(), "reason: {!r}".format(reason))

    # Nothing may pass for a board run that is none: an empty port name, and
    # a selection with no test for the board (the default suite) or with only
    # skipped ones.
    next(t for t in real["tests"] if t["id"] == "target.zircon.core")[
        "skip_backends"] = {"mt8668-tty": "not on this board"}
    for tests, device, want in ((["target.serial.true"], "", "empty"),
                                (["target.zircon.core"], "/dev/null", "not on this board"),
                                (["target.asan.c.heap"], "/dev/null", "no selected test"),
                                (["ci.selftest.python"], "/dev/null", "no selected test")):
        try:
            ci_run.apply_serial(real, ci_run.resolve_selection(real, [], tests), device)
            check(False, "--serial {!r} with {} must be refused".format(device, tests))
        except ci_run.CiRunError as error:
            check(want in str(error), str(error))
    for argv in (["--serial", ""], ["--serial", "/dev/null"]):
        try:
            ci_run.main(["--fuchsia-dir", os.path.join(here, "..", "..", ".."), "--manifest",
                         os.path.abspath(os.path.join(here, "..", "ci-manifest.json")),
                         "--dry-run"] + argv)
            check(False, "{} must be refused".format(argv))
        except ci_run.CiRunError:
            pass

    # The real manifest: --shard serial goes to the port whole, and what
    # needs QEMU is refused rather than booted.
    tests = ci_run.resolve_selection(real, ["venus_all"], [], "serial")
    tests = ci_run.apply_serial(real, tests, "/dev/null")
    check(tests and all(t["backend"] == "mt8668-tty" for t in tests), "--shard serial")
    try:
        ci_run.apply_serial(real, ci_run.resolve_selection(real, ["venus_all"], [], "board"),
                            "/dev/null")
        check(False, "--serial must refuse a test that boots QEMU")
    except ci_run.CiRunError as error:
        check("zircon.core.userboot" in str(error), str(error))


def main():
    tmp = tempfile.mkdtemp()
    try:
        fake = os.path.join(tmp, "fake_board.py")
        with open(fake, "w") as f:
            f.write(FAKE_BOARD)
        manifest = make_manifest(fake)

        try:
            ci_run.apply_backend_map(manifest, [], ["venus-serial=nowhere"])
            check(False, "an unknown --backend-map target must be refused")
        except ci_run.CiRunError as error:
            check("unknown backend nowhere" in str(error), str(error))

        # The real manifest's board shard, which the board stage passes with
        # its --backend-map, selects every venus_all test the map sends to
        # the board and no other: the host and venus-hee-serial ones would
        # only run on the CI host again.
        real = ci_run.load_manifest(os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "..", "ci-manifest.json"))
        board_backends = {"venus-serial", "venus-userboot"}
        every = ci_run.resolve_selection(real, ["venus_all"], [])
        board = ci_run.resolve_selection(real, ["venus_all"], [], "board")
        board_ids = {t["id"] for t in board}
        check({t["id"] for t in every if t["backend"] in board_backends} == board_ids,
              "the board shard must select exactly the venus-serial and venus-userboot "
              "tests: {}".format(sorted(board_ids)))
        check(board and len(board) < len(every), "the board shard must be a part of venus_all")

        results, out_dir = run(manifest, tmp, TOKEN)
        status = {k: v["status"] for k, v in results.items()}
        check(status["pass"] == ci_run.STATUS_PASSED, "pass: {}".format(results["pass"]))
        check(status["fail"] == ci_run.STATUS_FAILED, "fail: {}".format(results["fail"]))
        check(status["klog"] == ci_run.STATUS_PASSED, "klog: {}".format(results["klog"]))
        check(status["held"] == ci_run.STATUS_PASSED,
              "held output must be released by a poke: {}".format(results["held"]))
        check(status["skip"] == ci_run.STATUS_SKIPPED, "skip: {}".format(results["skip"]))
        check(status["long"] == ci_run.STATUS_FAILED
              and "board console takes" in (results["long"].get("failure_reason") or ""),
              "long: {}".format(results["long"]))
        with open(os.path.join(out_dir, "logs", "board.serial.log")) as f:
            log = f.read()
        check("released" in log and "all good" in log, "serial log misses output")

        results, _ = run(manifest, tmp, None)
        check(all(r["status"] == ci_run.STATUS_FAILED for r in results.values()),
              "without the lock token every test must fail: {}".format(results))
        check("TEST_BOARD_TOKEN is not set" in (results["pass"].get("failure_reason") or ""),
              "missing token reason: {}".format(results["pass"]))

        results, _ = run(manifest, tmp, "0" * 32)
        check(results["pass"]["status"] == ci_run.STATUS_FAILED,
              "a wrong token must not reach a shell: {}".format(results["pass"]))

        check_paced()
        check_serial(real, fake, tmp)
    finally:
        os.environ.pop("TEST_BOARD_TOKEN", None)
        shutil.rmtree(tmp)
    print("PASS: board_serial backend, --backend-map, the board shard and --serial")


if __name__ == "__main__":
    main()

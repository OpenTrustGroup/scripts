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
import shutil
import sys
import tempfile

sys.path.insert(
    0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "lib")))

import ci_run  # noqa: E402  (path is configured above)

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
while not token.endswith(b"\n"):
    token += read_byte()
if token.strip().decode() != TOKEN:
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
    finally:
        os.environ.pop("TEST_BOARD_TOKEN", None)
        shutil.rmtree(tmp)
    print("PASS: board_serial backend, --backend-map and the board shard")


if __name__ == "__main__":
    main()

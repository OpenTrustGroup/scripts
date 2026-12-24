#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Self-test for the serial-console backend of ci_run.py.

Runs SerialQemuBackend against a fake guest instead of QEMU: a small shell on
stdin/stdout that runs each command in the foreground, as the HEE shell does,
and has a command that never returns. A test that overruns its timeout keeps
the real console for good, so the backend kills the guest and the next test
boots another one. The script exits non-zero on the first failure so it can
run as a host test under `fx ci-run --suite host_smoke`. With --fake-guest it
is the fake guest itself, started through a fake `fx run`.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(
    0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "lib")))

import ci_run  # noqa: E402  (path is configured above)


def fake_guest():
    def out(text):
        os.write(1, text.encode("utf-8"))

    def expand(text, rc, variables):
        text = re.sub(r"\$\{(\w+)\}", lambda m: variables.get(m.group(1), ""), text)
        return text.replace("$?", str(rc))

    if "--silent" in sys.argv:
        # A guest whose boot never reaches a prompt.
        while os.read(0, 1):
            pass
        return 0
    out("fake guest booting\r\n$ ")
    rc = 0
    variables = {}
    line = b""
    while True:
        byte = os.read(0, 1)
        if not byte:
            return 0
        if byte not in (b"\r", b"\n"):
            line += byte
            continue
        text, line = line.decode("utf-8").strip(), b""
        for part in (p.strip() for p in text.split(";")):
            words = part.split()
            if not words:
                continue
            assign = re.match(r"(\w+)=\$\?$", part)
            if assign:
                variables[assign.group(1)] = str(rc)
            elif part == "dm shutdown":
                return 0
            elif words[0] == "echo":
                out(expand(part[len("echo "):], rc, variables) + "\r\n")
                rc = 0
            elif words[0] == "say":
                out(" ".join(words[1:]) + "\r\n")
                rc = 0
            elif words[0] == "runtests":
                # As runtests: 0 when no test failed, also when it ran none.
                out("\r\nSUMMARY: Ran {} tests: 0 failed (0.001 sec)\r\n".format(words[1]))
                rc = 0
            elif words[0] == "libtest":
                # As a Rust test binary: 0 also when the name matched no test.
                out("\r\nrunning {0} tests\r\n\r\ntest result: ok. {0} passed; 0 failed; "
                    "0 ignored; 0 measured; {1} filtered out; finished in 0.00s\r\n".format(
                        words[1], words[2]))
                rc = 0
            elif words[0] == "exit_with":
                rc = int(words[1])
            elif words[0] == "kut":
                # As `k ut`: a case per argument, PASSED or FAILED, and the
                # SUMMARY on the kernel's log. With "late" that comes after the
                # shell has gone on, as the kernel's log can; with "nosummary"
                # never.
                results = [w for w in words[1:] if w in ("PASSED", "FAILED")]
                out("demo : Running {} tests...\r\n".format(len(results)))
                for i, result in enumerate(results):
                    out("  case{} : {} (1 nSec)\r\n".format(i, result))
                summary = "SUMMARY: Ran 1 test case: {} failed\r\n".format(
                    int("FAILED" in results))
                if "late" in words:
                    threading.Timer(0.5, out, args=(summary,)).start()
                elif "nosummary" not in words:
                    out(summary)
                rc = -1 if "FAILED" in results else 0
            elif words[0] == "hang":
                # Holds the console, as a test that never finishes does: input
                # typed now is never read by the shell.
                while True:
                    time.sleep(60)
            else:
                out("sh: {}: not found\r\n".format(words[0]))
                rc = 127
        out("$ ")


CONFIG = {
    "run_args": [],
    "boot_timeout_seconds": 10,
    "prompt_timeout_seconds": 3,
    "qemu_exit_timeout_seconds": 2,
}


def check(failures, condition, message):
    if not condition:
        failures.append(message)
        print("FAIL: {}".format(message))


def make_tree(root):
    fuchsia_dir = os.path.join(root, "fuchsia")
    os.makedirs(os.path.join(fuchsia_dir, "scripts"))
    fx = os.path.join(fuchsia_dir, "scripts", "fx")
    with open(fx, "w") as fx_file:
        # The backend runs `fx run ARGS`; start the fake guest instead.
        fx_file.write("#!/bin/sh\nexec {} {} --fake-guest \"$@\"\n".format(
            sys.executable, os.path.abspath(__file__)))
    os.chmod(fx, 0o755)
    return fuchsia_dir


def make_test(test_id, command, timeout_seconds):
    return {"id": test_id, "backend": "serial-qemu", "parser": "exitcode",
            "command": command, "timeout_seconds": timeout_seconds}


def new_backend(root, fuchsia_dir, name, **config):
    logs_dir = os.path.join(root, name, "logs")
    os.makedirs(logs_dir)
    return ci_run.SerialQemuBackend("serial-qemu", dict(CONFIG, **config), fuchsia_dir,
                                    logs_dir)


def read(path):
    with open(path) as handle:
        return handle.read()


def check_normal(root, fuchsia_dir, failures):
    backend = new_backend(root, fuchsia_dir, "normal")
    try:
        passed = backend.run_test(make_test("t.pass", "say hello", 10))
        failed = backend.run_test(make_test("t.fail", "exit_with 3", 10))
    finally:
        backend.close()
    check(failures, passed["status"] == ci_run.STATUS_PASSED,
          "normal: passing command reported {}".format(passed["status"]))
    check(failures, failed["status"] == ci_run.STATUS_FAILED and failed["exit_code"] == 3,
          "normal: exit status 3 reported as {} / {}".format(
              failed["status"], failed["exit_code"]))
    check(failures, backend.restarts == 0, "normal: the guest was restarted")


def check_negative_status(root, fuchsia_dir, failures):
    # `k ut` returns -1 when a case fails; the status must be read, not time
    # the test out.
    backend = new_backend(root, fuchsia_dir, "negative")
    try:
        result = backend.run_test(make_test("t.negative", "exit_with -1", 5))
    finally:
        backend.close()
    check(failures, result["status"] == ci_run.STATUS_FAILED and result["exit_code"] == -1,
          "negative: exit status -1 reported as {} / {}".format(
              result["status"], result["exit_code"]))


def kernel_ut_test(test_id, command):
    test = make_test(test_id, command, 10)
    test["parser"] = "zircon_kernel_ut"
    return test


def check_kernel_ut_summary(root, fuchsia_dir, failures):
    backend = new_backend(root, fuchsia_dir, "kernel-ut", kernel_ut_summary_seconds=3)
    try:
        passed = backend.run_test(kernel_ut_test("k.pass", "kut PASSED"))
        late = backend.run_test(kernel_ut_test("k.late", "kut PASSED late"))
        missing = backend.run_test(kernel_ut_test("k.missing", "kut PASSED nosummary"))
        failed = backend.run_test(kernel_ut_test("k.fail", "kut FAILED"))
    finally:
        backend.close()
    check(failures, passed["status"] == ci_run.STATUS_PASSED,
          "kernel ut: a full run reported {}".format(passed["status"]))
    check(failures, late["status"] == ci_run.STATUS_PASSED,
          "kernel ut: a SUMMARY after the marker reported {} ({})".format(
              late["status"], late.get("failure_reason")))
    check(failures, missing["status"] == ci_run.STATUS_FAILED,
          "kernel ut: a run with no SUMMARY reported {}".format(missing["status"]))
    check(failures, failed["status"] == ci_run.STATUS_FAILED,
          "kernel ut: a failed case reported {}".format(failed["status"]))


def check_kernel_ut_late_failure():
    # Parsed alone: a SUMMARY that counts a failure the case lines missed.
    status, _, _ = ci_run.parse_zircon_kernel_ut(
        "demo : Running 1 tests...\n  case0 : PASSED (1 nSec)\n"
        "SUMMARY: Ran 2 test cases: 1 failed\n", 0)
    return status


def check_venus_fx_config(root, failures):
    # A venus backend with an fx_config boots through fx with FUCHSIA_CONFIG
    # naming it, and fails with how to build it when it is missing.
    fuchsia_dir = os.path.join(root, "venus")
    os.makedirs(os.path.join(fuchsia_dir, "scripts"))
    seen = os.path.join(root, "fx-config-seen")
    fx = os.path.join(fuchsia_dir, "scripts", "fx")
    with open(fx, "w") as fx_file:
        fx_file.write("#!/bin/sh\necho \"$FUCHSIA_CONFIG\" > {}\nexit 1\n".format(seen))
    os.chmod(fx, 0o755)
    config = dict(CONFIG, fx_config="out/other.config", connect_timeout_seconds=2,
                  ports={"hee": 0, "tee": 0, "ree": 0})
    for present in (False, True):
        if present:
            os.makedirs(os.path.join(fuchsia_dir, "out"))
            open(os.path.join(fuchsia_dir, "out", "other.config"), "w").close()
        logs_dir = os.path.join(root, "venus-logs-{}".format(present))
        os.makedirs(logs_dir)
        backend = ci_run.VenusSerialBackend("venus-other", config, fuchsia_dir, logs_dir)
        try:
            result = backend.run_test(make_test("v.boot", "say hello", 5))
        finally:
            backend.close(shutdown=False)
        check(failures, result["status"] != ci_run.STATUS_PASSED,
              "venus fx_config: a guest that never came up passed")
        if not present:
            check(failures, "out/other.config is missing" in (result.get("failure_reason") or ""),
                  "venus fx_config: a missing config reported {!r}".format(
                      result.get("failure_reason")))
            check(failures, not os.path.exists(seen),
                  "venus fx_config: fx ran without its config")
    check(failures, os.path.exists(seen) and read(seen).strip() ==
          os.path.join(fuchsia_dir, "out", "other.config"),
          "venus fx_config: fx saw FUCHSIA_CONFIG={!r}".format(
              read(seen).strip() if os.path.exists(seen) else None))


def check_runtests_ran_none(root, fuchsia_dir, failures):
    # runtests exits 0 when it finds no test, which must not pass.
    backend = new_backend(root, fuchsia_dir, "runtests")
    try:
        results = {count: backend.run_test(make_test("t.run{}".format(count),
                                                     "runtests {}".format(count), 10))
                   for count in (0, 10)}
    finally:
        backend.close()
    check(failures, results[0]["status"] == ci_run.STATUS_FAILED,
          "runtests: a run of 0 tests reported {}".format(results[0]["status"]))
    check(failures, results[10]["status"] == ci_run.STATUS_PASSED,
          "runtests: a run of 10 tests reported {}".format(results[10]["status"]))


class StdioVenusBackend(ci_run.VenusSerialBackend):
    # A venus backend to run_test_once, on the fake guest's stdin and stdout.
    start = ci_run.SerialQemuBackend.start
    send = ci_run.SerialQemuBackend.send
    read_available = ci_run.SerialQemuBackend.read_available
    drain_serial = ci_run.SerialQemuBackend.drain_serial


def check_libtest_name_matched_none(root, fuchsia_dir, failures):
    # A Rust test binary exits 0 when the name it is given matches no test (a
    # test since renamed), which must not pass; a crate without tests may.
    backend = new_backend(root, fuchsia_dir, "libtest")
    try:
        results = {args: backend.run_test(make_test("t.lib{}_{}".format(*args),
                                                    "libtest {} {}".format(*args), 10))
                   for args in ((0, 2), (0, 0), (1, 1), (10, 0))}
    finally:
        backend.close()
    for (ran, filtered), result in results.items():
        want = ci_run.STATUS_FAILED if (ran, filtered) == (0, 2) else ci_run.STATUS_PASSED
        check(failures, result["status"] == want,
              "libtest: {} run, {} filtered out reported {}".format(
                  ran, filtered, result["status"]))


def check_backend_switch_keeps_logs(root, fuchsia_dir, failures):
    # Two venus backends take turns on the same serial ports. The one that has
    # to make way goes on where it was: its log keeps both boots, and its
    # restarts stay counted.
    logs_dir = os.path.join(root, "switch", "logs")
    os.makedirs(logs_dir)
    config = dict(CONFIG, type="venus_serial")
    manifest = {"backends": {"venus-a": config, "venus-b": config}}
    serial = {}
    real = ci_run.VenusSerialBackend
    ci_run.VenusSerialBackend = StdioVenusBackend
    results = []
    try:
        for backend, command, timeout in (("venus-a", "hang", 2), ("venus-a", "say first", 10),
                                          ("venus-b", "say other", 10),
                                          ("venus-a", "say second", 10)):
            test = dict(make_test("t.{}".format(len(results)), command, timeout),
                        backend=backend)
            results.append(ci_run.run_test_once(manifest, test, fuchsia_dir, logs_dir, {},
                                                serial)["status"])
            running = [name for name, b in serial.items()
                       if b.process and b.process.poll() is None]
            check(failures, set(running) <= {backend},
                  "switch: {} still ran beside {}".format(running, backend))
    finally:
        for backend in serial.values():
            backend.close()
        ci_run.VenusSerialBackend = real
    check(failures, results == [ci_run.STATUS_TIMEOUT] + [ci_run.STATUS_PASSED] * 3,
          "switch: the tests reported {}".format(results))
    log = read(os.path.join(logs_dir, "venus-a.serial.log"))
    check(failures, log.count("fake guest booting") == 3,
          "switch: the log keeps {} of the 3 boots".format(log.count("fake guest booting")))
    check(failures, serial["venus-a"].restarts == 1,
          "switch: {} restarts counted, not 1".format(serial["venus-a"].restarts))


def check_venus_image_dir(root, failures):
    # Which build's image run-venus boots, with out/arm64 pointing at
    # venus-hee, the project set last.
    fuchsia_dir = os.path.join(root, "image")
    out = os.path.join(fuchsia_dir, "out")
    for name in ("venus-ci/arm64", "venus-hee/arm64", "venus-ci-cov"):
        os.makedirs(os.path.join(out, name))
        open(os.path.join(out, name, "bootdata-combo-qemu-virt.bin"), "w").close()
    os.makedirs(os.path.join(out, "empty"))
    os.symlink(os.path.join(out, "venus-hee", "arm64"), os.path.join(out, "arm64"))
    lib = os.path.join(os.path.dirname(os.path.abspath(ci_run.__file__)), "venus_image.sh")
    for project, build_dir, expected in (
            ("venus-ci", "arm64", "venus-ci/arm64"),
            ("venus-hee", "arm64", "venus-hee/arm64"),
            ("venus-ci", "venus-ci-cov", "venus-ci-cov"),
            ("venus-ci", "empty", "venus-ci/arm64")):
        env = dict(os.environ, FUCHSIA_DIR=fuchsia_dir, FUCHSIA_ARCH="arm64",
                   ZIRCON_PROJECT=project, FUCHSIA_BUILD_DIR=os.path.join(out, build_dir))
        found = subprocess.run(
            ["bash", "-c", '. "$1"; venus-hee-image-dir "$2"', "bash", lib, project],
            env=env, stdout=subprocess.PIPE, universal_newlines=True).stdout.strip()
        check(failures, found == os.path.join(out, expected),
              "image: {} set in out/{} boots {!r}".format(project, build_dir, found))


def check_timeout_restarts_guest(root, fuchsia_dir, failures):
    backend = new_backend(root, fuchsia_dir, "restart")
    try:
        hung = backend.run_test(make_test("t.hang", "hang", 2))
        after = backend.run_test(make_test("t.after", "say after", 10))
    finally:
        backend.close()
    check(failures, hung["status"] == ci_run.STATUS_TIMEOUT,
          "restart: the hung test reported {}".format(hung["status"]))
    check(failures, after["status"] == ci_run.STATUS_PASSED,
          "restart: the test after a timeout reported {} / {}".format(
              after["status"], after["failure_reason"]))
    check(failures, backend.restarts == 1,
          "restart: the guest was restarted {} times".format(backend.restarts))
    serial = read(os.path.join(root, "restart", "logs", "serial-qemu.serial.log"))
    check(failures, serial.count("fake guest booting") == 2,
          "restart: the serial log does not keep both boots")
    check(failures, serial.count(ci_run.SerialQemuBackend.RESTART_NOTE.strip()) == 1,
          "restart: the serial log does not mark where the old guest ends")
    # The new guest's console starts empty, so its boot waited for a prompt of
    # its own and the next test's output holds nothing from the old guest.
    check(failures, bytes(backend.serial_data).count(b"fake guest booting") == 1,
          "restart: the console kept the old guest's output")
    after_stdout = read(os.path.join(root, "restart", after["stdout"]))
    check(failures, "fake guest booting" not in after_stdout and "hang" not in after_stdout,
          "restart: the test after a timeout reports the old guest's output")


class NoRestartBackend(ci_run.SerialQemuBackend):
    # Like the lab board, it cannot replace its target. Its close() takes no
    # shutdown argument, so a restart attempted anyway fails the test.
    RESTART_ON_TIMEOUT = False

    def close(self):
        super().close()


def check_config_cannot_force_restart(root, fuchsia_dir, failures):
    logs_dir = os.path.join(root, "forced", "logs")
    os.makedirs(logs_dir)
    backend = NoRestartBackend("serial-qemu", dict(CONFIG, restart_on_timeout=True),
                               fuchsia_dir, logs_dir)
    try:
        hung = backend.run_test(make_test("t.hang", "hang", 2))
    finally:
        backend.close()
    check(failures, hung["status"] == ci_run.STATUS_TIMEOUT and backend.restarts == 0,
          "forced: a backend that cannot restart reported {} after {} restarts".format(
              hung["status"], backend.restarts))


def check_restarts_are_capped(root, fuchsia_dir, failures):
    # A guest that hangs on every command is replaced only max_restarts times.
    backend = new_backend(root, fuchsia_dir, "capped", max_restarts=1)
    try:
        results = [backend.run_test(make_test("t.hang{}".format(i), "hang", 2))
                   for i in range(3)]
    finally:
        backend.close()
    check(failures, all(r["status"] == ci_run.STATUS_TIMEOUT for r in results),
          "capped: a hung test reported {}".format([r["status"] for r in results]))
    check(failures, backend.restarts == 1,
          "capped: the guest was restarted {} times, not once".format(backend.restarts))


def check_timeout_without_restart(root, fuchsia_dir, failures):
    # With restarts off, as on a lab board, the console stays taken.
    backend = new_backend(root, fuchsia_dir, "norestart", restart_on_timeout=False)
    try:
        hung = backend.run_test(make_test("t.hang", "hang", 2))
        after = backend.run_test(make_test("t.after", "say after", 10))
    finally:
        backend.close()
    check(failures, hung["status"] == ci_run.STATUS_TIMEOUT,
          "norestart: the hung test reported {}".format(hung["status"]))
    check(failures, after["status"] == ci_run.STATUS_TIMEOUT and backend.restarts == 0,
          "norestart: the test after a timeout reported {} after {} restarts".format(
              after["status"], backend.restarts))


def check_boot_timeout_does_not_restart(root, fuchsia_dir, failures):
    # A boot that timed out is cached: the next test fails at once instead of
    # booting another guest that would time out too.
    backend = new_backend(root, fuchsia_dir, "noboot", run_args=["--silent"],
                          boot_timeout_seconds=2)
    try:
        first = backend.run_test(make_test("t.first", "say first", 10))
        second = backend.run_test(make_test("t.second", "say second", 10))
    finally:
        backend.close()
    check(failures, first["status"] != ci_run.STATUS_PASSED and
          second["status"] != ci_run.STATUS_PASSED,
          "noboot: a guest that never booted passed a test")
    check(failures, backend.restarts == 0,
          "noboot: a boot timeout restarted the guest {} times".format(backend.restarts))
    check(failures, second["duration_seconds"] < 1,
          "noboot: the second test took {:.1f} s instead of failing at once".format(
              second["duration_seconds"]))


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--fake-guest":
        return fake_guest()
    root = tempfile.mkdtemp(prefix="ci_run_serial_test_")
    failures = []
    try:
        fuchsia_dir = make_tree(root)
        check_normal(root, fuchsia_dir, failures)
        check_negative_status(root, fuchsia_dir, failures)
        check_kernel_ut_summary(root, fuchsia_dir, failures)
        check_venus_fx_config(root, failures)
        check(failures, check_kernel_ut_late_failure() == ci_run.STATUS_FAILED,
              "kernel ut: a SUMMARY counting a failure was not a failure")
        check_runtests_ran_none(root, fuchsia_dir, failures)
        check_libtest_name_matched_none(root, fuchsia_dir, failures)
        check_backend_switch_keeps_logs(root, fuchsia_dir, failures)
        check_venus_image_dir(root, failures)
        check_timeout_restarts_guest(root, fuchsia_dir, failures)
        check_timeout_without_restart(root, fuchsia_dir, failures)
        check_restarts_are_capped(root, fuchsia_dir, failures)
        check_config_cannot_force_restart(root, fuchsia_dir, failures)
        check_boot_timeout_does_not_restart(root, fuchsia_dir, failures)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    if failures:
        print("{} failure(s)".format(len(failures)))
        return 1
    print("ci_run serial backend self-test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

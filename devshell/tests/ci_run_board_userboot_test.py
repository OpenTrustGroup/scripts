#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Self-test for ci_run's board_userboot_log backend.

CI boots the lab board with userboot=<command> userboot.shutdown in its kernel
command line and keeps the board's console from that boot in a file; the
backend judges a test from that file, named by an environment variable. Here
the file is written by the test: a boot that ran the test's command and printed
its success string passes; a boot that ran another command, a boot whose
command did not succeed, a first run that failed though the board's next boot
passed (also when a userboot line or the firmware banner of a boot was lost),
and a missing, empty or unnamed console all fail; a first run that neither
succeeded, exited nor was followed by another boot times out. The
script exits non-zero on the first failure so it can run as a host test under
`fx ci-run --suite host_smoke`.
"""

import os
import shutil
import sys
import tempfile

sys.path.insert(
    0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "lib")))

import ci_run  # noqa: E402  (path is configured above)

SUCCESS = "***Core-test-successful!-selftest***"
LOG_ENV = "TEST_BOARD_USERBOOT_LOG"

MARK = "[boardflash-boot] 2026-11-25T08:00:00+08:00\n"
LK = "welcome to lk/MP\n"
BANNER = "NOTICE:  BL31: Built : 10:00:00, Nov 20 2026\n"
BOOT = LK + BANNER + "[00000.000] 00000.00000> welcome to Nebula\n"


def console(command, ran_ok, mark=True, started=True, banner=True, exited=False):
    """One boot; mark: it is the boot board-flash power-cycled into;
    started: the debuglog line userboot prints for the command survived;
    banner: the firmware's boot banner survived; exited: userboot's exit line
    was printed (the MT8668 powers off before the debuglog prints it)."""
    text = (MARK if mark else "") + (BOOT if banner else BOOT.replace(BANNER, ""))
    if started:
        text += "[00001.200] 01025.01037> userboot: process {} started.\n".format(command)
    text += "[00002.000] 01090.01092> CASE pager_test   [PASSED]\n"
    if ran_ok:
        text += "[00030.000] 01090.01092> {}\n".format(SUCCESS)
    if exited:
        text += ('[00030.100] 01025.01037> userboot: Process exited.  '
                 'Executing "poweroff".\n')
    return text


def check(condition, message):
    if not condition:
        print("FAIL: " + message)
        sys.exit(1)


def make_manifest():
    return {
        "schema_version": 1,
        "defaults": {"parser": "exitcode", "required": True, "timeout_seconds": 20},
        "backends": {
            "venus-userboot": {"type": "venus_userboot"},
            "board-userboot": {"type": "board_userboot_log", "log_env": LOG_ENV,
                               "boot_banners": ["welcome to lk/MP", "BL31: Built"]},
        },
        "suites": {"all": {"members": ["core"]}},
        "tests": [
            {"id": "core", "command": "bin/core-tests", "backend": "venus-userboot",
             "parser": "success_string", "success_string": SUCCESS},
        ],
    }


def run(manifest, tmp, log_text, set_env=True):
    """Run the suite against a console file holding log_text (None: no file)."""
    os.environ.pop(LOG_ENV, None)
    path = os.path.join(tempfile.mkdtemp(dir=tmp), "console.log")
    if log_text is not None:
        with open(path, "w") as f:
            f.write(log_text)
    if set_env:
        os.environ[LOG_ENV] = path
    tests = ci_run.resolve_selection(manifest, ["all"], [])
    tests = ci_run.apply_backend_map(manifest, tests, ["venus-userboot=board-userboot"])
    out_dir = tempfile.mkdtemp(dir=tmp)
    result = ci_run.run_tests(manifest, tests, tmp, out_dir)[0]
    return result, out_dir


def main():
    tmp = tempfile.mkdtemp()
    manifest = make_manifest()
    try:
        result, out_dir = run(manifest, tmp, console("bin/core-tests", True))
        check(result["status"] == ci_run.STATUS_PASSED, "pass: {}".format(result))
        check(result["backend"] == "board-userboot", "backend: {}".format(result))
        with open(os.path.join(out_dir, "logs",
                               "board-userboot.core.serial.log")) as f:
            check(SUCCESS in f.read(), "the board's console is not in the serial log")

        result, _ = run(manifest, tmp, console("bin/core-tests", False)
                        + console("bin/core-tests", False, mark=False))
        check(result["status"] == ci_run.STATUS_FAILED,
              "no success string must fail: {}".format(result))

        result, _ = run(manifest, tmp, console("bin/devmgr", True))
        check(result["status"] == ci_run.STATUS_FAILED
              and "bin/core-tests" in (result.get("failure_reason") or ""),
              "a boot that ran another command must fail: {}".format(result))

        # On the MT8668, userboot.shutdown powers the board off and it powers
        # straight back on, boots the same image and runs the test again until
        # it is flashed: only the run right after the boot mark counts.
        looping = (console("bin/core-tests", False)
                   + console("bin/core-tests", True, mark=False))
        result, _ = run(manifest, tmp, looping)
        check(result["status"] == ci_run.STATUS_FAILED,
              "a failed first run must fail though a later one passed: {}".format(result))
        looping = (console("bin/core-tests", True)
                   + console("bin/core-tests", False, mark=False))
        result, _ = run(manifest, tmp, looping)
        check(result["status"] == ci_run.STATUS_PASSED,
              "a passed first run must pass whatever the next boot does: {}".format(result))

        # The board's debuglog drops lines; the firmware banner goes straight
        # to the UART. A failed first run must fail whichever userboot line was
        # lost, though a later boot passed.
        looping = (console("bin/core-tests", False)
                   + console("bin/core-tests", True, mark=False, started=False)
                   + console("bin/core-tests", True, mark=False))
        result, _ = run(manifest, tmp, looping)
        check(result["status"] == ci_run.STATUS_FAILED,
              "a lost started line of the next boot must not join it: {}".format(result))
        looping = (console("bin/core-tests", False, started=False)
                   + console("bin/core-tests", True, mark=False))
        result, _ = run(manifest, tmp, looping)
        check(result["status"] == ci_run.STATUS_FAILED,
              "a lost started line of the first boot must fail: {}".format(result))

        looping = (console("bin/core-tests", False, banner=False)
                   + console("bin/core-tests", True, mark=False)
                   + console("bin/core-tests", True, mark=False))
        result, _ = run(manifest, tmp, looping)
        check(result["status"] == ci_run.STATUS_FAILED,
              "a lost banner of the first boot must not let the next one count: "
              "{}".format(result))

        # Two lines lost: the first boot's start and the next boot's BL31
        # banner. LK's banner still tells the boots apart.
        for first_ok in (False, True):
            looping = (console("bin/core-tests", first_ok, started=False)
                       + console("bin/core-tests", not first_ok, mark=False, banner=False)
                       + console("bin/core-tests", True, mark=False))
            result, _ = run(manifest, tmp, looping)
            check(result["status"] == ci_run.STATUS_FAILED,
                  "a lost start and a lost banner must fail ({}): {}".format(first_ok, result))

        # The power-off can cut the line the success string is on; the next
        # boot's banner then follows it on the same line.
        result, _ = run(manifest, tmp, (MARK + BOOT
                        + "userboot: process bin/core-tests started.\n"
                        + "[00030.000] " + SUCCESS + LK + BANNER))
        check(result["status"] == ci_run.STATUS_PASSED,
              "a success cut short by the next boot must pass: {}".format(result))

        # A first run that failed and whose board had begun to boot again (LK)
        # when the recording stopped finished: it fails, not times out.
        result, _ = run(manifest, tmp, console("bin/core-tests", False, exited=False) + LK)
        check(result["status"] == ci_run.STATUS_FAILED,
              "a failed run followed by LK must fail: {}".format(result))

        # The backend needs its boot banners: without them a lost start goes
        # unnoticed.
        bare = make_manifest()
        del bare["backends"]["board-userboot"]["boot_banners"]
        result, _ = run(bare, tmp, console("bin/core-tests", True))
        check(result["status"] == ci_run.STATUS_FAILED
              and "boot_banners" in (result.get("failure_reason") or ""),
              "a backend without boot_banners must fail: {}".format(result))

        # A first run that had not finished when the recording stopped (no
        # success string, no exit, no next boot) timed out; one that exited
        # failed, with the parser's reason.
        result, _ = run(manifest, tmp, console("bin/core-tests", False))
        check(result["status"] == ci_run.STATUS_TIMEOUT,
              "an unfinished first run must time out: {}".format(result))
        result, _ = run(manifest, tmp, console("bin/core-tests", False, exited=True))
        check(result["status"] == ci_run.STATUS_FAILED
              and "success string not found" in (result.get("failure_reason") or ""),
              "a first run that exited without success must fail: {}".format(result))

        for bad in ("BL31: Built", None, []):
            broken = make_manifest()
            broken["backends"]["board-userboot"]["boot_banners"] = bad
            result, _ = run(broken, tmp, console("bin/core-tests", True))
            check(result["status"] == ci_run.STATUS_FAILED
                  and "boot_banners must be" in (result.get("failure_reason") or ""),
                  "boot_banners {!r} must be refused: {}".format(bad, result))

        # The success string of a boot before the last boot mark does not count.
        stale = console("bin/core-tests", True) + MARK + BOOT
        result, _ = run(manifest, tmp, stale)
        check(result["status"] == ci_run.STATUS_FAILED,
              "only the last boot counts: {}".format(result))

        result, _ = run(manifest, tmp, "")
        check(result["status"] == ci_run.STATUS_FAILED, "empty console: {}".format(result))

        result, _ = run(manifest, tmp, None)
        check(result["status"] == ci_run.STATUS_FAILED, "missing console: {}".format(result))

        result, _ = run(manifest, tmp, console("bin/core-tests", True), set_env=False)
        check(result["status"] == ci_run.STATUS_FAILED
              and LOG_ENV in (result.get("failure_reason") or ""),
              "unset {}: {}".format(LOG_ENV, result))
    finally:
        os.environ.pop(LOG_ENV, None)
        shutil.rmtree(tmp)
    print("PASS: board_userboot_log backend")


if __name__ == "__main__":
    main()

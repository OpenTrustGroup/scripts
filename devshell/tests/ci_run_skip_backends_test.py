#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Self-test for skip_backends of ci_run.py.

Runs a test whose manifest entry skips the "slow" backend, on that backend and
mapped to another with --backend-map. Both backends are local, and the test's
command leaves a file, so whether it ran is seen from the file and not only
from its status.
"""

import copy
import json
import os
import subprocess
import sys
import tempfile

CI_RUN = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "lib", "ci_run.py"))

MANIFEST = {
    "schema_version": 1,
    "default_suite": "all",
    "defaults": {},
    "backends": {"slow": {"type": "local"}, "board": {"type": "local"}},
    "suites": {"all": {"members": ["t.*"], "shards": {"board": {"backend": "slow"}}}},
    "tests": [
        {"id": "t.heavy", "backend": "slow", "command": ["touch", "heavy-ran"],
         "skip_backends": {"slow": "too slow here"}},
        {"id": "t.light", "backend": "slow", "command": ["touch", "light-ran"]},
    ],
}


def run(manifest, *args):
    with tempfile.TemporaryDirectory() as root:
        path = os.path.join(root, "manifest.json")
        with open(path, "w") as f:
            json.dump(manifest, f)
        done = subprocess.run(
            [sys.executable, CI_RUN, "--fuchsia-dir", root, "--manifest", path,
             "--out-dir", os.path.join(root, "out")] + list(args),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        report = os.path.join(root, "out", "report.json")
        tests = {}
        if os.path.exists(report):
            with open(report) as f:
                tests = {t["id"]: t for t in json.load(f)["tests"]}
        ran = {n for n in ("heavy", "light") if os.path.exists(os.path.join(root, n + "-ran"))}
        return done.returncode, done.stdout, tests, ran


def check(what, ok, detail):
    if not ok:
        print("FAIL: {}\n{}".format(what, detail))
        sys.exit(1)
    print("ok: {}".format(what))


def main():
    rc, out, tests, ran = run(MANIFEST, "--suite", "all")
    check("the named backend skips the test and the run passes",
          rc == 0 and tests["t.heavy"]["status"] == "skipped" and ran == {"light"}, out)
    check("the report gives the reason",
          "too slow here" in tests["t.heavy"]["failure_reason"], tests["t.heavy"])

    rc, out, tests, ran = run(MANIFEST, "--test", "t.heavy")
    check("so does a run that names the test", rc == 0 and ran == set(), out)

    rc, out, tests, ran = run(
        MANIFEST, "--suite", "all", "--shard", "board", "--backend-map", "slow=board")
    check("a mapped backend runs it",
          rc == 0 and tests["t.heavy"]["status"] == "passed" and ran == {"heavy", "light"}, out)

    for what, value in (("an unknown backend", {"nowhere": "why"}),
                        ("a missing reason", {"slow": ""}),
                        ("a list", ["slow"])):
        bad = copy.deepcopy(MANIFEST)
        bad["tests"][0]["skip_backends"] = value
        rc, out, _, ran = run(bad, "--suite", "all")
        check("{} is refused".format(what), rc != 0 and "skip_backends" in out and not ran, out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

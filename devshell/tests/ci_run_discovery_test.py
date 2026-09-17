#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Self-test for fuchsia-2018 CI target-test discovery and preflight.

This test exercises the optional discovery feature in ci_run.py against fixture
image manifests in a temporary tree. It covers target-test discovery, manifest
mismatch detection, and the --check-discovered-tests preflight guard, including
the regression where --check-discovered-tests was silently skipped unless another
discovery flag was also passed. The script exits non-zero on the first failure so
it can run as a host test under `fx ci-run --suite host_smoke`.
"""

import os
import shutil
import sys
import tempfile

# The runner module lives alongside the other devshell libraries.
sys.path.insert(
    0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "lib")))

import ci_run  # noqa: E402  (path is configured above)


SYSTEM_IMAGE_MANIFEST = "\n".join([
    "bin/runtests=host/runtests",
    "test/rust/example_lib_test=obj/build/images/system_image/test/rust/example_lib_test",
    "test/core/event-pair-test=../build-zircon/build-x64/system/utest/core/event-pair.elf.strip",
    "",
])

BOOTFS_MANIFEST = "\n".join([
    "bin/sh=host/sh",
    "",
])


def write_fixture_manifests(fuchsia_dir):
    """Writes fixture system_image and bootfs manifests under a fake tree."""
    system_path = ci_run.default_system_image_manifest(fuchsia_dir)
    bootfs_path = ci_run.default_bootfs_manifest(fuchsia_dir)
    os.makedirs(os.path.dirname(system_path), exist_ok=True)
    os.makedirs(os.path.dirname(bootfs_path), exist_ok=True)
    with open(system_path, "w", encoding="utf-8") as output_file:
        output_file.write(SYSTEM_IMAGE_MANIFEST)
    with open(bootfs_path, "w", encoding="utf-8") as output_file:
        output_file.write(BOOTFS_MANIFEST)


def check(failures, condition, message):
    if not condition:
        failures.append(message)


def check_discovery(fuchsia_dir, failures):
    """Validates discovered inventory contents and determinism."""
    inventory = ci_run.discover_target_inventory(fuchsia_dir)

    discovered_paths = [entry["path"] for entry in inventory["discovered_tests"]]
    check(failures, "/system/test/rust/example_lib_test" in discovered_paths,
          "expected discovered rust target test")
    check(failures, "/system/test/core/event-pair-test" in discovered_paths,
          "expected discovered core target test")

    categories = {
        entry["path"]: entry["category"]
        for entry in inventory["discovered_tests"]
    }
    check(failures,
          categories.get("/system/test/rust/example_lib_test") == "rust",
          "rust target test should be categorized as rust")
    check(failures,
          categories.get("/system/test/core/event-pair-test") == "core",
          "core target test should be categorized as core")

    check(failures, "runtests" in inventory["command_aliases"],
          "expected runtests command alias from system image")
    command_paths = [entry["path"] for entry in inventory["discovered_commands"]]
    check(failures, "/system/bin/runtests" in command_paths,
          "expected /system/bin/runtests discovered command")
    check(failures, "/boot/bin/sh" in inventory["boot_runtime_paths"],
          "expected /boot/bin/sh runtime path from bootfs")

    # Discovery output must be deterministic so generated entries stay reviewable.
    repeat = ci_run.discover_target_inventory(fuchsia_dir)
    check(failures,
          [entry["path"] for entry in repeat["discovered_tests"]] == discovered_paths,
          "discovered test ordering must be reproducible")
    return inventory


def check_mismatches(inventory, failures):
    """Validates mismatch detection for present and missing target binaries."""
    present = {
        "id": "present.rust",
        "backend": "target-qemu",
        "command": ["/system/test/rust/example_lib_test"],
    }
    missing = {
        "id": "missing.rust",
        "backend": "target-qemu",
        "command": ["/system/test/rust/missing_binary"],
    }
    host_only = {
        "id": "host.only",
        "backend": "host",
        "command": ["python3", "--version"],
    }

    check(failures, not ci_run.manifest_mismatches([present], inventory),
          "present target binary should not report a mismatch")
    mismatches = ci_run.manifest_mismatches([missing], inventory)
    check(failures, len(mismatches) == 1,
          "missing target binary should report exactly one mismatch")
    if mismatches:
        check(failures, mismatches[0]["test_id"] == "missing.rust",
              "mismatch should reference the missing test id")

    check(failures, ci_run.checkable_direct_target_test(present),
          "direct target test should be checkable")
    check(failures, not ci_run.checkable_direct_target_test(host_only),
          "host-only test should not be checkable")


def check_preflight_regression(fuchsia_dir, failures):
    """--check-discovered-tests alone must fail preflight on a missing binary."""
    manifest = {
        "schema_version": 1,
        "default_suite": None,
        "defaults": {
            "backend": "host",
            "parser": "exitcode",
            "required": True,
            "timeout_seconds": 30,
        },
        "backends": {"target-qemu": {"type": "qemu_ssh"}},
        "suites": {},
        "tests": [{
            "id": "target.rust.missing",
            "name": "Missing target rust test",
            "command": ["/system/test/rust/missing_binary"],
            "backend": "target-qemu",
        }],
    }
    manifest_path = os.path.join(fuchsia_dir, "ci-manifest-fixture.json")
    import json
    with open(manifest_path, "w", encoding="utf-8") as output_file:
        json.dump(manifest, output_file)

    raised = None
    try:
        ci_run.main([
            "--fuchsia-dir", fuchsia_dir,
            "--manifest", manifest_path,
            "--test", "target.rust.missing",
            "--check-discovered-tests",
        ])
    except ci_run.CiRunError as error:
        raised = error

    check(failures, raised is not None,
          "--check-discovered-tests alone must raise a preflight error")
    if raised is not None:
        check(failures, "preflight" in str(raised),
              "preflight error message should mention preflight")


def main():
    failures = []
    fuchsia_dir = tempfile.mkdtemp(prefix="ci_run_discovery_test_")
    try:
        write_fixture_manifests(fuchsia_dir)
        inventory = check_discovery(fuchsia_dir, failures)
        check_mismatches(inventory, failures)
        check_preflight_regression(fuchsia_dir, failures)
    finally:
        shutil.rmtree(fuchsia_dir, ignore_errors=True)

    if failures:
        for failure in failures:
            print("FAIL: {}".format(failure))
        return 1
    print("ci_run discovery self-test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

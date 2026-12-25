#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

import argparse
import fnmatch
import json
import os
import posixpath
import re
import select
import signal
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET


# The backend --serial uses: an MT8668 board on this machine's serial port.
LOCAL_BOARD_BACKEND = "mt8668-tty"

STATUS_FAILED = "failed"
STATUS_PASSED = "passed"
STATUS_SKIPPED = "skipped"
STATUS_TIMEOUT = "timeout"
STATUS_UNSUPPORTED = "unsupported"

DISCOVERED_TEST_PREFIXES = (
    "test/core/",
    "test/ddk/",
    "test/fs/",
    "test/libc/",
    "test/rust/",
    "test/sys/",
)


class CiRunError(Exception):
    pass


class BackendFailure(Exception):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status
        self.reason = reason


def resolve_path(fuchsia_dir, path):
    if os.path.isabs(path):
        return path
    return os.path.abspath(os.path.join(fuchsia_dir, path))


def resolve_output_path(out_dir, path):
    if os.path.isabs(path):
        return path
    return os.path.abspath(os.path.join(out_dir, path))


def load_manifest(path):
    try:
        with open(path, "r", encoding="utf-8") as input_file:
            manifest = json.load(input_file)
    except OSError as error:
        raise CiRunError("failed to read manifest {}: {}".format(path, error))
    except ValueError as error:
        raise CiRunError("failed to parse manifest {}: {}".format(path, error))

    if not isinstance(manifest, dict):
        raise CiRunError("manifest root must be an object")
    if manifest.get("schema_version") != 1:
        raise CiRunError("unsupported manifest schema_version")
    if not isinstance(manifest.get("tests"), list):
        raise CiRunError("manifest tests must be a list")
    if not isinstance(manifest.get("suites"), dict):
        raise CiRunError("manifest suites must be an object")
    if not isinstance(manifest.get("backends"), dict):
        raise CiRunError("manifest backends must be an object")
    return manifest


def ensure_dir(path):
    os.makedirs(path, exist_ok=True)


def host_buildtools_platform():
    if sys.platform == "darwin":
        return "mac-x64"
    if sys.platform.startswith("linux"):
        return "linux-x64"
    raise CiRunError("unsupported host platform {}".format(sys.platform))


def config_value(fuchsia_dir, key, default):
    """Reads one `fx set' variable from the build .config."""
    try:
        with open(os.path.join(fuchsia_dir, ".config")) as config_file:
            for line in config_file:
                if line.startswith(key):
                    return line.split("=", 1)[1].strip().strip("'\"")
    except OSError:
        pass
    return default


def config_target_arch(fuchsia_dir):
    """Reads FUCHSIA_ARCH from the build .config, defaulting to x64."""
    return config_value(fuchsia_dir, "FUCHSIA_ARCH", "x64")


def drop_kvm_for_foreign_arch(run_args, fuchsia_dir):
    """KVM (-k) can only accelerate a same-arch guest; a foreign target arch
    (e.g. arm64 on an x86 host) must fall back to TCG, so drop -k there."""
    if config_target_arch(fuchsia_dir) == "x64":
        return run_args
    return [arg for arg in run_args if arg != "-k"]


def default_system_image_manifest(fuchsia_dir):
    """The manifest of what lands under /system.

    This tree has no //build/images: /system is a second bootfs assembled by
    //build/bootfs from the manifest that finalize_manifests writes at the root
    of the build directory, so read that rather than the packaged system image
    of a tree that builds one.  The finalized per-product variants alongside it
    are what the images are cut from, and the release variant deliberately
    drops test-tagged entries; the unsuffixed manifest is the whole inventory,
    which is what a preflight check wants to compare against.
    """
    build_dir = config_value(fuchsia_dir, "FUCHSIA_BUILD_DIR", None)
    if not build_dir:
        build_dir = os.path.join("out", config_target_arch(fuchsia_dir))
    return os.path.join(fuchsia_dir, build_dir, "system.manifest")


def default_bootfs_manifest(fuchsia_dir):
    """The manifest of what lands under /boot.

    The Zircon build directory is named for the project `fx set-venus' chose,
    not for the target architecture; a venus tree has no build-arm64 bootfs to
    read.
    """
    project = config_value(fuchsia_dir, "ZIRCON_PROJECT", None)
    if not project:
        project = config_target_arch(fuchsia_dir)
    return os.path.join(fuchsia_dir, "out", "build-zircon",
                        "build-{}".format(project), "bootfs.manifest")


def sanitize_id(value):
    sanitized = re.sub(r"[^A-Za-z0-9_.-]+", "_", value)
    return sanitized.strip("._-") or "test"


def command_to_display(command):
    if isinstance(command, list):
        return " ".join(shlex.quote(str(part)) for part in command)
    return str(command)


def ensure_text(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def string_list(value, field, owner):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list):
        raise CiRunError("{} for {} must be a string or list of strings".format(field, owner))
    values = []
    for item in value:
        if not isinstance(item, str):
            raise CiRunError("{} for {} must be a string or list of strings".format(
                field, owner))
        values.append(item)
    return values


def relative_to(path, root):
    return os.path.relpath(path, root)


OSC_RE = re.compile(r"\x1b\][^\x07]*(?:\x07|\x1b\\)")
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
LOG_PREFIX_RE = (
    re.compile(r"^\(\d+\)\[[^\]]+\]\s+\S+>\s*"),
    re.compile(r"^\[\d+\.\d+\]\s+\d+\.\d+>\s*"),
)


def clean_text(value):
    text = ensure_text(value)
    text = OSC_RE.sub("", text)
    text = ANSI_RE.sub("", text)
    return text.replace("\r\n", "\n").replace("\r", "\n")


def strip_log_prefix(line):
    stripped = line.strip()
    for pattern in LOG_PREFIX_RE:
        stripped = pattern.sub("", stripped)
    return stripped.strip()


def merge_test_defaults(manifest, test):
    if not isinstance(test, dict):
        raise CiRunError("test entries must be objects")
    merged = dict(manifest.get("defaults", {}))
    merged.update(test)
    if "id" not in merged:
        raise CiRunError("test entry is missing id")
    if "command" not in merged:
        raise CiRunError("test {} is missing command".format(merged["id"]))
    merged.setdefault("name", merged["id"])
    merged.setdefault("backend", "host")
    merged.setdefault("parser", "exitcode")
    merged.setdefault("required", True)
    merged.setdefault("required_arch", None)
    merged.setdefault("timeout_seconds", 30)
    merged.setdefault("environment", None)
    merged.setdefault("expect_exit_code", None)
    merged.setdefault("skip_exit_code", None)
    for key in ("expect_exit_code", "skip_exit_code"):
        value = merged[key]
        if value is not None and not isinstance(value, int):
            raise CiRunError("{} for {} must be an integer".format(key, merged["id"]))
    skip_backends = merged.setdefault("skip_backends", {})
    if not isinstance(skip_backends, dict) or not all(
            isinstance(reason, str) and reason for reason in skip_backends.values()):
        raise CiRunError("skip_backends for {} must map a backend to the reason".format(
            merged["id"]))
    for name in skip_backends:
        if name not in manifest["backends"]:
            raise CiRunError("skip_backends for {}: unknown backend {}".format(
                merged["id"], name))
    # Retries are forbidden: a flaky test must be fixed, not masked by re-running
    # it. Reject any manifest that still tries to configure retries.
    for forbidden in ("retry_count", "retry_on_timeout"):
        if forbidden in merged:
            raise CiRunError(
                "{} sets '{}', but retries are forbidden: a flaky test must be "
                "fixed, not retried".format(merged["id"], forbidden))
    shard_tags = merged.pop("shard_tags", merged.pop("shard", None))
    merged["shard_tags"] = string_list(shard_tags, "shard_tags", merged["id"])
    if merged["environment"] is not None and not isinstance(merged["environment"], str):
        raise CiRunError("environment for {} must be a string".format(merged["id"]))
    return merged


def manifest_tests_by_id(manifest):
    tests = {}
    for test in manifest["tests"]:
        merged = merge_test_defaults(manifest, test)
        test_id = merged["id"]
        if test_id in tests:
            raise CiRunError("duplicate test id {}".format(test_id))
        tests[test_id] = merged
    return tests


def resolve_member(member, tests_by_id):
    if member in tests_by_id:
        return [member]
    matches = sorted(test_id for test_id in tests_by_id if fnmatch.fnmatch(test_id, member))
    if matches:
        return matches
    raise CiRunError("suite member {} did not match any test".format(member))


def shard_selector(name, suite_name, selector):
    if not isinstance(selector, dict):
        raise CiRunError("shard {} in suite {} must be an object".format(name, suite_name))
    normalized = {
        "name": name,
        "members": string_list(selector.get("members"), "members", name),
        "backend": string_list(selector.get("backend"), "backend", name),
        "environment": string_list(selector.get("environment"), "environment", name),
        "shard_tags": string_list(
            selector.get("shard_tags", selector.get("shard")), "shard_tags", name),
    }
    return normalized


def test_matches_shard(test, selector):
    if selector["members"]:
        matched = False
        for member in selector["members"]:
            if fnmatch.fnmatch(test["id"], member):
                matched = True
                break
        if not matched:
            return False
    if selector["backend"] and test["backend"] not in selector["backend"]:
        return False
    if selector["environment"]:
        environment = test.get("environment")
        if environment not in selector["environment"]:
            return False
    if selector["shard_tags"]:
        test_tags = set(test.get("shard_tags", []))
        if not test_tags.intersection(selector["shard_tags"]):
            return False
    return True


def resolve_selection_details(manifest, suites, test_ids, shard_name=None):
    tests_by_id = manifest_tests_by_id(manifest)
    selected = []
    selected_by_id = {}

    def add(test_id):
        if test_id not in tests_by_id:
            raise CiRunError("unknown test id {}".format(test_id))
        if test_id not in selected_by_id:
            selected_test = dict(tests_by_id[test_id])
            selected_test["_suites"] = []
            selected.append(selected_test)
            selected_by_id[test_id] = selected_test
        return selected_by_id[test_id]

    if not suites and not test_ids:
        default_suite = manifest.get("default_suite")
        if default_suite:
            suites = [default_suite]
        else:
            test_ids = sorted(tests_by_id)

    for suite_name in suites:
        suite = manifest["suites"].get(suite_name)
        if suite is None:
            raise CiRunError("unknown suite {}".format(suite_name))
        members = suite.get("members")
        if not isinstance(members, list):
            raise CiRunError("suite {} must define a members list".format(suite_name))
        for member in members:
            for test_id in resolve_member(member, tests_by_id):
                selected_test = add(test_id)
                if suite_name not in selected_test["_suites"]:
                    selected_test["_suites"].append(suite_name)

    for test_id in test_ids:
        add(test_id)

    if shard_name:
        if test_ids:
            raise CiRunError("--shard cannot be combined with --test")
        if len(suites) != 1:
            raise CiRunError("--shard requires exactly one suite")
        suite_name = suites[0]
        suite = manifest["suites"].get(suite_name)
        shards = suite.get("shards", {})
        if not isinstance(shards, dict):
            raise CiRunError("suite {} shards must be an object".format(suite_name))
        if shard_name not in shards:
            raise CiRunError("unknown shard {} for suite {}".format(shard_name, suite_name))
        selector = shard_selector(shard_name, suite_name, shards[shard_name])
        filtered = []
        for test in selected:
            if test_matches_shard(test, selector):
                test["_selected_shard"] = shard_name
                filtered.append(test)
        selected = filtered

    return selected


def resolve_selection(manifest, suites, test_ids, shard_name=None):
    return resolve_selection_details(manifest, suites, test_ids, shard_name)


def category_for_manifest_entry(entry):
    for prefix in DISCOVERED_TEST_PREFIXES:
        if entry.startswith(prefix):
            return prefix.split("/")[1]
    return None


def shard_tags_for_category(category):
    if category == "rust":
        return ["discovered", "target-rust", "ssh"]
    return ["discovered", "ssh", category]


def generated_test_id(source, entry):
    return "discovered.{}.{}".format(source, sanitize_id(entry))


def generated_test_entry(source, runtime_path, entry):
    category = category_for_manifest_entry(entry)
    if category is None:
        return None
    return {
        "id": generated_test_id(source, entry),
        "name": "Discovered {}".format(runtime_path),
        "backend": "target-qemu",
        "environment": "guest",
        "shard_tags": shard_tags_for_category(category),
        "command": [runtime_path],
    }


def runtime_manifest_paths(entry):
    paths = []
    if entry.startswith("test/"):
        paths.append(posixpath.join("/system", entry))
    elif entry.startswith("bin/"):
        paths.append(posixpath.join("/system", entry))
    return paths


def read_runtime_manifest(path):
    entries = {}
    try:
        with open(path, "r", encoding="utf-8") as input_file:
            for raw_line in input_file:
                line = raw_line.strip()
                if not line or "=" not in line:
                    continue
                target_path, host_path = line.split("=", 1)
                entries[target_path] = host_path
    except OSError:
        return None
    return entries


def discover_target_inventory(fuchsia_dir):
    system_manifest_path = default_system_image_manifest(fuchsia_dir)
    bootfs_manifest_path = default_bootfs_manifest(fuchsia_dir)
    system_entries = read_runtime_manifest(system_manifest_path) or {}
    bootfs_entries = read_runtime_manifest(bootfs_manifest_path) or {}
    inventory = {
        "schema_version": 1,
        "source_manifests": {},
        "system_runtime_paths": set(),
        "boot_runtime_paths": set(),
        "bootfs_relative_paths": set(),
        "command_aliases": set(),
        "discovered_tests": [],
        "discovered_commands": [],
    }
    if system_entries:
        inventory["source_manifests"]["system_image"] = relative_to(system_manifest_path, fuchsia_dir)
    if bootfs_entries:
        inventory["source_manifests"]["bootfs"] = relative_to(bootfs_manifest_path, fuchsia_dir)

    for entry, host_path in sorted(system_entries.items()):
        runtime_paths = runtime_manifest_paths(entry)
        for runtime_path in runtime_paths:
            inventory["system_runtime_paths"].add(runtime_path)
        if entry.startswith("bin/"):
            inventory["command_aliases"].add(posixpath.basename(entry))
            inventory["discovered_commands"].append({
                "path": runtime_paths[0],
                "manifest_entry": entry,
                "source_manifest": inventory["source_manifests"].get("system_image"),
                "host_path": host_path,
            })
        generated = None
        for runtime_path in runtime_paths:
            generated = generated_test_entry("system", runtime_path, entry)
            if generated is not None:
                break
        if generated:
            inventory["discovered_tests"].append({
                "path": generated["command"][0],
                "manifest_entry": entry,
                "category": category_for_manifest_entry(entry),
                "source_manifest": inventory["source_manifests"].get("system_image"),
                "host_path": host_path,
                "generated_test": generated,
            })

    for entry, host_path in sorted(bootfs_entries.items()):
        runtime_path = posixpath.join("/boot", entry)
        inventory["boot_runtime_paths"].add(runtime_path)
        inventory["bootfs_relative_paths"].add(entry)
        if entry.startswith("bin/"):
            inventory["command_aliases"].add(posixpath.basename(entry))
            inventory["discovered_commands"].append({
                "path": runtime_path,
                "manifest_entry": entry,
                "source_manifest": inventory["source_manifests"].get("bootfs"),
                "host_path": host_path,
            })
        generated = generated_test_entry("boot", runtime_path, entry)
        if generated:
            inventory["discovered_tests"].append({
                "path": runtime_path,
                "manifest_entry": entry,
                "category": category_for_manifest_entry(entry),
                "source_manifest": inventory["source_manifests"].get("bootfs"),
                "host_path": host_path,
                "generated_test": generated,
            })

    inventory["discovered_tests"].sort(key=lambda entry: entry["path"])
    inventory["discovered_commands"].sort(key=lambda entry: entry["path"])
    return inventory


def target_binary_reference(test):
    command = test["command"]
    backend = test["backend"]
    if backend in ("userboot-qemu", "venus-userboot") and isinstance(command, str):
        return {
            "kind": "bootfs-relative",
            "path": command.lstrip("/"),
            "display": command,
        }
    if not isinstance(command, list) or not command:
        return None
    candidate = str(command[0])
    if candidate.startswith("/system/") or candidate.startswith("/boot/"):
        return {
            "kind": "runtime",
            "path": candidate,
            "display": candidate,
        }
    if candidate == "runtests":
        return {
            "kind": "alias",
            "path": candidate,
            "display": candidate,
        }
    return None


def manifest_mismatches(tests, inventory):
    mismatches = []
    for test in tests:
        reference = target_binary_reference(test)
        if reference is None:
            continue
        present = True
        source = None
        if reference["kind"] == "bootfs-relative":
            present = reference["path"] in inventory["bootfs_relative_paths"]
            source = inventory["source_manifests"].get("bootfs")
        elif reference["kind"] == "runtime":
            present = (reference["path"] in inventory["system_runtime_paths"] or
                       reference["path"] in inventory["boot_runtime_paths"])
            if reference["path"].startswith("/system/"):
                source = inventory["source_manifests"].get("system_image")
            else:
                source = inventory["source_manifests"].get("bootfs")
        elif reference["kind"] == "alias":
            present = reference["path"] in inventory["command_aliases"]
            source = inventory["source_manifests"].get("bootfs") or \
                inventory["source_manifests"].get("system_image")
        if not present:
            mismatches.append({
                "test_id": test["id"],
                "backend": test["backend"],
                "expected_binary": reference["display"],
                "source_manifest": source,
            })
    return mismatches


def checkable_direct_target_test(test):
    reference = target_binary_reference(test)
    if reference is None:
        return False
    return reference["kind"] in ("runtime", "alias")


def write_discovered_tests(path, inventory, mismatches):
    ensure_dir(os.path.dirname(path))
    output = {
        "schema_version": 1,
        "source_manifests": inventory["source_manifests"],
        "discovered_tests": inventory["discovered_tests"],
        "discovered_commands": inventory["discovered_commands"],
        "manifest_mismatches": mismatches,
    }
    with open(path, "w", encoding="utf-8") as output_file:
        json.dump(output, output_file, indent=2, sort_keys=True)
        output_file.write("\n")


def print_discovery(inventory, mismatches):
    print("")
    print("Discovered target tests:")
    for entry in inventory["discovered_tests"]:
        generated = entry["generated_test"]
        print("  {:<40} {:<10} {}".format(
            generated["id"], generated["backend"], generated["command"][0]))
    if inventory["discovered_commands"]:
        print("")
        print("Discovered target commands:")
        for entry in inventory["discovered_commands"]:
            print("  {:<24} {}".format(entry["manifest_entry"], entry["path"]))
    if mismatches:
        print("")
        print("Manifest mismatches:")
        for mismatch in mismatches:
            print("  {:<32} missing {}".format(mismatch["test_id"], mismatch["expected_binary"]))


def print_list(manifest, inventory=None, mismatches=None):
    tests_by_id = manifest_tests_by_id(manifest)
    print("Suites:")
    for suite_name, suite in sorted(manifest["suites"].items()):
        description = suite.get("description", "")
        print("  {:<24} {}".format(suite_name, description))
        for member in suite.get("members", []):
            print("    - {}".format(member))
        shards = suite.get("shards", {})
        if isinstance(shards, dict) and shards:
            print("    shards:")
            for shard_name in sorted(shards):
                shard = shards[shard_name]
                shard_description = ""
                if isinstance(shard, dict):
                    shard_description = shard.get("description", "")
                print("      * {:<20} {}".format(shard_name, shard_description))

    print("")
    print("Tests:")
    for test_id in sorted(tests_by_id):
        test = tests_by_id[test_id]
        print("  {:<32} {:<10} {:<15} {}".format(
            test_id,
            test["backend"],
            test["parser"],
            command_to_display(test["command"])))
    if inventory is not None:
        print_discovery(inventory, mismatches or [])


def print_dry_run(tests):
    print("Selected tests:")
    for test in tests:
        required = "required" if test.get("required", True) else "optional"
        print("  {:<32} {:<10} {:<15} {:<8} {}".format(
            test["id"],
            test["backend"],
            test["parser"],
            required,
            command_to_display(test["command"])))


def status_from_exit_code(exit_code):
    return STATUS_PASSED if exit_code == 0 else STATUS_FAILED


def add_kernel_case(cases, current_case, name, state):
    case_name = name.strip() if name else ""
    if not case_name:
        case_name = current_case or "kernel"
    elif current_case and case_name != current_case:
        case_name = "{}.{}".format(current_case, case_name)
    cases.append({
        "name": case_name,
        "status": STATUS_PASSED if state == "PASSED" else STATUS_FAILED,
    })


# `k ut`'s last line, once every test case has run.
KERNEL_UT_SUMMARY_RE = re.compile(r"SUMMARY: Ran (\d+) test cases?: (\d+) failed")


def parse_zircon_kernel_ut(output, exit_code):
    cases = []
    current_case = None
    pending_case = None

    for raw_line in clean_text(output).splitlines():
        line = strip_log_prefix(raw_line)
        if not line:
            continue

        match = re.search(r"^(\S.*?)\s+:\s+Running\s+\d+\s+tests?", line)
        if match:
            current_case = match.group(1).strip()
            pending_case = None
            continue

        match = re.search(r"^\s*(.*?)\s+:\s+(PASSED|FAILED)\s+\(", line)
        if match:
            add_kernel_case(cases, current_case, match.group(1), match.group(2))
            pending_case = None
            continue

        match = re.search(r"^\s*(.*?)\s+:\s*$", line)
        if match:
            pending_case = match.group(1).strip()
            continue

        match = re.search(r"^\s*(.*?)\s+:\s+", line)
        if match:
            pending_case = match.group(1).strip()
            continue

        match = re.search(r"^\s*(PASSED|FAILED)\s+\(", line)
        if match and (pending_case or current_case):
            add_kernel_case(cases, current_case, pending_case or current_case, match.group(1))
            pending_case = None

    failed_cases = [case for case in cases if case["status"] == STATUS_FAILED]
    if failed_cases:
        return STATUS_FAILED, "{} kernel test case(s) failed".format(len(failed_cases)), cases
    if exit_code != 0:
        return STATUS_FAILED, "command exited with status {}".format(exit_code), cases
    # Without its SUMMARY the run did not finish, or the results were not all
    # read, so what it passed says nothing of what it did not reach.
    summary = KERNEL_UT_SUMMARY_RE.search(clean_text(output))
    if not summary:
        return STATUS_FAILED, "no SUMMARY line: the kernel unit tests did not all report", cases
    if int(summary.group(2)) != 0:
        return STATUS_FAILED, "SUMMARY: {} test case(s) failed".format(summary.group(2)), cases
    return STATUS_PASSED, None, cases


def parse_success_string(output, success_string):
    if not success_string:
        return STATUS_FAILED, "success_string parser requires a success_string", None
    if success_string in clean_text(output):
        return STATUS_PASSED, None, None
    return STATUS_FAILED, "success string not found", None


RUNTESTS_RAN_NONE = re.compile(r"^\s*SUMMARY: Ran 0 tests:", re.MULTILINE)
# A Rust test binary's result when its name filter matched no test. A crate
# that has no tests has 0 filtered out.
LIBTEST_MATCHED_NONE = re.compile(
    r"\b0 passed; 0 failed; 0 ignored; 0 measured; [1-9]\d* filtered out")


def parse_result(parser, exit_code, timed_out, output="", success_string=None,
                 expect_exit_code=None, skip_exit_code=None):
    if timed_out:
        return STATUS_TIMEOUT, "test timed out", None
    # Ahead of the parser, because a skip status says the test decided not to
    # run at all -- there is no output for a parser to read.
    if skip_exit_code is not None and exit_code == skip_exit_code:
        return (STATUS_SKIPPED,
                "test skipped itself with status {}".format(exit_code), None)
    if parser == "zircon_kernel_ut":
        return parse_zircon_kernel_ut(output, exit_code)
    if parser == "success_string":
        return parse_success_string(output, success_string)
    if parser != "exitcode":
        return STATUS_FAILED, "unsupported parser {}".format(parser), None
    # A test whose success is a non-zero exit -- a positive control that is
    # meant to be killed by the thing it is testing -- names the status it
    # expects. Left unset, success is 0 as it has always been.
    if expect_exit_code is None:
        # runtests exits 0 when no test failed, so also when it found none: a
        # directory that is missing, or a -t name that nothing has.
        if exit_code == 0 and RUNTESTS_RAN_NONE.search(clean_text(output)):
            return STATUS_FAILED, "runtests found no test to run", None
        # A Rust test binary does the same for a name that nothing has.
        if exit_code == 0 and LIBTEST_MATCHED_NONE.search(clean_text(output)):
            return STATUS_FAILED, "the test name matched no test", None
        status = status_from_exit_code(exit_code)
        if status == STATUS_FAILED:
            return status, "command exited with status {}".format(exit_code), None
        return status, None, None
    if exit_code == expect_exit_code:
        return STATUS_PASSED, None, None
    return (STATUS_FAILED,
            "command exited with status {}, expected {}".format(
                exit_code, expect_exit_code), None)


def local_command_args(command):
    if isinstance(command, list):
        return [str(part) for part in command]
    if isinstance(command, str):
        return command
    raise CiRunError("local command must be a string or list")


def test_log_id(test):
    return sanitize_id(test["id"])


def test_paths(test, logs_dir):
    safe_id = test_log_id(test)
    return (os.path.join(logs_dir, "{}.stdout.log".format(safe_id)),
            os.path.join(logs_dir, "{}.stderr.log".format(safe_id)))


def write_logs(stdout_path, stderr_path, stdout, stderr):
    with open(stdout_path, "w", encoding="utf-8") as output_file:
        output_file.write(stdout)
    with open(stderr_path, "w", encoding="utf-8") as output_file:
        output_file.write(stderr)


def make_result(test, status, duration_seconds, exit_code, failure_reason,
                stdout_path, stderr_path, logs_dir, extra=None):
    result = {
        "id": test["id"],
        "name": test.get("name", test["id"]),
        "backend": test["backend"],
        "parser": test["parser"],
        "required": bool(test.get("required", True)),
        "suites": list(test.get("_suites", [])),
        "environment": test.get("environment"),
        "shard_tags": list(test.get("shard_tags", [])),
        "selected_shard": test.get("_selected_shard"),
        "command": command_to_display(test["command"]),
        "status": status,
        "duration_seconds": round(duration_seconds, 3),
        "timeout_seconds": int(test.get("timeout_seconds", 30)),
        "exit_code": exit_code,
        "failure_reason": failure_reason,
        "stdout": os.path.relpath(stdout_path, os.path.dirname(logs_dir)) if stdout_path else None,
        "stderr": os.path.relpath(stderr_path, os.path.dirname(logs_dir)) if stderr_path else None,
    }
    if extra:
        result.update(extra)
    return result


def run_local_test(test, cwd, logs_dir):
    stdout_path, stderr_path = test_paths(test, logs_dir)
    timeout_seconds = int(test.get("timeout_seconds", 30))
    command = local_command_args(test["command"])
    start = time.time()
    timed_out = False
    exit_code = None

    try:
        completed = subprocess.run(command, cwd=cwd, text=True, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=timeout_seconds,
                                   shell=isinstance(command, str))
        stdout = completed.stdout
        stderr = completed.stderr
        exit_code = completed.returncode
    except subprocess.TimeoutExpired as error:
        timed_out = True
        stdout = ensure_text(error.stdout)
        stderr = ensure_text(error.stderr)
        exit_code = 124
    except OSError as error:
        stdout = ""
        stderr = str(error) + "\n"
        exit_code = 127

    duration_seconds = time.time() - start
    status, failure_reason, cases = parse_result(
        test["parser"], exit_code, timed_out, stdout + "\n" + stderr,
        test.get("success_string"), test.get("expect_exit_code"),
        test.get("skip_exit_code"))
    write_logs(stdout_path, stderr_path, stdout, stderr)
    extra = {"cases": cases} if cases else None
    return make_result(test, status, duration_seconds, exit_code, failure_reason,
                       stdout_path, stderr_path, logs_dir, extra)


class QemuSshBackend:
    def __init__(self, name, config, fuchsia_dir, logs_dir):
        self.name = name
        self.config = config
        self.fuchsia_dir = fuchsia_dir
        self.logs_dir = logs_dir
        self.process = None
        self.boot_log = None
        self.boot_log_path = os.path.join(logs_dir, "{}.boot.log".format(sanitize_id(name)))
        self.health_log_path = os.path.join(logs_dir, "{}.health.log".format(sanitize_id(name)))
        self.boot_failure = None

    def fx(self):
        return os.path.join(self.fuchsia_dir, "scripts", "fx")

    def start(self):
        if self.boot_failure:
            raise self.boot_failure
        if self.process:
            return
        run_args = [str(arg) for arg in self.config.get("run_args", ["-k", "-n"])]
        run_args = drop_kvm_for_foreign_arch(run_args, self.fuchsia_dir)
        self.boot_log = open(self.boot_log_path, "w", encoding="utf-8")
        cmd = [self.fx(), "run"] + run_args
        try:
            self.process = subprocess.Popen(cmd, cwd=self.fuchsia_dir, stdout=self.boot_log,
                                            stderr=subprocess.STDOUT, preexec_fn=os.setsid)
        except OSError as error:
            self.boot_failure = BackendFailure(STATUS_FAILED, "failed to launch QEMU: {}".format(error))
            raise self.boot_failure
        self.wait_for_ssh()

    def wait_for_ssh(self):
        deadline = time.time() + int(self.config.get("boot_timeout_seconds", 180))
        interval = float(self.config.get("health_check_interval_seconds", 2))
        health_command = self.config.get("health_command", ["true"])
        with open(self.health_log_path, "a", encoding="utf-8") as health_log:
            while time.time() < deadline:
                if self.process.poll() is not None:
                    reason = "QEMU exited before SSH became ready with status {}".format(
                        self.process.returncode)
                    self.boot_failure = BackendFailure(STATUS_FAILED, reason)
                    raise self.boot_failure
                try:
                    completed = self.run_fx_shell(health_command, timeout_seconds=10)
                    health_log.write("exit={}\n{}\n{}\n".format(
                        completed.returncode, ensure_text(completed.stdout),
                        ensure_text(completed.stderr)))
                    if completed.returncode == 0:
                        return
                except subprocess.TimeoutExpired as error:
                    health_log.write("timeout\n{}\n{}\n".format(
                        ensure_text(error.stdout), ensure_text(error.stderr)))
                time.sleep(interval)
        self.boot_failure = BackendFailure(STATUS_TIMEOUT, "timed out waiting for QEMU SSH")
        raise self.boot_failure

    def run_fx_shell(self, command, timeout_seconds):
        if isinstance(command, list):
            args = [str(part) for part in command]
        else:
            args = [str(command)]
        return subprocess.run([self.fx(), "shell"] + args, cwd=self.fuchsia_dir, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout_seconds)

    def run_test(self, test):
        stdout_path, stderr_path = test_paths(test, self.logs_dir)
        start = time.time()
        exit_code = None
        timed_out = False
        try:
            self.start()
            completed = self.run_fx_shell(test["command"], int(test.get("timeout_seconds", 30)))
            stdout = completed.stdout
            stderr = completed.stderr
            exit_code = completed.returncode
        except subprocess.TimeoutExpired as error:
            timed_out = True
            stdout = ensure_text(error.stdout)
            stderr = ensure_text(error.stderr)
            exit_code = 124
        except BackendFailure as error:
            stdout = ""
            stderr = error.reason + "\n"
            status = error.status
            write_logs(stdout_path, stderr_path, stdout, stderr)
            return make_result(test, status, time.time() - start, exit_code, error.reason,
                               stdout_path, stderr_path, self.logs_dir, self.extra_logs())
        status, failure_reason, cases = parse_result(
            test["parser"], exit_code, timed_out, stdout + "\n" + stderr,
            test.get("success_string"), test.get("expect_exit_code"),
            test.get("skip_exit_code"))
        write_logs(stdout_path, stderr_path, stdout, stderr)
        extra = self.extra_logs()
        if cases:
            extra["cases"] = cases
        return make_result(test, status, time.time() - start, exit_code, failure_reason,
                           stdout_path, stderr_path, self.logs_dir, extra)

    def extra_logs(self):
        return {
            "qemu_log": os.path.relpath(self.boot_log_path, os.path.dirname(self.logs_dir)),
            "health_log": os.path.relpath(self.health_log_path, os.path.dirname(self.logs_dir)),
        }

    def close(self):
        if not self.process:
            if self.boot_log:
                self.boot_log.close()
            return
        if self.process.poll() is None:
            shutdown = self.config.get("shutdown_command", ["dm", "shutdown"])
            try:
                self.run_fx_shell(shutdown, int(self.config.get("shutdown_timeout_seconds", 10)))
                self.process.wait(timeout=int(self.config.get("qemu_exit_timeout_seconds", 15)))
            except (subprocess.SubprocessError, OSError):
                os.killpg(os.getpgid(self.process.pid), signal.SIGTERM)
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(os.getpgid(self.process.pid), signal.SIGKILL)
                    self.process.wait(timeout=5)
        if self.boot_log:
            self.boot_log.close()


class SerialQemuBackend:
    # Whether a test that times out costs the guest. The shell runs each test
    # in its foreground and the HEE console takes no interrupt, so a test that
    # overruns its timeout keeps the console, and without a reboot every later
    # test fails for want of a prompt. A guest that boots in seconds is cheaper
    # to replace than that. A backend config can turn this off with
    # "restart_on_timeout": false, but cannot turn it on for a backend that
    # cannot replace its target. After "max_restarts" replacements (default
    # 3) the guest is kept, as without restarts: a guest that hangs on every
    # command would otherwise cost each later test a boot and its whole
    # timeout instead of a prompt timeout.
    RESTART_ON_TIMEOUT = True
    DEFAULT_MAX_RESTARTS = 3

    def __init__(self, name, config, fuchsia_dir, logs_dir):
        self.name = name
        self.config = config
        self.fuchsia_dir = fuchsia_dir
        self.logs_dir = logs_dir
        self.process = None
        self.serial_log = None
        self.serial_data = bytearray()
        self.serial_log_path = os.path.join(logs_dir, "{}.serial.log".format(sanitize_id(name)))
        self.boot_failure = None
        self.command_offset = 0
        self.restarts = 0

    def fx(self):
        return os.path.join(self.fuchsia_dir, "scripts", "fx")

    def start(self):
        if self.boot_failure:
            raise self.boot_failure
        if self.process:
            return
        run_args = [str(arg) for arg in self.config.get("run_args", ["-k"])]
        run_args = drop_kvm_for_foreign_arch(run_args, self.fuchsia_dir)
        self.serial_log = open(self.serial_log_path, "a", encoding="utf-8")
        cmd = [self.fx(), "run"] + run_args
        try:
            self.process = subprocess.Popen(
                cmd,
                cwd=self.fuchsia_dir,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                preexec_fn=os.setsid)
            self.wait_for_prompt(0, int(self.config.get("boot_timeout_seconds", 180)))
            offset = len(self.serial_data)
            self.send("\r")
            self.wait_for_prompt(offset, int(self.config.get("boot_timeout_seconds", 180)))
        except (BackendFailure, OSError) as error:
            if isinstance(error, BackendFailure):
                self.boot_failure = error
            else:
                self.boot_failure = BackendFailure(
                    STATUS_FAILED, "failed to launch QEMU serial console: {}".format(error))
            raise self.boot_failure

    # A guest started again writes on after the logs of the one it replaces,
    # so start() opens them to append; run_tests empties the log directory
    # before the first test. These lines mark where the old guest ends.
    RESTART_NOTE = "\n[ci-run: a test timed out; killing the guest, the next test boots another]\n"
    STOP_NOTE = "\n[ci-run: shutting the guest down for another backend's test]\n"

    def note_in_logs(self, note):
        """Writes a line of ci-run's own to the guest's logs."""
        if self.serial_log and not self.serial_log.closed:
            self.serial_log.write(note)
            self.serial_log.flush()

    def may_restart(self):
        return (self.RESTART_ON_TIMEOUT and self.config.get("restart_on_timeout", True) and
                self.restarts < int(self.config.get("max_restarts",
                                                    self.DEFAULT_MAX_RESTARTS)))

    def restart_after_timeout(self):
        """Kills the guest so that the next test boots a fresh one."""
        # Keep what the guest said up to now, before its output is cut off.
        try:
            self.drain_serial()
        except (BackendFailure, OSError):
            pass
        self.note_in_logs(self.RESTART_NOTE)
        self.close(shutdown=False)
        self.restarts += 1
        self.forget_guest()

    def stop(self):
        """Shuts the guest down; the backend's next test boots another.

        The backend itself stays, and with it the count of restarts and a boot
        that failed: a new object would start both, and the logs, afresh.
        """
        if self.process:
            self.note_in_logs(self.STOP_NOTE)
        # Also with no process: a boot that failed early may hold the ports.
        self.close()
        self.forget_guest()

    def forget_guest(self):
        self.process = None
        # The serial log already holds everything the old guest said. Drop it
        # here, so that the next boot waits for a prompt of its own rather than
        # matching one the old guest printed, and a failed boot reports only
        # what the new guest said.
        self.serial_data = bytearray()
        self.command_offset = 0

    def serial_command_text(self, command):
        if isinstance(command, list):
            return " ".join(shlex.quote(str(part)) for part in command)
        if isinstance(command, str):
            return command
        raise CiRunError("serial command must be a string or list")

    def send(self, text):
        if not self.process or not self.process.stdin:
            raise BackendFailure(STATUS_FAILED, "QEMU serial stdin is not available")
        self.process.stdin.write(text.encode("utf-8"))
        self.process.stdin.flush()

    def append_serial(self, chunk):
        self.serial_data.extend(chunk)
        if self.serial_log:
            self.serial_log.write(ensure_text(chunk))
            self.serial_log.flush()

    def read_available(self, timeout_seconds):
        if not self.process or not self.process.stdout:
            return
        ready, _, _ = select.select([self.process.stdout.fileno()], [], [], timeout_seconds)
        if not ready:
            return
        chunk = os.read(self.process.stdout.fileno(), 4096)
        if chunk:
            self.append_serial(chunk)

    def drain_serial(self):
        while self.process and self.process.stdout:
            ready, _, _ = select.select([self.process.stdout.fileno()], [], [], 0)
            if not ready:
                return
            chunk = os.read(self.process.stdout.fileno(), 4096)
            if not chunk:
                return
            self.append_serial(chunk)

    def wait_until(self, predicate, timeout_seconds, description):
        deadline = time.time() + timeout_seconds
        while time.time() < deadline:
            if predicate():
                return
            if self.process.poll() is not None:
                self.drain_serial()
                if predicate():
                    return
                reason = "QEMU exited before {}".format(description)
                raise BackendFailure(STATUS_FAILED, reason)
            self.read_available(min(0.2, max(0.0, deadline - time.time())))
        if predicate():
            return
        raise BackendFailure(STATUS_TIMEOUT, "timed out waiting for {}".format(description))

    def wait_for_prompt(self, offset, timeout_seconds):
        prompt = ensure_text(self.config.get("prompt", "$ ")).encode("utf-8")
        self.wait_until(lambda: prompt in bytes(self.serial_data[offset:]),
                        timeout_seconds, "serial shell prompt")

    def wait_for_marker(self, predicate, timeout_seconds):
        # Like wait_until, but waits for the completion marker rather than a
        # prompt. Nothing is written to the console while waiting: a silent
        # console does not distinguish a marker echo lost on the wire from a
        # test that simply prints nothing for a while, and anything typed
        # during a run is read by the running test rather than by the shell.
        deadline = time.time() + timeout_seconds
        while time.time() < deadline:
            if predicate():
                return
            if self.process.poll() is not None:
                self.drain_serial()
                if predicate():
                    return
                raise BackendFailure(
                    STATUS_FAILED,
                    "QEMU exited before serial command completion marker")
            self.read_available(min(0.2, max(0.0, deadline - time.time())))
        if predicate():
            return
        raise BackendFailure(
            STATUS_TIMEOUT,
            "timed out waiting for serial command completion marker")

    def wait_for_exit(self, timeout_seconds):
        deadline = time.time() + timeout_seconds
        while time.time() < deadline:
            if self.process.poll() is not None:
                self.drain_serial()
                return True
            self.read_available(min(0.2, max(0.0, deadline - time.time())))
        return self.process.poll() is not None

    def sync_to_prompt(self, timeout_seconds):
        # Re-sync to a clean, idle shell prompt before issuing the command.
        # The serial console is shared across tests, and sending into a busy
        # console drops the leading bytes of the command line (seen as a
        # corrupted completion marker), so drain to a fresh prompt first.
        sync_offset = len(self.serial_data)
        self.send("\r")
        self.wait_for_prompt(sync_offset, timeout_seconds)

    def type_command(self, line):
        self.send(line + "\r")

    def run_command(self, command, timeout_seconds):
        """Runs one command on the serial shell, booting the target if needed.

        Returns the command's exit status and the console text it produced,
        from the echoed command line through the completion marker. When this
        raises, the console text since the command started begins at
        self.command_offset, so a caller can still report what the target said.
        """
        self.start()
        self.sync_to_prompt(int(self.config.get("prompt_timeout_seconds", 30)))
        offset = len(self.serial_data)
        self.command_offset = offset
        # Eight hex digits are unique enough within a run, and keep the
        # command line short: the console's line editor scrolls a line
        # wider than the terminal by redrawing it on every keystroke, so
        # each extra character costs another full redraw on the wire.
        marker = "__CI_DONE_{}__".format(uuid.uuid4().hex[:8])
        # The lookahead is what makes the status whole. Bytes arrive as the
        # wire delivers them, and the predicate below runs on every read, so
        # without it a status of 77 that has only got as far as "7" matches and
        # is read as 7. That went unnoticed while every test's contract was
        # zero-or-not; a test that names the status it expects needs all the
        # digits. \D rather than [\r\n] so a console that ends the line some
        # other way still terminates the number. The status can be negative:
        # the kernel console's `k` passes on what the command returned, and
        # `k ut` returns -1 when a test fails, which without the sign would
        # never match and would time the test out instead.
        marker_re = re.compile(
            re.escape(marker).encode("utf-8") + rb"(-?\d+)(?=\D)")
        match_holder = [None]

        def saw_marker():
            match = marker_re.search(bytes(self.serial_data[offset:]))
            if match:
                match_holder[0] = match
                return True
            return False

        # Save the command's exit status in a shell variable, so that the
        # echo cannot clobber it however the line is split.
        rc_var = "__ci_rc"
        self.type_command("{}; {}=$?; echo {}${{{}}}".format(
            self.serial_command_text(command), rc_var, marker, rc_var))
        self.wait_for_marker(saw_marker, timeout_seconds)
        return (int(match_holder[0].group(1)),
                clean_text(bytes(self.serial_data[offset:])))

    def read_kernel_ut_summary(self, output):
        """Returns the command's output once it holds `k ut`'s SUMMARY line.

        The kernel prints the unit tests' results to its own log, which reaches
        the console apart from the shell's output: the completion marker can
        come before the last results and the SUMMARY, and those would never be
        parsed. So read on, for a while, until the SUMMARY is there.
        """
        if KERNEL_UT_SUMMARY_RE.search(output):
            return output

        def saw_summary():
            return KERNEL_UT_SUMMARY_RE.search(
                clean_text(bytes(self.serial_data[self.command_offset:]))) is not None

        try:
            self.wait_for_marker(
                saw_summary, float(self.config.get("kernel_ut_summary_seconds", 30)))
        except BackendFailure as error:
            # The parser fails a run that has no SUMMARY; say why there is none.
            return clean_text(bytes(self.serial_data[self.command_offset:])) + \
                "\n[ci_run] waiting for the SUMMARY: {}\n".format(error.reason)
        return clean_text(bytes(self.serial_data[self.command_offset:]))

    def run_test(self, test):
        stdout_path, stderr_path = test_paths(test, self.logs_dir)
        start = time.time()
        exit_code = None
        self.command_offset = 0
        output = ""
        stderr = ""
        try:
            exit_code, output = self.run_command(
                test["command"], int(test.get("timeout_seconds", 30)))
        except BackendFailure as error:
            if error.status == STATUS_TIMEOUT and self.process:
                # What the guest said last, often where it hung, belongs in
                # this test's own log too.
                try:
                    self.drain_serial()
                except (BackendFailure, OSError):
                    pass
            output = clean_text(bytes(self.serial_data[self.command_offset:])) \
                if self.command_offset else clean_text(bytes(self.serial_data))
            stderr = error.reason + "\n"
            exit_code = 124 if error.status == STATUS_TIMEOUT else exit_code
            # The test's time ends here, not after the guest is killed.
            duration = time.time() - start
            # Only a command that overran costs the guest. A boot that timed out
            # is cached in boot_failure and fails every later test anyway.
            if (error.status == STATUS_TIMEOUT and self.process and
                    self.boot_failure is None and self.may_restart()):
                self.restart_after_timeout()
                stderr += "the guest was killed; the next test boots another\n"
            write_logs(stdout_path, stderr_path, output, stderr)
            return make_result(test, error.status, duration, exit_code, error.reason,
                               stdout_path, stderr_path, self.logs_dir, self.extra_logs())

        if test["parser"] == "zircon_kernel_ut":
            output = self.read_kernel_ut_summary(output)
        status, failure_reason, cases = parse_result(
            test["parser"], exit_code, False, output, test.get("success_string"),
            test.get("expect_exit_code"), test.get("skip_exit_code"))
        write_logs(stdout_path, stderr_path, output, stderr)
        extra = self.extra_logs()
        if cases:
            extra["cases"] = cases
        return make_result(test, status, time.time() - start, exit_code, failure_reason,
                           stdout_path, stderr_path, self.logs_dir, extra)

    def extra_logs(self):
        return {
            "serial_log": os.path.relpath(self.serial_log_path, os.path.dirname(self.logs_dir)),
        }

    def close(self, shutdown=True):
        if not self.process:
            if self.serial_log:
                self.serial_log.close()
            return
        if self.process.poll() is None:
            # A shell busy with a test would only queue the shutdown command,
            # so a guest being replaced after a timeout is killed outright.
            exited = False
            if shutdown:
                shutdown_command = self.serial_command_text(
                    self.config.get("shutdown_command", "dm shutdown"))
                try:
                    self.send("{}\r".format(shutdown_command))
                    exited = self.wait_for_exit(
                        int(self.config.get("qemu_exit_timeout_seconds", 15)))
                except (BackendFailure, OSError, subprocess.SubprocessError):
                    pass
            if not exited:
                self.kill_process_group()
        if self.serial_log:
            self.serial_log.close()

    def kill_process_group(self):
        # The leader is fx's shell; QEMU is a member of its group and may
        # outlive it, so wait for the whole group to go, not just the leader.
        try:
            pgid = os.getpgid(self.process.pid)
        except OSError:
            return
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(pgid, sig)
            except OSError:
                pass
            deadline = time.time() + 5
            while time.time() < deadline:
                try:
                    self.process.wait(timeout=0.1)
                except subprocess.TimeoutExpired:
                    continue
                try:
                    os.killpg(pgid, 0)
                except OSError:
                    return
                time.sleep(0.1)


class VenusSerialBackend(SerialQemuBackend):
    # venus wires its three worlds to TCP serial ports instead of to this
    # process' stdio: QEMU is started with "-serial tcp:localhost:5432{0,1,2}",
    # which makes QEMU the *client* on each port. Interactive runs let
    # run-venus spawn a soc_term server per port; a CI run has no terminal, so
    # this backend binds all three ports itself before launching QEMU and then
    # accepts QEMU's connections.
    #
    # HEE (54320) is serial0, which is the pl011 the Zircon console uses, so it
    # carries the shell that SerialQemuBackend drives. TEE (54321) and REE
    # (54322) are drained to their own log files: nothing reads them, and an
    # unread socket buffer would eventually block QEMU's emulation thread.
    WORLDS = ("hee", "tee", "ree")
    DEFAULT_PORTS = {"hee": 54320, "tee": 54321, "ree": 54322}

    def __init__(self, name, config, fuchsia_dir, logs_dir):
        SerialQemuBackend.__init__(self, name, config, fuchsia_dir, logs_dir)
        ports = config.get("ports", {})
        self.ports = {}
        for world in self.WORLDS:
            self.ports[world] = int(ports.get(world, self.DEFAULT_PORTS[world]))
        prefix = sanitize_id(name)
        self.run_log_path = os.path.join(logs_dir, "{}.run.log".format(prefix))
        self.world_log_paths = {
            "tee": os.path.join(logs_dir, "{}.tee.log".format(prefix)),
            "ree": os.path.join(logs_dir, "{}.ree.log".format(prefix)),
        }
        self.listeners = {}
        self.sockets = {}
        self.closed_worlds = set()
        self.world_logs = {}
        self.run_log = None
        # An fx configuration of the backend's own, as `fx --config` takes, so
        # that it boots another project's build (venus-hee's, say) than the
        # checkout's .config names, without changing that.
        self.fx_config = config.get("fx_config")

    def fx_env(self):
        """Returns the environment for fx, which names fx_config if one is set."""
        if not self.fx_config:
            return None
        path = os.path.join(self.fuchsia_dir, self.fx_config)
        if not os.path.exists(path):
            raise BackendFailure(
                STATUS_FAILED,
                "{} is missing: build its project first, with `fx --config {} set-venus "
                "<project>` and `fx --config {} full-build`".format(
                    self.fx_config, self.fx_config, self.fx_config))
        return dict(os.environ, FUCHSIA_CONFIG=path)

    def run_args(self):
        run_args = [str(arg) for arg in self.config.get("run_args", ["-H"])]
        if "-H" not in run_args:
            run_args.append("-H")
        return run_args

    def bind_ports(self):
        # Bind before QEMU starts so its connect() cannot lose a race with us.
        for world in self.WORLDS:
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                listener.bind(("127.0.0.1", self.ports[world]))
            except OSError as error:
                listener.close()
                raise BackendFailure(
                    STATUS_FAILED,
                    "cannot bind {} serial port {}: {}; an interactive "
                    "fx run-venus leaves a soc_term server on this port, so "
                    "stop it before running CI".format(
                        world, self.ports[world], error))
            listener.listen(1)
            self.listeners[world] = listener

    def accept_ports(self, timeout_seconds):
        deadline = time.time() + timeout_seconds
        while self.listeners:
            remaining = deadline - time.time()
            if remaining <= 0:
                pending = ", ".join(sorted(self.listeners))
                raise BackendFailure(
                    STATUS_TIMEOUT,
                    "timed out waiting for QEMU to connect to the {} serial "
                    "port(s)".format(pending))
            fds = {listener.fileno(): world
                   for world, listener in self.listeners.items()}
            ready, _, _ = select.select(list(fds), [], [], min(0.5, remaining))
            for fd in ready:
                world = fds[fd]
                listener = self.listeners.pop(world)
                connection, _ = listener.accept()
                listener.close()
                self.sockets[world] = connection
            if not ready and self.process.poll() is not None:
                pending = ", ".join(sorted(self.listeners))
                raise BackendFailure(
                    STATUS_FAILED,
                    "run-venus exited before connecting to the {} serial "
                    "port(s)".format(pending))

    def close_listeners(self):
        for world in list(self.listeners):
            try:
                self.listeners.pop(world).close()
            except OSError:
                pass

    def start(self):
        if self.boot_failure:
            raise self.boot_failure
        if self.process:
            return
        boot_timeout = int(self.config.get("boot_timeout_seconds", 600))
        try:
            self.bind_ports()
            self.closed_worlds = set()
            self.serial_log = open(self.serial_log_path, "a", encoding="utf-8")
            for world, path in self.world_log_paths.items():
                self.world_logs[world] = open(path, "a", encoding="utf-8")
            self.run_log = open(self.run_log_path, "a", encoding="utf-8")
            cmd = [self.fx(), "run-venus"] + self.run_args()
            self.process = subprocess.Popen(
                cmd,
                cwd=self.fuchsia_dir,
                env=self.fx_env(),
                stdin=subprocess.PIPE,
                stdout=self.run_log,
                stderr=subprocess.STDOUT,
                preexec_fn=os.setsid)
            self.accept_ports(int(self.config.get("connect_timeout_seconds", 120)))
            self.wait_for_prompt(0, boot_timeout)
            offset = len(self.serial_data)
            self.send("\r")
            self.wait_for_prompt(offset, boot_timeout)
        except (BackendFailure, OSError) as error:
            self.close_listeners()
            if isinstance(error, BackendFailure):
                self.boot_failure = error
            else:
                self.boot_failure = BackendFailure(
                    STATUS_FAILED, "failed to launch venus: {}".format(error))
            raise self.boot_failure

    def send(self, text):
        connection = self.sockets.get("hee")
        if not connection:
            raise BackendFailure(STATUS_FAILED, "HEE serial console is not connected")
        try:
            connection.sendall(text.encode("utf-8"))
        except OSError as error:
            raise BackendFailure(
                STATUS_FAILED, "HEE serial console write failed: {}".format(error))

    def append_world(self, world, chunk):
        log = self.world_logs.get(world)
        if log:
            log.write(ensure_text(chunk))
            log.flush()

    def receive(self, timeout_seconds):
        fds = {connection.fileno(): world
               for world, connection in self.sockets.items()
               if world not in self.closed_worlds}
        if not fds:
            if timeout_seconds > 0:
                time.sleep(timeout_seconds)
            return False
        ready, _, _ = select.select(list(fds), [], [], timeout_seconds)
        if not ready:
            return False
        for fd in ready:
            world = fds[fd]
            try:
                chunk = self.sockets[world].recv(4096)
            except OSError:
                chunk = b""
            if not chunk:
                self.closed_worlds.add(world)
                continue
            if world == "hee":
                self.append_serial(chunk)
            else:
                self.append_world(world, chunk)
        return True

    def read_available(self, timeout_seconds):
        self.receive(max(0.0, timeout_seconds))

    def drain_serial(self):
        while self.receive(0):
            pass

    def extra_logs(self):
        logs_root = os.path.dirname(self.logs_dir)
        extra = SerialQemuBackend.extra_logs(self)
        extra["run_log"] = os.path.relpath(self.run_log_path, logs_root)
        for world, path in sorted(self.world_log_paths.items()):
            extra["{}_log".format(world)] = os.path.relpath(path, logs_root)
        return extra

    def note_in_logs(self, note):
        SerialQemuBackend.note_in_logs(self, note)
        for log in list(self.world_logs.values()) + [self.run_log]:
            if log and not log.closed:
                log.write(note)
                log.flush()

    def close(self, shutdown=True):
        try:
            SerialQemuBackend.close(self, shutdown)
        finally:
            self.close_listeners()
            for world in list(self.sockets):
                try:
                    self.sockets.pop(world).close()
                except OSError:
                    pass
            for world in list(self.world_logs):
                self.world_logs.pop(world).close()
            if self.run_log:
                self.run_log.close()


class VenusUserbootBackend(VenusSerialBackend):
    # Boots venus with a test as the HEE's first user process, as
    # UserbootQemuBackend does with run-zircon: userboot starts the test from
    # the boot filesystem and hands it the root resource, which a program
    # started from the shell does not get, then powers the machine off when it
    # exits. The pager tests need that resource to create BTIs and to drive the
    # kernel's eviction; from the shell those cases return early. run-venus -K
    # puts the arguments on the HEE's command line alone, because QEMU's
    # -append reaches the TEE kernel too. Each test boots its own machine, and
    # its result comes from the HEE console, read until QEMU exits.
    RESTART_ON_TIMEOUT = False

    def __init__(self, name, config, fuchsia_dir, logs_dir):
        VenusSerialBackend.__init__(self, name, config, fuchsia_dir, logs_dir)
        self.test = None

    def run_args(self):
        command = str(self.test["command"]).lstrip("/")
        run_args = VenusSerialBackend.run_args(self)
        run_args += ["-K", "userboot={}".format(command), "-K", "userboot.shutdown"]
        run_args += [str(arg) for arg in self.test.get("run_args", [])]
        return run_args

    def run_test(self, test):
        self.test = test
        prefix = "{}.{}".format(sanitize_id(self.name), test_log_id(test))
        self.serial_log_path = os.path.join(self.logs_dir, "{}.serial.log".format(prefix))
        self.run_log_path = os.path.join(self.logs_dir, "{}.run.log".format(prefix))
        for world in self.world_log_paths:
            self.world_log_paths[world] = os.path.join(
                self.logs_dir, "{}.{}.log".format(prefix, world))
        stdout_path, stderr_path = test_paths(test, self.logs_dir)
        start = time.time()
        timeout_seconds = int(test.get("timeout_seconds", 120))
        exit_code = None
        timed_out = False
        stderr = ""
        try:
            self.bind_ports()
            self.serial_log = open(self.serial_log_path, "w", encoding="utf-8")
            for world, path in self.world_log_paths.items():
                self.world_logs[world] = open(path, "w", encoding="utf-8")
            self.run_log = open(self.run_log_path, "w", encoding="utf-8")
            self.process = subprocess.Popen(
                [self.fx(), "run-venus"] + self.run_args(),
                cwd=self.fuchsia_dir,
                env=self.fx_env(),
                stdin=subprocess.DEVNULL,
                stdout=self.run_log,
                stderr=subprocess.STDOUT,
                preexec_fn=os.setsid)
            self.accept_ports(int(self.config.get("connect_timeout_seconds", 120)))
            if self.wait_for_exit(timeout_seconds - (time.time() - start)):
                exit_code = self.process.returncode
            else:
                timed_out = True
                exit_code = 124
                stderr = "timed out after {} s waiting for QEMU to power off\n".format(
                    timeout_seconds)
        except (BackendFailure, OSError) as error:
            stderr = "{}\n".format(getattr(error, "reason", error))
        finally:
            self.close(shutdown=False)
        output = clean_text(bytes(self.serial_data))
        if stderr and not timed_out and exit_code is None:
            write_logs(stdout_path, stderr_path, output, stderr)
            return make_result(test, STATUS_FAILED, time.time() - start, exit_code,
                               stderr.strip(), stdout_path, stderr_path, self.logs_dir,
                               self.extra_logs())
        status, failure_reason, cases = parse_result(
            test["parser"], exit_code, timed_out, output,
            test.get("success_string"), test.get("expect_exit_code"),
            test.get("skip_exit_code"))
        write_logs(stdout_path, stderr_path, output, stderr)
        extra = self.extra_logs()
        if cases:
            extra["cases"] = cases
        return make_result(test, status, time.time() - start, exit_code, failure_reason,
                           stdout_path, stderr_path, self.logs_dir, extra)


class BoardUserbootLogBackend(object):
    # A venus_userboot test on a lab board. Nothing here boots the board: CI
    # flashes it with an image whose HEE command line carries
    # userboot=<command> userboot.shutdown, holding the board lock, and keeps
    # the board's console from that boot in a file, named by the environment
    # variable "log_env" (it-service board-gate `core`). The test is judged
    # from that file as VenusUserbootBackend judges the QEMU console: only the
    # boot after the last board-flash boot mark counts, it must have started
    # this test's command (the image's command line is fixed when it is
    # built), and the test's parser decides. On the MT8668, userboot.shutdown
    # does not leave the board off: the PMIC powers it off and it powers
    # straight back on, boots the same image and runs the test again, until
    # CI flashes it. So only the first run is judged: from the first time
    # userboot starts the command to the next of the "boot_banners" (lines
    # the firmware of each boot writes straight to the UART, in boot order)
    # or the next start, whichever comes first. The kernel's debuglog, which
    # userboot's lines go through, loses lines, so anything before that first
    # start that only an earlier run prints (a banner seen twice, the success
    # string, userboot's exit line) means the first boot's start was lost, and
    # the test fails. A first run that neither succeeded, exited nor was
    # followed by another boot had not finished when the recording stopped: a
    # timeout. (The MT8668 powers off before the debuglog prints userboot's
    # exit line, so there only a success or the next boot's banners end a run.)
    EXITED = "Process exited."
    BOOT_MARK = "[boardflash-boot]"

    def __init__(self, name, config, logs_dir):
        self.name = name
        self.config = config
        self.logs_dir = logs_dir

    def run_test(self, test):
        prefix = "{}.{}".format(sanitize_id(self.name), test_log_id(test))
        serial_log_path = os.path.join(self.logs_dir, "{}.serial.log".format(prefix))
        stdout_path, stderr_path = test_paths(test, self.logs_dir)
        extra = {"serial_log": os.path.relpath(serial_log_path,
                                               os.path.dirname(self.logs_dir))}
        start = time.time()
        command = str(test["command"]).lstrip("/")
        env_name = self.config.get("log_env", "CI_BOARD_USERBOOT_LOG")
        path = os.environ.get(env_name)
        text, reason = "", None
        if not path:
            reason = "{} is not set: CI keeps the board's userboot console there".format(env_name)
        else:
            try:
                with open(path, "rb") as f:
                    text = clean_text(f.read())
            except OSError as error:
                reason = "cannot read the board's userboot console {}: {}".format(path, error)
        if reason is None:
            mark = text.rfind(self.BOOT_MARK)
            if mark >= 0:
                text = text[mark:]
            started = "process {} started.".format(command)
            banners = self.config.get("boot_banners")
            success = test.get("success_string")
            first = text.find(started)
            finished = False
            if (not isinstance(banners, list) or not banners
                    or not all(isinstance(b, str) and b for b in banners)):
                reason = ("backend {}'s boot_banners must be a non-empty list of strings: "
                          "without them a lost start cannot be told from the first "
                          "run".format(self.name))
            elif not text.strip():
                reason = "the board's userboot console {} is empty".format(path)
            elif first < 0:
                reason = "the board's boot did not start {} under userboot".format(command)
            elif (any(text.count(b, 0, first) > 1 for b in banners)
                  or self.EXITED in text[:first]
                  or (success and success in text[:first])):
                reason = ("the board booted more than once before the first start of {} "
                          "its console shows: a lost start, or a boot that never reached "
                          "userboot".format(command))
            else:
                line = text.rfind("\n", 0, first) + 1
                ends = [i for i in [text.find(started, first + len(started))]
                        + [text.find(b, first) for b in banners] if i >= 0]
                if ends:
                    finished = True
                judged = text[line:min(ends)] if ends else text[line:]
                finished = finished or self.EXITED in judged
        with open(serial_log_path, "w", encoding="utf-8") as f:
            f.write(text)
        if reason is not None:
            write_logs(stdout_path, stderr_path, text, reason + "\n")
            return make_result(test, STATUS_FAILED, time.time() - start, None, reason,
                               stdout_path, stderr_path, self.logs_dir, extra)
        status, failure_reason, cases = parse_result(
            test["parser"], None, False, judged, test.get("success_string"),
            test.get("expect_exit_code"), test.get("skip_exit_code"))
        if status == STATUS_FAILED and not finished:
            status = STATUS_TIMEOUT
            failure_reason = ("the board's first run of {} had not finished when its "
                              "console recording ended ({})".format(command, failure_reason))
        write_logs(stdout_path, stderr_path, judged, "")
        if cases:
            extra["cases"] = cases
        return make_result(test, status, time.time() - start, None, failure_reason,
                           stdout_path, stderr_path, self.logs_dir, extra)


class BoardSerialBackend(SerialQemuBackend):
    """The nebula shell on a lab board's serial console (OT-270).

    The board is not started here: CI flashes and boots it first, holding the
    board lock (infra/board in it-service), and this backend only types into
    the console. "command" reaches the console -- typically
    `ssh <board host> board console --write`, which reads the lock token as
    its first line of stdin; the token comes from the environment variable
    named by "token_env". With "token_env" null there is no lock and no token:
    the UART is on this machine, and "{device}" in "command" stands for the
    port --serial names. Closing detaches; the board is left running.

    The MT8668 console differs from QEMU's in ways the runner has to absorb
    (all found on the board, OT-268):
    - linenoise asks for the cursor position (DSR) before every prompt and
      waits 250 ms for the reply; unanswered, it falls back to 80 columns and
      redraws longer lines on every keystroke. Every query is answered with
      column 250, and a command is typed only at a prompt that got the width.
    - the UART takes input into a 16-byte buffer: typing is paced a byte at
      a time, and Ctrl-U first clears anything a late reply left on the line.
    - with the CPUs idle, output is held until some interrupt arrives, so a
      silent console is poked with a carriage return while a command runs.
    """

    DSR = b"\x1b[6n"
    CPR = "\x1b[1;250R"
    WIDE_MARK = b"\x1b[999C"
    KLOG = re.compile(rb"\(\d\)\[\d+\.\d+\][^\n]*\n")
    LINE_LIMIT = 250

    # CI flashes and boots the board, not this backend, so it cannot replace
    # a board whose console a test has taken.
    RESTART_ON_TIMEOUT = False

    def __init__(self, name, config, fuchsia_dir, logs_dir):
        super().__init__(name, config, fuchsia_dir, logs_dir)
        self.dsr_answered = 0
        self.dsr_scan = b""
        self.console_errors = None

    def take_console_errors(self):
        """What the console command wrote to stderr so far, now in the log too.

        Kept apart from the board's output until then: that ends in a prompt,
        with escape sequences and no newline, wherever the command gives up.
        """
        if not self.console_errors:
            return ""
        self.console_errors.seek(0)
        text = self.console_errors.read().decode("utf-8", errors="replace")
        self.console_errors.close()
        self.console_errors = None
        text = re.sub(r"[^\n\x20-\x7e]", "", clean_text(text))
        if text and self.serial_log:
            self.serial_log.write("\n" + text)
            self.serial_log.flush()
        return text

    def start(self):
        if self.boot_failure:
            raise self.boot_failure
        if self.process:
            return
        command = self.config.get("command")
        if not isinstance(command, list) or not command:
            raise CiRunError("backend {}: command must be a non-empty list".format(self.name))
        if any("{device}" in str(part) for part in command):
            device = self.config.get("device")
            if not device:
                raise CiRunError("backend {}: name the board's serial port with "
                                 "--serial".format(self.name))
            command = [str(part).replace("{device}", device) for part in command]
        token_env = self.config.get("token_env", "BOARD_LOCK_TOKEN")
        token = os.environ.get(token_env) if token_env else None
        if token_env and not token:
            self.boot_failure = BackendFailure(
                STATUS_FAILED, "{} is not set: the board console needs the board lock "
                "token".format(token_env))
            raise self.boot_failure
        self.serial_log = open(self.serial_log_path, "w", encoding="utf-8")
        self.console_errors = tempfile.TemporaryFile()
        try:
            self.process = subprocess.Popen(
                [str(part) for part in command],
                cwd=self.fuchsia_dir,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=self.console_errors,
                preexec_fn=os.setsid)
            if token:
                self.process.stdin.write((token + "\n").encode("ascii"))
                self.process.stdin.flush()
            self.sync_to_prompt(int(self.config.get("boot_timeout_seconds", 600)))
        except (BackendFailure, OSError) as error:
            if isinstance(error, BackendFailure):
                self.boot_failure = error
                if self.process and self.process.poll():
                    # why the console command gave up, e.g. a port in use
                    said = self.take_console_errors().strip().splitlines()
                    if said:
                        self.boot_failure = BackendFailure(
                            error.status, "{}: {}".format(error.reason, said[-1][:300]))
            else:
                self.boot_failure = BackendFailure(
                    STATUS_FAILED, "failed to attach to the board console: {}".format(error))
            raise self.boot_failure

    def send(self, text):
        if not self.process or not self.process.stdin:
            raise BackendFailure(STATUS_FAILED, "board console input is not available")
        try:
            self.process.stdin.write(text.encode("utf-8"))
            self.process.stdin.flush()
        except OSError as error:
            raise BackendFailure(STATUS_FAILED, "board console input failed: {}".format(error))

    def append_serial(self, chunk):
        super().append_serial(chunk)
        # A query can be split across reads; keep a short tail to find it.
        scan = self.dsr_scan + chunk
        count = scan.count(self.DSR)
        if count:
            for _ in range(count):
                self.send(self.CPR)
            self.dsr_answered += count
            scan = scan[scan.rfind(self.DSR) + len(self.DSR):]
        self.dsr_scan = scan[-(len(self.DSR) - 1):]

    def clean(self, data):
        return self.KLOG.sub(b"", data).replace(b"\r", b"")

    def prompt_ready(self, seen):
        """A prompt printed after the last cursor query."""
        tail = self.clean(seen)
        query = tail.rfind(self.DSR)
        prompt = ensure_text(self.config.get("prompt", "$ ")).encode("utf-8")
        return tail.find(prompt, query + len(self.DSR) if query >= 0 else 0) >= 0

    def prompt_wide(self, seen):
        """The last prompt's cycle got the width (linenoise moved to the margin)."""
        tail = self.clean(seen)
        prompt = ensure_text(self.config.get("prompt", "$ ")).encode("utf-8")
        at = tail.rfind(prompt)
        if at < 0:
            return False
        return self.WIDE_MARK in tail[tail.rfind(b"\n", 0, at) + 1:at]

    def sync_to_prompt(self, timeout_seconds):
        """Get to a fresh, wide prompt with nothing queued behind it.

        Each round sends a newline and answers queries (append_serial) until
        the console has been quiet for a moment after a prompt. A round that
        ends without a wide prompt is retried: the newline that starts a round
        can be read as part of a late reply.
        """
        deadline = time.time() + timeout_seconds
        quiet = float(self.config.get("prompt_quiet_seconds", 0.6))
        while time.time() < deadline:
            offset = len(self.serial_data)
            self.send("\r")
            last = time.time()
            size = offset
            while time.time() - last < max(2.0, quiet) and time.time() < deadline:
                if self.process.poll() is not None:
                    self.drain_serial()
                    raise BackendFailure(STATUS_FAILED,
                                         "board console closed before the shell prompt")
                self.read_available(0.1)
                if len(self.serial_data) != size:
                    size = len(self.serial_data)
                    last = time.time()
                    continue
                seen = bytes(self.serial_data[offset:])
                if self.prompt_ready(seen) and time.time() - last >= quiet:
                    if self.prompt_wide(seen):
                        return
                    break
        raise BackendFailure(STATUS_TIMEOUT, "timed out waiting for a board shell prompt")

    def type_command(self, line):
        if len(line) + 2 > self.LINE_LIMIT:  # the prompt takes two columns
            raise BackendFailure(
                STATUS_FAILED, "command line is {} characters; the board console takes "
                "{}".format(len(line), self.LINE_LIMIT - 2))
        gap = float(self.config.get("type_gap_seconds", 0.003))
        for char in "\x15" + line + "\r":
            self.send(char)
            time.sleep(gap)

    def wait_for_marker(self, predicate, timeout_seconds):
        # Unlike QEMU, the board holds output back while its CPUs idle; a
        # carriage return after a few quiet seconds releases it. The running
        # test may read that newline, as it would a keypress.
        poke = float(self.config.get("poke_after_seconds", 3.0))
        deadline = time.time() + timeout_seconds
        last = time.time()
        size = len(self.serial_data)
        while time.time() < deadline:
            if predicate():
                return
            if self.process.poll() is not None:
                self.drain_serial()
                if predicate():
                    return
                raise BackendFailure(
                    STATUS_FAILED, "board console closed before the command completion marker")
            self.read_available(min(0.2, max(0.0, deadline - time.time())))
            if len(self.serial_data) != size:
                size = len(self.serial_data)
                last = time.time()
            elif time.time() - last >= poke:
                self.send("\r")
                last = time.time()
        if predicate():
            return
        raise BackendFailure(STATUS_TIMEOUT,
                             "timed out waiting for serial command completion marker")

    def close(self, shutdown=True):
        # Never asked to replace the board (RESTART_ON_TIMEOUT), so shutdown
        # only matches the signature of the backend it extends.
        if self.process and self.process.poll() is None:
            try:
                self.process.stdin.close()
                self.process.wait(timeout=10)
            except (OSError, subprocess.SubprocessError):
                try:
                    os.killpg(os.getpgid(self.process.pid), signal.SIGTERM)
                    self.process.wait(timeout=5)
                except (OSError, subprocess.SubprocessError):
                    pass
        self.take_console_errors()
        if self.serial_log:
            self.serial_log.close()


class UserbootQemuBackend:
    def __init__(self, name, config, fuchsia_dir, logs_dir):
        self.name = name
        self.config = config
        self.fuchsia_dir = fuchsia_dir
        self.logs_dir = logs_dir
        self.process = None
        self.serial_log_path = None

    def run_zircon(self):
        return os.path.join(self.fuchsia_dir, "zircon", "scripts", "run-zircon")

    def qemu_dir(self):
        return os.path.join(
            self.fuchsia_dir, "buildtools", host_buildtools_platform(), "qemu", "bin")

    def target_arch(self):
        # Boot the kernel that matches the build .config's target arch. The
        # manifest's static "arch" is only a last-resort default: an arm64 tree
        # has no build-x64/zircon.bin, so honoring the target arch is what makes
        # the userboot test boot the arm64 kernel instead of a missing x64 one.
        return config_target_arch(self.fuchsia_dir)

    def build_dir(self):
        build_dir = self.config.get("zircon_build_dir")
        if build_dir:
            return resolve_path(self.fuchsia_dir, build_dir)
        arch = self.target_arch()
        return os.path.join(self.fuchsia_dir, "out", "build-zircon", "build-{}".format(arch))

    def run_args(self, test):
        arch = self.target_arch()
        command = str(test["command"]).lstrip("/")
        args = [
            self.run_zircon(),
            "-a", arch,
            "-o", self.build_dir(),
            "-q", self.qemu_dir(),
            "-c", "userboot={}".format(command),
            "-c", "userboot.shutdown",
        ]
        # KVM (-k) cannot accelerate a foreign-arch guest, so drop it when the
        # target arch differs from the x86 host, matching the ssh/serial paths.
        for arg in drop_kvm_for_foreign_arch(
                [str(arg) for arg in self.config.get("run_args", [])], self.fuchsia_dir):
            args.append(arg)
        for arg in test.get("run_args", []):
            args.append(str(arg))
        return args

    def run_test(self, test):
        stdout_path, stderr_path = test_paths(test, self.logs_dir)
        self.serial_log_path = os.path.join(
            self.logs_dir,
            "{}.{}.serial.log".format(sanitize_id(self.name), test_log_id(test)))
        start = time.time()
        timeout_seconds = int(test.get("timeout_seconds", 120))
        exit_code = None
        timed_out = False
        output = ""
        stderr = ""

        with open(self.serial_log_path, "w", encoding="utf-8") as serial_log:
            try:
                self.process = subprocess.Popen(
                    self.run_args(test),
                    cwd=self.fuchsia_dir,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    preexec_fn=os.setsid)
            except OSError as error:
                stderr = "failed to launch QEMU userboot test: {}\n".format(error)
                write_logs(stdout_path, stderr_path, "", stderr)
                return make_result(test, STATUS_FAILED, time.time() - start, exit_code,
                                   stderr.strip(), stdout_path, stderr_path, self.logs_dir,
                                   self.extra_logs())

            try:
                stdout, _ = self.process.communicate(timeout=timeout_seconds)
                output = ensure_text(stdout)
                serial_log.write(output)
                exit_code = self.process.returncode
            except subprocess.TimeoutExpired as error:
                timed_out = True
                output = ensure_text(error.stdout)
                serial_log.write(output)
                exit_code = 124
                try:
                    os.killpg(os.getpgid(self.process.pid), signal.SIGTERM)
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    os.killpg(os.getpgid(self.process.pid), signal.SIGKILL)
                    self.process.wait(timeout=5)
                except OSError:
                    pass

        status, failure_reason, cases = parse_result(
            test["parser"], exit_code, timed_out, output,
            test.get("success_string"), test.get("expect_exit_code"),
            test.get("skip_exit_code"))
        write_logs(stdout_path, stderr_path, output, stderr)
        extra = self.extra_logs()
        if cases:
            extra["cases"] = cases
        return make_result(test, status, time.time() - start, exit_code, failure_reason,
                           stdout_path, stderr_path, self.logs_dir, extra)

    def extra_logs(self):
        return {
            "serial_log": os.path.relpath(self.serial_log_path, os.path.dirname(self.logs_dir)),
        }


def run_unsupported_test(test, logs_dir):
    stdout_path, stderr_path = test_paths(test, logs_dir)
    message = (
        "backend {} is not implemented; supported backend types are local, qemu_ssh, "
        "qemu_serial, venus_serial, qemu_userboot, venus_userboot, board_serial, and "
        "board_userboot_log\n"
    ).format(test["backend"])
    write_logs(stdout_path, stderr_path, "", message)
    return make_result(test, STATUS_UNSUPPORTED, 0.0, None, message.strip(),
                       stdout_path, stderr_path, logs_dir)


def run_arch_skipped_test(test, logs_dir, target_arch):
    """Skips a test whose required_arch does not include the target arch.

    Guest tests need a nested hypervisor and an arch-matched guest kernel, so
    they declare required_arch (e.g. arm64) and are skipped -- not run and not
    counted as failures -- on other target arches.
    """
    stdout_path, stderr_path = test_paths(test, logs_dir)
    message = "skipped: requires arch {}, target is {}\n".format(
        "/".join(test["required_arch"]), target_arch)
    write_logs(stdout_path, stderr_path, "", message)
    return make_result(test, STATUS_SKIPPED, 0.0, None, message.strip(),
                       stdout_path, stderr_path, logs_dir)


def run_disabled_test(test, logs_dir):
    """Skips a test explicitly disabled in the manifest.

    A disabled test sets "disabled": true with a "disabled_reason". It is
    skipped -- not run and not counted as a failure -- so a known base-infra
    flake does not gate the suite. This is not a retry: the test is not run at
    all. Re-enable it once the underlying flake is fixed.
    """
    stdout_path, stderr_path = test_paths(test, logs_dir)
    reason = test.get("disabled_reason", "disabled in manifest")
    message = "skipped: {}\n".format(reason)
    write_logs(stdout_path, stderr_path, "", message)
    return make_result(test, STATUS_SKIPPED, 0.0, None, message.strip(),
                       stdout_path, stderr_path, logs_dir)


def run_backend_skipped_test(test, logs_dir):
    """Skips a test on a backend its skip_backends names.

    skip_backends maps a backend to why the test does not run there, such as
    one too slow under emulation that runs on the lab board only. It is
    checked after --backend-map, against the backend that would run the test,
    so the same entry is skipped in QEMU and run on the board.
    """
    stdout_path, stderr_path = test_paths(test, logs_dir)
    message = "skipped on {}: {}\n".format(
        test["backend"], test["skip_backends"][test["backend"]])
    write_logs(stdout_path, stderr_path, "", message)
    return make_result(test, STATUS_SKIPPED, 0.0, None, message.strip(),
                       stdout_path, stderr_path, logs_dir)


def run_test_once(manifest, test, fuchsia_dir, logs_dir, qemu_backends, serial_backends):
    backends = manifest["backends"]
    backend_name = test["backend"]
    backend = backends.get(backend_name)
    if backend is None:
        raise CiRunError("test {} uses unknown backend {}".format(test["id"], backend_name))

    backend_type = backend.get("type")
    if backend_type == "local":
        return run_local_test(test, fuchsia_dir, logs_dir)
    if backend_type == "qemu_ssh":
        qemu = qemu_backends.setdefault(
            backend_name, QemuSshBackend(backend_name, backend, fuchsia_dir, logs_dir))
        return qemu.run_test(test)
    if backend_type == "qemu_serial":
        qemu = serial_backends.setdefault(
            backend_name, SerialQemuBackend(backend_name, backend, fuchsia_dir, logs_dir))
        return qemu.run_test(test)
    if backend_type == "venus_serial":
        # Another venus serial backend (venus-hee-serial beside venus-serial)
        # uses the same serial ports, and two QEMUs running at once once cost a
        # console the start of a command, as venus_userboot notes below. Shut
        # the other down; its next test boots it again.
        for name, serial in serial_backends.items():
            if name != backend_name and isinstance(serial, VenusSerialBackend):
                serial.stop()
        qemu = serial_backends.setdefault(
            backend_name, VenusSerialBackend(backend_name, backend, fuchsia_dir, logs_dir))
        return qemu.run_test(test)
    if backend_type == "qemu_userboot":
        qemu = UserbootQemuBackend(backend_name, backend, fuchsia_dir, logs_dir)
        return qemu.run_test(test)
    if backend_type == "venus_userboot":
        # The machine it boots must not run beside the venus the serial tests
        # keep: both use the same serial ports, and with two QEMUs running the
        # serial venus's console once lost the start of the next command typed
        # into it. Shut that venus down; the next serial test boots another.
        for serial in serial_backends.values():
            if isinstance(serial, VenusSerialBackend):
                serial.stop()
        qemu = VenusUserbootBackend(backend_name, backend, fuchsia_dir, logs_dir)
        return qemu.run_test(test)
    if backend_type == "board_serial":
        board = serial_backends.setdefault(
            backend_name, BoardSerialBackend(backend_name, backend, fuchsia_dir, logs_dir))
        return board.run_test(test)
    if backend_type == "board_userboot_log":
        return BoardUserbootLogBackend(backend_name, backend, logs_dir).run_test(test)
    return run_unsupported_test(test, logs_dir)




def run_tests(manifest, tests, fuchsia_dir, out_dir):
    logs_dir = os.path.join(out_dir, "logs")
    # Start from an empty log directory. report.json is rewritten per run, so
    # logs left by an earlier run no longer correspond to it. On a CI agent that
    # reuses its workspace those stale files are misleading: logs named for a
    # retry attempt survive from before retries were removed, which reads as if
    # this run retried a test.
    if os.path.isdir(logs_dir):
        shutil.rmtree(logs_dir)
    ensure_dir(logs_dir)
    target_arch = config_target_arch(fuchsia_dir)
    results = []
    qemu_backends = {}
    serial_backends = {}

    try:
        for test in tests:
            # Skip tests explicitly disabled in the manifest (e.g. a known
            # base-infra flake), before any arch or backend handling.
            if test.get("disabled"):
                results.append(run_disabled_test(test, logs_dir))
                continue
            # Skip tests the manifest keeps off this backend (after any
            # --backend-map), before the backend boots for them.
            if test["backend"] in test["skip_backends"]:
                results.append(run_backend_skipped_test(test, logs_dir))
                continue
            # Skip tests that require a different target arch (e.g. arm64-only
            # guest tests on an x64 target); they are not applicable, not failures.
            required_arch = test.get("required_arch")
            if isinstance(required_arch, str):
                required_arch = [required_arch]
            if required_arch and target_arch not in required_arch:
                results.append(run_arch_skipped_test(test, logs_dir, target_arch))
                continue
            # Each test runs exactly once. Retries are forbidden -- a flaky test
            # must be fixed, not re-run until it passes.
            result = run_test_once(
                manifest, test, fuchsia_dir, logs_dir, qemu_backends, serial_backends)
            results.append(result)
    finally:
        for qemu in serial_backends.values():
            qemu.close()
        for qemu in qemu_backends.values():
            qemu.close()

    return results


def summarize(results):
    summary = {key: 0 for key in
               ("passed", "failed", "skipped", "timeout", "unsupported", "required_failed")}
    summary["total"] = len(results)
    for result in results:
        status = result["status"]
        if status in summary:
            summary[status] += 1
        if (result.get("required", True)
                and status not in (STATUS_PASSED, STATUS_SKIPPED)):
            summary["required_failed"] += 1
    return summary


def artifact_path(path, out_dir):
    return os.path.relpath(path, out_dir)


def artifact_manifest(out_dir, report_path, junit_path):
    artifacts = {
        "report": artifact_path(report_path, out_dir),
        "logs": "logs",
    }
    if junit_path:
        artifacts["junit"] = artifact_path(junit_path, out_dir)
    return artifacts


def junit_metadata_text(result):
    lines = [
        "suite: {}".format(",".join(result.get("suites", [])) or "selected-tests"),
        "test_id: {}".format(result["id"]),
        "backend: {}".format(result["backend"]),
        "parser: {}".format(result["parser"]),
        "command: {}".format(result["command"]),
        "required: {}".format(result["required"]),
        "timeout_seconds: {}".format(result["timeout_seconds"]),
        "duration_seconds: {}".format(result["duration_seconds"]),
        "status: {}".format(result["status"]),
        "exit_code: {}".format(result["exit_code"]),
        "failure_reason: {}".format(result["failure_reason"] or ""),
    ]
    for key in ("stdout", "stderr", "qemu_log", "health_log", "serial_log",
                "run_log", "tee_log", "ree_log"):
        if result.get(key):
            lines.append("{}: {}".format(key, result[key]))
    return "\n".join(lines)


def junit_properties(testcase, result):
    properties = ET.SubElement(testcase, "properties")
    values = {
        "suite": ",".join(result.get("suites", [])),
        "test_id": result["id"],
        "backend": result["backend"],
        "parser": result["parser"],
        "command": result["command"],
        "required": str(result["required"]).lower(),
        "timeout_seconds": str(result["timeout_seconds"]),
        "duration_seconds": str(result["duration_seconds"]),
        "status": result["status"],
        "exit_code": "" if result["exit_code"] is None else str(result["exit_code"]),
        "failure_reason": result["failure_reason"] or "",
    }
    for name in sorted(values):
        ET.SubElement(properties, "property", {
            "name": name,
            "value": values[name],
        })


def write_junit_report(path, report):
    ensure_dir(os.path.dirname(path))
    results = report["tests"]
    failures = sum(1 for result in results if result["status"] == STATUS_FAILED)
    errors = sum(1 for result in results if result["status"] == STATUS_TIMEOUT)
    skipped = sum(1 for result in results if result["status"] in
                  (STATUS_SKIPPED, STATUS_UNSUPPORTED))
    root = ET.Element("testsuites")
    testsuite = ET.SubElement(root, "testsuite", {
        "name": "ci-run",
        "tests": str(len(results)),
        "failures": str(failures),
        "errors": str(errors),
        "skipped": str(skipped),
        "time": "{:.3f}".format(report["duration_seconds"]),
    })
    suite_properties = ET.SubElement(testsuite, "properties")
    ET.SubElement(suite_properties, "property", {
        "name": "selected_suites",
        "value": ",".join(report["selected_suites"]),
    })
    ET.SubElement(suite_properties, "property", {
        "name": "selected_tests",
        "value": ",".join(report["selected_tests"]),
    })
    ET.SubElement(suite_properties, "property", {
        "name": "selected_shard",
        "value": report.get("selected_shard") or "",
    })
    for result in results:
        suites = result.get("suites", [])
        suite_name = suites[0] if suites else "selected-tests"
        testcase = ET.SubElement(testsuite, "testcase", {
            "classname": "ci-run.{}".format(sanitize_id(suite_name)),
            "name": result["id"],
            "time": "{:.3f}".format(result["duration_seconds"]),
        })
        junit_properties(testcase, result)
        if result["status"] == STATUS_FAILED:
            failure = ET.SubElement(testcase, "failure", {
                "message": result["failure_reason"] or "test failed",
                "type": STATUS_FAILED,
            })
            failure.text = junit_metadata_text(result)
        elif result["status"] == STATUS_TIMEOUT:
            error = ET.SubElement(testcase, "error", {
                "message": result["failure_reason"] or "test timed out",
                "type": STATUS_TIMEOUT,
            })
            error.text = junit_metadata_text(result)
        elif result["status"] in (STATUS_SKIPPED, STATUS_UNSUPPORTED):
            skipped = ET.SubElement(testcase, "skipped", {
                "message": result["failure_reason"] or result["status"],
                "type": result["status"],
            })
            skipped.text = junit_metadata_text(result)
        ET.SubElement(testcase, "system-out").text = junit_metadata_text(result)
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def write_report(path, manifest_path, selected_suites, selected_tests, results, start_time,
                 end_time, artifacts, selected_shard):
    summary = summarize(results)
    report = {
        "schema_version": 1,
        "run_id": str(uuid.uuid4()),
        "manifest": os.path.abspath(manifest_path),
        "artifacts": artifacts,
        "started_at_unix": round(start_time, 3),
        "ended_at_unix": round(end_time, 3),
        "duration_seconds": round(end_time - start_time, 3),
        "selected_suites": selected_suites,
        "selected_tests": selected_tests,
        "selected_shard": selected_shard,
        "summary": summary,
        "tests": results,
    }
    with open(path, "w", encoding="utf-8") as output_file:
        json.dump(report, output_file, indent=2, sort_keys=True)
        output_file.write("\n")
    return report


FAILURE_LOG_TAIL_LINES = 40


def print_failure_details(report):
    """Prints the tail of the output of each test that failed or timed out.

    Per-test logs live in the run's output directory, which a CI job may not
    archive, so a failure that does not reproduce locally can be impossible to
    diagnose after the build. Echoing the output into the run's own console
    keeps the evidence with the build that produced it.
    """
    failures = [test for test in report["tests"]
                if test["status"] in (STATUS_FAILED, STATUS_TIMEOUT)]
    if not failures:
        return
    out_dir = os.path.dirname(report["report_path"])
    for test in failures:
        print("")
        print("---- {} ({}) ----".format(test["id"], test["status"]))
        if test.get("failure_reason"):
            print("reason: {}".format(test["failure_reason"]))
        for stream in ("stdout", "stderr"):
            relative_path = test.get(stream)
            if not relative_path:
                continue
            try:
                with open(os.path.join(out_dir, relative_path),
                          "r", encoding="utf-8", errors="replace") as log_file:
                    lines = log_file.read().splitlines()
            except OSError:
                continue
            if not lines:
                continue
            tail = lines[-FAILURE_LOG_TAIL_LINES:]
            print("-- {} (last {} of {} lines) --".format(
                stream, len(tail), len(lines)))
            for line in tail:
                print("  " + line)


def print_summary(report):
    summary = report["summary"]
    print("")
    print("CI summary:")
    for key in ("total", "passed", "failed", "timeout", "unsupported", "required_failed"):
        print("  {:<16} {}".format(key + ":", summary[key]))
    print("  report:           {}".format(report["report_path"]))
    if report.get("junit_path"):
        print("  junit:            {}".format(report["junit_path"]))
    if report.get("discovered_tests_path"):
        print("  discovered:       {}".format(report["discovered_tests_path"]))
    print_failure_details(report)


def parse_args(argv):
    parser = argparse.ArgumentParser(description="Run nebula CI tests.")
    parser.add_argument("--fuchsia-dir", required=True)
    parser.add_argument("--manifest")
    parser.add_argument("--out-dir")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--suite", action="append", default=[])
    parser.add_argument("--test", action="append", default=[])
    parser.add_argument("--shard",
                        help="run one named shard from the selected suite")
    parser.add_argument("--discover-tests", action="store_true",
                        help="discover target tests from built image manifests")
    parser.add_argument("--check-discovered-tests", action="store_true",
                        help="fail preflight when direct target binaries are missing from built manifests")
    parser.add_argument("--write-discovered-tests",
                        help="write discovered target tests to this path relative to <out-dir>")
    parser.add_argument("--junit", action="store_true",
                        help="write JUnit XML to <out-dir>/junit.xml")
    parser.add_argument("--junit-output",
                        help="write JUnit XML to this path relative to <out-dir>")
    parser.add_argument("--backend-map", action="append", default=[], metavar="FROM=TO",
                        help="run the selected tests that use backend FROM on backend TO "
                             "instead, e.g. venus-serial=mt8668-serial to run venus_all "
                             "on the lab board (repeatable)")
    parser.add_argument("--serial", metavar="DEVICE",
                        help="run the selected venus-serial tests on an MT8668 board whose "
                             "UART is this machine's serial port DEVICE, e.g. /dev/ttyUSB0; "
                             "the board must already run the test image (ci-runner.md)")
    return parser.parse_args(argv)


def apply_backend_map(manifest, tests, specs):
    """Retarget tests from one backend to another, both named in the manifest."""
    mapping = {}
    for spec in specs:
        source, sep, target = spec.partition("=")
        if not sep or not source or not target:
            raise CiRunError("--backend-map {!r}: expected FROM=TO".format(spec))
        for name in (source, target):
            if name not in manifest["backends"]:
                raise CiRunError("--backend-map {!r}: unknown backend {}".format(spec, name))
        mapping[source] = target
    for test in tests:
        if test.get("backend") in mapping:
            test["backend"] = mapping[test["backend"]]
    return tests


def apply_serial(manifest, tests, device):
    """--serial DEVICE: the venus-serial tests on the board at DEVICE, no QEMU."""
    if not device:
        raise CiRunError("--serial: the port's name is empty")
    backend = manifest["backends"].get(LOCAL_BOARD_BACKEND)
    if backend is None:
        raise CiRunError("--serial: the manifest has no backend {}".format(LOCAL_BOARD_BACKEND))
    tests = apply_backend_map(
        manifest, tests, ["venus-serial={}".format(LOCAL_BOARD_BACKEND)])
    # A machine with only the board has no QEMU to boot the others in.
    others = [test["id"] for test in tests
              if test["backend"] not in (LOCAL_BOARD_BACKEND, "host")]
    if others:
        raise CiRunError("--serial runs no QEMU, which these tests need: {}; select the "
                         "board's with --shard serial".format(", ".join(others)))
    # A run that never opens the port must not pass for one on the board: host
    # tests alone (the default suite), or board tests that are all skipped.
    board = [test for test in tests if test["backend"] == LOCAL_BOARD_BACKEND]
    if not any(not test.get("disabled") and LOCAL_BOARD_BACKEND not in test["skip_backends"]
               for test in board):
        skipped = "; ".join("{} is skipped: {}".format(
            test["id"], test["skip_backends"].get(LOCAL_BOARD_BACKEND) or
            test.get("disabled_reason") or "disabled") for test in board)
        raise CiRunError("--serial: no selected test runs on the board{}; select them with "
                         "--suite venus_all --shard serial, or --test".format(
                             " ({})".format(skipped) if skipped else ""))
    backend["device"] = device
    return tests


def main(argv):
    args = parse_args(argv)
    fuchsia_dir = os.path.abspath(args.fuchsia_dir)
    manifest_path = resolve_path(fuchsia_dir, args.manifest) if args.manifest else \
        os.path.join(fuchsia_dir, "scripts", "devshell", "ci-manifest.json")
    out_dir = resolve_path(fuchsia_dir, args.out_dir) if args.out_dir else \
        os.path.join(fuchsia_dir, "out", "ci")

    manifest = load_manifest(manifest_path)
    inventory = None
    if args.discover_tests or args.write_discovered_tests or args.check_discovered_tests:
        inventory = discover_target_inventory(fuchsia_dir)

    if args.list:
        mismatches = []
        if inventory is not None:
            manifest_tests = [
                test for test in manifest_tests_by_id(manifest).values()
                if checkable_direct_target_test(test)
            ]
            mismatches = manifest_mismatches(manifest_tests, inventory)
        print_list(manifest, inventory, mismatches)
        return 0

    tests = resolve_selection(manifest, args.suite, args.test, args.shard)
    tests = apply_backend_map(manifest, tests, args.backend_map)
    if args.serial is not None:
        tests = apply_serial(manifest, tests, args.serial)
    # A test tagged with required_arch is only required on those target arches.
    # For example the guest virtualization test needs nested virtualization,
    # which only works on the arm64 EL2 target here, so it is required on arm64
    # but best-effort (non-required) on x64. This can only relax requiredness,
    # never force a test that is already optional to be required.
    target_arch = config_target_arch(fuchsia_dir)
    for test in tests:
        required_arch = test.get("required_arch")
        if required_arch:
            test["required"] = test["required"] and target_arch in required_arch
    mismatches = []
    if inventory is not None:
        mismatches = manifest_mismatches(tests, inventory)
        if args.check_discovered_tests and mismatches:
            mismatch_lines = []
            for mismatch in mismatches:
                source_manifest = mismatch["source_manifest"] or "available build manifests"
                mismatch_lines.append(
                    "{} expects {} which is missing from {}".format(
                        mismatch["test_id"], mismatch["expected_binary"], source_manifest))
            raise CiRunError("preflight manifest mismatch:\n{}".format("\n".join(mismatch_lines)))
    if args.dry_run:
        print_dry_run(tests)
        return 0

    ensure_dir(out_dir)
    start_time = time.time()
    results = run_tests(manifest, tests, fuchsia_dir, out_dir)
    end_time = time.time()
    report_path = os.path.join(out_dir, "report.json")
    discovered_tests_path = None
    if args.write_discovered_tests:
        discovered_tests_path = resolve_output_path(out_dir, args.write_discovered_tests)
    junit_path = None
    if args.junit or args.junit_output:
        junit_path = resolve_output_path(out_dir, args.junit_output or "junit.xml")
    report = write_report(
        report_path,
        manifest_path,
        args.suite,
        args.test,
        results,
        start_time,
        end_time,
        artifact_manifest(out_dir, report_path, junit_path),
        args.shard)
    if discovered_tests_path and inventory is not None:
        write_discovered_tests(discovered_tests_path, inventory, mismatches)
    if junit_path:
        write_junit_report(junit_path, report)
    report["report_path"] = report_path
    if junit_path:
        report["junit_path"] = junit_path
    if discovered_tests_path:
        report["discovered_tests_path"] = discovered_tests_path
    print_summary(report)
    return 1 if report["summary"]["required_failed"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except CiRunError as error:
        print("ci-run: {}".format(error), file=sys.stderr)
        sys.exit(2)

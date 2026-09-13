#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Collects LLVM source-based coverage from nebula's target rust tests.

This tree has no ssh and no netstack, so a profile cannot be copied off the
target the way upstream Fuchsia copies a data sink. The HEE serial console that
`fx ci-run' already drives is the only channel out, so the harvest runs there:
an instrumented test binary writes its merged profile to /tmp/llvm-profile
(std_runtime's exit hook), and /system/bin/profile_dump prints it framed and
base64 encoded for this script to decode.

Per test binary:

    /system/bin/profile_dump --reset
    /system/test/rust/<test> --test-threads=1
    /system/bin/profile_dump

The decoded profiles are merged with llvm-profdata and reported with llvm-cov
against the unstripped binaries under the build directory's obj/. See
//build/config/rust/rust_coverage.md.
"""

import argparse
import base64
import binascii
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
import time

# The CI runner lives alongside this module and owns the serial backend, the
# manifest schema and the console text handling; coverage is one more caller.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ci_run  # noqa: E402  (path is configured above)


PROFILE_BEGIN_RE = re.compile(r"^===PROFILE-BEGIN (\S+) (\d+) ([0-9a-fA-F]{8})===$")
PROFILE_END = "===PROFILE-END==="
PROFILE_NONE = "===PROFILE-NONE==="
BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

TARGET_TEST_DIR = "/system/test/rust"
TARGET_TEST_PREFIX = "test/rust/"
TARGET_PROFILE_DUMP = "/system/bin/profile_dump"

DEFAULT_BACKEND = "venus-serial"
DEFAULT_TEST_ARGS = "--test-threads=1"
# Upstream's ignore list: the prebuilt libstd's own sources, which are reported
# against a rustc build directory that does not exist here.
IGNORE_FILENAME_REGEX = "rust-rust|/rustc/"


class CoverageError(Exception):
    pass


def decode_profiles(text):
    """Pulls the framed profiles out of console text.

    Returns a (profiles, errors) pair, where profiles is a list of
    (name, bytes) and errors is a list of human-readable strings. A frame whose
    length or CRC-32 does not match is an error rather than a profile: the
    console is a lossy channel, and a truncated profile would otherwise read as
    missing coverage.
    """
    profiles = []
    errors = []
    name = None
    expected_length = 0
    expected_crc = 0
    encoded = []
    skipped = 0

    def finish():
        data = None
        try:
            data = base64.b64decode("".join(encoded), validate=True)
        except (binascii.Error, ValueError) as error:
            errors.append("profile {} is not valid base64: {}".format(name, error))
        if data is None:
            return
        if len(data) != expected_length:
            errors.append(
                "profile {} arrived as {} bytes, not the {} it was framed with"
                " ({} console line(s) did not look like base64)".format(
                    name, len(data), expected_length, skipped))
            return
        crc = binascii.crc32(data) & 0xffffffff
        if crc != expected_crc:
            errors.append(
                "profile {} failed its checksum: {:08x}, not the {:08x} it was"
                " framed with".format(name, crc, expected_crc))
            return
        profiles.append((name, data))

    for raw_line in ci_run.clean_text(text).split("\n"):
        line = ci_run.strip_log_prefix(raw_line)
        if not line:
            continue
        begin = PROFILE_BEGIN_RE.match(line)
        if begin:
            if name is not None:
                errors.append(
                    "profile {} was cut short by the start of {}".format(name, begin.group(1)))
            name = begin.group(1)
            expected_length = int(begin.group(2))
            expected_crc = int(begin.group(3), 16)
            encoded = []
            skipped = 0
            continue
        if name is None:
            continue
        if line == PROFILE_END:
            finish()
            name = None
            continue
        if BASE64_RE.match(line):
            encoded.append(line)
        else:
            # Kernel and driver messages share this console, so a line that is
            # not base64 is dropped rather than fed to the decoder; the length
            # and CRC checks are what decide whether anything was lost.
            skipped += 1

    if name is not None:
        errors.append("profile {} never reached its {} frame".format(name, PROFILE_END))
    return profiles, errors


def packaged_tests(build_dir):
    """Names of the rust test binaries packaged under /system/test/rust."""
    manifest = os.path.join(build_dir, "system.manifest")
    names = []
    try:
        with open(manifest, "r", encoding="utf-8") as manifest_file:
            for line in manifest_file:
                target = line.split("=", 1)[0].strip()
                if target.startswith(TARGET_TEST_PREFIX):
                    names.append(target[len(TARGET_TEST_PREFIX):])
    except OSError as error:
        raise CoverageError("cannot read {}: {}".format(manifest, error))
    return sorted(set(names))


def is_elf(path):
    try:
        with open(path, "rb") as binary:
            return binary.read(4) == b"\x7fELF"
    except OSError:
        return False


def find_unstripped(build_dir, names):
    """Maps each test name to the unstripped binary the build left in obj/.

    llvm-cov reads the coverage mapping out of the binary itself, so it needs
    the one the linker produced rather than the stripped copy that is packaged.
    """
    wanted = set(names)
    found = {}
    obj_dir = os.path.join(build_dir, "obj")
    for root, _, files in os.walk(obj_dir):
        for entry in files:
            if entry in wanted and entry not in found:
                path = os.path.join(root, entry)
                if is_elf(path):
                    found[entry] = path
        if len(found) == len(wanted):
            break
    missing = sorted(wanted - set(found))
    if missing:
        raise CoverageError(
            "no unstripped binary under {} for: {}".format(obj_dir, ", ".join(missing)))
    return found


def llvm_tool(fuchsia_dir, package, tool):
    path = os.path.join(fuchsia_dir, "buildtools", ci_run.host_buildtools_platform(),
                        package, "bin", tool)
    if not os.path.exists(path):
        raise CoverageError("{} is missing; expected it at {}".format(tool, path))
    return path


def make_backend(fuchsia_dir, manifest_path, backend_name, logs_dir):
    manifest = ci_run.load_manifest(manifest_path)
    config = manifest["backends"].get(backend_name)
    if config is None:
        raise CoverageError("manifest {} has no backend {}".format(manifest_path, backend_name))
    if config.get("type") != "venus_serial":
        raise CoverageError(
            "backend {} is of type {}; coverage needs a venus_serial backend".format(
                backend_name, config.get("type")))
    return ci_run.VenusSerialBackend(backend_name, config, fuchsia_dir, logs_dir)


def run_target_command(backend, command, timeout_seconds):
    try:
        return backend.run_command(command, timeout_seconds)
    except ci_run.BackendFailure as error:
        raise CoverageError("{}: {}".format(ci_run.command_to_display(command), error.reason))


def harvest(backend, name, args, profraw_dir, logs_dir):
    """Runs one test binary on the target and writes the profiles it left.

    Returns the (test exit status, list of profraw paths) pair.
    """
    exit_code, output = run_target_command(
        backend, [TARGET_PROFILE_DUMP, "--reset"], args.command_timeout)
    if exit_code != 0:
        raise CoverageError(
            "{} --reset exited {}; the image must be built with rust_coverage=true"
            " for the target to carry it\n{}".format(TARGET_PROFILE_DUMP, exit_code, output))

    command = [posixpath.join(TARGET_TEST_DIR, name)] + shlex.split(args.test_args)
    started = time.time()
    test_exit, test_output = run_target_command(backend, command, args.timeout)
    elapsed = time.time() - started
    log_path = os.path.join(logs_dir, "{}.log".format(name))
    with open(log_path, "w", encoding="utf-8") as log_file:
        log_file.write(test_output)
    print("  test exited {} after {:.0f}s; console output in {}".format(
        test_exit, elapsed, log_path))

    dump_exit, dump_output = run_target_command(backend, TARGET_PROFILE_DUMP, args.dump_timeout)
    if dump_exit != 0:
        raise CoverageError("{} exited {} for {}".format(TARGET_PROFILE_DUMP, dump_exit, name))
    if PROFILE_NONE in dump_output:
        raise CoverageError(
            "{} left no profile in /tmp/llvm-profile; the binary is probably not"
            " instrumented".format(name))

    profiles, errors = decode_profiles(dump_output)
    if errors:
        raise CoverageError("{}: {}".format(name, "; ".join(errors)))
    if not profiles:
        raise CoverageError("{} produced no profile frame on the console".format(name))

    paths = []
    for profile_name, data in profiles:
        path = os.path.join(profraw_dir, "{}.{}".format(name, profile_name))
        with open(path, "wb") as profile_file:
            profile_file.write(data)
        paths.append(path)
    print("  collected {} profile(s), {} bytes".format(
        len(paths), sum(len(data) for _, data in profiles)))
    return test_exit, paths


def run_host_tool(command):
    completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    output = ci_run.ensure_text(completed.stdout)
    if completed.returncode != 0:
        raise CoverageError("{} exited {}\n{}".format(
            ci_run.command_to_display(command), completed.returncode, output))
    return output


def report(args, fuchsia_dir, name, binary, profraws, out_dir):
    """Merges one test's profiles and prints its llvm-cov report."""
    profdata = os.path.join(out_dir, "{}.profdata".format(name))
    run_host_tool([llvm_tool(fuchsia_dir, "rust-modern", "llvm-profdata"),
                   "merge", "-sparse", "-o", profdata] + profraws)
    llvm_cov = llvm_tool(fuchsia_dir, "clang-modern", "llvm-cov")
    text = run_host_tool([llvm_cov, "report", "-object", binary,
                          "-instr-profile", profdata,
                          "-ignore-filename-regex={}".format(IGNORE_FILENAME_REGEX)])
    print(text.rstrip())
    if args.html:
        html_dir = os.path.join(args.html, name)
        run_host_tool([llvm_cov, "show", "-format=html", "-output-dir", html_dir,
                       "-object", binary, "-instr-profile", profdata,
                       "-ignore-filename-regex={}".format(IGNORE_FILENAME_REGEX)])
        print("  html report in {}".format(html_dir))
    return profdata


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Collect rust coverage from target tests over the HEE serial console.")
    parser.add_argument("tests", nargs="*", help="test binaries under /system/test/rust")
    parser.add_argument("--fuchsia-dir", required=True, help="checkout root")
    parser.add_argument("--build-dir", required=True, help="instrumented build directory")
    parser.add_argument("--manifest", default=None, help="CI manifest holding the backend config")
    parser.add_argument("--backend", default=DEFAULT_BACKEND, help="backend name in the manifest")
    parser.add_argument("--output-dir", default=None,
                        help="where profiles and reports are written"
                             " (default <build-dir>/coverage)")
    parser.add_argument("--html", default=None, help="also write an HTML report tree here")
    parser.add_argument("--test-args", default=DEFAULT_TEST_ARGS,
                        help="arguments passed to each test binary")
    parser.add_argument("--timeout", type=int, default=3600,
                        help="seconds allowed for one test binary")
    parser.add_argument("--dump-timeout", type=int, default=900,
                        help="seconds allowed for one profile_dump transfer")
    parser.add_argument("--command-timeout", type=int, default=60,
                        help="seconds allowed for a short target command")
    parser.add_argument("--list", action="store_true",
                        help="list the packaged rust tests and exit")
    return parser.parse_args(argv)


def main(argv):
    args = parse_args(argv)
    fuchsia_dir = os.path.abspath(args.fuchsia_dir)
    build_dir = ci_run.resolve_path(fuchsia_dir, args.build_dir)
    manifest_path = args.manifest or os.path.join(
        fuchsia_dir, "scripts", "devshell", "ci-manifest.json")

    available = packaged_tests(build_dir)
    if args.list:
        for name in available:
            print(name)
        return 0
    if not args.tests:
        raise CoverageError(
            "no test named; `fx coverage --list' shows what this image carries")
    unknown = [name for name in args.tests if name not in available]
    if unknown:
        raise CoverageError("{} is not packaged under {} in this build".format(
            ", ".join(unknown), TARGET_TEST_DIR))

    binaries = find_unstripped(build_dir, args.tests)

    out_dir = args.output_dir or os.path.join(build_dir, "coverage")
    profraw_dir = os.path.join(out_dir, "profraw")
    logs_dir = os.path.join(out_dir, "logs")
    # Start from empty directories: profiles left by an earlier run would be
    # merged into this one and report coverage that this run did not produce.
    for directory in (profraw_dir, logs_dir):
        if os.path.isdir(directory):
            shutil.rmtree(directory)
        ci_run.ensure_dir(directory)

    backend = make_backend(fuchsia_dir, manifest_path, args.backend, logs_dir)
    failures = []
    failed_tests = []
    collected = {}
    try:
        for name in args.tests:
            print("{}:".format(name))
            try:
                test_exit, profraws = harvest(backend, name, args, profraw_dir, logs_dir)
            except CoverageError as error:
                failures.append(str(error))
                print("  {}".format(error), file=sys.stderr)
                continue
            if test_exit != 0:
                failed_tests.append(name)
            collected[name] = profraws
    finally:
        backend.close()

    for name, profraws in collected.items():
        print("\n{}:".format(name))
        try:
            report(args, fuchsia_dir, name, binaries[name], profraws, out_dir)
        except CoverageError as error:
            failures.append(str(error))
            print("  {}".format(error), file=sys.stderr)

    print("\nprofiles and reports in {}".format(out_dir))
    if failures:
        print("coverage failed for {} of {} test(s)".format(
            len(failures), len(args.tests)), file=sys.stderr)
        return 1
    if failed_tests:
        # The coverage is real either way, so it is reported above; the exit
        # status still has to say that the tests themselves did not pass.
        print("tests failed: {}".format(", ".join(failed_tests)), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (CoverageError, ci_run.CiRunError) as top_level_error:
        print("fx coverage: {}".format(top_level_error), file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)

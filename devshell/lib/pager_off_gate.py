#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Builds the kernel without the user pager and checks what it contains.

The pager is meant to be switchable off at build time, and the kernel built
without it is meant to behave as it did before the pager port. Here that
kernel is the venus-hee Zircon project, which ships; the CI image builds
venus-ci, which has the pager, so nothing else would notice the venus-hee
kernel breaking. This gate builds venus-hee's kernel, in both the debug and the
release variants the build produces, apart from the CI build and checks each:

  - it compiles, which also checks vm_page's pre-pager layout: page.h pins its
    size and field offsets with static_asserts when WITH_USER_PAGER is off;
  - its configuration does not define WITH_USER_PAGER, while venus-ci's does,
    so the check cannot pass by looking at the wrong build;
  - it has none of the pager dispatcher, evictor or scanner, while every
    zx_pager_* entry point of syscalls.abigen stays as a stub.

A Zircon whose venus-ci has no user pager either (GRT's, or one from before
the pager port) has nothing to switch off, so the gate skips (exit 77).

Only the kernel is built, with the make variables fx full-build uses, against
the host tools the CI build already made; the rest of the project is not
rebuilt. It builds under out/pager-off-gate/, never into the build directory
a venus-hee product build uses, and keeps the full build log there.

It does not boot the kernel. The 2018 tree's gate runs core-tests and the
kernel unit tests on it as well; booting venus-hee here needs the full venus
image, which this CI line does not build.

Run from the nebula checkout, after fx full-build:
  python3 scripts/devshell/lib/pager_off_gate.py [--skip-build]
"""

import argparse
import os
import re
import subprocess
import sys

PROJECT = "venus-hee"
REFERENCE_PROJECT = "venus-ci"
# The two variants fx full-build makes: build-zircon.sh, and build-zircon.sh -r.
VARIANTS = {
    "debug": ("build-zircon", {}),
    "release": ("build-zircon-release",
                {"NBL_IS_RELEASE": "1", "DEBUG": "0", "ENABLE_BUILD_SYMBOL_TABLE": "0",
                 "NDEBUG": "1"}),
}
LOG_DIR = os.path.join("out", "pager-off-gate")
NM = os.path.join("buildtools", "linux-x64", "clang", "bin", "llvm-nm")
SKIP = 77
# Symbols that only the user pager brings into the kernel: a class prefix
# matches any member, anything else is a whole function name.
PAGER_ONLY = ("PagerDispatcher::", "PagerProxy::", "Evictor::", "PageQueues::StartThreads",
              "scanner_do_zero_scan", "scanner_init_func")
# The pager's entry points, which stay as stubs without it.
ABIGEN = os.path.join("zircon", "system", "public", "zircon", "syscalls.abigen")


def log(message):
    print("[pager-off] {}".format(message), flush=True)


def fail(message):
    log("FAIL: " + message)
    sys.exit(1)


def skip(message):
    log("SKIP: " + message)
    sys.exit(SKIP)


def config_value(name, default):
    """A variable from the build's config, as fx full-build reads it."""
    try:
        with open(os.environ.get("FUCHSIA_CONFIG", ".config")) as f:
            for line in f:
                match = re.match(r"\s*{}='?([^'\n]*)'?\s*$".format(name), line)
                if match:
                    return match.group(1)
    except OSError:
        pass
    return os.environ.get(name, default)


def pager_stubs():
    with open(ABIGEN) as f:
        names = re.findall(r"^syscall (pager_\w+)", f.read(), re.MULTILINE)
    if not names:
        fail("{} declares no pager_* syscall".format(ABIGEN))
    return ["sys_" + name for name in names]


def build_kernel(variant):
    root, env_overrides = VARIANTS[variant]
    # The CI build's host tools, and a build root of the gate's own: the
    # venus-ci configuration's ASan and syzkaller settings must not reach the
    # objects of a venus-hee product build.
    tools = os.path.join(os.getcwd(), "out", root, "tools")
    buildroot = os.path.join(os.getcwd(), LOG_DIR, root)
    if not os.path.isdir(tools):
        fail("{} is missing; run fx full-build first, whose host tools this build "
             "uses".format(tools))
    # As fx full-build: USE_CLANG=true, the configured WITH_SYZKALLER, and the
    # kernel's USE_ASAN only when the variant asks for ASan and this is not a
    # release build.
    asan = '"asan"' in config_value("FUCHSIA_VARIANT", "") and variant == "debug"
    command = ["make", "--no-print-directory", "-C", "zircon", "-j", str(os.cpu_count() or 8),
               "DEBUG_BUILDROOT=../../zircon", "BUILDROOT=" + buildroot, "TOOLS=" + tools,
               "PROJECT=" + PROJECT, "BUILDDIR_SUFFIX=", "USE_CLANG=true",
               "WITH_SYZKALLER=" + config_value("WITH_SYZKALLER", "0"),
               "USE_ASAN=" + ("true" if asan else "false"), "kernel"]
    env = dict(os.environ, **env_overrides)
    os.makedirs(LOG_DIR, exist_ok=True)
    log_path = os.path.join(LOG_DIR, "build-{}.log".format(variant))
    log("building the {} {} kernel (log: {})".format(variant, PROJECT, log_path))
    with open(log_path, "w") as log_file:
        log_file.write("$ {}\n".format(" ".join(command)))
        log_file.flush()
        result = subprocess.run(command, env=env, stdout=log_file, stderr=subprocess.STDOUT)
    if result.returncode != 0:
        with open(log_path, errors="replace") as f:
            errors = [line.rstrip() for line in f if "error:" in line]
        for line in errors[:40] or ["(no compiler error line; see the log)"]:
            print(line, flush=True)
        fail("the {} {} kernel does not build (exit {}); full log in {}".format(
            variant, PROJECT, result.returncode, log_path))


def build_dir(variant, project):
    root = LOG_DIR if project == PROJECT else "out"
    return os.path.join(root, VARIANTS[variant][0], "build-" + project)


def defines_user_pager(variant, project):
    path = os.path.join(build_dir(variant, project), "config-global.h")
    if not os.path.exists(path):
        fail("{} is missing; build the {} kernel first".format(path, project))
    with open(path) as f:
        return any(line.split()[:2] == ["#define", "WITH_USER_PAGER"] for line in f)


def symbols(variant, project):
    """The demangled names of the kernel's functions and objects."""
    elf = os.path.join(build_dir(variant, project), "zircon.elf")
    if not os.path.exists(elf):
        fail("{} is missing; build the {} kernel first".format(elf, project))
    result = subprocess.run([NM, "-C", elf], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, universal_newlines=True)
    if result.returncode != 0:
        fail("llvm-nm failed on {}:\n{}".format(elf, result.stdout[-2000:]))
    names = set()
    for line in result.stdout.splitlines():
        # "<address> <type> <name>"; an undefined symbol has no address and
        # is only a reference, so it does not count.
        fields = line.split(None, 2) if line[:1] != " " else []
        if len(fields) == 3:
            # Drop the parameter list C++ names carry.
            names.add(fields[2].split("(", 1)[0])
    return names


def has(table, symbol):
    if symbol.endswith("::"):
        return any(name.startswith(symbol) for name in table)
    return symbol in table


def check(variant):
    if defines_user_pager(variant, PROJECT):
        fail("the {} {} build defines WITH_USER_PAGER".format(variant, PROJECT))

    table = symbols(variant, PROJECT)
    present = [s for s in PAGER_ONLY if has(table, s)]
    if present:
        fail("the {} {} kernel contains pager-only code: {}".format(
            variant, PROJECT, ", ".join(present)))
    missing = [s for s in pager_stubs() if not has(table, s)]
    if missing:
        fail("the {} {} kernel lacks the stub entry points {}".format(
            variant, PROJECT, ", ".join(missing)))
    reference = symbols(variant, REFERENCE_PROJECT)
    absent = [s for s in PAGER_ONLY if not has(reference, s)]
    if absent:
        fail("the {} {} kernel lacks {}, so this gate cannot tell the two apart".format(
            variant, REFERENCE_PROJECT, ", ".join(absent)))
    log("{} {}: no WITH_USER_PAGER, no pager-only code, every zx_pager_* "
        "stub".format(variant, PROJECT))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--skip-build", action="store_true",
                        help="check the existing builds instead of building")
    args = parser.parse_args()

    os.chdir(os.environ.get("FUCHSIA_DIR", os.getcwd()))

    # The CI build made venus-ci in both variants; without it, or without the
    # pager in it, there is nothing to switch off.
    for variant in VARIANTS:
        config = os.path.join(build_dir(variant, REFERENCE_PROJECT), "config-global.h")
        if not os.path.exists(config):
            skip("{} is missing: this build has no {} kernel to compare with".format(
                config, REFERENCE_PROJECT))
        if not defines_user_pager(variant, REFERENCE_PROJECT):
            skip("the {} {} build does not define WITH_USER_PAGER: this Zircon has no "
                 "user pager to build without".format(variant, REFERENCE_PROJECT))
    for variant in VARIANTS:
        if not args.skip_build:
            build_kernel(variant)
        check(variant)
    log("PASS")


if __name__ == "__main__":
    main()

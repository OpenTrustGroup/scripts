#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Check every zx_* call the compiler emitted against this tree's kernel ABI.

zx_abi_check.py compares Rust source declarations with syscalls.abigen. This
check compares what the compiler actually emitted instead: the LLVM IR
`declare` of every zx_* symbol that a Rust object really imports. A wrong
declaration that nothing calls never reaches the IR, and every one that is
called does, whatever crate, macro or prebuilt library it comes from.

The kernel side is generated from this tree's own syscalls.abigen: abigen
writes the C prototypes and clang-modern lowers them to IR for the target, so
both sides are compared in the same form, type by type, return value included.

The Rust side is the bitcode the objects carry:

  - prebuilt sysroot rlibs and modern rlibs embed it in an .llvmbc section;
  - rlibs built by the 2018 toolchain keep it in .bc.z members;
  - binaries and 2018 unit-test harnesses have no rlib, so the build keeps
    the bitcode of each codegen unit in <output>.abi (-C save-temps);
  - the std_runtime object has no rlib either, and gets <output>.bc.

A prebuilt object without bitcode (compiler-rt's C in compiler_builtins and
profiler_builtins) passes only while no linked binary of its toolchain
imports any of the zx_* symbols it imports.

The 2018 toolchain's bitcode is LLVM 6 and the modern rustc's is LLVM 23;
clang-modern reads both.

A symbol a modern Rust link wraps (-Wl,--wrap at the link sites) is compared
with the __wrap_ definition instead of the kernel, and the wrapper's own
__real_ call is compared with the kernel. A symbol the kernel does not export
must be defined by a provider whose bitcode is available.

There are no exceptions: any mismatch of any severity, any unchecked object or
binary, or any error makes the exit status 1. --report-only prints the same
and exits 0. The build directory defaults to $FUCHSIA_BUILD_DIR.
"""

import argparse
import collections
import concurrent.futures
import hashlib
import os
import re
import struct
import subprocess
import sys
import tempfile
import zlib

SHT_SYMTAB = 2
SHT_DYNSYM = 11

ABIGEN = "zircon/system/public/zircon/syscalls.abigen"
ABIGEN_TOOL = "out/build-zircon/tools/abigen"
PUBLIC_INCLUDE = "zircon/system/public"
PROCESS_HEADER = "zircon/process.h"
CLANG = "buildtools/linux-x64/clang-modern/bin/clang"
RUST_MODERN = ["buildtools/linux-x64/rust-modern", "buildtools/.modern/rust-modern"]
# The 2018 toolchain, which builds the cargo crates and their binaries.
RUST_2018 = "buildtools/linux-x64/rust"
LINK_SITES = ["build/rust/rustc_binary.gni", "build/rust/rustc_library.gni"]
COVERAGE_CONFIG = "build/config/rust/BUILD.gn"
TRIPLES = {"arm64": "aarch64-unknown-fuchsia", "x64": "x86_64-unknown-fuchsia"}
# Prebuilt rlibs linked only into coverage-instrumented binaries, whose links
# add the coverage wraps.
COVERAGE_RLIBS = ("libprofiler_builtins",)

# Severity of each kind of disagreement, most severe first.
SEVERITY = ["fatal", "high", "medium", "low"]


def run(cmd, **kwargs):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True,
                          **kwargs)


# IR parsing.

ATTR_CALL = re.compile(r"\b[a-z_]+\((?:[^()]|\([^()]*\))*\)")
TYPE_TOKEN = re.compile(r"^(ptr|void|half|float|double|i\d+|%[\w.\"$-]+|\.\.\.)$")


def split_top_level(text):
    parts, depth, cur = [], 0, ""
    for ch in text:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def ir_type(text):
    """The first IR type in a parameter or return slot, attributes dropped."""
    text = ATTR_CALL.sub(" ", text)
    text = re.sub(r"\balign\s+\d+", " ", text).strip()
    if text[:1] in "{[<":
        close = {"{": "}", "[": "]", "<": ">"}[text[0]]
        depth = 0
        for i, ch in enumerate(text):
            depth += {text[0]: 1, close: -1}.get(ch, 0)
            if not depth:
                return " ".join(text[:i + 1].split())
    for token in text.split():
        if TYPE_TOKEN.match(token):
            return token
    return "?"


def ir_return_type(text):
    text = ATTR_CALL.sub(" ", text)
    found = [t for t in text.split() if TYPE_TOKEN.match(t)]
    return found[-1] if found else "?"


def parse_ir_functions(ir):
    """Yield (kind, name, (return type, parameter types)) for each declare and define."""
    for line in ir.splitlines():
        if not line.startswith(("declare ", "define ")):
            continue
        at = re.search(r'@("(?:[^"\\]|\\.)*"|[\w.$-]+)\(', line)
        if not at:
            continue
        name = at.group(1).strip('"')
        i, depth = at.end(), 1
        while depth and i < len(line):
            depth += {"(": 1, ")": -1}.get(line[i], 0)
            i += 1
        params = tuple(ir_type(p) for p in split_top_level(line[at.end():i - 1]))
        kind = line.split(None, 1)[0]
        yield kind, name, (ir_return_type(line[len(kind):at.start()]), params)


def format_sig(name, sig):
    return "%s %s(%s)" % (sig[0], name, ", ".join(sig[1]))


# Symbol tables.

def canonical_symbol(name):
    """The zx_ name of the syscall a link name stands for, or None.

    The prefixes stack: a wrap of the vDSO's _zx_ alias calls __real__zx_*.
    Callers test the result only; the name a call binds to is the link name
    without __real_ (zx_X or _zx_X), which is what the kernel model is keyed by.
    """
    if name.startswith("__real_"):
        name = name[len("__real_"):]
    if name.startswith("_zx_"):
        name = name[1:]
    return name if name.startswith("zx_") else None


def ar_members(data):
    """Yield (name, bytes) for each member of a System V / GNU ar archive."""
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    pos, longnames = 8, b""
    while pos + 60 <= len(data):
        header = data[pos:pos + 60]
        name = header[:16].decode("ascii", "replace").rstrip()
        size = int(header[48:58].decode("ascii").strip())
        body = data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
        if name == "//":
            longnames = body
            continue
        if name.startswith("/") and name[1:].isdigit():
            start = int(name[1:])
            name = longnames[start:longnames.index(b"/\n", start)].decode()
        yield name.rstrip("/"), body


def elf_undefined_symbols(obj, symtab_types=(2,)):
    """Return the undefined symbol names of a 64-bit little-endian ELF object.

    symtab_types selects the symbol tables read: SHT_SYMTAB (2) by default, and
    SHT_DYNSYM (11) for a linked file's dynamic imports.
    """
    if obj[:4] != b"\x7fELF" or obj[4] != 2 or obj[5] != 1:
        return set()
    shoff, = struct.unpack_from("<Q", obj, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", obj, 0x3A)
    sections = []
    for i in range(shnum):
        off = shoff + i * shentsize
        _, sh_type, _, _, sh_offset, sh_size, sh_link, _, _, sh_entsize = struct.unpack_from(
            "<IIQQQQIIQQ", obj, off)
        sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))
    names = set()
    for sh_type, offset, size, link, entsize in sections:
        if sh_type not in symtab_types or not entsize:
            continue
        str_off = sections[link][1]
        for k in range(size // entsize):
            st_name, _, _, st_shndx = struct.unpack_from("<IBBH", obj, offset + k * entsize)
            if st_shndx != 0 or not st_name:  # SHN_UNDEF, named
                continue
            end = obj.index(b"\0", str_off + st_name)
            names.add(obj[str_off + st_name:end].decode("ascii", "replace"))
    return names


# Bitcode extraction.

def elf_section(obj, wanted):
    if obj[:4] != b"\x7fELF" or obj[4] != 2 or obj[5] != 1:
        return None
    shoff, = struct.unpack_from("<Q", obj, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", obj, 0x3A)
    headers = [struct.unpack_from("<IIQQQQIIQQ", obj, shoff + i * shentsize)
               for i in range(shnum)]
    strtab = headers[shstrndx][4]
    for h in headers:
        end = obj.index(b"\0", strtab + h[0])
        if obj[strtab + h[0]:end] == wanted:
            return obj[h[4]:h[4] + h[5]]
    return None


def rust_object_bitcode(data):
    """Inflate a 2018-toolchain .bc.z member (RUST_OBJECT container)."""
    if not data.startswith(b"RUST_OBJECT"):
        return None
    pos = 11
    version, = struct.unpack_from("<I", data, pos)
    pos += 4
    if version >= 2:
        ident, = struct.unpack_from("<I", data, pos)
        pos += 4 + ident
    size, = struct.unpack_from("<Q", data, pos)
    pos += 8
    return zlib.decompress(data[pos:pos + size], -15)


Unit = collections.namedtuple("Unit", "label toolchain imports bitcode coverage")


def archive_units(path, label, coverage=False, toolchain=None, prebuilt=False):
    """One unit per object in an rlib or Rust staticlib that imports a zx_* symbol.

    In-tree C objects compile against this tree's own headers and are skipped.
    A prebuilt rlib's C objects (compiler-rt) were compiled against the
    toolchain's headers instead, so with prebuilt set every object counts.
    """
    with open(path, "rb") as f:
        data = f.read()
    members = dict(ar_members(data))
    for name, body in members.items():
        # rustc names every codegen unit *.rcgu.o; anything else is C.
        if not name.endswith(".o") or not (prebuilt or name.endswith(".rcgu.o")):
            continue
        imports = {s for s in elf_undefined_symbols(body) if canonical_symbol(s)}
        if not imports:
            continue
        bitcode, built_by = elf_section(body, b".llvmbc"), "modern"
        if bitcode is None:
            old = members.get(name[:-2] + ".bc.z")
            bitcode, built_by = (rust_object_bitcode(old), "2018") if old else (None, "?")
        yield Unit(label, toolchain or built_by, imports, bitcode, coverage)


def decode(clang, bitcode):
    """Lower bitcode to textual IR with clang-modern."""
    out = subprocess.run([clang, "-x", "ir", "-", "-S", "-emit-llvm", "-Xclang",
                          "-disable-llvm-passes", "-Wno-override-module", "-o", "-"],
                         input=bitcode, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if out.returncode:
        lines = out.stderr.decode(errors="replace").strip().splitlines()
        raise RuntimeError(lines[-1] if lines else "clang exited %d" % out.returncode)
    return out.stdout.decode(errors="replace")


# Inputs.

def target_cpu(out_dir):
    with open(os.path.join(out_dir, "args.gn")) as f:
        m = re.search(r'target_cpu\s*=\s*"(\w+)"', f.read())
    if not m or m.group(1) not in TRIPLES:
        raise SystemExit("error: cannot tell target_cpu from %s/args.gn" % out_dir)
    return m.group(1)


def syscall_header(root, abigen_tool, tmp):
    """Generate this tree's syscall prototypes; return the header's path.

    The header goes under tmp/inc, which then precedes the public include
    directory. It is generated rather than taken from out/build-zircon, which
    some trees copy in from another build.
    """
    syscalls = os.path.join(tmp, "inc", "zircon", "syscalls")
    os.makedirs(syscalls, exist_ok=True)
    header = os.path.join(syscalls, "definitions.h")
    if not os.path.exists(header):
        run([abigen_tool, "-user-header", header, os.path.join(root, ABIGEN)])
    return header


def kernel_model(root, abigen_tool, clang, triple, tmp):
    """Map each zx_*/_zx_* symbol to its IR signature for this target."""
    header = syscall_header(root, abigen_tool, tmp)
    with open(header) as f:
        names = re.findall(r"^extern .*?[ *](_?zx_\w+)\($", f.read(), re.M)
    # libc provides the handles a process starts with; its header is their ABI.
    with open(os.path.join(root, PUBLIC_INCLUDE, PROCESS_HEADER)) as f:
        names += [n for n in re.findall(r"^\w[\w ]*?[ *](_?zx_\w+)\(", f.read(), re.M)
                  if n not in names]
    probe = os.path.join(tmp, "probe.c")
    with open(probe, "w") as f:
        f.write("#include <zircon/syscalls.h>\n#include <%s>\n" % PROCESS_HEADER)
        f.write("void* const abi_probe[] = {\n")
        f.writelines("  (void*)&%s,\n" % n for n in names)
        f.write("};\n")
    ll = os.path.join(tmp, "kernel-%s.ll" % triple)
    run([clang, "--target=" + triple, "-ffreestanding", "-S", "-emit-llvm", "-O0",
         "-I", os.path.join(tmp, "inc"), "-I", os.path.join(root, PUBLIC_INCLUDE),
         "-o", ll, probe])
    with open(ll) as f:
        model = {name: sig for kind, name, sig in parse_ir_functions(f.read())
                 if kind == "declare"}
    if len(model) != len(names):
        raise SystemExit("error: the kernel model has %d of %d prototypes"
                         % (len(model), len(names)))
    return model


def link_wraps(root):
    """The symbols every modern Rust link wraps, and those coverage links add."""
    per_site = []
    for rel in LINK_SITES:
        with open(os.path.join(root, rel)) as f:
            per_site.append(set(re.findall(r"--wrap=(\w+)", f.read())))
    with open(os.path.join(root, COVERAGE_CONFIG)) as f:
        coverage = set(re.findall(r"--wrap=(\w+)", f.read()))
    return set.intersection(*per_site), set.union(*per_site) - set.intersection(*per_site), \
        coverage


def default_out_dir(root):
    """The build fx is pointed at: $FUCHSIA_BUILD_DIR, else what .config names.

    fx ci-run boots the build .config names and does not export the variable
    to the tests it runs, so the file is the reliable source.
    """
    if os.environ.get("FUCHSIA_BUILD_DIR"):
        return os.environ["FUCHSIA_BUILD_DIR"]
    try:
        with open(os.path.join(root, ".config")) as f:
            m = re.search(r"^FUCHSIA_BUILD_DIR='?([^'\n]+)'?", f.read(), re.M)
    except OSError:
        m = None
    return os.path.join(root, m.group(1)) if m else None


def llvm_major(text):
    m = re.search(r"(?:LLVM version|clang version)[: ]+(\d+)", text)
    return int(m.group(1)) if m else None


def bitcode_units(out_dir, path, toolchain):
    """The units of a binary or object whose bitcode the build keeps beside it.

    A binary keeps one <codegen unit>.rcgu.bc per codegen unit in <path>.abi,
    and the "done" stamp is written after the binary; a std_runtime object has
    a single <path>.bc. ninja does not track all of them, so bitcode older
    than its output is left over from an older build and does not count.
    """
    output = os.path.getmtime(os.path.join(out_dir, path))
    abi = os.path.join(out_dir, path + ".abi")
    if os.path.exists(os.path.join(abi, "done")):
        if os.path.getmtime(os.path.join(abi, "done")) < output - 1:
            return []
        files = sorted(os.path.join(abi, f) for f in os.listdir(abi) if f.endswith(".rcgu.bc"))
    else:
        bc = os.path.join(out_dir, path + ".bc")
        # rustc may finish the bitcode a moment before the object it emits in
        # the same run.
        files = [bc] if os.path.exists(bc) and os.path.getmtime(bc) >= output - 1 else []
    units = []
    for f in files:
        with open(f, "rb") as data:
            units.append(Unit("bin/" + path, toolchain, None, data.read(), False))
    return units


def collect_units(root, out_dir, rust, triple):
    units = []
    libdir = os.path.join(rust, "lib", "rustlib", triple, "lib")
    for fname in sorted(os.listdir(libdir)):
        if fname.endswith(".rlib"):
            lib = re.sub(r"-[0-9a-f]+\.rlib$", "", fname)
            units += archive_units(os.path.join(libdir, fname), "sysroot/" + lib,
                                   coverage=lib in COVERAGE_RLIBS, toolchain="modern",
                                   prebuilt=True)
    # The 2018 std only matters where the build links 2018-toolchain binaries.
    libdir = os.path.join(root, RUST_2018, "lib", "rustlib", triple, "lib")
    if not rust_bin_outputs(out_dir)[1] or not os.path.isdir(libdir):
        libdir = None
    for fname in sorted(os.listdir(libdir)) if libdir else []:
        if fname.endswith(".rlib"):
            lib = re.sub(r"-[0-9a-f]+\.rlib$", "", fname)
            units += archive_units(os.path.join(libdir, fname), "sysroot-2018/" + lib,
                                   toolchain="2018", prebuilt=True)
    live = build_graph(out_dir)[0]
    for dirpath, dirnames, files in os.walk(out_dir):
        # Host-toolchain outputs never run on Zircon.
        dirnames[:] = [d for d in dirnames if not d.startswith("host")]
        for fname in sorted(files):
            if fname.endswith(".rlib") or (fname.endswith(".a") and "rust" in dirpath):
                path = os.path.join(dirpath, fname)
                rel = os.path.relpath(path, out_dir)
                # Cargo's own deps directories are not ninja outputs; everything
                # else must still be part of the build.
                if rel.startswith("obj/") and rel not in live:
                    continue
                units += archive_units(path, rel)
    # A binary's own crate, and the std_runtime object, have no rlib; the build
    # writes their bitcode beside them.
    modern, old = rust_bin_outputs(out_dir)
    runtimes = {p for p in live if p.endswith("_std_runtime.o") and
                os.path.exists(os.path.join(out_dir, p))}
    for path in sorted(modern | runtimes):
        units += (bitcode_units(out_dir, path, "modern") or
                  [Unit("bin/" + path, "modern", set(), None, False)])
    for path in sorted(old):
        units += (bitcode_units(out_dir, path, "2018") or
                  [Unit("bin/" + path, "2018", set(), None, False)])
    return units


def live_ninja_lines(out_dir):
    """Yield the lines of every ninja file the build graph includes.

    gn leaves the .ninja file of a removed target behind, so walking the
    directory would check outputs that no longer exist in the build.
    """
    pending, seen = ["build.ninja"], set()
    while pending:
        rel = pending.pop()
        if rel in seen:
            continue
        seen.add(rel)
        with open(os.path.join(out_dir, rel), errors="replace") as f:
            for line in f:
                m = re.match(r"(?:subninja|include)\s+(\S+)", line)
                if m:
                    pending.append(m.group(1))
                else:
                    yield line


def build_graph(out_dir):
    """Live outputs, plus the modern rust_bin and 2018-toolchain binary outputs."""
    outputs, modern, old = set(), set(), set()
    for line in live_ninja_lines(out_dir):
        m = re.match(r"build ([^:]+?): (\S+)", line)
        if m:
            paths = m.group(1).replace("|", " ").split()
            outputs.update(paths)
            if m.group(2) == "rust_bin":
                modern.add(paths[0])
        if "build_rustc_target.py" in line:
            rel = lambda p: os.path.relpath(p, out_dir) if os.path.isabs(p) else p  # noqa: E731
            for kind, o in re.findall(r"--(output-file|test-output-file)\s+(\S+)", line):
                outputs.add(rel(o))
                # The unit-test harness is a binary whatever the crate type, but
                # only --with-unit-tests builds it.
                if (kind == "test-output-file" and "--with-unit-tests" in line) or \
                        (kind == "output-file" and "--crate-type bin" in line):
                    old.add(rel(o))
    return outputs, modern, old


def linked_imports(out_dir):
    """Map each zx_* symbol to the linked Zircon ELF files that import it.

    Only files that keep their section headers are read; the stripped copies
    have unstripped twins in the same build.
    """
    importers = collections.defaultdict(set)
    for dirpath, dirnames, files in os.walk(out_dir):
        dirnames[:] = [d for d in dirnames if not d.startswith("host")]
        for fname in files:
            path = os.path.join(dirpath, fname)
            if os.path.islink(path) or fname.endswith((".o", ".a", ".rlib", ".so.debug")):
                continue
            try:
                with open(path, "rb") as f:
                    head = f.read(20)
                    if head[:4] != b"\x7fELF" or head[4] != 2 or head[16] not in (2, 3):
                        continue
                    f.seek(0)
                    obj = f.read()
            except OSError:
                continue
            rel = os.path.relpath(path, out_dir)
            for sym in elf_undefined_symbols(obj, (SHT_SYMTAB, SHT_DYNSYM)):
                if canonical_symbol(sym):
                    importers[sym].add(rel)
    return importers


def rust_bin_outputs(out_dir):
    """Built binary outputs of the modern rust_bin tool and of the 2018 toolchain.

    A binary in the graph that the default build does not make cannot be in an
    image, so only those on disk count.
    """
    _, modern, old = build_graph(out_dir)
    built = lambda paths: {p for p in paths if os.path.exists(os.path.join(out_dir, p))}  # noqa
    return built(modern), built(old)


# Comparison.

def disagreements(caller, expected):
    """List (severity, text) for each way the caller's signature differs."""
    found = []
    (cr, cp), (er, ep) = caller, expected
    if len(cp) < len(ep):
        found.append(("fatal", "passes %d arguments where the callee reads %d; the callee "
                      "reads stale registers" % (len(cp), len(ep))))
    elif len(cp) > len(ep):
        found.append(("medium", "passes %d arguments where the callee reads %d"
                      % (len(cp), len(ep))))
    for i, (c, e) in enumerate(zip(cp, ep)):
        if c == e:
            continue
        if "ptr" in (c, e) or not (re.match(r"i\d+$", c) and re.match(r"i\d+$", e)):
            found.append(("fatal", "argument %d is %s where the callee takes %s" % (i, c, e)))
        elif int(c[1:]) < int(e[1:]):
            found.append(("high", "argument %d is %s where the callee takes %s; the callee "
                          "reads upper bits the caller never set" % (i, c, e)))
        else:
            found.append(("low", "argument %d is %s where the callee takes %s; the callee "
                          "ignores the upper bits" % (i, c, e)))
    if cr != er:
        if cr == "void":
            found.append(("low", "ignores the %s the callee returns" % er))
        elif er == "void":
            found.append(("fatal", "reads a %s return value the callee never sets" % cr))
        else:
            found.append(("high", "reads a %s return value where the callee returns %s"
                          % (cr, er)))
    return found


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fuchsia-dir", default=os.getcwd())
    parser.add_argument("--out-dir", action="append",
                        help="build directory to check; may be repeated (default: "
                             "$FUCHSIA_BUILD_DIR, else the one fx's .config names)")
    parser.add_argument("--abigen", help="abigen host tool (default: %s)" % ABIGEN_TOOL)
    parser.add_argument("--report-only", action="store_true")
    parser.add_argument("--jobs", type=int, default=min(16, os.cpu_count() or 4))
    args = parser.parse_args(argv)
    root = os.path.abspath(args.fuchsia_dir)
    if not args.out_dir:
        out_dir = default_out_dir(root)
        if not out_dir:
            parser.error("pass --out-dir, set FUCHSIA_BUILD_DIR, or run fx set first")
        args.out_dir = [out_dir]

    clang = os.path.join(root, CLANG)
    abigen_tool = args.abigen or os.path.join(root, ABIGEN_TOOL)
    rust = next((os.path.join(root, r) for r in RUST_MODERN
                 if os.path.isdir(os.path.join(root, r, "lib", "rustlib"))), None)
    if not rust:
        raise SystemExit("error: no modern Rust toolchain under %s" % " or ".join(RUST_MODERN))

    errors = []
    clang_llvm = llvm_major(run([clang, "--version"]).stdout.decode())
    rustc_llvm = llvm_major(run([os.path.join(rust, "bin", "rustc"), "-vV"]).stdout.decode())
    if clang_llvm is None or rustc_llvm is None or clang_llvm < rustc_llvm:
        errors.append("reader: clang-modern is LLVM %s but rustc is LLVM %s; clang cannot "
                      "read the newer bitcode" % (clang_llvm, rustc_llvm))
    wraps, partial, coverage_wraps = link_wraps(root)
    for sym in sorted(partial):
        errors.append("wrap: %s is wrapped at some Rust link sites but not all of %s"
                      % (sym, ", ".join(LINK_SITES)))

    # (severity, text, header, symbol, cpu, toolchain) -> caller labels
    findings = collections.defaultdict(set)
    importers = {}
    bins_by_toolchain = {}
    checked = collections.defaultdict(set)  # (cpu, toolchain) -> symbols seen in IR
    uncovered = collections.defaultdict(set)
    totals = collections.Counter()
    # A binary is read as several codegen units; count it once.
    objects = set()
    for out_dir in args.out_dir:
        # ninja's paths are relative to the real directory, which a build
        # dir such as nebula's out/arm64 reaches through a symlink.
        out_dir = os.path.realpath(out_dir)
        cpu = target_cpu(out_dir)
        triple = TRIPLES[cpu]
        importers[cpu] = linked_imports(out_dir)
        with tempfile.TemporaryDirectory() as tmp:
            kernel = kernel_model(root, abigen_tool, clang, triple, tmp)
        units = collect_units(root, out_dir, rust, triple)
        modern_bins, old_bins = rust_bin_outputs(out_dir)
        # Only a Rust binary can link a Rust declaration; C callers of the same
        # syscall compile against the kernel's own header.
        bins_by_toolchain[cpu] = {"modern": modern_bins, "2018": old_bins}

        # Decode each distinct bitcode once.
        blobs = {}
        for u in units:
            if u.bitcode is not None:
                blobs.setdefault(hashlib.sha1(u.bitcode).hexdigest(), u.bitcode)
        decoded = {}
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            futures = {pool.submit(decode, clang, b): h for h, b in blobs.items()}
            for fut in concurrent.futures.as_completed(futures):
                try:
                    decoded[futures[fut]] = list(parse_ir_functions(fut.result()))
                except RuntimeError as e:
                    decoded[futures[fut]] = e

        # Providers: everything a unit defines, for the __wrap_ shims and the
        # symbols the kernel does not export.
        defines = {}
        for u in units:
            funcs = decoded.get(hashlib.sha1(u.bitcode).hexdigest()) if u.bitcode else None
            if isinstance(funcs, list):
                for kind, name, sig in funcs:
                    if kind == "define" and canonical_symbol(name.replace("__wrap_", "", 1)):
                        defines.setdefault(name, (sig, u.label))

        for u in units:
            objects.add((cpu, u.label))
            if u.bitcode is None:
                if u.label.startswith("bin/"):
                    uncovered[cpu].add("%s (%s binary or object, with no bitcode beside it "
                                       "as new as it)" % (u.label[len("bin/"):], u.toolchain))
                    continue
                # Everything the build compiles carries bitcode; only a prebuilt
                # sysroot object (compiler-rt's C, say) may lack it.
                if not u.label.startswith(("sysroot/", "sysroot-2018/")):
                    uncovered[cpu].add("%s (built in this tree, but carries no bitcode)"
                                       % u.label)
                    continue
                # Such an object is only unchecked if something links it: a
                # binary of its own toolchain importing one of its symbols.
                linked_by = sorted(f for sym in u.imports
                                   for f in importers[cpu].get(sym, ())
                                   if f in bins_by_toolchain[cpu].get(u.toolchain, ()))
                if linked_by:
                    uncovered[cpu].add("%s (no bitcode; imports %s, which %s imports)" % (
                        u.label, ", ".join(sorted(u.imports)), ", ".join(linked_by[:3])))
                else:
                    totals["unlinked"] += 1
                continue
            funcs = decoded[hashlib.sha1(u.bitcode).hexdigest()]
            if isinstance(funcs, RuntimeError):
                errors.append("decode: %s [%s]: %s" % (u.label, cpu, funcs))
                continue
            for kind, name, sig in funcs:
                if kind != "declare" or not canonical_symbol(name):
                    continue
                if u.imports is not None and name not in u.imports:
                    continue
                totals["calls"] += 1
                checked[cpu, u.toolchain].add(name)
                if name.startswith("__real_"):
                    target = name[len("__real_"):]
                    expected, against = kernel.get(target), "kernel " + target
                elif u.toolchain == "modern" and (name in wraps or
                                                  (u.coverage and name in coverage_wraps)):
                    target = "__wrap_" + name
                    expected, against = (defines.get(target) or (None,))[0], target
                    if expected is None:
                        errors.append("wrap: %s calls %s, which is wrapped, but no bitcode "
                                      "defines %s [%s]" % (u.label, name, target, cpu))
                        continue
                elif name in kernel:
                    expected, against = kernel[name], "kernel " + name
                elif name in defines:
                    expected, against = defines[name][0], "provider " + defines[name][1]
                else:
                    expected = None
                if expected is None:
                    findings[("fatal", "neither the kernel nor any provider with bitcode "
                              "defines it", "%s  [%s]" % (format_sig(name, sig), cpu),
                              name, cpu, u.toolchain)].add(u.label)
                    continue
                for severity, text in disagreements(sig, expected):
                    header = "%s  vs  %s: %s  [%s]" % (format_sig(name, sig), against,
                                                       format_sig(name, expected), cpu)
                    findings[(severity, text, header, name, cpu, u.toolchain)].add(u.label)


    by_header = collections.defaultdict(list)
    linked = {}
    for (severity, text, header, name, cpu, toolchain), labels in findings.items():
        by_header[header].append((SEVERITY.index(severity), severity, text, labels))
        # A crate links only into binaries its own toolchain builds, so a
        # binary of the other toolchain importing the symbol has another caller.
        files = importers[cpu].get(name, set()) & bins_by_toolchain[cpu].get(toolchain, set())
        linked.setdefault(header, set()).update(files)
    ordered = sorted(by_header.items(), key=lambda kv: (min(x[0] for x in kv[1]), kv[0]))
    for header, items in ordered:
        worst = min(items)[1]
        labels = sorted(set().union(*(x[3] for x in items)))
        print("%s: %s" % (worst, header))
        for _, severity, text, _ in sorted(items):
            print("    %-6s %s" % (severity, text))
        print("    callers (%d): %s" % (len(labels), ", ".join(labels[:8]) +
                                       (", ..." if len(labels) > 8 else "")))
        files = sorted(linked[header])
        print("    linked files importing it (%d): %s" % (len(files), ", ".join(files[:8]) +
                                                      (", ..." if len(files) > 8 else "")))
    for cpu in sorted(uncovered):
        print("uncovered [%s]: %d objects or binaries import zx_* with no bitcode to check"
              % (cpu, len(uncovered[cpu])))
        for line in sorted(uncovered[cpu]):
            print("    " + line)
    for error in errors:
        print("error: " + error)
    count = collections.Counter(min(x[0] for x in items) for _, items in ordered)
    print("zx_abi_ir_check: %d objects with zx_* imports, %d calls checked, %d prebuilt "
          "objects without bitcode and not linked; mismatches: %s; uncovered: %d; errors: %d" % (
              len(objects), totals["calls"], totals["unlinked"],
              ", ".join("%d %s" % (count[i], s) for i, s in enumerate(SEVERITY)),
              sum(len(v) for v in uncovered.values()), len(errors)))
    if args.report_only:
        return 0
    return 1 if (ordered or uncovered or errors) else 0


if __name__ == "__main__":
    sys.exit(main())

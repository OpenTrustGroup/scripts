#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Check Rust zx struct layouts and ZX_* constants against the 2018 headers.

zx_abi_ir_check.py checks that every syscall call has the kernel's argument
types. A call can match exactly and still be wrong, because a struct the
kernel fills has a different layout, or a constant the caller passes has a
different value, in the Rust definition than in this tree's kernel. This check
compares the two.

The C side is this tree's own headers: zircon/system/public, the syscall
prototypes abigen generates from syscalls.abigen, and fdio's headers, which
the prebuilt std also calls. clang-modern evaluates every object-like ZX_* and
FDIO_* macro and dumps the layout of every struct and union, for each target.

The Rust side is what Rust code actually compiles against:

  shim  OTG's fuchsia_zircon_sys and fuchsia_zircon_types crates. Their
        constants and structs are listed from the macro-expanded source, then
        a probe crate built against the rlibs records each value, size,
        alignment and field offset in statics.

  std   The prebuilt std's private Fuchsia definitions, copied out of
        rust-src into the same kind of probe.

Only names the Rust side defines are compared. A constant whose value differs,
a struct whose size or field offsets differ, and a field or constant the 2018
headers do not have all fail, whether or not anything uses the item yet; a
shim item the kernel lacks passes only under a verified zx-abi annotation.
Three shim structs fill members C declares inline without a name; the C probe
measures those members in place (ANONYMOUS_MEMBERS). A Rust item the probe
cannot evaluate is reported as unchecked, unless a cfg this build does not
enable removed it. With --report-only the exit status is 0; otherwise it is 1
for any unchecked item and any finding.

Structs are paired by name, so a struct is checked only if it comes from the
shim. Two rules, applied to every source file rustc read for each modern crate
the default build makes (from ninja's deps log), keep it that way, following
upstream's layering. A zx_* runtime function from zircon/process.h is declared
only in fuchsia_runtime, and every other zx_* symbol (a syscall, a vDSO
helper) only in fuchsia_zircon_sys, except that a third-party crate under
third_party/rust-crates may declare a syscall that takes no kernel struct;
std_runtime, which the build compiles as an object, is not scanned. And a
syscall that takes a kernel struct may be called, in any crate, only under a
"// zx-abi: passes fuchsia_zircon_sys::<type>" annotation naming the shim
struct the calling function passes, or "passes bytes" where a selector types
the buffer.

"""

import argparse
import collections
import json
import os
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from zx_abi_ir_check import (CLANG, RUST_MODERN, ABIGEN_TOOL, PUBLIC_INCLUDE,  # noqa: E402
                             TRIPLES, build_graph, default_out_dir, live_ninja_lines, run,
                             syscall_header, target_cpu)

FDIO_INCLUDE = "zircon/system/ulib/fdio/include"
LIBC_INCLUDE = "out/build-zircon/build-%s/sysroot/include"


def zircon_sysroot_include(root, out_dir, cpu):
    """The libc headers of the zircon build that out_dir links against.

    The zircon build is build-<zircon_project> when the out dir's args.gn sets
    one (nebula's venus-ci, venus-tee, ...), else build-<target_cpu>, as
    vars.sh names it. Each out dir is resolved on its own, so several out dirs
    of different cpus or projects each get theirs. Another build's sysroot
    may be stale, so a missing one is an error.
    """
    project = cpu
    with open(os.path.join(out_dir, "args.gn")) as f:
        m = re.search(r'^\s*zircon_project\s*=\s*"([^"]+)"', f.read(), re.M)
    if m:
        project = m.group(1)
    d = os.path.join(root, LIBC_INCLUDE % project)
    if not os.path.isdir(d):
        raise SystemExit("error: no zircon sysroot at %s for %s; build zircon first"
                         % (d, out_dir))
    return d
SHIM_CRATES = ["fuchsia_zircon_types", "fuchsia_zircon_sys"]
STD_SOURCES = ["std/src/sys/pal/unix/fuchsia.rs", "test/src/test_result.rs"]
NAME = re.compile(r"(?:ZX|FDIO)_\w+$")
SEVERITY = ["fatal", "high", "medium", "low"]
# Rust spellings of C field names Rust cannot use, or that modern Zircon
# renamed without moving. "(anonymous)" is an unnamed C union at that offset.
FIELD_RENAMES = {"type_": ["type"], "ty": ["type"], "packet_type": ["type"],
                 "union": ["(anonymous)"], "u": ["(anonymous)"]}
PADDING = re.compile(r"^(padding|reserved|_)\w*$")
# Structs the kernel fills in and never reads: get_info records, log
# records and exception reports.
KERNEL_FILLED = re.compile(r"^zx_(info_\w+|log_record|exception_\w+|\w+_exc_data)_t$")
STD_RUNTIME = "garnet/lib/rust/crates/shim/std_runtime/std_runtime.rs"
# Shim structs for members C declares inline without a name: {struct: (parent,
# the C members whose slot the struct fills, prefix of its fields in C)}. An
# array element's slot is the element; a union's is the union, which holds
# every listed member at one offset.
ANONYMOUS_MEMBERS = {
    "zx_irq_t": ("zx_pci_init_arg_t", ["irqs[0]"], "irqs[0]."),
    "zx_pci_init_arg_addr_window_t": ("zx_pci_init_arg_t", ["addr_windows[0]"],
                                      "addr_windows[0]."),
    "zx_pci_bar_union_struct": ("zx_pci_bar_t", ["addr", "handle"], ""),
}
PRIMITIVES = {"u8", "u16", "u32", "u64", "usize", "i8", "i16", "i32", "i64", "isize"}
KERNEL_SYSCALLS_PRIV = "zircon/kernel/syscalls/priv.h"
# std_runtime's mirror of a std struct it translates, and its mirror of the
# kernel struct on the other side of the translation.
STD_RUNTIME_MIRRORS = {"zx_info_process_t": "ModernZxInfoProcess",
                       "fdio_spawn_action_t": "FdioSpawnAction"}
RUNTIME_KERNEL_MIRRORS = {"LegacyZxInfoProcess": "zx_info_process_t"}
# Constants that only reach the kernel through a std_runtime translation: the
# get_info topic, and the fdio spawn flags and actions std_runtime implements.
TRANSLATED_CONSTANTS = {"ZX_INFO_PROCESS", "FDIO_SPAWN_CLONE_JOB", "FDIO_SPAWN_CLONE_LDSVC",
                        "FDIO_SPAWN_CLONE_NAMESPACE", "FDIO_SPAWN_CLONE_STDIO",
                        "FDIO_SPAWN_CLONE_ENVIRON", "FDIO_SPAWN_CLONE_UTC_CLOCK",
                        "FDIO_SPAWN_ACTION_CLONE_FD", "FDIO_SPAWN_ACTION_TRANSFER_FD"}


# C side.

def c_headers(root):
    paths = []
    for base, sub in ((PUBLIC_INCLUDE, "zircon"), (FDIO_INCLUDE, "fdio")):
        top = os.path.join(root, base)
        for dirpath, _, files in os.walk(os.path.join(top, sub)):
            paths += [os.path.relpath(os.path.join(dirpath, f), top)
                      for f in sorted(files) if f.endswith(".h")]
    return sorted(paths)


def header_names(root, header):
    """The ZX_*/FDIO_* macros and zx_*/fdio_* types a public header defines."""
    for base in (PUBLIC_INCLUDE, FDIO_INCLUDE):
        path = os.path.join(root, base, header)
        if os.path.exists(path):
            with open(path, errors="replace") as f:
                text = f.read()
            return (set(re.findall(r"#\s*define\s+((?:ZX|FDIO)_\w+)", text)) |
                    set(re.findall(r"\b((?:zx|fdio)_\w+_t)\b", text)))
    return set()


def c_names(root, headers):
    """Object-like ZX_*/FDIO_* macros, and the struct and union tags defined."""
    consts, tags = set(), set()
    for rel in headers:
        for base in (PUBLIC_INCLUDE, FDIO_INCLUDE):
            path = os.path.join(root, base, rel)
            if os.path.exists(path):
                with open(path, errors="replace") as f:
                    text = f.read()
                # 2018 spells some values only with an internal __ZX_ name,
                # the generic object signals among them.
                consts.update(re.findall(r"^\s*#\s*define\s+((?:__)?(?:ZX|FDIO)_\w+)[ \t]+\S",
                                         text, re.M))
                # Some 2018 constants, the ZX_INFO_* topics among them, are enumerators.
                for body in re.findall(r"\benum\s*\w*\s*\{([^}]*)\}",
                                       re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)):
                    consts.update(re.findall(r"(?:^|,)\s*((?:ZX|FDIO)_\w+)", body))
                tags.update(re.findall(r"\b(?:struct|union)\s+(\w+)\s*\{", text))
                # An anonymous typedef'd struct is reached by its typedef name.
                for m in re.finditer(r"typedef\s+(?:struct|union)\s*\{", text):
                    depth, i = 1, m.end()
                    while depth and i < len(text):
                        depth += {"{": 1, "}": -1}.get(text[i], 0)
                        i += 1
                    after = re.match(r"\s*(\w+)\s*;", text[i:])
                    if after:
                        tags.add("typedef " + after.group(1))
    return consts, tags


def c_typedefs(root, headers):
    """Map typedef names to the struct or union tag they name."""
    names = {}
    for rel in headers:
        for base in (PUBLIC_INCLUDE, FDIO_INCLUDE):
            path = os.path.join(root, base, rel)
            if not os.path.exists(path):
                continue
            with open(path, errors="replace") as f:
                text = re.sub(r"/\*.*?\*/|//[^\n]*", "", f.read(), flags=re.S)
            for tag, name in re.findall(r"typedef\s+(?:struct|union)\s+(\w+)\s+(\w+)\s*;", text):
                names[name] = tag
            for m in re.finditer(r"typedef\s+(?:struct|union)\s+(\w+)\s*\{", text):
                depth, i = 1, m.end()
                while depth and i < len(text):
                    depth += {"{": 1, "}": -1}.get(text[i], 0)
                    i += 1
                after = re.match(r"\s*(\w+)\s*;", text[i:])
                if after:
                    names[after.group(1)] = m.group(1)
    return names


def compile_c_probe(root, clang, triple, inc, headers, consts, tags, tmp, sysroot,
                    exprs=None):
    """Return ({const: (value, size)}, layout dump text, dropped headers, {expr key: value}).

    exprs maps a key to a C integer expression the probe evaluates as well.
    """
    includes = list(headers)
    consts, tags = sorted(consts), sorted(tags)
    exprs = sorted((exprs or {}).items())
    # fdio's headers include libc's. The sysroot's own copy of the zircon
    # headers comes last, so this tree's public headers always win.
    libc = ["-idirafter", sysroot]
    # A fatal error stops clang at the first one, so allow a pass per header.
    for _ in range(len(headers) + 20):
        lines = ["#include <%s>" % h for h in includes]
        first_const = len(lines) + 1
        lines += ["const unsigned long long K_%s[2] = {(unsigned long long)(%s), sizeof(%s)};"
                  % (n, n, n) for n in consts]
        first_tag = len(lines) + 1
        # A tag is "struct X" to C; an anonymous typedef is only its name.
        lines += ["unsigned long T_%s = sizeof(%s);" % (
            t.split()[-1], t.split()[-1] if t.startswith("typedef ") else "struct " + t)
            for t in tags]
        first_expr = len(lines) + 1
        lines += ["const unsigned long long M_%s = (unsigned long long)(%s);" % (k, e)
                  for k, e in exprs]
        probe = os.path.join(tmp, "probe.c")
        with open(probe, "w") as f:
            f.write("\n".join(lines) + "\n")
        out = subprocess.run(
            [clang, "--target=" + triple, "-ffreestanding", "-S", "-emit-llvm", "-O0",
             "-Wno-everything", "-ferror-limit=0", "-Xclang", "-fdump-record-layouts",
             "-I", inc, "-I", os.path.join(root, PUBLIC_INCLUDE),
             "-I", os.path.join(root, FDIO_INCLUDE)] + libc +
            ["-o", os.path.join(tmp, "probe.ll"), probe], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if out.returncode == 0:
            break
        bad_lines, bad_includes = set(), set()
        for m in re.finditer(r"^(\S+?):(\d+):\d+: (?:fatal )?error",
                             out.stderr.decode(errors="replace"), re.M):
            if os.path.basename(m.group(1)) == "probe.c":
                bad_lines.add(int(m.group(2)))
        # An error inside a header drops the include line that pulled it in.
        for m in re.finditer(r"In file included from \S*probe\.c:(\d+):",
                             out.stderr.decode(errors="replace")):
            bad_includes.add(int(m.group(1)))
        if not bad_lines and not bad_includes:
            raise SystemExit("error: the C probe fails to compile:\n" +
                             out.stderr.decode(errors="replace")[-2000:])
        drop = bad_lines | bad_includes
        includes = [h for i, h in enumerate(includes, 1) if i not in drop]
        consts = [n for i, n in enumerate(consts, first_const) if i not in drop]
        tags = [t for i, t in enumerate(tags, first_tag) if i not in drop]
        exprs = [e for i, e in enumerate(exprs, first_expr) if i not in drop]
    else:
        raise SystemExit("error: the C probe did not converge")
    dropped = sorted(set(headers) - set(includes))
    values = {}
    with open(os.path.join(tmp, "probe.ll")) as f:
        # A zero value is emitted as zeroinitializer only when the size is zero
        # too, which sizeof never is, so every constant matches this form.
        ir = f.read()
    for m in re.finditer(r"^@K_(\w+) = .*?constant \[2 x i64\] \[i64 (-?\d+), i64 (\d+)\]",
                         ir, re.M):
        values[m.group(1)] = (int(m.group(2)) & (2 ** 64 - 1), int(m.group(3)))
    evaluated = {m.group(1): int(m.group(2))
                 for m in re.finditer(r"^@M_(\w+) = .*?constant i64 (-?\d+)", ir, re.M)}
    return values, out.stdout.decode(errors="replace"), dropped, evaluated


def parse_layout_dump(dump):
    """Map each top-level record to (size, align, {field path: offset})."""
    records = {}
    for block in dump.split("*** Dumping AST Record Layout")[1:]:
        lines = [l for l in block.splitlines() if "|" in l]
        if not lines:
            continue
        head = lines[0].split("|", 1)[1].strip()
        # An anonymous typedef'd struct is dumped under its typedef name.
        m = re.match(r"(?:(?:struct|union) )?(\w+)$", head)
        if not m:
            continue
        # (indent, offset, text) per member; the [sizeof=...] trailer is not one.
        members = []
        for line in lines[1:]:
            off, body = line.split("|", 1)
            if off.strip():  # Continuation lines of the trailer have no offset.
                members.append(((len(body) - len(body.lstrip())) // 2 - 1,
                                int(off.strip().split(":")[0]), body.strip()))
        fields, stack = {}, []
        for i, (indent, off, text) in enumerate(members):
            stack = stack[:indent]
            prefix = [s for s in stack if s]
            # An anonymous nested record has no name; its members belong to
            # the enclosing record, as in C.
            name = None if text.endswith(")") else text.split()[-1]
            key = ".".join(prefix + [name or "(anonymous)@%d" % off])
            fields.setdefault(key, off)
            # A member followed by a deeper one is a nested record.
            if i + 1 < len(members) and members[i + 1][0] > indent:
                stack.append(name)
        size = re.search(r"sizeof=(\d+)", block)
        align = re.search(r"\balign=(\d+)", block)
        records[m.group(1)] = (int(size.group(1)), int(align.group(1)), fields)
    return records


def c_side(root, abigen_tool, clang, triple, tmp, sysroot):
    header = syscall_header(root, abigen_tool, tmp)
    inc = os.path.dirname(os.path.dirname(os.path.dirname(header)))
    headers = c_headers(root)
    consts, tags = c_names(root, headers)
    fields = anonymous_member_fields(root)
    exprs = anonymous_member_exprs(fields)
    values, dump, dropped, evaluated = compile_c_probe(root, clang, triple, inc, headers,
                                                       consts, tags, tmp, sysroot, exprs)
    records = parse_layout_dump(dump)
    layouts = {}
    for name, tag in c_typedefs(root, headers).items():
        if tag in records:
            layouts[name] = records[tag]
    for tag, rec in records.items():
        layouts.setdefault(tag, rec)
    layouts.update(anonymous_member_layouts(fields, evaluated))
    return values, layouts, dropped


def anonymous_member_fields(root):
    """The fields each ANONYMOUS_MEMBERS struct declares in the shim source."""
    found = {}
    for crate in SHIM_CRATES:
        path = os.path.join(root, SHIM_DIR, crate, "src", "lib.rs")
        if os.path.exists(path):
            with open(path, errors="replace") as f:
                found.update(rust_items(f.read(), public=False)[1])
    return {s: [f for f in found[s][0] if not PADDING.match(f)]
            for s in ANONYMOUS_MEMBERS if s in found}


def anonymous_member_exprs(fields):
    """C expressions for the slot and the fields of each anonymous member."""
    exprs = {}
    for s, names in fields.items():
        parent, members, prefix = ANONYMOUS_MEMBERS[s]
        ptr = "((%s*)0)->" % parent
        exprs["%s__base" % s] = "__builtin_offsetof(%s, %s)" % (parent, members[0])
        for i, member in enumerate(members):
            exprs["%s__size%d" % (s, i)] = "sizeof(%s%s)" % (ptr, member)
        for f in names:
            exprs["%s__off_%s" % (s, f)] = "__builtin_offsetof(%s, %s%s)" % (parent, prefix, f)
            exprs["%s__align_%s" % (s, f)] = "_Alignof(__typeof__(%s%s%s))" % (ptr, prefix, f)
    return exprs


def anonymous_member_layouts(fields, evaluated):
    """(size, align, {field: offset}) of each anonymous member's slot in C.

    The size is the slot's, so a union alternative is padded to the union. The
    alignment is that of the fields the struct maps, which is the struct's own.
    A field C does not have is left out, for compare to report.
    """
    layouts = {}
    for s, names in fields.items():
        base = evaluated.get("%s__base" % s)
        sizes = [v for k, v in evaluated.items() if k.startswith("%s__size" % s)]
        if base is None or not sizes:
            continue
        offs = {f: evaluated["%s__off_%s" % (s, f)] - base for f in names
                if "%s__off_%s" % (s, f) in evaluated}
        aligns = [evaluated["%s__align_%s" % (s, f)] for f in offs]
        layouts[s] = (max(sizes), max(aligns or [1]), offs)
    return layouts


# Rust side.

def ninja_command(root, out_dir, target):
    """The rustc invocation that builds target, without the depfile cleanup
    the toolchain runs after it, since a probe that reuses it writes none."""
    out = run([os.path.join(root, "buildtools", "ninja"), "-C", out_dir, "-t", "commands",
               target]).stdout.decode()
    return re.sub(r" && sed -i -e '/\^#/d' \S+\.d$", "", out.strip().splitlines()[-1])


def rust_items(text, public=True, struct_names=r"(?:zx|fdio)_\w+"):
    """Constants and named-field structs a Rust source defines at top level.

    With public unset, private constants and fields count too, for a probe
    compiled inside the defining crate.
    """
    vis = "pub " if public else "(?:pub )?"
    consts = set(re.findall(r"^%sconst ((?:ZX|FDIO)_\w+)\s*:" % vis, text, re.M))
    structs = {}
    for m in re.finditer(r"^((?:#\[[^\n]*\]\n)*)pub struct (%s)\s*\{" % struct_names, text,
                         re.M):
        depth, i = 1, m.end()
        while depth and i < len(text):
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        fields = re.findall(r"^\s*%s(\w+)\s*:" % vis, text[m.end():i - 1], re.M)
        structs[m.group(2)] = (fields, "repr(C)" in m.group(1).replace(" ", ""))
    return consts, structs


def decode_static(ir, name):
    m = re.search(r"^@%s = .*?constant \[(\d+) x i8\] (zeroinitializer|c\"((?:[^\"\\]|\\.)*)\")"
                  % re.escape(name), ir, re.M)
    if not m:
        return None
    if m.group(2) == "zeroinitializer":
        raw = bytes(int(m.group(1)))
    else:
        raw, s, i = bytearray(), m.group(3), 0
        while i < len(s):
            if s[i] == "\\":
                if s[i + 1] == "\\":
                    raw.append(0x5C)
                    i += 2
                else:
                    raw.append(int(s[i + 1:i + 3], 16))
                    i += 3
            else:
                raw.append(ord(s[i]))
                i += 1
    return [int.from_bytes(raw[k:k + 8], "little") for k in range(0, len(raw), 8)]


def probe_errors(stderr, src_name, head_lines):
    """Return the probe entry indices rustc's JSON errors point at, and the
    subset whose name a cfg removed from this build."""
    bad, configured_out = set(), set()
    for line in stderr.splitlines():
        try:
            diag = json.loads(line)
        except ValueError:
            continue
        if diag.get("level") != "error":
            continue
        # rustc notes a name that a cfg removed from this build.
        off = any("configured out" in c.get("message", "") for c in diag.get("children", []))
        for span in diag.get("spans", []):
            if span.get("is_primary") and span["file_name"].endswith(src_name):
                i = span["line_start"] - head_lines - 1
                bad.add(i)
                if off:
                    configured_out.add(i)
    return bad, configured_out


def compile_rust_probe(template, prefix, consts, structs, preamble, tmp, tag):
    """Return ({const: (value, size)}, {struct: (size, align, {field: offset})}, dropped).

    Each dropped entry carries its reason last: "configured out" when the item
    is behind a cfg this build does not enable, "does not compile" otherwise.
    """
    entries = []
    for n in sorted(consts):
        entries.append(("K", n, None, "#[no_mangle] pub static K_%s: [u64; 2] = [%s%s as u64, "
                        "::core::mem::size_of_val(&%s%s) as u64];" % (n, prefix, n, prefix, n)))
    for s, (fields, _) in sorted(structs.items()):
        for f in fields:
            entries.append(("F", s, f, "#[no_mangle] pub static F_%s__%s: [u64; 1] = "
                            "[::core::mem::offset_of!(%s%s, %s) as u64];" % (s, f, prefix, s, f)))
        entries.append(("L", s, None, "#[no_mangle] pub static L_%s: [u64; 2] = "
                        "[::core::mem::size_of::<%s%s>() as u64, "
                        "::core::mem::align_of::<%s%s>() as u64];" % (s, prefix, s, prefix, s)))
    head = ["#![allow(non_upper_case_globals, non_snake_case, non_camel_case_types, dead_code,"
            " unused_imports)]"] + preamble.splitlines()
    dropped = []
    src = os.path.join(tmp, "probe_%s.rs" % tag)
    ll = os.path.join(tmp, "probe_%s.ll" % tag)
    for _ in range(40):
        with open(src, "w") as f:
            f.write("\n".join(head + [e[3] for e in entries]) + "\n")
        # Not str.format: the build's command line may hold braces of its own.
        cmd = template.replace("{src}", src).replace("{ll}", ll)
        out = subprocess.run(["bash", "-c", cmd], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if out.returncode == 0:
            break
        bad, configured_out = probe_errors(out.stderr.decode(errors="replace"),
                                           os.path.basename(src), len(head))
        bad = {i for i in bad if 0 <= i < len(entries)}
        if not bad:
            # Every error is in the copied source, not in a probe line.
            raise SystemExit("error: the Rust probe %s fails to compile:\n%s"
                             % (tag, out.stderr.decode(errors="replace")[-3000:]))
        dropped += [entries[i] + ("configured out" if i in configured_out else "does not compile",)
                    for i in sorted(bad)]
        entries = [e for i, e in enumerate(entries) if i not in bad]
    else:
        raise SystemExit("error: the Rust probe %s did not converge" % tag)
    with open(ll) as f:
        ir = f.read()
    values, layouts = {}, {}
    for kind, a, b, _ in entries:
        if kind == "K":
            v = decode_static(ir, "K_" + a)
            if v:
                values[a] = (v[0], v[1])
        elif kind == "L":
            v = decode_static(ir, "L_" + a)
            if v:
                layouts.setdefault(a, [None, None, {}])[0:2] = v[0:2]
        else:
            v = decode_static(ir, "F_%s__%s" % (a, b))
            if v:
                layouts.setdefault(a, [None, None, {}])[2][b] = v[0]
    # A struct whose size and alignment could not be evaluated is reported
    # through `dropped`; its field offsets alone are no layout to compare.
    return values, {k: tuple(v) for k, v in layouts.items() if v[0] is not None}, dropped


def probe_template(root, out_dir, rlib):
    """The build's own rustc command for an rlib, turned into an IR probe compile."""
    cmd = ninja_command(root, out_dir, rlib)
    m = re.search(r"--crate-name \S+ (\S+) --crate-type \S+", cmd)
    cmd, emits = re.subn(r"--emit=dep-info=\S+?,link", "--emit=llvm-ir --error-format=json", cmd)
    cmd, outs = re.subn(r" -o \S+", " -o {ll}", cmd, count=1)
    if not m or not emits or not outs:
        raise SystemExit("error: the rustc command for %s no longer has the --crate-name, "
                         "--emit=dep-info=...,link and -o this probe rewrites" % rlib)
    cmd = cmd.replace(m.group(0), "--crate-name abi_probe {src} --crate-type lib")
    cmd = re.sub(r"-Zdep-info-omit-d-target", "", cmd)
    return "cd %s && %s" % (out_dir, cmd)


def shim_rlibs(out_dir):
    """{crate: rlib} for each shim crate in the live graph."""
    live = build_graph(out_dir)[0]
    rlibs = {}
    for crate in SHIM_CRATES:
        hits = [p for p in live if p.endswith("/lib%s.rlib" % crate) and "/shim/" in p]
        if len(hits) != 1:
            raise SystemExit("error: cannot find the %s rlib in %s (%s)" % (crate, out_dir, hits))
        rlibs[crate] = hits[0]
    return rlibs


def shim_side(root, out_dir, tmp):
    """The shim's items as fuchsia_zircon_sys exports them, plus the findings for
    the fuchsia_zircon_types definitions it hides."""
    rlibs = shim_rlibs(out_dir)
    consts, structs, own = set(), {}, {}
    for crate, rlib in rlibs.items():
        cmd = ninja_command(root, out_dir, rlib)
        cmd = re.sub(r"--emit=dep-info=\S+?,link", "-Zunpretty=expanded", cmd)
        cmd = re.sub(r" -o \S+", "", cmd, count=1)
        text = run(["bash", "-c", "cd %s && %s" % (out_dir, cmd)]).stdout.decode(errors="replace")
        c, s = rust_items(text)
        own[crate] = (c, s)
        consts |= c
        structs.update(s)
    sys_rlib = rlibs["fuchsia_zircon_sys"]
    template = probe_template(root, out_dir, sys_rlib)
    template += " --extern fuchsia_zircon_sys=%s -Ldependency=%s" % (
        sys_rlib, os.path.dirname(sys_rlib))
    values, layouts, dropped = compile_rust_probe(
        template, "z::", consts, structs, "extern crate fuchsia_zircon_sys as z;", tmp, "shim")
    # fuchsia_zircon_sys re-exports fuchsia_zircon_types with a glob, and a
    # definition of its own hides the types one of the same name. The hidden
    # one is still public, so a crate that names fuchsia_zircon_types gets it:
    # measure it through that path, and fail if it differs.
    types_c, types_s = own["fuchsia_zircon_types"]
    sys_c, sys_s = own["fuchsia_zircon_sys"]
    hidden_c = types_c & sys_c
    hidden_s = {n: v for n, v in types_s.items() if n in sys_s}
    hidden = []
    if hidden_c or hidden_s:
        types_rlib = rlibs["fuchsia_zircon_types"]
        tvalues, tlayouts, tdropped = compile_rust_probe(
            template + " --extern fuchsia_zircon_types=%s" % types_rlib, "t::", hidden_c,
            hidden_s, "extern crate fuchsia_zircon_types as t;", tmp, "shim_types")
        dropped += tdropped
        hidden = shadowed_findings(values, layouts, tvalues, tlayouts)
    return values, layouts, structs, dropped, hidden


def shadowed_findings(values, layouts, tvalues, tlayouts):
    """(severity, name, text) for each hidden types definition that differs."""
    found = []
    for n, (v, _) in sorted(tvalues.items()):
        if n in values and values[n][0] != v:
            found.append(("fatal", n, "is %#x in fuchsia_zircon_types, which fuchsia_zircon_sys "
                          "hides with %#x; a crate that names the types one gets the other value"
                          % (v, values[n][0])))
    for n, layout in sorted(tlayouts.items()):
        if n in layouts and layouts[n] != layout:
            found.append(("fatal", n, "has another layout in fuchsia_zircon_types than the "
                          "fuchsia_zircon_sys definition that hides it (%s bytes vs %s)"
                          % (layout[0], layouts[n][0])))
    return found


def std_side(root, out_dir, rust, tmp):
    src = os.path.join(rust, "lib", "rustlib", "src", "rust", "library")
    items = []
    for rel in STD_SOURCES:
        with open(os.path.join(src, rel), errors="replace") as f:
            text = f.read()
        for m in re.finditer(r"^(?:pub )?type \w+\s*=[^;]+;|^(?:pub )?const (?:ZX|FDIO)_\w+\s*:"
                             r"[^;]+;", text, re.M):
            items.append(m.group(0))
        for m in re.finditer(r"^((?:#\[[^\n]*\]\n)*)pub struct (?:zx|fdio)_\w+\s*\{", text, re.M):
            depth, i = 1, m.end()
            while depth and i < len(text):
                depth += {"{": 1, "}": -1}.get(text[i], 0)
                i += 1
            attrs = "".join(a for a in re.findall(r"#\[[^\n]*\]\n", m.group(1)) if "repr" in a)
            items.append(attrs + text[m.start() + len(m.group(1)):i])
    body = "\n".join(items)
    # The definitions refer to std-internal paths; give them core's.
    body = body.replace("crate::sync::atomic::Atomic<u32>", "::core::sync::atomic::AtomicU32")
    body = re.sub(r"^const ", "pub const ", body, flags=re.M)
    body = re.sub(r"^type ", "pub type ", body, flags=re.M)
    preamble = ("mod s {\nuse ::core::ffi::{c_char, c_int, c_void};\npub type size_t = usize;\n" +
                body + "\n}")
    consts, structs = rust_items(body)
    sys_rlib = shim_rlibs(out_dir)["fuchsia_zircon_sys"]
    values, layouts, dropped = compile_rust_probe(
        probe_template(root, out_dir, sys_rlib), "s::", consts, structs, preamble, tmp, "std")
    return values, layouts, structs, dropped


def runtime_side(root, out_dir, tmp):
    """std_runtime's own constants and structs, read inside a copy of the crate."""
    with open(os.path.join(root, STD_RUNTIME), errors="replace") as f:
        text = f.read()
    consts, structs = rust_items(text, public=False, struct_names=r"\w+")
    structs = {k: v for k, v in structs.items() if v[1] and v[0]}
    sys_rlib = shim_rlibs(out_dir)["fuchsia_zircon_sys"]
    values, layouts, dropped = compile_rust_probe(
        probe_template(root, out_dir, sys_rlib), "", consts, structs, text, tmp, "runtime")
    return values, layouts, structs, dropped


# Comparison.

def shim_users(out_dir):
    """Sources of the live modern crates that link a shim crate.

    fuchsia_zircon_sys and fuchsia_zircon_types define the items; every other
    crate built against any shim crate, the higher-level fuchsia_zircon
    included, is a user.
    """
    files, edge = set(), None

    def finish(e):
        # A crate the default build does not make cannot reach an image.
        if e and e["links_shim"] and not e["defines"] and \
                os.path.exists(os.path.join(out_dir, e["output"])):
            files.update(os.path.normpath(os.path.join(out_dir, f)) for f in e["sources"])

    for line in live_ninja_lines(out_dir):
        m = re.match(r"build (\S+?)(?: \|[^:]*)?: (rust_rlib|rust_bin) (\S+)", line)
        if m:
            finish(edge)
            edge = {"links_shim": False, "sources": {m.group(3)}, "output": m.group(1),
                    "defines": re.search(r"/libfuchsia_zircon_(sys|types)\.rlib$", m.group(1))}
        elif line.startswith("build "):
            finish(edge)
            edge = None
        elif edge and line.startswith("  externs ="):
            edge["links_shim"] = bool(re.search(r"--extern fuchsia_zircon(_sys|_types)?=", line))
        elif edge and line.startswith("  sources ="):
            edge["sources"].update(line.split("=", 1)[1].split())
    finish(edge)
    return files


# Syscall use. The struct comparison above pairs Rust and C by name and reads
# only the shim, std and std_runtime, so a struct is checked only if it comes
# from there. These rules make sure that it does.

# Syscalls with a void* parameter whose type another argument chooses: a
# get_info topic, a property, a thread or vcpu state kind, a policy, a log
# record.
SELECTOR_BUFFERS = {"object_get_info", "object_get_property", "object_set_property",
                    "thread_read_state", "thread_write_state", "vcpu_read_state",
                    "vcpu_write_state", "job_set_policy", "log_read", "log_write",
                    "debuglog_read", "debuglog_write", "iommu_create",
                    "pager_query_dirty_ranges"}
# The one crate that may declare each kind of zx_* FFI, where upstream keeps
# it: kernel syscalls in zx-sys, and the zircon/process.h runtime functions
# (zx_take_startup_handle, zx_job_default and the like) in fuchsia-runtime.
SYSCALL_DECLARER = "/shim/zircon/fuchsia_zircon_sys/"
RUNTIME_DECLARER = "/shim/fuchsia_runtime/"
# Third-party crates, vendored from crates.io or forked from it. They declare
# their own externs, as upstream Fuchsia's copies do, and are not rewritten.
VENDORED = "/third_party/rust-crates/"
PASSES = re.compile(r"//\s*zx-abi:\s*passes\s+(\S+)")
SHIM_PATHS = ("fuchsia_zircon_sys::", "fuchsia_zircon_types::")


def struct_syscalls(header_text, c_layouts):
    """{syscall: struct names} for the syscalls that take a kernel struct.

    The names are the kernel structs its parameters point to, so the call
    always passes one of them. An empty set means only a void* parameter whose
    type another argument chooses, which may also be bytes.
    """
    names = {}
    for m in re.finditer(r"extern \w+ zx_(\w+)\(\s*(.*?)\)\s*__\w+", header_text, re.S):
        name, params = m.groups()
        for p in params.split(","):
            p = re.sub(r"ZX_SYSCALL_PARAM_ATTR\(\w+\)|\bconst\b", "", p).strip()
            if "*" in p and p.split("*")[0].strip() in c_layouts:
                names.setdefault(name, set()).add(p.split("*")[0].strip())
        if name in SELECTOR_BUFFERS:
            names.setdefault(name, set())
    return names


def runtime_functions(root):
    """The zx_* functions zircon/process.h declares: the C runtime's."""
    with open(os.path.join(root, PUBLIC_INCLUDE, "zircon", "process.h")) as f:
        text = re.sub(r"/\*.*?\*/|//[^\n]*", "", f.read(), flags=re.S)
    return set(re.findall(r"\b(_?zx_\w+)\s*\(", text))


def built_crates(root, out_dir):
    """(output, root source, sources) of each live modern Rust crate the build made.

    The sources are every file rustc read for the crate, from the dep-info
    ninja keeps in its deps log, so a module gn does not list (a vendored
    crate lists none) is still one. A crate with no deps record has an unknown
    module set, and its sources are None.
    """
    crates, edge, graph, defaults = [], None, {}, []
    for line in list(live_ninja_lines(out_dir)) + ["build end"]:
        if line.startswith("default "):
            defaults += line.split()[1:]
        b = re.match(r"build (.*?)(?<!\$): \S+(.*)", line)
        if b:
            ins = [t for t in b.group(2).split() if t not in ("|", "||")]
            for out in b.group(1).split():
                if out != "|":
                    graph[out] = ins
        m = re.match(r"build (\S+?)(?: \|[^:]*)?: (rust_rlib|rust_bin) (\S+)", line)
        if m or line.startswith("build "):
            if edge and os.path.exists(os.path.join(out_dir, edge[0])):
                crates.append(edge)
            edge = (m.group(1), m.group(3), {m.group(3)}) if m else None
        elif edge and line.startswith("  sources ="):
            edge[2].update(line.split("=", 1)[1].split())
    # A crate output an older build left behind, which the default targets
    # no longer reach, is not part of this build. With no default statement
    # ninja builds every output, so every crate counts.
    crates = default_reachable(crates, graph, defaults)
    deps = ninja_deps(root, out_dir, [c[0] for c in crates])
    # ninja keys its deps log by the canonical path: the log records a crate
    # built at the out dir's root, which gn names ./name, as name.
    for output, _, _ in crates:
        if output not in deps and os.path.normpath(output) in deps:
            deps[output] = deps[os.path.normpath(output)]
    return [(output, src, sorted(sources | deps[output]) if output in deps else None)
            for output, src, sources in crates]


def default_reachable(crates, graph, defaults):
    """The crates the default targets reach; an error if that is none of them."""
    if not defaults:
        return crates
    missing = [d for d in defaults if d not in graph]
    if missing:
        raise SystemExit("error: the ninja default target %s is not in the build graph"
                         % " ".join(missing))
    reached, pending = set(), list(defaults)
    while pending:
        node = pending.pop()
        if node not in reached:
            reached.add(node)
            pending += graph.get(node, [])
    kept = [c for c in crates if c[0] in reached]
    # Every crate cut off would mean a graph this walk misreads, and a scan
    # of nothing that passes.
    if crates and not kept:
        raise SystemExit("error: none of the %d built Rust crates is reachable from the "
                         "ninja default target %s" % (len(crates), " ".join(defaults)))
    return kept


def crate_owner(root, out_dir, crate_root):
    """Which layer a crate is, from its root source rather than its output path:
    a vendored rlib may be written anywhere under obj/."""
    path = "/" + os.path.relpath(os.path.normpath(os.path.join(out_dir, crate_root)), root)
    return ("sys" if SYSCALL_DECLARER in path else
            "runtime" if RUNTIME_DECLARER in path else
            "vendored" if VENDORED in path else None)


def ninja_deps(root, out_dir, outputs):
    """{output: the files its deps log records} for those ninja has a record of."""
    deps = {}
    for i in range(0, len(outputs), 200):
        deps.update(parse_ninja_deps(run(
            [os.path.join(root, "buildtools", "ninja"), "-C", out_dir, "-t", "deps"] +
            outputs[i:i + 200]).stdout.decode(errors="replace")))
    return deps


def parse_ninja_deps(text):
    """{output: files} from `ninja -t deps`; an output with no record is absent."""
    deps, current = {}, None
    for line in text.splitlines():
        m = re.match(r"(\S+): #deps \d+", line)
        if m:
            current = deps.setdefault(m.group(1), set())
        elif line.startswith("    ") and current is not None:
            current.add(line.strip())
        else:
            current = None
    return deps


def code_only(text):
    """text with comments and string literals blanked, keeping line numbers."""
    def blank(m):
        return re.sub(r"[^\n]", " ", m.group(0))
    return re.sub(r'//[^\n]*|/\*.*?\*/|\b[bc]?r(#*)".*?"\1|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])\'',
                  blank, text, flags=re.S)


def enclosing_fn(code, pos):
    """The text of the innermost fn body around pos, or the whole file."""
    best = code
    for m in re.finditer(r"\bfn\s+\w+[^{;]*\{", code[:pos]):
        depth, i = 1, m.end()
        while i < len(code) and depth:
            depth += {"{": 1, "}": -1}.get(code[i], 0)
            i += 1
        if i > pos:
            best = code[m.start():i]
    return best


def syscall_use_findings(path, label, text, struct_calls, shim_structs, owner, runtime):
    """Findings for one source file: zx_* declarations and direct struct calls.

    owner is "sys" for fuchsia_zircon_sys, "runtime" for fuchsia_runtime,
    "vendored" for a third-party crate and None for every other crate; runtime
    holds zircon/process.h's functions.
    """
    found, code, lines = [], code_only(text), text.splitlines()

    def where(pos):
        return "%s:%d" % (label, code.count("\n", 0, pos) + 1)

    # Rule 1: an extern declaration (no body) of a zx_* symbol.
    for m in re.finditer(r"\bfn\s+(\w+)\s*\(", code):
        depth, i = 1, m.end()
        while i < len(code) and depth:
            depth += {"(": 1, ")": -1}.get(code[i], 0)
            i += 1
        end = re.search(r"[;{]", code[i:])
        if not end or end.group(0) != ";":
            continue
        # Only the attributes directly before this fn name its symbol. Comments
        # may sit among them; they are blank in code, so the span is found there
        # and the attribute values, blank in code too, are read from text.
        attrs = re.search(r"((?:#\[[^\]]*\]\s*)*)(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?$",
                          code[:m.start()]).span(1)
        # link_name may also sit inside a cfg_attr, as libc-like crates write
        # it. One this cannot read could name any symbol, so it fails.
        attr_text = text[attrs[0]:attrs[1]]
        link = re.search(r'\blink_name\s*=\s*"(\w+)"', attr_text)
        if not link and re.search(r"\blink_name\b", attr_text):
            found.append(("fatal", "use", "-", m.group(1), "at %s has a link_name this check "
                          "cannot read, so the symbol it binds is unchecked; write it as "
                          '#[link_name = "..."]' % where(m.start())))
            continue
        symbol = link.group(1) if link else m.group(1)
        if not re.match(r"_?zx_\w+$", symbol):
            continue
        # The C runtime's functions belong to fuchsia_runtime; every other zx_*
        # symbol (a syscall, a vDSO helper, a modern-only name) to the sys crate.
        if symbol in runtime:
            if owner != "runtime":
                found.append(("fatal", "use", "-", symbol, "is declared at %s; a zx_* runtime "
                              "function (zircon/process.h) is declared only in fuchsia_runtime, "
                              "as upstream's fuchsia-runtime does" % where(m.start())))
        elif owner == "vendored" and symbol.lstrip("_")[3:] not in struct_calls:
            # A third-party crate may declare a syscall that takes no kernel
            # struct; zx_abi_ir_check.py still checks every call to it. One
            # that takes a struct would carry a definition no gate compares.
            continue
        elif owner != "sys":
            found.append(("fatal", "use", "-", symbol, "is declared at %s; a zx_* symbol other "
                          "than zircon/process.h's is declared only in fuchsia_zircon_sys, so "
                          "use that declaration or the fuchsia_zircon API that wraps it"
                          % where(m.start())))
    # Rule 2: a direct call to a struct-carrying syscall, in any crate.
    for m in re.finditer(r"\b(_?zx_(\w+))\s*\(", code):
        if m.group(2) not in struct_calls or re.search(r"\bfn\s+$", code[:m.start()]):
            continue
        # The annotation is on the call's line or in the comment lines directly
        # above it, so it cannot cover a later call.
        line = code.count("\n", 0, m.start())
        above = []
        for i in range(line - 1, -1, -1):
            if not lines[i].strip().startswith("//"):
                break
            above.append(lines[i])
        note = next((PASSES.search(l) for l in [lines[line]] + above if PASSES.search(l)), None)
        if note is None:
            found.append(("fatal", "use", "-", m.group(1), "is called directly at %s; call it "
                          "through the fuchsia_zircon API, or name the struct it passes with "
                          "// zx-abi: passes fuchsia_zircon_sys::<type>" % where(m.start())))
            continue
        passed = note.group(1).split("::")[-1]
        params = struct_calls[m.group(2)]
        if note.group(1) == "bytes" and params:
            found.append(("fatal", "use", "-", m.group(1), "at %s says it passes bytes, but "
                          "this syscall's parameter is a kernel struct; name the shim struct"
                          % where(m.start())))
        elif note.group(1) != "bytes" and (
                not note.group(1).startswith(SHIM_PATHS) or passed not in shim_structs or
                not re.search(r"\b%s\b" % re.escape(passed), enclosing_fn(code, m.start()))):
            found.append(("fatal", "use", "-", m.group(1), "at %s says it passes %s, which is "
                          "not a shim struct the calling function uses" % (where(m.start()),
                                                                           note.group(1))))
        # A typed parameter fixes the struct, so the annotation must name it;
        # only a selector's void* may carry another.
        elif (note.group(1) != "bytes" and params and passed not in params and
              m.group(2) not in SELECTOR_BUFFERS):
            found.append(("fatal", "use", "-", m.group(1), "at %s says it passes %s, but this "
                          "syscall takes %s" % (where(m.start()), note.group(1),
                                                " or ".join(sorted(params)))))
    # A struct syscall used other than by calling it by name, as an alias or a
    # function value, could be called where this check does not see it.
    uses = [(a.start(), a.end()) for a in re.finditer(r"\buse\b[^;]*;", code)]
    for m in re.finditer(r"\b(_?zx_(\w+))\b(?!\s*\()", code):
        if m.group(2) not in struct_calls or re.search(r"\bfn\s+$", code[:m.start()]):
            continue
        in_use = any(a <= m.start() < b for a, b in uses)
        if in_use and not re.match(r"\s+as\s+\w", code[m.end():]):
            continue
        found.append(("fatal", "use", "-", m.group(1), "is %s at %s, which hides its calls "
                      "from this check" % ("imported under another name" if in_use else
                                           "used as a value", where(m.start()))))
    return found


def syscall_use(root, out_dir, cpu, header_text, c_layouts, shim_structs):
    """Apply both rules to the sources of every built modern crate."""
    struct_calls = struct_syscalls(header_text, c_layouts)
    runtime = runtime_functions(root)
    found, seen = [], set()
    for output, crate_root, sources in built_crates(root, out_dir):
        if sources is None:
            found.append(("fatal", "use", "-", output, "has no dep-info in ninja's deps log, "
                          "so its modules are unknown and unchecked; rebuild it"))
            continue
        owner = crate_owner(root, out_dir, crate_root)
        for src in sources:
            path = os.path.normpath(os.path.join(out_dir, src))
            if (path, owner) in seen or not path.endswith(".rs"):
                continue
            seen.add((path, owner))
            try:
                with open(path, errors="replace") as f:
                    text = f.read()
            except OSError as e:
                found.append(("fatal", "use", "-", os.path.relpath(path, root),
                              "is a source of %s but cannot be read (%s), so it is "
                              "unchecked" % (output, e.strerror)))
                continue
            found += syscall_use_findings(path, os.path.relpath(path, root), text,
                                          struct_calls, shim_structs, owner, runtime)
    return [(sev, side, cpu, name, text) for sev, side, _, name, text in found]


def shim_references(out_dirs):
    """Count the shim users' source files that name each ZX_/zx_/FDIO_ item.

    Constants are folded at compile time, so no object records which ones a
    caller passes; the sources of the crates that link the shim are the only
    place to see it.
    """
    uses = collections.Counter()
    for path in sorted(set().union(*(shim_users(d) for d in out_dirs))):
        with open(path, errors="replace") as f:
            for word in set(re.findall(r"\b(?:ZX|FDIO|zx|fdio)_\w+", f.read())):
                uses[word] += 1
    return uses


SHIM_DIR = "garnet/lib/rust/crates/shim/zircon"
ANNOTATION = re.compile(r"//\s*zx-abi:\s*(kernel name|translated by)\s+(\S+)")


def shim_annotations(root):
    """Map each annotated shim item to its (kind, target) annotations.

    A modern-only item the shim still uses carries one at its definition:
    `// zx-abi: kernel name ZX_...` when the kernel has the same value under
    another name, or `// zx-abi: translated by crate::Type::fn` when shim code
    turns it into something the kernel understands before any syscall.
    """
    notes = collections.defaultdict(list)
    for crate in SHIM_CRATES + ["fuchsia_zircon_status"]:
        path = os.path.join(root, SHIM_DIR, crate, "src", "lib.rs")
        if not os.path.exists(path):
            continue
        pending = []
        with open(path, errors="replace") as f:
            for line in f:
                m = ANNOTATION.search(line)
                if m:
                    pending.append((m.group(1), m.group(2)))
                    continue
                # Comments, attributes and blank lines sit between an
                # annotation and the item it belongs to.
                if line.strip().startswith(("//", "#[")) or not line.strip():
                    continue
                d = re.match(r"\s*(?:pub\s+)?(?:const|struct)\s+(\w+)|\s*(\w+)\s*=", line)
                if d and pending:
                    notes[d.group(1) or d.group(2)] += pending
                pending = []
    return notes


def shim_function_mentions(root, target, name):
    """Whether shim function `crate::Type::fn` (or `crate::fn`) can translate `name`.

    It must exist, name the item and never pass it as a syscall argument. This
    is a check of where the name appears, not of what the function does with
    it: a translator that stores the item and passes the variable to the
    syscall unchanged is accepted, so each annotation still needs review.
    """
    parts = target.split("::")
    if len(parts) not in (2, 3):
        return False
    path = os.path.join(root, SHIM_DIR, parts[0], "src", "lib.rs")
    if not os.path.exists(path):
        return False
    with open(path, errors="replace") as f:
        text = f.read()

    def block(start):
        depth, i = 1, start
        while depth and i < len(text):
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        return text[start:i]

    # The function may use the item through a typed constant defined from it,
    # as in `VmoOp::ZERO`.
    aliases = set(re.findall(r"\bconst\s+(\w+)\b[^;]*?\b%s\b" % re.escape(name), text))
    pattern = r"\b%s\b" % re.escape(name)
    if aliases:
        pattern += r"|::(?:%s)\b" % "|".join(sorted(aliases))
    scopes = [text]
    if len(parts) == 3:
        scopes = [block(m.end()) for m in re.finditer(
            r"\bimpl\b[^{;]*?\b%s\b[^{;]*\{" % re.escape(parts[1]), text)]
    for scope in scopes:
        for m in re.finditer(r"\bfn\s+%s\b[^{;]*\{" % re.escape(parts[-1]), scope):
            body = scope[m.end():]
            depth, i = 1, 0
            while depth and i < len(body):
                depth += {"{": 1, "}": -1}.get(body[i], 0)
                i += 1
            body = body[:i]
            if re.search(pattern, body) and not any(
                    re.search(pattern, args) for args in syscall_arguments(body)):
                return True
    return False


def syscall_arguments(text):
    """The argument lists of the zx_* calls in `text`."""
    for m in re.finditer(r"\b_?zx_\w+\s*\(", text):
        depth, i = 1, m.end()
        while depth and i < len(text):
            depth += {"(": 1, ")": -1}.get(text[i], 0)
            i += 1
        yield text[m.end():i - 1]


def kernel_accepts(root):
    """Values the kernel accepts for a constant besides its own definition.

    The waiting syscalls map modern Fuchsia's INT64_MAX ZX_TIME_INFINITE to this
    kernel's, or, on a kernel without that mapping, std_runtime does before
    each syscall that takes a deadline; the mapping is read from the source so
    the check stops accepting the value if it goes away.
    """
    accepted = {}
    try:
        with open(os.path.join(root, KERNEL_SYSCALLS_PRIV), errors="replace") as f:
            text = f.read()
    except OSError:
        text = ""
    if re.search(r"#define ZX_TIME_INFINITE_MODERN \(\(zx_time_t\)INT64_MAX\)", text) and \
            re.search(r"deadline >= ZX_TIME_INFINITE_MODERN \? ZX_TIME_INFINITE : deadline", text):
        accepted["ZX_TIME_INFINITE"] = {2 ** 63 - 1}
    elif runtime_translates_deadlines(root):
        accepted["ZX_TIME_INFINITE"] = {2 ** 63 - 1}
    # std compares a process's return code with modern Fuchsia's
    # ZX_TASK_RETCODE_EXCEPTION_KILL. A kernel that does not define it kills a
    # process for an unhandled exception with the return code -1, like any
    # other kill, so std's comparison never matches and it reports return code
    # -1: a failure either way. Nothing passes the value to the kernel.
    if not re.search(r"\bZX_TASK_RETCODE_EXCEPTION_KILL\b", kernel_headers_text(root)):
        accepted["ZX_TASK_RETCODE_EXCEPTION_KILL"] = {(-1028) & (2 ** 64 - 1)}
    return accepted


def kernel_headers_text(root):
    """The text of the kernel's public zircon headers (types.h and syscalls/)."""
    out = []
    base = os.path.join(root, "zircon/system/public/zircon")
    for d, _, files in os.walk(base):
        for f in files:
            if f.endswith(".h"):
                with open(os.path.join(d, f), errors="replace") as h:
                    out.append(h.read())
    return "\n".join(out)


# The rustc link templates that wrap std_runtime's syscalls into every Rust
# binary and unit test.
RUST_LINK_TEMPLATES = ["build/rust/rustc_binary.gni", "build/rust/rustc_library.gni"]
SYSCALLS_ABIGEN = "zircon/system/public/zircon/syscalls.abigen"


# The waiting syscalls OTG's kernels map INT64_MAX in ("Treat INT64_MAX
# deadlines as infinite"), and std_runtime does for a kernel without that
# mapping. zx_nanosleep and zx_timer_set keep their deadline in both.
WAITING_SYSCALLS = ["zx_object_wait_one", "zx_object_wait_many", "zx_port_wait",
                    "zx_futex_wait", "zx_channel_call"]


def deadline_syscalls(root):
    """The waiting syscalls this kernel has (from abigen) that take a deadline."""
    names = set()
    with open(os.path.join(root, SYSCALLS_ABIGEN), errors="replace") as f:
        text = f.read()
    for m in re.finditer(r"^syscall (\w+)[^\n]*\n\s*\(([^)]*)\)", text, re.M):
        if re.search(r"\bdeadline: zx_time_t\b", m.group(2)) and \
                "zx_" + m.group(1) in WAITING_SYSCALLS:
            names.add("zx_" + m.group(1))
    return names


def runtime_translates_deadlines(root):
    """Whether a kernel without the INT64_MAX mapping gets it from std_runtime.

    Nebula's release kernel keeps UINT64_MAX as its only infinite deadline;
    std_runtime then maps modern INT64_MAX to it for the waiting syscalls, as
    __wrap_ functions that every Rust link wraps in. Read from
    the sources, so the check stops accepting INT64_MAX if the mapping, a
    wrapper or a link template's --wrap goes away.
    """
    try:
        with open(os.path.join(root, STD_RUNTIME), errors="replace") as f:
            rt = f.read()
        links = []
        for t in RUST_LINK_TEMPLATES:
            with open(os.path.join(root, t), errors="replace") as f:
                links.append(f.read())
        wanted = deadline_syscalls(root)
    except OSError:
        return False
    if not wanted or not re.search(
            r"const ZX_TIME_INFINITE_MODERN: ZxTime = i64::MAX;", rt) or not re.search(
            r"if deadline == ZX_TIME_INFINITE_MODERN \{ ZX_TIME_INFINITE as ZxTime \}", rt):
        return False
    for name in wanted:
        wrapper = re.search(r"fn __wrap_%s\((.*?)\n\}" % name, rt, re.S)
        if not wrapper or "kernel_deadline(deadline)" not in wrapper.group(1):
            return False
        flag = '"-Clink-arg=-Wl,--wrap=%s"' % name
        # every rustc link site (two in rustc_binary.gni, one in rustc_library.gni)
        if any(text.count(flag) < text.count('"-Clink-arg=-Wl,--wrap=zx_futex_wait"')
               for text in links):
            return False
    return True


def shim_const_types(root):
    """The type each shim constant is declared with, from multiconst! or const."""
    types = {}
    for crate in SHIM_CRATES:
        path = os.path.join(root, SHIM_DIR, crate, "src", "lib.rs")
        if not os.path.exists(path):
            continue
        with open(path, errors="replace") as f:
            text = re.sub(r"//[^\n]*", "", f.read())
        for m in re.finditer(r"\bmulticonst!\(\s*(\w+)\s*,\s*\[(.*?)\]\s*\)", text, re.S):
            for n in re.findall(r"\b((?:ZX|FDIO)_\w+)\s*=", m.group(2)):
                types[n] = m.group(1)
        for n, t in re.findall(r"\bconst\s+((?:ZX|FDIO)_\w+)\s*:\s*([\w:]+)", text):
            types[n] = t.split("::")[-1]
    return types


def family(name, types):
    """What makes two constants rivals for one value: the declared type when
    it is a zx typedef, else the name less its last word."""
    t = types.get(name)
    return t if t and t not in PRIMITIVES else name.rsplit("_", 1)[0]


def annotated(notes, root, name, value, c_values, types=None):
    """None when an annotation accounts for a modern-only item, else why not."""
    types = types or {}
    if not notes.get(name):
        return "and it carries no zx-abi annotation"
    for kind, target in notes[name]:
        # A kernel name is another spelling of the same meaning. One the shim
        # also defines in the same family is a second meaning that only
        # shares the value, as ZX_THREAD_STATE_FP_REGS shared 1 with
        # ZX_THREAD_STATE_SINGLE_STEP.
        if kind == "kernel name" and target in types and family(target, types) == \
                family(name, types):
            return ("and its annotation names %s, which the shim defines separately in the "
                    "same family; that is another meaning with the same value" % target)
        if kind == "kernel name":
            if target in c_values and value is not None and c_values[target][0] == value:
                continue
            return "and its annotation names %s, which the 2018 headers %s" % (
                target, "define as %#x" % c_values[target][0] if target in c_values
                else "do not define")
        if not shim_function_mentions(root, target, name):
            return ("and its annotation names %s, which is not a shim function that "
                    "translates it before any syscall" % target)
    return None


def compare(side, values, layouts, structs, c_values, c_layouts, cpu, findings, refs=None,
            accepted=None, notes=None, root=None, types=None):
    """Compare one Rust side with its reference, the 2018 headers by default.

    refs maps a name to the label of a different reference it was checked
    against, std_runtime for what the std_runtime shim translates.
    """
    refs = refs or {}
    accepted = accepted or {}
    where = lambda n: refs.get(n, "the 2018 headers")  # noqa: E731
    signal_all = c_values.get("__ZX_OBJECT_SIGNAL_ALL", (None,))[0]
    # A constant the 2018 headers lack is fatal when a 2018 constant of the
    # same family has its value: the kernel then reads it as that other
    # meaning. The family is the declared type, or for a plain integer type
    # the name less its last word; either kind of match counts.
    types = types or {}
    by_value = collections.defaultdict(set)
    for n, (v, _) in c_values.items():
        by_value[(n.rsplit("_", 1)[0], v)].add(n)
        if n in types and types[n] not in PRIMITIVES:
            by_value[(types[n], v)].add(n)
    for n, (v, size) in sorted(values.items()):
        if v in accepted.get(n, ()):
            continue
        # The generic object signals are bits 0 to 23 in both, though 2018
        # spells only some of them ZX_OBJECT_SIGNAL_n.
        signal = re.match(r"ZX_OBJECT_SIGNAL_(\d+)$", n)
        if signal and n not in c_values and signal_all is not None:
            if v != 1 << int(signal.group(1)) or not v & signal_all:
                findings.append(("fatal", side, cpu, n, "is %#x, not object signal bit %s"
                                 % (v, signal.group(1))))
            continue
        if n not in c_values and "__" + n in c_values and n not in refs:
            c_values = dict(c_values)
            c_values[n] = c_values["__" + n]
        if n not in c_values and notes is not None:
            why = annotated(notes, root, n, v, c_values, types)
            if why is None:
                continue
        if n not in c_values:
            twins = sorted(by_value.get((n.rsplit("_", 1)[0], v), set()) |
                           by_value.get((family(n, types), v), set()))
            if twins:
                findings.append(("fatal", side, cpu, n, "not in %s, and its value %#x is %s "
                                 "there%s" % (where(n), v, " / ".join(twins),
                                              ", " + why if notes is not None else "")))
            else:
                findings.append(("medium", side, cpu, n, "not in %s (value %#x)%s" % (
                    where(n), v, " " + why if notes is not None else "")))
            continue
        # A constant is not passed by type, so only its value matters; the
        # argument types it travels in are zx_abi_ir_check.py's job.
        cv, csize = c_values[n]
        bits = 8 * min(size, csize)
        mask = (1 << bits) - 1

        def fits(x):
            # Zero- or sign-extended from the narrower width, as the probes'
            # 64-bit casts leave a value that the narrower type can hold.
            return x >> bits in (0, (1 << (64 - bits)) - 1)

        if (v & mask) != (cv & mask) or not fits(v) or not fits(cv):
            findings.append(("fatal", side, cpu, n, "is %#x in Rust and %#x in %s"
                             % (v, cv, where(n))))
    for s, (size, align, fields) in sorted(layouts.items()):
        declared, repr_c = structs.get(s, ([], True))
        if s not in c_layouts:
            why = annotated(notes, root, s, None, c_values, types) if notes is not None else ""
            if why is None:
                continue
            findings.append(("medium", side, cpu, s, "struct not in %s (%s bytes)%s"
                             % (where(s), size, " " + why if why else "")))
            continue
        csize, calign, cfields = c_layouts[s]
        if not repr_c:
            findings.append(("high", side, cpu, s, "is not #[repr(C)], so its layout is "
                             "unspecified"))
        if size != csize:
            findings.append(("high", side, cpu, s, "is %s bytes in Rust and %d in %s"
                             % (size, csize, where(s))))
        if align != calign:
            findings.append(("medium", side, cpu, s, "aligns to %s in Rust and %d in %s"
                             % (align, calign, where(s))))
        leaves = collections.defaultdict(list)
        for path, off in cfields.items():
            leaves[path.split(".")[-1]].append((path, off))
        starts = {o: p for p, o in cfields.items() if "." not in p}
        for f in declared:
            if f not in fields:
                continue
            off = fields[f]
            renamed = [o for p, o in cfields.items() for alias in FIELD_RENAMES.get(f, [])
                       if p == alias or p.startswith(alias + "@")]
            if f in cfields:
                coff = cfields[f]
            elif len(leaves.get(f, [])) == 1:
                coff = leaves[f][0][1]
            elif off in renamed:
                coff = off
            elif PADDING.match(f) and (KERNEL_FILLED.match(s) or not any(
                    off <= o < padding_end(off, fields, size) for o in cfields.values())):
                # Rust padding where C has none, or over a field of a struct
                # only the kernel writes, is never read; it matters only if
                # it changes the size, checked above. Over a field of a
                # struct Rust passes in, the kernel would read it as that
                # field, wherever in the padding that field starts.
                continue
            else:
                findings.append(("high", side, cpu, s, "field %s (offset %d) is not in %s"
                                 % (f, off, where(s))))
                continue
            if off != coff:
                findings.append(("fatal", side, cpu, s, "field %s is at offset %d in Rust and "
                                 "%d in %s" % (f, off, coff, where(s))))


def padding_end(off, fields, size):
    """Where the Rust field at `off` ends: the next field's offset, or the size."""
    later = [o for o in fields.values() if o > off]
    return min(later) if later else size if isinstance(size, int) else off + 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fuchsia-dir", default=os.getcwd())
    parser.add_argument("--out-dir", action="append",
                        help="build directory to check; may be repeated (default: "
                             "$FUCHSIA_BUILD_DIR, else the one fx's .config names)")
    parser.add_argument("--abigen", help="abigen host tool (default: %s)" % ABIGEN_TOOL)
    parser.add_argument("--report-only", action="store_true")
    parser.add_argument("--verbose", action="store_true",
                        help="also list the Rust items the probe could not evaluate")
    args = parser.parse_args(argv)
    root = os.path.abspath(args.fuchsia_dir)
    if not args.out_dir:
        out_dir = default_out_dir(root)
        if not out_dir:
            parser.error("pass --out-dir, set FUCHSIA_BUILD_DIR, or run fx set first")
        args.out_dir = [out_dir]

    clang = os.path.join(root, CLANG)
    abigen_tool = args.abigen or os.path.join(root, ABIGEN_TOOL)
    accepted = kernel_accepts(root)
    notes = shim_annotations(root)
    types = shim_const_types(root)
    rust = next((os.path.join(root, r) for r in RUST_MODERN
                 if os.path.isdir(os.path.join(root, r, "lib", "rustlib"))), None)
    if not rust:
        raise SystemExit("error: no modern Rust toolchain under %s" % " or ".join(RUST_MODERN))
    findings, summary, skipped, broken = [], [], [], []
    for out_dir in args.out_dir:
        # ninja's paths are relative to the real directory, which a build
        # dir such as nebula's out/arm64 reaches through a symlink.
        out_dir = os.path.realpath(out_dir)
        cpu = target_cpu(out_dir)
        with tempfile.TemporaryDirectory() as tmp:
            sysroot = zircon_sysroot_include(root, out_dir, cpu)
            c_values, c_layouts, c_dropped = c_side(root, abigen_tool, clang, TRIPLES[cpu],
                                                    tmp, sysroot)
            sides = {}
            for side, fn in (("shim", lambda: shim_side(root, out_dir, tmp)),
                             ("rt", lambda: runtime_side(root, out_dir, tmp)),
                             ("std", lambda: std_side(root, out_dir, rust, tmp))):
                result = fn()
                values, layouts, structs, dropped = sides[side] = result[:4]
                # Only the shim side also reports the definitions it hides.
                for sev, n, text in (result[4] if len(result) > 4 else []):
                    findings.append((sev, side, cpu, n, text))
                summary.append("%s [%s]: %d constants, %d structs compared; %d items not "
                               "evaluable" % (side, cpu, len(values), len(layouts), len(dropped)))
                for d in dropped:
                    line = "%s [%s]: %s (%s)" % (side, cpu, d[3].split("=", 1)[0].strip(), d[-1])
                    # An item the probe cannot evaluate is an item left
                    # unchecked; only one the build's cfg removed is absent.
                    (skipped if d[-1] == "configured out" else broken).append(line)
            # A header the C probe had to drop leaves its names without a kernel
            # value. That is only a gap if a Rust side defines one of them.
            rust_names = set().union(*(set(v) | set(l) for v, l, _, _ in sides.values()))
            for h in c_dropped:
                used = sorted(header_names(root, h) & rust_names)
                (broken if used else skipped).append(
                    "C [%s]: header %s does not compile on its own%s" % (
                        cpu, h, "; it defines %s, which Rust uses" % ", ".join(used)
                        if used else ""))
            # std_runtime: its constants, and the structs that mirror the kernel.
            rt_values, rt_layouts, rt_structs, _ = sides["rt"]
            # std_runtime is a translation layer: its modern-side constants
            # (the fdio API it implements, the modern process flags) are
            # checked against std below, and only names the kernel also
            # defines are checked against the kernel.
            compare("rt", {n: v for n, v in rt_values.items() if n in c_values},
                    {c: rt_layouts[r] for r, c in RUNTIME_KERNEL_MIRRORS.items() if r in rt_layouts},
                    {c: rt_structs[r] for r, c in RUNTIME_KERNEL_MIRRORS.items() if r in rt_structs},
                    c_values, c_layouts, cpu, findings, accepted=accepted)
            # std and the shim: every modern Rust link wraps the calls that
            # std_runtime translates, so those items are checked against
            # std_runtime's mirrors rather than the kernel.
            mask = rt_values.get("ZX_INFO_TOPIC_MASK", (None,))[0]
            for side in ("shim", "std"):
                values, layouts, structs, _ = sides[side]
                ref_values, ref_layouts, refs = dict(c_values), dict(c_layouts), {}
                values = dict(values)
                for n in values:
                    if n in rt_values and n in TRANSLATED_CONSTANTS:
                        ref_values[n], refs[n] = rt_values[n], "std_runtime"
                        # std_runtime accepts any version of a topic it translates.
                        if mask is not None and n.startswith("ZX_INFO_"):
                            values[n] = (values[n][0] & mask, values[n][1])
                for st, r in STD_RUNTIME_MIRRORS.items():
                    if r in rt_layouts:
                        ref_layouts[st], refs[st] = rt_layouts[r], "std_runtime " + r
                compare(side, values, layouts, structs, ref_values, ref_layouts, cpu, findings,
                        refs, accepted, notes if side == "shim" else None, root,
                        types if side == "shim" else None)
            # Every struct a syscall gets must be one of those just compared.
            with open(syscall_header(root, abigen_tool, tmp)) as f:
                header_text = f.read()
            use = syscall_use(root, out_dir, cpu, header_text, c_layouts, set(sides["shim"][2]))
            findings += use
            summary.append("use [%s]: %d syscall-use findings" % (cpu, len(use)))
        summary.append("C [%s]: %d constants, %d structs from the 2018 headers"
                       % (cpu, len(c_values), len(c_layouts)))

    # Every finding fails, whether or not a crate names the item yet: a wrong
    # definition is wrong before its first caller, and a modern-only name the
    # shim does not need is deleted rather than kept for later. The count of
    # shim-user files that name an item only helps to find who needs it.
    uses = shim_references([os.path.realpath(d) for d in args.out_dir])
    failing = sorted(findings, key=lambda f: (SEVERITY.index(f[0]), f[1:]))
    for severity, side, cpu, name, text in failing:
        used = {"std": "used by std", "rt": "used by std_runtime",
                "use": "syscall use rule"}.get(
            side, "named in %d shim-user files" % uses[name])
        print("%-6s %-4s [%s] %s %s (%s)" % (severity, side, cpu, name, text, used))
    if args.verbose:
        for line in skipped:
            print("skipped " + line)
    for line in broken:
        print("unchecked " + line)
    for line in summary:
        print("note: " + line)
    count = collections.Counter(f[0] for f in failing)
    print("zx_abi_layout_check: mismatches: %s; unchecked items: %d"
          % (", ".join("%d %s" % (count[s], s) for s in SEVERITY), len(broken)))
    return 0 if args.report_only or not (failing or broken) else 1


if __name__ == "__main__":
    sys.exit(main())

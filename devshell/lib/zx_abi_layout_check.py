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


def compile_c_probe(root, clang, triple, inc, headers, consts, tags, tmp, exprs=None):
    """Return ({const: (value, size)}, layout dump text, dropped headers, {expr key: value}).

    exprs maps a key to a C integer expression the probe evaluates as well.
    """
    includes = list(headers)
    consts, tags = sorted(consts), sorted(tags)
    exprs = sorted((exprs or {}).items())
    # fdio's headers include libc's. The sysroot's own copy of the zircon
    # headers comes last, so this tree's public headers always win.
    cpu = "arm64" if triple.startswith("aarch64") else "x64"
    libc = [a for d in [os.path.join(root, LIBC_INCLUDE % cpu)] if os.path.isdir(d)
            for a in ("-idirafter", d)]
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


def c_side(root, abigen_tool, clang, triple, tmp):
    header = syscall_header(root, abigen_tool, tmp)
    inc = os.path.dirname(os.path.dirname(os.path.dirname(header)))
    headers = c_headers(root)
    consts, tags = c_names(root, headers)
    fields = anonymous_member_fields(root)
    exprs = anonymous_member_exprs(fields)
    values, dump, dropped, evaluated = compile_c_probe(root, clang, triple, inc, headers,
                                                       consts, tags, tmp, exprs)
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
    out = run([os.path.join(root, "buildtools", "ninja"), "-C", out_dir, "-t", "commands",
               target]).stdout.decode()
    return out.strip().splitlines()[-1]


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
    rlibs = shim_rlibs(out_dir)
    consts, structs = set(), {}
    for crate, rlib in rlibs.items():
        cmd = ninja_command(root, out_dir, rlib)
        cmd = re.sub(r"--emit=dep-info=\S+?,link", "-Zunpretty=expanded", cmd)
        cmd = re.sub(r" -o \S+", "", cmd, count=1)
        text = run(["bash", "-c", "cd %s && %s" % (out_dir, cmd)]).stdout.decode(errors="replace")
        c, s = rust_items(text)
        consts |= c
        structs.update(s)
    sys_rlib = rlibs["fuchsia_zircon_sys"]
    template = probe_template(root, out_dir, sys_rlib)
    template += " --extern fuchsia_zircon_sys=%s -Ldependency=%s" % (
        sys_rlib, os.path.dirname(sys_rlib))
    values, layouts, dropped = compile_rust_probe(
        template, "z::", consts, structs, "extern crate fuchsia_zircon_sys as z;", tmp, "shim")
    return values, layouts, structs, dropped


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
    kernel's; the mapping's macro and its use are read from the source so the
    check stops accepting the value if either goes away.
    """
    accepted = {}
    try:
        with open(os.path.join(root, KERNEL_SYSCALLS_PRIV), errors="replace") as f:
            text = f.read()
    except OSError:
        return accepted
    if re.search(r"#define ZX_TIME_INFINITE_MODERN \(\(zx_time_t\)INT64_MAX\)", text) and \
            re.search(r"deadline >= ZX_TIME_INFINITE_MODERN \? ZX_TIME_INFINITE : deadline", text):
        accepted["ZX_TIME_INFINITE"] = {2 ** 63 - 1}
    return accepted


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
            c_values, c_layouts, c_dropped = c_side(root, abigen_tool, clang, TRIPLES[cpu],
                                                    tmp)
            skipped += ["C [%s]: header %s does not compile on its own" % (cpu, h)
                        for h in c_dropped]
            sides = {}
            for side, fn in (("shim", lambda: shim_side(root, out_dir, tmp)),
                             ("rt", lambda: runtime_side(root, out_dir, tmp)),
                             ("std", lambda: std_side(root, out_dir, rust, tmp))):
                values, layouts, structs, dropped = sides[side] = fn()
                summary.append("%s [%s]: %d constants, %d structs compared; %d items not "
                               "evaluable" % (side, cpu, len(values), len(layouts), len(dropped)))
                for d in dropped:
                    line = "%s [%s]: %s (%s)" % (side, cpu, d[3].split("=", 1)[0].strip(), d[-1])
                    # An item the probe cannot evaluate is an item left
                    # unchecked; only one the build's cfg removed is absent.
                    (skipped if d[-1] == "configured out" else broken).append(line)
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
        summary.append("C [%s]: %d constants, %d structs from the 2018 headers"
                       % (cpu, len(c_values), len(c_layouts)))

    # Every finding fails, whether or not a crate names the item yet: a wrong
    # definition is wrong before its first caller, and a modern-only name the
    # shim does not need is deleted rather than kept for later. The count of
    # shim-user files that name an item only helps to find who needs it.
    uses = shim_references([os.path.realpath(d) for d in args.out_dir])
    failing = sorted(findings, key=lambda f: (SEVERITY.index(f[0]), f[1:]))
    for severity, side, cpu, name, text in failing:
        used = {"std": "used by std", "rt": "used by std_runtime"}.get(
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

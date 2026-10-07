#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Check Rust zx_* syscall calls against this tree's kernel ABI.

This tree runs modern Rust (the prebuilt std, vendored crates, ported code) on
a 2018 kernel, and the two spell some syscalls differently under the same
symbol name. A call with too few arguments makes the kernel read a stale
register as an out-pointer and store through it, which is a memory corruption
that ASan cannot see and that no compiler or linker reports. zx_cprng_draw did
exactly that twice: once through the getrandom crate, and once through the
prebuilt std's HashMap seeding.

Two checks, both against zircon/system/public/zircon/syscalls.abigen:

  prebuilt  Every zx_* symbol the prebuilt modern Rust rlibs import. One that
            rust-src declares with the kernel's arity passes; anything else
            must be listed in zx_abi_table.json with how it is handled, and
            that handling is verified (the --wrap flag at every Rust link site
            and the __wrap_ shim, or the definition that provides it).

  sources   Every body-less `fn zx_*` declaration in the Rust sources, by its
            link name. A declaration that disagrees with the kernel fails
            unless zx_abi_table.json allowlists it with a reason.

A declaration disagrees with the kernel when its arity differs, or when its
arguments do not line up: a pointer where the kernel takes an integer or the
reverse, a 32-bit argument where the kernel reads 64 bits, or integer widths
that differ at two or more positions, which is how a reordered argument list
looks. Neither AAPCS64 nor SysV x86-64 defines the upper half of a register
that carries a 32-bit value, so a lone u32 length against a size_t fails.
Arguments wider than the kernel's, which the kernel truncates, are not counted.

Exit status is 0 when both pass and 1 otherwise. Run from the checkout root,
or pass --fuchsia-dir.
"""

import argparse
import json
import os
import re
import struct
import subprocess
import sys

ABIGEN = "zircon/system/public/zircon/syscalls.abigen"
STD_RUNTIME = "garnet/lib/rust/crates/shim/std_runtime/std_runtime.rs"
LINK_SITES = ["build/rust/rustc_binary.gni", "build/rust/rustc_library.gni"]
COVERAGE_CONFIG = "build/config/rust/BUILD.gn"
RUST_MODERN = ["buildtools/linux-x64/rust-modern", "buildtools/.modern/rust-modern"]
TARGETS = ["aarch64-unknown-fuchsia", "x86_64-unknown-fuchsia"]
# Git repositories whose Rust sources are checked, relative to the checkout.
SOURCE_REPOS = ["garnet", "third_party/rust-crates"]
TABLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "zx_abi_table.json")


# Argument shapes: "ptr", "i32" or "i64", or "?" when the type is not known.
# Arguments narrower than 32 bits reach the vDSO in a full register as well,
# so int, uint8_t and bool share the i32 shape.
ABIGEN_I32 = {"int", "uint32_t", "int32_t", "uint16_t", "int16_t", "uint8_t", "bool",
              "zx_handle_t", "zx_status_t", "zx_signals_t", "zx_rights_t", "zx_obj_type_t",
              "zx_futex_t", "zx_clock_t", "zx_object_info_topic_t", "zx_vm_option_t", "zx_txid_t"}
ABIGEN_I64 = {"uint64_t", "int64_t", "size_t", "uintptr_t", "zx_vaddr_t", "zx_paddr_t",
              "zx_time_t", "zx_duration_t", "zx_off_t", "zx_koid_t", "zx_ticks_t", "zx_gpaddr_t"}
RUST_I32 = {"u32", "i32", "u16", "i16", "u8", "i8", "bool", "c_int", "c_uint", "zx_handle_t",
            "zx_status_t", "zx_signals_t", "zx_rights_t", "zx_obj_type_t", "zx_futex_t",
            "zx_object_info_topic_t", "zx_clock_t", "zx_vm_option_t", "zx_txid_t",
            "zx_info_process_flags_t", "ZxHandle", "ZxStatus", "ZxFutex"}
RUST_I64 = {"u64", "i64", "usize", "isize", "zx_time_t", "zx_duration_t", "zx_vaddr_t",
            "zx_paddr_t", "zx_off_t", "zx_koid_t", "zx_ticks_t", "zx_gpaddr_t",
            "zx_instant_mono_t", "ZxTime"}


def abigen_shape(param):
    kind = param.split(":", 1)[1].strip() if ":" in param else param.strip()
    if "[" in kind or kind.startswith("any"):
        return "ptr"
    base = kind.split()[0]
    return "i32" if base in ABIGEN_I32 else "i64" if base in ABIGEN_I64 else "?"


def rust_shape(param):
    kind = param.split(":", 1)[1].strip() if ":" in param else param.strip()
    if kind.startswith(("*", "&", "Option<&", "Option<unsafe", "extern")):
        return "ptr"
    kind = kind.split("::")[-1]
    return "i32" if kind in RUST_I32 else "i64" if kind in RUST_I64 else "?"


def parse_abigen(text):
    """Map syscall name -> list of C argument shapes.

    The C function takes every parameter plus an out pointer for each return
    value after the first, which is the function's own return value.
    """
    text = re.sub(r"#[^\n]*", "", text)
    shapes = {}
    pattern = r"syscall\s+(\w+)[^(]*\((.*?)\)\s*(?:returns\s*\((.*?)\))?\s*;"
    for m in re.finditer(pattern, text, re.S):
        params = [p for p in m.group(2).split(",") if p.strip()]
        returns = [r for r in (m.group(3) or "").split(",") if r.strip()]
        shapes["zx_" + m.group(1)] = ([abigen_shape(p) for p in params] +
                                      ["ptr"] * max(len(returns) - 1, 0))
    return shapes


def disagreement(rust, kernel):
    """Why a Rust argument list does not match the kernel's, or None."""
    if len(rust) != len(kernel):
        return "%d arguments where the kernel takes %d (%s)" % (
            len(rust), len(kernel), "too few" if len(rust) < len(kernel) else "too many")
    known = [(i, r, k) for i, (r, k) in enumerate(zip(rust, kernel)) if r != "?" and k != "?"]
    pointer = [i for i, r, k in known if (r == "ptr") != (k == "ptr")]
    if pointer:
        return "pointer and integer arguments do not line up: rust (%s), kernel (%s)" % (
            ", ".join(rust), ", ".join(kernel))
    # A 32-bit value where the kernel reads 64 bits is never safe. Neither
    # AAPCS64 nor SysV x86-64 defines the upper half of the register, and the
    # vDSO reads all of it, so a u32 length can arrive as a huge one. A wider
    # value the kernel truncates is harmless, however many there are: an isize
    # for every int argument is not a reordering, because reordering the same
    # types always moves some 32-bit argument into a 64-bit slot.
    narrow = [i for i, r, k in known if r == "i32" and k == "i64"]
    width = [i for i, r, k in known if r != k]
    if narrow and len(width) >= 2:
        return "integer widths differ at %d positions, as a reordered argument list does: " \
               "rust (%s), kernel (%s)" % (len(width), ", ".join(rust), ", ".join(kernel))
    if narrow:
        return "a 32-bit argument where the kernel reads 64 bits, at position %d: " \
               "rust (%s), kernel (%s)" % (narrow[0] + 1, ", ".join(rust), ", ".join(kernel))
    return None


def strip_comments(text):
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def split_top_level(params):
    parts, depth, cur = [], 0, ""
    for ch in params:
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def canonical_symbol(name):
    """The kernel syscall a link name binds to, or None if it is not one."""
    for prefix in ("__real_", "_"):
        if name.startswith(prefix) and name[len(prefix):].startswith("zx_"):
            name = name[len(prefix):]
    return name if name.startswith("zx_") else None


def parse_rust_decls(text):
    """Yield (syscall, argument shapes, link name) for each body-less declaration.

    A function with a body is a definition, not a binding to the vDSO, so it is
    skipped. #[link_name] overrides the Rust name.
    """
    text = strip_comments(text)
    for m in re.finditer(r"\bfn\s+(\w+)\s*\(", text):
        i, depth = m.end(), 1
        while depth and i < len(text):
            depth += {"(": 1, ")": -1}.get(text[i], 0)
            i += 1
        rest = text[i:i + 400]
        semi, brace = rest.find(";"), rest.find("{")
        if brace != -1 and (semi == -1 or brace < semi):
            continue
        # The attributes that belong to this declaration sit between it and the
        # previous item.
        head = text[max(0, m.start() - 400):m.start()]
        head = head[max(head.rfind(";"), head.rfind("{"), head.rfind("}")) + 1:]
        link = re.search(r'#\[\s*link_name\s*=\s*"([^"]+)"\s*\]', head)
        name = link.group(1) if link else m.group(1)
        symbol = canonical_symbol(name)
        if symbol:
            yield symbol, [rust_shape(p) for p in split_top_level(text[m.end():i - 1])], name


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


def elf_undefined_symbols(obj):
    """Return the undefined symbol names of a 64-bit little-endian ELF object."""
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
        if sh_type != 2 or not entsize:  # SHT_SYMTAB
            continue
        str_off = sections[link][1]
        for k in range(size // entsize):
            st_name, _, _, st_shndx = struct.unpack_from("<IBBH", obj, offset + k * entsize)
            if st_shndx != 0 or not st_name:  # SHN_UNDEF, named
                continue
            end = obj.index(b"\0", str_off + st_name)
            names.add(obj[str_off + st_name:end].decode("ascii", "replace"))
    return names


def rlib_imports(path):
    """Map each zx_* syscall an rlib imports to the raw symbol names used."""
    found = {}
    with open(path, "rb") as f:
        data = f.read()
    for name, body in ar_members(data):
        if not name.endswith(".o"):
            continue
        for sym in elf_undefined_symbols(body):
            canon = canonical_symbol(sym)
            if canon:
                found.setdefault(canon, set()).add(sym)
    return found


def find_rust_modern(root):
    for rel in RUST_MODERN:
        path = os.path.join(root, rel)
        if os.path.isdir(os.path.join(path, "lib", "rustlib")):
            return path
    return None


def check_prebuilt(root, kernel, table, errors, notes):
    rust = find_rust_modern(root)
    if not rust:
        errors.append("prebuilt: no modern Rust toolchain under %s" % " or ".join(RUST_MODERN))
        return
    src = os.path.join(rust, "lib", "rustlib", "src", "rust", "library")
    declared = {}
    for dirpath, _, files in os.walk(src):
        for fname in files:
            if fname.endswith(".rs"):
                with open(os.path.join(dirpath, fname), errors="replace") as f:
                    for sym, shape, _ in parse_rust_decls(f.read()):
                        declared.setdefault(sym, set()).add(tuple(shape))
    imports = {}
    for target in TARGETS:
        libdir = os.path.join(rust, "lib", "rustlib", target, "lib")
        if not os.path.isdir(libdir):
            continue
        for fname in sorted(os.listdir(libdir)):
            if fname.endswith(".rlib"):
                lib = re.sub(r"-[0-9a-f]+\.rlib$", "", fname)
                for sym in rlib_imports(os.path.join(libdir, fname)):
                    imports.setdefault(sym, set()).add(lib)
    if not imports:
        errors.append("prebuilt: found no zx_* import in any rlib under %s" % rust)
        return

    entries = table.get("prebuilt", {})
    std_runtime = read(root, STD_RUNTIME)
    link_sites = {rel: read(root, rel) for rel in LINK_SITES}
    # Every Rust link site carries the same set of wraps, so each wrapped
    # symbol must appear as often as the most-wrapped one, and at least once:
    # dropping one wrap, or all of them, from a site then shows.
    wraps = [s for s, e in entries.items() if e.get("handling") == "wrapped"]
    want_at = {rel: max([text.count('"-Clink-arg=-Wl,--wrap=%s"' % s) for s in wraps] + [1])
               for rel, text in link_sites.items()}
    coverage_config = read(root, COVERAGE_CONFIG)
    for sym in sorted(imports):
        libs = ", ".join(sorted(imports[sym]))
        shapes = declared.get(sym, set())
        entry = entries.get(sym)
        # A call whose shape matches the kernel needs no entry, but one that has
        # an entry is still held to it: a wrap that matches is still a wrap.
        if not entry and sym in kernel and shapes and not any(
                disagreement(list(s), kernel[sym]) for s in shapes):
            continue
        if not entry:
            if sym not in kernel:
                why = "the kernel ABI has no such syscall"
            elif not shapes:
                why = "rust-src does not declare it, so its signature cannot be checked"
            else:
                why = "; ".join(sorted({disagreement(list(s), kernel[sym]) or "matches"
                                        for s in shapes}))
            errors.append(
                "prebuilt: %s (imported by %s): %s. Compare it with syscalls.abigen and "
                "record how it is handled in zx_abi_table.json." % (sym, libs, why))
            continue
        how = entry.get("handling")
        if how == "wrapped":
            for rel, text in link_sites.items():
                want = want_at[rel]
                have = text.count('"-Clink-arg=-Wl,--wrap=%s"' % sym)
                if have < want:
                    errors.append("prebuilt: %s is marked wrapped, but %s has the wrap at %d "
                                  "of its %d Rust link sites" % (sym, rel, have, want))
            if not re.search(r"\bfn\s+__wrap_%s\s*\(" % sym, std_runtime):
                errors.append("prebuilt: %s is marked wrapped, but %s defines no __wrap_%s"
                              % (sym, STD_RUNTIME, sym))
        elif how == "wrapped_coverage":
            # Coverage-instrumented links wrap the underscore-prefixed name the
            # profile runtime calls.
            if '"-Clink-arg=-Wl,--wrap=_%s"' % sym not in coverage_config:
                errors.append("prebuilt: %s is marked wrapped_coverage, but %s does not wrap _%s"
                              % (sym, COVERAGE_CONFIG, sym))
            if not re.search(r"\bfn\s+__wrap__%s\s*\(" % sym, std_runtime):
                errors.append("prebuilt: %s is marked wrapped_coverage, but %s defines no "
                              "__wrap__%s" % (sym, STD_RUNTIME, sym))
        elif how == "provided":
            provider = entry.get("provider")
            if provider == "std_runtime":
                if not re.search(r"\bfn\s+%s\s*\(" % sym, std_runtime):
                    errors.append("prebuilt: %s is marked provided by std_runtime, but %s "
                                  "does not define it" % (sym, STD_RUNTIME))
            elif provider not in ("libc", "vdso", "coverage"):
                errors.append("prebuilt: %s names an unknown provider %r" % (sym, provider))
        elif how != "reviewed":
            errors.append("prebuilt: %s has unknown handling %r" % (sym, how))
        notes.append("prebuilt: %s (%s) handled as %s: %s"
                     % (sym, libs, how, entry.get("reason", "no reason given")))
    for sym in sorted(set(entries) - set(imports)):
        notes.append("prebuilt: table entry %s is no longer imported by any rlib" % sym)


def check_sources(root, kernel, table, errors, notes):
    allow = {(e["file"], e["symbol"]): e for e in table.get("sources_allowlist", [])}
    # A syscall wrapped for the prebuilt std's sake must not be wrapped for a
    # caller that already uses this kernel's signature, or the wrap would drop
    # its arguments. Such callers bind to the vDSO's underscore alias instead.
    wrapped = {sym for sym, e in table.get("prebuilt", {}).items()
               if e.get("handling") == "wrapped"}
    used = set()
    for repo in SOURCE_REPOS:
        repo_dir = os.path.join(root, repo)
        if not os.path.isdir(repo_dir):
            errors.append("sources: %s is missing" % repo)
            continue
        listing = subprocess.run(["git", "-C", repo_dir, "ls-files", "-z", "--", "*.rs"],
                                 stdout=subprocess.PIPE, check=True).stdout
        for rel in listing.decode().split("\0"):
            if not rel:
                continue
            with open(os.path.join(repo_dir, rel), errors="replace") as f:
                text = f.read()
            if "zx_" not in text:
                continue
            path = os.path.join(repo, rel)
            for sym, shape, name in parse_rust_decls(text):
                if sym in wrapped and name == sym and sym in kernel and \
                        not disagreement(shape, kernel[sym]):
                    if (path, sym) in allow:
                        used.add((path, sym))
                        continue
                    errors.append("sources: %s declares %s with this kernel's signature but "
                                  "binds to %s, which every Rust link wraps for the prebuilt "
                                  "std; use #[link_name = \"_%s\"]" % (path, sym, sym, sym))
                why = disagreement(shape, kernel[sym]) if sym in kernel else None
                if not why:
                    continue
                key = (path, sym)
                if key in allow:
                    used.add(key)
                    continue
                errors.append("sources: %s declares %s: %s" % (path, sym, why))
    for key in sorted(set(allow) - used):
        notes.append("sources: allowlist entry %s %s no longer matches a mismatch" % key)


def read(root, rel):
    try:
        with open(os.path.join(root, rel), errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--fuchsia-dir", default=os.getcwd())
    parser.add_argument("--table", default=TABLE)
    parser.add_argument("--check", choices=["all", "prebuilt", "sources"], default="all")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    root = os.path.abspath(args.fuchsia_dir)
    kernel = parse_abigen(read(root, ABIGEN))
    if not kernel:
        print("error: cannot read %s under %s" % (ABIGEN, root), file=sys.stderr)
        return 1
    with open(args.table) as f:
        table = json.load(f)

    errors, notes = [], []
    if args.check in ("all", "prebuilt"):
        check_prebuilt(root, kernel, table, errors, notes)
    if args.check in ("all", "sources"):
        check_sources(root, kernel, table, errors, notes)

    if args.verbose:
        for note in notes:
            print("note: " + note)
    for error in errors:
        print("error: " + error)
    print("zx_abi_check: %d syscalls in the kernel ABI, %d errors" % (len(kernel), len(errors)))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())

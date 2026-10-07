#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Unit tests for zx_abi_check.py, on fixtures rather than the real tree."""

import os
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import zx_abi_check as z  # noqa: E402  (path is configured above)

ABIGEN = """
# A comment with a syscall cprng_draw (fake: int) inside it is ignored.
syscall cprng_draw
    (buffer: any[len] OUT, len: size_t)
    returns (zx_status_t, actual: size_t);

syscall vmar_map
    (vmar_handle: zx_handle_t, vmar_offset: size_t,
     vmo_handle: zx_handle_t, vmo_offset: uint64_t,
     len: size_t, map_flags: uint32_t)
    returns (zx_status_t, mapped_addr: uintptr_t);

syscall debug_write
    (buffer: any[len] IN, len: size_t)
    returns (zx_status_t);
"""


def elf_with_undefined(names):
    """A minimal 64-bit little-endian ELF object whose symtab has `names` undefined."""
    strtab = b"\0" + b"".join(n.encode() + b"\0" for n in names)
    symtab = b"\0" * 24
    offset = 1
    for n in names:
        symtab += struct.pack("<IBBHQQ", offset, 0x10, 0, 0, 0, 0)
        offset += len(n) + 1
    body_off = 64
    sym_off, str_off = body_off, body_off + len(symtab)
    sh_off = str_off + len(strtab)
    header = (b"\x7fELF" + bytes([2, 1, 1]) + b"\0" * 9 +
              struct.pack("<HHIQQQIHHHHHH", 1, 0xB7, 1, 0, 0, sh_off, 0, 64, 0, 0, 64, 3, 0))
    sections = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sections += struct.pack("<IIQQQQIIQQ", 0, 2, 0, 0, sym_off, len(symtab), 2, 1, 8, 24)
    sections += struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0)
    return header + symtab + strtab + sections


def ar_archive(members):
    """A GNU ar archive. Names longer than 15 bytes go through the // table, as
    rustc's do."""
    def member(name, body):
        header = "%-16s%-12s%-6s%-6s%-8s%-10d`\n" % (name, 0, 0, 0, 644, len(body))
        return header.encode() + body + (b"\n" if len(body) & 1 else b"")

    longnames, names = b"", []
    for name, _ in members:
        if len(name) > 15:
            names.append("/%d" % len(longnames))
            longnames += name.encode() + b"/\n"
        else:
            names.append(name + "/")
    out = b"!<arch>\n"
    if longnames:
        out += member("//", longnames)
    for name, (_, body) in zip(names, members):
        out += member(name, body)
    return out


class AbigenTest(unittest.TestCase):

    def test_out_returns_become_trailing_pointers(self):
        shapes = z.parse_abigen(ABIGEN)
        self.assertEqual(shapes["zx_cprng_draw"], ["ptr", "i64", "ptr"])
        self.assertEqual(shapes["zx_debug_write"], ["ptr", "i64"])
        self.assertEqual(len(shapes), 3)


class DeclarationTest(unittest.TestCase):

    def decls(self, text):
        return list(z.parse_rust_decls(text))

    def test_link_name_comments_and_bodies(self):
        text = '''
        extern "C" {
            // A comma, in a comment, must not count as an argument.
            fn zx_cprng_draw(buffer: *mut u8, len: usize /* , extra */);
            #[link_name = "_zx_cprng_draw"]
            fn draw3(buffer: *mut u8, len: usize, actual: *mut usize) -> i32;
            #[link_name = "__real_zx_futex_wait"]
            fn real_wait(v: *const i32, c: i32, d: i64) -> i32;
        }
        pub unsafe fn zx_vmar_map(a: u32) -> u32 { 0 }
        '''
        self.assertEqual(self.decls(text), [
            ("zx_cprng_draw", ["ptr", "i64"], "zx_cprng_draw"),
            ("zx_cprng_draw", ["ptr", "i64", "ptr"], "_zx_cprng_draw"),
            ("zx_futex_wait", ["ptr", "i32", "i64"], "__real_zx_futex_wait"),
        ])


class DisagreementTest(unittest.TestCase):

    def test_too_few_arguments(self):
        self.assertIn("too few", z.disagreement(["ptr", "i64"], ["ptr", "i64", "ptr"]))

    def test_pointer_against_integer(self):
        self.assertIn("pointer", z.disagreement(["i32", "ptr", "i32"], ["i32", "ptr", "ptr"]))

    def test_reordered_flags(self):
        modern = ["i32", "i32", "i64", "i32", "i64", "i64", "ptr"]
        kernel = ["i32", "i64", "i32", "i64", "i64", "i32", "ptr"]
        self.assertIn("reordered", z.disagreement(modern, kernel))

    def test_one_narrow_length_fails(self):
        # The upper half of a 32-bit argument register is undefined.
        self.assertIn("32-bit argument where the kernel reads 64 bits, at position 2",
                      z.disagreement(["ptr", "i32"], ["ptr", "i64"]))

    def test_narrow_position_counts_unknown_arguments(self):
        # The position is the argument's own, not its index among known types.
        self.assertIn("at position 3",
                      z.disagreement(["?", "ptr", "i32"], ["i64", "ptr", "i64"]))

    def test_int_bool_and_uint8_are_32_bit(self):
        for kind in ("int", "uint8_t", "bool"):
            self.assertEqual(z.abigen_shape("v: %s" % kind), "i32")
        self.assertIn("pointer and integer",
                      z.disagreement(["ptr", "ptr", "ptr"], [z.abigen_shape("a: zx_futex_t[1]"),
                                                             z.abigen_shape("v: int"), "ptr"]))

    def test_one_wide_value_is_not_counted(self):
        self.assertIsNone(z.disagreement(["ptr", "i64"], ["ptr", "i32"]))

    def test_wide_values_alone_are_not_a_reordering(self):
        # zx_syscall_test_* declare isize for each of the kernel's int arguments.
        self.assertIsNone(z.disagreement(["i64"] * 4, ["i32"] * 4))

    def test_unknown_types_are_not_counted(self):
        self.assertIsNone(z.disagreement(["?", "ptr"], ["i32", "ptr"]))


class RlibTest(unittest.TestCase):

    def test_undefined_zx_symbols_are_found(self):
        obj = elf_with_undefined(["zx_cprng_draw", "_zx_vmar_map", "memcpy"])
        with tempfile.NamedTemporaryFile(suffix=".rlib", delete=False) as f:
            f.write(ar_archive([("lib.rmeta", b"meta"), ("std-abc.std.0.rcgu.o", obj)]))
        try:
            self.assertEqual(z.rlib_imports(f.name),
                             {"zx_cprng_draw": {"zx_cprng_draw"},
                              "zx_vmar_map": {"_zx_vmar_map"}})
        finally:
            os.unlink(f.name)


class SourcesCheckTest(unittest.TestCase):

    def run_check(self, files, table):
        with tempfile.TemporaryDirectory() as root:
            for repo in z.SOURCE_REPOS:
                os.makedirs(os.path.join(root, repo))
                subprocess.run(["git", "init", "-q", os.path.join(root, repo)], check=True)
            for rel, text in files.items():
                path = os.path.join(root, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as f:
                    f.write(text)
                repo = next(r for r in z.SOURCE_REPOS if rel.startswith(r + "/"))
                subprocess.run(["git", "-C", os.path.join(root, repo), "add",
                                os.path.relpath(path, os.path.join(root, repo))], check=True)
            errors, notes = [], []
            z.check_sources(root, z.parse_abigen(ABIGEN), table, errors, notes)
            return errors, notes

    def test_two_argument_declaration_fails(self):
        errors, _ = self.run_check(
            {"garnet/a.rs": 'extern "C" { fn zx_cprng_draw(b: *mut u8, n: usize); }'},
            {"prebuilt": {}})
        self.assertEqual(len(errors), 1)
        self.assertIn("too few", errors[0])

    def test_allowlist_suppresses_and_reports_stale_entries(self):
        table = {"prebuilt": {}, "sources_allowlist": [
            {"file": "garnet/a.rs", "symbol": "zx_cprng_draw", "reason": "dead"},
            {"file": "garnet/gone.rs", "symbol": "zx_vmar_map", "reason": "dead"}]}
        errors, notes = self.run_check(
            {"garnet/a.rs": 'extern "C" { fn zx_cprng_draw(b: *mut u8, n: usize); }'}, table)
        self.assertEqual(errors, [])
        self.assertEqual(len(notes), 1)
        self.assertIn("gone.rs", notes[0])

    def test_correct_call_bound_to_wrapped_name_fails(self):
        table = {"prebuilt": {"zx_cprng_draw": {"handling": "wrapped"}}}
        decl = 'extern "C" { fn zx_cprng_draw(b: *mut u8, n: usize, a: *mut usize) -> i32; }'
        errors, _ = self.run_check({"third_party/rust-crates/forks/r.rs": decl}, table)
        self.assertEqual(len(errors), 1)
        self.assertIn('link_name = "_zx_cprng_draw"', errors[0])

    def test_correct_call_bound_to_alias_passes(self):
        table = {"prebuilt": {"zx_cprng_draw": {"handling": "wrapped"}}}
        decl = ('extern "C" { #[link_name = "_zx_cprng_draw"]\n'
                'fn zx_cprng_draw(b: *mut u8, n: usize, a: *mut usize) -> i32; }')
        errors, _ = self.run_check({"third_party/rust-crates/forks/r.rs": decl}, table)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()

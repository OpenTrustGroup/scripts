#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Unit tests for zx_abi_ir_check.py, on fixtures rather than the real tree."""

import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import zx_abi_ir_check as z  # noqa: E402  (path is configured above)

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..")
CLANG = os.path.join(ROOT, z.CLANG)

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


IR = """
declare void @zx_cprng_draw(ptr noundef, i64 noundef) unnamed_addr #3
declare noundef i32 @zx_futex_wait(ptr noundef, i64, i32 noundef, i64 noundef) unnamed_addr #3
declare noundef range(i32 -31, 1) i32 @"_zx_vmar_map"(i32 noundef, i64 noundef, ptr noundef align 8 dereferenceable(16)) #0
define dso_local noundef i32 @__wrap_zx_cprng_draw(ptr noundef %0, i64 noundef %1) unnamed_addr #0 {
declare zeroext i1 @not_a_syscall(ptr noalias nonnull readonly, i64)
"""


def functions(ir):
    return {(kind, name): sig for kind, name, sig in z.parse_ir_functions(ir)}


class IrParseTest(unittest.TestCase):

    def test_types_without_attributes(self):
        f = functions(IR)
        self.assertEqual(f["declare", "zx_cprng_draw"], ("void", ("ptr", "i64")))
        self.assertEqual(f["declare", "zx_futex_wait"], ("i32", ("ptr", "i64", "i32", "i64")))

    def test_range_attribute_quoted_name_and_dereferenceable(self):
        self.assertEqual(functions(IR)["declare", "_zx_vmar_map"],
                         ("i32", ("i32", "i64", "ptr")))

    def test_definitions_drop_parameter_names(self):
        self.assertEqual(functions(IR)["define", "__wrap_zx_cprng_draw"],
                         ("i32", ("ptr", "i64")))

    def test_aggregate_parameter(self):
        self.assertEqual(z.ir_type("{ i64, i64 } %x"), "{ i64, i64 }")


class DisagreementTest(unittest.TestCase):

    def severities(self, caller, expected):
        return sorted(s for s, _ in z.disagreements(caller, expected))

    def test_match(self):
        self.assertEqual(z.disagreements(("i32", ("ptr", "i64", "ptr")),
                                         ("i32", ("ptr", "i64", "ptr"))), [])

    def test_two_argument_cprng_draw_is_fatal(self):
        self.assertEqual(self.severities(("void", ("ptr", "i64")),
                                         ("i32", ("ptr", "i64", "ptr"))), ["fatal", "low"])

    def test_pointer_against_integer(self):
        self.assertEqual(self.severities(("i32", ("i32", "ptr")), ("i32", ("i32", "i64"))),
                         ["fatal"])

    def test_narrow_caller_is_high_and_wide_caller_is_low(self):
        self.assertEqual(self.severities(("i32", ("i32",)), ("i32", ("i64",))), ["high"])
        self.assertEqual(self.severities(("i32", ("i64",)), ("i32", ("i32",))), ["low"])

    def test_extra_argument_is_medium(self):
        self.assertEqual(self.severities(("i32", ("ptr", "ptr")), ("i32", ("ptr",))),
                         ["medium"])

    def test_reading_a_missing_return_value_is_fatal(self):
        self.assertEqual(self.severities(("i32", ()), ("void", ())), ["fatal"])


class RustObjectTest(unittest.TestCase):

    def container(self, payload, version=2, ident=b"crate0"):
        deflate = zlib.compressobj(wbits=-15)
        body = deflate.compress(payload) + deflate.flush()
        head = b"RUST_OBJECT" + struct.pack("<I", version)
        if version >= 2:
            head += struct.pack("<I", len(ident)) + ident
        return head + struct.pack("<Q", len(body)) + body

    def test_version_two_container(self):
        self.assertEqual(z.rust_object_bitcode(self.container(b"BC\xc0\xde")), b"BC\xc0\xde")

    def test_version_one_container(self):
        self.assertEqual(z.rust_object_bitcode(self.container(b"BC", version=1)), b"BC")

    def test_not_a_container(self):
        self.assertIsNone(z.rust_object_bitcode(b"\x7fELF"))


class SymbolTableTest(unittest.TestCase):

    def test_canonical_symbol(self):
        self.assertEqual(z.canonical_symbol("__real_zx_futex_wait"), "zx_futex_wait")
        self.assertEqual(z.canonical_symbol("_zx_cprng_draw"), "zx_cprng_draw")
        # A wrap of an underscore-prefixed syscall (std_runtime's coverage
        # shims) calls __real__zx_*, which is the kernel's zx_* too.
        self.assertEqual(z.canonical_symbol("__real__zx_vmar_map"), "zx_vmar_map")
        self.assertIsNone(z.canonical_symbol("memcpy"))
        self.assertIsNone(z.canonical_symbol("__real_memcpy"))
        self.assertIsNone(z.canonical_symbol("__real__memcpy"))

    def test_rlib_codegen_units_and_their_zx_imports(self):
        obj = elf_with_undefined(["zx_cprng_draw", "_zx_vmar_map", "__real__zx_vmo_create",
                                  "memcpy"])
        with tempfile.NamedTemporaryFile(suffix=".rlib", delete=False) as f:
            f.write(ar_archive([("lib.rmeta", b"meta"), ("std-abc.std.0.rcgu.o", obj),
                                ("not_rust.o", obj)]))
        try:
            units = list(z.archive_units(f.name, "std"))
        finally:
            os.unlink(f.name)
        # Only rustc's codegen units count in a non-prebuilt archive.
        self.assertEqual(len(units), 1)
        self.assertEqual(units[0].imports,
                         {"zx_cprng_draw", "_zx_vmar_map", "__real__zx_vmo_create"})
        self.assertIsNone(units[0].bitcode)


class LiveGraphTest(unittest.TestCase):

    def test_only_included_ninja_files_count(self):
        with tempfile.TemporaryDirectory() as out:
            os.makedirs(os.path.join(out, "obj"))
            with open(os.path.join(out, "build.ninja"), "w") as f:
                f.write("subninja toolchain.ninja\n")
            with open(os.path.join(out, "toolchain.ninja"), "w") as f:
                f.write("subninja obj/live.ninja\n")
            with open(os.path.join(out, "obj", "live.ninja"), "w") as f:
                f.write("build obj/live_test: rust_bin ../../live.rs | ../../dep.rs\n")
            with open(os.path.join(out, "obj", "stale.ninja"), "w") as f:
                f.write("build obj/stale_test: rust_bin ../../stale.rs\n"
                        "build obj/unbuilt_test: rust_bin ../../unbuilt.rs\n")
            for built in ("live_test", "stale_test"):
                open(os.path.join(out, "obj", built), "w").close()
            modern, old = z.rust_bin_outputs(out)
            # Only binaries the graph includes and the build made count.
            self.assertEqual(modern, {"obj/live_test"})
            self.assertEqual(old, set())


class BitcodeUnitTest(unittest.TestCase):

    def write(self, path, data=b"BC", when=None):
        with open(path, "wb") as f:
            f.write(data)
        if when is not None:
            os.utime(path, (when, when))

    def test_object_bitcode_beside_it(self):
        with tempfile.TemporaryDirectory() as out:
            path = os.path.join(out, "x_std_runtime.o")
            self.write(path)
            self.write(path + ".bc")
            self.assertEqual([u.bitcode for u in z.bitcode_units(out, "x_std_runtime.o", "modern")],
                             [b"BC"])
            # A .bc a moment older than its object is the same rustc run.
            self.write(path + ".bc", when=1000)
            self.write(path, when=1000.5)
            self.assertEqual(len(z.bitcode_units(out, "x_std_runtime.o", "modern")), 1)
            self.write(path, when=1100)
            self.assertEqual(z.bitcode_units(out, "x_std_runtime.o", "modern"), [])
            os.unlink(path + ".bc")
            self.assertEqual(z.bitcode_units(out, "x_std_runtime.o", "modern"), [])

    def test_binary_codegen_units(self):
        with tempfile.TemporaryDirectory() as out:
            path = os.path.join(out, "bin_test")
            abi = path + ".abi"
            os.makedirs(abi)
            self.write(os.path.join(abi, "bin_test.bin-cgu.0.rcgu.bc"), b"BC0")
            self.write(os.path.join(abi, "bin_test.bin-cgu.1.rcgu.bc"), b"BC1")
            self.write(path, when=1000)
            # Without the stamp the build did not finish keeping the bitcode.
            self.assertEqual(z.bitcode_units(out, "bin_test", "modern"), [])
            self.write(os.path.join(abi, "done"), b"", when=1001)
            units = z.bitcode_units(out, "bin_test", "modern")
            self.assertEqual([u.bitcode for u in units], [b"BC0", b"BC1"])
            self.assertEqual({u.label for u in units}, {"bin/bin_test"})
            # A stamp older than the binary is left over from an older build.
            self.write(path, when=1100)
            self.assertEqual(z.bitcode_units(out, "bin_test", "modern"), [])


@unittest.skipUnless(os.path.exists(CLANG), "clang-modern is not installed")
class DecodeTest(unittest.TestCase):

    def test_clang_bitcode_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "t.c")
            with open(src, "w") as f:
                f.write("int zx_cprng_draw(void*, unsigned long, unsigned long*);\n"
                        "int f(void* b) { unsigned long a; return zx_cprng_draw(b, 16, &a); }\n")
            bc = os.path.join(tmp, "t.bc")
            subprocess.run([CLANG, "--target=aarch64-unknown-fuchsia", "-c", "-emit-llvm",
                            "-o", bc, src], check=True)
            with open(bc, "rb") as f:
                ir = z.decode(CLANG, f.read())
        self.assertEqual(functions(ir)["declare", "zx_cprng_draw"],
                         ("i32", ("ptr", "i64", "ptr")))


if __name__ == "__main__":
    unittest.main()

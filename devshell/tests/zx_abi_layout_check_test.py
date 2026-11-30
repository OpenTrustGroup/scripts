#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Unit tests for zx_abi_layout_check.py, on fixtures rather than the real tree."""

import json
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))

import zx_abi_layout_check as z  # noqa: E402  (path is configured above)

# Trimmed from clang-modern's -fdump-record-layouts output for the 2018 headers.
DUMP = """
*** Dumping AST Record Layout
         0 | struct zx_port_packet
         0 |   uint64_t key
         8 |   uint32_t type
        12 |   int32_t status
        16 |   union zx_port_packet::(anonymous at port.h:149:5)
        16 |     zx_packet_user_t user
        16 |       union zx_packet_user (anonymous at port.h:20:5)
        16 |         uint64_t u64[4]
        16 |     zx_packet_signal_t signal
        16 |       zx_signals_t trigger
        20 |       zx_signals_t observed
           | [sizeof=48, dsize=48, align=8,
           |  nvsize=48, nvalign=8]

*** Dumping AST Record Layout
         0 | zx_wait_item_t
         0 |   zx_handle_t handle
         4 |   zx_signals_t waitfor
         8 |   zx_signals_t pending
           | [sizeof=12, dsize=12, align=4,
           |  nvsize=12, nvalign=4]
"""


class LayoutDumpTest(unittest.TestCase):

    def test_nested_members_are_qualified(self):
        size, align, fields = z.parse_layout_dump(DUMP)["zx_port_packet"]
        self.assertEqual((size, align), (48, 8))
        self.assertEqual(fields["type"], 8)
        self.assertEqual(fields["signal"], 16)
        self.assertEqual(fields["signal.observed"], 20)
        self.assertEqual(fields["(anonymous)@16"], 16)
        # A nested member never shadows a top-level one.
        self.assertNotIn("observed", fields)

    def test_anonymous_typedef_is_dumped_under_its_name(self):
        self.assertEqual(z.parse_layout_dump(DUMP)["zx_wait_item_t"],
                         (12, 4, {"handle": 0, "waitfor": 4, "pending": 8}))


class StaticTest(unittest.TestCase):

    def test_bytes_and_zeroinitializer(self):
        ir = ('@K_A = constant [16 x i8] c"\\FE\\FF\\FF\\FF\\FF\\FF\\FF\\FF\\04\\00\\00\\00\\00\\00\\00\\00",'
              ' align 8\n@K_B = constant [16 x i8] zeroinitializer, align 8\n'
              '@K_C = constant [8 x i8] c"A\\00\\00\\00\\00\\00\\00\\00", align 8\n')
        self.assertEqual(z.decode_static(ir, "K_A"), [2 ** 64 - 2, 4])
        self.assertEqual(z.decode_static(ir, "K_B"), [0, 0])
        self.assertEqual(z.decode_static(ir, "K_C"), [0x41])


class ProbeErrorsTest(unittest.TestCase):

    def diag(self, line, children=(), file_name="/tmp/probe_rt.rs", level="error"):
        return json.dumps({"level": level, "children": [{"message": m} for m in children],
                           "spans": [{"is_primary": True, "file_name": file_name,
                                      "line_start": line}]})

    def test_configured_out_is_told_apart_from_a_broken_line(self):
        stderr = "\n".join([
            self.diag(4, ["found an item that was configured out"]),
            self.diag(5),
            self.diag(6, level="warning"),
            self.diag(7, file_name="/src/std_runtime.rs"),
            "not json",
        ])
        # Two head lines: entry i sits on line i + 3.
        self.assertEqual(z.probe_errors(stderr, "probe_rt.rs", 2), ({1, 2}, {1}))


class RustItemsTest(unittest.TestCase):

    TEXT = """pub const ZX_OK: zx_status_t = 0;
const ZX_PRIVATE: u32 = 1;
#[repr(C)]
#[derive(Default)]
pub struct zx_info_process_t {
    pub return_code: i64,
    pub start_time: i64,
}
pub struct zx_not_c {
    pub a: u32,
}
"""

    def test_public_items(self):
        consts, structs = z.rust_items(self.TEXT)
        self.assertEqual(consts, {"ZX_OK"})
        self.assertEqual(structs["zx_info_process_t"], (["return_code", "start_time"], True))
        self.assertEqual(structs["zx_not_c"], (["a"], False))

    def test_private_items(self):
        consts, _ = z.rust_items(self.TEXT, public=False)
        self.assertEqual(consts, {"ZX_OK", "ZX_PRIVATE"})


class CompareTest(unittest.TestCase):

    C_VALUES = {"ZX_INFO_PROCESS": (3, 4), "ZX_INFO_VMO": (0x16, 4), "ZX_PAGE_SIZE": (4096, 8)}
    C_LAYOUTS = {"zx_port_packet_t": (48, 8, {"key": 0, "type": 8, "status": 12,
                                               "(anonymous)@16": 16}),
                 "zx_info_handle_basic_t": (32, 8, {"koid": 0, "rights": 8, "type": 12,
                                                    "related_koid": 16, "props": 24})}

    def run_compare(self, values=None, layouts=None, structs=None, refs=None):
        findings = []
        z.compare("shim", values or {}, layouts or {}, structs or {}, self.C_VALUES,
                  self.C_LAYOUTS, "arm64", findings, refs)
        return [(f[0], f[3]) for f in findings]

    def test_different_value_is_fatal(self):
        self.assertEqual(self.run_compare({"ZX_INFO_PROCESS": (0x10000003, 4)}),
                         [("fatal", "ZX_INFO_PROCESS")])

    def test_missing_constant_with_a_twin_is_fatal(self):
        self.assertEqual(self.run_compare({"ZX_INFO_SOCKET": (0x16, 4)}),
                         [("fatal", "ZX_INFO_SOCKET")])

    def test_twin_by_declared_type(self):
        # The names share no prefix past ZX_THREAD_STATE, but one type.
        c_values = {"ZX_THREAD_STATE_SINGLE_STEP": (1, 4)}
        types = {"ZX_THREAD_STATE_FP_REGS": "zx_thread_state_topic_t",
                 "ZX_THREAD_STATE_SINGLE_STEP": "zx_thread_state_topic_t"}
        findings = []
        z.compare("shim", {"ZX_THREAD_STATE_FP_REGS": (1, 4)}, {}, {}, c_values, {}, "arm64",
                  findings, types=types)
        self.assertEqual([(f[0], f[3]) for f in findings], [("fatal", "ZX_THREAD_STATE_FP_REGS")])
        # A plain integer type is no family: only the name prefix counts.
        findings = []
        z.compare("shim", {"ZX_A_X": (1, 4)}, {}, {}, {"ZX_B_Y": (1, 4)}, {}, "arm64",
                  findings, types={"ZX_A_X": "u32", "ZX_B_Y": "u32"})
        self.assertEqual([(f[0], f[3]) for f in findings], [("medium", "ZX_A_X")])

    def test_width_alone_is_not_a_mismatch(self):
        self.assertEqual(self.run_compare({"ZX_PAGE_SIZE": (4096, 4)}), [])
        self.assertEqual(self.run_compare({"ZX_INFO_PROCESS": (3, 8)}), [])

    def test_bits_above_the_narrower_width_are_fatal(self):
        self.assertEqual(self.run_compare({"ZX_INFO_PROCESS": (0x100000003, 8)}),
                         [("fatal", "ZX_INFO_PROCESS")])

    def test_renamed_fields_match(self):
        layouts = {"zx_port_packet_t": (48, 8, {"key": 0, "packet_type": 8, "status": 12,
                                                 "union": 16})}
        structs = {"zx_port_packet_t": (["key", "packet_type", "status", "union"], True)}
        self.assertEqual(self.run_compare(layouts=layouts, structs=structs), [])

    def test_moved_field_is_fatal(self):
        layouts = {"zx_port_packet_t": (48, 8, {"key": 0, "status": 8})}
        structs = {"zx_port_packet_t": (["key", "status"], True)}
        self.assertEqual(self.run_compare(layouts=layouts, structs=structs),
                         [("fatal", "zx_port_packet_t")])

    def test_padding_over_a_field_the_kernel_reads_is_high(self):
        # zx_port_queue reads a packet, so its type would arrive as zero.
        layouts = {"zx_port_packet_t": (48, 8, {"key": 0, "reserved": 8})}
        structs = {"zx_port_packet_t": (["key", "reserved"], True)}
        self.assertEqual(self.run_compare(layouts=layouts, structs=structs),
                         [("high", "zx_port_packet_t")])

    def test_padding_over_a_field_only_the_kernel_writes_is_not_a_mismatch(self):
        layouts = {"zx_info_handle_basic_t": (32, 8, {"koid": 0, "reserved": 24})}
        structs = {"zx_info_handle_basic_t": (["koid", "reserved"], True)}
        self.assertEqual(self.run_compare(layouts=layouts, structs=structs), [])

    def test_padding_where_c_has_no_field_is_not_a_mismatch(self):
        layouts = {"zx_port_packet_t": (48, 8, {"key": 0, "padding1": 4, "type": 8,
                                                "status": 12, "(anonymous)@16": 16})}
        structs = {"zx_port_packet_t": (["key", "padding1", "type", "status",
                                         "(anonymous)@16"], True)}
        self.assertEqual(self.run_compare(layouts=layouts, structs=structs), [])

    def test_padding_running_over_a_field_the_kernel_reads_is_high(self):
        # The padding starts in a C hole but covers type and status.
        layouts = {"zx_port_packet_t": (48, 8, {"key": 0, "padding1": 4,
                                                "(anonymous)@16": 16})}
        structs = {"zx_port_packet_t": (["key", "padding1", "(anonymous)@16"], True)}
        self.assertEqual(self.run_compare(layouts=layouts, structs=structs),
                         [("high", "zx_port_packet_t")])


class ShadowedTest(unittest.TestCase):

    def test_hidden_types_definitions_that_differ_fail(self):
        values = {"ZX_VMO_OP_ZERO": (0, 4), "ZX_VMO_CHILD_SNAPSHOT": (1, 4)}
        layouts = {"zx_packet_signal_t": (32, 8, {"trigger": 0})}
        tvalues = {"ZX_VMO_OP_ZERO": (10, 4), "ZX_VMO_CHILD_SNAPSHOT": (1, 4)}
        tlayouts = {"zx_packet_signal_t": (16, 8, {"trigger": 0})}
        # The same value twice is only a duplicate; another value is two meanings.
        self.assertEqual([(f[0], f[1]) for f in
                          z.shadowed_findings(values, layouts, tvalues, tlayouts)],
                         [("fatal", "ZX_VMO_OP_ZERO"), ("fatal", "zx_packet_signal_t")])


class ShimTypesTest(unittest.TestCase):

    def test_types_from_multiconst_and_const(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = os.path.join(tmp, z.SHIM_DIR, "fuchsia_zircon_types", "src")
            os.makedirs(d)
            with open(os.path.join(d, "lib.rs"), "w") as f:
                f.write("""multiconst!(zx_thread_state_topic_t, [
    ZX_THREAD_STATE_GENERAL_REGS = 0;
    // ZX_COMMENTED = 3;
    ZX_THREAD_STATE_SINGLE_STEP  = 1;
]);
pub const ZX_PAGE_SIZE: u32 = 4096;
""")
            self.assertEqual(z.shim_const_types(tmp),
                             {"ZX_THREAD_STATE_GENERAL_REGS": "zx_thread_state_topic_t",
                              "ZX_THREAD_STATE_SINGLE_STEP": "zx_thread_state_topic_t",
                              "ZX_PAGE_SIZE": "u32"})


class AnonymousMemberTest(unittest.TestCase):

    def test_slot_layout_from_the_probe(self):
        fields = {"zx_irq_t": ["global_irq", "level_triggered"],
                  "zx_pci_bar_union_struct": ["handle"]}
        exprs = z.anonymous_member_exprs(fields)
        self.assertEqual(exprs["zx_irq_t__off_level_triggered"],
                         "__builtin_offsetof(zx_pci_init_arg_t, irqs[0].level_triggered)")
        evaluated = {"zx_irq_t__base": 4100, "zx_irq_t__size0": 8,
                     "zx_irq_t__off_global_irq": 4100, "zx_irq_t__off_level_triggered": 4104,
                     "zx_irq_t__align_global_irq": 4, "zx_irq_t__align_level_triggered": 1,
                     # A union slot is as large as its largest member.
                     "zx_pci_bar_union_struct__base": 16,
                     "zx_pci_bar_union_struct__size0": 8, "zx_pci_bar_union_struct__size1": 4,
                     "zx_pci_bar_union_struct__off_handle": 16,
                     "zx_pci_bar_union_struct__align_handle": 4}
        self.assertEqual(z.anonymous_member_layouts(fields, evaluated),
                         {"zx_irq_t": (8, 4, {"global_irq": 0, "level_triggered": 4}),
                          "zx_pci_bar_union_struct": (8, 4, {"handle": 0})})


class NinjaDepsTest(unittest.TestCase):

    def test_records_and_missing_ones(self):
        text = """obj/libgetrandom.rlib: #deps 2, deps mtime 1791508224 (VALID)
    ../../third_party/rust-crates/forks/getrandom-0.2.17/src/lib.rs
    ../../third_party/rust-crates/forks/getrandom-0.2.17/src/fuchsia.rs

obj/libnix.rlib: deps not found
"""
        self.assertEqual(z.parse_ninja_deps(text), {"obj/libgetrandom.rlib": {
            "../../third_party/rust-crates/forks/getrandom-0.2.17/src/lib.rs",
            "../../third_party/rust-crates/forks/getrandom-0.2.17/src/fuchsia.rs"}})


class ReviewFixesTest(unittest.TestCase):

    def test_owner_comes_from_the_crate_root(self):
        root = "/src"
        out = "/src/out/arm64"
        # A vendored rlib written flat under obj/ is still vendored.
        self.assertEqual(z.crate_owner(root, out, "../../third_party/rust-crates/forks/"
                                       "getrandom-0.2.17/src/lib.rs"), "vendored")
        self.assertEqual(z.crate_owner(root, out, "../../garnet/lib/rust/crates/shim/zircon/"
                                       "fuchsia_zircon_sys/src/lib.rs"), "sys")
        self.assertIsNone(z.crate_owner(root, out, "../../garnet/lib/rust/crates/fxfs/"
                                        "src/lib.rs"))

    def test_sysroot_follows_the_out_dirs_zircon_project(self):
        with tempfile.TemporaryDirectory() as root:
            for p in ("arm64", "x64", "venus-ci"):
                os.makedirs(os.path.join(root, z.LIBC_INCLUDE % p))
            def out(name, args):
                d = os.path.join(root, "out", name)
                os.makedirs(d)
                with open(os.path.join(d, "args.gn"), "w") as f:
                    f.write(args)
                return d
            # Each out dir gets its own, whatever the environment says.
            os.environ["ZIRCON_BUILD_DIR"] = os.path.join(root, "out/build-zircon/build-x64")
            try:
                self.assertTrue(z.zircon_sysroot_include(
                    root, out("a", 'target_cpu = "arm64"\n'), "arm64").endswith(
                        "build-arm64/sysroot/include"))
                self.assertTrue(z.zircon_sysroot_include(
                    root, out("v", 'target_cpu = "arm64"\nzircon_project = "venus-ci"\n'),
                    "arm64").endswith("build-venus-ci/sysroot/include"))
                with self.assertRaises(SystemExit):
                    z.zircon_sysroot_include(
                        root, out("t", 'zircon_project = "venus-tee"\n'), "arm64")
            finally:
                del os.environ["ZIRCON_BUILD_DIR"]

    def test_header_names(self):
        with tempfile.TemporaryDirectory() as root:
            d = os.path.join(root, z.PUBLIC_INCLUDE, "zircon", "device")
            os.makedirs(d)
            with open(os.path.join(d, "ramdisk.h"), "w") as f:
                f.write("#define ZX_RAMDISK_X 1\ntypedef struct { int a; } zx_ramdisk_t;\n")
            self.assertEqual(z.header_names(root, "zircon/device/ramdisk.h"),
                             {"ZX_RAMDISK_X", "zx_ramdisk_t"})


class DefaultReachableTest(unittest.TestCase):

    CRATES = [("obj/liba.rlib", {"a.rs"}), ("obj/libold.rlib", {"old.rs"})]
    GRAPH = {"default": ["obj/default.stamp"], "obj/default.stamp": ["obj/liba.rlib"],
             "obj/liba.rlib": ["a.rs"], "obj/libold.rlib": ["old.rs"]}

    def test_keeps_what_the_default_target_reaches(self):
        self.assertEqual(z.default_reachable(self.CRATES, self.GRAPH, ["default"]),
                         [("obj/liba.rlib", {"a.rs"})])

    def test_no_default_statement_keeps_every_crate(self):
        self.assertEqual(z.default_reachable(self.CRATES, self.GRAPH, []), self.CRATES)

    def test_fails_closed(self):
        # A default the graph lacks, or one that reaches no crate, is an error
        # rather than a scan of nothing.
        with self.assertRaises(SystemExit):
            z.default_reachable(self.CRATES, self.GRAPH, ["all"])
        with self.assertRaises(SystemExit):
            z.default_reachable(self.CRATES, dict(self.GRAPH, default=[]), ["default"])


class SyscallUseTest(unittest.TestCase):

    CALLS = {"port_queue": {"zx_port_packet_t"}, "object_get_info": set()}
    SHIM = {"zx_port_packet_t", "zx_info_vmo_t"}
    RUNTIME = {"zx_get_startup_handle", "zx_job_default", "_zx_job_default"}

    def check(self, text, owner=None):
        return [(f[3], f[4].split(" at ")[0]) for f in
                z.syscall_use_findings("x.rs", "x.rs", text, self.CALLS, self.SHIM, owner,
                                       self.RUNTIME)]

    def test_kernel_syscall_declared_only_in_the_sys_crate(self):
        text = """extern "C" {
    fn zx_port_queue(handle: u32,
                     packet: *const MyPacket) -> i32;
    fn zx_task_kill(handle: u32) -> i32;
}
"""
        self.assertEqual(self.check(text), [("zx_port_queue", "is declared"),
                                            ("zx_task_kill", "is declared")])
        self.assertEqual(len(self.check(text, owner="runtime")), 2)
        self.assertEqual(self.check(text, owner="sys"), [])

    def test_vendored_crate_may_declare_a_syscall_without_a_struct(self):
        text = """extern "C" {
    #[link_name = "_zx_cprng_draw"]
    fn zx_cprng_draw(buffer: *mut u8, length: usize, actual: *mut usize) -> i32;
    fn zx_port_queue(handle: u32, packet: *const u8) -> i32;
}
"""
        # A struct-carrying declaration still belongs to the sys crate.
        self.assertEqual(self.check(text, owner="vendored"), [("zx_port_queue", "is declared")])
        self.assertEqual([n for n, _ in self.check(text)], ["_zx_cprng_draw", "zx_port_queue"])

    def test_runtime_function_declared_only_in_fuchsia_runtime(self):
        text = """extern "C" {
    fn zx_get_startup_handle(hnd_info: u32) -> u32;
    fn zx_job_default() -> u32;
}
"""
        self.assertEqual([n for n, _ in self.check(text)],
                         ["zx_get_startup_handle", "zx_job_default"])
        self.assertEqual(len(self.check(text, owner="sys")), 2)
        self.assertEqual(self.check(text, owner="runtime"), [])

    def test_other_zx_symbols_belong_to_the_sys_crate(self):
        # A vDSO helper or a modern-only syscall is not a runtime function.
        text = """extern "C" {
    fn zx_status_get_string(status: i32) -> *const u8;
    fn zx_system_get_page_size() -> u32;
}
"""
        self.assertEqual(self.check(text, owner="sys"), [])
        self.assertEqual([n for n, _ in self.check(text, owner="runtime")],
                         ["zx_status_get_string", "zx_system_get_page_size"])

    def test_raw_byte_string_does_not_hide_code(self):
        # A raw byte or C string must not be read as a plain string that runs
        # on to the next quote and blanks the call after it.
        for lit in ('br#"a"b"#', 'cr#"a"b"#', 'r#"a"b"#'):
            text = """fn f(h: u32, p: &MyPacket) {
    let s = %s;
    unsafe { sys::zx_port_queue(h, p as *const _ as *const _) };
    log("done");
}
""" % lit
            self.assertEqual(self.check(text), [("zx_port_queue", "is called directly")], lit)

    def test_link_name_is_the_symbol(self):
        text = """extern "C" {
    #[link_name = "zx_debug_write"]
    fn debug_write_raw(buf: *const u8, len: u32) -> i32;
}
"""
        self.assertEqual([n for n, _ in self.check(text)], ["zx_debug_write"])
        self.assertEqual(self.check(text, owner="sys"), [])

    def test_link_name_across_comments(self):
        text = """extern "C" {
    #[link_name = "zx_port_queue"]
    /// Queues a packet.
    // (Another comment.)
    fn q(handle: u32, packet: *const MyPacket) -> i32;
}
"""
        self.assertEqual([n for n, _ in self.check(text)], ["zx_port_queue"])

    def test_link_name_inside_cfg_attr(self):
        text = """extern "C" {
    #[cfg_attr(target_os = "fuchsia", link_name = "zx_port_queue")]
    fn q(handle: u32, packet: *const MyPacket) -> i32;
}
"""
        self.assertEqual([n for n, _ in self.check(text)], ["zx_port_queue"])

    def test_unreadable_link_name_fails(self):
        text = """extern "C" {
    #[link_name = concat!("zx_", "port_queue")]
    fn q(handle: u32, packet: *const MyPacket) -> i32;
}
"""
        self.assertEqual([m for _, m in self.check(text)],
                         ["at x.rs:3 has a link_name this check cannot read, so the symbol "
                          'it binds is unchecked; write it as #[link_name = "..."]'])

    def test_link_name_belongs_only_to_its_own_fn(self):
        text = """extern "C" {
    #[link_name = "zx_handle_close"]
    fn close(h: u32) -> i32;
    fn write(fd: i32, buf: *const u8, n: usize) -> isize;
    #[link_name = "write"]
    fn raw_write(fd: i32) -> isize;
    fn zx_port_queue(handle: u32, packet: *const MyPacket) -> i32;
}
"""
        # The attribute names close, not write, and a non-zx link_name does not
        # hide the zx_port_queue after it.
        self.assertEqual([n for n, _ in self.check(text)], ["zx_handle_close", "zx_port_queue"])

    def test_fn_pointer_before_the_pointer_parameter(self):
        text = """extern "C" {
    fn zx_port_queue(cb: extern "C" fn(u32), packet: *const MyPacket) -> i32;
}
"""
        self.assertEqual([n for n, _ in self.check(text)], ["zx_port_queue"])

    def test_a_function_with_a_body_is_not_a_declaration(self):
        self.assertEqual(self.check("pub unsafe fn zx_port_queue(p: *const u8) -> i32 { 0 }\n"), [])

    def test_direct_struct_call_needs_an_annotation(self):
        text = """fn f(h: u32, p: &MyPacket) {
    unsafe { sys::zx_port_queue(h, p as *const _ as *const _) };
    // zx_port_queue(h, p) in a comment is not a call.
    let s = "zx_port_queue(";
}
"""
        # No crate is exempt, the shim included.
        self.assertEqual(self.check(text), [("zx_port_queue", "is called directly")])
        self.assertEqual(self.check(text, owner="sys"), [("zx_port_queue", "is called directly")])

    def test_annotated_call_naming_a_shim_struct_it_uses(self):
        text = """fn f(h: u32) {
    let packet = sys::zx_port_packet_t::default();
    // zx-abi: passes fuchsia_zircon_sys::zx_port_packet_t
    unsafe { sys::zx_port_queue(h, &packet) };
}
"""
        self.assertEqual(self.check(text), [])

    def test_annotation_must_name_a_shim_struct_the_function_uses(self):
        unused = """fn f(h: u32, p: &MyPacket) {
    // zx-abi: passes fuchsia_zircon_sys::zx_port_packet_t
    unsafe { sys::zx_port_queue(h, p as *const _ as *const _) };
}
"""
        foreign = unused.replace("zx_port_packet_t", "MyPacket")
        self.assertEqual([m for _, m in self.check(unused)], ["at x.rs:3 says it passes "
                         "fuchsia_zircon_sys::zx_port_packet_t, which is not a shim struct the "
                         "calling function uses"])
        self.assertEqual(len(self.check(foreign)), 1)

    def test_annotation_covers_only_the_next_call(self):
        text = """fn f(h: u32, p: &MyPacket) {
    let packet = sys::zx_port_packet_t::default();
    // zx-abi: passes fuchsia_zircon_sys::zx_port_packet_t
    unsafe { sys::zx_port_queue(h, &packet) };
    unsafe { sys::zx_port_queue(h, p as *const _ as *const _) };
}
"""
        self.assertEqual([(n, m) for n, m in self.check(text)],
                         [("zx_port_queue", "is called directly")])

    def test_annotation_must_use_a_shim_path(self):
        text = """fn f(h: u32) {
    let packet = sys::zx_port_packet_t::default();
    // zx-abi: passes my_crate::zx_port_packet_t
    unsafe { sys::zx_port_queue(h, &packet) };
}
"""
        self.assertEqual(len(self.check(text)), 1)

    def test_annotation_must_name_the_parameter_struct(self):
        # Another shim struct the function happens to use does not cover a
        # typed parameter: the call below passes a local MyPacket.
        text = """fn f(h: u32, p: &MyPacket, info: &sys::zx_info_vmo_t) {
    // zx-abi: passes fuchsia_zircon_sys::zx_info_vmo_t
    unsafe { sys::zx_port_queue(h, p as *const _ as *const _) };
}
"""
        self.assertEqual([m for _, m in self.check(text)],
                         ["at x.rs:3 says it passes fuchsia_zircon_sys::zx_info_vmo_t, but "
                          "this syscall takes zx_port_packet_t"])

    def test_bytes_annotation(self):
        text = """fn name(h: u32, buf: &mut [u8]) {
    // zx-abi: passes bytes
    unsafe { sys::zx_object_get_info(h, 0, buf.as_mut_ptr(), 0, null_mut(), null_mut()) };
}
"""
        self.assertEqual(self.check(text), [])

    def test_bytes_is_only_for_selector_buffers(self):
        text = """fn f(h: u32, p: &MyPacket) {
    // zx-abi: passes bytes
    unsafe { sys::zx_port_queue(h, p as *const _ as *const _) };
}
"""
        self.assertEqual([m for _, m in self.check(text)],
                         ["at x.rs:3 says it passes bytes, but this syscall's parameter is a "
                          "kernel struct; name the shim struct"])

    def test_struct_syscall_as_a_value(self):
        text = """use fuchsia_zircon_sys::zx_port_queue;
fn f() {
    let queue = sys::zx_port_queue;
}
"""
        self.assertEqual(self.check(text), [("zx_port_queue", "is used as a value")])

    def test_raw_string_hashes_must_match(self):
        text = """fn f() {
    let s = r#"a " zx_port_queue(1) "#;
}
"""
        self.assertEqual(self.check(text), [])

    def test_alias_hides_calls(self):
        self.assertEqual(self.check("use fuchsia_zircon_sys::zx_port_queue as queue;\n"),
                         [("zx_port_queue", "is imported under another name")])

    def test_runtime_functions_from_process_h(self):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        header = os.path.join(root, z.PUBLIC_INCLUDE, "zircon", "process.h")
        os.makedirs(os.path.dirname(header))
        with open(header, "w") as f:
            f.write("""// zx_handle_t zx_commented_out(void);
/* Returns zx_status_get_string(status). */
zx_handle_t zx_job_default(void);
zx_handle_t _zx_job_default(void);
zx_handle_t zx_get_startup_handle(uint32_t hnd_info);
""")
        self.assertEqual(z.runtime_functions(root),
                         {"zx_job_default", "_zx_job_default", "zx_get_startup_handle"})

    def test_struct_syscalls_from_the_header(self):
        header = """extern zx_status_t zx_port_queue(
    ZX_SYSCALL_PARAM_ATTR(handle_use) zx_handle_t handle,
    const zx_port_packet_t* packet) __LEAF_FN;

extern zx_status_t zx_object_signal(
    zx_handle_t handle,
    uint32_t clear_mask) __LEAF_FN;

extern zx_status_t zx_object_get_info(
    zx_handle_t handle,
    uint32_t topic,
    void* buffer) __LEAF_FN;
"""
        self.assertEqual(z.struct_syscalls(header, {"zx_port_packet_t": (48, 8, {})}),
                         {"port_queue": {"zx_port_packet_t"}, "object_get_info": set()})


class AnnotationTest(unittest.TestCase):

    SYS = """// zx-abi: kernel name ZX_OBJ_TYPE_EVENT_PAIR
pub const ZX_OBJ_TYPE_EVENTPAIR: zx_obj_type_t = 16;
// zx-abi: translated by fuchsia_zircon::Vmo::op_range
pub const ZX_VMO_OP_ZERO: u32 = 0;
// zx-abi: translated by fuchsia_zircon::Vmo::op_range
#[repr(C)]
pub struct zx_unused_t {
    pub a: u32,
}
pub const ZX_PLAIN: u32 = 3;
// zx-abi: translated by fuchsia_zircon::Vmo::op_raw
pub const ZX_VMO_OP_RAW: u32 = 9;
"""
    SHIM = """pub struct VmoOp(u32);
impl VmoOp {
    pub const ZERO: VmoOp = VmoOp(sys::ZX_VMO_OP_ZERO);
}
impl Vmo {
    pub fn op_range(&self, op: VmoOp) {
        if op == VmoOp::ZERO {
            return;
        }
    }
    pub fn op_raw(&self) {
        unsafe { sys::zx_vmo_op_range(self.raw_handle(), sys::ZX_VMO_OP_RAW, 0, 0) };
    }
}
"""

    def tree(self, tmp):
        for crate, text in (("fuchsia_zircon_sys", self.SYS), ("fuchsia_zircon", self.SHIM)):
            d = os.path.join(tmp, z.SHIM_DIR, crate, "src")
            os.makedirs(d)
            with open(os.path.join(d, "lib.rs"), "w") as f:
                f.write(text)

    def test_annotations_attach_through_attributes(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.tree(tmp)
            notes = z.shim_annotations(tmp)
        self.assertEqual(notes["ZX_OBJ_TYPE_EVENTPAIR"],
                         [("kernel name", "ZX_OBJ_TYPE_EVENT_PAIR")])
        self.assertEqual(notes["zx_unused_t"],
                         [("translated by", "fuchsia_zircon::Vmo::op_range")])
        self.assertNotIn("ZX_PLAIN", notes)

    def test_kernel_name_must_exist_with_the_same_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.tree(tmp)
            notes = z.shim_annotations(tmp)
            self.assertIsNone(z.annotated(notes, tmp, "ZX_OBJ_TYPE_EVENTPAIR", 16,
                                          {"ZX_OBJ_TYPE_EVENT_PAIR": (16, 4)}))
            self.assertIn("define as 0x11", z.annotated(
                notes, tmp, "ZX_OBJ_TYPE_EVENTPAIR", 16, {"ZX_OBJ_TYPE_EVENT_PAIR": (17, 4)}))
            self.assertIn("do not define", z.annotated(notes, tmp, "ZX_OBJ_TYPE_EVENTPAIR", 16, {}))

    def test_kernel_name_must_not_be_another_shim_member_of_the_family(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.tree(tmp)
            notes = z.shim_annotations(tmp)
            c_values = {"ZX_OBJ_TYPE_EVENT_PAIR": (16, 4)}
            # The kernel's spelling of the same meaning: the shim lacks it.
            types = {"ZX_OBJ_TYPE_EVENTPAIR": "zx_obj_type_t"}
            self.assertIsNone(z.annotated(notes, tmp, "ZX_OBJ_TYPE_EVENTPAIR", 16, c_values,
                                          types))
            # A member the shim also defines is another meaning with the value.
            types["ZX_OBJ_TYPE_EVENT_PAIR"] = "zx_obj_type_t"
            self.assertIn("defines separately in the same family", z.annotated(
                notes, tmp, "ZX_OBJ_TYPE_EVENTPAIR", 16, c_values, types))

    def test_translator_must_use_the_item_or_its_typed_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.tree(tmp)
            notes = z.shim_annotations(tmp)
            # op_range uses ZX_VMO_OP_ZERO through VmoOp::ZERO.
            self.assertIsNone(z.annotated(notes, tmp, "ZX_VMO_OP_ZERO", 0, {}))
            # It never mentions zx_unused_t.
            self.assertIn("not a shim function that translates it",
                          z.annotated(notes, tmp, "zx_unused_t", None, {}))
            # op_raw passes ZX_VMO_OP_RAW straight to the syscall.
            self.assertIn("not a shim function that translates it",
                          z.annotated(notes, tmp, "ZX_VMO_OP_RAW", 9, {}))
            self.assertIn("no zx-abi annotation", z.annotated(notes, tmp, "ZX_PLAIN", 3, {}))



class KernelAcceptsTest(unittest.TestCase):
    """INT64_MAX deadlines: from the kernel's mapping or from std_runtime's."""

    ABIGEN = ("syscall nanosleep blocking\n    (deadline: zx_time_t)\n"
              "    returns (zx_status_t);\n"
              "syscall channel_call_noretry internal\n"
              "    (handle: zx_handle_t, options: uint32_t, deadline: zx_time_t)\n"
              "    returns (zx_status_t);\n"
              "syscall port_wait blocking\n"
              "    (handle: zx_handle_t, deadline: zx_time_t, packet: zx_port_packet_t[1] OUT)\n"
              "    returns (zx_status_t);\n")
    RUNTIME = ("const ZX_TIME_INFINITE_MODERN: ZxTime = i64::MAX;\n"
               "fn kernel_deadline(deadline: ZxTime) -> ZxTime {\n"
               "    if deadline == ZX_TIME_INFINITE_MODERN { ZX_TIME_INFINITE as ZxTime } "
               "else { deadline }\n}\n"
               "pub unsafe extern \"C\" fn __wrap_zx_nanosleep(deadline: ZxTime) -> ZxStatus {\n"
               "    real_zx_nanosleep(kernel_deadline(deadline))\n}\n"
               "pub unsafe extern \"C\" fn __wrap_zx_port_wait(h: ZxHandle, deadline: ZxTime)"
               " -> ZxStatus {\n    real_zx_port_wait(h, kernel_deadline(deadline))\n}\n")
    LINK = ('"-Clink-arg=-Wl,--wrap=zx_futex_wait",\n'
            '"-Clink-arg=-Wl,--wrap=zx_nanosleep",\n'
            '"-Clink-arg=-Wl,--wrap=zx_port_wait",\n')

    def tree(self, runtime=RUNTIME, link=LINK, headers="#define ZX_TIME_INFINITE UINT64_MAX\n"):
        root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, root)
        files = {z.SYSCALLS_ABIGEN: self.ABIGEN, z.STD_RUNTIME: runtime,
                 "zircon/system/public/zircon/types.h": headers}
        for t in z.RUST_LINK_TEMPLATES:
            files[t] = link
        for path, text in files.items():
            os.makedirs(os.path.dirname(os.path.join(root, path)), exist_ok=True)
            with open(os.path.join(root, path), "w") as f:
                f.write(text)
        return root

    def test_only_the_waiting_syscalls_are_checked(self):
        # nanosleep keeps its deadline; channel_call_noretry is internal.
        self.assertEqual(z.deadline_syscalls(self.tree()), {"zx_port_wait"})

    def test_runtime_translation_is_accepted(self):
        self.assertEqual(z.kernel_accepts(self.tree())["ZX_TIME_INFINITE"], {2 ** 63 - 1})

    def test_a_missing_wrap_flag_is_not_accepted(self):
        link = self.LINK.replace('"-Clink-arg=-Wl,--wrap=zx_port_wait",\n', "")
        self.assertNotIn("ZX_TIME_INFINITE", z.kernel_accepts(self.tree(link=link)))

    def test_a_wrapper_that_passes_the_deadline_through_is_not_accepted(self):
        runtime = self.RUNTIME.replace("real_zx_port_wait(h, kernel_deadline(deadline))",
                                       "real_zx_port_wait(h, deadline)")
        self.assertNotIn("ZX_TIME_INFINITE", z.kernel_accepts(self.tree(runtime=runtime)))

    def test_exception_kill_is_accepted_only_where_the_kernel_lacks_it(self):
        kill = (-1028) & (2 ** 64 - 1)
        self.assertEqual(z.kernel_accepts(self.tree())["ZX_TASK_RETCODE_EXCEPTION_KILL"], {kill})
        headers = "#define ZX_TASK_RETCODE_EXCEPTION_KILL ((int64_t)-1028)\n"
        self.assertNotIn("ZX_TASK_RETCODE_EXCEPTION_KILL",
                         z.kernel_accepts(self.tree(headers=headers)))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Self-test for the `fx coverage' console profile decoder.

The decoder is the one part of the coverage harvest that can be exercised on the
host: it turns the framed base64 that profile_dump prints on the HEE serial
console back into .profraw bytes. A profile that arrives damaged must be
reported as an error rather than accepted, because a truncated profile reads as
missing coverage rather than as a failure, so the framing checks are tested here
against console text built the way the target builds it -- including the CRC-32,
which profile_dump computes bit by bit in no_std rust and this side reads with
binascii. The script exits non-zero on the first failure so it can run as a host
test under `fx ci-run --suite host_smoke'.
"""

import base64
import binascii
import os
import sys

# The coverage driver lives alongside the other devshell libraries.
sys.path.insert(
    0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "lib")))

import coverage  # noqa: E402  (path is configured above)


BASE64_LINE_LEN = 76


def check(failures, condition, message):
    if not condition:
        failures.append(message)


def target_crc32(data):
    """The CRC-32 profile_dump computes, spelled the way its rust does."""
    crc = 0xffffffff
    for byte in data:
        crc ^= byte
        for _ in range(8):
            mask = -(crc & 1) & 0xffffffff
            crc = (crc >> 1) ^ (0xedb88320 & mask)
    return crc ^ 0xffffffff


def frame(name, data, length=None, crc=None):
    """Builds the console text profile_dump prints for one profile."""
    encoded = base64.b64encode(data).decode("ascii")
    lines = ["===PROFILE-BEGIN {} {} {:08x}===".format(
        name,
        len(data) if length is None else length,
        target_crc32(data) if crc is None else crc)]
    for start in range(0, len(encoded), BASE64_LINE_LEN):
        lines.append(encoded[start:start + BASE64_LINE_LEN])
    lines.append("===PROFILE-END===")
    return "\n".join(lines) + "\n"


def sample(size, seed):
    return bytes((seed + index * 31) % 256 for index in range(size))


def check_crc_agreement(failures):
    """The target and the host must agree on what the checksum means."""
    for size, seed in ((0, 0), (1, 7), (255, 3), (4096, 11)):
        data = sample(size, seed)
        check(failures, target_crc32(data) == binascii.crc32(data) & 0xffffffff,
              "CRC-32 disagrees with binascii for {} bytes".format(size))


def check_round_trip(failures):
    data = sample(3000, 5)
    profiles, errors = coverage.decode_profiles(frame("profile.profraw", data))
    check(failures, not errors, "clean frame reported errors: {}".format(errors))
    check(failures, [name for name, _ in profiles] == ["profile.profraw"],
          "clean frame did not decode to one named profile: {}".format(profiles))
    check(failures, profiles and profiles[0][1] == data,
          "decoded bytes differ from the bytes that were framed")


def check_several_profiles(failures):
    first = sample(512, 1)
    second = sample(513, 2)
    text = frame("profile.profraw", first) + frame("profile-2.profraw", second)
    profiles, errors = coverage.decode_profiles(text)
    check(failures, not errors, "two frames reported errors: {}".format(errors))
    check(failures, [name for name, _ in profiles] == ["profile.profraw", "profile-2.profraw"],
          "two frames did not decode in order: {}".format([name for name, _ in profiles]))
    check(failures, [data for _, data in profiles] == [first, second],
          "two frames did not decode to the bytes that were framed")


def check_console_noise(failures):
    """A shared console carries the shell and the kernel log too."""
    data = sample(1024, 9)
    text = "".join([
        "/system/bin/profile_dump; __ci_rc=$?; echo __CI_DONE_0badf00d__$__ci_rc\r\n",
        "[00042.123] 01234.05678> a driver said something\r\n",
        frame("profile.profraw", data),
        "__CI_DONE_0badf00d__0\r\n",
        "$ ",
    ])
    profiles, errors = coverage.decode_profiles(text)
    check(failures, not errors, "console noise reported errors: {}".format(errors))
    check(failures, [decoded for _, decoded in profiles] == [data],
          "console noise broke the decode")


def check_truncation(failures):
    data = sample(3000, 13)
    lines = frame("profile.profraw", data).split("\n")
    del lines[2]
    profiles, errors = coverage.decode_profiles("\n".join(lines))
    check(failures, not profiles, "a truncated profile must not be accepted")
    check(failures, any("bytes" in error for error in errors),
          "a truncated profile must be reported by length: {}".format(errors))


def check_corruption(failures):
    data = sample(600, 17)
    text = frame("profile.profraw", data, crc=0xdeadbeef)
    profiles, errors = coverage.decode_profiles(text)
    check(failures, not profiles, "a profile that fails its checksum must not be accepted")
    check(failures, any("checksum" in error for error in errors),
          "a corrupt profile must be reported by checksum: {}".format(errors))


def check_unterminated(failures):
    data = sample(600, 19)
    text = frame("profile.profraw", data).replace("===PROFILE-END===\n", "")
    profiles, errors = coverage.decode_profiles(text)
    check(failures, not profiles, "an unterminated profile must not be accepted")
    check(failures, any("PROFILE-END" in error for error in errors),
          "an unterminated profile must be reported: {}".format(errors))

    # A dump cut off by a reboot leaves the next frame's header as the first
    # sign that the previous one ended early.
    text = frame("profile.profraw", data).replace("===PROFILE-END===\n", "")
    text += frame("profile-2.profraw", data)
    profiles, errors = coverage.decode_profiles(text)
    check(failures, [name for name, _ in profiles] == ["profile-2.profraw"],
          "the frame after an unterminated one must still decode: {}".format(profiles))
    check(failures, any("cut short" in error for error in errors),
          "an interrupted profile must be reported: {}".format(errors))


def check_no_profiles(failures):
    profiles, errors = coverage.decode_profiles("===PROFILE-NONE===\n")
    check(failures, not profiles and not errors,
          "an empty dump is neither a profile nor an error: {} {}".format(profiles, errors))


def main():
    failures = []
    check_crc_agreement(failures)
    check_round_trip(failures)
    check_several_profiles(failures)
    check_console_noise(failures)
    check_truncation(failures)
    check_corruption(failures)
    check_unterminated(failures)
    check_no_profiles(failures)

    if failures:
        for failure in failures:
            print("FAIL: {}".format(failure))
        return 1
    print("coverage decode self-test passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

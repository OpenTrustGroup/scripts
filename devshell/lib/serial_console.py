#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Connect stdin and stdout to a serial port, raw, 8N1, no flow control.

usage: serial_console.py DEVICE [BAUD]

ci_run's board_serial backend types into a board's console through a command;
this is that command for a board whose UART is on this machine (backend
mt8668-tty, `fx ci-run --serial DEVICE`). It ends when stdin closes or the
port goes away, and leaves the board running. The port is taken for this
program alone: a terminal program left open on it would eat part of the
board's output, so a port in use is refused where that can be told.
"""

import errno
import fcntl
import os
import select
import sys
import termios
import time

# The board queues 16 received bytes. ci_run types a byte at a time, but what
# it typed while this process was not running arrives together: it goes on in
# pieces of TYPE_BYTES with TYPE_GAP seconds after each.
TYPE_BYTES = 8
TYPE_GAP = 0.003


class PortBusy(Exception):
    pass


def open_port(device, baud):
    speed = getattr(termios, "B{}".format(baud), None)
    if speed is None:
        raise ValueError("no such speed: {}".format(baud))
    try:
        fd = os.open(device, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    except OSError as error:
        if error.errno == errno.EBUSY:  # another program's TIOCEXCL
            raise PortBusy()
        raise
    try:
        # flock tells a program that locks the port the same way; TIOCEXCL
        # keeps later opens out.
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.ioctl(fd, termios.TIOCEXCL)
        attrs = termios.tcgetattr(fd)
        attrs[0] = 0                                             # iflag
        attrs[1] = 0                                             # oflag
        attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL  # cflag
        attrs[3] = 0                                             # lflag
        attrs[4] = attrs[5] = speed
        attrs[6][termios.VMIN] = 1
        attrs[6][termios.VTIME] = 0
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        termios.tcflush(fd, termios.TCIFLUSH)
    except BaseException:
        os.close(fd)
        raise
    return fd


def write_all(fd, data):
    while data:
        try:
            data = data[os.write(fd, data):]
        except BlockingIOError:
            select.select([], [fd], [])


def type_all(port, data):
    for start in range(0, len(data), TYPE_BYTES):
        write_all(port, data[start:start + TYPE_BYTES])
        time.sleep(TYPE_GAP)


def pump(port, fd_in, fd_out):
    while True:
        ready, _, _ = select.select([port, fd_in], [], [])
        if port in ready:
            try:
                data = os.read(port, 65536)
            except BlockingIOError:
                data = None
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                data = b""
            if data == b"":
                raise OSError(errno.EIO, "the serial port went away")
            if data:
                write_all(fd_out, data)
        if fd_in in ready:
            data = os.read(fd_in, 4096)
            if not data:
                return
            type_all(port, data)


def main(argv):
    if len(argv) not in (1, 2):
        sys.stderr.write("usage: serial_console.py DEVICE [BAUD]\n")
        return 2
    device, baud = argv[0], argv[1] if len(argv) == 2 else "921600"
    try:
        port = open_port(device, baud)
    except (BlockingIOError, PortBusy):
        sys.stderr.write("{}: in use by another program; close it first\n".format(device))
        return 1
    except (OSError, ValueError, termios.error) as error:
        sys.stderr.write("{}: cannot open the serial port: {}\n".format(device, error))
        return 1
    try:
        pump(port, sys.stdin.fileno(), sys.stdout.fileno())
    except BrokenPipeError:
        pass  # the reader is gone: nothing left to connect
    except OSError as error:
        sys.stderr.write("{}: {}\n".format(device, error))
        return 1
    finally:
        try:
            fcntl.ioctl(port, termios.TIOCNXCL)
        except OSError:
            pass  # the port went away
        os.close(port)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

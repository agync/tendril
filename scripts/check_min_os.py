#!/usr/bin/env python3
"""Fail when an object in a static library needs a newer Apple system than we support.

Usage: scripts/check_min_os.py LIBRARY VERSION

Every Mach-O object names the oldest system that it runs on. The linker of an app only warns when
one is newer than the app itself allows, so the build has to look.
"""

import struct
import sys
from pathlib import Path

MAGIC_64 = 0xFEEDFACF
VERSION_MIN = {0x24, 0x25}  # LC_VERSION_MIN_MACOSX, LC_VERSION_MIN_IPHONEOS
BUILD_VERSION = 0x32


def members(data):
    if data[:8] != b"!<arch>\n":
        raise ValueError("not a static library")
    offset = 8
    while offset + 60 <= len(data):
        header = data[offset : offset + 60]
        name, size = header[:16].decode().strip(), int(header[48:58])
        start, skip = offset + 60, 0
        if name.startswith("#1/"):
            skip = int(name[3:])
            name = data[start : start + skip].rstrip(b"\0").decode()
        yield name, data[start + skip : start + size]
        offset = start + size + size % 2


def oldest_system(obj):
    """The version as (major, minor), or None when the object names none."""
    count, found, offset = struct.unpack_from("<I", obj, 16)[0], None, 32
    for _ in range(count):
        command, size = struct.unpack_from("<II", obj, offset)
        if command in VERSION_MIN:
            found = struct.unpack_from("<I", obj, offset + 8)[0]
        elif command == BUILD_VERSION:
            found = struct.unpack_from("<I", obj, offset + 12)[0]
        offset += size
    return None if found is None else (found >> 16, found >> 8 & 0xFF)


def problems(data, limit):
    checked = 0
    for name, member in members(data):
        if name.startswith(("__.SYMDEF", "/")):
            continue
        if len(member) < 32 or struct.unpack_from("<I", member)[0] != MAGIC_64:
            yield f"{name}: not a 64-bit Mach-O object"
            continue
        checked += 1
        version = oldest_system(member)
        if version is None:
            yield f"{name}: names no system version"
        elif version > limit:
            yield f"{name}: needs {version[0]}.{version[1]}"
    if not checked:
        yield "no objects found"


def main(argv):
    if len(argv) != 2:
        raise SystemExit(__doc__)
    major, minor = (int(part) for part in argv[1].split("."))
    found = list(problems(Path(argv[0]).read_bytes(), (major, minor)))
    for line in found:
        print(line, file=sys.stderr)
    if found:
        raise SystemExit(f"{argv[0]}: {len(found)} objects do not run on {argv[1]}")


if __name__ == "__main__":
    main(sys.argv[1:])

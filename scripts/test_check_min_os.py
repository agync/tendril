"""Tests for the check of the oldest system in a static library."""

import struct
import unittest

import check_min_os as check


def version(major, minor):
    return major << 16 | minor << 8


def mach_o(*commands):
    body = b"".join(commands)
    return struct.pack("<8I", check.MAGIC_64, 0, 0, 1, len(commands), len(body), 0, 0) + body


def build_version(major, minor):
    return struct.pack("<6I", 0x32, 24, 1, version(major, minor), version(99, 0), 0)


def version_min(command, major, minor):
    return struct.pack("<4I", command, 16, version(major, minor), version(99, 0))


def library(**objects):
    data = b"!<arch>\n"
    for name, content in objects.items():
        encoded = name.encode().ljust(20, b"\0")
        size = len(encoded) + len(content)
        data += f"{'#1/20':<16}{0:<12}{0:<6}{0:<6}{0:<8}{size:<10}`\n".encode() + encoded + content
        data += b"\n" * (size % 2)
    return data


class CheckMinOs(unittest.TestCase):
    def found(self, **objects):
        return list(check.problems(library(**objects), (16, 0)))

    def test_older_and_equal_versions_pass(self):
        self.assertEqual(
            self.found(
                a=mach_o(build_version(16, 0)),
                b=mach_o(version_min(0x25, 10, 0)),
                c=mach_o(version_min(0x24, 11, 0)),
            ),
            [],
        )

    def test_one_newer_object_among_others_is_found(self):
        ok = mach_o(build_version(14, 0))
        self.assertEqual(
            self.found(a=ok, bad=mach_o(build_version(16, 1)), c=ok), ["bad: needs 16.1"]
        )
        self.assertEqual(self.found(bad=mach_o(version_min(0x25, 18, 5))), ["bad: needs 18.5"])

    def test_the_version_is_found_behind_other_commands(self):
        other = struct.pack("<4I", 0x2, 16, 0, 0)
        self.assertEqual(self.found(bad=mach_o(other, build_version(26, 2))), ["bad: needs 26.2"])

    def test_what_cannot_be_checked_is_an_error(self):
        self.assertEqual(self.found(a=mach_o()), ["a: names no system version"])
        self.assertEqual(self.found(a=b"BC" * 20)[0], "a: not a 64-bit Mach-O object")
        self.assertEqual(self.found(), ["no objects found"])
        with self.assertRaises(ValueError):
            list(check.problems(b"text", (16, 0)))


if __name__ == "__main__":
    unittest.main()

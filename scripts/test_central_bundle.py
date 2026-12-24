#!/usr/bin/env python3
"""Unit tests for scripts/central_bundle.py."""

import contextlib
import hashlib
import io
import pathlib
import tempfile
import unittest
import zipfile

from central_bundle import main, required_files

VERSION = "1.2.3"
POM = f"""<project xmlns="http://maven.apache.org/POM/4.0.0">
  <groupId>dev.agync</groupId>
  <artifactId>tendril-android</artifactId>
  <version>{VERSION}</version>
  <packaging>aar</packaging>
  <name>n</name>
  <description>d</description>
  <url>u</url>
  <licenses><license><name>n</name><url>u</url></license></licenses>
  <developers><developer><name>n</name></developer></developers>
  <scm><url>u</url><connection>c</connection><developerConnection>c</developerConnection></scm>
</project>
"""


class CentralBundleTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name)
        self.staging = self.root / "staging"
        self.aar = self.root / "released.aar"
        self.aar.write_bytes(b"aar")
        self.out = self.root / "bundle.zip"
        self.stage_version(VERSION)

    def stage_version(self, version):
        self.version = version
        self.directory = self.staging / "dev/agync/tendril-android" / version
        self.directory.mkdir(parents=True)
        for name in required_files(version):
            data = name.encode()
            if name.endswith(".aar"):
                data = b"aar"
            elif name.endswith(".pom"):
                data = POM.replace(VERSION, version).encode()
            self.stage(name, data)
        # Gradle also signs checksums and writes metadata beside the version; neither is wanted.
        (self.directory / f"tendril-android-{version}.aar.asc.md5").write_text("x")
        (self.directory.parent / "maven-metadata.xml").write_text("<metadata/>")

    def stage(self, name, data):
        (self.directory / name).write_bytes(data)
        (self.directory / f"{name}.asc").write_text(f"signature of {name}")
        for kind in ("md5", "sha1"):
            (self.directory / f"{name}.{kind}").write_text(hashlib.new(kind, data).hexdigest())

    def run_main(self):
        errors = io.StringIO()
        arguments = ["--staging", self.staging, "--version", self.version, "--aar", self.aar, "--out", self.out]
        with contextlib.redirect_stderr(errors), contextlib.redirect_stdout(io.StringIO()):
            status = main([str(a) for a in arguments])
        return status, errors.getvalue()

    def assert_refused(self, message):
        status, errors = self.run_main()
        self.assertEqual(status, 1)
        self.assertIn(message, errors)
        self.assertFalse(self.out.exists())

    def test_bundles_the_version_directory_in_repository_layout(self):
        self.assertEqual(self.run_main(), (0, ""))
        prefix = f"dev/agync/tendril-android/{VERSION}/"
        expected = {
            prefix + name + suffix
            for name in required_files(VERSION)
            for suffix in ("", ".asc", ".md5", ".sha1")
        }
        with zipfile.ZipFile(self.out) as bundle:
            self.assertEqual(set(bundle.namelist()), expected)
            for entry in expected:
                self.assertEqual(bundle.read(entry), (self.staging / entry).read_bytes(), entry)

    def test_refuses_an_unsigned_artifact(self):
        (self.directory / f"tendril-android-{VERSION}.pom.asc").unlink()
        self.assert_refused(f"missing tendril-android-{VERSION}.pom.asc")

    def test_refuses_a_wrong_checksum(self):
        (self.directory / f"tendril-android-{VERSION}.aar.sha1").write_text("0" * 40)
        self.assert_refused("aar.sha1 does not match")

    def test_refuses_a_missing_javadoc_jar(self):
        (self.directory / f"tendril-android-{VERSION}-javadoc.jar").unlink()
        self.assert_refused(f"missing tendril-android-{VERSION}-javadoc.jar\n")

    def test_refuses_an_aar_that_is_not_the_released_one(self):
        self.aar.write_bytes(b"rebuilt")
        self.assert_refused("differs from")

    def test_refuses_a_pom_without_a_required_field(self):
        pom = POM.replace("<description>d</description>", "")
        self.stage(f"tendril-android-{VERSION}.pom", pom.encode())
        self.assert_refused("POM lacks description")

    def test_refuses_a_missing_required_checksum(self):
        for kind in ("md5", "sha1"):
            with self.subTest(kind):
                name = f"tendril-android-{VERSION}.aar.{kind}"
                saved = (self.directory / name).read_bytes()
                (self.directory / name).unlink()
                self.assert_refused(f"missing {name}\n")
                (self.directory / name).write_bytes(saved)

    def test_refuses_a_pom_for_another_version(self):
        self.stage(f"tendril-android-{VERSION}.pom", POM.replace(VERSION, "1.2.2").encode())
        self.assert_refused("POM version is '1.2.2'")

    def test_refuses_a_snapshot_version(self):
        self.stage_version("1.2.4-SNAPSHOT")
        self.assert_refused("Central takes no SNAPSHOT version")


if __name__ == "__main__":
    unittest.main()

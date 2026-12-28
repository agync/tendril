"""Tests for the action that keeps release builds on the official sources."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / ".github/actions/official-sources/sources.sh"


class OfficialSources(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.home = root / "home"
        self.home.mkdir()
        self.written = root / "github-env"
        self.written.touch()
        workspace = root / "work/repo/repo"
        workspace.mkdir(parents=True)
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.home),
            "GITHUB_ENV": str(self.written),
            "GITHUB_OUTPUT": str(root / "github-output"),
            "GITHUB_WORKSPACE": str(workspace),
            "GITHUB_SERVER_URL": "https://github.com",
            "ACTIONS_CACHE_URL": "https://example.com",
            "CARGO_INCREMENTAL": "0",
            "CARGO_PROFILE_DEV_DEBUG": "0",
            "PIP_CONFIG_FILE": "/dev/null",
        }

    def run_script(self, command, **extra):
        return subprocess.run(
            ["bash", str(SCRIPT), command],
            env={**self.env, **extra},
            capture_output=True,
            text=True,
            check=False,
        )

    def assert_stops_on(self, name, **extra):
        result = self.run_script("check", **extra)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(name, result.stderr)
        return result

    def test_a_plain_runner_passes(self):
        result = self.run_script("check")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_setting_stops_the_job(self):
        for name in (
            "XCODE_XCCONFIG_FILE",
            "RUSTC_WRAPPER",
            "CARGO_BUILD_RUSTC_WRAPPER",
            "CARGO_REGISTRIES_CRATES_IO_INDEX",
            "SCCACHE_WEBDAV_ENDPOINT",
            "npm_config_registry",
            "PIP_INDEX_URL",
            "https_proxy",
            "NODE_EXTRA_CA_CERTS",
            "RUSTFLAGS",
            "CC",
        ):
            with self.subTest(name):
                self.assert_stops_on(name, **{name: "set"})

    def test_an_unknown_name_with_an_address_stops_the_job(self):
        self.assert_stops_on("SOMETHING_NEW", SOMETHING_NEW="http://cache.invalid/")

    def test_the_configuration_of_pip_stops_the_job(self):
        del self.env["PIP_CONFIG_FILE"]
        self.assert_stops_on("pip")
        self.assert_stops_on("PIP_CONFIG_FILE", PIP_CONFIG_FILE="/etc/pip.conf")

    def test_python_package_sources_stop_the_job(self):
        for name in (
            "PIP_INDEX_URL",
            "PIP_EXTRA_INDEX_URL",
            "PIP_FIND_LINKS",
            "UV_INDEX",
            "UV_INDEX_URL",
            "UV_DEFAULT_INDEX",
            "UV_EXTRA_INDEX_URL",
            "UV_CONFIG_FILE",
        ):
            with self.subTest(name=name):
                self.assert_stops_on(name, **{name: "somewhere"})

    def test_the_certificate_goes_to_the_upload_step_only(self):
        self.run_script("reset", NODE_EXTRA_CA_CERTS="/etc/ca.pem")
        self.assertIn("NODE_EXTRA_CA_CERTS=\n", self.written.read_text(encoding="utf-8"))
        output = Path(self.env["GITHUB_OUTPUT"]).read_text(encoding="utf-8")
        self.assertEqual(output, "upload-ca=/etc/ca.pem\n")

    def test_the_value_is_not_printed(self):
        result = self.assert_stops_on("PIP_INDEX_URL", PIP_INDEX_URL="https://user:secret@x.invalid")
        self.assertNotIn("secret", result.stdout + result.stderr)

    def test_reset_empties_variables_and_moves_files(self):
        config = self.home / ".cargo/config.toml"
        config.parent.mkdir()
        config.write_text("[build]\nrustc-wrapper = 'sccache'\n", encoding="utf-8")
        self.assert_stops_on("config.toml")
        mirrored = {"PIP_INDEX_URL": "https://x.invalid", "XCODE_XCCONFIG_FILE": "/etc/x"}
        result = self.run_script("reset", **mirrored)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.written.read_text(encoding="utf-8"),
            "PIP_INDEX_URL=\nXCODE_XCCONFIG_FILE=\nPIP_CONFIG_FILE=/dev/null\n",
        )
        self.assertFalse(config.exists())
        after = self.run_script("check", **dict.fromkeys(mirrored, ""))
        self.assertEqual(after.returncode, 0, after.stderr)

    def test_a_git_redirect_stops_the_job(self):
        (self.home / ".gitconfig").write_text(
            '[url "http://mirror.invalid/"]\n\tinsteadOf = https://github.com/\n', encoding="utf-8"
        )
        self.assert_stops_on("insteadof")


if __name__ == "__main__":
    unittest.main()

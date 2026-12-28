#!/usr/bin/env python3
"""Unit tests for scripts/ci-areas.sh, scripts/build-xcframework.sh, and ci.yml gate."""

import hashlib
import os
import re
import stat
import subprocess
import tempfile
import textwrap
import unittest
import zipfile
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
SCRIPT = SCRIPTS_DIR / "ci-areas.sh"
BUILD_XCFRAMEWORK = SCRIPTS_DIR / "build-xcframework.sh"
CI_WORKFLOW = SCRIPTS_DIR.parent / ".github" / "workflows" / "ci.yml"


def parse_ci_gate(path: Path = CI_WORKFLOW):
    """Extract job IDs, gate.needs, gate step env, and gate script using stdlib."""
    lines = path.read_text(encoding="utf-8").splitlines()
    jobs = []
    gate_lines = []
    in_jobs = False
    in_gate = False
    for line in lines:
        if line == "jobs:":
            in_jobs = True
            continue
        if in_jobs and line and not line.startswith(" "):
            break
        if not in_jobs:
            continue
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            job_id = m.group(1)
            jobs.append(job_id)
            in_gate = job_id == "gate"
            continue
        if in_gate:
            gate_lines.append(line)

    needs = []
    in_needs = False
    for line in gate_lines:
        if line == "    needs:":
            in_needs = True
            continue
        if in_needs:
            m = re.match(r"^      - ([A-Za-z0-9_-]+)\s*$", line)
            if m:
                needs.append(m.group(1))
                continue
            in_needs = False

    step_start = None
    for idx, line in enumerate(gate_lines):
        if line == "      - name: Verify required checks":
            step_start = idx + 1
            break
    if step_start is None:
        raise AssertionError("Verify required checks step not found in ci.yml")

    step_lines = []
    for line in gate_lines[step_start:]:
        if line.startswith("      - "):
            break
        step_lines.append(line)

    env_map = {}
    in_env = False
    for line in step_lines:
        if line == "        env:":
            in_env = True
            continue
        if in_env:
            m = re.match(r"^          ([A-Z0-9_]+): (.+)$", line)
            if m:
                env_map[m.group(1)] = m.group(2).strip()
                continue
            in_env = False

    run_start = None
    for idx, line in enumerate(step_lines):
        if line == "        run: |":
            run_start = idx + 1
            break
    if run_start is None:
        raise AssertionError("gate run block not found in ci.yml")

    script_lines = []
    for line in step_lines[run_start:]:
        if line and not line.startswith("          "):
            break
        script_lines.append(line)
    script = textwrap.dedent("\n".join(script_lines)) + "\n"
    return jobs, needs, env_map, script


def classify(paths, *args):
    proc = subprocess.run(
        ["bash", str(SCRIPT), *args],
        input="\n".join(paths) + ("\n" if paths else ""),
        text=True,
        capture_output=True,
        check=True,
    )
    out = {}
    for line in proc.stdout.strip().splitlines():
        key, value = line.split("=", 1)
        out[key] = value == "true"
    return out


class CiAreasTests(unittest.TestCase):
    def test_site_and_docs_only_change(self):
        for changed in (["docs/overview.md", "docs/index.md"], ["site/index.html"]):
            areas = classify(changed)
            self.assertTrue(areas["site"], changed)
            for other in areas:
                if other != "site":
                    self.assertFalse(areas[other], f"{changed}: {other}")

    def test_web_binding_only_change(self):
        areas = classify(["bindings/web/src/index.js"])
        self.assertTrue(areas["web"])
        for other in areas:
            if other != "web":
                self.assertFalse(areas[other], other)

    def test_cloudflare_deploy_triggers_web_area(self):
        areas = classify(["deploy/cloudflare/src/relay_core.js"])
        self.assertTrue(areas["web"])
        for other in areas:
            if other != "web":
                self.assertFalse(areas[other], other)

    def test_core_change_fans_out_to_runtime_bindings_and_container(self):
        areas = classify(["crates/tendril-core/src/lib.rs"])
        for expected in (
            "rust",
            "rust-platforms",
            "vectors-go",
            "python",
            "node",
            "web",
            "android",
            "apple",
            "container",
        ):
            self.assertTrue(areas[expected], expected)
        self.assertFalse(areas["site"])
        self.assertFalse(areas["scripts"])

    def test_workflow_or_makefile_runs_everything(self):
        for trigger in ("Makefile", ".github/workflows/ci.yml", "rust-toolchain.toml"):
            areas = classify([trigger])
            self.assertTrue(all(areas.values()), trigger)

    def test_local_flag_ignores_everything_pattern(self):
        areas = classify(["Makefile"], "--local")
        self.assertFalse(any(areas.values()))

    def test_all_flag_enables_all_areas(self):
        areas = classify([], "--all")
        self.assertTrue(all(areas.values()))

    def test_apple_manifest_and_xcframework_script_areas(self):
        for changed in (["Package.swift"], ["bindings/swift/Package.swift"]):
            areas = classify(changed)
            self.assertTrue(areas["apple"], changed)
            for other in areas:
                if other != "apple":
                    self.assertFalse(areas[other], f"{changed}: {other}")

        areas = classify(["scripts/build-xcframework.sh"])
        self.assertTrue(areas["apple"])
        self.assertTrue(areas["scripts"])
        for other in areas:
            if other not in ("apple", "apple-xcframework", "scripts"):
                self.assertFalse(areas[other], other)

        nested_areas = classify(["examples/Package.swift"])
        self.assertFalse(nested_areas["apple"])

    def test_the_xcframework_builds_run_only_for_what_goes_into_them(self):
        for changed in (
            "crates/tendril-core/src/lib.rs",
            "crates/tendril-relay/src/lib.rs",
            "crates/tendril-runtime/Cargo.toml",
            "crates/tendril-ffi/include/tendril.h",
            "Cargo.lock",
            "scripts/build-xcframework.sh",
            "scripts/check_min_os.py",
            "bindings/swift/Sources/CTendril/include/module.modulemap",
            "rust-toolchain.toml",
            ".github/actions/official-sources/sources.sh",
            ".github/workflows/ci.yml",
        ):
            self.assertTrue(classify([changed])["apple-xcframework"], changed)
        for changed in (
            "crates/tendril-core/tests/stream.rs",
            "crates/tendril-cli/src/main.rs",
            "bindings/swift/Sources/Tendril/Session.swift",
            "examples/swift/quickstart/Sources/Host/main.swift",
            "spec/vectors/routes.json",
        ):
            areas = classify([changed])
            self.assertTrue(areas["apple"], changed)
            self.assertFalse(areas["apple-xcframework"], changed)

    def test_example_changes_select_the_jobs_that_run_them(self):
        cases = {
            "examples/python/host.py": {"python", "vectors-go"},
            "examples/node/host.mjs": {"node", "web"},
            "examples/go/client/main.go": {"vectors-go"},
            "examples/go/http/host.go": {"vectors-go", "node"},
            "examples/go/go.mod": {"vectors-go", "node"},
            "examples/node/http-client.mjs": {"node", "web"},
            "examples/kotlin/src/http/TendrilHttp.kt": {"vectors-go"},
            "examples/pipe/web-client.sh": {"rust"},
            "examples/rust/src/lib.rs": {"rust"},
            "examples/kotlin/src/jvm/Host.kt": {"vectors-go"},
            "examples/kotlin/src/shared/Quickstart.kt": {"vectors-go", "android"},
            "examples/android/src/main/AndroidManifest.xml": {"android"},
            "examples/swift/quickstart/Sources/Host/main.swift": {"apple"},
            "examples/web/client.js": {"web"},
            "examples/run-pair.py": {"rust", "vectors-go", "python", "node", "web", "apple"},
        }
        for path, expected in cases.items():
            areas = classify([path])
            self.assertEqual({name for name, run in areas.items() if run}, expected, path)

    def test_binding_changes_select_the_jobs_whose_examples_use_them(self):
        self.assertTrue(classify(["bindings/kotlin/src/main/java/dev/tendril/TendrilNative.java"])["vectors-go"])
        self.assertTrue(classify(["bindings/python/src/lib.rs"])["vectors-go"])
        self.assertTrue(classify(["bindings/node/src/lib.rs"])["web"])

    def test_the_node_job_runs_for_the_go_host_of_its_http_sample(self):
        for changed in ("bindings/go/stream.go", "crates/tendril-ffi/src/lib.rs"):
            self.assertTrue(classify([changed])["node"], changed)

    def test_verify_go_only_change_runs_only_vectors_go(self):
        for changed in (
            ["spec/vectors/verify_go/go.mod", "spec/vectors/verify_go/go.sum"],
            ["spec/vectors/verify_go/vectors_test.go"],
        ):
            areas = classify(changed)
            self.assertTrue(areas["vectors-go"], changed)
            for other in areas:
                if other != "vectors-go":
                    self.assertFalse(areas[other], f"{changed}: {other}")

    def test_shared_vectors_fan_out_to_rust_and_bindings(self):
        for changed in (
            ["spec/vectors/routes.json"],
            ["spec/vectors/groups_v2.json", "spec/vectors/verify_go/groups_v2_test.go"],
            ["spec/vectors/verify_go_extra/foo.json"],
            ["spec/vectors/verify_go"],
        ):
            areas = classify(changed)
            for expected in (
                "rust",
                "rust-platforms",
                "vectors-go",
                "python",
                "node",
                "web",
                "android",
                "apple",
            ):
                self.assertTrue(areas[expected], f"{changed}: {expected}")
            for excluded in ("site", "container", "scripts"):
                self.assertFalse(areas[excluded], f"{changed}: {excluded}")


class BuildXcframeworkTests(unittest.TestCase):
    def _populate_fixture(
        self,
        fw_dir: Path,
        mtime_sec: int,
        regular_mode: int,
        exec_mode: int,
        dir_mode: int,
        reverse_order: bool = False,
    ) -> None:
        subdirs = [
            fw_dir / "ios-arm64" / "Headers",
            fw_dir / "ios-arm64" / "bin",
            fw_dir / "macos-arm64" / "Versions" / "A",
        ]
        if reverse_order:
            subdirs = list(reversed(subdirs))
        for d in subdirs:
            d.mkdir(parents=True, exist_ok=True)

        files = [
            (fw_dir / "Info.plist", b"<plist><dict/></plist>\n", regular_mode),
            (fw_dir / "ios-arm64" / "Headers" / "tendril.h", b"#define TENDRIL_H 1\n", regular_mode),
            (
                fw_dir / "ios-arm64" / "Headers" / "module.modulemap",
                b'module CTendril [system] {\n  header "tendril.h"\n  export *\n}\n',
                regular_mode,
            ),
            (fw_dir / "ios-arm64" / "libtendril_ffi.a", b"!<arch>\n" + b"payload" * 128, regular_mode),
            (fw_dir / "ios-arm64" / "bin" / "helper", b"#!/bin/sh\nexit 0\n", exec_mode),
            (fw_dir / "macos-arm64" / "Versions" / "A" / "libtendril_ffi.a", b"!<arch>\n" + b"mac" * 64, regular_mode),
        ]
        if reverse_order:
            files = list(reversed(files))
        for path, content, mode in files:
            path.write_bytes(content)
            os.chmod(path, mode)
            os.utime(path, (mtime_sec, mtime_sec))

        symlink_path = fw_dir / "macos-arm64" / "Versions" / "Current"
        os.symlink("A", symlink_path)

        # Apply directory modes and timestamps bottom-up after creating children.
        dirs = sorted(
            [fw_dir, *[p for p in fw_dir.rglob("*") if p.is_dir() and not p.is_symlink()]],
            key=lambda p: len(p.parts),
            reverse=True,
        )
        for d in dirs:
            os.chmod(d, dir_mode)
            os.utime(d, (mtime_sec, mtime_sec))

    def test_pack_only_is_deterministic_across_mtimes_and_permissions(self):
        with tempfile.TemporaryDirectory() as tmp_a, tempfile.TemporaryDirectory() as tmp_b:
            fw_a = Path(tmp_a) / "TendrilFFI.xcframework"
            fw_b = Path(tmp_b) / "TendrilFFI.xcframework"
            zip_a = Path(tmp_a) / "out" / "TendrilFFI-a.zip"
            zip_b = Path(tmp_b) / "out" / "TendrilFFI-b.zip"

            self._populate_fixture(fw_a, 1600000000, 0o644, 0o755, 0o755, reverse_order=False)
            self._populate_fixture(fw_b, 1800000000, 0o600, 0o711, 0o700, reverse_order=True)

            res_a = subprocess.run(
                [str(BUILD_XCFRAMEWORK), "--pack-only", str(fw_a), str(zip_a)],
                text=True,
                capture_output=True,
                check=True,
            )
            res_b = subprocess.run(
                [str(BUILD_XCFRAMEWORK), "--pack-only", str(fw_b), str(zip_b)],
                text=True,
                capture_output=True,
                check=True,
            )

            sha_a = res_a.stdout.strip()
            sha_b = res_b.stdout.strip()
            self.assertRegex(sha_a, r"^[0-9a-f]{64}$")
            self.assertEqual(sha_a, sha_b)
            self.assertEqual(stat.S_IMODE(zip_a.stat().st_mode), 0o644)

            bytes_a = zip_a.read_bytes()
            bytes_b = zip_b.read_bytes()
            self.assertEqual(bytes_a, bytes_b)
            self.assertEqual(hashlib.sha256(bytes_a).hexdigest(), sha_a)

            with zipfile.ZipFile(zip_a, "r") as zf:
                infos = zf.infolist()
                names = [i.filename for i in infos]
                self.assertEqual(names, sorted(names))
                for info in infos:
                    self.assertEqual(info.date_time, (2020, 1, 1, 0, 0, 0), info.filename)
                    self.assertEqual(info.flag_bits & 0x800, 0, info.filename)
                    mode = info.external_attr >> 16
                    if info.is_dir():
                        self.assertEqual(stat.S_IFMT(mode), stat.S_IFDIR)
                        self.assertEqual(stat.S_IMODE(mode), 0o755)
                    elif info.filename.endswith("/Current"):
                        self.assertEqual(stat.S_IFMT(mode), stat.S_IFLNK)
                        self.assertEqual(zf.read(info), b"A")
                    elif info.filename.endswith("/helper"):
                        self.assertEqual(stat.S_IFMT(mode), stat.S_IFREG)
                        self.assertEqual(stat.S_IMODE(mode), 0o755)
                        self.assertEqual(info.compress_type, zipfile.ZIP_DEFLATED)
                    else:
                        self.assertEqual(stat.S_IFMT(mode), stat.S_IFREG)
                        self.assertEqual(stat.S_IMODE(mode), 0o644)
                        self.assertEqual(info.compress_type, zipfile.ZIP_DEFLATED)

    def test_pack_only_rejects_missing_dir_invalid_bundle_or_bad_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            unused_zip = Path(tmp) / "unused.zip"
            bad_bundle = Path(tmp) / "not-a-framework"
            bad_bundle.mkdir()
            dot_bundle = Path(tmp) / ".xcframework"
            dot_bundle.mkdir()

            for invalid_dir in (
                "/",
                "///",
                str(Path(tmp) / "missing.xcframework"),
                str(bad_bundle),
                str(dot_bundle),
            ):
                proc = subprocess.run(
                    [str(BUILD_XCFRAMEWORK), "--pack-only", invalid_dir, str(unused_zip)],
                    text=True,
                    capture_output=True,
                )
                self.assertNotEqual(proc.returncode, 0, invalid_dir)
                self.assertFalse(unused_zip.exists(), invalid_dir)

            bad_args = subprocess.run(
                [str(BUILD_XCFRAMEWORK), "--pack-only", str(unused_zip)],
                text=True,
                capture_output=True,
            )
            self.assertEqual(bad_args.returncode, 2)


class CiGateTests(unittest.TestCase):
    AREA_ENV_BY_JOB = {
        "scripts": "AREA_SCRIPTS",
        "rust": "AREA_RUST",
        "rust-tests": "AREA_RUST",
        "vectors-go": "AREA_VECTORS_GO",
        "bindings-python": "AREA_PYTHON",
        "bindings-node": "AREA_NODE",
        "bindings-web": "AREA_WEB",
        "bindings-android": "AREA_ANDROID",
        "bindings-apple": "AREA_APPLE",
        "apple-xcframework": "AREA_APPLE_XCFRAMEWORK",
        "apple-reproducible": "AREA_APPLE_XCFRAMEWORK",
        "rust-platforms": "AREA_RUST_PLATFORMS",
        "site": "AREA_SITE",
        "container": "AREA_CONTAINER",
    }
    RES_ENV_BY_JOB = {
        "changes": "RES_CHANGES",
        "hygiene": "RES_HYGIENE",
        "scripts": "RES_SCRIPTS",
        "rust": "RES_RUST",
        "rust-tests": "RES_RUST_TESTS",
        "vectors-go": "RES_VECTORS_GO",
        "bindings-python": "RES_PYTHON",
        "bindings-node": "RES_NODE",
        "bindings-web": "RES_WEB",
        "bindings-android": "RES_ANDROID",
        "bindings-apple": "RES_APPLE",
        "apple-xcframework": "RES_APPLE_XCFRAMEWORK",
        "apple-reproducible": "RES_APPLE_REPRODUCIBLE",
        "rust-platforms": "RES_RUST_PLATFORMS",
        "site": "RES_SITE",
        "container": "RES_CONTAINER",
    }

    APPLE_JOBS = ("bindings-apple", "apple-xcframework", "apple-reproducible")
    AREA_OUTPUT_BY_JOB = {
        "scripts": "scripts",
        "rust": "rust",
        "rust-tests": "rust",
        "vectors-go": "vectors-go",
        "bindings-python": "python",
        "bindings-node": "node",
        "bindings-web": "web",
        "bindings-android": "android",
        "bindings-apple": "apple",
        "apple-xcframework": "apple-xcframework",
        "apple-reproducible": "apple-xcframework",
        "rust-platforms": "rust-platforms",
        "site": "site",
        "container": "container",
    }

    def setUp(self):
        self.jobs, self.needs, self.env_map, self.script = parse_ci_gate()

    def _base_env(self, selected="all", event_name="pull_request", head_ref="chore/test"):
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "RESULTS": "{}",
            "EVENT_NAME": event_name,
            "HEAD_REF": head_ref,
            "RES_CHANGES": "success",
            "RES_HYGIENE": "success",
        }
        jobs = self.AREA_ENV_BY_JOB if selected == "all" else selected
        selected_areas = {self.AREA_ENV_BY_JOB[job] for job in jobs}
        for job, area_var in self.AREA_ENV_BY_JOB.items():
            is_selected = area_var in selected_areas
            env[area_var] = "true" if is_selected else "false"
            env[self.RES_ENV_BY_JOB[job]] = "success" if is_selected else "skipped"
        return env

    def _run_gate(self, env):
        return subprocess.run(
            ["bash", "-ec", self.script],
            env=env,
            text=True,
            capture_output=True,
        )

    def test_gate_checks_every_other_job(self):
        expected = [job for job in self.jobs if job != "gate"]
        self.assertEqual(len(self.needs), len(expected))
        self.assertEqual(set(self.needs), set(expected))

        expected_env = {
            "RESULTS": "${{ toJSON(needs) }}",
            "EVENT_NAME": "${{ github.event_name }}",
            "HEAD_REF": "${{ github.head_ref }}",
        }
        for job in expected:
            expected_env[self.RES_ENV_BY_JOB[job]] = f"${{{{ needs.{job}.result }}}}"
        for job, area_out in self.AREA_OUTPUT_BY_JOB.items():
            expected_env[self.AREA_ENV_BY_JOB[job]] = f"${{{{ needs.changes.outputs.{area_out} }}}}"
        self.assertEqual(self.env_map, expected_env)

        script_lines = self.script.splitlines()
        for job in ("changes", "hygiene"):
            self.assertIn(f'check_job {job} "${self.RES_ENV_BY_JOB[job]}" true || status=1', script_lines)
        for job, area_var in self.AREA_ENV_BY_JOB.items():
            res_var = self.RES_ENV_BY_JOB[job]
            if job in self.APPLE_JOBS:
                required = "$apple_required" if job == "bindings-apple" else "$xcframework_required"
                self.assertIn(f'check_job {job} "${res_var}" "{required}" || status=1', script_lines)
            else:
                self.assertIn(
                    f'check_job {job} "${res_var}" "$(area_required "${area_var}")" || status=1',
                    script_lines,
                )

    def test_gate_allows_full_green_run(self):
        proc = self._run_gate(self._base_env(selected="all"))
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_gate_allows_scoped_vectors_go_run(self):
        proc = self._run_gate(self._base_env(selected=["vectors-go"]))
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_gate_rejects_non_success_required_job(self):
        for job, res_var in self.RES_ENV_BY_JOB.items():
            env = self._base_env(selected="all")
            env[res_var] = "abandoned"
            proc = self._run_gate(env)
            self.assertNotEqual(proc.returncode, 0, job)
            self.assertIn(job, proc.stderr, job)

        for bad_result in ("abandoned", "failure", "cancelled", "timed_out", "action_required", "", "skipped"):
            env = self._base_env(selected="all")
            env["RES_RUST_PLATFORMS"] = bad_result
            proc = self._run_gate(env)
            self.assertNotEqual(proc.returncode, 0, bad_result)
            self.assertIn("rust-platforms", proc.stderr, bad_result)

    def test_gate_rejects_non_success_changes_or_hygiene(self):
        for job in ("changes", "hygiene"):
            for bad_result in ("skipped", "abandoned", "failure", "cancelled"):
                env = self._base_env(selected=["vectors-go"])
                env[self.RES_ENV_BY_JOB[job]] = bad_result
                proc = self._run_gate(env)
                self.assertNotEqual(proc.returncode, 0, f"{job}={bad_result}")
                self.assertIn(job, proc.stderr, f"{job}={bad_result}")

    def test_gate_fails_closed_when_area_output_is_empty(self):
        env = self._base_env(selected=["vectors-go"])
        env["AREA_SITE"] = ""
        env["RES_SITE"] = "skipped"
        proc = self._run_gate(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("site", proc.stderr)

    def test_gate_enforces_apple_job_on_release_please_prs(self):
        head_ref = "release-please--branches--main--components--tendril"
        def run(event_name, **results):
            env = self._base_env(selected=["rust"], event_name=event_name, head_ref=head_ref)
            env["AREA_APPLE"] = env["AREA_APPLE_XCFRAMEWORK"] = "false"
            for job in self.APPLE_JOBS:
                env[self.RES_ENV_BY_JOB[job]] = results.get(job.replace("-", "_"), results["others"])
            return self._run_gate(env)

        for job in self.APPLE_JOBS:
            for bad_result in ("abandoned", "skipped", "failure", "cancelled"):
                with self.subTest(job=job, result=bad_result):
                    proc = run("pull_request", others="success", **{job.replace("-", "_"): bad_result})
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(job, proc.stderr)

        proc = run("pull_request", others="success")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        proc = run("push", others="skipped")
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_gate_rejects_a_missing_test_part(self):
        # A matrix job reports one result, and it is `success` only when every part passed.
        for bad_result in ("skipped", "failure", "cancelled", ""):
            env = self._base_env(selected="all")
            env["RES_RUST_TESTS"] = bad_result
            proc = self._run_gate(env)
            self.assertNotEqual(proc.returncode, 0, bad_result)
            self.assertIn("rust-tests", proc.stderr, bad_result)

    def test_gate_rejects_abandoned_or_failed_unselected_job(self):
        for bad_result in ("abandoned", "failure", "cancelled", "timed_out", ""):
            env = self._base_env(selected=["vectors-go"])
            env["AREA_SITE"] = "false"
            env["RES_SITE"] = bad_result
            proc = self._run_gate(env)
            self.assertNotEqual(proc.returncode, 0, bad_result)
            self.assertIn("site", proc.stderr, bad_result)


if __name__ == "__main__":
    unittest.main()

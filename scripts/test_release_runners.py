"""Tests for the machines of the release workflows: no release file comes from a rented one."""

import json
import os
import re
import subprocess
import textwrap
import unittest
from itertools import product
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"
RENTED = "avrea-"
READ_ONLY = "    permissions:\n      contents: read\n    "
LABELS = ("linux-x86_64", "linux-arm64", "darwin-arm64", "windows-x86_64")
MATRIX_JOBS = ("build-binaries", "build-node", "build-python-wheels")
OTHER_JOBS = ("build-web", "pack-node-npm", "build-android", "build-apple")


def jobs(name):
    text = (WORKFLOWS / name).read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([a-z-]+):\n", text, flags=re.M)
    return dict(zip(parts[1::2], parts[2::2]))


def evaluate(expression, values):
    """Evaluate the few operators of a workflow expression that the runner choice uses."""
    code = expression.strip().removeprefix("${{").removesuffix("}}")
    code = re.sub(r"\b(?:github|inputs|vars)\.[\w-]+", lambda m: repr(values[m.group()]), code)
    code = re.sub(r"!(?!=)", " not ", code).replace("&&", " and ").replace("||", " or ")
    return eval(" ".join(code.split()), {"__builtins__": {}})


class ReleaseRunners(unittest.TestCase):
    def setUp(self):
        self.jobs = jobs("release.yml")

    def runner(self, **changes):
        values = {
            "github.event_name": "workflow_dispatch",
            "github.ref_type": "branch",
            "inputs.tag": "",
            "inputs.github-macs": False,
            "vars.CI_RUNNERS": "",
        }
        values.update({key.replace("__", "."): value for key, value in changes.items()})
        expression = re.search(r"mac-runner: >-\n(.*?\}\})", self.jobs["plan"], re.S).group(1)
        return evaluate(expression, values)

    def test_only_a_trial_without_a_tag_uses_a_rented_mac(self):
        for event, ref, tag, github_macs, variable in product(
            ("push", "workflow_dispatch", "schedule"),
            ("branch", "tag"),
            ("", "v1.2.3"),
            (False, True),
            ("", "avrea", "github"),
        ):
            trial = event == "workflow_dispatch" and ref == "branch" and not tag
            rented = trial and not github_macs and variable != "github"
            with self.subTest(event=event, ref=ref, tag=tag, macs=github_macs, variable=variable):
                runner = self.runner(
                    github__event_name=event,
                    github__ref_type=ref,
                    inputs__tag=tag,
                    vars__CI_RUNNERS=variable,
                    **{"inputs.github-macs": github_macs},
                )
                self.assertEqual(runner.startswith(RENTED), rented)
                if not rented:
                    self.assertEqual(runner, "macos-15")

    def test_no_job_names_a_rented_runner_itself(self):
        for name, body in self.jobs.items():
            if name != "plan":
                self.assertNotIn(RENTED, body, name)

    def test_jobs_on_rented_runners_can_only_read(self):
        found = []
        for workflow in WORKFLOWS.glob("*.yml"):
            for name, body in jobs(workflow.name).items():
                runner = re.search(r"^    runs-on: (.*)$", body, re.M)
                if runner and ("mac-runner" in runner.group(1) or RENTED in runner.group(1)):
                    found.append(name)
                    with self.subTest(workflow=workflow.name, job=name):
                        self.assertEqual(body.count("permissions:"), 1)
                        self.assertIn(READ_ONLY, body)
                        self.assertNotRegex(body, READ_ONLY + "  ")
                        self.assertNotIn("secrets.", body)
                        self.assertNotIn("github.token", body)
                        self.assertNotRegex(body, r"(?m)^    environment:")
        self.assertIn("build-apple", found)
        self.assertIn("apple-release-pr", found)

    def test_nothing_is_signed_or_published_without_a_tag(self):
        for name, body in self.jobs.items():
            privileged = re.search(r": write$|^    environment:|secrets\.", body, re.M)
            if privileged:
                with self.subTest(job=name):
                    self.assertRegex(body, r"(?m)^    if: needs\.plan\.outputs\.tag != ''")
                    self.assertNotRegex(body, r"always\(\)|cancelled\(\)|failure\(\)")

    def test_a_run_takes_nothing_from_another_run(self):
        text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"run-id:|actions/cache|rust-cache|sccache|gh run download")
        self.assertEqual(text.count("/setup-gradle@"), text.count("cache-disabled: true"))
        self.assertEqual(text.count("/setup-node@"), text.count("package-manager-cache: false"))

    def test_signing_needs_the_check_of_the_machines(self):
        self.assertIn("      - check-machines\n", self.jobs["sign-and-attest"].split("runs-on")[0])

    def check_machines(self, tag="v1.2.3", github_macs="false", **changes):
        needs = {job: {"outputs": dict.fromkeys(LABELS, "github-hosted")} for job in MATRIX_JOBS}
        needs |= {job: {"outputs": {"machine": "github-hosted"}} for job in OTHER_JOBS}
        for job, (output, value) in changes.items():
            needs[job.replace("_", "-")]["outputs"][output] = value
        script = textwrap.dedent(self.jobs["check-machines"].split("        run: |\n", 1)[1])
        env = {
            "PATH": os.environ["PATH"],
            "NEEDS": json.dumps(needs),
            "TAG": tag,
            "GITHUB_MACS": github_macs,
        }
        return subprocess.run(["bash", "-ec", script], env=env, capture_output=True).returncode

    def test_a_tag_needs_every_build_on_a_machine_of_github(self):
        self.assertEqual(self.check_machines(), 0)
        for job in (*MATRIX_JOBS, *OTHER_JOBS):
            for output in LABELS if job in MATRIX_JOBS else ("machine",):
                for value in ("self-hosted", "", None):
                    with self.subTest(job=job, output=output, value=value):
                        self.assertNotEqual(self.check_machines(**{job: (output, value)}), 0)

    def test_a_trial_may_use_a_rented_mac_unless_it_asks_for_github(self):
        rented = {"build-apple": ("machine", "self-hosted")}
        self.assertEqual(self.check_machines(tag="", **rented), 0)
        self.assertNotEqual(self.check_machines(tag="", github_macs="true", **rented), 0)


if __name__ == "__main__":
    unittest.main()

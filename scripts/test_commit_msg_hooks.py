"""Tests for local commit-msg hooks declared in .pre-commit-config.yaml."""

import re
import unittest
from pathlib import Path

CONFIG = Path(__file__).resolve().parent.parent / ".pre-commit-config.yaml"
BREAKING_HOOK_ID = "breaking-change-inline-summary"
NO_TRAILERS_HOOK_ID = "no-trailers"


def load_hook(hook_id):
    text = CONFIG.read_text(encoding="utf-8")
    match = re.search(
        rf"(?ms)^      - id: {re.escape(hook_id)}\n(.*?)(?=^      - id: |^  - repo: |\Z)",
        text,
    )
    if not match:
        raise AssertionError(f"hook {hook_id!r} not found in {CONFIG}")
    fields = {}
    for line in match.group(1).splitlines():
        item = re.match(r"^        ([A-Za-z0-9_-]+):\s*(.+?)\s*$", line)
        if item:
            fields[item.group(1)] = item.group(2)
    return fields


def unquote_yaml(value):
    if len(value) >= 2 and value[0] == "'" and value[-1] == "'":
        return value[1:-1].replace("''", "'")
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def parse_args(raw):
    if raw is None:
        return []
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return []
        return [unquote_yaml(part.strip()) for part in inner.split(",")]
    return [unquote_yaml(raw)]


def pygrep_matches(hook, message):
    """Mirror pre-commit's pygrep matching behavior."""
    args = set(parse_args(hook.get("args")))
    flags = re.IGNORECASE if ("-i" in args or "--ignore-case" in args) else 0
    raw_pattern = unquote_yaml(hook["entry"]).encode("utf-8")
    data = message.encode("utf-8")
    if "--multiline" in args:
        pattern = re.compile(raw_pattern, flags | re.MULTILINE)
        matched = pattern.search(data) is not None
    else:
        pattern = re.compile(raw_pattern, flags)
        matched = any(pattern.search(line) is not None for line in data.splitlines(keepends=True))
    return (not matched) if "--negate" in args else matched


class CommitMsgHooks(unittest.TestCase):
    def setUp(self):
        self.hook = load_hook(BREAKING_HOOK_ID)
        self.no_trailers = load_hook(NO_TRAILERS_HOOK_ID)

    def test_hook_configuration(self):
        self.assertEqual(self.hook.get("language"), "pygrep")
        self.assertEqual(self.hook.get("stages"), "[commit-msg]")
        self.assertIsNone(self.hook.get("args"))
        self.assertEqual(self.no_trailers.get("language"), "pygrep")
        self.assertEqual(self.no_trailers.get("stages"), "[commit-msg]")

    def test_rejects_bare_breaking_change_footers(self):
        cases = (
            "BREAKING CHANGE:",
            "BREAKING CHANGE:   ",
            "BREAKING CHANGE:\t  ",
            "BREAKING CHANGE:\r\n",
            "BREAKING-CHANGE:",
            "BREAKING-CHANGE:  ",
            "feat(wire): require proof\n\nBREAKING CHANGE:\nHostHello now requires key_proof.\n",
            "feat(wire): drop header\n\nBREAKING-CHANGE:\nOld header removed.\n",
        )
        for message in cases:
            with self.subTest(message=message):
                self.assertTrue(pygrep_matches(self.hook, message))

    def test_accepts_inline_breaking_change_and_non_footers(self):
        cases = (
            "BREAKING CHANGE: require HostHello.key_proof",
            "BREAKING-CHANGE: drop legacy header",
            (
                "feat(wire): require proof\n\n"
                "BREAKING CHANGE: require HostHello.key_proof\n\n"
                "Clients must send key_proof.\n"
            ),
            "feat(wire): drop header\n\nBREAKING-CHANGE: drop legacy header\n",
            "chore(hooks): require inline BREAKING CHANGE line\n",
            "docs: note format of BREAKING CHANGE:\n",
            "breaking change:\n",
        )
        for message in cases:
            with self.subTest(message=message):
                self.assertFalse(pygrep_matches(self.hook, message))
                self.assertFalse(pygrep_matches(self.no_trailers, message))

    def test_no_trailers_still_rejects_disallowed_trailers(self):
        cases = (
            "feat: x\n\nCo-Authored-By: Dev <d@example.com>\n",
            "fix: x\n\nFixes: #1\n",
            "feat: x\n\nbreaking-change: bad case\n",
        )
        for message in cases:
            with self.subTest(message=message):
                self.assertTrue(pygrep_matches(self.no_trailers, message))


if __name__ == "__main__":
    unittest.main()

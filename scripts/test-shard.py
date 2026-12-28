#!/usr/bin/env python3
"""Run one part of the workspace tests, split by test program.

Usage: scripts/test-shard.py PART PARTS [--list] [cargo arguments, such as --all-features]

Every part passes `--workspace`, so the features are those of an unsplit `cargo test --workspace`.
The programs of a part run one after another as before: many tests have time limits. A program
that is not in WEIGHTS counts as small and gets a part like all others, so none is ever left out.
"""

import json
import subprocess
import sys

# Seconds on a hosted Linux runner, for the programs that take longest. They only balance the
# parts. The first part also has the unit tests, about 160 s, and the documentation tests.
WEIGHTS = {
    "held_revocations": 77,
    "pipe_e2e": 57,
    "grant_delivery": 43,
    "write_limits": 41,
    "session_stream_slow_link": 38,
    "group_v2_relay": 30,
    "group_admin": 28,
    "groups": 28,
    "ffi_stream": 25,
    "provider_contract": 25,
    "refusal": 25,
    "meeting_e2e": 20,
    "ffi_meeting": 16,
    "pair_accept": 16,
    "session_contract": 15,
    "ffi_smoke": 15,
    "cli_e2e": 14,
    "ffi_peers": 13,
    "roster_routes": 13,
    "ffi_routes": 13,
    "group_mesh": 13,
    "ffi_pairing": 12,
    "egress": 12,
}
SMALL = 3
UNIT_AND_DOC = 180


def test_programs(metadata):
    """The names of all integration tests. Packages can share a name, and cargo then runs both."""
    members = set(metadata["workspace_members"])
    return sorted(
        {
            target["name"]
            for package in metadata["packages"]
            if package["id"] in members
            for target in package["targets"]
            if "test" in target["kind"] and target["test"]
        }
    )


def split(names, parts):
    """Gives the longest program to the part with the least work, again and again."""
    shards = [[] for _ in range(parts)]
    load = [UNIT_AND_DOC] + [0] * (parts - 1)
    for name in sorted(names, key=lambda name: (-WEIGHTS.get(name, SMALL), name)):
        lightest = load.index(min(load))
        shards[lightest].append(name)
        load[lightest] += WEIGHTS.get(name, SMALL)
    return shards


def commands(names, part, extra):
    base = ["cargo", "test", "--workspace", *extra]
    chosen = [arg for name in sorted(names) for arg in ("--test", name)]
    if part != 1:
        return [[*base, *chosen]] if chosen else []
    # What a plain `cargo test` takes besides the integration tests.
    return [[*base, "--lib", "--bins", "--examples", *chosen], [*base, "--doc"]]


def main(argv):
    if len(argv) < 2 or not all(arg.isdigit() for arg in argv[:2]):
        raise SystemExit(__doc__)
    part, parts = int(argv[0]), int(argv[1])
    if not 1 <= part <= parts:
        raise SystemExit(f"no part {part} of {parts}")
    extra = [arg for arg in argv[2:] if arg != "--list"]
    metadata = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1"],
            stdout=subprocess.PIPE,
            check=True,
        ).stdout
    )
    names = split(test_programs(metadata), parts)[part - 1]
    for command in commands(names, part, extra):
        print("+", " ".join(command), flush=True)
        if "--list" not in argv:
            subprocess.run(command, check=True)


if __name__ == "__main__":
    main(sys.argv[1:])

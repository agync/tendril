#!/usr/bin/env python3
"""Runs the two halves of a quick start against each other on loopback.

    run-pair.py [--relay RELAY_BINARY] uri|code HOST_COMMAND... -- CLIENT_COMMAND...

With --relay it starts that tendril-relay on loopback and gives the host its URL, for a
client that cannot dial the host directly. It plays the two humans: it compares the check strings and answers the prompts.
"""

import os
import re
import subprocess
import sys
import tempfile
import threading

DEADLINE_SECS = 120


class Half:
    def __init__(self, name, command, env):
        self.name = name
        self.lines = []
        self.proc = subprocess.Popen(
            command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
        )

    def expect(self, marker):
        """Reads output up to the line holding `marker` and returns what follows it."""
        for line in self.proc.stdout:
            print(f"[{self.name}] {line}", end="", flush=True)
            self.lines.append(line)
            if marker in line:
                return line.split(marker, 1)[1].strip()
        raise SystemExit(f"{self.name} ended (exit {self.proc.wait()}) before {marker!r}")

    def answer(self, text):
        self.proc.stdin.write(text + "\n")
        self.proc.stdin.flush()


def start_relay(binary):
    """Starts a relay on a free loopback port and returns it with its URL."""
    relay = subprocess.Popen(
        [binary, "--listen", "127.0.0.1:0", "--host", "127.0.0.1"],
        env=dict(os.environ, RUST_LOG="info", NO_COLOR="1"),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    for line in relay.stdout:
        found = re.search(r"ws://127\.0\.0\.1:\d+/v1/relay", line)
        if found:
            # Keep the pipe drained, so the relay never blocks on its log.
            threading.Thread(target=relay.stdout.read, daemon=True).start()
            return relay, found.group(0)
    raise SystemExit("the relay did not start")


def run(mode, host_command, client_command, scratch, relay_url=None):
    env = dict(os.environ, TENDRIL_LISTEN="127.0.0.1:0", PYTHONUNBUFFERED="1")
    if relay_url:
        env["TENDRIL_RELAY"] = relay_url
    halves = []
    watchdog = threading.Timer(DEADLINE_SECS, lambda: [h.proc.kill() for h in halves])
    watchdog.start()
    try:
        host = Half("host", host_command, env | {"TENDRIL_STATE": f"{scratch}/host"})
        halves.append(host)
        uri = host.expect("URI: ")
        address = host.expect("ADDRESS: ")
        code = host.expect("CODE: ")
        args = [uri] if mode == "uri" else [address, code]
        client = Half("client", client_command + args, env | {"TENDRIL_STATE": f"{scratch}/client"})
        halves.append(client)
        host_sas = host.expect("SAS: ")
        client_sas = client.expect("SAS: ")
        if host_sas != client_sas:
            raise SystemExit(f"check strings differ: {host_sas!r} {client_sas!r}")
        host.answer("y")
        host.expect("CONFIRMED")
        client.answer("y")
        host.expect("authorize(notes.sync): true")
        host.expect("received: hello from the client")
        client.expect("received: hello from the host")
        for half in (client, host):
            if half.proc.wait(timeout=60) != 0:
                raise SystemExit(f"{half.name} exited with {half.proc.returncode}")
    finally:
        watchdog.cancel()
        for half in halves:
            if half.proc.poll() is None:
                half.proc.kill()
                half.proc.wait()


def main():
    argv = sys.argv[1:]
    relay_binary = None
    if argv[:1] == ["--relay"]:
        relay_binary, argv = argv[1], argv[2:]
    if len(argv) < 4 or argv[0] not in ("uri", "code") or "--" not in argv:
        raise SystemExit(__doc__)
    split = argv.index("--")
    relay, relay_url = start_relay(relay_binary) if relay_binary else (None, None)
    try:
        with tempfile.TemporaryDirectory() as scratch:
            run(argv[0], argv[1:split], argv[split + 1 :], scratch, relay_url)
    finally:
        if relay:
            relay.kill()
            relay.wait()


if __name__ == "__main__":
    main()

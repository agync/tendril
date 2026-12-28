#!/usr/bin/env python3
"""Runs web-host.sh and web-client.sh against each other on loopback.

`tendril` must be on the PATH. Run from the repository root.
"""

import json
import os
import pathlib
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from app import DATA, App, Server  # noqa: E402

GUARD = 60


def tendril(state, *args, stdin=None):
    return subprocess.run(
        ["tendril", "--state-dir", state, *args],
        input=stdin,
        capture_output=True,
        text=True,
        check=True,
        timeout=GUARD,
    ).stdout


def lines_of(process):
    for line in process.stdout:
        if line.startswith("{"):
            yield json.loads(line)


def paired(host_state, client_state):
    """Makes a new client and pairs it with the host. Returns its device id."""
    device = json.loads(tendril(client_state, "init"))["device_id"]
    serve = subprocess.Popen(
        ["tendril", "--state-dir", host_state, "serve", "--listen", "127.0.0.1:0"]
        + ["--issue-code", "lan"],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        events = lines_of(serve)
        listening = next(events)
        answer = json.loads(
            tendril(
                client_state,
                "pair",
                "--endpoint",
                listening["direct_endpoint"],
                "--code-stdin",
                stdin=listening["pairing_code"] + "\n",
            )
        )
        next(event for event in events if event.get("event") == "paired")
        tendril(client_state, "confirm", "my-host", "--sas", answer["sas"])
        tendril(host_state, "confirm", device, "--sas", answer["sas"])
    finally:
        serve.kill()
        serve.wait()
    return device


def ended(group):
    """Whether every process of a group is gone, within 10 s."""
    for _ in range(100):
        try:
            os.killpg(group, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.1)
    return False


def main():
    server = Server(("127.0.0.1", 0), App)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as scratch:
        host_state, client_state = f"{scratch}/host", f"{scratch}/client"
        other_state = f"{scratch}/other"
        tendril(host_state, "init", "--host-id", "my-host")
        device = paired(host_state, client_state)
        paired(host_state, other_state)

        env = dict(
            os.environ,
            TENDRIL_STATE=host_state,
            TENDRIL_LISTEN="127.0.0.1:0",
            APP=f"127.0.0.1:{server.server_address[1]}",
        )
        host = subprocess.Popen(
            ["sh", str(HERE / "web-host.sh"), device], env=env, stdout=subprocess.PIPE, text=True
        )
        watchdog = threading.Timer(4 * GUARD, host.kill)
        watchdog.start()
        try:
            events = lines_of(host)
            grant = f"{scratch}/web.grant"
            with open(grant, "w", opener=lambda p, f: os.open(p, f, 0o600)) as out:
                json.dump(next(events), out)
            endpoint = next(events)["direct_endpoint"]
            check(scratch, endpoint, grant, client_state, other_state, host_state, device)
        finally:
            watchdog.cancel()
            host.kill()
            host.wait()
            server.shutdown()
    print("pipe check: ok")


def check(scratch, endpoint, grant, client_state, other_state, host_state, device):
    def curl(*args, state=client_state, shell="sh", tmp=None):
        env = dict(os.environ, TENDRIL_STATE=state)
        if tmp:
            env["TMPDIR"] = tmp
        return subprocess.Popen(
            [shell, str(HERE / "web-client.sh"), endpoint, grant, "--silent", "--fail"]
            + ["--max-time", "30", *args],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

    def get(*args, **kwargs):
        process = curl(*args, **kwargs)
        out = process.communicate(timeout=GUARD)[0]
        return process.returncode, out

    assert get("http://web/") == (0, b"hello from the app")

    assert get("http://web/data") == (0, DATA), "5 MiB down"
    sent = pathlib.Path(scratch, "sent")
    sent.write_bytes(DATA[::-1])
    assert get("--data-binary", f"@{sent}", "http://web/echo") == (0, DATA[::-1]), "5 MiB each way"

    # A device gets 8 pipes at once. One is cancelled, the others go on.
    cancelled = curl("--max-time", "1", "http://web/slow")
    cancelled.communicate(timeout=GUARD)
    assert cancelled.returncode == 28, "curl did not give up"
    together = [curl("http://web/together") for _ in range(8)]
    for process in together:
        assert process.communicate(timeout=GUARD)[0] == b"together"

    # Another paired device has no grant of its own: the grant of the first is no use to it.
    code, out = get("http://web/", state=other_state)
    assert code != 0 and out == b"", f"a device without a grant got {code} {out!r}"

    # Ctrl-C, a closed terminal and `kill` end the whole process group. Nothing may stay behind:
    # no ncat, and no directory with its socket. dash is the /bin/sh that needs the care.
    shell = shutil.which("dash")
    if not shell:
        print("pipe check: no dash, the signal check ran with sh", file=sys.stderr)
    for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
        tmp = pathlib.Path(scratch, sig.name)
        tmp.mkdir()
        client = curl("http://web/slow", shell=shell or "sh", tmp=str(tmp))
        assert client.stdout.read(1), "no byte arrived"
        os.killpg(client.pid, sig)
        client.wait(timeout=GUARD)
        left = not ended(client.pid)
        if left:
            os.killpg(client.pid, signal.SIGKILL)
        assert not left, f"{sig.name} left a process behind"
        assert not list(tmp.iterdir()), f"{sig.name} left {list(tmp.iterdir())}"

    download = curl("http://web/slow")
    assert download.stdout.read(1), "no byte arrived"
    tendril(host_state, "revoke", device)
    rest = download.communicate(timeout=GUARD)[0]
    assert download.returncode != 0, f"a cut download looks complete: {len(rest)} bytes"


if __name__ == "__main__":
    if not shutil.which("tendril"):
        raise SystemExit("check.py: tendril is not on the PATH")
    main()

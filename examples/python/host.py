"""Host half: show a pairing URI, confirm the client, grant, then talk."""

import base64
import json
import os
import shutil
import subprocess

import tendril

WAIT_MS = 300_000


def next_data(session):
    """The next message of a session, or None once the session has ended."""
    while True:
        event = json.loads(session.poll_event(WAIT_MS))
        if event["status"] == "eof" or event.get("event") == "closed":
            return None
        if event["status"] == "would_block":
            raise TimeoutError("no message")
        if event["event"] == "data":
            data = event["data_b64"]
            return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


host = tendril.Endpoint(os.environ.get("TENDRIL_STATE", "./host-state"), "laptop")
address = host.serve_direct(os.environ.get("TENDRIL_LISTEN", "0.0.0.0:7000"))
# The client scans or pastes this URI. It is also drawn as a QR code if qrencode is installed.
uri = json.loads(host.issue_pairing_uri())["uri"]
print("URI:", uri, flush=True)
if shutil.which("qrencode"):
    subprocess.run(["qrencode", "-t", "ansiutf8", uri], check=True)
# Or the client types the code and this host's address.
print("ADDRESS:", address)
print("CODE:", host.issue_code("lan"), flush=True)

request = json.loads(host.pair_accept(WAIT_MS))
print("SAS:", request["sas"], flush=True)
if input("Does the client show the same check string? [y/N] ") != "y":
    raise SystemExit("not confirmed")
host.confirm_peer(request["device_id"], request["sas"])
print("CONFIRMED", flush=True)

# grant hand-over: begin
# Minting a grant does not send it. Send it over a first session, which holds no
# capability. The client keeps it and reconnects presenting it.
grant = host.mint_grant(request["device_id"], ["notes.sync"], ttl_secs=3600)
first = host.accept_session(WAIT_MS)
if first.peer_id != request["device_id"]:
    raise SystemExit("another device connected before the one just paired")
first.send_data(grant.encode())
next_data(first)  # returns None when the client closes
# grant hand-over: end

session = host.accept_session(WAIT_MS)
if not session.authorize("notes.sync"):
    raise SystemExit("the client presented no valid grant")
print("authorize(notes.sync): true")
print("received:", next_data(session).decode())
session.send_data(b"hello from the host")
next_data(session)

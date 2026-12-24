"""Client half: `client.py URI`, or `client.py ADDRESS CODE` for a typed code."""

import base64
import json
import os
import sys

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


client = tendril.Endpoint(os.environ.get("TENDRIL_STATE", "./client-state"), "phone")

if len(sys.argv) == 2:  # scanned or pasted URI: it pins the host and stores its routes
    paired = json.loads(client.pair_uri(sys.argv[1]))
    address = None
else:  # typed code: the address comes from the host too, and both sides confirm
    address, code = sys.argv[1], sys.argv[2]
    paired = json.loads(client.pair_initiate(address, code))
print("SAS:", paired["sas"], flush=True)
if input("Host confirmed, and both check strings match? [y/N] ") != "y":
    raise SystemExit("not confirmed")
host_id = paired["host_id"]
if address:
    client.confirm_peer(host_id, paired["sas"])  # host_id, not device_id

# grant hand-over: begin
first = client.connect(address, host_id)
grant = next_data(first).decode()
first.close()
# grant hand-over: end

session = client.connect(address, host_id, grant)
session.send_data(b"hello from the client")
print("received:", next_data(session).decode())
session.close()

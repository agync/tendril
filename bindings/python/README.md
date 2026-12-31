# tendril-sdk

Python (`import tendril`) PyO3 ABI3 bindings over `tendril-core` and `tendril-runtime` for private, end-to-end encrypted device-to-device links.

## Installation

Prebuilt `abi3` wheels for Python >= 3.9 are published on PyPI for Linux `x86_64`, Linux `arm64`, and macOS `arm64`:

```bash
uv add tendril-sdk
# or
pip install tendril-sdk
```

## Quick start

Two programs, one for each device. `python host.py` prints a pairing URI, an address and a code.
Run `python client.py 'tendril://pair?...'` on the other device, or
`python client.py <address> <code>`. Both print a check string: compare them before you answer.

The host grants on the open session and the client keeps the grant ([Grants](#grants)). The state directory holds the private key: do not commit or share it. One
message holds [at most 65,499 bytes](https://github.com/agync/tendril/blob/main/docs/usage/layering-sync-engines.md#2-frame-or-chunk-sync-messages-within-data-limits).

`host.py`:

<!-- include: examples/python/host.py -->
```python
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
# Grant on the open session: the client keeps the grant and presents it on later connects.
# Your policy chooses the capabilities by the peer id. Here: the device just paired.
policy = {request["device_id"]: ["notes.sync"]}
session = host.accept_session(WAIT_MS)
caps = policy.get(session.peer_id)
if caps and not session.authorize("notes.sync"):
    session.grant(caps, ttl_secs=3600)
# grant hand-over: end

if not session.authorize("notes.sync"):
    raise SystemExit("this device may not sync notes")
print("authorize(notes.sync): true")
print("received:", next_data(session).decode())
session.send_data(b"hello from the host")
next_data(session)
```

`client.py`:

<!-- include: examples/python/client.py -->
```python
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
# Name no grant: the host grants on the session, and the client keeps the grant.
session = client.connect(address, host_id)
# grant hand-over: end
session.send_data(b"hello from the client")
print("received:", next_data(session).decode())
session.close()
```

More languages, and what each step does: [quick starts](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md).

## Grants

A host grants on an accepted session. The client keeps the grant and presents it on later connects by itself, so nothing is copied by hand. The host loop, with the capabilities chosen by the peer id:

```python
caps_by_peer = {"<device id>": ["notes.sync"]}  # your policy

session = host.accept_session()
caps = caps_by_peer.get(session.peer_id)
if caps and not session.authorize("notes.sync"):
    session.grant(caps, ttl_secs=86400)
```

- Only the host's `authorize` is a gate. A client's answers from a grant the other side signed: it is no decision for the host.
- A new grant replaces the grant of the session but revokes nothing. Use short lifetimes. To take access away, change the policy, then revoke the peer.
- When a grant expires or is revoked, the session stays open and `authorize` denies. The event `grant_rejected`, with a `reason`, reports it once. Grant again to restore access.
- That event comes with the next REKEY or revocation list, not at the expiry: call `authorize` before each use, and renew before `not_after`.
- `grant` raises `RuntimeError` with a `code` (`peer_revoked`, `invalid_capability`, ...). After `closed`, `timeout` or `io` the grant may be saved and not delivered: grant again on the next session. `peer_not_found` also means a peer known only as a host under a custom host id: pair it as a device.
- `skip_held_grant=True` on a connect leaves the kept grant out and keeps it stored. Set it when a 0.5 host ends every session over that grant.
- `mint_grant` is for a grant handed over by other means, such as a file, a QR code or a client that is not connected. The client passes it as `grant_json`.

All rules: [granting on an open session](https://github.com/agync/tendril/blob/main/docs/reference/ffi-and-bindings.md#granting-on-an-open-session).

## Peers, paths and pairing codes

```python
json.loads(host.peers())  # [{"peer_id": ..., "direction": "device", "state": "active", ...}]
session.path              # "direct", "p2p", "relay", ...
session.authorize_path("fs.read", "/photos/Summer%202026.jpg")
```

Each row from `peers()` includes `direction` (`"host"` or `"device"`), `unlinked_key_hint`, and `shared_signing_key_peers`. When `unlinked_key_hint` is `True`, another entry in the roster pins the same signing key under a different static key: that is a hint, not proof that they are one device, and revoking either entry still revokes the other.

`authorize` matches a capability as opaque text: check paths with `authorize_path`. A space, an accent or a `%` in a path must be percent-encoded with uppercase hex digits, in the grant and in the check alike ([the rule](https://github.com/agync/tendril/blob/main/spec/grants-v1.md)). Write each segment with `urllib.parse.quote(segment, safe="!'()")` and join them with `/`: every Tendril binding names this one form, what JavaScript's `encodeURIComponent` writes. A `*` has no accepted form in a path, raw or escaped. To open a file, call `urllib.parse.unquote(path, errors="strict")` on the checked text, once, after the check. Never parse the path as a URL.

`pair_accept` and `pair_v2_accept` are one long call: a wrong code or a hang-up does not end them. A failed pairing or confirm raises `tendril.PairingError` (a `RuntimeError`) with a stable `code`, and a code of the wrong shape is refused before anything is dialed. After a `storage` error from an accept call, read `peers()`: the pairing may exist.

```python
try:
    client.pair_initiate(addr, typed_code)
except tendril.PairingError as err:
    print(err.code)  # "pairing_code_invalid", "pairing_auth_failed", ...
```

## Write limit

One write on a session waits up to 30 s for the path to take it, then the session's write side ends and later sends fail. Set another limit, from 1000 to 120000 ms, with `configure_transports_json('{"session_write_timeout_ms": 60000}')`. It applies to sessions connected or accepted after the call, and a value outside the range raises `ValueError`. The call replaces the whole transport configuration: pass every key you use in it (relay credentials, `route_policy`, `sign_routes`, ...), and without this key the limit is 30 s again.

## Byte streams

A session carries messages, or one byte stream with flow control in place of them. The host turns streams on, the client asks for one at connect, and both sides open it:

```python
# Host
host.configure_transports_json('{"accept_streams": true}')
session = host.accept_session()
if session.is_stream:
    with session.open_stream() as stream:
        stream.writelines([stream.read()])  # echo until the client ends its side

# Client
session = client.connect(addr, "laptop", stream=True)
stream = session.open_stream()
stream.writelines([b"hello"])
stream.shutdown_write()
print(stream.read())
stream.close()
```

`tendril.Stream` is a raw binary file (`io.RawIOBase`): `write` returns how many bytes it took, which can be fewer than given. Use `writelines`, a loop, or `io.BufferedRWPair(stream, stream)`. `settimeout(seconds)` bounds each read and write. A timeout or Ctrl-C loses no byte in `read`, `readinto`, `readline` and `write`, except for a signal between the native return and the next bytecode, the window of every Python socket. A buffered wrapper drops what it had gathered in a call that one of them ends, as over a socket, so read the raw stream when you set a timeout.

Use `with` or `close()`: a `with` block that raises aborts the stream, so half a message never looks complete. A stream that is only dropped after `shutdown_write()` finishes in the background while an `Endpoint` or `Session` lives, and no longer. Dropping an `io.BufferedReader` or `io.TextIOWrapper` over a stream calls `close()`, which can wait for the linger.

`close(linger=10.0)` (120 at most) succeeds when the peer has read or discarded everything and has ended its side too. It does not prove that the peer read the bytes. `abort()` ends both directions at once. A failed stream call raises an `OSError` subclass with a `code` (`stream_reset`, `peer_revoked`, ...), and after a revoke the stream gives no more bytes of the peer. A buffered wrapper still holds what it had read ahead. All options and codes: [byte streams in Python and Node](https://github.com/agync/tendril/blob/main/docs/reference/ffi-and-bindings.md#byte-streams-in-python-and-node).

## Refusals

A host that knows this device and refuses it says so, instead of timing out. A refused `connect_v2` raises `tendril.RefusedError`, a `RuntimeError` with `reason` (`"revoked"`, `"pending"` or `"other"`), `close_code` and `code` (`refused_revoked`, `refused_pending`, `refused`):

```python
try:
    session = client.connect_v2(addr, "laptop", grant)
except tendril.RefusedError as err:
    if err.reason == "revoked":
        ...  # the host blocks this device key for good: re-pairing needs a new device identity
    elif err.reason == "pending":
        ...  # the host has not confirmed this device yet: retry with backoff
```

A Wire v1 connect returns before the refusal arrives. Its `poll_event` then reports a `closed` event with `"refusal": "revoked"`, and the next `send_data`, `rekey` or `close` raises the same error. A host sends at most one notice per peer in a short window, so a rapid retry can fail with a plain `RuntimeError`.

On the host, `revoke_peer(peer_id)` records a notice per the refusal policy and `revoke_peer(peer_id, notify=False)` revokes silently. A revoke also reaches every entry and trust anchor with the same signing key or static key, and `revoke_peer` returns them as a list of `{"id", "name", "kind", "reason"}`. `set_refusal_policy(pending=True, revoked_notice_ttl_secs=2592000)` sets the policy (a TTL of `0` records no notice) and `clear_refusal_notice(peer_id)` drops a notice while the peer stays revoked. On the initiator, `forget_host(host_id, force=False)` drops a local host pin, its secrets, routes, held grants, and pending claims; host-side entries are always refused, and a host revoked for a rotation fork raises `PairingError` with code `rotation_fork_detected` unless `force=True`.

## Meetings

A meeting pairs two devices from a short typed code (`TND-XXXX-XXXX-XXXX`) over a relay that accepts delegated meeting tickets, with no QR code or URI. The host shows the code, the other device types it, and both compare the SAS before `confirm_peer`.

```python
opened = host.open_meeting("wss://relay.example.com/v1/relay", ttl_secs=300)
print(opened["code"])  # show it; the host never reveals it before every epoch registered

# On the other device:
paired = client.pair_meeting("wss://relay.example.com/v1/relay", typed_code)

event = host.wait_meeting(opened["meeting_id"], 60000)  # {"event": "paired", "peer_id", "sas"}
host.confirm_peer(event["peer_id"], event["sas"])  # a meeting claim needs the SAS: no bypass
```

`open_meeting` takes `expected_host`, `ttl_secs` (1 to 900), `issuer_seed` (32 bytes, when the relay allowlists a dedicated issuer key instead of the endpoint identity) and `require_relay_admission`. `pair_meeting` takes `expected_host`, `name`, `kind`, `allow_insecure_ws` and `timeout_ms`; relay admission follows `configure_transports_json`. Every call releases the GIL and polls for signals, so Ctrl-C drops the Rust future and an interrupted `open_meeting` releases the meeting it had started. A failure raises `tendril.MeetingError` (a `RuntimeError`) with a stable `code` (`pairing_code_invalid`, `invalid_pairing_uri`, `meeting_not_found`, `meeting_relay_unsupported`, `timeout`, ...). `tendril.meeting_mailbox_pub(code, relay_host, epoch)` and `meeting_mailbox_pub_for_url(code, relay_url, epoch)` are diagnostic helpers that return the mailbox public key and nothing secret.

## P2P sockets

A P2P endpoint probes the local router for a port mapping and binds its QUIC UDP sockets on every interface. Turn the probe off or pin the bind addresses in the transport configuration:

```python
host.configure_transports_json('{"p2p_port_mapping": false, "p2p_bind_addrs": ["0.0.0.0:0"]}')
```

The sockets a P2P endpoint opens, and which option controls each, are listed in [Sockets a P2P endpoint opens](https://github.com/agync/tendril/blob/main/docs/design/providers-and-relay-ladder.md#sockets-a-p2p-endpoint-opens).

## Groups v2

`Endpoint.group_v2_remove_member(group_id, peer_id, ttl_secs=2592000, supersede_signed=False)` removes and permanently revokes a non-root member from a v2 quorum group. When the local root meets quorum it signs and stores the next manifest (atomically rotating `0x0B` secrets when `min_wire_version == 2`) and returns `{"status":"signed","manifest":...}`. On multi-root `min_wire_version == 1` groups it returns `{"status":"proposal","proposal":...}` for `group_v2_prepare_and_sign_manifest` and `group_v2_assemble_manifest`. Multi-root `min_wire_version == 2` groups raise `tendril.GroupV2Error` with `code == "group_unauthorized"`.

## Links

- Documentation: https://tendril.agync.dev
- Repository: https://github.com/agync/tendril
- License: Apache-2.0

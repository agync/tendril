---
type: Guide
title: Quick starts
description: Both halves of a paired session in Python, Node, Go, Rust, Kotlin, Swift and the browser, pairing by QR or typed code, with a grant on the open session, send and receive.
status: stable
tags: [usage, pairing, grants, quickstart]
---

# Quick starts

A host and a client pair, compare a check string, and exchange one message each way. The two can
use different languages. A browser is always the client, and of these samples only the Node host
serves the relay a browser needs. The files are under `examples/` in the repository:
`make examples/check` runs each host against the client of its language, and Python against Go.

## What happens

```mermaid
sequenceDiagram
  participant C as Client
  participant H as Host
  Note over H: Prints a URI (QR), an address and a typed code
  C->>H: Pair from the URI, or from the address and code
  Note over C,H: Both show the same check string (SAS)
  H->>H: confirm_peer
  C->>H: Open a session
  H->>H: authorize("notes.sync") is false
  H->>C: grant(notes.sync), on the open session
  Note over H: authorize("notes.sync") is true
  Note over C: Keeps the grant
  C->>H: hello from the client
  H->>C: hello from the host
  C->>H: Later sessions present the kept grant
```

| Rule | Why it matters |
|---|---|
| `confirm_peer` comes after the two check strings match | It is what stops a device in the middle |
| The host grants in its accept loop: check, and grant if the check fails | Nobody copies a grant by hand, and an expired one is replaced on the next connect |
| Choose the capabilities by the peer id | One fixed set for every admitted peer gives each paired device the same access |
| Only the host's `authorize` is a gate | On a client it only says what this client may ask for. Never use it to decide what the host may do |
| The client keeps the grant and presents it on later connects, which name none | Nothing to store in your app. A session holds no capability without a grant |
| Replacing a grant does not revoke the earlier one | The client can present it until it expires or its nonce is revoked: use short lifetimes |
| After a URI, the client is done confirming and connects without an address | The URI pins the host key and carries signed routes |
| After a typed code, the client confirms with `host_id` and connects with an address | `device_id` is the client's own id, and a typed code stores no route |

The grant step is marked in every sample between `grant hand-over: begin` and `end`. The samples
serve one session: a real host runs that step in its accept loop. A client that must connect without
the grant it keeps sets the skip option of its connect
([per language](../reference/ffi-and-bindings.md#per-language-grant-surface)). To hand a grant over
by other means, mint it with `mint_grant`.

## Running two machines

The host listens on `0.0.0.0:7000` unless `TENDRIL_LISTEN` says otherwise, and the URI carries the
host's LAN and VPN addresses. With a typed code, give the client the host's IP address and port,
for example `192.168.1.20:7000`. A code and a URI expire after 15 minutes and work once.

## Limits to know

| Limit | What to do |
|---|---|
| One message holds at most 65,499 bytes, on either wire version | [Split larger payloads](layering-sync-engines.md#2-frame-or-chunk-sync-messages-within-data-limits) in your own protocol, or use a [byte stream](../reference/ffi-and-bindings.md#per-language-stream-surface) |
| An M2M enrollment token is too large for a QR code, because it carries a hybrid signature | To pair by something short, use a [typed meeting code](seamless-pairing.md#pairing-with-a-typed-code), which needs a relay |
| A browser cannot listen or dial TCP | It is always the client, through a relay ([private relay hosting](relay-hosting.md)) |
| Grants expire. The samples use one hour | The client leaves an expired one out and the host grants again. On an open session `authorize` denies after the expiry until the host grants again |
| The state directory holds the device's private key | Do not commit or share it |

## Getting the files

```bash
git clone https://github.com/agync/tendril
cd tendril
```

Examples on `main` can be ahead of the latest release. Check out the tag of the version you
installed, with `git checkout v<version>`. Releases after 0.5.0 carry the examples, so with 0.5.0
stay on `main`. Each section below starts in this directory, and the client runs in a second
terminal.

## Python

Python 3.9 or later:

```bash
cd examples/python
python3 -m venv .venv && . .venv/bin/activate
pip install tendril-sdk
python host.py                      # prints URI, ADDRESS and CODE

# second terminal, in examples/python
. .venv/bin/activate
python client.py 'tendril://pair?...'
python client.py 192.168.1.20:7000 TND-XXXX-XXXX   # or with the typed code
```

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

## Node

Node 18 or later. The package is a release tarball. Verify it before you install it, with `gh`
(after `gh auth login`) as below or with `cosign` as in `bindings/node/README.md`:

<!-- x-release-please-start-version -->
```bash
cd examples/node
v=0.6.2 p=linux-x86_64              # or linux-arm64, darwin-arm64
curl -fsSLO https://github.com/agync/tendril/releases/download/v$v/tendril-node-$v-$p.tar.gz
gh attestation verify tendril-node-$v-$p.tar.gz --repo agync/tendril \
  --signer-workflow agync/tendril/.github/workflows/release.yml --source-ref refs/tags/v$v &&
  npm install ./tendril-node-$v-$p.tar.gz
node host.mjs

# second terminal, in examples/node
node client.mjs 'tendril://pair?...'
```
<!-- x-release-please-end -->

`host.mjs`:

<!-- include: examples/node/host.mjs -->
```js
// Host half: show a pairing URI, confirm the client, grant, then talk.
import { createInterface } from "node:readline/promises";
import tendril from "@tendril-sdk/node";

const WAIT_MS = 300_000;

/** The next message of a session, or null once the session has ended. */
async function nextData(session) {
  for (;;) {
    const event = JSON.parse(await session.pollEvent(WAIT_MS));
    if (event.status === "eof" || event.event === "closed") return null;
    if (event.status === "would_block") throw new Error("no message");
    if (event.event === "data") return Buffer.from(event.data_b64, "base64url");
  }
}

const host = new tendril.Endpoint(process.env.TENDRIL_STATE ?? "./host-state", "laptop");
const address = await host.serveDirect(process.env.TENDRIL_LISTEN ?? "0.0.0.0:7000");
// A browser cannot dial TCP: it reaches this host through a relay.
if (process.env.TENDRIL_RELAY) await host.serveRelay(process.env.TENDRIL_RELAY);
// Show the URI as a QR code. The client scans or pastes it.
console.log("URI:", JSON.parse(await host.issuePairingUri()).uri);
// Or the client types the code and this host's address.
console.log("ADDRESS:", address);
console.log("CODE:", host.issueCode("lan"));

const request = JSON.parse(await host.pairAccept(WAIT_MS));
console.log("SAS:", request.sas);
const terminal = createInterface({ input: process.stdin, output: process.stdout });
const answer = await terminal.question("Does the client show the same check string? [y/N] ");
terminal.close();
if (answer !== "y") throw new Error("not confirmed");
host.confirmPeer(request.device_id, request.sas);
console.log("CONFIRMED");

// grant hand-over: begin
// Grant on the open session: the client keeps the grant and presents it on later connects.
// Your policy chooses the capabilities by the peer id. Here: the device just paired.
const policy = new Map([[request.device_id, ["notes.sync"]]]);
const session = await host.acceptSession(WAIT_MS);
const caps = policy.get(session.peerId);
if (caps && !session.authorize("notes.sync")) await session.grant(caps, 3600);
// grant hand-over: end

if (!session.authorize("notes.sync")) throw new Error("this device may not sync notes");
console.log("authorize(notes.sync): true");
console.log("received:", (await nextData(session)).toString());
await session.sendData(Buffer.from("hello from the host"));
await nextData(session);
process.exit(0);
```

`client.mjs`:

<!-- include: examples/node/client.mjs -->
```js
// Client half: `client.mjs URI`, or `client.mjs ADDRESS CODE` for a typed code.
import { createInterface } from "node:readline/promises";
import tendril from "@tendril-sdk/node";

const WAIT_MS = 300_000;

/** The next message of a session, or null once the session has ended. */
async function nextData(session) {
  for (;;) {
    const event = JSON.parse(await session.pollEvent(WAIT_MS));
    if (event.status === "eof" || event.event === "closed") return null;
    if (event.status === "would_block") throw new Error("no message");
    if (event.event === "data") return Buffer.from(event.data_b64, "base64url");
  }
}

const client = new tendril.Endpoint(process.env.TENDRIL_STATE ?? "./client-state", "phone");
const args = process.argv.slice(2);

// A URI pins the host and stores its routes, so no address is needed. After a
// typed code, the address comes from the host and both sides confirm.
const address = args.length === 1 ? null : args[0];
const paired = JSON.parse(
  address ? await client.pairInitiate(address, args[1]) : await client.pairUri(args[0]),
);
console.log("SAS:", paired.sas);
const terminal = createInterface({ input: process.stdin, output: process.stdout });
const answer = await terminal.question("Host confirmed, and both check strings match? [y/N] ");
terminal.close();
if (answer !== "y") throw new Error("not confirmed");
const hostId = paired.host_id;
if (address) client.confirmPeer(hostId, paired.sas); // host_id, not device_id

// grant hand-over: begin
// Name no grant: the host grants on the session, and the client keeps the grant.
const session = await client.connect(address, hostId);
// grant hand-over: end
await session.sendData(Buffer.from("hello from the client"));
console.log("received:", (await nextData(session)).toString());
await session.close();
process.exit(0);
```

## Go

Go 1.24 or later, with a C compiler. The module needs the native `tendril-ffi` library of the same
release. `fetch-ffi.sh` downloads it, verifies it with `cosign`, `gh` (after `gh auth login`) or a
SHA-256 you pinned in `TENDRIL_SHA256`, unpacks it and prints the cgo flags. It unpacks nothing it
cannot verify.

Start a module outside the clone and copy the two programs into it. As above, copy them from the
tag of the version you use; with 0.5.0, from `main`.

<!-- x-release-please-start-version -->
```bash
mkdir ../tendril-go && cd ../tendril-go
go mod init example.com/quickstart
go get github.com/agync/tendril/bindings/go@v0.6.2
cp -R ../tendril/examples/go/host ../tendril/examples/go/client ../tendril/examples/go/fetch-ffi.sh .
eval "$(sh fetch-ffi.sh ./tendril-ffi)"
go run ./host

# second terminal, in tendril-go
eval "$(sh fetch-ffi.sh ./tendril-ffi)"
go run ./client 'tendril://pair?...'
```
<!-- x-release-please-end -->

`host/main.go`:

<!-- include: examples/go/host/main.go -->
```go
// Host half: show a pairing URI, confirm the client, grant, then talk.
package main

import (
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"os"

	tendril "github.com/agync/tendril/bindings/go"
)

const waitMs = 300_000

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// nextData returns the next message of a session, or nil once it has ended.
func nextData(session *tendril.Session) []byte {
	for {
		event, err := session.PollEvent(waitMs)
		if errors.Is(err, io.EOF) {
			return nil
		}
		check(err)
		switch event.Event {
		case "closed":
			return nil
		case "data":
			data, err := base64.RawURLEncoding.DecodeString(event.DataB64)
			check(err)
			return data
		}
	}
}

func main() {
	state := cmp.Or(os.Getenv("TENDRIL_STATE"), "./host-state")
	host, err := tendril.NewEndpoint(state, "laptop")
	check(err)
	defer host.Close()
	address, err := host.ServeDirect(cmp.Or(os.Getenv("TENDRIL_LISTEN"), "0.0.0.0:7000"))
	check(err)
	// Show the URI as a QR code. The client scans or pastes it.
	issued, err := host.IssuePairingURI(nil)
	check(err)
	fmt.Println("URI:", issued.URI)
	// Or the client types the code and this host's address.
	fmt.Println("ADDRESS:", address)
	code, err := host.IssueCode("lan")
	check(err)
	fmt.Println("CODE:", code)

	request, err := host.PairAccept(waitMs)
	check(err)
	fmt.Println("SAS:", request.SAS)
	fmt.Print("Does the client show the same check string? [y/N] ")
	var answer string
	fmt.Scanln(&answer)
	if answer != "y" {
		log.Fatal("not confirmed")
	}
	check(host.ConfirmPeer(request.DeviceID, request.SAS))
	fmt.Println("CONFIRMED")

	// grant hand-over: begin
	// Grant on the open session: the client keeps the grant and presents it on later connects.
	// Your policy chooses the capabilities by the peer id. Here: the device just paired.
	policy := map[string][]string{request.DeviceID: {"notes.sync"}}
	session, err := host.AcceptSession(waitMs)
	check(err)
	defer session.Close()
	peer, err := session.PeerID()
	check(err)
	allowed, err := session.Authorize("notes.sync")
	check(err)
	if caps := policy[peer]; caps != nil && !allowed {
		_, err = session.Grant(caps, 3600)
		check(err)
	}
	// grant hand-over: end

	allowed, err = session.Authorize("notes.sync")
	check(err)
	if !allowed {
		log.Fatal("this device may not sync notes")
	}
	fmt.Println("authorize(notes.sync): true")
	fmt.Println("received:", string(nextData(session)))
	check(session.SendData([]byte("hello from the host")))
	nextData(session)
}
```

`client/main.go`:

<!-- include: examples/go/client/main.go -->
```go
// Client half: `client URI`, or `client ADDRESS CODE` for a typed code.
package main

import (
	"cmp"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"os"

	tendril "github.com/agync/tendril/bindings/go"
)

const waitMs = 300_000

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// nextData returns the next message of a session, or nil once it has ended.
func nextData(session *tendril.Session) []byte {
	for {
		event, err := session.PollEvent(waitMs)
		if errors.Is(err, io.EOF) {
			return nil
		}
		check(err)
		switch event.Event {
		case "closed":
			return nil
		case "data":
			data, err := base64.RawURLEncoding.DecodeString(event.DataB64)
			check(err)
			return data
		}
	}
}

func main() {
	state := cmp.Or(os.Getenv("TENDRIL_STATE"), "./client-state")
	client, err := tendril.NewEndpoint(state, "phone")
	check(err)
	defer client.Close()

	// A URI pins the host and stores its routes, so no address is needed. After a
	// typed code, the address comes from the host and both sides confirm.
	var address, hostID, sas string
	if len(os.Args) == 2 {
		paired, err := client.PairURI(os.Args[1], "phone", "go", nil)
		check(err)
		hostID, sas = paired.HostID, paired.SAS
	} else {
		address = os.Args[1]
		paired, err := client.PairInitiate(address, "", os.Args[2], "phone", "go")
		check(err)
		hostID, sas = paired.HostID, paired.SAS
	}
	fmt.Println("SAS:", sas)
	fmt.Print("Host confirmed, and both check strings match? [y/N] ")
	var answer string
	fmt.Scanln(&answer)
	if answer != "y" {
		log.Fatal("not confirmed")
	}
	if address != "" {
		check(client.ConfirmPeer(hostID, sas)) // HostID, not DeviceID
	}

	// grant hand-over: begin
	// Name no grant: the host grants on the session, and the client keeps the grant.
	session, err := client.Connect(address, "", hostID, "")
	check(err)
	defer session.Close()
	// grant hand-over: end

	check(session.SendData([]byte("hello from the client")))
	fmt.Println("received:", string(nextData(session)))
	check(session.CloseSession(1000, "normal"))
}
```

### A byte stream

A session can carry one byte stream in place of messages, for example to forward a TCP connection.
The host turns streams on, the client asks for one on its connect, and both open it. The stream is a
`net.Conn`:

```go
// Host, before it accepts.
accept := true
err := host.ConfigureRoutes(tendril.RouteConfig{AcceptStreams: &accept})

// Client.
session, err := client.ConnectWithOptions(hostID, &tendril.ConnectOptions{Stream: true})

// Both sides, on their session.
stream, err := session.OpenStream(ctx, nil)
if err != nil {
	return err
}
defer stream.Abort() // after a failure; does nothing after Close
if _, err := stream.Write(message); err != nil {
	return err
}
if err := stream.CloseWrite(); err != nil { // the peer takes what it got for complete
	return err
}
received, err := io.ReadAll(stream) // ends when the peer has ended its side
if err != nil {
	return err
}
return stream.Close() // nil: the peer has read or discarded everything
```

A close ends the write side cleanly, so abort after a failure of your own: a deferred `Close` would
let the peer take a part for the whole. For `net/http` over a stream, set
`StreamOptions.BackgroundClose`, or a cancelled request waits for the peer.

To serve an HTTP app you already have over streams: [HTTP over a paired session](http.md).

The limits, the errors and each language's calls:
[Per-language stream surface](../reference/ffi-and-bindings.md#per-language-stream-surface).

## Rust

Rust 1.91 or later. The SDKs above wrap these two crates. Rust is the lower-level API: you hold the
router, the roster and the pairing codes yourself.

From the checkout:

```bash
cd examples/rust
cargo run --bin quickstart-host

# second terminal, in examples/rust
cargo run --bin quickstart-client -- 'tendril://pair?...'
```

In a project of your own, outside the clone, against the published crates:

```bash
cd ..
cargo new --lib tendril-quickstart && cd tendril-quickstart
cargo add tendril-core
cargo add tendril-runtime --features auto-advertise
cargo add tokio --features io-std,macros,rt-multi-thread,time
mkdir src/bin
cp ../tendril/examples/rust/src/lib.rs src/
cp ../tendril/examples/rust/src/bin/host.rs ../tendril/examples/rust/src/bin/client.rs src/bin/
cargo run --bin host

# second terminal, in tendril-quickstart
cargo run --bin client -- 'tendril://pair?...'
```

`src/lib.rs`, shared by both halves:

<!-- include: examples/rust/src/lib.rs -->
```rust
//! What both halves of the quick start share.

use std::error::Error;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tendril_core::roster::Roster;
use tendril_runtime::{ConcurrentSession, SessionEvent};

pub type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

pub const WAIT: Duration = Duration::from_secs(300);

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Asks a yes/no question on the terminal and fails unless the answer is `y`.
pub fn confirm(question: &str) -> Result<()> {
    println!("{question} [y/N]");
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    if answer.trim() != "y" {
        return Err("not confirmed".into());
    }
    Ok(())
}

/// The next message of a session, or `None` once the session has ended.
pub async fn next_data(
    session: &ConcurrentSession,
    roster: &Mutex<Roster>,
) -> Result<Option<Vec<u8>>> {
    loop {
        let event = tokio::time::timeout(WAIT, session.next_event_locked_now(roster)).await??;
        match event {
            Some(SessionEvent::AppData(data)) => return Ok(Some(data)),
            Some(SessionEvent::Closed { .. }) | None => return Ok(None),
            Some(_) => {}
        }
    }
}
```

`src/bin/host.rs`:

<!-- include: examples/rust/src/bin/host.rs -->
```rust
//! Host half: show a pairing URI, confirm the client, grant, then talk.
//!
//! The identity and roster live in memory here. `StateStore` persists both.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::{
    IssueOptions, PairOutcome, PairingCodeKind, PairingConfig, PairingManager,
};
use tendril_core::roster::Roster;
use tendril_quickstart::{Result, WAIT, confirm, next_data, now};
use tendril_runtime::{
    AddressSource, AdvertiseInputs, AdvertiseMode, ConcurrentSession, DEFAULT_PRE_AUTH_TIMEOUT,
    DirectListener, InboundRouter, PathListener, RosterAccess, RouteAnnouncer, ServedListener,
    SessionDriver, drive_pair_responder_with_options, pairing_path_kind_for_stream,
};

async fn accept(
    router: &InboundRouter,
    identity: &EndpointIdentity,
    roster: &Mutex<Roster>,
) -> Result<ConcurrentSession> {
    let (stream, guard) = router
        .recv_session(WAIT)
        .await
        .map_err(|()| "no session")?
        .ok_or("listener closed")?;
    let session = SessionDriver::accept_locked(
        stream,
        identity,
        roster,
        now(),
        Some(router.rate_limiter()),
        Some(guard),
        DEFAULT_PRE_AUTH_TIMEOUT,
    )
    .await?;
    Ok(session.into_concurrent())
}

#[tokio::main]
async fn main() -> Result<()> {
    let identity = EndpointIdentity::generate()?.try_with_host_id("laptop")?;
    let roster = Arc::new(Mutex::new(Roster::new()));
    let codes = Mutex::new(PairingManager::new(PairingConfig::default()));

    let listen = std::env::var("TENDRIL_LISTEN").unwrap_or_else(|_| "0.0.0.0:7000".into());
    let listener = DirectListener::bind(listen.parse()?, None).await?;
    let address = listener.local_endpoint();
    let served = ServedListener::from_listener(listener.tcp_listener())?;
    let router = InboundRouter::new();
    router.spawn_listener(&tokio::runtime::Handle::current(), Box::new(listener));

    let access = RosterAccess::new(None, Arc::clone(&roster)).with_local_signer(
        identity.host_id(),
        identity.signing_key().public_key().clone(),
    );
    let announcer = RouteAnnouncer::new(
        identity.clone(),
        access.clone(),
        AdvertiseInputs {
            mode: AdvertiseMode::Auto,
            served_endpoints: vec![address.clone()],
            listeners: vec![served],
            advertised_endpoints: Vec::new(),
        },
        AddressSource::Native,
    );
    let issued = announcer.issue_pairing_uri(
        &codes,
        identity.host_id(),
        IssueOptions::default(),
        now() * 1000,
    )?;
    // Show the URI as a QR code. The client scans or pastes it.
    println!("URI: {}", issued.uri);
    // Or the client types the code and this host's address.
    println!("ADDRESS: {address}");
    let code = codes
        .lock()
        .map_err(|_| "poisoned")?
        .issue_code(PairingCodeKind::Lan2Group, now())?;
    println!("CODE: {code}");

    let (mut stream, guard) = router
        .recv_pair(WAIT)
        .await
        .map_err(|()| "no client")?
        .ok_or("listener closed")?;
    let path = pairing_path_kind_for_stream(stream.as_ref());
    let paired = drive_pair_responder_with_options(
        stream.as_mut(),
        &identity,
        &codes,
        &roster,
        path,
        now(),
        Some(router.rate_limiter()),
        Some(guard),
        DEFAULT_PRE_AUTH_TIMEOUT,
    )
    .await?;
    let PairOutcome::ResponderPending {
        device_id,
        pairing_sas,
        ..
    } = paired.outcome
    else {
        return Err("pairing was rejected".into());
    };
    println!("SAS: {pairing_sas}");
    confirm("Does the client show the same check string?")?;
    roster
        .lock()
        .map_err(|_| "poisoned")?
        .confirm_peer(&device_id, Some(&pairing_sas))?;
    println!("CONFIRMED");

    // grant hand-over: begin
    // Grant on the open session: the client keeps the grant and presents it on later connects.
    // Your policy chooses the capabilities by the peer id. Here: the device just paired.
    let policy = HashMap::from([(device_id, vec!["notes.sync".to_owned()])]);
    let session = accept(&router, &identity, &roster).await?;
    let caps = session.peer_device_id().and_then(|peer| policy.get(&peer));
    if let Some(caps) = caps
        && session
            .authorize_locked("notes.sync", now(), &roster)
            .0
            .is_err()
    {
        session
            .grant(&access, &identity, caps.clone(), 3600)
            .await?;
    }
    // grant hand-over: end

    session.authorize_locked("notes.sync", now(), &roster).0?;
    println!("authorize(notes.sync): true");
    let data = next_data(&session, &roster).await?.ok_or("no message")?;
    println!("received: {}", String::from_utf8_lossy(&data));
    session.send_data(b"hello from the host").await?;
    next_data(&session, &roster).await?;
    Ok(())
}
```

`src/bin/client.rs`:

<!-- include: examples/rust/src/bin/client.rs -->
```rust
//! Client half: `client URI`, or `client ADDRESS CODE` for a typed code.

use std::sync::{Arc, Mutex};

use tendril_core::identity::EndpointIdentity;
use tendril_core::pairing::{PairOutcome, PairingUri};
use tendril_core::roster::Roster;
use tendril_quickstart::{Result, confirm, next_data};
use tendril_runtime::providers::hints::{HintDialerConfig, HintDialers};
use tendril_runtime::{
    ConnectOpts, PairPolicyOptions, RosterAccess, SessionDriver, drive_pair_initiator_with_policy,
};

#[tokio::main]
async fn main() -> Result<()> {
    let identity = Arc::new(EndpointIdentity::generate()?.try_with_host_id("phone")?);
    let roster = Arc::new(Mutex::new(Roster::new()));
    let access = RosterAccess::new(None, Arc::clone(&roster));
    let dialers = Arc::new(HintDialers::new(HintDialerConfig::default()));

    // A URI pins the host and stores its routes, so no address is needed. After a
    // typed code, the address comes from the host and both sides confirm.
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (address, code, uri) = match args.as_slice() {
        [uri] => {
            let uri = PairingUri::parse(uri)?;
            (None, uri.code.clone(), Some(uri))
        }
        [address, code] => (Some(address.clone()), code.clone(), None),
        _ => return Err("usage: client URI | client ADDRESS CODE".into()),
    };
    let mut options = PairPolicyOptions::new("phone", "rust", code, Arc::clone(&dialers));
    options.uri = uri;
    options.operator_endpoint.clone_from(&address);
    let paired = drive_pair_initiator_with_policy(Arc::clone(&identity), &access, options).await?;
    let PairOutcome::InitiatorPending {
        host_id,
        pairing_sas,
        ..
    } = paired.drive.outcome
    else {
        return Err("pairing was rejected".into());
    };
    println!("SAS: {pairing_sas}");
    confirm("Host confirmed, and both check strings match?")?;
    if address.is_some() {
        // host_id, not device_id
        access.update(|roster| {
            roster.confirm_peer(&host_id, Some(&pairing_sas))?;
            Ok(())
        })?;
    }

    // grant hand-over: begin
    // Name no grant: the host grants on the session, and the client keeps the grant.
    let mut options = ConnectOpts::new(dialers);
    options.operator_endpoint = address;
    let connected =
        SessionDriver::connect_with_policy_and_store(identity, &host_id, &access, options).await?;
    let session = connected.session.into_concurrent();
    // grant hand-over: end
    session.send_data(b"hello from the client").await?;
    let data = next_data(&session, &roster).await?.ok_or("no reply")?;
    println!("received: {}", String::from_utf8_lossy(&data));
    session.send_close(1000, "normal").await?;
    Ok(())
}
```

### A byte stream

A session can carry one byte stream in place of messages, for example to forward a TCP connection
or to send a file. Unlike messages, a stream cannot run ahead of the peer on a slow link. Both sides
have to ask for it:

- The host calls `set_accept_streams(true)` on its `V2ResponderState` and accepts with
  `SessionDriver::accept_locked_with_state` or `V2SessionDriver::accept_locked`.
- The client connects with `ConnectOpts::with_stream(true)`.

Both then open the stream on the split session, which is held in an `Arc`:

```rust
use std::sync::Arc;
use std::time::Duration;

use tendril_runtime::{ConcurrentSession, RosterAccess, SessionStreamConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LINGER: Duration = Duration::from_secs(10);

/// The host answers with what it got. The client's grant must allow `notes.sync`.
async fn serve(session: Arc<ConcurrentSession>, access: RosterAccess) -> Result<()> {
    let options = SessionStreamConfig::new().required_cap("notes.sync");
    let mut stream = session.open_stream(access, options).await?;
    let mut request = Vec::new();
    // Ends when the client shuts its side down. A cut connection is an error.
    stream.read_to_end(&mut request).await?;
    stream.write_all(&request).await?;
    stream.close(LINGER).await?;
    Ok(())
}

async fn ask(session: Arc<ConcurrentSession>, access: RosterAccess) -> Result<Vec<u8>> {
    let mut stream = session.open_stream(access, SessionStreamConfig::new()).await?;
    stream.write_all(b"hello from the client").await?;
    stream.shutdown().await?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await?;
    // `Ok`: the host has read or discarded everything. The answer above proves that it read it.
    stream.close(LINGER).await?;
    Ok(answer)
}
```

`access` is the `RosterAccess` of this side: revoking the peer in it, or in its store from another
process, ends the stream. The limits, the errors and how a stream ends:
[Byte stream sessions](../design/relay-and-runtime.md#byte-stream-sessions).

## Kotlin

On Android, add `implementation("dev.agync:tendril-android:0.6.2")` and call the functions of <!-- x-release-please-version -->
`Quickstart.kt` off the main thread. `examples/android` is a small app that does this: the host
prints a QR code, the phone scans or pastes the URI and shows the host's message.

The same files run on a desktop JVM for testing. It needs a JDK 17 or later (set `JAVA_HOME` if the
`java` on your `PATH` is a runtime only), Gradle 9 and a C compiler:

```bash
make bindings/jni-lib
gradle -p examples/kotlin installDist
run='java --enable-native-access=ALL-UNNAMED -Djava.library.path=bindings/kotlin/build-jni'
$run -cp 'examples/kotlin/build/install/quickstart/lib/*' HostKt

# second terminal, in the clone
run='java --enable-native-access=ALL-UNNAMED -Djava.library.path=bindings/kotlin/build-jni'
$run -cp 'examples/kotlin/build/install/quickstart/lib/*' ClientKt 'tendril://pair?...'
```

`Quickstart.kt`, the client calls:

<!-- include: examples/kotlin/src/shared/Quickstart.kt -->
```kotlin
// The client half. The JVM client and the Android app both run this file.
package quickstart

import dev.tendril.TendrilEndpoint
import dev.tendril.TendrilSession
import java.util.Base64
import org.json.JSONObject

const val WAIT_MS = 300_000L

/** The next message of a session, or null once the session has ended. */
fun nextData(session: TendrilSession): ByteArray? {
  while (true) {
    val event = JSONObject(session.pollEvent(WAIT_MS))
    // Only the end of the session and a timeout carry `status` here.
    val status = event.optString("status")
    if (status == "eof" || event.optString("event") == "closed") return null
    check(status != "would_block") { "no message" }
    if (event.optString("event") == "data") {
      return Base64.getUrlDecoder().decode(event.getString("data_b64"))
    }
  }
}

/** The outcome of pairing. [address] is null after a URI, which stores the host's routes. */
data class Paired(val hostId: String, val sas: String, val address: String?)

/** Pairs from a scanned or pasted URI. The host is already confirmed on this side. */
fun pairByUri(client: TendrilEndpoint, uri: String): Paired {
  val paired = JSONObject(client.pairUri(uri))
  return Paired(paired.getString("host_id"), paired.getString("sas"), address = null)
}

/** Pairs from a typed code. The address comes from the host too. */
fun pairByCode(client: TendrilEndpoint, address: String, code: String): Paired {
  val paired = JSONObject(client.pairInitiate(address, code = code, deviceName = "phone"))
  return Paired(paired.getString("host_id"), paired.getString("sas"), address)
}

/** Call once the host has confirmed and both check strings match. Returns the host's reply. */
fun talk(client: TendrilEndpoint, paired: Paired): String {
  // After a typed code this side confirms too, with hostId, not the device id.
  if (paired.address != null) client.confirmPeer(paired.hostId, paired.sas)

  // grant hand-over: begin
  // Name no grant: the host grants on the session, and the client keeps the grant.
  client.connect(endpoint = paired.address, targetHostId = paired.hostId).use { session ->
    // grant hand-over: end
    session.sendData("hello from the client".toByteArray())
    val reply = checkNotNull(nextData(session)) { "no reply" }.decodeToString()
    session.closeSession()
    return reply
  }
}
```

`Client.kt`, the JVM client:

<!-- include: examples/kotlin/src/jvm/Client.kt -->
```kotlin
// Client half: `client URI`, or `client ADDRESS CODE` for a typed code.
import dev.tendril.TendrilEndpoint
import kotlin.system.exitProcess
import quickstart.pairByCode
import quickstart.pairByUri
import quickstart.talk

fun main(args: Array<String>) {
  // Flush each line, also when the output is a pipe.
  System.setOut(java.io.PrintStream(System.out, true))
  TendrilEndpoint.create(hostId = "phone").use { client ->
    val paired =
      if (args.size == 1) pairByUri(client, args[0]) else pairByCode(client, args[0], args[1])
    println("SAS: ${paired.sas}")
    println("Host confirmed, and both check strings match? [y/N]")
    if (readlnOrNull() != "y") exitProcess(1)
    println("received: ${talk(client, paired)}")
  }
}
```

`Host.kt`, the JVM host:

<!-- include: examples/kotlin/src/jvm/Host.kt -->
```kotlin
// Host half: show a pairing URI, confirm the client, grant, then talk.
import dev.tendril.TendrilEndpoint
import kotlin.system.exitProcess
import org.json.JSONObject
import quickstart.WAIT_MS
import quickstart.nextData

fun main() {
  // Flush each line, also when the output is a pipe.
  System.setOut(java.io.PrintStream(System.out, true))
  TendrilEndpoint.create(hostId = "laptop").use { host ->
    val address = host.serveDirect(System.getenv("TENDRIL_LISTEN") ?: "0.0.0.0:7000")
    // Show the URI as a QR code. The client scans or pastes it.
    println("URI: ${JSONObject(host.issuePairingUri()).getString("uri")}")
    // Or the client types the code and this host's address.
    println("ADDRESS: $address")
    println("CODE: ${host.issueCode("lan")}")

    val request = JSONObject(host.pairAccept(WAIT_MS))
    val device = request.getString("device_id")
    val sas = request.getString("sas")
    println("SAS: $sas")
    println("Does the client show the same check string? [y/N]")
    if (readlnOrNull() != "y") exitProcess(1)
    host.confirmPeer(device, sas)
    println("CONFIRMED")

    // grant hand-over: begin
    // Grant on the open session: the client keeps the grant and presents it on later connects.
    // Your policy chooses the capabilities by the peer id. Here: the device just paired.
    val policy = mapOf(device to """["notes.sync"]""")
    host.acceptSession(WAIT_MS).use { session ->
      val caps = policy[session.peerId()]
      if (caps != null && !session.authorize("notes.sync")) session.grant(caps, ttlSecs = 3600)
      // grant hand-over: end

      check(session.authorize("notes.sync")) { "this device may not sync notes" }
      println("authorize(notes.sync): true")
      println("received: ${nextData(session)?.decodeToString()}")
      session.sendData("hello from the host".toByteArray())
      nextData(session)
    }
  }
}
```

### A byte stream

A session can carry one byte stream in place of messages, for example to forward a TCP connection.
The host turns streams on, the client asks for one on its connect, and both open it. These calls
block, so keep them off the main thread.

```kotlin
// Host, before it accepts.
host.configureStreams(acceptStreams = true)

// Client.
val session = client.connectWithOptions(hostId, stream = true)

// Both sides, on their session.
val stream = session.openStream()
try {
  stream.outputStream.write(message)
  stream.shutdownOutput()
  val received = stream.inputStream.readBytes() // ends when the peer has ended its side
  stream.close() // returns: the peer has read or discarded everything
} finally {
  stream.abort() // after a failure; does nothing after close
}
```

A close ends the write side cleanly, so abort after a failure of your own: `use {}` and
try-with-resources alone would let the peer take a part for the whole.

The limits, the errors and each language's calls:
[Per-language stream surface](../reference/ffi-and-bindings.md#per-language-stream-surface).

### The Android app

It needs a JDK, Gradle, the Android SDK and NDK, and the Rust targets:

```bash
rustup target add aarch64-linux-android x86_64-linux-android
make examples/android
adb install examples/android/build/outputs/apk/debug/*.apk
cd examples/python && . .venv/bin/activate   # the virtual environment of the Python section
python host.py                               # draws a QR code if qrencode is installed
```

The app runs on arm64 phones and x86_64 emulators. The device needs a network that reaches the
host. Scan the QR code with a camera app that opens `tendril://` links, or paste the URI into the
app.

## Swift

Add `.package(url: "https://github.com/agync/tendril", from: "0.6.2")` to your app. From the <!-- x-release-please-version -->
checkout, on macOS, `examples/swift/quickstart` builds against the local library:

```bash
cargo build -p tendril-ffi --lib
cd examples/swift/quickstart
swift run -Xlinker -L../../../target/debug Host

# second terminal, in examples/swift/quickstart
swift run -Xlinker -L../../../target/debug Client 'tendril://pair?...'
```

`Sources/Quickstart/Events.swift`:

<!-- include: examples/swift/quickstart/Sources/Quickstart/Events.swift -->
```swift
import Foundation
import Tendril

public let waitMs: UInt64 = 300_000

/// Parses one of the JSON strings the SDK returns.
public func object(_ json: String) throws -> [String: Any] {
  try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] ?? [:]
}

/// The next message of a session, or nil once the session has ended.
public func nextData(_ session: TendrilSession) throws -> Data? {
  while true {
    let event: [String: Any]
    do {
      event = try object(session.pollEvent(timeoutMs: waitMs))
    } catch TendrilError.eof {
      return nil
    }
    switch event["event"] as? String {
    case "closed":
      return nil
    case "data":
      // The payload is unpadded base64url.
      var text = (event["data_b64"] as? String ?? "")
        .replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
      text += String(repeating: "=", count: (4 - text.count % 4) % 4)
      return Data(base64Encoded: text)
    default:
      continue
    }
  }
}
```

`Sources/Host/main.swift`:

<!-- include: examples/swift/quickstart/Sources/Host/main.swift -->
```swift
// Host half: show a pairing URI, confirm the client, grant, then talk.
import Foundation
import Quickstart
import Tendril

setvbuf(stdout, nil, _IOLBF, 0)  // flush each line, also when the output is a pipe
let environment = ProcessInfo.processInfo.environment

// In memory here. Pass stateDir to keep the identity, sealed with the Keychain.
let host = try TendrilEndpoint(hostId: "laptop")
let address = try host.serveDirect(listenAddr: environment["TENDRIL_LISTEN"] ?? "0.0.0.0:7000")
// Show the URI as a QR code. The client scans or pastes it.
print("URI:", try object(host.issuePairingUri())["uri"] as! String)
// Or the client types the code and this host's address.
print("ADDRESS:", address)
print("CODE:", try host.issueCode(kind: "lan"))

let request = try object(host.pairAccept(timeoutMs: waitMs))
let device = request["device_id"] as! String
let sas = request["sas"] as! String
print("SAS:", sas)
print("Does the client show the same check string? [y/N]")
guard readLine() == "y" else { exit(1) }
try host.confirmPeer(peerId: device, sas: sas)
print("CONFIRMED")

// grant hand-over: begin
// Grant on the open session: the client keeps the grant and presents it on later connects.
// Your policy chooses the capabilities by the peer id. Here: the device just paired.
let policy = [device: #"["notes.sync"]"#]
let session = try host.acceptSession(timeoutMs: waitMs)
if let caps = policy[try session.peerId()], try !session.authorize("notes.sync") {
  _ = try session.grant(capsJson: caps, ttlSecs: 3600)
}
// grant hand-over: end

guard try session.authorize("notes.sync") else { fatalError("this device may not sync notes") }
print("authorize(notes.sync): true")
let message = try nextData(session) ?? Data()
print("received:", String(decoding: message, as: UTF8.self))
try session.sendData(Data("hello from the host".utf8))
_ = try nextData(session)
```

`Sources/Client/main.swift`:

<!-- include: examples/swift/quickstart/Sources/Client/main.swift -->
```swift
// Client half: `Client URI`, or `Client ADDRESS CODE` for a typed code.
import Foundation
import Quickstart
import Tendril

setvbuf(stdout, nil, _IOLBF, 0)  // flush each line, also when the output is a pipe
let arguments = Array(CommandLine.arguments.dropFirst())
// In memory here. Pass stateDir to keep the identity, sealed with the Keychain.
let client = try TendrilEndpoint(hostId: "phone")

// A URI pins the host and stores its routes, so no address is needed. After a
// typed code, the address comes from the host and both sides confirm.
let address: String? = arguments.count == 1 ? nil : arguments[0]
let paired = try object(
  address == nil
    ? client.pairUri(arguments[0])
    : client.pairInitiate(endpoint: arguments[0], code: arguments[1], deviceName: "phone"))
let hostId = paired["host_id"] as! String
let sas = paired["sas"] as! String
print("SAS:", sas)
print("Host confirmed, and both check strings match? [y/N]")
guard readLine() == "y" else { exit(1) }
if address != nil {
  try client.confirmPeer(peerId: hostId, sas: sas)  // hostId, not the device id
}

// grant hand-over: begin
// Name no grant: the host grants on the session, and the client keeps the grant.
let session = try client.connect(endpoint: address, targetHostId: hostId)
// grant hand-over: end

try session.sendData(Data("hello from the client".utf8))
let reply = try nextData(session) ?? Data()
print("received:", String(decoding: reply, as: UTF8.self))
try session.close()
```

### A byte stream

A session can carry one byte stream in place of messages, for example to forward a TCP connection.
The host turns streams on, the client asks for one on its connect, and both open it. Inside Swift
concurrency use `readAsync`, `writeAsync` and `closeAsync` in place of the blocking calls.

```swift
// Host, before it accepts.
try host.configureStreams(acceptStreams: true)

// Client.
let session = try client.connectWithOptions(targetHostId: hostId, stream: true)

// Both sides, on their session.
let stream = try session.openStream()
defer { stream.abort() }  // after a failure; does nothing after close
try stream.write(message)
try stream.shutdownWrite()
var received = Data()
do {
  while true {
    received += try stream.read(maxLength: 65_536)
  }
} catch TendrilError.eof {
  // The peer has ended its side.
}
try stream.close()  // returns: the peer has read or discarded everything
```

A close ends the write side cleanly, so abort after a failure of your own: a `close` in a `defer`
would let the peer take a part for the whole.

The limits, the errors and each language's calls:
[Per-language stream surface](../reference/ffi-and-bindings.md#per-language-stream-surface).

## Stay connected

A phone loses its session when the network changes or the app sleeps. The Kotlin and Swift bindings
have a `TendrilConnection` that makes a new one: on use, after a loss you report, on a network change
and on resume.

```kotlin
val connection = TendrilConnection(client, hostId) { state -> show(state) }
connection.resume()
val session = connection.session() // off the main thread
```

```swift
let connection = try TendrilConnection(endpoint: client, targetHostId: hostId) { state in show(state) }
connection.resume()
let session = try connection.session()  // off the main thread
```

It stops after a refusal and other errors that a retry cannot fix, until `retry()`. Lifecycle and
network wiring:
[Kotlin](https://github.com/agync/tendril/blob/main/bindings/kotlin/README.md#stay-connected),
[Swift](https://github.com/agync/tendril/blob/main/bindings/swift/README.md#stay-connected).

## Browser

A browser is always the client, and it reaches the host through a relay. It needs a relay, the Node
host, and the page:

```bash
cargo install tendril-relay
tendril-relay --listen 127.0.0.1:8787 --host 127.0.0.1

# second terminal, in examples/node with the package installed (see Node)
TENDRIL_RELAY=ws://127.0.0.1:8787/v1/relay node host.mjs

# third terminal, in the clone
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.130
make bindings/wasm
mkdir -p ../tendril-web/examples ../tendril-web/bindings
cp -R examples/web ../tendril-web/examples/
cp -R bindings/web ../tendril-web/bindings/
python3 -m http.server --bind 127.0.0.1 --directory ../tendril-web 8000
```

Open `http://127.0.0.1:8000/examples/web/` and paste the host's URI. Plain `ws://` works on
loopback only. Anywhere else, deploy a `wss://` relay.

Serve only the page and the SDK, as above, and not the clone: a sample host keeps its private key
in a `*-state/` directory under it.

`client.js`:

<!-- include: examples/web/client.js -->
```js
// Client half for the browser. A browser is always the client and needs a relay: run it
// against the Node sample host, which serves one when TENDRIL_RELAY is set.
import { TendrilWebClient } from "@tendril-sdk/web";

/** The next message of a session, or null once the session has ended. */
async function nextData(session) {
  for (;;) {
    const event = await session.pollEvent(300_000);
    if (event.status === "eof" || event.event === "closed") return null;
    if (event.status === "would_block") throw new Error("no message");
    if (event.event === "data") {
      const text = atob(event.data_b64.replaceAll("-", "+").replaceAll("_", "/"));
      return new TextDecoder().decode(Uint8Array.from(text, (c) => c.charCodeAt(0)));
    }
  }
}

/** Pairs from the host's URI, then talks. `confirm` asks the user and resolves a boolean. */
export async function quickstart(pairingUri, confirm, log) {
  // In memory. `openTendrilVault` keeps the identity and roster across reloads.
  const client = await TendrilWebClient.create({ hostId: "browser" });
  const paired = await client.pair({ pairingUri });
  log(`SAS: ${paired.sas}`);
  if (!(await confirm("Host confirmed, and both check strings match?"))) return;
  const targetHostId = paired.host_id;

  // grant hand-over: begin
  // Name no grant: the host grants on the session, and the client keeps the grant.
  const session = await client.connect({ targetHostId });
  // grant hand-over: end
  await session.sendData("hello from the client");
  log(`received: ${await nextData(session)}`);
  await session.close();
}
```

For a typed code, a browser pairs with `client.pairMeeting({ relayUrl, code })` against a host that
opened a meeting, then confirms with the returned host id and check string. See
`bindings/web/README.md`.

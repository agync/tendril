# Tendril for Go

cgo bindings over the `tendril-ffi` C ABI for private, end-to-end encrypted links between your own
devices.

## Install

<!-- x-release-please-start-version -->
```bash
go get github.com/agync/tendril/bindings/go@v0.10.0
```
<!-- x-release-please-end -->

The Go module does not contain the native library. Download the `tendril-ffi` archive of the same
version from [GitHub Releases](https://github.com/agync/tendril/releases), verify it and point cgo at
it. [`examples/go/fetch-ffi.sh`](https://github.com/agync/tendril/blob/main/examples/go/fetch-ffi.sh)
does all three and prints the flags:

```bash
eval "$(sh fetch-ffi.sh ./tendril-ffi)"
go build ./...
```

The script unpacks nothing it cannot verify. It uses `cosign` (the release's sigstore bundle) or
`gh` (the build provenance attestation, after `gh auth login`), or checks a SHA-256 that you pinned
in `TENDRIL_SHA256`.

By hand, verify before you unpack. A checksum file from the same release proves nothing, because
whoever can replace the archive can replace it too.

<!-- x-release-please-start-version -->
```bash
gh attestation verify tendril-ffi-0.10.0-<platform>.tar.gz --repo agync/tendril \
  --signer-workflow agync/tendril/.github/workflows/release.yml --source-ref refs/tags/v0.10.0
# or, with tendril-ffi-0.10.0-<platform>.tar.gz.sigstore.json from the same release
cosign verify-blob --bundle tendril-ffi-0.10.0-<platform>.tar.gz.sigstore.json \
  --certificate-identity https://github.com/agync/tendril/.github/workflows/release.yml@refs/tags/v0.10.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  tendril-ffi-0.10.0-<platform>.tar.gz
```
<!-- x-release-please-end -->

Then unpack it into `<dir>`:

```bash
export CGO_CFLAGS="-I<dir>"
export CGO_LDFLAGS="-L<dir> -Wl,-rpath,<dir>"
```

On macOS, also run `install_name_tool -id @rpath/libtendril_ffi.dylib <dir>/libtendril_ffi.dylib`
once before linking.

## Quick start

The [Go quick start](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md#go) sets
up a module with these two programs. Examples on `main` can be ahead of the latest release: copy them
from the tag of the version you use (releases after 0.5.0 carry them; with 0.5.0, use `main`).

`go run ./host` prints a pairing URI, an address and a code. Run `go run ./client
'tendril://pair?...'` on the other device, or `go run ./client <address> <code>`. Compare the check
strings before you answer.

The host grants on the open session, so no grant is copied by hand. The state directory holds the
private key: do not commit or share it. One message
holds [at most 65,499 bytes](https://github.com/agync/tendril/blob/main/docs/usage/layering-sync-engines.md#2-frame-or-chunk-sync-messages-within-data-limits).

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

## Peers

`Endpoint.Peers()` lists the roster ordered by `PeerID`. Each `Peer` includes `Direction` (`"host"`
when stored `Kind == "host"`, `"device"` otherwise; reflects stored `Kind`, not an authenticated
host-pin check), `State`, `DeviceID`, `Fingerprint`, and peer-chosen display text `Name` and `Kind`.
When another entry in the roster pins the same signing key under a different static key,
`UnlinkedKeyHint` is `true` and `SharedSigningKeyPeers` lists those peer IDs. That is a hint, not
proof that the entries belong to one device; revoking either entry still revokes the other.

Because `Peer` carries the `SharedSigningKeyPeers []string` slice, `Peer` values are not comparable
with `==` or `!=` in Go; compare fields directly or use `reflect.DeepEqual`.

## Groups v2

`Endpoint.GroupV2RemoveMember(groupID, peerID, ttlSecs, supersedeSigned)` removes and permanently
revokes a non-root member from a v2 quorum group. When the local root meets quorum it signs and
stores the next manifest (atomically rotating `0x0B` secrets when `min_wire_version == 2`) and
returns `{"status":"signed","manifest":...}`. On multi-root `min_wire_version == 1` groups it
returns `{"status":"proposal","proposal":...}` for `GroupV2PrepareAndSignManifest` and
`GroupV2AssembleManifest`. Multi-root `min_wire_version == 2` groups fail closed with
`GroupV2Error.Code == "group_unauthorized"`.

## Granting

In the accept loop, check, and grant if the check fails. Choose the capabilities by the peer id:

```go
peer, err := session.PeerID()
check(err)
allowed, err := session.Authorize("notes.sync")
check(err)
if caps := policy[peer]; caps != nil && !allowed {
	_, err = session.Grant(caps, 3600)
	check(err)
}
```

- The client keeps the grant by itself and presents it on every later connect that names none.
- Only the host's `Authorize` decides. On a client it says what the client may ask for: never use
  it to decide what the host may do.
- Replacing is not revoking: a client can present an earlier grant until it expires, its nonce is
  revoked or the peer is revoked. Use short lifetimes.
- When a grant expires or is revoked, the session stays open and `Authorize` denies. The event
  `grant_rejected` reports it once. Grant again to restore access.
- That event comes with the next REKEY or revocation list, not at the expiry: call `Authorize` before
  each use, and renew before `not_after`.
- `ConnectOptions.SkipHeldGrant` connects without the kept grant and leaves it stored. Set it when
  a 0.5 host ends every session right after the connect.
- `Grant` can block for the write limit (30 s); `Close` from another goroutine ends it. A coded
  failure is a `*GrantError`: `peer_revoked` is not `closed`.
- `Session.Grant` delivers on an accepted session. `Endpoint.MintGrant` only signs: use it for a
  grant you hand over by other means.

The full contract: [granting on an open session](https://github.com/agync/tendril/blob/main/docs/reference/ffi-and-bindings.md#granting-on-an-open-session).

## Byte streams

A session can carry one byte stream, a `net.Conn` with `CloseWrite`, in place of messages. The host
sets `RouteConfig.AcceptStreams`, the client connects with `ConnectOptions.Stream`, and both call
`Session.OpenStream`.

- End every stream with `Close` or `Abort`, and before its session: `Session.Close` cuts what is
  still on its way. Without `BackgroundClose` the session stays yours: close it after the stream.
- `Close` ends it cleanly, also a deferred one. After a failure that left your data incomplete,
  call `Abort`: else the peer takes the part for the whole.
- For `net/http`, set `StreamOptions.BackgroundClose`: it closes connections under a lock, and a
  close that waits for the peer stalls it.
- With `BackgroundClose` the stream closes its session when it is over, also after `Abort`. Do not
  close that session yourself. Close it only when `OpenStream` failed.
- A deadline leaves the stream as it was: no byte is lost.
- `Close` returns nil only when the peer has read or discarded everything.

The calls: [byte streams per language](https://github.com/agync/tendril/blob/main/docs/reference/ffi-and-bindings.md#per-language-stream-surface). An example:
[quick starts](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md).

More languages, and what each step does: [quick starts](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md).

License: Apache-2.0

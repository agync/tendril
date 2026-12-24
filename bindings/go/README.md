# Tendril for Go

cgo bindings over the `tendril-ffi` C ABI for private, end-to-end encrypted links between your own
devices.

## Install

<!-- x-release-please-start-version -->
```bash
go get github.com/agync/tendril/bindings/go@v0.5.0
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
gh attestation verify tendril-ffi-0.5.0-<platform>.tar.gz --repo agync/tendril \
  --signer-workflow agync/tendril/.github/workflows/release.yml --source-ref refs/tags/v0.5.0
# or, with tendril-ffi-0.5.0-<platform>.tar.gz.sigstore.json from the same release
cosign verify-blob --bundle tendril-ffi-0.5.0-<platform>.tar.gz.sigstore.json \
  --certificate-identity https://github.com/agync/tendril/.github/workflows/release.yml@refs/tags/v0.5.0 \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  tendril-ffi-0.5.0-<platform>.tar.gz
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

A minted grant stays on the host until your application delivers it. The samples send it over a
first session, which holds no capability, and the client reconnects presenting it. `authorize` is
false until then. The state directory holds the private key: do not commit or share it. One
message holds [at most 65,499 bytes](https://github.com/agync/tendril/blob/main/docs/usage/layering-sync-engines.md#2-frame-or-chunk-sync-messages-within-data-limits).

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
	// Minting a grant does not send it. Send it over a first session, which holds no
	// capability. The client keeps it and reconnects presenting it.
	grant, err := host.MintGrant(request.DeviceID, []string{"notes.sync"}, 3600)
	check(err)
	first, err := host.AcceptSession(waitMs)
	check(err)
	defer first.Close()
	peer, err := first.PeerID()
	check(err)
	if peer != request.DeviceID {
		log.Fatal("another device connected before the one just paired")
	}
	check(first.SendData([]byte(grant)))
	nextData(first) // returns when the client closes
	// grant hand-over: end

	session, err := host.AcceptSession(waitMs)
	check(err)
	defer session.Close()
	allowed, err := session.Authorize("notes.sync")
	check(err)
	if !allowed {
		log.Fatal("the client presented no valid grant")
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
	first, err := client.Connect(address, "", hostID, "")
	check(err)
	grant := nextData(first)
	check(first.CloseSession(1000, "normal"))
	first.Close()
	// grant hand-over: end

	session, err := client.Connect(address, "", hostID, string(grant))
	check(err)
	defer session.Close()
	check(session.SendData([]byte("hello from the client")))
	fmt.Println("received:", string(nextData(session)))
	check(session.CloseSession(1000, "normal"))
}
```

More languages, and what each step does: [quick starts](https://github.com/agync/tendril/blob/main/docs/usage/quick-start.md).

License: Apache-2.0

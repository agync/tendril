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

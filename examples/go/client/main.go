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

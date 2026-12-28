// Host: `host [127.0.0.1:PORT]` pairs one device and serves it the app on that loopback port.
package main

import (
	"cmp"
	"fmt"
	"log"
	"os"
	"sync/atomic"

	tendril "github.com/agync/tendril/bindings/go"

	tendrilhttp "example.com/quickstart/http"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	app := "127.0.0.1:3000"
	if len(os.Args) > 1 {
		app = os.Args[1]
	}
	proxy, err := tendrilhttp.NewProxy(app)
	check(err)
	host, err := tendril.NewEndpoint(cmp.Or(os.Getenv("TENDRIL_STATE"), "./host-state"), "laptop")
	check(err)
	defer host.Close()
	_, err = host.ServeDirect(cmp.Or(os.Getenv("TENDRIL_LISTEN"), "0.0.0.0:7000"))
	check(err)

	// Your policy says who may use the app. Here: the one device that pairs now.
	var device atomic.Value
	listener, err := tendrilhttp.Listen(host, func(peer string) bool { return device.Load() == peer })
	check(err)

	issued, err := host.IssuePairingURI(nil)
	check(err)
	fmt.Println("URI:", issued.URI)
	request, err := host.PairAccept(300_000)
	check(err)
	fmt.Println("SAS:", request.SAS)
	fmt.Print("Does the client show the same check string? [y/N] ")
	var answer string
	fmt.Scanln(&answer)
	if answer != "y" {
		log.Fatal("not confirmed")
	}
	check(host.ConfirmPeer(request.DeviceID, request.SAS))
	device.Store(request.DeviceID)
	fmt.Println("CONFIRMED")

	log.Fatal(tendrilhttp.NewServer(proxy).Serve(listener))
}

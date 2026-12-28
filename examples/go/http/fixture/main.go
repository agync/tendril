// The host of the Node and Kotlin HTTP sample tests. It confirms a pairing without asking:
// never do that outside a test.
package main

import (
	"bufio"
	"cmp"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync/atomic"

	tendril "github.com/agync/tendril/bindings/go"

	tendrilhttp "example.com/quickstart/http"
	"example.com/quickstart/http/testapp"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	deny := flag.Bool("deny", false, "pair the device and grant it nothing")
	flag.Parse()

	app, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	go func() { log.Fatal(http.Serve(app, testapp.Handler())) }()
	proxy, err := tendrilhttp.NewProxy(app.Addr().String())
	check(err)

	host, err := tendril.NewEndpoint(cmp.Or(os.Getenv("TENDRIL_STATE"), "./fixture-state"), "fixture")
	check(err)
	defer host.Close()
	address, err := host.ServeDirect("127.0.0.1:0")
	check(err)
	var device atomic.Value
	listener, err := tendrilhttp.Listen(host, func(peer string) bool { return !*deny && device.Load() == peer })
	check(err)
	issued, err := host.IssuePairingURI(nil)
	check(err)
	fmt.Println("ADDRESS:", address)
	fmt.Println("URI:", issued.URI)

	request, err := host.PairAccept(60_000)
	check(err)
	check(host.ConfirmPeer(request.DeviceID, request.SAS))
	device.Store(request.DeviceID)
	go func() { log.Fatal(tendrilhttp.NewServer(proxy).Serve(listener)) }()
	fmt.Println("PEER:", request.DeviceID)

	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		if lines.Text() == "revoke" {
			check(host.RevokePeer(request.DeviceID))
			fmt.Println("REVOKED")
		}
	}
}

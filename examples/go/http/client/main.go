// Client: `client URI [PATH]` pairs with the host and gets one path of its app.
package main

import (
	"cmp"
	"fmt"
	"io"
	"log"
	"os"

	tendril "github.com/agync/tendril/bindings/go"

	tendrilhttp "example.com/quickstart/http"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: client URI [PATH]")
	}
	path := "/"
	if len(os.Args) > 2 {
		path = os.Args[2]
	}
	device, err := tendril.NewEndpoint(cmp.Or(os.Getenv("TENDRIL_STATE"), "./client-state"), "phone")
	check(err)
	defer device.Close()

	paired, err := device.PairURI(os.Args[1], "phone", "go", nil)
	check(err)
	fmt.Println("SAS:", paired.SAS)
	fmt.Print("Host confirmed, and both check strings match? [y/N] ")
	var answer string
	fmt.Scanln(&answer)
	if answer != "y" {
		log.Fatal("not confirmed")
	}

	client := tendrilhttp.NewClient(device, paired.HostID, "")
	defer client.CloseIdleConnections()
	response, err := client.Get("http://app" + path)
	check(err)
	defer response.Body.Close()
	fmt.Println(response.Proto, response.Status)
	_, err = io.Copy(os.Stdout, response.Body) // an error here means the body is not whole
	check(err)
}

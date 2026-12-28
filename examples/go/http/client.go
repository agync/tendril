// Package tendrilhttp serves an HTTP app over paired Tendril sessions, and calls it.
package tendrilhttp

import (
	"context"
	"net"
	"net/http"
	"time"

	tendril "github.com/agync/tendril/bindings/go"
)

// NewClient returns a client for the app of the paired host hostID. Its requests share one
// session. An empty address dials the stored routes. The host name in a URL is not used, and
// nothing listens on this device.
func NewClient(ep *tendril.Endpoint, hostID, address string) *http.Client {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	return &http.Client{Transport: &http.Transport{
		Protocols:       protocols,
		MaxConnsPerHost: 1, // one session: HTTP/2 puts every request on it
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx, ep, hostID, address)
		},
	}}
}

// dial opens one session and its stream. The transport calls it when it has no connection.
func dial(ctx context.Context, ep *tendril.Endpoint, hostID, address string) (net.Conn, error) {
	session, err := ep.ConnectWithOptions(hostID, &tendril.ConnectOptions{Endpoint: address, Stream: true})
	if err != nil {
		return nil, err
	}
	stream, err := session.OpenStream(ctx, &tendril.StreamOptions{
		// The PING finds a path that died without a word.
		Keepalive: 30 * time.Second,
		// net/http closes a connection while it holds locks.
		BackgroundClose: true,
	})
	if err != nil {
		_ = session.Close()
		return nil, err
	}
	// The session is not closed later: its stream ends it.
	return stream, nil
}

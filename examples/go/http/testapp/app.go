// Package testapp is the "existing app" of the HTTP sample tests.
package testapp

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Seen is what GET /whoami tells about the request that the app got.
type Seen struct {
	Host string   `json:"host"`
	Peer []string `json:"peer"`
	// Names of all headers, to find one that a client tried to smuggle in.
	Headers []string `json:"headers"`
}

// Handler serves the paths that the tests ask for. A stray request gets 404.
func Handler() http.Handler {
	var mu sync.Mutex
	waiting, together := 0, make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /whoami", func(w http.ResponseWriter, r *http.Request) {
		seen := Seen{Host: r.Host, Peer: r.Header.Values("X-Tendril-Peer")}
		for name := range r.Header {
			seen.Headers = append(seen.Headers, name)
		}
		_ = json.NewEncoder(w).Encode(seen)
	})
	mux.HandleFunc("POST /echo", func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength < 0 {
			http.Error(w, "send a Content-Length", http.StatusLengthRequired)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		_, _ = w.Write(body)
	})
	// GET /upgrade switches protocols when it is asked to, as an app with WebSocket or h2c does.
	// It then answers the next request on the raw connection with the peer header of that request.
	mux.HandleFunc("GET /upgrade", func(w http.ResponseWriter, r *http.Request) {
		protocol, settings := r.Header.Get("Upgrade"), r.Header.Get("Http2-Settings")
		if protocol == "" {
			_, _ = io.WriteString(w, "no upgrade asked"+settings)
			return
		}
		conn, raw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		defer conn.Close()
		_, _ = fmt.Fprintf(raw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: %s\r\n\r\n", protocol)
		_ = raw.Flush()
		if next, err := http.ReadRequest(raw.Reader); err == nil {
			peer := next.Header.Get("X-Tendril-Peer")
			_, _ = fmt.Fprintf(raw, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(peer), peer)
			_ = raw.Flush()
		}
	})
	// GET /together?n=20 answers only once n such requests are here at the same time.
	mux.HandleFunc("GET /together", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.URL.Query().Get("n"))
		mu.Lock()
		gate := together
		if waiting++; waiting == n {
			close(gate)
			waiting, together = 0, make(chan struct{})
		}
		mu.Unlock()
		select {
		case <-gate:
			_, _ = io.WriteString(w, "together")
		case <-time.After(20 * time.Second):
			http.Error(w, "not all requests arrived", http.StatusGatewayTimeout)
		case <-r.Context().Done():
		}
	})
	// GET /endless has no length: only the protocol can tell a cut from the end.
	mux.HandleFunc("GET /endless", func(w http.ResponseWriter, r *http.Request) {
		chunk := make([]byte, 16*1024)
		for r.Context().Err() == nil {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(5 * time.Millisecond)
		}
	})
	// As an app behind the proxy should: take only the Host that the proxy sets, the app's own
	// address. A web page in a browser on the host then cannot reach it by DNS rebinding.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && r.Host != local.String() {
			http.Error(w, "wrong Host", http.StatusMisdirectedRequest)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

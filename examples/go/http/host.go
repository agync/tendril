package tendrilhttp

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	tendril "github.com/agync/tendril/bindings/go"
)

const (
	// Capability is what a peer's grant must allow to use the app.
	Capability = "http.web"
	// PeerHeader tells the app which paired device asks. Only the proxy sets it.
	PeerHeader = "X-Tendril-Peer"
)

// NewProxy forwards requests to the app at upstream, a fixed loopback address such as
// "127.0.0.1:3000". Nothing in a request changes where it goes. No protocol switch gets through,
// so it carries no WebSocket, and it refuses CONNECT.
func NewProxy(upstream string) (http.Handler, error) {
	addr, err := netip.ParseAddrPort(upstream)
	if err != nil || !addr.Addr().IsLoopback() {
		return nil, fmt.Errorf("upstream %q is not a loopback IP address and port", upstream)
	}
	target := &url.URL{Scheme: "http", Host: addr.String()}
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target) // replaces the Host header too
		for name := range r.Out.Header {
			// Some app servers read "_" and "-" in a header name as the same.
			if strings.EqualFold(strings.ReplaceAll(name, "_", "-"), PeerHeader) {
				delete(r.Out.Header, name)
			}
		}
		// After a "101 Switching Protocols" the proxy would copy bytes both ways, and the peer
		// could write a request with any header to the app. So no upgrade is asked for.
		for _, name := range []string{"Connection", "Upgrade", "Http2-Settings"} {
			r.Out.Header.Del(name)
		}
		r.Out.Trailer = nil
		// Every other header is the client's own. Delete here what your app would trust from a
		// proxy or a login, such as X-Forwarded-User, Authorization or Cookie.
		// RemoteAddr of a stream is the peer id that the session authenticated.
		r.Out.Header.Set(PeerHeader, r.In.RemoteAddr)
	}}
	// net/http sends the body of a CONNECT without framing, so the app could read it as a request
	// of its own, with any header. Not every Go version refuses CONNECT in ReverseProxy.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			http.Error(w, "this proxy takes no CONNECT", http.StatusMethodNotAllowed)
			return
		}
		proxy.ServeHTTP(w, r)
	}), nil
}

// NewServer serves HTTP/2 without TLS, and HTTP/1.1 for a client that has no HTTP/2.
func NewServer(handler http.Handler) *http.Server {
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	return &http.Server{Handler: handler, Protocols: protocols}
}

// Listen makes ep accept byte streams and hands them out as a net.Listener. A peer for which
// allow returns true is granted Capability when it connects without it. The listener takes
// every session of ep: a session that asks for no stream is closed. Close the listener, as
// Server.Close does, before ep: the accept loop goes on until then.
func Listen(ep *tendril.Endpoint, allow func(peerID string) bool) (net.Listener, error) {
	accept := true
	if err := ep.ConfigureRoutes(tendril.RouteConfig{AcceptStreams: &accept}); err != nil {
		return nil, err
	}
	l := &listener{conns: make(chan net.Conn), done: make(chan struct{})}
	go l.run(ep, allow)
	return l, nil
}

type listener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func (l *listener) run(ep *tendril.Endpoint, allow func(string) bool) {
	for {
		select {
		case <-l.done:
			return
		default:
		}
		session, err := ep.AcceptSession(1000)
		if err != nil { // nothing arrived, or a peer is over its limit
			time.Sleep(10 * time.Millisecond)
			continue
		}
		go l.open(session, allow)
	}
}

func (l *listener) open(session *tendril.Session, allow func(string) bool) {
	stream, err := openGranted(session, allow)
	if err != nil {
		log.Printf("session refused: %v", err)
		_ = session.Close()
		return
	}
	// The session is not closed here or later: its stream ends it.
	select {
	case l.conns <- stream:
	case <-l.done:
		_ = stream.Close()
	}
}

// openGranted grants if the policy says so, then opens the stream behind the capability.
func openGranted(session *tendril.Session, allow func(string) bool) (*tendril.Stream, error) {
	peer, err := session.PeerID()
	if err != nil {
		return nil, err
	}
	granted, err := session.Authorize(Capability)
	if err != nil {
		return nil, err
	}
	if !granted && allow(peer) {
		// The end of the grant ends the session, and every request that is open on it.
		if _, err := session.Grant([]string{Capability}, 24*3600); err != nil {
			return nil, err
		}
	}
	// Both sides get "stream_denied" without the capability, and a revoke or an expired grant
	// ends an open stream.
	required := Capability
	return session.OpenStream(context.Background(), &tendril.StreamOptions{
		RequiredCap: &required,
		// net/http closes a connection while it holds locks.
		BackgroundClose: true,
	})
}

func (l *listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *listener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *listener) Addr() net.Addr { return &net.UnixAddr{Name: "tendril"} }

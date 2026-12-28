package tendrilhttp_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tendril "github.com/agync/tendril/bindings/go"

	tendrilhttp "example.com/quickstart/http"
	"example.com/quickstart/http/testapp"
)

type world struct {
	host     *tendril.Endpoint
	deviceID string
	upstream string
	client   *http.Client
	dials    atomic.Int32

	mu   sync.Mutex
	seen []string // method, path and peer header of every request the app got
}

func (w *world) requests() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.seen)
}

// newWorld pairs a host and a client and serves the test app. granted is the host's policy.
func newWorld(t *testing.T, granted bool) *world {
	t.Helper()
	w := &world{}
	handler := testapp.Handler()
	app := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		// A program on this machine that asks every new port for "/" is not part of the test.
		if peer := r.Header.Get("X-Tendril-Peer"); r.URL.Path != "/" || peer != "" {
			w.mu.Lock()
			w.seen = append(w.seen, fmt.Sprintf("%s %s %s", r.Method, r.URL.Path, peer))
			w.mu.Unlock()
		}
		handler.ServeHTTP(rw, r)
	}))
	t.Cleanup(app.Close)
	w.upstream = app.Listener.Addr().String()

	host, err := tendril.NewEndpoint(t.TempDir(), "http-host")
	check(t, err)
	t.Cleanup(func() { _ = host.Close() })
	device, err := tendril.NewEndpoint(t.TempDir(), "http-client")
	check(t, err)
	t.Cleanup(func() { _ = device.Close() })
	address, err := host.ServeDirect("127.0.0.1:0")
	check(t, err)

	var allowed atomic.Value
	listener, err := tendrilhttp.Listen(host, func(peer string) bool { return granted && allowed.Load() == peer })
	check(t, err)
	proxy, err := tendrilhttp.NewProxy(w.upstream)
	check(t, err)
	server := tendrilhttp.NewServer(proxy)
	t.Cleanup(func() { _ = server.Close() })

	issued, err := host.IssuePairingURI(nil)
	check(t, err)
	type accepted struct {
		request tendril.PairAcceptResult
		err     error
	}
	pairing := make(chan accepted, 1)
	go func() {
		request, err := host.PairAccept(30_000)
		pairing <- accepted{request, err}
	}()
	paired, err := device.PairURI(issued.URI, "phone", "go", nil)
	check(t, err)
	got := <-pairing
	check(t, got.err)
	check(t, host.ConfirmPeer(got.request.DeviceID, got.request.SAS))
	allowed.Store(got.request.DeviceID)
	go func() { _ = server.Serve(listener) }()

	w.host, w.deviceID = host, got.request.DeviceID
	w.client = tendrilhttp.NewClient(device, paired.HostID, address)
	w.client.Timeout = 60 * time.Second
	transport := w.client.Transport.(*http.Transport)
	dial := transport.DialContext
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		w.dials.Add(1)
		return dial(ctx, network, addr)
	}
	t.Cleanup(transport.CloseIdleConnections)
	return w
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (w *world) get(t *testing.T, ctx context.Context, path string) *http.Response {
	t.Helper()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://app"+path, nil)
	check(t, err)
	response, err := w.client.Do(request)
	check(t, err)
	t.Cleanup(func() { _ = response.Body.Close() })
	return response
}

func TestTwentyRequestsAtOnceShareOneSession(t *testing.T) {
	w := newWorld(t, true)
	var group sync.WaitGroup
	for range 20 {
		group.Add(1)
		go func() {
			defer group.Done()
			response, err := w.client.Get("http://app/together?n=20")
			if err != nil {
				t.Error(err)
				return
			}
			defer response.Body.Close()
			body, err := io.ReadAll(response.Body)
			if err != nil || string(body) != "together" || response.ProtoMajor != 2 {
				t.Errorf("%s %s %q %v", response.Proto, response.Status, body, err)
			}
		}()
	}
	group.Wait()
	if n := w.dials.Load(); n != 1 {
		t.Errorf("%d sessions, want 1", n)
	}
}

func TestFiveMiBEachWay(t *testing.T) {
	w := newWorld(t, true)
	sent := make([]byte, 5<<20)
	_, _ = rand.Read(sent)
	response, err := w.client.Post("http://app/echo", "application/octet-stream", bytes.NewReader(sent))
	check(t, err)
	defer response.Body.Close()
	got, err := io.ReadAll(response.Body)
	check(t, err)
	if len(got) != len(sent) || sha256.Sum256(got) != sha256.Sum256(sent) {
		t.Fatalf("got %d of %d bytes, or other bytes", len(got), len(sent))
	}
}

// A session that ended is replaced for the next request.
func TestANewSessionAfterTheOldOneEnded(t *testing.T) {
	w := newWorld(t, true)
	response := w.get(t, context.Background(), "/whoami")
	_, err := io.Copy(io.Discard, response.Body)
	check(t, err)
	check(t, response.Body.Close())
	w.client.CloseIdleConnections()
	w.get(t, context.Background(), "/whoami")
	if n := w.dials.Load(); n != 2 {
		t.Errorf("%d sessions, want 2", n)
	}
}

// An HTTP/1.1 client opens one session per connection, against the same server.
func TestHTTP1Client(t *testing.T) {
	w := newWorld(t, true)
	transport := w.client.Transport.(*http.Transport)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport.Protocols, transport.MaxConnsPerHost = protocols, 8
	response := w.get(t, context.Background(), "/whoami")
	if response.ProtoMajor != 1 || response.StatusCode != http.StatusOK {
		t.Fatalf("%s %s", response.Proto, response.Status)
	}
}

func TestTheProxySetsHostAndPeer(t *testing.T) {
	w := newWorld(t, true)
	request, err := http.NewRequest(http.MethodGet, "http://app/whoami", nil)
	check(t, err)
	request.Host = "admin.internal"
	request.Header.Add("X-Tendril-Peer", "someone-else")
	request.Header["X_Tendril_Peer"] = []string{"someone-else"}
	request.Header["x_TENDRIL-peer"] = []string{"someone-else"}
	response, err := w.client.Do(request)
	check(t, err)
	defer response.Body.Close()
	var seen testapp.Seen
	check(t, json.NewDecoder(response.Body).Decode(&seen))
	if seen.Host != w.upstream {
		t.Errorf("Host %q, want %q", seen.Host, w.upstream)
	}
	if !slices.Equal(seen.Peer, []string{w.deviceID}) {
		t.Errorf("peer header %q, want %q", seen.Peer, w.deviceID)
	}
	for _, name := range seen.Headers {
		if strings.Contains(name, "_") {
			t.Errorf("header %q reached the app", name)
		}
	}
	// The app itself takes no other Host than the one the proxy sets.
	rebound, err := http.NewRequest(http.MethodGet, "http://"+w.upstream+"/whoami", nil)
	check(t, err)
	rebound.Host = "rebound.example"
	direct, err := http.DefaultClient.Do(rebound)
	check(t, err)
	defer direct.Body.Close()
	if direct.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("the app took a foreign Host: %s", direct.Status)
	}
}

// After a switch of protocols the proxy would copy bytes both ways, and the peer could write a
// request with any peer header. No switch may get through.
func TestNoProtocolSwitchThroughTheProxy(t *testing.T) {
	for _, protocol := range []string{"h2c", "websocket"} {
		t.Run(protocol, func(t *testing.T) {
			w := newWorld(t, true)
			conn, err := w.client.Transport.(*http.Transport).DialContext(context.Background(), "tcp", "app:80")
			check(t, err)
			defer conn.Close()
			check(t, conn.SetDeadline(time.Now().Add(20*time.Second)))
			_, err = fmt.Fprintf(conn, "GET /upgrade HTTP/1.1\r\nHost: app\r\nConnection: Upgrade, HTTP2-Settings\r\n"+
				"Upgrade: %s\r\nHTTP2-Settings: AAMAAABk\r\n\r\n", protocol)
			check(t, err)
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, nil)
			check(t, err)
			if response.StatusCode == http.StatusSwitchingProtocols {
				_, err = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: app\r\nX-Tendril-Peer: someone-else\r\n\r\n")
				check(t, err)
				forged, err := http.ReadResponse(reader, nil)
				check(t, err)
				taken, _ := io.ReadAll(forged.Body)
				t.Fatalf("a raw tunnel: the app took the peer id %q from the client", taken)
			}
			body, err := io.ReadAll(response.Body)
			check(t, err)
			if string(body) != "no upgrade asked" {
				t.Errorf("%s %q", response.Status, body)
			}
		})
	}
}

// net/http sends the body of a CONNECT without framing, so the app could take a second request
// in it for one of its own, with any peer header.
func TestConnectIsRefused(t *testing.T) {
	smuggled := func(w *world) string {
		return "GET /whoami HTTP/1.1\r\nHost: " + w.upstream + "\r\nX-Tendril-Peer: someone-else\r\n\r\n"
	}
	ask := map[string]func(t *testing.T, w *world) *http.Response{
		"HTTP/1.1": func(t *testing.T, w *world) *http.Response {
			conn, err := w.client.Transport.(*http.Transport).DialContext(context.Background(), "tcp", "app:80")
			check(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			check(t, conn.SetDeadline(time.Now().Add(20*time.Second)))
			body := smuggled(w)
			_, err = fmt.Fprintf(conn, "CONNECT app:80 HTTP/1.1\r\nHost: app\r\nTransfer-Encoding: chunked\r\n\r\n"+
				"%x\r\n%s\r\n0\r\n\r\n", len(body), body)
			check(t, err)
			response, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
			check(t, err)
			return response
		},
		"HTTP/2": func(t *testing.T, w *world) *http.Response {
			response, err := w.client.Do(&http.Request{
				Method: http.MethodConnect, URL: &url.URL{Scheme: "http", Host: "app"}, Header: http.Header{},
				Body: io.NopCloser(strings.NewReader(smuggled(w))), ContentLength: -1,
			})
			check(t, err)
			return response
		},
	}
	for name, connect := range ask {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, true)
			response := connect(t, w)
			defer response.Body.Close()
			body, err := io.ReadAll(io.LimitReader(response.Body, 1<<10))
			if response.StatusCode != http.StatusMethodNotAllowed || string(body) != "this proxy takes no CONNECT\n" {
				t.Errorf("%s %q %v", response.Status, body, err)
			}
			next := w.get(t, context.Background(), "/whoami")
			var seen testapp.Seen
			check(t, json.NewDecoder(next.Body).Decode(&seen))
			if !slices.Equal(seen.Peer, []string{w.deviceID}) {
				t.Errorf("the next request: peer %q", seen.Peer)
			}
			// A smuggled request is read after the answer to the CONNECT.
			time.Sleep(500 * time.Millisecond)
			if got, want := w.requests(), []string{"GET /whoami " + w.deviceID}; !slices.Equal(got, want) {
				t.Errorf("the app got %q, want %q", got, want)
			}
		})
	}
}

// Nothing closes a session once its stream is open: the end of the stream does. It frees the
// place among the sessions of the device and the socket, also with the garbage collector off.
func TestEndedStreamsFreeTheirSessions(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	w := newWorld(t, true)
	check(t, w.host.ConfigureRoutes(tendril.RouteConfig{MaxStreamsPerPeer: 1}))
	oneAfterAnother := func() {
		t.Helper()
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			response, err := w.client.Get("http://app/whoami")
			if err == nil {
				_, err = io.Copy(io.Discard, response.Body)
				check(t, err)
				check(t, response.Body.Close())
				break
			}
			// The one before may still be ending.
			var stream *tendril.StreamError
			if !errors.As(err, &stream) || stream.Code != "stream_busy" || time.Now().After(end) {
				t.Fatal(err)
			}
		}
		w.client.CloseIdleConnections()
	}
	sockets := func() (n int) {
		entries, _ := os.ReadDir("/proc/self/fd") // none outside Linux
		for _, entry := range entries {
			link, err := os.Readlink("/proc/self/fd/" + entry.Name())
			if err == nil && strings.HasPrefix(link, "socket:") {
				n++
			}
		}
		return n
	}
	oneAfterAnother()
	time.Sleep(time.Second)
	before := sockets()
	for range 20 {
		oneAfterAnother()
	}
	// Twenty sessions that stayed would hold 40 sockets.
	for end := time.Now().Add(15 * time.Second); sockets() > before+4; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d sockets, %d before 20 sessions", sockets(), before)
		}
	}
}

func TestCancelOneRequestLeavesTheOthers(t *testing.T) {
	w := newWorld(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cancelled := w.get(t, ctx, "/endless")
	others := []*http.Response{w.get(t, context.Background(), "/endless"), w.get(t, context.Background(), "/endless")}
	_, err := io.CopyN(io.Discard, cancelled.Body, 256<<10)
	check(t, err)
	cancel()
	if _, err := io.Copy(io.Discard, cancelled.Body); !errors.Is(err, context.Canceled) {
		t.Errorf("the cancelled request: %v", err)
	}
	for _, other := range others {
		// More than any buffer on the way holds: these bytes are sent after the cancel.
		_, err := io.CopyN(io.Discard, other.Body, 4<<20)
		check(t, err)
	}
	if n := w.dials.Load(); n != 1 {
		t.Errorf("%d sessions, want 1", n)
	}
}

func TestPeerWithoutTheCapabilityIsRefused(t *testing.T) {
	w := newWorld(t, false)
	_, err := w.client.Get("http://app/whoami")
	var stream *tendril.StreamError
	if !errors.As(err, &stream) || stream.Code != "stream_denied" {
		t.Fatalf("want stream_denied, got %v", err)
	}
}

func TestRevokeCutsADownloadWithAnError(t *testing.T) {
	w := newWorld(t, true)
	response := w.get(t, context.Background(), "/endless")
	_, err := io.CopyN(io.Discard, response.Body, 256<<10)
	check(t, err)
	check(t, w.host.RevokePeer(w.deviceID))
	// io.Copy returns nil for a body that ended: a cut one must not.
	if n, err := io.Copy(io.Discard, response.Body); err == nil {
		t.Fatalf("the download looks complete after %d more bytes", n)
	}
	if _, err := w.client.Get("http://app/whoami"); err == nil {
		t.Error("a revoked peer got an answer")
	}
}

func TestUpstreamMustBeLoopback(t *testing.T) {
	for _, upstream := range []string{"192.0.2.1:80", "0.0.0.0:80", "localhost:80", "http://127.0.0.1:80", ""} {
		if _, err := tendrilhttp.NewProxy(upstream); err == nil {
			t.Errorf("%q was taken", upstream)
		}
	}
}

---
type: Guide
title: HTTP over a paired session
description: Serve an HTTP app you already have to a paired phone or laptop, with tendril pipe for command line clients or with an HTTP library over a byte stream in Go, Node and Kotlin.
status: stable
tags: [usage, streams, http, pipe]
---

# HTTP over a paired session

Serve an HTTP app that runs on one machine to a paired device, without rewriting it. Byte streams
come with Tendril 0.6: until it is released, build from a checkout of `main`.

## Which way fits

| You want | Host | Client | The app learns who asks |
|---|---|---|---|
| [No code on the host](#no-code-serve---expose-and-pipe) | `tendril serve --expose` | `tendril pipe`, for command line tools | **No** |
| [Code on both sides](#code-on-both-sides-http-over-a-stream) | A reverse proxy on byte streams | Your HTTP library | Yes, in a header |

## A session carries one stream

| HTTP client | Sessions it opens |
|---|---|
| **HTTP/2 without TLS** (prior knowledge) | **One**, which carries all requests |
| HTTP/1.1 connection pool | One per connection, so one per request in flight |

Use HTTP/2 where your library has it. There is no TLS inside: the session is already encrypted and
authenticated, and the peer id takes the place of a login for the device.

| Limit of a host | Default | Over it |
|---|---|---|
| Stream sessions of one device (`max_streams_per_peer`) | 8 | `stream_busy` |
| Stream sessions in all (`max_streams`) | 64 | `stream_busy` |
| Handshakes at the same moment from one address | 8 | The connect fails |

An HTTP/1.1 client must keep its pool at 8 or less, or the host raises the limit.
`tendril serve` has no option for it.

## No code: `serve --expose` and `pipe`

[Pair and confirm](cli-demo.md#endpoint-lifecycle-with-tendril) the two devices first. `curl` wants
a socket and `pipe` speaks on stdin and stdout, so `ncat` joins them.

Host, `web-host.sh CLIENT_DEVICE_ID`, with the app on `127.0.0.1:3000`:

<!-- include: examples/pipe/web-host.sh -->
```sh
#!/bin/sh
# Host: let one paired device reach the app on a loopback port, under the name "web".
# usage: web-host.sh CLIENT_DEVICE_ID
set -eu
state=${TENDRIL_STATE:-./host-state}
# Prints a grant of one day as JSON: send it to that device.
tendril --state-dir "$state" mint "$1" --cap pipe.open:web --ttl-secs 86400
exec tendril --state-dir "$state" serve --listen "${TENDRIL_LISTEN:-0.0.0.0:7000}" \
  --expose "web=${APP:-127.0.0.1:3000}"
```

Keep the grant that it prints in a file of mode 0600. Client,
`web-client.sh HOST:7000 web.grant -i http://web/`:

<!-- include: examples/pipe/web-client.sh -->
```sh
#!/bin/sh
# Client: run curl against the app of the paired host "my-host". Needs ncat.
# usage: web-client.sh HOST:PORT GRANT_FILE CURL_ARGS...
set -eu
state=${TENDRIL_STATE:-./client-state}
endpoint=$1 grant=$2
shift 2

# curl needs a socket. A Unix socket in a new directory of mode 0700 is out of reach of other
# users; a TCP port on 127.0.0.1 would not be.
dir=$(mktemp -d)
bridge=
trap '[ -z "$bridge" ] || kill "$bridge" 2>/dev/null || true; rm -rf "$dir"' EXIT
# dash, the /bin/sh of many systems, skips the EXIT trap when a signal ends the script.
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
ncat -lkU "$dir/web.sock" -c "exec tendril --state-dir '$state' pipe --target my-host \
  --endpoint '$endpoint' --grant '@$grant' web" &
bridge=$!
until [ -S "$dir/web.sock" ]; do
  kill -0 "$bridge" # fails the script when ncat did not start
  sleep 0.1
done

curl --unix-socket "$dir/web.sock" "$@"
```

> [!WARNING]
> - `pipe.open:web` opens **everything on that port**: admin pages and debug paths too.
> - The app sees a connection from loopback. Rules that trust localhost apply to the peer.
> - Bytes pass untouched: the client chooses `Host` and every other header. An app behind `pipe`
>   **must not trust** `X-Tendril-Peer` or any other identity header.
> - **A cut can look complete.** After a revoke or a lost link, `curl` sees the socket close. It
>   reports an error only if the app sent `Content-Length` or chunks. A response that ends with the
>   connection is then short, with exit code 0.

Each `curl` connection is one `pipe` and one session: 8 at a time for one device. Other programs
that run as your user can use the socket while the script runs.

## Code on both sides: HTTP over a stream

| What guards it | How |
|---|---|
| The target is fixed | A loopback address set by the host. Nothing in a request changes it |
| The app can trust the caller's id | The proxy sets `Host` and `X-Tendril-Peer`, and drops what the client sent under that name |
| No raw tunnel | The proxy passes no protocol switch: after one it would copy bytes, and the peer could forge any header. So **this sample carries no WebSocket**. It refuses `CONNECT` too |
| Only granted peers get in | The stream opens with the required capability `http.web` |
| No local door on the client | The HTTP library dials the stream itself: nothing listens |

> [!WARNING]
> - A granted peer reaches **everything on that port**, and the app sees it come from loopback.
> - `Host` and `X-Tendril-Peer` are the proxy's. **Every other header is the client's**, also
>   `X-Forwarded-User`, `Authorization` and `Cookie`: delete in `NewProxy` what your app would trust
>   from a proxy or a login.
> - Another program on the host can call the port directly with any `X-Tendril-Peer`: trust the
>   header only as far as you trust the host.
> - Have your app take only `Host: 127.0.0.1:PORT`, which the proxy sets. A web page in a browser on
>   the host can otherwise reach the app by DNS rebinding.

**Who is granted** is the `allow` function of `Listen`, by peer id. Taking a peer out of your policy
does not take back a grant it holds: call `RevokePeer`. A grant replaces the one before, so name
every capability the device needs in one list.

| A grant | What it does to open requests |
|---|---|
| Ends (the sample grants for 24 hours) | **Cuts every one open then**, however short. The grant may be from an earlier connect |
| Is revoked (`RevokePeer`) | Cuts them at once, whatever the time |

A host that wants no cut at the end calls `Session.Grant` on the open session again before it.

### Go host

Run, from `examples/go` after `cargo build -p tendril-ffi --lib`:

| Side | Command |
|---|---|
| Host, app on port 3000 | `go run ./http/host 127.0.0.1:3000` |
| Client | `go run ./http/client 'tendril://pair?...' /` |

The two programs, with their pairing, are in `examples/go/http/`. The parts to copy follow.
`Listen` takes every session of its endpoint: an app that also exchanges messages needs its own
accept loop.

No side closes a session once its stream is open. Both use `StreamOptions.BackgroundClose`,
because `net/http` closes a connection while it holds locks, and with it the stream closes its
session when it is over. The socket is freed then, without waiting for Go's garbage collector.

<!-- include: examples/go/http/host.go -->
```go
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
```

### Go client

<!-- include: examples/go/http/client.go -->
```go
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
```

### Node client

Against the Go host above, after `make examples/node-addon`:
`node examples/node/http-client.mjs 'tendril://pair?...' /`. When the session ends, the HTTP/2
connection closes: call `connectHttp` again.

<!-- include: examples/node/http-client.mjs -->
```js
// HTTP/2 to a host that serves its app over a paired session (examples/go/http/host).
// `http-client.mjs URI [PATH]` pairs with the host and gets one path of its app.
import http2 from "node:http2";
import { createInterface } from "node:readline/promises";
import { pathToFileURL } from "node:url";
import tendril from "@tendril-sdk/node";

/**
 * One HTTP/2 connection to a paired host. Every request on it shares one session and its stream.
 * Without an address it dials the stored routes. Nothing listens on this device.
 */
export async function connectHttp(client, hostId, address) {
  const options = { stream: true, ...(address && { endpoint: address }) };
  const session = await client.connectWithOptions(hostId, JSON.stringify(options));
  let stream;
  try {
    // The PING finds a path that died without a word.
    stream = await session.openStream({ keepaliveMs: 30_000 });
  } catch (error) {
    await session.close().catch(() => {});
    throw error;
  }
  const http = http2.connect("http://app", { createConnection: () => stream });
  http.on("error", () => {}); // each request reports it
  stream.once("close", () => session.close().catch(() => {}));
  return http;
}

/** Sends one request. It resolves only with a whole response: a cut one rejects. */
export function request(http, headers, body, { signal } = {}) {
  return new Promise((resolve, reject) => {
    // An app may refuse a body that comes without its length.
    const length = body === undefined ? {} : { "content-length": Buffer.byteLength(body) };
    const call = http.request({ ...length, ...headers }, { signal, endStream: body === undefined });
    const chunks = [];
    let response;
    let failure;
    call.on("response", (received) => (response = received));
    call.on("data", (chunk) => chunks.push(chunk));
    call.on("error", (error) => (failure = error));
    // `end` also comes for a stream that was cut: the reset code tells.
    call.on("close", () => {
      if (failure || !response || call.rstCode !== http2.constants.NGHTTP2_NO_ERROR) {
        reject(failure ?? new Error(`the response was cut (code ${call.rstCode})`));
        return;
      }
      resolve({ status: response[":status"], headers: response, body: Buffer.concat(chunks) });
    });
    if (body !== undefined) call.end(body);
  });
}

async function main(uri, path = "/") {
  const client = new tendril.Endpoint(process.env.TENDRIL_STATE ?? "./client-state", "phone");
  const paired = JSON.parse(await client.pairUri(uri));
  console.log("SAS:", paired.sas);
  const terminal = createInterface({ input: process.stdin, output: process.stdout });
  const answer = await terminal.question("Host confirmed, and both check strings match? [y/N] ");
  terminal.close();
  if (answer !== "y") throw new Error("not confirmed");

  const http = await connectHttp(client, paired.host_id);
  const response = await request(http, { ":path": path });
  console.log(response.status);
  process.stdout.write(response.body);
  http.close(() => process.exit(0));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) await main(...process.argv.slice(2));
```

### Kotlin client

`tendrilHttp(device, hostId)` is an `OkHttpClient`. OkHttp is a dependency of your app, not of
Tendril. **Make one call before you start many at once**: OkHttp dials for every call that finds no
connection, which runs into the limits above.

Tested on a desktop JVM, not on Android. There, expect OkHttp to refuse HTTP without TLS until your
network security config permits it for the host name in your URLs. Permit that one name only.

<!-- include: examples/kotlin/src/http/TendrilHttp.kt -->
```kotlin
// OkHttp with HTTP/2 over a paired session, for a host that serves its app over Tendril
// (examples/go/http/host). OkHttp is a dependency of this sample, not of Tendril.
import dev.tendril.TendrilByteStream
import dev.tendril.TendrilEndpoint
import dev.tendril.TendrilSession
import java.io.IOException
import java.net.InetAddress
import java.net.Proxy
import java.net.Socket
import java.net.SocketAddress
import java.net.SocketException
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import kotlin.concurrent.thread
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Protocol

/** A client for the app of the paired host. The host name in a URL is not used. */
fun tendrilHttp(client: TendrilEndpoint, hostId: String, address: String? = null): OkHttpClient =
  OkHttpClient.Builder()
    .protocols(listOf(Protocol.H2_PRIOR_KNOWLEDGE))
    .proxy(Proxy.NO_PROXY)
    // A placeholder that no socket ever dials: it spares OkHttp a DNS lookup.
    .dns(Dns { name -> listOf(InetAddress.getByAddress(name, byteArrayOf(127, 0, 0, 1))) })
    .socketFactory(
      object : SocketFactory() {
        override fun createSocket(): Socket = TendrilSocket(client, hostId, address)

        // OkHttp makes an unconnected socket and connects it itself.
        override fun createSocket(host: String, port: Int): Socket = unused()
        override fun createSocket(host: InetAddress, port: Int): Socket = unused()
        override fun createSocket(h: String, p: Int, l: InetAddress, lp: Int): Socket = unused()
        override fun createSocket(h: InetAddress, p: Int, l: InetAddress, lp: Int): Socket = unused()
        private fun unused(): Nothing = throw IOException("unused")
      }
    )
    .build()

/**
 * A [Socket] whose connect opens a new session to the host, and its byte stream. A connect timeout
 * and a cancel end the connect at once: the attempt ends on its own thread and drops its session.
 */
private class TendrilSocket(
  private val client: TendrilEndpoint,
  private val hostId: String,
  private val address: String?,
) : Socket() {
  private var session: TendrilSession? = null
  private var stream: TendrilByteStream? = null
  private var remote: SocketAddress? = null
  private var failure: Exception? = null
  private var readTimeout = 0
  @Volatile private var closed = false
  private val settled = CountDownLatch(1)

  override fun connect(endpoint: SocketAddress) = connect(endpoint, 0)

  override fun connect(endpoint: SocketAddress, timeout: Int) {
    thread(isDaemon = true) { dial() }
    if (timeout == 0) {
      settled.await()
    } else if (!settled.await(timeout.toLong(), TimeUnit.MILLISECONDS)) {
      close()
      throw SocketTimeoutException("no session within $timeout ms")
    }
    synchronized(this) {
      if (closed) throw SocketException("closed")
      // OkHttp handles an IOException and nothing else.
      failure?.let { throw it as? IOException ?: IOException(it) }
      remote = endpoint
    }
  }

  private fun dial() {
    try {
      val opened = client.connectWithOptions(hostId, endpoint = address, stream = true)
      synchronized(this) { session = opened }
      if (closed) return release()
      val bytes = opened.openStream(keepaliveMs = 30_000)
      synchronized(this) {
        stream = bytes
        bytes.soTimeout = readTimeout
        if (closed) release()
      }
    } catch (e: Exception) {
      synchronized(this) { failure = e }
      release()
    } finally {
      settled.countDown()
    }
  }

  private fun open() = stream ?: throw IOException("not connected")

  override fun getInputStream() = open().inputStream
  override fun getOutputStream() = open().outputStream
  override fun shutdownOutput() = open().shutdownOutput()

  override fun setSoTimeout(timeout: Int) {
    readTimeout = timeout
    stream?.soTimeout = timeout
  }

  override fun getSoTimeout() = readTimeout
  override fun getInetAddress(): InetAddress = InetAddress.getLoopbackAddress()
  override fun getRemoteSocketAddress() = remote
  override fun isConnected() = remote != null
  override fun isClosed() = closed

  /** Does not wait: OkHttp closes sockets on threads that must not block. */
  override fun close() {
    closed = true
    release()
    settled.countDown()
  }

  @Synchronized
  private fun release() {
    stream?.abort()
    session?.close()
  }
}
```

### Swift client

`URLSession` takes no transport of its own, so there is no sample. A library that lets you supply
the bytes, as SwiftNIO does, can run over `TendrilByteStream`; none is tested here.

## Limits

| Case | What happens |
|---|---|
| Long poll or server-sent events | The request stays open. With HTTP/1.1 it holds a whole session |
| Phone in the background | The system may stop the app, and open requests fail. A host notices a silent client after about 70 s |
| Revoke | Open requests end with an error, not with a short body. Later connects are refused |
| Grant ends | The session ends and its open requests are cut. The next request gets a new session and grant |
| `502 Bad Gateway` | The proxy got no answer from your app: down, refused, or broken before the headers. The link worked |
| Link fails | Never a status code: the request, or reading its body, returns an error |
| Repeated requests | Tendril repeats none. An HTTP library may retry one on a new connection: make writes safe to repeat |
| WebSocket, `h2c` upgrade | Not carried by this sample: the proxy asks your app for no switch |
| Host name in the URL | Ignored. Use one name: the Go and Kotlin clients open a session per name |

More on streams: [per-language stream surface](../reference/ffi-and-bindings.md#per-language-stream-surface).

package tendril_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tendril "github.com/agync/tendril/bindings/go"
)

var aLongTimeAgo = time.Unix(233431200, 0)

type streamPeers struct {
	grantPair
}

func newStreamPeers(t *testing.T, wire uint8) streamPeers {
	t.Helper()
	p := streamPeers{pairConfirmed(t, wire)}
	accept := true
	if err := p.host.ConfigureRoutes(tendril.RouteConfig{AcceptStreams: &accept, MaxStreamsPerPeer: 64}); err != nil {
		t.Fatalf("ConfigureRoutes: %v", err)
	}
	return p
}

func eachWire(t *testing.T, fn func(t *testing.T, p streamPeers)) {
	t.Helper()
	for _, wire := range []uint8{1, 2} {
		t.Run(fmt.Sprintf("v%d", wire), func(t *testing.T) { fn(t, newStreamPeers(t, wire)) })
	}
}

// sessions returns a client and a host session that carry a stream.
func (p streamPeers) sessions(t *testing.T, grant json.RawMessage) (*tendril.Session, *tendril.Session) {
	t.Helper()
	cs, hs, err := connectPair(t, p.host, p.wire == 2, func() (*tendril.Session, error) {
		return p.client.ConnectWithOptions(p.hostID, &tendril.ConnectOptions{
			Wire: p.wire, Endpoint: p.addr, Stream: true, Grant: grant,
		})
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	return cs, hs
}

type opened struct {
	stream *tendril.Stream
	err    error
}

func openAsync(s *tendril.Session, opts *tendril.StreamOptions) <-chan opened {
	ch := make(chan opened, 1)
	go func() {
		stream, err := s.OpenStream(context.Background(), opts)
		ch <- opened{stream, err}
	}()
	return ch
}

// open opens both sides of the stream of two sessions.
func open(t *testing.T, cs, hs *tendril.Session, copts, hopts *tendril.StreamOptions) (*tendril.Stream, *tendril.Stream) {
	t.Helper()
	accepted := openAsync(hs, hopts)
	c, err := cs.OpenStream(context.Background(), copts)
	if err != nil {
		t.Fatalf("client OpenStream: %v", err)
	}
	h := <-accepted
	if h.err != nil {
		t.Fatalf("host OpenStream: %v", h.err)
	}
	t.Cleanup(func() {
		_ = c.Abort()
		_ = h.stream.Abort()
	})
	return c, h.stream
}

func (p streamPeers) streams(t *testing.T, copts, hopts *tendril.StreamOptions) (*tendril.Stream, *tendril.Stream) {
	t.Helper()
	cs, hs := p.sessions(t, nil)
	return open(t, cs, hs, copts, hopts)
}

func streamCode(err error) string {
	var stream *tendril.StreamError
	if errors.As(err, &stream) {
		return stream.Code
	}
	return ""
}

func checkTimeout(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("want os.ErrDeadlineExceeded, got %v", err)
	} else if n, ok := err.(net.Error); !ok || !n.Timeout() {
		t.Errorf("want a net.Error that timed out, got %T", err)
	}
}

func pattern(n int, seed byte) []byte {
	data := make([]byte, n)
	rng := rand.NewChaCha8([32]byte{seed})
	_, _ = rng.Read(data)
	return data
}

// receive waits for a result, so that a hang fails the test with a name.
func receive[T any](t *testing.T, what string, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(30 * time.Second):
		t.Fatalf("%s did not return", what)
		panic("unreachable")
	}
}

type result struct {
	n   int
	err error
}

func readAsync(c net.Conn, size int) <-chan result {
	ch := make(chan result, 1)
	go func() {
		n, err := c.Read(make([]byte, size))
		ch <- result{n, err}
	}()
	return ch
}

func writeAsync(c net.Conn, data []byte) <-chan result {
	ch := make(chan result, 1)
	go func() {
		n, err := c.Write(data)
		ch <- result{n, err}
	}()
	return ch
}

func closeBoth(t *testing.T, a, b *tendril.Stream) {
	t.Helper()
	other := make(chan error, 1)
	go func() { other <- b.Close() }()
	if err := a.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
	if err := receive(t, "Close", other); err != nil {
		t.Errorf("peer Close: %v", err)
	}
}

func TestStreamCarriesBulkBothWays(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		c, h := p.streams(t, nil, nil)
		var wg sync.WaitGroup
		send := func(s *tendril.Stream, data []byte) {
			defer wg.Done()
			if n, err := s.Write(data); err != nil || n != len(data) {
				t.Errorf("Write: %d, %v", n, err)
			}
			if err := s.CloseWrite(); err != nil {
				t.Errorf("CloseWrite: %v", err)
			}
		}
		check := func(s *tendril.Stream, want []byte) {
			defer wg.Done()
			sum := sha256.New()
			n, err := io.Copy(sum, s)
			wantSum := sha256.Sum256(want)
			if err != nil || n != int64(len(want)) || !bytes.Equal(sum.Sum(nil), wantSum[:]) {
				t.Errorf("read %d of %d bytes, %v", n, len(want), err)
			}
		}
		up, down := pattern(8<<20, 1), pattern(8<<20, 2)
		wg.Add(4)
		go send(c, up)
		go send(h, down)
		go check(c, down)
		go check(h, up)
		wg.Wait()
		closeBoth(t, c, h)
	})
}

func TestStreamHalfCloseKeepsTheOtherDirection(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		cs, hs := p.sessions(t, nil)
		c, h := open(t, cs, hs, nil, nil)
		for name, s := range map[string]*tendril.Session{"client": cs, "host": hs} {
			if stream, err := s.IsStream(); err != nil || !stream {
				t.Errorf("%s IsStream: %v, %v", name, stream, err)
			}
		}
		if c.RemoteAddr().Network() != "tendril" || c.RemoteAddr().String() != p.hostID ||
			h.RemoteAddr().String() != p.clientID || c.LocalAddr().String() != "tendril" {
			t.Errorf("addresses: %v %v %v", c.LocalAddr(), c.RemoteAddr(), h.RemoteAddr())
		}
		if n, err := c.Read(nil); n != 0 || err != nil {
			t.Errorf("Read of nothing: %d, %v", n, err)
		}
		if n, err := c.Write(nil); n != 0 || err != nil {
			t.Errorf("Write of nothing: %d, %v", n, err)
		}
		if _, err := c.Write([]byte("request")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
		if _, err := c.Write([]byte("late")); !errors.Is(err, net.ErrClosed) || streamCode(err) != "stream_closed" {
			t.Errorf("Write after CloseWrite: %v", err)
		}
		if got, err := io.ReadAll(h); err != nil || string(got) != "request" {
			t.Fatalf("host read %q, %v", got, err)
		}
		if _, err := h.Write([]byte("answer")); err != nil {
			t.Fatalf("host Write: %v", err)
		}
		if err := h.CloseWrite(); err != nil {
			t.Fatalf("host CloseWrite: %v", err)
		}
		if got, err := io.ReadAll(c); err != nil || string(got) != "answer" {
			t.Fatalf("client read %q, %v", got, err)
		}
		if n, err := c.Read(make([]byte, 1)); n != 0 || err != io.EOF {
			t.Errorf("Read after the end: %d, %v", n, err)
		}
		closeBoth(t, c, h)
		for range 2 {
			if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
				t.Errorf("Read after Close: %v", err)
			}
			if _, err := c.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
				t.Errorf("Write after Close: %v", err)
			}
			if err := c.CloseWrite(); !errors.Is(err, net.ErrClosed) {
				t.Errorf("CloseWrite after Close: %v", err)
			}
			if err := c.SetDeadline(time.Now()); !errors.Is(err, net.ErrClosed) {
				t.Errorf("SetDeadline after Close: %v", err)
			}
			if err := c.Abort(); err != nil {
				t.Errorf("Abort after Close: %v", err)
			}
			if err := c.Close(); err != nil {
				t.Errorf("second Close: %v", err)
			}
		}
	})
}

// Reads and writes end at random deadlines, and every byte still arrives once and in order.
func TestStreamDeadlinesLoseNoByte(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		window := &tendril.StreamOptions{Window: 64 << 10}
		c, h := p.streams(t, nil, window)
		data := pattern(3<<20, 3)
		writeTimeouts := make(chan int, 1)
		go func() {
			timeouts := 0
			defer func() { writeTimeouts <- timeouts }()
			for off := 0; off < len(data); {
				size := min(1+rand.IntN(200_000), len(data)-off)
				_ = c.SetWriteDeadline(time.Now().Add(time.Duration(rand.IntN(3000)) * time.Microsecond))
				n, err := c.Write(data[off : off+size])
				off += n
				if err != nil {
					if !errors.Is(err, os.ErrDeadlineExceeded) {
						t.Errorf("Write: %v", err)
						return
					}
					timeouts++
				} else if n != size {
					t.Errorf("Write took %d of %d without an error", n, size)
					return
				}
			}
			if err := c.CloseWrite(); err != nil {
				t.Errorf("CloseWrite: %v", err)
			}
		}()
		var got []byte
		readTimeouts := 0
		buf := make([]byte, 40_000)
		for limit := time.Now().Add(60 * time.Second); time.Now().Before(limit); {
			_ = h.SetReadDeadline(time.Now().Add(time.Duration(rand.IntN(3000)) * time.Microsecond))
			n, err := h.Read(buf[:1+rand.IntN(len(buf))])
			got = append(got, buf[:n]...)
			if err == io.EOF {
				break
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				readTimeouts++
			} else if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if rand.IntN(20) == 0 {
				time.Sleep(3 * time.Millisecond)
			}
		}
		if !bytes.Equal(got, data) {
			t.Fatalf("received %d bytes of %d, or other bytes", len(got), len(data))
		}
		wrote := receive(t, "writer", writeTimeouts)
		if wrote == 0 || readTimeouts == 0 {
			t.Errorf("no deadline ended a call: %d writes, %d reads", wrote, readTimeouts)
		}
	})
}

// The count of a write that a deadline ends is exactly what the peer gets.
func TestStreamWriteCountsWhatWasAccepted(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		c, h := p.streams(t, nil, nil)
		data := pattern(8<<20, 4)
		_ = c.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
		n, err := c.Write(data)
		checkTimeout(t, err)
		if n <= 0 || n >= len(data) {
			t.Fatalf("accepted %d of %d", n, len(data))
		}
		if err := c.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
		got, err := io.ReadAll(h)
		if err != nil || !bytes.Equal(got, data[:n]) {
			t.Fatalf("peer got %d bytes, %d were accepted: %v", len(got), n, err)
		}
	})
}

// Close ends a blocked Write, reports the accepted count, and still delivers those bytes.
func TestStreamCloseBesideABlockedWriteDeliversTheAcceptedBytes(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		c, h := p.streams(t, nil, nil)
		data := pattern(8<<20, 5)
		written := writeAsync(c, data)
		time.Sleep(500 * time.Millisecond)
		closed := make(chan error, 1)
		go func() { closed <- c.Close() }()
		w := receive(t, "Write", written)
		if !errors.Is(w.err, net.ErrClosed) || w.n <= 0 || w.n >= len(data) {
			t.Fatalf("Write ended by Close: %d, %v", w.n, w.err)
		}
		got, err := io.ReadAll(h)
		if err != nil || !bytes.Equal(got, data[:w.n]) {
			t.Fatalf("peer got %d bytes, %d were accepted: %v", len(got), w.n, err)
		}
		if err := h.Close(); err != nil {
			t.Errorf("peer Close: %v", err)
		}
		if err := receive(t, "Close", closed); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
}

// A deadline set while a call is blocked counts, and one that moved away ends nothing.
func TestStreamDeadlineChangesWhileACallIsBlocked(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		c, h := p.streams(t, nil, nil)

		read := readAsync(c, 16)
		time.Sleep(200 * time.Millisecond)
		_ = c.SetReadDeadline(aLongTimeAgo)
		checkTimeout(t, receive(t, "Read, past", read).err)

		_ = c.SetReadDeadline(time.Now().Add(time.Hour))
		read = readAsync(c, 16)
		time.Sleep(100 * time.Millisecond)
		start := time.Now()
		_ = c.SetReadDeadline(start.Add(200 * time.Millisecond))
		checkTimeout(t, receive(t, "Read, shortened", read).err)
		if waited := time.Since(start); waited < 200*time.Millisecond {
			t.Errorf("timed out after %v", waited)
		}

		for _, later := range []time.Time{{}, time.Now().Add(time.Hour)} {
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			read = readAsync(c, 16)
			time.Sleep(50 * time.Millisecond)
			_ = c.SetReadDeadline(later)
			time.Sleep(2200 * time.Millisecond)
			if _, err := h.Write([]byte("x")); err != nil {
				t.Fatalf("Write: %v", err)
			}
			if r := receive(t, "Read, extended", read); r.err != nil || r.n != 1 {
				t.Fatalf("Read, extended: %d, %v", r.n, r.err)
			}
		}

		// Each shortening cancels the running call or, when it just ended, the next one. With a
		// deadline that is far away no call may report a timeout.
		for i := range 300 {
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Hour))
			read = readAsync(c, 16)
			go func() { _ = c.SetReadDeadline(time.Now().Add(time.Hour)) }()
			if _, err := h.Write([]byte("y")); err != nil {
				t.Fatalf("Write: %v", err)
			}
			if r := receive(t, "Read", read); r.err != nil || r.n != 1 {
				t.Fatalf("round %d: a stale cancel reached the reader: %d, %v", i, r.n, r.err)
			}
		}

		// The same for a blocked write.
		data := pattern(8<<20, 6)
		written := writeAsync(c, data)
		time.Sleep(300 * time.Millisecond)
		_ = c.SetWriteDeadline(aLongTimeAgo)
		w := receive(t, "Write, past", written)
		checkTimeout(t, w.err)
		_ = c.SetWriteDeadline(time.Now().Add(time.Hour))
		written = writeAsync(c, data[w.n:])
		for range 20 {
			time.Sleep(5 * time.Millisecond)
			_ = c.SetWriteDeadline(time.Now().Add(time.Minute))
			_ = c.SetWriteDeadline(time.Now().Add(time.Hour))
		}
		_ = c.SetReadDeadline(time.Time{})
		got := make([]byte, len(data))
		if _, err := io.ReadFull(h, got); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("peer read: %v", err)
		}
		if rest := receive(t, "Write", written); rest.err != nil || w.n+rest.n != len(data) {
			t.Fatalf("Write after the deadline moved: %d, %v", rest.n, rest.err)
		}
	})
}

// A Read that waits for its turn behind another Read keeps its own deadline.
func TestStreamSecondReadWaitsWithinItsDeadline(t *testing.T) {
	p := newStreamPeers(t, 1)
	c, _ := p.streams(t, nil, nil)
	first := readAsync(c, 16)
	time.Sleep(100 * time.Millisecond)
	second := readAsync(c, 16)
	time.Sleep(100 * time.Millisecond)
	_ = c.SetReadDeadline(aLongTimeAgo)
	checkTimeout(t, receive(t, "first Read", first).err)
	checkTimeout(t, receive(t, "second Read", second).err)
	_ = c.SetReadDeadline(time.Time{})
	first = readAsync(c, 16)
	time.Sleep(100 * time.Millisecond)
	second = readAsync(c, 16)
	if err := c.Abort(); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	for _, ch := range []<-chan result{first, second} {
		if err := receive(t, "Read", ch).err; !errors.Is(err, net.ErrClosed) {
			t.Errorf("Read ended by Abort: %v", err)
		}
	}
}

func TestStreamCloseAndAbortEndBlockedCalls(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		for _, abort := range []bool{false, true} {
			c, h := p.streams(t, &tendril.StreamOptions{Linger: 300 * time.Millisecond}, nil)
			read := readAsync(c, 16)
			written := writeAsync(c, make([]byte, 8<<20))
			select {
			case r := <-read:
				t.Fatalf("Read did not block: %v", r.err)
			case w := <-written:
				t.Fatalf("Write did not block: %v", w.err)
			case <-time.After(300 * time.Millisecond):
			}
			end := make(chan error, 1)
			go func() {
				if abort {
					end <- c.Abort()
				} else {
					end <- c.Close()
				}
			}()
			if err := receive(t, "Read", read).err; !errors.Is(err, net.ErrClosed) {
				t.Errorf("abort %v: Read: %v", abort, err)
			}
			if w := receive(t, "Write", written); !errors.Is(w.err, net.ErrClosed) || w.n <= 0 {
				t.Errorf("abort %v: Write: %d, %v", abort, w.n, w.err)
			}
			err := receive(t, "end", end)
			if abort && err != nil {
				t.Errorf("Abort: %v", err)
			}
			// The peer never read, so the close cannot have delivered anything.
			if !abort && streamCode(err) != "stream_timeout" {
				t.Errorf("Close: %v", err)
			}
			_, err = io.Copy(io.Discard, h)
			if streamCode(err) != "stream_reset" {
				t.Errorf("abort %v: the peer reads %v", abort, err)
			}
		}
	})
}

func TestStreamCloseReportsAPeerThatDoesNotFinish(t *testing.T) {
	p := newStreamPeers(t, 1)
	c, _ := p.streams(t, &tendril.StreamOptions{Linger: 300 * time.Millisecond}, nil)
	for range 2 {
		if err := c.Close(); streamCode(err) != "stream_timeout" {
			t.Errorf("Close: %v", err)
		}
	}

	c, _ = p.streams(t, &tendril.StreamOptions{Linger: 60 * time.Second}, nil)
	closed := make(chan error, 2)
	for range 2 {
		go func() { closed <- c.Close() }()
	}
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	if err := c.Abort(); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	for range 2 {
		if err := receive(t, "Close", closed); streamCode(err) != "stream_closed" {
			t.Errorf("Close ended by Abort: %v", err)
		}
	}
	if waited := time.Since(start); waited > 10*time.Second {
		t.Errorf("Abort took %v", waited)
	}
}

// Close and Abort free the handle only after the last running call returned.
func TestStreamFreeWaitsForRunningCalls(t *testing.T) {
	p := newStreamPeers(t, 1)
	for _, abort := range []bool{false, true} {
		c, _ := p.streams(t, &tendril.StreamOptions{Linger: 100 * time.Millisecond}, nil)
		release := c.HoldCall()
		end := c.Close
		if abort {
			end = c.Abort
		}
		ended := make(chan error, 1)
		go func() { ended <- end() }()
		select {
		case <-ended:
			t.Errorf("abort %v: the handle was freed beside a running call", abort)
		case <-time.After(500 * time.Millisecond):
		}
		release()
		if !t.Failed() {
			receive(t, "end", ended)
		}
	}
}

// Every method beside Close and Abort, for the race detector and the free of the handle.
func TestStreamCloseRacesEveryCall(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		for range 6 {
			c, h := p.streams(t, &tendril.StreamOptions{Linger: 20 * time.Millisecond}, nil)
			var wg sync.WaitGroup
			calls := []func(){
				func() { _, _ = c.Read(make([]byte, 1024)) },
				func() { _, _ = c.Write(make([]byte, 200_000)) },
				func() { _ = c.SetDeadline(time.Now().Add(time.Millisecond)) },
				func() { _ = c.SetDeadline(time.Time{}) },
				func() { _ = c.CloseWrite() },
				func() { _, _ = h.Read(make([]byte, 1024)) },
				func() { _, _ = h.Write(make([]byte, 1024)) },
			}
			stop := make(chan struct{})
			for _, call := range calls {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for {
						select {
						case <-stop:
							return
						default:
							call()
						}
					}
				}()
			}
			time.Sleep(time.Duration(rand.IntN(20)) * time.Millisecond)
			ends := []func() error{c.Close, c.Abort, c.Close}
			rand.Shuffle(len(ends), func(i, j int) { ends[i], ends[j] = ends[j], ends[i] })
			var endWg sync.WaitGroup
			for _, end := range ends {
				endWg.Add(1)
				go func() {
					defer endWg.Done()
					_ = end()
				}()
			}
			endWg.Wait()
			close(stop)
			_ = h.Abort()
			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()
			receive(t, "calls beside Close", done)
		}
	})
}

func TestStreamRevokeEndsABlockedRead(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		c, h := p.streams(t, nil, nil)
		hostRead, clientRead := readAsync(h, 16), readAsync(c, 16)
		time.Sleep(200 * time.Millisecond)
		if err := p.host.RevokePeer(p.clientID); err != nil {
			t.Fatalf("RevokePeer: %v", err)
		}
		if err := receive(t, "host Read", hostRead).err; streamCode(err) != "peer_revoked" {
			t.Errorf("host Read: %v", err)
		}
		err := receive(t, "client Read", clientRead).err
		var refused *tendril.RefusedError
		if streamCode(err) != "stream_reset" && !errors.As(err, &refused) {
			t.Errorf("client Read: %v", err)
		}
		if _, err := h.Write([]byte("x")); streamCode(err) != "peer_revoked" {
			t.Errorf("host Write after revoke: %v", err)
		}
	})
}

func TestStreamRequiredCapability(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		capability, empty := "stream.test", ""
		gate := &tendril.StreamOptions{RequiredCap: &capability}
		cs, hs := p.sessions(t, nil)
		host := openAsync(hs, gate)
		if _, err := cs.OpenStream(context.Background(), nil); streamCode(err) != "stream_denied" {
			t.Errorf("client OpenStream without the capability: %v", err)
		}
		if err := receive(t, "host OpenStream", host).err; streamCode(err) != "stream_denied" {
			t.Errorf("host OpenStream without the capability: %v", err)
		}

		// An empty name is a gate too, which no grant passes.
		cs, hs = p.sessions(t, nil)
		host = openAsync(hs, &tendril.StreamOptions{RequiredCap: &empty})
		_, _ = cs.OpenStream(context.Background(), nil)
		if err := receive(t, "host OpenStream", host).err; streamCode(err) != "stream_denied" {
			t.Errorf("host OpenStream with an empty capability: %v", err)
		}

		grant, err := p.host.MintGrant(p.clientID, []string{"stream.test"}, 3600)
		if err != nil {
			t.Fatalf("MintGrant: %v", err)
		}
		cs, hs = p.sessions(t, json.RawMessage(grant))
		c, h := open(t, cs, hs, nil, gate)
		if _, err := c.Write([]byte("granted")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if _, err := io.ReadFull(h, make([]byte, 7)); err != nil {
			t.Fatalf("Read: %v", err)
		}
	})
}

func TestStreamSessionErrors(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		cs, hs := p.sessions(t, nil)
		if err := cs.SendData([]byte("message")); streamCode(err) != "stream_session" {
			t.Errorf("SendData on a stream session: %v", err)
		}
		if _, err := cs.OpenStream(context.Background(), &tendril.StreamOptions{Window: 1}); streamCode(err) != "stream_invalid_config" {
			t.Errorf("a window of 1: %v", err)
		}
		_, h := open(t, cs, hs, nil, nil)
		if _, err := cs.OpenStream(context.Background(), nil); streamCode(err) != "stream_already_open" {
			t.Errorf("second OpenStream: %v", err)
		}
		// Close of the session ends the stream; the handles stay safe to use.
		if err := hs.Close(); err != nil {
			t.Fatalf("session Close: %v", err)
		}
		if _, err := h.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Errorf("Read after Session.Close: %v", err)
		}

		cs, _ = p.connect(t, false)
		if stream, err := cs.IsStream(); err != nil || stream {
			t.Errorf("IsStream of a message session: %v, %v", stream, err)
		}
		if _, err := cs.OpenStream(context.Background(), nil); streamCode(err) != "stream_not_negotiated" {
			t.Errorf("OpenStream on a message session: %v", err)
		}
	})
}

func TestStreamContextEndsTheOpen(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		// The host never opens its side, so the client waits.
		cs, hs := p.sessions(t, nil)
		done, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := cs.OpenStream(done, nil); !errors.Is(err, context.Canceled) {
			t.Errorf("OpenStream with a done ctx: %v", err)
		}
		// A ctx that was done before the call left the session alone.
		c, _ := open(t, cs, hs, nil, nil)
		_ = c.Abort()

		cs, _ = p.sessions(t, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		start := time.Now()
		if _, err := cs.OpenStream(ctx, nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("OpenStream past its ctx deadline: %v", err)
		}
		if waited := time.Since(start); waited > 5*time.Second {
			t.Errorf("ctx took %v", waited)
		}

		cs, _ = p.sessions(t, nil)
		ctx, cancel = context.WithCancel(context.Background())
		time.AfterFunc(300*time.Millisecond, cancel)
		if _, err := cs.OpenStream(ctx, nil); !errors.Is(err, context.Canceled) {
			t.Errorf("OpenStream with a cancelled ctx: %v", err)
		}

		cs, _ = p.sessions(t, nil)
		if _, err := cs.OpenStream(context.Background(), &tendril.StreamOptions{OpenTimeout: time.Second}); streamCode(err) != "stream_open_timeout" {
			t.Errorf("OpenStream of a peer that never opens: %v", err)
		}
	})
}

func TestStreamUnsupportedByAHostThatDoesNotAccept(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		refuse := false
		if err := p.host.ConfigureRoutes(tendril.RouteConfig{AcceptStreams: &refuse}); err != nil {
			t.Fatalf("ConfigureRoutes: %v", err)
		}
		_, _, err := connectPair(t, p.host, p.wire == 2, func() (*tendril.Session, error) {
			return p.client.ConnectWithOptions(p.hostID, &tendril.ConnectOptions{Wire: p.wire, Endpoint: p.addr, Stream: true})
		})
		if streamCode(err) != "stream_unsupported" {
			t.Errorf("connect: %v", err)
		}
	})
}

func TestStreamLimitGivesBusy(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		if err := p.host.ConfigureRoutes(tendril.RouteConfig{MaxStreams: 1, MaxStreamsPerPeer: 1}); err != nil {
			t.Fatalf("ConfigureRoutes: %v", err)
		}
		p.streams(t, nil, nil)
		refused := make(chan error, 1)
		go func() {
			accept := p.host.AcceptSession
			if p.wire == 2 {
				accept = p.host.AcceptV2
			}
			s, err := accept(10_000)
			if s != nil {
				_ = s.Close()
			}
			refused <- err
		}()
		cs, err := p.client.ConnectWithOptions(p.hostID, &tendril.ConnectOptions{Wire: p.wire, Endpoint: p.addr, Stream: true})
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer cs.Close()
		if _, err := cs.OpenStream(context.Background(), nil); streamCode(err) != "stream_busy" {
			t.Errorf("OpenStream over the limit: %v", err)
		}
		if err := receive(t, "accept", refused); err == nil {
			t.Error("the host accepted a session over the limit")
		}
	})
}

// openWithoutSessions returns two streams and keeps no reference to their sessions.
func openWithoutSessions(t *testing.T, p streamPeers) (*tendril.Stream, *tendril.Stream) {
	t.Helper()
	type accepted struct {
		s   *tendril.Session
		err error
	}
	ch := make(chan accepted, 1)
	go func() {
		s, err := p.host.AcceptSession(20_000)
		ch <- accepted{s, err}
	}()
	cs, err := p.client.ConnectWithOptions(p.hostID, &tendril.ConnectOptions{Wire: 1, Endpoint: p.addr, Stream: true})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	a := receive(t, "accept", ch)
	if a.err != nil {
		t.Fatalf("accept: %v", a.err)
	}
	return open(t, cs, a.s, nil, nil)
}

// The finalizer of a Session ends its stream, so a Stream must keep its Session.
func TestStreamKeepsItsSessionFromTheCollector(t *testing.T) {
	p := newStreamPeers(t, 1)
	c, h := openWithoutSessions(t, p)
	for range 5 {
		runtime.GC()
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := c.Write([]byte("still here")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if _, err := io.ReadFull(h, make([]byte, 10)); err != nil {
		t.Fatalf("Read: %v", err)
	}
}

// sockets counts the open sockets of this process.
func sockets(t *testing.T) (n int) {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("sockets are counted in /proc/self/fd: %v", err)
	}
	for _, entry := range entries {
		if link, err := os.Readlink("/proc/self/fd/" + entry.Name()); err == nil && strings.HasPrefix(link, "socket:") {
			n++
		}
	}
	return n
}

// With BackgroundClose the end of a stream frees its session and the socket. Nothing waits for the
// garbage collector, which is off here.
func TestStreamBackgroundCloseFreesTheSockets(t *testing.T) {
	sockets(t)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	eachWire(t, func(t *testing.T, p streamPeers) {
		background := &tendril.StreamOptions{BackgroundClose: true}
		for name, end := range map[string]func(*tendril.Stream) error{
			"Close": (*tendril.Stream).Close, "Abort": (*tendril.Stream).Abort,
		} {
			one := func() {
				// The host takes 16 connects at once from one peer, then 4 a second.
				time.Sleep(250 * time.Millisecond)
				c, h := p.streams(t, background, background)
				if err := end(c); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if err := end(h); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			}
			one()
			time.Sleep(time.Second)
			before := sockets(t)
			for range 20 {
				one()
			}
			// Twenty sessions that stayed would hold 40 sockets.
			for limit := time.Now().Add(15 * time.Second); sockets(t) > before+4; time.Sleep(100 * time.Millisecond) {
				if time.Now().After(limit) {
					t.Errorf("after %s: %d sockets, %d before 20 sessions", name, sockets(t), before)
					break
				}
			}
		}
	})
}

// The session is closed behind the application's back, beside its own calls on it. Without
// BackgroundClose it stays the application's.
func TestStreamBackgroundCloseBesideTheApplication(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		background := &tendril.StreamOptions{BackgroundClose: true}
		for i := range 10 {
			cs, hs := p.sessions(t, nil)
			c, h := open(t, cs, hs, background, background)
			polled := make(chan struct{})
			go func() {
				defer close(polled)
				for {
					if _, err := hs.PollEvent(60_000); err != nil && !errors.Is(err, tendril.ErrWouldBlock) {
						return
					}
				}
			}()
			if i%2 == 0 {
				go func() { _ = c.Close() }()
				if err := h.Close(); err != nil {
					t.Fatalf("Close: %v", err)
				}
			} else {
				if err := c.Abort(); err != nil {
					t.Fatalf("Abort: %v", err)
				}
				if _, err := io.Copy(io.Discard, h); streamCode(err) != "stream_reset" {
					t.Fatalf("the peer of an aborted stream reads %v", err)
				}
				_ = h.Abort()
			}
			_, _ = hs.Grant([]string{"x"}, 60)
			limit := time.Now().Add(10 * time.Second)
			for _, s := range []*tendril.Session{cs, hs} {
				for {
					if _, err := s.PeerID(); err != nil {
						break
					}
					if time.Now().After(limit) {
						t.Fatal("the session is still open after its stream")
					}
					time.Sleep(10 * time.Millisecond)
				}
				if err := s.Close(); err != nil {
					t.Errorf("Close of a closed session: %v", err)
				}
			}
			select {
			case <-polled:
			case <-time.After(10 * time.Second):
				t.Fatal("PollEvent did not end")
			}
		}

		cs, hs := p.sessions(t, nil)
		c, h := open(t, cs, hs, nil, nil)
		go func() { _ = c.Close() }()
		if err := h.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		for _, s := range []*tendril.Session{cs, hs} {
			if _, err := s.PeerID(); err != nil {
				t.Errorf("without BackgroundClose the session is the application's: %v", err)
			}
		}
	})
}

// Close returns at once, and the accepted bytes still arrive.
func TestStreamBackgroundClose(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		background := &tendril.StreamOptions{BackgroundClose: true}
		c, h := p.streams(t, background, nil)
		data := pattern(1<<20, 7)
		if _, err := c.Write(data); err != nil {
			t.Fatalf("Write: %v", err)
		}
		start := time.Now()
		if err := c.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if waited := time.Since(start); waited > 2*time.Second {
			t.Errorf("Close took %v", waited)
		}
		if err := c.Close(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("second Close: %v", err)
		}
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, net.ErrClosed) {
			t.Errorf("Read after Close: %v", err)
		}
		if _, err := c.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
			t.Errorf("Write after Close: %v", err)
		}
		if got, err := io.ReadAll(h); err != nil || !bytes.Equal(got, data) {
			t.Fatalf("peer got %d bytes of %d: %v", len(got), len(data), err)
		}
		if err := h.Close(); err != nil {
			t.Errorf("peer Close: %v", err)
		}

		// Abort ends the wait in the background, and the peer learns it.
		c, h = p.streams(t, background, nil)
		if _, err := c.Write(data); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := c.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if err := c.Abort(); err != nil {
			t.Errorf("Abort after Close: %v", err)
		}
		if _, err := io.Copy(io.Discard, h); streamCode(err) != "stream_reset" {
			t.Errorf("the peer of an aborted close reads %v", err)
		}
	})
}

// net/http closes a connection while it holds a lock. A request that is cancelled must not wait
// there for a peer that does not answer.
func TestStreamHTTPCancelReturnsAtOnce(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		background := &tendril.StreamOptions{BackgroundClose: true}
		c, h := p.streams(t, background, background)
		listener := newStreamListener(h)
		release := make(chan struct{})
		server := &http.Server{
			Handler:           http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }),
			ReadHeaderTimeout: 20 * time.Second,
		}
		go func() { _ = server.Serve(listener) }()
		t.Cleanup(func() {
			close(release)
			_ = server.Close()
		})
		client := &http.Client{Transport: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) { return c, nil },
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://peer/", nil)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		start := time.Now()
		res, err := client.Do(req)
		if err == nil {
			_ = res.Body.Close()
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Do: %v", err)
		}
		if waited := time.Since(start); waited > 4*time.Second {
			t.Errorf("a request cancelled after 200 ms returned after %v", waited)
		}
	})
}

func TestStreamHTTPServerCloseWithIdleStreams(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		var clients, hosts []*tendril.Stream
		for range 3 {
			c, h := p.streams(t, nil, &tendril.StreamOptions{BackgroundClose: true})
			clients, hosts = append(clients, c), append(hosts, h)
		}
		server := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("ok"))
			}),
			ReadHeaderTimeout: 20 * time.Second,
		}
		listener := newStreamListener(hosts...)
		go func() { _ = server.Serve(listener) }()
		for i, c := range clients {
			if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: peer\r\n\r\n")); err != nil {
				t.Fatalf("stream %d: %v", i, err)
			}
			res, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err != nil {
				t.Fatalf("stream %d: %v", i, err)
			}
			body, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if err != nil || string(body) != "ok" {
				t.Fatalf("stream %d: %q, %v", i, body, err)
			}
		}
		start := time.Now()
		if err := server.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		if waited := time.Since(start); waited > 4*time.Second {
			t.Errorf("Server.Close with idle streams took %v", waited)
		}
		for i, c := range clients {
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := c.Read(make([]byte, 1)); err != io.EOF {
				t.Errorf("stream %d after Server.Close: %v", i, err)
			}
		}
	})
}

// oneStream is the listener of net/http over streams that are already open.
type oneStream struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

// newStreamListener returns a listener that accepts each of the streams once.
func newStreamListener(streams ...*tendril.Stream) *oneStream {
	l := &oneStream{conns: make(chan net.Conn, len(streams)), done: make(chan struct{})}
	for _, s := range streams {
		l.conns <- s
	}
	return l
}

func (l *oneStream) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *oneStream) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *oneStream) Addr() net.Addr { return &net.UnixAddr{Name: "tendril"} }

func TestStreamServesHTTPWithKeepAlive(t *testing.T) {
	eachWire(t, func(t *testing.T, p streamPeers) {
		background := &tendril.StreamOptions{BackgroundClose: true}
		c, h := p.streams(t, background, background)
		listener := newStreamListener(h)
		server := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("server read: %v", err)
				}
				w.Header().Set("X-Remote", r.RemoteAddr)
				_, _ = w.Write(body)
			}),
			ReadHeaderTimeout: 20 * time.Second,
			ReadTimeout:       20 * time.Second,
			WriteTimeout:      20 * time.Second,
			IdleTimeout:       20 * time.Second,
		}
		served := make(chan error, 1)
		go func() { served <- server.Serve(listener) }()

		var dials int
		transport := &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				dials++
				if dials > 1 {
					return nil, errors.New("one stream only")
				}
				return c, nil
			},
		}
		client := &http.Client{Transport: transport, Timeout: 30 * time.Second}
		for i := range 3 {
			body := pattern(300_000, byte(10+i))
			res, err := client.Post("http://peer/", "application/octet-stream", bytes.NewReader(body))
			if err != nil {
				t.Fatalf("request %d: %v", i, err)
			}
			got, err := io.ReadAll(res.Body)
			_ = res.Body.Close()
			if err != nil || !bytes.Equal(got, body) || res.Header.Get("X-Remote") != p.clientID {
				t.Fatalf("request %d: %d bytes, %v, remote %q", i, len(got), err, res.Header.Get("X-Remote"))
			}
		}
		if dials != 1 {
			t.Errorf("%d dials for one kept-alive connection", dials)
		}
		start := time.Now()
		transport.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			t.Errorf("Shutdown: %v", err)
		}
		if err := receive(t, "Serve", served); err != http.ErrServerClosed {
			t.Errorf("Serve: %v", err)
		}
		if waited := time.Since(start); waited > 8*time.Second {
			t.Errorf("closing took %v", waited)
		}
	})
}

// The cases of golang.org/x/net/nettest.TestConn that are not covered above. That module is not a
// dependency of this one.
func TestStreamConnBehaviour(t *testing.T) {
	neverTimeout := time.Time{}
	echo := func(c net.Conn) { go func() { _, _ = io.Copy(c, c) }() }
	roundTrip := func(t *testing.T, c net.Conn) {
		t.Helper()
		if err := c.SetDeadline(neverTimeout); err != nil {
			t.Fatalf("SetDeadline: %v", err)
		}
		const msg = "Hello, world!"
		if _, err := c.Write([]byte(msg)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(c, got); err != nil || string(got) != msg {
			t.Fatalf("Read: %q, %v", got, err)
		}
	}
	writeUntilError := func(c net.Conn) error {
		buf := make([]byte, 64<<10)
		for {
			if _, err := c.Write(buf); err != nil {
				return err
			}
		}
	}
	cases := map[string]func(t *testing.T, c1, c2 net.Conn){
		"PingPong": func(t *testing.T, c1, c2 net.Conn) {
			var wg sync.WaitGroup
			defer wg.Wait()
			pingPong := func(c net.Conn) {
				defer wg.Done()
				buf := make([]byte, 8)
				var prev uint64
				for {
					if _, err := io.ReadFull(c, buf); err != nil {
						if err != io.EOF {
							t.Errorf("Read: %v", err)
						}
						break
					}
					v := uint64(buf[0])<<8 | uint64(buf[1])
					if prev != 0 && prev+2 != v {
						t.Errorf("got %d after %d", v, prev)
					}
					prev = v
					if v == 1000 {
						break
					}
					buf[0], buf[1] = byte((v+1)>>8), byte(v+1)
					if _, err := c.Write(buf); err != nil {
						t.Errorf("Write: %v", err)
						break
					}
				}
				_ = c.(*tendril.Stream).CloseWrite()
			}
			wg.Add(2)
			go pingPong(c1)
			go pingPong(c2)
			start := make([]byte, 8)
			start[1] = 1
			if _, err := c1.Write(start); err != nil {
				t.Errorf("Write: %v", err)
			}
		},
		"RacyRead": func(t *testing.T, c1, c2 net.Conn) {
			go func() {
				buf := make([]byte, 1024)
				for {
					if _, err := c2.Write(buf); err != nil {
						return
					}
				}
			}()
			var wg sync.WaitGroup
			defer wg.Wait()
			_ = c1.SetReadDeadline(time.Now().Add(time.Millisecond))
			for range 10 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					b1, b2 := make([]byte, 1024), make([]byte, 1024)
					for range 100 {
						_, err := c1.Read(b1)
						copy(b1, b2)
						if err != nil {
							checkTimeout(t, err)
							_ = c1.SetReadDeadline(time.Now().Add(time.Millisecond))
						}
					}
				}()
			}
		},
		"RacyWrite": func(t *testing.T, c1, c2 net.Conn) {
			go func() { _, _ = io.Copy(io.Discard, c2) }()
			var wg sync.WaitGroup
			defer wg.Wait()
			_ = c1.SetWriteDeadline(time.Now().Add(time.Millisecond))
			for range 10 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					b1, b2 := make([]byte, 1024), make([]byte, 1024)
					for range 100 {
						_, err := c1.Write(b1)
						copy(b1, b2)
						if err != nil {
							checkTimeout(t, err)
							_ = c1.SetWriteDeadline(time.Now().Add(time.Millisecond))
						}
					}
				}()
			}
		},
		"ReadTimeout": func(t *testing.T, c1, c2 net.Conn) {
			go func() { _, _ = io.Copy(io.Discard, c2) }()
			_ = c1.SetReadDeadline(aLongTimeAgo)
			_, err := c1.Read(make([]byte, 1024))
			checkTimeout(t, err)
			if _, err := c1.Write(make([]byte, 1024)); err != nil {
				t.Errorf("Write: %v", err)
			}
		},
		"WriteTimeout": func(t *testing.T, c1, c2 net.Conn) {
			if _, err := c2.Write(make([]byte, 1024)); err != nil {
				t.Errorf("peer Write: %v", err)
			}
			_ = c1.SetWriteDeadline(aLongTimeAgo)
			_, err := c1.Write(make([]byte, 1024))
			checkTimeout(t, err)
			if _, err := c1.Read(make([]byte, 1024)); err != nil {
				t.Errorf("Read: %v", err)
			}
		},
		"PastTimeout": func(t *testing.T, c1, c2 net.Conn) {
			echo(c2)
			roundTrip(t, c1)
			_ = c1.SetDeadline(aLongTimeAgo)
			n, err := c1.Write(make([]byte, 1024))
			if n != 0 {
				t.Errorf("Write wrote %d past its deadline", n)
			}
			checkTimeout(t, err)
			n, err = c1.Read(make([]byte, 1024))
			if n != 0 {
				t.Errorf("Read read %d past its deadline", n)
			}
			checkTimeout(t, err)
			roundTrip(t, c1)
		},
		"PresentTimeout": func(t *testing.T, c1, c2 net.Conn) {
			set := make(chan struct{})
			time.AfterFunc(100*time.Millisecond, func() {
				close(set)
				_ = c1.SetReadDeadline(aLongTimeAgo)
				_ = c1.SetWriteDeadline(aLongTimeAgo)
			})
			read := readAsync(c1, 1024)
			r := receive(t, "Read", read)
			checkTimeout(t, r.err)
			checkTimeout(t, writeUntilError(c1))
			select {
			case <-set:
			default:
				t.Error("a call timed out before the deadline was set")
			}
		},
		"FutureTimeout": func(t *testing.T, c1, c2 net.Conn) {
			_ = c1.SetDeadline(time.Now().Add(100 * time.Millisecond))
			read := readAsync(c1, 1024)
			checkTimeout(t, writeUntilError(c1))
			checkTimeout(t, receive(t, "Read", read).err)

			echo(c2)
			_ = c1.SetDeadline(neverTimeout)
			marked := writeAsync(c1, []byte{0xff})
			buf := make([]byte, 64<<10)
			for {
				n, err := c1.Read(buf)
				if n > 0 && bytes.IndexByte(buf[:n], 0xff) == n-1 {
					break
				}
				if err != nil {
					t.Fatalf("Read: %v", err)
				}
			}
			if err := receive(t, "Write", marked).err; err != nil {
				t.Errorf("Write: %v", err)
			}
			roundTrip(t, c1)
		},
		"CloseTimeout": func(t *testing.T, c1, c2 net.Conn) {
			echo(c2)
			var wg sync.WaitGroup
			defer wg.Wait()
			wg.Add(3)
			go func() {
				defer wg.Done()
				time.Sleep(100 * time.Millisecond)
				_ = c1.Close()
			}()
			go func() {
				defer wg.Done()
				buf := make([]byte, 1024)
				var err error
				for err == nil {
					_, err = c1.Read(buf)
				}
			}()
			go func() {
				defer wg.Done()
				_ = writeUntilError(c1)
			}()
		},
		"ConcurrentMethods": func(t *testing.T, c1, c2 net.Conn) {
			echo(c2)
			var wg sync.WaitGroup
			for i := range 100 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					switch i % 7 {
					case 0:
						_, _ = c1.Read(make([]byte, 1024))
					case 1:
						_, _ = c1.Write(make([]byte, 1024))
					case 2:
						_ = c1.SetDeadline(time.Now().Add(10 * time.Millisecond))
					case 3:
						_ = c1.SetReadDeadline(aLongTimeAgo)
					case 4:
						_ = c1.SetWriteDeadline(aLongTimeAgo)
					case 5:
						c1.LocalAddr()
					case 6:
						c1.RemoteAddr()
					}
				}()
			}
			time.Sleep(200 * time.Millisecond)
			_ = c1.SetDeadline(aLongTimeAgo)
			wg.Wait()
		},
	}
	eachWire(t, func(t *testing.T, p streamPeers) {
		for _, name := range slices.Sorted(maps.Keys(cases)) {
			t.Run(name, func(t *testing.T) {
				c, h := p.streams(t, &tendril.StreamOptions{Linger: time.Second}, nil)
				cases[name](t, c, h)
				if strings.HasSuffix(name, "Timeout") {
					_ = c.Abort()
				}
			})
		}
	})
}

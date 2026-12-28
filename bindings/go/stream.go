package tendril

/*
#include <stdlib.h>
#include "tendril.h"
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"
)

const (
	streamOpenTimeout = 10 * time.Second
	streamLinger      = 10 * time.Second
)

// StreamError reports a byte stream call that failed with a stable code: "stream_unsupported",
// "stream_not_negotiated", "stream_already_open", "stream_session", "stream_invalid_config",
// "stream_open_timeout", "stream_denied", "stream_busy", "stream_reset", "stream_timeout",
// "stream_closed", "stream_protocol" or "peer_revoked"; more may be added. A new connection can
// help after "stream_open_timeout", "stream_busy" (wait first), "stream_reset" and
// "stream_timeout". Match it with errors.As. A refusal of the host is a *RefusedError. The code
// "stream_closed" also matches net.ErrClosed.
type StreamError struct {
	Code string
	// Message is the redacted last-error text of the failing call.
	Message string
}

func (e *StreamError) Error() string {
	return fmt.Sprintf("tendril: stream (%s): %s", e.Code, e.Message)
}

// Is makes errors.Is(err, net.ErrClosed) true for "stream_closed".
func (e *StreamError) Is(target error) bool {
	return target == net.ErrClosed && e.Code == "stream_closed"
}

func errStreamClosed() error {
	return &StreamError{Code: "stream_closed", Message: "the stream is closed"}
}

// streamCodeErr maps the codes that only byte streams have, nil for any other.
func streamCodeErr(code, msg string) error {
	if strings.HasPrefix(code, "stream_") {
		return &StreamError{Code: code, Message: msg}
	}
	return nil
}

// streamErr is ffiErr for the stream calls, where every coded failure is a *StreamError.
func streamErr(rc C.int32_t) error {
	msg, code := failure()
	if code == "" || refusalFromCode(code, msg) != nil {
		return ffiErr(rc)
	}
	return &StreamError{Code: code, Message: msg}
}

// streamCall runs one FFI call and reads its error on the same thread.
func streamCall(call func() C.int32_t) (C.int32_t, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	rc := call()
	if rc < 0 {
		return rc, streamErr(rc)
	}
	return rc, nil
}

// StreamOptions tunes Session.OpenStream. Zero values keep the defaults. A value out of its bounds
// fails with "stream_invalid_config".
type StreamOptions struct {
	// OpenTimeout bounds the wait for the peer to open its side, 1 to 60 s (default 10 s).
	OpenTimeout time.Duration
	// Window is the most bytes the peer sends ahead of what was read here, 64 KiB to 16 MiB
	// (default 1 MiB).
	Window uint32
	// MaxSendWindow is the same limit for this side's writes (default 16 MiB).
	MaxSendWindow uint32
	// RequiredCap is a capability the grant of the session must allow, checked at the open and
	// every second. Otherwise both sides get "stream_denied". Nil asks for none; every other value,
	// "" too, has to be allowed by the grant.
	RequiredCap *string
	// Keepalive is the PING interval, 1 s to 1 h, and negative for off. By default an accepted
	// stream sends one every 60 s and a dialed one none. A peer that is silent for this time plus
	// 10 s ends the stream with "stream_timeout".
	Keepalive time.Duration
	// Linger is the longest wait of Stream.Close for the peer (default 10 s, at most 120 s).
	// Negative waits for nothing.
	Linger time.Duration
	// BackgroundClose makes Stream.Close return at once: it ends the write side and finishes in a
	// goroutine, which drops unread input and waits for the peer for Linger at most. Use it where
	// Close runs under a lock or must not wait, as in net/http. Close then says nothing about
	// delivery, and a program that exits, or closes the session, before the wait is over may lose
	// the last bytes.
	//
	// The stream then owns the end of its session: the goroutine closes the session when the wait
	// is over, and so does Abort, in a goroutine of its own. Later calls on the session fail.
	// Without BackgroundClose the session stays yours to close.
	BackgroundClose bool
}

// millis rounds d up to whole milliseconds; a negative d is 0.
func millis(d time.Duration) uint64 {
	if d <= 0 {
		return 0
	}
	return uint64((d-1)/time.Millisecond) + 1
}

func (o StreamOptions) openJSON() (string, error) {
	v := struct {
		Window        uint32  `json:"window,omitempty"`
		MaxSendWindow uint32  `json:"max_send_window,omitempty"`
		RequiredCap   *string `json:"required_cap,omitempty"`
		KeepaliveMs   *uint64 `json:"keepalive_ms,omitempty"`
	}{Window: o.Window, MaxSendWindow: o.MaxSendWindow, RequiredCap: o.RequiredCap}
	if o.Keepalive != 0 {
		ms := millis(o.Keepalive)
		v.KeepaliveMs = &ms
	}
	raw, err := json.Marshal(v)
	return string(raw), err
}

// IsStream reports whether the session carries a byte stream in place of messages: the client
// connected with ConnectOptions.Stream and the host accepts streams (RouteConfig.AcceptStreams).
func (s *Session) IsStream() (bool, error) {
	var stream bool
	err := s.withHandle(func(h *C.TendrilSession) error {
		rc := C.tendril_session_is_stream(h)
		if rc < 0 {
			return ffiErr(rc)
		}
		stream = rc == 1
		return nil
	})
	return stream, err
}

// OpenStream opens the byte stream of a stream session, once, on both sides. It returns when the
// peer has opened its side too. A nil opts keeps the defaults.
//
// ctx ends the open and returns ctx.Err(). Only ending the session can end that wait, so the
// session is over then too: connect again. A ctx that is done before the call does nothing.
//
// Close the stream before the session: Session.Close ends an open stream as Stream.Abort does.
// The stream keeps the session from being collected, so it is enough to hold the stream.
func (s *Session) OpenStream(ctx context.Context, opts *StreamOptions) (*Stream, error) {
	var o StreamOptions
	if opts != nil {
		o = *opts
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	timeout := o.OpenTimeout
	if timeout == 0 {
		timeout = streamOpenTimeout
	}
	linger := o.Linger
	if linger == 0 {
		linger = streamLinger
	}
	raw, err := o.openJSON()
	if err != nil {
		return nil, err
	}
	var stream *Stream
	err = s.withHandle(func(h *C.TendrilSession) error {
		var out *C.char
		if rc := C.tendril_session_peer_id(h, &out); rc != C.TENDRIL_OK {
			return ffiErr(rc)
		}
		peer := takeOutCStr(out)
		cfg := C.CString(raw)
		defer C.free(unsafe.Pointer(cfg))

		// The session is not freed while withHandle runs, and this waits for the function below.
		ended := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			defer close(ended)
			C.tendril_session_shutdown(h)
		})
		var ptr *C.TendrilStream
		rc := C.tendril_session_open_stream(h, cfg, C.uint64_t(millis(timeout)), &ptr)
		var openErr error
		if rc != C.TENDRIL_OK {
			openErr = streamErr(rc)
		}
		if !stop() {
			<-ended
			C.tendril_stream_free(ptr)
			return ctx.Err()
		}
		if openErr != nil {
			return openErr
		}
		stream = newStream(s, ptr, peer, millis(linger), o.BackgroundClose)
		return nil
	})
	return stream, err
}

// Stream is the byte stream of a session: a net.Conn with CloseWrite and Abort. One Read and one
// Write run side by side, and every method may be called from any goroutine.
//
// A deadline may be set at any time, also while a call is blocked. Its error is
// os.ErrDeadlineExceeded, a net.Error whose Timeout is true, and the stream goes on: no byte is
// lost. Read returns io.EOF once the peer has ended its side and everything was read; a connection
// that was cut is an error, never io.EOF.
//
// End every stream with Close or Abort: a stream that is only dropped may lose bytes that the peer
// has not read.
type Stream struct {
	// session keeps its finalizer, which would abort the stream, from running.
	session    *Session
	peer       string
	linger     uint64
	background bool // Close does not wait

	// mu guards ptr, calls and retired: the handle is freed only when no call is running.
	mu      sync.Mutex
	idle    *sync.Cond
	ptr     *C.TendrilStream
	calls   int
	retired bool

	read, write streamDir

	done      chan struct{} // closed by Close and Abort
	doneOnce  sync.Once
	closeOnce sync.Once
	closeErr  error
}

var _ net.Conn = (*Stream)(nil)

// streamDir is one direction of a Stream.
type streamDir struct {
	which C.int32_t
	// turn is held by the one Read or Write that runs.
	turn chan struct{}

	mu       sync.Mutex
	deadline time.Time
	changed  chan struct{} // closed and replaced when deadline changes
	running  bool          // an FFI call is running, with the time limit of armed
	armed    time.Time
}

func (d *streamDir) init(which C.int32_t) {
	d.which = which
	d.turn = make(chan struct{}, 1)
	d.changed = make(chan struct{})
}

func newStream(session *Session, ptr *C.TendrilStream, peer string, linger uint64, background bool) *Stream {
	s := &Stream{
		session: session, peer: peer, linger: linger, background: background,
		ptr: ptr, done: make(chan struct{}),
	}
	s.idle = sync.NewCond(&s.mu)
	s.read.init(C.TENDRIL_STREAM_CANCEL_READ)
	s.write.init(C.TENDRIL_STREAM_CANCEL_WRITE)
	runtime.SetFinalizer(s, (*Stream).retire)
	return s
}

// acquire counts a call on the handle. It fails once the handle is being freed.
func (s *Stream) acquire() (*C.TendrilStream, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired {
		return nil, false
	}
	s.calls++
	return s.ptr, true
}

func (s *Stream) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls--
	if s.calls == 0 {
		s.idle.Broadcast()
	}
}

// retire waits for the running calls and frees the handle.
func (s *Stream) retire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retired = true
	for s.calls > 0 {
		s.idle.Wait()
	}
	if s.ptr != nil {
		C.tendril_stream_free(s.ptr)
		s.ptr = nil
		runtime.SetFinalizer(s, nil)
	}
}

func (s *Stream) closing() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

// lock waits for the turn of d, until its deadline or a close.
func (s *Stream) lock(d *streamDir) error {
	for {
		d.mu.Lock()
		deadline, changed := d.deadline, d.changed
		d.mu.Unlock()
		if s.closing() {
			return errStreamClosed()
		}
		var expired <-chan time.Time
		var timer *time.Timer
		if !deadline.IsZero() {
			left := time.Until(deadline)
			if left <= 0 {
				return os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(left)
			expired = timer.C
		}
		locked := false
		select {
		case d.turn <- struct{}{}:
			locked = true
		case <-changed:
		case <-expired:
		case <-s.done:
		}
		if timer != nil {
			timer.Stop()
		}
		if locked {
			return nil
		}
	}
}

// arm starts an FFI call of d: it returns the handle and the time limit left. disarm ends it.
func (s *Stream) arm(d *streamDir) (*C.TendrilStream, C.uint64_t, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s.closing() {
		return nil, 0, errStreamClosed()
	}
	limit := uint64(math.MaxUint64)
	if !d.deadline.IsZero() {
		left := time.Until(d.deadline)
		if left <= 0 {
			return nil, 0, os.ErrDeadlineExceeded
		}
		limit = millis(left)
	}
	h, ok := s.acquire()
	if !ok {
		return nil, 0, errStreamClosed()
	}
	d.running, d.armed = true, d.deadline
	return h, C.uint64_t(limit), nil
}

func (s *Stream) disarm(d *streamDir) {
	d.mu.Lock()
	d.running = false
	d.mu.Unlock()
	s.release()
}

// setDeadline stores the deadline and, when the running call would wait past it, cancels that call
// so that it starts again with the new limit. A cancel that ends another call does no harm: every
// call that returns TENDRIL_WOULD_BLOCK looks at the deadline again.
func (s *Stream) setDeadline(d *streamDir, t time.Time) {
	d.mu.Lock()
	d.deadline = t
	close(d.changed)
	d.changed = make(chan struct{})
	cancel := d.running && !t.IsZero() && (d.armed.IsZero() || t.Before(d.armed))
	d.mu.Unlock()
	if !cancel {
		return
	}
	if h, ok := s.acquire(); ok {
		C.tendril_stream_cancel(h, d.which)
		s.release()
	}
}

func streamBuf(b []byte) *C.uint8_t {
	if len(b) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

// Read reads at least one byte into b.
func (s *Stream) Read(b []byte) (int, error) {
	if err := s.lock(&s.read); err != nil {
		return 0, err
	}
	defer func() { <-s.read.turn }()
	for {
		h, limit, err := s.arm(&s.read)
		if err != nil {
			return 0, err
		}
		var n C.size_t
		rc, err := streamCall(func() C.int32_t {
			return C.tendril_stream_read(h, streamBuf(b), C.size_t(len(b)), limit, &n)
		})
		s.disarm(&s.read)
		switch rc {
		case C.TENDRIL_OK:
			return int(n), nil
		case C.TENDRIL_EOF:
			return 0, io.EOF
		case C.TENDRIL_WOULD_BLOCK:
			// The deadline, or a cancel: arm tells which.
		default:
			return 0, err
		}
	}
}

// Write writes all of b into the local send buffer, or returns how much of it was accepted and the
// error. Accepted is not delivered: a nil error of Close proves only that the peer has read or
// discarded the bytes, and only an answer of its application proves that it read them.
func (s *Stream) Write(b []byte) (int, error) {
	if err := s.lock(&s.write); err != nil {
		return 0, err
	}
	defer func() { <-s.write.turn }()
	total := 0
	for {
		h, limit, err := s.arm(&s.write)
		if err != nil {
			return total, err
		}
		var n C.size_t
		rest := b[total:]
		rc, err := streamCall(func() C.int32_t {
			return C.tendril_stream_write(h, streamBuf(rest), C.size_t(len(rest)), limit, &n)
		})
		s.disarm(&s.write)
		total += int(n)
		switch rc {
		case C.TENDRIL_OK:
			return total, nil
		case C.TENDRIL_WOULD_BLOCK:
		default:
			return total, err
		}
	}
}

// CloseWrite ends the write side: every accepted byte still leaves and the peer then reads io.EOF.
// Reading goes on. A Write that is running fails with "stream_closed". It does not wait.
func (s *Stream) CloseWrite() error {
	if s.closing() {
		return errStreamClosed()
	}
	h, ok := s.acquire()
	if !ok {
		return errStreamClosed()
	}
	defer s.release()
	_, err := streamCall(func() C.int32_t { return C.tendril_stream_shutdown_write(h) })
	return err
}

// Close ends both sides, drops unread input and waits for StreamOptions.Linger (10 s by default)
// until the peer has read or discarded everything and has ended its side too. A nil error means
// that it has. After the wait the stream is aborted and Close returns "stream_timeout". A stream
// that failed before returns that error, and Abort from another goroutine ends the wait. Running
// calls fail with "stream_closed". A second Close waits for the first and returns the same result;
// after Abort it returns nil.
//
// The write side ends as with CloseWrite: the peer reads io.EOF. After a failure of your own that
// left the data incomplete, call Abort instead, or the peer takes the part for the whole. A
// deferred Close does that too: defer Abort and call Close where the data is complete.
//
// With StreamOptions.BackgroundClose, Close returns nil at once and the wait goes on in a
// goroutine, which then closes the session. A second Close returns an error that matches
// net.ErrClosed. Abort ends the wait and cuts what has not left yet, so do not defer it there:
// call it only after a failure.
func (s *Stream) Close() error {
	first := false
	s.closeOnce.Do(func() {
		first = true
		s.doneOnce.Do(func() { close(s.done) })
		h, ok := s.acquire()
		if !ok {
			s.retire()
			return
		}
		finish := func() error {
			_, err := streamCall(func() C.int32_t {
				return C.tendril_stream_close(h, C.uint64_t(s.linger))
			})
			s.release()
			s.retire()
			return err
		}
		if !s.background {
			s.closeErr = finish()
			return
		}
		// The end of the write side leaves before Close returns.
		C.tendril_stream_shutdown_write(h)
		go func() {
			_ = finish()
			s.closeSession()
		}()
	})
	if s.background && !first {
		return errStreamClosed()
	}
	return s.closeErr
}

// Abort ends the stream at once in both directions. Bytes that the peer has not read are lost, and
// its calls fail with "stream_reset". Running calls here fail with "stream_closed". With
// StreamOptions.BackgroundClose it also closes the session, in a goroutine.
func (s *Stream) Abort() error {
	s.doneOnce.Do(func() { close(s.done) })
	if h, ok := s.acquire(); ok {
		C.tendril_stream_abort(h)
		s.release()
	}
	s.retire()
	if s.background {
		// Session.Close waits for the calls that run on the session, and Abort does not wait.
		go s.closeSession()
	}
	return nil
}

// closeSession frees the session of a stream that is over, and its connection, now and not when
// the garbage collector finds them. A session carries one stream, so nothing is left to do on it.
func (s *Stream) closeSession() {
	_ = s.session.Close()
}

// streamAddr is the address of one end of a stream.
type streamAddr string

func (streamAddr) Network() string  { return "tendril" }
func (a streamAddr) String() string { return string(a) }

// LocalAddr returns the network "tendril" with the address "tendril".
func (s *Stream) LocalAddr() net.Addr { return streamAddr("tendril") }

// RemoteAddr returns the network "tendril" with the peer id of the session as the address.
func (s *Stream) RemoteAddr() net.Addr { return streamAddr(s.peer) }

// SetDeadline sets the read and the write deadline. A zero t clears them.
func (s *Stream) SetDeadline(t time.Time) error {
	if s.closing() {
		return errStreamClosed()
	}
	s.setDeadline(&s.read, t)
	s.setDeadline(&s.write, t)
	return nil
}

// SetReadDeadline sets the deadline of Read, also of one that is running. A zero t clears it.
func (s *Stream) SetReadDeadline(t time.Time) error {
	if s.closing() {
		return errStreamClosed()
	}
	s.setDeadline(&s.read, t)
	return nil
}

// SetWriteDeadline sets the deadline of Write, also of one that is running. A zero t clears it.
func (s *Stream) SetWriteDeadline(t time.Time) error {
	if s.closing() {
		return errStreamClosed()
	}
	s.setDeadline(&s.write, t)
	return nil
}

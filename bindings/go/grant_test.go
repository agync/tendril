package tendril_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	tendril "github.com/agync/tendril/bindings/go"
)

var photoCaps = []string{"fs.read:/photos/*"}

type grantPair struct {
	host, client     *tendril.Endpoint
	addr             string
	hostID, clientID string
	wire             uint8
}

// pairConfirmed pairs a client with a host over wire, confirmed on both sides, with nothing granted.
func pairConfirmed(t *testing.T, wire uint8) grantPair {
	t.Helper()
	host := newPeer(t, t.TempDir(), "go-grant-host")
	client := newPeer(t, t.TempDir(), "go-grant-client")
	code, err := host.IssueCode("lan")
	if err != nil {
		t.Fatalf("IssueCode: %v", err)
	}
	addr, err := host.ServeDirect("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ServeDirect: %v", err)
	}
	accepted := make(chan acceptOutcome, 1)
	go func() {
		accept := host.PairAccept
		if wire == 2 {
			accept = host.PairV2Accept
		}
		res, err := accept(30_000)
		accepted <- acceptOutcome{res, err}
	}()
	var init tendril.PairInitiateResult
	if wire == 2 {
		init, err = client.PairV2Initiate(addr, "", code, "go-phone", "go", "")
	} else {
		init, err = client.PairInitiate(addr, "", code, "go-phone", "go")
	}
	if err != nil {
		t.Fatalf("pair initiate: %v", err)
	}
	acc := <-accepted
	if acc.err != nil {
		t.Fatalf("pair accept: %v", acc.err)
	}
	if err := host.ConfirmPeer(acc.res.DeviceID, acc.res.SAS); err != nil {
		t.Fatalf("ConfirmPeer: %v", err)
	}
	if err := client.ConfirmPeer(init.HostID, init.SAS); err != nil {
		t.Fatalf("client ConfirmPeer: %v", err)
	}
	return grantPair{host, client, addr, init.HostID, acc.res.DeviceID, wire}
}

// connect opens a session that names no grant.
func (p grantPair) connect(t *testing.T, skip bool) (*tendril.Session, *tendril.Session) {
	t.Helper()
	cs, hs, err := connectPair(t, p.host, p.wire == 2, func() (*tendril.Session, error) {
		return p.client.ConnectWithOptions(p.hostID, &tendril.ConnectOptions{
			Wire: p.wire, Endpoint: p.addr, SkipHeldGrant: skip,
		})
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() {
		_ = cs.Close()
		_ = hs.Close()
	})
	return cs, hs
}

func allows(t *testing.T, s *tendril.Session) bool {
	t.Helper()
	ok, err := s.AuthorizePath("fs.read", "/photos/a.jpg")
	if err != nil {
		t.Fatalf("AuthorizePath: %v", err)
	}
	return ok
}

func grantCode(err error) string {
	var grant *tendril.GrantError
	if errors.As(err, &grant) {
		return grant.Code
	}
	return ""
}

func TestGrantOnAnOpenSessionIsKeptByTheClient(t *testing.T) {
	for _, wire := range []uint8{1, 2} {
		p := pairConfirmed(t, wire)
		cs, hs := p.connect(t, false)
		if allows(t, hs) {
			t.Fatalf("wire %d: allowed before any grant", wire)
		}
		grant, err := hs.Grant(photoCaps, 3600)
		if err != nil {
			t.Fatalf("wire %d: Grant: %v", wire, err)
		}
		if !strings.Contains(grant, p.clientID) || !allows(t, hs) {
			t.Fatalf("wire %d: not allowed right after Grant: %s", wire, grant)
		}
		ev, err := cs.PollEvent(10_000)
		if err != nil || ev.Event != "grant_updated" {
			t.Fatalf("wire %d: client event %+v, %v", wire, ev, err)
		}
		if err := cs.CloseSession(1000, "done"); err != nil {
			t.Fatalf("wire %d: CloseSession: %v", wire, err)
		}
		_ = cs.Close()
		_ = hs.Close()

		for i, c := range []struct{ skip, want bool }{{false, true}, {true, false}, {false, true}} {
			cs, hs := p.connect(t, c.skip)
			if got := allows(t, hs); got != c.want {
				t.Errorf("wire %d, connect %d (skip %v): allowed %v, want %v", wire, i, c.skip, got, c.want)
			}
			_ = cs.Close()
			_ = hs.Close()
		}
	}
}

func TestGrantFailuresCarryStableCodes(t *testing.T) {
	p := pairConfirmed(t, 1)
	cs, hs := p.connect(t, false)

	// A dialed session grants nothing, and it is not a coded failure.
	if _, err := cs.Grant(photoCaps, 60); err == nil || grantCode(err) != "" {
		t.Errorf("Grant on a dialed session: %v", err)
	}
	for _, c := range []struct {
		caps []string
		ttl  uint64
		code string
	}{
		{[]string{"no spaces"}, 60, "invalid_capability"},
		{photoCaps, 0, "invalid_timestamp"},
		{[]string{"notes.sync:" + strings.Repeat("x", 32*1024)}, 60, "frame_too_large"},
	} {
		if _, err := hs.Grant(c.caps, c.ttl); grantCode(err) != c.code {
			t.Errorf("Grant: code %q, want %q (%v)", grantCode(err), c.code, err)
		}
	}
	if err := p.host.RevokePeer(p.clientID); err != nil {
		t.Fatalf("RevokePeer: %v", err)
	}
	if _, err := hs.Grant(photoCaps, 60); grantCode(err) != "peer_revoked" {
		t.Errorf("Grant for a revoked peer: %v", err)
	}

	p = pairConfirmed(t, 1)
	_, hs = p.connect(t, false)
	ended := func(when string) {
		t.Helper()
		_, err := hs.Grant(photoCaps, 60)
		if code := grantCode(err); code != "closed" && code != "session_closed" {
			t.Errorf("Grant %s: %v", when, err)
		}
	}
	if err := hs.CloseSession(1000, "done"); err != nil {
		t.Fatalf("CloseSession: %v", err)
	}
	ended("after CloseSession")
	_ = hs.Close()
	ended("after Close")
}

func TestCloseEndsABlockedGrant(t *testing.T) {
	p := pairConfirmed(t, 1)
	// The client never polls, so writes to it fill the path and then hold the writer.
	_, hs := p.connect(t, false)
	written := make(chan struct{}, 4096)
	filled := make(chan struct{})
	go func() {
		defer close(filled)
		chunk := make([]byte, 60_000)
		for i := 0; i < cap(written); i++ {
			if hs.SendData(chunk) != nil {
				return
			}
			written <- struct{}{}
		}
	}()
	for stalled := false; !stalled; {
		select {
		case <-written:
		case <-filled:
			t.Fatal("every write to a peer that reads nothing went through")
		case <-time.After(time.Second):
			stalled = true
		}
	}

	granted := make(chan error, 1)
	go func() {
		_, err := hs.Grant(photoCaps, 60)
		granted <- err
	}()
	select {
	case err := <-granted:
		t.Fatalf("Grant did not wait for the writer: %v", err)
	case <-time.After(time.Second):
	}
	within(t, "Close", func() { _ = hs.Close() })
	within(t, "Grant", func() {
		// Without the Close it fails with "timeout", by the write limit of 30 s.
		if err := <-granted; grantCode(err) != "closed" {
			t.Errorf("Grant ended by Close: %v", err)
		}
	})
	within(t, "SendData", func() { <-filled })
}

// Close while Grant runs, at no particular point of it.
func TestCloseDuringARunningGrant(t *testing.T) {
	p := pairConfirmed(t, 1)
	for i := 0; i < 8; i++ {
		cs, hs := p.connect(t, false)
		granted := make(chan error, 1)
		go func() {
			var err error
			for err == nil {
				_, err = hs.Grant(photoCaps, 60)
			}
			granted <- err
		}()
		time.Sleep(time.Duration(i) * 2 * time.Millisecond)
		within(t, "Close", func() { _ = hs.Close() })
		within(t, "Grant", func() {
			err := <-granted
			if code := grantCode(err); code != "closed" && code != "session_closed" {
				t.Errorf("Grant ended by Close: %v", err)
			}
		})
		_ = cs.Close()
	}
}

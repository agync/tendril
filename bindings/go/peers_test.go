package tendril_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	tendril "github.com/agync/tendril/bindings/go"
)

// wrongCode is well formed, so it reaches the host and is refused there.
const wrongCode = "TND-0000-0000"

func newPeer(t *testing.T, stateDir, hostID string) *tendril.Endpoint {
	t.Helper()
	ep, err := tendril.NewEndpoint(stateDir, hostID)
	if err != nil {
		t.Fatalf("NewEndpoint %s: %v", hostID, err)
	}
	t.Cleanup(func() { _ = ep.Close() })
	return ep
}

type acceptOutcome struct {
	res tendril.PairAcceptResult
	err error
}

// startAccept serves host and runs one long accept call.
func startAccept(t *testing.T, host *tendril.Endpoint) (string, <-chan acceptOutcome) {
	t.Helper()
	addr, err := host.ServeDirect("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ServeDirect: %v", err)
	}
	ch := make(chan acceptOutcome, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		res, err := host.PairAccept(30_000)
		ch <- acceptOutcome{res, err}
	}()
	t.Cleanup(func() {
		_ = host.Close()
		<-done
	})
	return addr, ch
}

// pairByCode leaves client and host pending on each other.
func pairByCode(t *testing.T, host, client *tendril.Endpoint) (string, tendril.PairAcceptResult, tendril.PairInitiateResult) {
	t.Helper()
	code, err := host.IssueCode("lan")
	if err != nil {
		t.Fatalf("IssueCode: %v", err)
	}
	addr, ch := startAccept(t, host)
	init, err := client.PairInitiate(addr, "", code, "go-phone", "go")
	if err != nil {
		t.Fatalf("PairInitiate: %v", err)
	}
	acc := <-ch
	if acc.err != nil {
		t.Fatalf("PairAccept: %v", acc.err)
	}
	return addr, acc.res, init
}

func onlyPeer(t *testing.T, ep *tendril.Endpoint) tendril.Peer {
	t.Helper()
	peers, err := ep.Peers()
	if err != nil {
		t.Fatalf("Peers: %v", err)
	}
	if len(peers) != 1 {
		t.Fatalf("want one peer, got %+v", peers)
	}
	return peers[0]
}

func pairingCode(err error) string {
	var pairing *tendril.PairingError
	if errors.As(err, &pairing) {
		return pairing.Code
	}
	return ""
}

func TestPeersAfterPairingRevokeAndReopen(t *testing.T) {
	dir := t.TempDir()
	host := newPeer(t, dir, "go-peers-host")
	client := newPeer(t, "", "go-peers-client")
	if peers, err := host.Peers(); err != nil || len(peers) != 0 {
		t.Fatalf("a new roster has no peers: %+v, %v", peers, err)
	}
	_, acc, _ := pairByCode(t, host, client)

	got := onlyPeer(t, host)
	if got.PeerID != acc.DeviceID || got.DeviceID != acc.DeviceID || got.State != "pending" ||
		got.Name != "go-phone" || got.Kind != "go" || got.Direction != "device" ||
		got.MinWireVersion != 1 || got.Fingerprint == "" || got.HasRoutes ||
		got.UnlinkedKeyHint || len(got.SharedSigningKeyPeers) != 0 {
		t.Fatalf("unexpected pending peer: %+v", got)
	}
	if err := host.ConfirmPeer(acc.DeviceID, acc.SAS); err != nil {
		t.Fatalf("ConfirmPeer: %v", err)
	}
	if got = onlyPeer(t, host); got.State != "active" {
		t.Fatalf("unexpected confirmed peer: %+v", got)
	}
	if err := host.RevokePeer(acc.DeviceID); err != nil {
		t.Fatalf("RevokePeer: %v", err)
	}
	if got = onlyPeer(t, host); got.State != "revoked" {
		t.Fatalf("unexpected revoked peer: %+v", got)
	}

	if err := host.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	reopened := newPeer(t, dir, "go-peers-host")
	if again := onlyPeer(t, reopened); !reflect.DeepEqual(again, got) {
		t.Fatalf("reopened peer %+v, want %+v", again, got)
	}
}

func TestPeersFlagsSharedSigningKeyHint(t *testing.T) {
	dir := t.TempDir()
	host := newPeer(t, dir, "go-hint-host")
	addr, err := host.ServeDirect("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ServeDirect: %v", err)
	}
	pairOne := func(name string) (string, *tendril.Endpoint, string) {
		t.Helper()
		client := newPeer(t, "", name)
		code, err := host.IssueCode("lan")
		if err != nil {
			t.Fatalf("IssueCode: %v", err)
		}
		ch := make(chan acceptOutcome, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			res, err := host.PairAccept(30_000)
			ch <- acceptOutcome{res, err}
		}()
		t.Cleanup(func() {
			_ = host.Close()
			<-done
		})
		initRes, err := client.PairInitiate(addr, "", code, name, "go")
		if err != nil {
			t.Fatalf("PairInitiate %s: %v", name, err)
		}
		acc := <-ch
		if acc.err != nil {
			t.Fatalf("PairAccept %s: %v", name, acc.err)
		}
		if err := host.ConfirmPeer(acc.res.DeviceID, acc.res.SAS); err != nil {
			t.Fatalf("ConfirmPeer %s: %v", name, err)
		}
		return acc.res.DeviceID, client, initRes.SAS
	}
	idA, clientA, sasA := pairOne("go-hint-a")
	idB, _, _ := pairOne("go-hint-b")
	idC, _, _ := pairOne("go-hint-c")
	if err := clientA.ConfirmPeer("go-hint-host", sasA); err != nil {
		t.Fatalf("client ConfirmPeer: %v", err)
	}
	if hostRow := onlyPeer(t, clientA); hostRow.Direction != "host" || hostRow.UnlinkedKeyHint {
		t.Fatalf("unexpected client host row: %+v", hostRow)
	}
	if err := host.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rosterPath := filepath.Join(dir, "roster.json")
	raw, err := os.ReadFile(rosterPath)
	if err != nil {
		t.Fatalf("ReadFile roster.json: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("Unmarshal roster.json: %v", err)
	}
	entries := doc["entries"].(map[string]any)
	entryA := entries[idA].(map[string]any)
	entryB := entries[idB].(map[string]any)
	entryB["signing_pub"] = entryA["signing_pub"]
	updated, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("Marshal roster.json: %v", err)
	}
	if err := os.WriteFile(rosterPath, updated, 0o600); err != nil {
		t.Fatalf("WriteFile roster.json: %v", err)
	}

	reopened := newPeer(t, dir, "go-hint-host")
	peers, err := reopened.Peers()
	if err != nil {
		t.Fatalf("Peers: %v", err)
	}
	byID := make(map[string]tendril.Peer, len(peers))
	for _, p := range peers {
		byID[p.PeerID] = p
	}
	if !byID[idA].UnlinkedKeyHint || !slices.Equal(byID[idA].SharedSigningKeyPeers, []string{idB}) {
		t.Fatalf("peer A hint mismatch: %+v", byID[idA])
	}
	if !byID[idB].UnlinkedKeyHint || !slices.Equal(byID[idB].SharedSigningKeyPeers, []string{idA}) {
		t.Fatalf("peer B hint mismatch: %+v", byID[idB])
	}
	if byID[idC].UnlinkedKeyHint || len(byID[idC].SharedSigningKeyPeers) != 0 {
		t.Fatalf("peer C should not have hint: %+v", byID[idC])
	}
}

func TestRevokePeerListingNamesWhatSharesAKey(t *testing.T) {
	host := newPeer(t, t.TempDir(), "go-listing-host")
	client := newPeer(t, "", "go-listing-client")
	_, acc, _ := pairByCode(t, host, client)
	if err := host.ConfirmPeer(acc.DeviceID, acc.SAS); err != nil {
		t.Fatalf("ConfirmPeer: %v", err)
	}
	info, err := client.Info()
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	signing, err := base64.RawURLEncoding.DecodeString(info.SigningPub)
	if err != nil {
		t.Fatalf("decode signing_pub: %v", err)
	}
	if err := host.AddTrustAnchor("ci", signing); err != nil {
		t.Fatalf("AddTrustAnchor: %v", err)
	}

	if _, err := host.RevokePeerListing("nobody", nil); err == nil {
		t.Fatal("an unknown peer must fail")
	}
	also, err := host.RevokePeerListing(acc.DeviceID, nil)
	if err != nil {
		t.Fatalf("RevokePeerListing: %v", err)
	}
	want := tendril.AlsoRevoked{ID: "ci", Name: "ci", Kind: "trust_anchor", Reason: "same_signing_key"}
	if len(also) != 1 || also[0] != want {
		t.Fatalf("also revoked %+v, want %+v", also, want)
	}
	if got := onlyPeer(t, host); got.State != "revoked" {
		t.Fatalf("unexpected revoked peer: %+v", got)
	}
	again, err := host.RevokePeerListing(acc.DeviceID, nil)
	if err != nil || len(again) != 0 {
		t.Fatalf("nothing is left to list: %+v, %v", again, err)
	}
}

// encodePath is the documented encoder: JavaScript's encodeURIComponent on each segment.
func encodePath(path string) string {
	fix := strings.NewReplacer("+", "%20", "%21", "!", "%27", "'", "%28", "(", "%29", ")")
	segments := strings.Split(path, "/")
	for i, s := range segments {
		segments[i] = fix.Replace(url.QueryEscape(s))
	}
	return strings.Join(segments, "/")
}

// sharedPaths are encoded to the same text by every binding.
var sharedPaths = []struct{ name, encoded string }{
	{"/docs/a&b (1)+\u00e9?#%'!~", "/docs/a%26b%20(1)%2B%C3%A9%3F%23%25'!~"},
	{"/docs/e\u0301", "/docs/e%CC%81"},
}

func TestSessionPathAndAuthorizePath(t *testing.T) {
	encode := encodePath
	for _, p := range sharedPaths {
		if got := encode(p.name); got != p.encoded {
			t.Errorf("encode(%q) = %q, want %q", p.name, got, p.encoded)
		}
		if got, err := url.PathUnescape(p.encoded); err != nil || got != p.name {
			t.Errorf("PathUnescape(%q) = %q, %v, want %q", p.encoded, got, err, p.name)
		}
	}
	const name = "/docs/Summer 2026 ~ été (1)+?#%.txt"
	for _, p := range []string{name, "/docs/a+b c", "/docs/what?", "/docs/#1", "/docs/100%", "/docs/été"} {
		if got, err := url.PathUnescape(encode(p)); err != nil || got != p {
			t.Fatalf("PathUnescape(%q) = %q, %v, want %q", encode(p), got, err, p)
		}
	}

	host := newPeer(t, "", "go-path-host")
	client := newPeer(t, "", "go-path-client")
	addr, acc, init := pairByCode(t, host, client)
	if err := host.ConfirmPeer(acc.DeviceID, acc.SAS); err != nil {
		t.Fatalf("ConfirmPeer: %v", err)
	}
	if err := client.ConfirmPeer(init.HostID, init.SAS); err != nil {
		t.Fatalf("client ConfirmPeer: %v", err)
	}
	caps := []string{"fs.read:/photos/*", "fs.read:" + encode(name)}
	for _, p := range sharedPaths {
		caps = append(caps, "fs.read:"+p.encoded)
	}
	grant, err := host.MintGrant(acc.DeviceID, caps, 3600)
	if err != nil {
		t.Fatalf("MintGrant: %v", err)
	}
	cs, hs, err := connectPair(t, host, false, func() (*tendril.Session, error) {
		return client.Connect(addr, "", init.HostID, grant)
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	for _, s := range []*tendril.Session{cs, hs} {
		if path, err := s.Path(); err != nil || path != "direct" {
			t.Fatalf("Path() = %q, %v", path, err)
		}
		route, err := s.Route()
		if err != nil || route != (tendril.SessionRoute{Provider: "direct", PathClass: "lan", Upgraded: false}) {
			t.Fatalf("Route() = %+v, %v", route, err)
		}
		raw, err := s.RouteJSON()
		if err != nil || strings.Contains(raw, "127.0.0.1") {
			t.Fatalf("RouteJSON() = %q, %v", raw, err)
		}
	}
	for _, c := range []struct {
		action, path string
		want         bool
	}{
		{"fs.read", "/photos/a.jpg", true},
		{"fs.read", encode(name), true},
		{"fs.read", name, false},
		{"fs.write", "/photos/a.jpg", false},
		{"fs.read", "/music/a.mp3", false},
		{"fs.read", "/photos/../etc/passwd", false},
		{"fs.read", "/photos/%2e%2e/x", false},
		{"fs.read", "/photos/%c3%a9", false},
		{"fs.read", "/photos/%", false},
		{"fs.read", "/photos/..?x", false},
		{"fs.read", "/photos/..#x", false},
	} {
		got, err := hs.AuthorizePath(c.action, c.path)
		if err != nil {
			t.Fatalf("AuthorizePath(%q, %q): %v", c.action, c.path, err)
		}
		if got != c.want {
			t.Errorf("AuthorizePath(%q, %q) = %v, want %v", c.action, c.path, got, c.want)
		}
	}
	for _, p := range sharedPaths {
		if ok, err := hs.AuthorizePath("fs.read", encode(p.name)); err != nil || !ok {
			t.Errorf("AuthorizePath(%q) = %v, %v", encode(p.name), ok, err)
		}
	}
	if _, err := hs.AuthorizePath("fs.read", "/photos/a\x00b"); err == nil {
		t.Error("a path with a NUL byte must be an error")
	}

	_ = hs.Close()
	if _, err := hs.Path(); err == nil {
		t.Error("Path on a closed session succeeded")
	}
	if _, err := hs.AuthorizePath("fs.read", "/photos/a.jpg"); err == nil {
		t.Error("AuthorizePath on a closed session succeeded")
	}
}

func TestPairingFailuresCarryStableCodes(t *testing.T) {
	host := newPeer(t, "", "go-codes-host")
	client := newPeer(t, "", "go-codes-client")

	// A malformed code is refused before any dial: nothing listens on this address.
	for _, v2 := range []bool{false, true} {
		var err error
		if v2 {
			_, err = client.PairV2Initiate("127.0.0.1:9", "", "nonsense", "go", "go", "")
		} else {
			_, err = client.PairInitiate("127.0.0.1:9", "", "nonsense", "go", "go")
		}
		if got := pairingCode(err); got != "pairing_code_invalid" {
			t.Errorf("malformed code (v2=%v): %q, %v", v2, got, err)
		}
	}

	_, acc, _ := pairByCode(t, host, client)
	for _, c := range []struct{ peer, sas, code string }{
		{acc.DeviceID, "0000 0000 0000 0000", "pairing_sas_mismatch"},
		{acc.DeviceID, "", "pairing_sas_required"},
		{"dev_0000000000000000", "", "peer_not_found"},
	} {
		err := host.ConfirmPeer(c.peer, c.sas)
		if got := pairingCode(err); got != c.code {
			t.Errorf("ConfirmPeer(%q, %q): code %q, want %q (%v)", c.peer, c.sas, got, c.code, err)
		}
	}
}

func TestOnePairAcceptOutlivesAWrongCode(t *testing.T) {
	host := newPeer(t, "", "go-wrong-host")
	client := newPeer(t, "", "go-wrong-client")
	code, err := host.IssueCode("lan")
	if err != nil {
		t.Fatalf("IssueCode: %v", err)
	}
	addr, ch := startAccept(t, host)

	_, err = client.PairInitiate(addr, "", wrongCode, "go", "go")
	if got := pairingCode(err); got != "pairing_auth_failed" {
		t.Fatalf("wrong code: %q, %v", got, err)
	}
	if !strings.Contains(err.Error(), "unauthorized") {
		t.Errorf("the message is lost: %v", err)
	}
	select {
	case acc := <-ch:
		t.Fatalf("a wrong code ended the accept call: %+v", acc)
	default:
	}
	init, err := client.PairInitiate(addr, "", code, "go", "go")
	if err != nil {
		t.Fatalf("PairInitiate: %v", err)
	}
	if acc := <-ch; acc.err != nil || acc.res.SAS != init.SAS {
		t.Fatalf("accept: %+v", acc)
	}
}

// within fails the test when fn has not returned in time.
func within(t *testing.T, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatalf("%s did not return", what)
	}
}

func TestCloseEndsWaitingCalls(t *testing.T) {
	host := newPeer(t, "", "go-close-host")
	client := newPeer(t, "", "go-close-client")
	addr, acc, init := pairByCode(t, host, client)
	if err := host.ConfirmPeer(acc.DeviceID, acc.SAS); err != nil {
		t.Fatalf("ConfirmPeer: %v", err)
	}
	if err := client.ConfirmPeer(init.HostID, init.SAS); err != nil {
		t.Fatalf("client ConfirmPeer: %v", err)
	}
	cs, _, err := connectPair(t, host, false, func() (*tendril.Session, error) {
		return client.Connect(addr, "", init.HostID, "")
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}

	polled := make(chan error, 1)
	go func() {
		for {
			if _, err := cs.PollEvent(60_000); err != nil {
				polled <- err
				return
			}
		}
	}()
	time.Sleep(200 * time.Millisecond)
	within(t, "Session.Close", func() { _ = cs.Close() })
	within(t, "PollEvent", func() {
		if err := <-polled; !errors.Is(err, io.EOF) && !strings.Contains(err.Error(), "freed") {
			t.Errorf("PollEvent after Close: %v", err)
		}
	})

	for _, waiting := range []struct {
		name string
		wait func(*tendril.Endpoint) error
	}{
		{"PairAccept", func(ep *tendril.Endpoint) error {
			_, err := ep.PairAccept(60_000)
			return err
		}},
		{"AcceptSession", func(ep *tendril.Endpoint) error {
			_, err := ep.AcceptSession(60_000)
			return err
		}},
	} {
		ep := newPeer(t, "", "go-close-wait")
		if _, err := ep.ServeDirect("127.0.0.1:0"); err != nil {
			t.Fatalf("ServeDirect: %v", err)
		}
		ended := make(chan error, 1)
		go func() { ended <- waiting.wait(ep) }()
		time.Sleep(200 * time.Millisecond)
		within(t, "Endpoint.Close", func() { _ = ep.Close() })
		within(t, waiting.name, func() {
			if err := <-ended; err == nil {
				t.Errorf("%s succeeded on a closed endpoint", waiting.name)
			}
		})
	}
}

func TestSessionWriteLimitIsRefusedOutsideItsRange(t *testing.T) {
	ep := newPeer(t, "", "go-limit-host")
	for _, ms := range []uint64{1000, 120000} {
		if err := ep.ConfigureRoutes(tendril.RouteConfig{SessionWriteTimeoutMs: ms}); err != nil {
			t.Fatalf("ConfigureRoutes(%d): %v", ms, err)
		}
	}
	for _, ms := range []uint64{999, 120001} {
		err := ep.ConfigureRoutes(tendril.RouteConfig{SessionWriteTimeoutMs: ms})
		if err == nil || !strings.Contains(err.Error(), "session_write_timeout_ms") {
			t.Fatalf("ConfigureRoutes(%d) = %v, want a refusal naming the key", ms, err)
		}
	}
	// A refused value is not kept for the next merge.
	if err := ep.ConfigureRoutes(tendril.RouteConfig{RoutePolicy: "committed_only"}); err != nil {
		t.Fatalf("ConfigureRoutes after a refusal: %v", err)
	}
}

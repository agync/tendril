package tendril_test

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	tendril "github.com/agync/tendril/bindings/go"
)

const shareRoutesDomain = "tendril-share-routes-v1\x00"

func asShareError(t *testing.T, err error) *tendril.ShareError {
	t.Helper()
	var se *tendril.ShareError
	if !errors.As(err, &se) {
		t.Fatalf("error %v is not a *ShareError", err)
	}
	return se
}

func sharePctEncode(input string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(input))
	for i := 0; i < len(input); i++ {
		c := input[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~'
		if isUnreserved {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&0x0f])
		}
	}
	return b.String()
}

func testShareID(t *testing.T) string {
	t.Helper()
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return "shr_" + hex.EncodeToString(raw[:])
}

func testShareB64Random32(t *testing.T) string {
	t.Helper()
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func testShareX25519PubB64(t *testing.T) string {
	t.Helper()
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("X25519 GenerateKey: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
}

func testShareEd25519(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 GenerateKey: %v", err)
	}
	return priv, base64.RawURLEncoding.EncodeToString(pub)
}

type shareFixtureOpts struct {
	host string
	sid  string
	sk   string
	k    string
	sh   string
	id   string
	seq  *uint64
	aud  string
	sub  string
	rp   string
	ep   []string
	exp  *uint64
	rq   *uint64
}

func buildSignedShareURI(t *testing.T, opts shareFixtureOpts) (uri, sid, sk, k, sh string) {
	t.Helper()
	if opts.host == "" {
		opts.host = "share-host"
	}
	if opts.sid == "" {
		opts.sid = testShareID(t)
	}
	if opts.sk == "" {
		opts.sk = testShareB64Random32(t)
	}
	if opts.k == "" {
		opts.k = testShareX25519PubB64(t)
	}
	if opts.sh == "" {
		opts.sh = testShareB64Random32(t)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "tendril://share?v=1&host=%s&sid=%s&sk=%s&k=%s&sh=%s",
		sharePctEncode(opts.host), opts.sid, opts.sk, opts.k, opts.sh)
	if opts.id != "" {
		fmt.Fprintf(&b, "&id=%s", sharePctEncode(opts.id))
	}
	if opts.seq != nil {
		fmt.Fprintf(&b, "&seq=%d", *opts.seq)
	}
	if opts.aud != "" {
		fmt.Fprintf(&b, "&aud=%s", opts.aud)
	}
	if opts.sub != "" {
		fmt.Fprintf(&b, "&sub=%s", opts.sub)
	}
	if opts.rp != "" {
		fmt.Fprintf(&b, "&rp=%s", opts.rp)
	}
	if len(opts.ep) > 0 {
		encoded := make([]string, len(opts.ep))
		for i, hint := range opts.ep {
			encoded[i] = sharePctEncode(hint)
		}
		fmt.Fprintf(&b, "&ep=%s", strings.Join(encoded, ","))
	}
	if opts.exp != nil {
		fmt.Fprintf(&b, "&exp=%d", *opts.exp)
	}
	if opts.rq != nil {
		fmt.Fprintf(&b, "&rq=%d", *opts.rq)
		priv, _ := testShareEd25519(t)
		sig := ed25519.Sign(priv, []byte(shareRoutesDomain+b.String()))
		fmt.Fprintf(&b, "&rs=%s", base64.RawURLEncoding.EncodeToString(sig))
	}
	return b.String(), opts.sid, opts.sk, opts.k, opts.sh
}

func TestParseShareURI(t *testing.T) {
	_, relayPub := testShareEd25519(t)
	devSub := testShareX25519PubB64(t)
	anchorSub := testShareB64Random32(t)
	rq := uint64(1)
	seq := uint64(3)
	exp := uint64(1_900_000_000)
	relayHint := "wss://relay.example/v1/relay"

	cases := []struct {
		name    string
		opts    shareFixtureOpts
		wantAud string
		wantSub string
	}{
		{
			name:    "any omitted",
			opts:    shareFixtureOpts{id: "host-a", seq: &seq, rp: relayPub, ep: []string{relayHint}, exp: &exp, rq: &rq},
			wantAud: "any",
		},
		{
			name:    "any explicit",
			opts:    shareFixtureOpts{aud: "any", ep: []string{"wt://127.0.0.1:4433"}, rq: &rq},
			wantAud: "any",
		},
		{
			name:    "claim",
			opts:    shareFixtureOpts{aud: "claim", rp: relayPub, ep: []string{relayHint}, rq: &rq},
			wantAud: "claim",
		},
		{
			name:    "device",
			opts:    shareFixtureOpts{aud: "device", sub: devSub, ep: []string{"broker+wss://broker.example/b"}, rq: &rq},
			wantAud: "device",
			wantSub: devSub,
		},
		{
			name:    "anchor",
			opts:    shareFixtureOpts{aud: "anchor", sub: anchorSub, rp: relayPub, ep: []string{relayHint}, rq: &rq},
			wantAud: "anchor",
			wantSub: anchorSub,
		},
	}

	for _, tc := range cases {
		uri, sid, sk, k, sh := buildSignedShareURI(t, tc.opts)
		for _, raw := range []string{uri, "#" + uri, "https://app.example/open#" + uri} {
			parsed, err := tendril.ParseShareURI(raw)
			if err != nil {
				t.Fatalf("%s: ParseShareURI: %v", tc.name, err)
			}
			encoded, err := json.Marshal(parsed)
			if err != nil {
				t.Fatalf("%s: Marshal: %v", tc.name, err)
			}
			var fields map[string]any
			if err := json.Unmarshal(encoded, &fields); err != nil {
				t.Fatalf("%s: Unmarshal: %v", tc.name, err)
			}
			if _, hasSK := fields["sk"]; hasSK || strings.Contains(string(encoded), sk) {
				t.Fatalf("%s: sk leaked in parsed JSON", tc.name)
			}
			if parsed.V != 1 || parsed.Host != "share-host" || parsed.SID != sid ||
				parsed.K != k || parsed.SH != sh || parsed.Aud != tc.wantAud ||
				parsed.RQ != 1 || len(parsed.RS) != 86 || !slices.Equal(parsed.EP, tc.opts.ep) {
				t.Fatalf("%s: unexpected parsed share URI: %+v", tc.name, parsed)
			}
			if tc.wantSub == "" {
				if parsed.Sub != nil {
					t.Fatalf("%s: expected nil sub, got %q", tc.name, *parsed.Sub)
				}
			} else if parsed.Sub == nil || *parsed.Sub != tc.wantSub {
				t.Fatalf("%s: sub mismatch: %+v", tc.name, parsed.Sub)
			}
		}
	}

	valid, sid, sk, _, _ := buildSignedShareURI(t, shareFixtureOpts{ep: []string{"wt://127.0.0.1:4433"}, rq: &rq})
	unsigned, _, _, _, _ := buildSignedShareURI(t, shareFixtureOpts{ep: []string{"wt://127.0.0.1:4433"}})
	missingRS := valid[:strings.LastIndex(valid, "&rs=")]
	outOfOrder := strings.Replace(valid, "host=share-host&sid="+sid, "sid="+sid+"&host=share-host", 1)
	longHint := "wss://relay.example/" + strings.Repeat("a", 220)
	over1024, _, _, _, _ := buildSignedShareURI(t, shareFixtureOpts{
		rp: relayPub,
		ep: []string{longHint, longHint, longHint, longHint},
		rq: &rq,
	})
	v2Relay, _, _, _, _ := buildSignedShareURI(t, shareFixtureOpts{ep: []string{"wss://relay.example/v2/relay"}, rq: &rq})
	v2P2p, _, _, _, _ := buildSignedShareURI(t, shareFixtureOpts{ep: []string{"iroh://v2"}, rq: &rq})
	localIPC, _, _, _, _ := buildSignedShareURI(t, shareFixtureOpts{ep: []string{"local:tendril"}, rq: &rq})
	unixIPC, _, _, _, _ := buildSignedShareURI(t, shareFixtureOpts{ep: []string{"unix:///tmp/tendril.sock"}, rq: &rq})

	bad := []struct {
		name string
		raw  string
	}{
		{"raw sk before #", "https://app.example/open?sk=" + sk + "#" + valid},
		{"encoded sk before #", "https://app.example/open?%73%6b%3dabc#" + valid},
		{"raw scheme before #", "https://app.example/open?u=tendril://share#" + valid},
		{"encoded scheme before #", "https://app.example/open?u=tendril%3A%2F%2Fshare#" + valid},
		{"wrapper over 2048 bytes", "https://app.example/" + strings.Repeat("a", 2050) + "#" + valid},
		{"uri over 1024 bytes", over1024},
		{"unsigned", unsigned},
		{"missing rs", missingRS},
		{"out of order", outOfOrder},
		{"v2 relay hint", v2Relay},
		{"v2 p2p hint", v2P2p},
		{"local ipc hint", localIPC},
		{"unix ipc hint", unixIPC},
	}
	for _, tc := range bad {
		_, err := tendril.ParseShareURI(tc.raw)
		if se := asShareError(t, err); se.Code != "invalid_share_uri" {
			t.Fatalf("%s: got code %q, want invalid_share_uri (%v)", tc.name, se.Code, err)
		}
	}
}

func TestShareLifecycleAndErrors(t *testing.T) {
	host := newPeer(t, "", "go-share-life-host")
	cli := newPeer(t, "", "go-share-life-cli")

	ttl := uint64(600)
	issued, err := host.IssueShareURI(tendril.IssueShareOptions{
		Caps:          []string{"fs.read"},
		Label:         "life-share",
		TTLSecs:       &ttl,
		Audience:      "any",
		MaxConcurrent: 4,
	})
	if err != nil {
		t.Fatalf("IssueShareURI: %v", err)
	}
	if !strings.HasPrefix(issued.ShareID, "shr_") || issued.ExpiresAt == nil || issued.Audience != "any" {
		t.Fatalf("unexpected issued share: %+v", issued)
	}
	parsed, err := tendril.ParseShareURI(issued.URI)
	if err != nil {
		t.Fatalf("ParseShareURI(issued.URI): %v", err)
	}
	if parsed.SID != issued.ShareID {
		t.Fatalf("parsed SID %q != issued %q", parsed.SID, issued.ShareID)
	}

	shares, err := host.ListShares()
	if err != nil {
		t.Fatalf("ListShares: %v", err)
	}
	if len(shares) != 1 || shares[0].ShareID != issued.ShareID || shares[0].MaxConcurrent != 4 {
		t.Fatalf("unexpected shares: %+v", shares)
	}
	rawList, err := json.Marshal(shares)
	if err != nil {
		t.Fatalf("Marshal ListShares: %v", err)
	}
	if strings.Contains(string(rawList), `"sk"`) || strings.Contains(string(rawList), "transport_seed") {
		t.Fatalf("ListShares leaked secret field: %s", rawList)
	}

	if err := host.WithdrawShare(issued.ShareID); err != nil {
		t.Fatalf("WithdrawShare: %v", err)
	}
	if se := asShareError(t, host.WithdrawShare(issued.ShareID)); se.Code != "share_not_found" {
		t.Fatalf("repeat WithdrawShare code %q, want share_not_found", se.Code)
	}
	if se := asShareError(t, host.KickShareDevice(issued.ShareID, "dev_0000000000000000")); se.Code != "share_not_found" {
		t.Fatalf("KickShareDevice missing share code %q, want share_not_found", se.Code)
	}
	after, err := host.ListShares()
	if err != nil || len(after) != 0 {
		t.Fatalf("expected empty shares after withdraw: %+v err=%v", after, err)
	}

	for _, caps := range [][]string{
		{},
		{"session.open"},
		{"pair.mint"},
		{"roster.write"},
		{"group.add"},
		{"share.redeem"},
	} {
		_, err := host.IssueShareURI(tendril.IssueShareOptions{Caps: caps})
		if se := asShareError(t, err); se.Code != "share_capability_disallowed" {
			t.Fatalf("caps %v: got code %q, want share_capability_disallowed", caps, se.Code)
		}
	}

	rq := uint64(1)
	pastExp := uint64(time.Now().Unix()) - 120
	expiredURI, _, _, _, _ := buildSignedShareURI(t, shareFixtureOpts{
		ep:  []string{"wt://127.0.0.1:4433"},
		exp: &pastExp,
		rq:  &rq,
	})
	if _, err := cli.ConnectShare(expiredURI, nil); asShareError(t, err).Code != "share_expired" {
		t.Fatalf("ConnectShare expired code %q, want share_expired", asShareError(t, err).Code)
	}
	unsignedURI, _, _, _, _ := buildSignedShareURI(t, shareFixtureOpts{
		ep: []string{"wt://127.0.0.1:4433"},
	})
	if _, err := cli.ConnectShare(unsignedURI, nil); asShareError(t, err).Code != "invalid_share_uri" {
		t.Fatalf("ConnectShare unsigned code %q, want invalid_share_uri", asShareError(t, err).Code)
	}
}

func waitSessionCutoff(t *testing.T, sess *tendril.Session, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		ev, err := sess.PollEvent(500)
		if errors.Is(err, io.EOF) || err != nil {
			if errors.Is(err, tendril.ErrWouldBlock) {
				continue
			}
			return
		}
		if ev != nil && ev.Event == "closed" {
			return
		}
	}
	t.Fatal("share session did not close after withdrawal or kick")
}

func TestShareLoopbackConnectKickAndWithdraw(t *testing.T) {
	host := newPeer(t, "", "go-share-loop-host")
	cli := newPeer(t, "", "go-share-loop-cli")
	addr, err := host.ServeDirect("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ServeDirect: %v", err)
	}

	// Any share: connect, authorize, exchange data, withdraw, confirm cutoff and reconnect failure.
	anyShare, err := host.IssueShareURI(tendril.IssueShareOptions{
		Caps:           []string{"fs.read"},
		Label:          "any-loop",
		Audience:       "any",
		AdvertiseLocal: true,
	})
	if err != nil {
		t.Fatalf("IssueShareURI any: %v", err)
	}
	acceptCh := make(chan *tendril.Session, 1)
	acceptErrCh := make(chan error, 1)
	go func() {
		s, err := host.AcceptV2(10_000)
		if err != nil {
			acceptErrCh <- err
			return
		}
		acceptCh <- s
	}()
	cliSess, err := cli.ConnectShare(anyShare.URI, &tendril.ConnectShareOptions{Endpoint: addr})
	if err != nil {
		t.Fatalf("ConnectShare any: %v", err)
	}
	defer cliSess.Close()
	var hostSess *tendril.Session
	select {
	case hostSess = <-acceptCh:
		defer hostSess.Close()
	case err := <-acceptErrCh:
		t.Fatalf("AcceptV2 any: %v", err)
	case <-time.After(12 * time.Second):
		t.Fatal("AcceptV2 any timed out")
	}

	if ok, err := hostSess.Authorize("fs.read"); err != nil || !ok {
		t.Fatalf("expected fs.read allowed: ok=%v err=%v", ok, err)
	}
	if ok, err := hostSess.Authorize("shell.exec"); err != nil || ok {
		t.Fatalf("expected shell.exec denied: ok=%v err=%v", ok, err)
	}
	if err := cliSess.SendData([]byte("hello-share")); err != nil {
		t.Fatalf("SendData: %v", err)
	}
	ev, err := hostSess.PollEvent(3_000)
	if err != nil || ev == nil || ev.Event != "data" {
		t.Fatalf("PollEvent data: ev=%+v err=%v", ev, err)
	}
	gotData, err := base64.RawURLEncoding.DecodeString(ev.DataB64)
	if err != nil || string(gotData) != "hello-share" {
		t.Fatalf("unexpected share data: %q err=%v", gotData, err)
	}

	if err := host.WithdrawShare(anyShare.ShareID); err != nil {
		t.Fatalf("WithdrawShare any: %v", err)
	}
	waitSessionCutoff(t, hostSess, 5*time.Second)
	waitSessionCutoff(t, cliSess, 5*time.Second)
	reacceptDone := make(chan struct{})
	var reacceptSess *tendril.Session
	var reacceptErr error
	go func() {
		defer close(reacceptDone)
		reacceptSess, reacceptErr = host.AcceptV2(2_000)
	}()
	reconnSess, reconnErr := cli.ConnectShare(anyShare.URI, &tendril.ConnectShareOptions{Endpoint: addr})
	if reconnSess != nil {
		_ = reconnSess.Close()
	}
	select {
	case <-reacceptDone:
	case <-time.After(5 * time.Second):
		t.Fatal("AcceptV2 after withdrawal did not return")
	}
	if reacceptSess != nil {
		_ = reacceptSess.Close()
		t.Fatal("host admitted session after share withdrawal")
	}
	if reacceptErr == nil {
		t.Fatal("expected AcceptV2 error after share withdrawal")
	}
	if reconnErr == nil {
		t.Fatal("expected reconnect after withdrawal to fail")
	}

	// Claim share: connect, inspect claimed device, kick, confirm kicked and reconnect failure.
	claimShare, err := host.IssueShareURI(tendril.IssueShareOptions{
		Caps:           []string{"fs.read"},
		Label:          "claim-loop",
		Audience:       "claim",
		MaxDevices:     2,
		AdvertiseLocal: true,
	})
	if err != nil {
		t.Fatalf("IssueShareURI claim: %v", err)
	}
	go func() {
		s, err := host.AcceptV2(10_000)
		if err != nil {
			acceptErrCh <- err
			return
		}
		acceptCh <- s
	}()
	ephemeralFalse := false
	claimCliSess, err := cli.ConnectShare(claimShare.URI, &tendril.ConnectShareOptions{
		Endpoint:          addr,
		Name:              "go-guest",
		EphemeralIdentity: &ephemeralFalse,
	})
	if err != nil {
		t.Fatalf("ConnectShare claim: %v", err)
	}
	defer claimCliSess.Close()
	var claimHostSess *tendril.Session
	select {
	case hs := <-acceptCh:
		claimHostSess = hs
		defer claimHostSess.Close()
	case err := <-acceptErrCh:
		t.Fatalf("AcceptV2 claim: %v", err)
	case <-time.After(12 * time.Second):
		t.Fatal("AcceptV2 claim timed out")
	}

	shares, err := host.ListShares()
	if err != nil || len(shares) != 1 || len(shares[0].ClaimedDevices) != 1 {
		t.Fatalf("unexpected claim share list: %+v err=%v", shares, err)
	}
	claimed := shares[0].ClaimedDevices[0]
	if claimed.Kicked || claimed.Name == nil || *claimed.Name != "go-guest" {
		t.Fatalf("unexpected claimed device: %+v", claimed)
	}
	if err := host.KickShareDevice(claimShare.ShareID, claimed.DeviceID); err != nil {
		t.Fatalf("KickShareDevice: %v", err)
	}
	sharesAfterKick, err := host.ListShares()
	if err != nil || len(sharesAfterKick) != 1 || len(sharesAfterKick[0].ClaimedDevices) != 1 || !sharesAfterKick[0].ClaimedDevices[0].Kicked {
		t.Fatalf("expected kicked=true after KickShareDevice: %+v err=%v", sharesAfterKick, err)
	}
	waitSessionCutoff(t, claimHostSess, 5*time.Second)
	waitSessionCutoff(t, claimCliSess, 5*time.Second)
	kickedAcceptDone := make(chan struct{})
	var kickedAcceptSess *tendril.Session
	var kickedAcceptErr error
	go func() {
		defer close(kickedAcceptDone)
		kickedAcceptSess, kickedAcceptErr = host.AcceptV2(2_000)
	}()
	kickedSess, kickedErr := cli.ConnectShare(claimShare.URI, &tendril.ConnectShareOptions{
		Endpoint:          addr,
		EphemeralIdentity: &ephemeralFalse,
	})
	if kickedErr == nil && kickedSess != nil {
		waitSessionCutoff(t, kickedSess, 3*time.Second)
		_ = kickedSess.Close()
	}
	select {
	case <-kickedAcceptDone:
	case <-time.After(5 * time.Second):
		t.Fatal("AcceptV2 after kick did not return")
	}
	if kickedAcceptSess != nil {
		_ = kickedAcceptSess.Close()
		t.Fatal("host admitted kicked device session")
	}
	if kickedAcceptErr == nil {
		t.Fatal("expected AcceptV2 error for kicked device")
	}
}

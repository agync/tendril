package tendril_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	tendril "github.com/agync/tendril/bindings/go"
)

func asMeetingError(t *testing.T, err error) *tendril.MeetingError {
	t.Helper()
	var me *tendril.MeetingError
	if !errors.As(err, &me) {
		t.Fatalf("error %v is not a *MeetingError", err)
	}
	return me
}

func TestMeetingMailboxPubReplaysVectors(t *testing.T) {
	vectors := readJSONFile(t, "meeting.json")

	for _, raw := range vectors["derivations"].([]any) {
		c := raw.(map[string]any)
		name := c["name"].(string)
		fn := tendril.MeetingMailboxPub
		if c["relay_host_input_kind"] == "url" {
			fn = tendril.MeetingMailboxPubForURL
		}
		got, err := fn(c["code"].(string), c["relay_host_input"].(string), uint64(c["epoch"].(float64)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if want := hex32(t, c["mailbox_pub_hex"].(string)); got != want {
			t.Fatalf("%s: mailbox_pub %x, want %x", name, got, want)
		}
	}

	for _, raw := range vectors["rejections"].([]any) {
		c := raw.(map[string]any)
		for _, fn := range []func(string, string, uint64) ([32]byte, error){
			tendril.MeetingMailboxPub, tendril.MeetingMailboxPubForURL,
		} {
			_, err := fn(c["code"].(string), "relay.example.com", 2000000)
			if me := asMeetingError(t, err); me.Code != c["expected_error"] {
				t.Fatalf("%s: code %q, want %q", c["name"], me.Code, c["expected_error"])
			}
		}
	}

	for _, raw := range vectors["host_rejections"].([]any) {
		c := raw.(map[string]any)
		fn := tendril.MeetingMailboxPub
		if c["input_kind"] == "url" {
			fn = tendril.MeetingMailboxPubForURL
		}
		_, err := fn("TND-4F9K-22XQ-8N3P", c["relay_host_input"].(string), 2000000)
		if me := asMeetingError(t, err); me.Code != c["expected_error"] {
			t.Fatalf("%s: code %q, want %q", c["name"], me.Code, c["expected_error"])
		}
	}
}

func TestMeetingTypedErrors(t *testing.T) {
	ep, err := tendril.NewEndpoint("", "go-meeting-errors")
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	defer ep.Close()

	_, err = ep.PairMeeting("ws://127.0.0.1:9/v1/relay", "TND-4F9K-22XQ", nil)
	if me := asMeetingError(t, err); me.Code != "pairing_code_invalid" {
		t.Fatalf("short code: %+v", me)
	}
	_, err = ep.PairMeeting("wss://relay.example.com/v2/relay", "TND-4F9K-22XQ-8N3P", nil)
	if me := asMeetingError(t, err); me.Code != "invalid_pairing_uri" {
		t.Fatalf("v2 relay url: %+v", me)
	}
	_, err = ep.OpenMeeting("wss://relay.example.com/v2/relay", nil)
	if me := asMeetingError(t, err); me.Code != "invalid_pairing_uri" {
		t.Fatalf("v2 relay url: %+v", me)
	}
	_, err = ep.OpenMeeting("wss://relay.example.com/v1/relay", &tendril.MeetingOptions{IssuerSeed: []byte{1}})
	if err == nil || !strings.Contains(err.Error(), "32 bytes") {
		t.Fatalf("short issuer seed: %v", err)
	}
	_, err = ep.OpenMeeting("wss://relay.example.com/v1/relay", &tendril.MeetingOptions{TTLSecs: 901})
	if err == nil {
		t.Fatal("a ttl above 900 opened a meeting")
	}
	_, err = ep.WaitMeeting("00000000000000000000000000000000", time.Millisecond)
	if me := asMeetingError(t, err); me.Code != "meeting_not_found" {
		t.Fatalf("unknown meeting: %+v", me)
	}
	if err := ep.CloseMeeting("00000000000000000000000000000000"); err != nil {
		t.Fatalf("closing an unknown meeting: %v", err)
	}
}

func TestMeetingOpenPairWaitAndConfirm(t *testing.T) {
	host, err := tendril.NewEndpoint("", "go-meeting-host")
	if err != nil {
		t.Fatalf("NewEndpoint host: %v", err)
	}
	defer host.Close()
	client, err := tendril.NewEndpoint("", "go-meeting-client")
	if err != nil {
		t.Fatalf("NewEndpoint client: %v", err)
	}
	defer client.Close()
	hostInfo, err := host.Info()
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	clientInfo, err := client.Info()
	if err != nil {
		t.Fatalf("Info: %v", err)
	}

	url, _ := spawnRelay(t, nil,
		"--allow-mailbox", hostInfo.RelayPub,
		"--auth-scope", "register-only",
		"--delegated-meeting-tickets",
	)

	opened, err := host.OpenMeeting(url, nil)
	if err != nil {
		t.Fatalf("OpenMeeting: %v", err)
	}
	if opened.Admission != "ticket" || len(opened.MeetingID) != 32 || !strings.HasPrefix(opened.Code, "TND-") {
		t.Fatalf("unexpected meeting: %+v", opened)
	}
	if opened.ExpiresAt-opened.IssuedAt != 900 || len(opened.Epochs) == 0 {
		t.Fatalf("unexpected span: %+v", opened)
	}

	if _, err := host.WaitMeeting(opened.MeetingID, 50*time.Millisecond); !errors.Is(err, tendril.ErrWouldBlock) {
		t.Fatalf("expected ErrWouldBlock before anyone pairs, got %v", err)
	}

	paired, err := client.PairMeeting(url, opened.Code, &tendril.PairMeetingOptions{Name: "go-phone", Kind: "mobile"})
	if err != nil {
		t.Fatalf("PairMeeting: %v", err)
	}
	if paired.State != "pending" || paired.HostID != hostInfo.HostID || paired.SAS == "" {
		t.Fatalf("unexpected pairing: %+v", paired)
	}

	event, err := host.WaitMeeting(opened.MeetingID, 20*time.Second)
	if err != nil {
		t.Fatalf("WaitMeeting: %v", err)
	}
	if event.Event != "paired" || event.SAS != paired.SAS || event.PeerID != clientInfo.DeviceID {
		t.Fatalf("unexpected event: %+v", event)
	}

	if err := host.ConfirmPeer(event.PeerID, ""); err == nil {
		t.Fatal("a meeting peer was confirmed without its SAS")
	}
	if err := host.ConfirmPeer(event.PeerID, event.SAS); err != nil {
		t.Fatalf("ConfirmPeer with SAS: %v", err)
	}

	if err := host.CloseMeeting(opened.MeetingID); err != nil {
		t.Fatalf("CloseMeeting: %v", err)
	}
	_, err = host.WaitMeeting(opened.MeetingID, time.Millisecond)
	if me := asMeetingError(t, err); me.Code != "meeting_not_found" {
		t.Fatalf("after close: %+v", me)
	}

	_, err = client.PairMeeting(url, opened.Code, nil)
	if me := asMeetingError(t, err); me.Code != "meeting_not_found" {
		t.Fatalf("a closed meeting must not pair again: %+v", me)
	}
}

func TestMeetingRelayWithoutTheFeatureIsUnsupported(t *testing.T) {
	host, err := tendril.NewEndpoint("", "go-meeting-old-relay")
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	defer host.Close()
	info, err := host.Info()
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	url, _ := spawnRelay(t, nil, "--allow-mailbox", info.RelayPub, "--auth-scope", "register-only")
	_, err = host.OpenMeeting(url, nil)
	if me := asMeetingError(t, err); me.Code != "meeting_relay_unsupported" {
		t.Fatalf("old relay: %+v", me)
	}
}

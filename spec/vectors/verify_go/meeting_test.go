package verify_go_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math"
	"math/bits"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"golang.org/x/crypto/argon2"
)

const (
	meetingEpochSecs     = 900
	meetingSkewCoverSecs = 120
	meetingMaxCodeTTL    = 900
	meetingSaltDomain    = "tendril-meeting-salt-v1\x00"
	meetingEd25519Info   = "tendril-meeting-v1-ed25519"
	meetingTicketDomain  = "tendril-relay-ticket-v1\x00"
	meetingMaxTicketSecs = meetingMaxCodeTTL + 2*meetingSkewCoverSecs
)

const meetingIssuanceAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

var meetingCodeShape = regexp.MustCompile(`^TND-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$`)

type meetingDerivation struct {
	Name               string `json:"name"`
	Code               string `json:"code"`
	CodeNormalized     string `json:"code_normalized"`
	RelayHostInputKind string `json:"relay_host_input_kind"`
	RelayHostInput     string `json:"relay_host_input"`
	RelayHostCanonical string `json:"relay_host_canonical"`
	Epoch              uint64 `json:"epoch"`
	SaltHex            string `json:"salt_hex"`
	MeetingKeyHex      string `json:"meeting_key_hex"`
	MailboxSeedHex     string `json:"mailbox_seed_hex"`
	MailboxPubHex      string `json:"mailbox_pub_hex"`
}

type meetingSpanEpoch struct {
	Epoch     uint64 `json:"epoch"`
	NotBefore uint64 `json:"not_before"`
	NotAfter  uint64 `json:"not_after"`
	CloseAt   uint64 `json:"close_at"`
}

type meetingSpan struct {
	Name          string             `json:"name"`
	IssuedAt      uint64             `json:"issued_at"`
	TTLSecs       uint64             `json:"ttl_secs"`
	ExpiresAt     uint64             `json:"expires_at"`
	Epochs        []meetingSpanEpoch `json:"epochs"`
	ExpectedError string             `json:"expected_error"`
}

type meetingDial struct {
	Name    string  `json:"name"`
	NowUnix uint64  `json:"now_unix"`
	First   uint64  `json:"first"`
	Second  *uint64 `json:"second"`
}

type meetingHostRejection struct {
	Name           string `json:"name"`
	InputKind      string `json:"input_kind"`
	RelayHostInput string `json:"relay_host_input"`
	ExpectedError  string `json:"expected_error"`
}

type meetingRejection struct {
	Name          string `json:"name"`
	Code          string `json:"code"`
	ExpectedError string `json:"expected_error"`
}

type meetingTicketVector struct {
	IssuerSeedHex  string `json:"issuer_seed_hex"`
	IssuerPubHex   string `json:"issuer_pub_hex"`
	RelayHost      string `json:"relay_host"`
	Epoch          uint64 `json:"epoch"`
	MailboxPubHex  string `json:"mailbox_pub_hex"`
	IssuedAt       uint64 `json:"issued_at"`
	ExpiresAt      uint64 `json:"expires_at"`
	NotBefore      uint64 `json:"not_before"`
	NotAfter       uint64 `json:"not_after"`
	JCS            string `json:"jcs"`
	SignedBytesHex string `json:"signed_bytes_hex"`
	SigHex         string `json:"sig_hex"`
	Ticket         struct {
		V         uint8  `json:"v"`
		IssuerPub string `json:"issuer_pub"`
		RelayHost string `json:"relay_host"`
		Role      string `json:"role"`
		TargetPub string `json:"target_pub"`
		NotBefore uint64 `json:"not_before"`
		NotAfter  uint64 `json:"not_after"`
		Sig       string `json:"sig"`
	} `json:"ticket"`
}

type meetingVectors struct {
	Constants struct {
		EpochSecs     uint64 `json:"epoch_secs"`
		SkewCoverSecs uint64 `json:"skew_cover_secs"`
		MaxCodeTTL    uint64 `json:"max_code_ttl_secs"`
		SaltDomainHex string `json:"salt_domain_hex"`
		Ed25519Info   string `json:"ed25519_info"`
		PreambleHex   string `json:"preamble_hex"`
		Argon2id      struct {
			T       uint32 `json:"t"`
			MKiB    uint32 `json:"m_kib"`
			P       uint8  `json:"p"`
			Len     uint32 `json:"len"`
			Version int    `json:"version"`
		} `json:"argon2id"`
	} `json:"constants"`
	Derivations       []meetingDerivation    `json:"derivations"`
	RegistrationSpans []meetingSpan          `json:"registration_spans"`
	DialPlans         []meetingDial          `json:"dial_plans"`
	Rejections        []meetingRejection     `json:"rejections"`
	HostRejections    []meetingHostRejection `json:"host_rejections"`
	MeetingTicket     meetingTicketVector    `json:"meeting_ticket"`
}

func loadMeetingVectors(t *testing.T) meetingVectors {
	t.Helper()
	var v meetingVectors
	loadVector(t, "meeting.json", &v)
	return v
}

func meetingNormalizeCode(code string) string {
	return strings.ToUpper(strings.ReplaceAll(code, "-", ""))
}

// meetingCanonicalHost reproduces the canonical relay host. A "host" input is a bare host or a
// bracketed IPv6 literal in ASCII (A-labels only). A "url" input is a ws or wss URL with an
// explicit "//" authority and no userinfo, whose host is read in its A-label form. The result is
// lowercase with trailing dots stripped, and an IPv6 literal is bracketed and compressed.
func meetingCanonicalHost(kind, input string) (string, error) {
	host := input
	switch kind {
	case "url":
		lower := strings.ToLower(input)
		var rest string
		switch {
		case strings.HasPrefix(lower, "wss://"):
			rest = input[len("wss://"):]
		case strings.HasPrefix(lower, "ws://"):
			rest = input[len("ws://"):]
		default:
			return "", fmt.Errorf("not a ws or wss url")
		}
		if rest == "" || rest[0] == '/' || rest[0] == '\\' {
			return "", fmt.Errorf("empty authority")
		}
		u, err := url.Parse(input)
		if err != nil {
			return "", err
		}
		if u.User != nil {
			return "", fmt.Errorf("userinfo")
		}
		host = u.Hostname()
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	case "host":
		for _, r := range host {
			if r > 127 {
				return "", fmt.Errorf("U-label in a bare host")
			}
		}
	default:
		return "", fmt.Errorf("unknown input kind %q", kind)
	}
	host = strings.TrimRight(host, ".")
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		addr, err := netip.ParseAddr(host[1 : len(host)-1])
		if err != nil || !addr.Is6() {
			return "", fmt.Errorf("bad IPv6 literal")
		}
		return "[" + addr.String() + "]", nil
	}
	if host == "" || len(host) > 253 {
		return "", fmt.Errorf("empty or long host")
	}
	labels := strings.Split(strings.ToLower(host), ".")
	for i, l := range labels {
		if strings.ContainsFunc(l, func(r rune) bool { return r > 127 }) {
			labels[i] = "xn--" + punycodeEncode(l)
		}
	}
	host = strings.Join(labels, ".")
	for _, r := range host {
		ok := r == '.' || r == '-' || r == '_' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if !ok {
			return "", fmt.Errorf("character %q in host", r)
		}
	}
	return host, nil
}

// punycodeEncode is RFC 3492 section 6.3 for one label.
func punycodeEncode(label string) string {
	const (
		base, tmin, tmax, skew, damp = 36, 1, 26, 38, 700
		initialBias, initialN        = 72, 128
	)
	adapt := func(delta, numPoints int, first bool) int {
		if first {
			delta /= damp
		} else {
			delta /= 2
		}
		delta += delta / numPoints
		k := 0
		for delta > ((base-tmin)*tmax)/2 {
			delta /= base - tmin
			k += base
		}
		return k + (base-tmin+1)*delta/(delta+skew)
	}
	digit := func(d int) byte {
		if d < 26 {
			return byte('a' + d)
		}
		return byte('0' + d - 26)
	}
	runes := []rune(label)
	var out []byte
	for _, r := range runes {
		if r < 128 {
			out = append(out, byte(r))
		}
	}
	basic := len(out)
	handled := basic
	if basic > 0 {
		out = append(out, '-')
	}
	n, delta, bias := initialN, 0, initialBias
	for handled < len(runes) {
		m := math.MaxInt
		for _, r := range runes {
			if int(r) >= n && int(r) < m {
				m = int(r)
			}
		}
		delta += (m - n) * (handled + 1)
		n = m
		for _, r := range runes {
			if int(r) < n {
				delta++
			}
			if int(r) != n {
				continue
			}
			q := delta
			for k := base; ; k += base {
				t := min(max(k-bias, tmin), tmax)
				if q < t {
					break
				}
				out = append(out, digit(t+(q-t)%(base-t)))
				q = (q - t) / (base - t)
			}
			out = append(out, digit(q))
			bias = adapt(delta, handled+1, handled == basic)
			delta = 0
			handled++
		}
		delta++
		n++
	}
	return string(out)
}

func meetingSalt(host string, epoch uint64) []byte {
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], epoch)
	h := sha256.New()
	h.Write([]byte(meetingSaltDomain))
	h.Write([]byte(host))
	h.Write(e[:])
	return h.Sum(nil)[:16]
}

func meetingKey(code, host string, epoch uint64) []byte {
	salt := meetingSalt(host, epoch)
	return argon2.IDKey([]byte(meetingNormalizeCode(code)), salt, 2, 19456, 1, 32)
}

func meetingSeed(t *testing.T, key []byte, salt []byte) []byte {
	t.Helper()
	seed, err := hkdf.Key(sha256.New, key, salt, meetingEd25519Info, 32)
	if err != nil {
		t.Fatalf("hkdf: %v", err)
	}
	return seed
}

// meetingCodeValid is the typed-code rule: TND plus three groups of four, every group character
// in the 31-character issuance alphabet.
func meetingCodeValid(code string) bool {
	if !meetingCodeShape.MatchString(code) {
		return false
	}
	for _, c := range strings.TrimPrefix(strings.ReplaceAll(code, "-", ""), "TND") {
		if !strings.ContainsRune(meetingIssuanceAlphabet, c) {
			return false
		}
	}
	return true
}

func meetingEpochOf(unix uint64) uint64 { return unix / meetingEpochSecs }

func saturatingSub(a, b uint64) uint64 {
	if a < b {
		return 0
	}
	return a - b
}

func saturatingAdd(a, b uint64) uint64 {
	if a > math.MaxUint64-b {
		return math.MaxUint64
	}
	return a + b
}

// meetingEpochEnd is (epoch + 1) * 900, saturating at the top of the u64 range.
func meetingEpochEnd(epoch uint64) uint64 {
	hi, lo := bits.Mul64(saturatingAdd(epoch, 1), meetingEpochSecs)
	if hi != 0 {
		return math.MaxUint64
	}
	return lo
}

func maxU64(a, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}

func TestMeetingConstants(t *testing.T) {
	v := loadMeetingVectors(t)
	c := v.Constants
	if c.EpochSecs != meetingEpochSecs || c.SkewCoverSecs != meetingSkewCoverSecs || c.MaxCodeTTL != meetingMaxCodeTTL {
		t.Fatalf("time constants %+v", c)
	}
	if !bytes.Equal(mustHex(t, c.SaltDomainHex), []byte(meetingSaltDomain)) || len(meetingSaltDomain) != 24 {
		t.Fatalf("salt domain %s", c.SaltDomainHex)
	}
	if c.Ed25519Info != meetingEd25519Info || len(meetingEd25519Info) != 26 {
		t.Fatalf("info %q", c.Ed25519Info)
	}
	if hex.EncodeToString([]byte{0x54, 0x4E, 0x44, 0x02, 0x02, 0x01}) != c.PreambleHex {
		t.Fatalf("preamble %s", c.PreambleHex)
	}
	a := c.Argon2id
	if a.T != 2 || a.MKiB != 19456 || a.P != 1 || a.Len != 32 || a.Version != 19 {
		t.Fatalf("argon2id %+v", a)
	}
}

func TestMeetingDerivations(t *testing.T) {
	v := loadMeetingVectors(t)
	if len(v.Derivations) != 10 {
		t.Fatalf("expected 10 derivations, got %d", len(v.Derivations))
	}
	pubs := map[string]string{}
	for _, d := range v.Derivations {
		t.Run(d.Name, func(t *testing.T) {
			if got := meetingNormalizeCode(d.Code); got != d.CodeNormalized {
				t.Fatalf("normalized %q want %q", got, d.CodeNormalized)
			}
			host, err := meetingCanonicalHost(d.RelayHostInputKind, d.RelayHostInput)
			if err != nil {
				t.Fatal(err)
			}
			if host != d.RelayHostCanonical {
				t.Fatalf("host %q want %q", host, d.RelayHostCanonical)
			}
			salt := meetingSalt(host, d.Epoch)
			if hex.EncodeToString(salt) != d.SaltHex {
				t.Fatalf("salt %x want %s", salt, d.SaltHex)
			}
			key := meetingKey(d.Code, host, d.Epoch)
			if hex.EncodeToString(key) != d.MeetingKeyHex {
				t.Fatalf("meeting_key %x want %s", key, d.MeetingKeyHex)
			}
			seed := meetingSeed(t, key, salt)
			if hex.EncodeToString(seed) != d.MailboxSeedHex {
				t.Fatalf("seed %x want %s", seed, d.MailboxSeedHex)
			}
			pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
			if hex.EncodeToString(pub) != d.MailboxPubHex {
				t.Fatalf("pub %x want %s", pub, d.MailboxPubHex)
			}
			pubs[d.Name] = d.MailboxPubHex
		})
	}
	if pubs["url_input"] != pubs["base"] {
		t.Fatal("URL input must derive the base mailbox")
	}
	if pubs["ipv6_uncompressed"] != pubs["ipv6_host"] {
		t.Fatal("uncompressed IPv6 must derive the compressed mailbox")
	}
	if pubs["idn_url_input"] != pubs["idn_a_label"] {
		t.Fatal("IDN URL input must derive the A-label mailbox")
	}
	seen := map[string]string{}
	for name, pub := range pubs {
		if name == "url_input" || name == "idn_url_input" || name == "ipv6_uncompressed" {
			continue
		}
		if other, dup := seen[pub]; dup {
			t.Fatalf("%s and %s share a mailbox", name, other)
		}
		seen[pub] = name
	}
}

func TestMeetingRegistrationSpans(t *testing.T) {
	v := loadMeetingVectors(t)
	if len(v.RegistrationSpans) < 12 {
		t.Fatalf("expected the full span set, got %d", len(v.RegistrationSpans))
	}
	seen := map[string]bool{}
	for _, c := range v.RegistrationSpans {
		seen[c.Name] = true
		t.Run(c.Name, func(t *testing.T) {
			if c.ExpiresAt != c.IssuedAt+c.TTLSecs {
				t.Fatalf("expires_at %d", c.ExpiresAt)
			}
			overflow := c.ExpiresAt > math.MaxUint64-meetingSkewCoverSecs
			if c.TTLSecs == 0 || c.TTLSecs > meetingMaxCodeTTL || overflow {
				if c.ExpectedError != "protocol_violation" || len(c.Epochs) != 0 {
					t.Fatalf("window %d+%d must be refused: %+v", c.IssuedAt, c.TTLSecs, c)
				}
				return
			}
			if c.ExpectedError != "" {
				t.Fatalf("unexpected error %q", c.ExpectedError)
			}
			first := meetingEpochOf(saturatingSub(c.IssuedAt, meetingSkewCoverSecs))
			last := meetingEpochOf(c.ExpiresAt + meetingSkewCoverSecs)
			if uint64(len(c.Epochs)) != last-first+1 || len(c.Epochs) < 1 || len(c.Epochs) > 3 {
				t.Fatalf("span %d..%d vs %d epochs", first, last, len(c.Epochs))
			}
			for i, e := range c.Epochs {
				want := first + uint64(i)
				end := meetingEpochEnd(want)
				if e.Epoch != want {
					t.Fatalf("epoch %d want %d", e.Epoch, want)
				}
				if wantBefore := saturatingSub(c.IssuedAt, meetingSkewCoverSecs); e.NotBefore != wantBefore {
					t.Fatalf("not_before %d want %d", e.NotBefore, wantBefore)
				}
				lastHostTime := maxU64(minU64(c.ExpiresAt, end), c.IssuedAt)
				if wantAfter := saturatingAdd(lastHostTime, meetingSkewCoverSecs); e.NotAfter != wantAfter {
					t.Fatalf("not_after %d want %d", e.NotAfter, wantAfter)
				}
				// A relay clock within 120 s of the host, plus the relay's 30 s ticket skew,
				// must admit the ticket for host times from issue to the end of the epoch.
				for _, h := range []uint64{c.IssuedAt, lastHostTime} {
					for _, relay := range []uint64{saturatingSub(h, meetingSkewCoverSecs), h, saturatingAdd(h, meetingSkewCoverSecs)} {
						if saturatingAdd(relay, 30) < e.NotBefore || relay > saturatingAdd(e.NotAfter, 30) {
							t.Fatalf("epoch %d ticket %d..%d rejects relay clock %d at host time %d", e.Epoch, e.NotBefore, e.NotAfter, relay, h)
						}
					}
				}
				if e.NotAfter <= e.NotBefore || e.NotAfter-e.NotBefore > meetingMaxTicketSecs {
					t.Fatalf("ticket window %d..%d", e.NotBefore, e.NotAfter)
				}
				if wantClose := minU64(c.ExpiresAt, saturatingAdd(end, meetingSkewCoverSecs)); e.CloseAt != wantClose {
					t.Fatalf("close_at %d want %d", e.CloseAt, wantClose)
				}
			}
		})
	}
	for _, name := range []string{"top_epoch_registered", "top_of_range_overflow_refused", "top_of_range_valid"} {
		if !seen[name] {
			t.Fatalf("missing %s", name)
		}
	}
}

func TestMeetingDialPlans(t *testing.T) {
	v := loadMeetingVectors(t)
	if len(v.DialPlans) != 9 {
		t.Fatalf("expected 9 dial plans, got %d", len(v.DialPlans))
	}
	for _, c := range v.DialPlans {
		t.Run(c.Name, func(t *testing.T) {
			first := meetingEpochOf(c.NowUnix)
			if c.First != first {
				t.Fatalf("first %d want %d", c.First, first)
			}
			var second *uint64
			if c.NowUnix%meetingEpochSecs < meetingEpochSecs/2 {
				if first > 0 {
					s := first - 1
					second = &s
				}
			} else {
				s := first + 1
				second = &s
			}
			if (second == nil) != (c.Second == nil) || (second != nil && *second != *c.Second) {
				t.Fatalf("second %v want %v", c.Second, second)
			}
		})
	}
}

func TestMeetingRejections(t *testing.T) {
	v := loadMeetingVectors(t)
	for _, c := range v.Rejections {
		if c.ExpectedError != "pairing_code_invalid" {
			t.Fatalf("%s: expected_error %q", c.Name, c.ExpectedError)
		}
		if meetingCodeValid(c.Code) {
			t.Fatalf("%s: %q must be rejected", c.Name, c.Code)
		}
	}
	for _, d := range v.Derivations {
		if !meetingCodeValid(d.Code) {
			t.Fatalf("derivation %s uses a rejected code", d.Name)
		}
	}
}

func TestMeetingHostRejections(t *testing.T) {
	v := loadMeetingVectors(t)
	if len(v.HostRejections) < 10 {
		t.Fatalf("expected the host rejection set, got %d", len(v.HostRejections))
	}
	for _, c := range v.HostRejections {
		if c.ExpectedError != "invalid_pairing_uri" {
			t.Fatalf("%s: expected_error %q", c.Name, c.ExpectedError)
		}
		if host, err := meetingCanonicalHost(c.InputKind, c.RelayHostInput); err == nil {
			t.Fatalf("%s: %q must be rejected, got %q", c.Name, c.RelayHostInput, host)
		}
	}
}

func TestMeetingPunycode(t *testing.T) {
	if got := punycodeEncode("b\u00fccher"); got != "bcher-kva" {
		t.Fatalf("punycode %q", got)
	}
}

func TestMeetingTicket(t *testing.T) {
	v := loadMeetingVectors(t).MeetingTicket
	seed := mustHex(t, v.IssuerSeedHex)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	if hex.EncodeToString(pub) != v.IssuerPubHex {
		t.Fatalf("issuer pub %x", pub)
	}

	first := meetingEpochOf(saturatingSub(v.IssuedAt, meetingSkewCoverSecs))
	if first != v.Epoch {
		t.Fatalf("one-epoch span expected at epoch %d, got %d", v.Epoch, first)
	}
	if want := saturatingSub(v.IssuedAt, meetingSkewCoverSecs); v.NotBefore != want {
		t.Fatalf("not_before %d want %d", v.NotBefore, want)
	}
	if want := maxU64(minU64(v.ExpiresAt, meetingEpochEnd(v.Epoch)), v.IssuedAt) + meetingSkewCoverSecs; v.NotAfter != want {
		t.Fatalf("not_after %d want %d", v.NotAfter, want)
	}

	host, err := meetingCanonicalHost("host", v.RelayHost)
	if err != nil {
		t.Fatal(err)
	}
	var base meetingDerivation
	for _, d := range loadMeetingVectors(t).Derivations {
		if d.Name == "base" {
			base = d
		}
	}
	mailbox := ed25519.NewKeyFromSeed(meetingSeed(t, meetingKey(base.Code, host, v.Epoch), meetingSalt(host, v.Epoch)))
	mailboxPub := mailbox.Public().(ed25519.PublicKey)
	if hex.EncodeToString(mailboxPub) != v.MailboxPubHex {
		t.Fatalf("mailbox pub %x", mailboxPub)
	}

	b64 := base64.RawURLEncoding
	unsigned := fmt.Sprintf(
		`{"v":1,"issuer_pub":%q,"relay_host":%q,"role":"register","target_pub":%q,"not_before":%d,"not_after":%d}`,
		b64.EncodeToString(pub), host, b64.EncodeToString(mailboxPub), v.NotBefore, v.NotAfter,
	)
	jcs, err := jsoncanonicalizer.Transform([]byte(unsigned))
	if err != nil {
		t.Fatal(err)
	}
	if string(jcs) != v.JCS {
		t.Fatalf("jcs\n got %s\nwant %s", jcs, v.JCS)
	}
	signed := append([]byte(meetingTicketDomain), jcs...)
	if hex.EncodeToString(signed) != v.SignedBytesHex {
		t.Fatalf("signed bytes %x", signed)
	}
	sig := ed25519.Sign(priv, signed)
	if hex.EncodeToString(sig) != v.SigHex {
		t.Fatalf("sig %x want %s", sig, v.SigHex)
	}
	if !ed25519.Verify(pub, signed, mustHex(t, v.SigHex)) {
		t.Fatal("ticket signature does not verify")
	}

	tk := v.Ticket
	if tk.V != 1 || tk.Role != "register" || tk.RelayHost != host ||
		tk.IssuerPub != b64.EncodeToString(pub) || tk.TargetPub != b64.EncodeToString(mailboxPub) ||
		tk.NotBefore != v.NotBefore || tk.NotAfter != v.NotAfter ||
		!bytes.Equal(mustB64URL(t, tk.Sig), sig) {
		t.Fatalf("ticket fields %+v", tk)
	}

	tampered := append([]byte(nil), signed...)
	tampered[len(tampered)-3] ^= 1
	if ed25519.Verify(pub, tampered, sig) {
		t.Fatal("tampered ticket must not verify")
	}
}
